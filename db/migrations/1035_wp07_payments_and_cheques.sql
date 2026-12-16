-- ============================================================================
-- 1035 — WP-07: Payments, Cheques, Supplier Payment Runs, System 1000 WHT
--        Certificates & Monthly Form 102 Lock (C-10, C-21, C-22, D120)
--
-- Exposes 9 SECURITY DEFINER gateway functions owned by `il_erp_guard`:
--   1. ledger.gw_doc_upsert_payment_line(p_payload jsonb)
--   2. ledger.gw_doc_delete_payment_line(p_payload jsonb)
--   3. ledger.gw_cheque_create(p_payload jsonb)
--   4. ledger.gw_cheque_list(p_filter jsonb)
--   5. ledger.gw_payment_run_create(p_payload jsonb)
--   6. ledger.gw_payment_run_add_item(p_payload jsonb)
--   7. ledger.gw_payment_run_submit(p_payload jsonb)
--   8. ledger.gw_wht_cert_import_1000(p_payload jsonb)
--   9. ledger.gw_wht_form102_lock(p_payload jsonb)
--
-- Invariants:
--   * Zero floats: all money math uses integer BIGINT agorot + round_half_up_div.
--   * Immutability: refuses payment-line mutations on non-DRAFT documents.
--   * C-22 Cash Law: enforces dealer/tourist/private cash caps & REG-14 no-open-checks.
--   * C-21 Withholding: System 1000 codes ('99' = 0% exempt, '00' = no cert / max
--     withholding, '01'..'98' = reduced rate) stored in supplier_withholding_certs
--     and resolved via ledger.effective_wht_rate() on payment run items.
--   * Form 102 Lock: console-only (l6a_console_ctx) + irreversible (l6_guard_irreversible)
--     via ledger.lock_form102_filing(), audited in ledger.audit_events.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- Helper: recalculate payment-only draft document totals (400/405/410/420)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._gw_recalc_payment_doc(
  p_tenant_id uuid,
  p_doc_id    uuid
)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_doc     ledger.documents%ROWTYPE;
  v_pay_sum bigint;
BEGIN
  SELECT * INTO v_doc
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  SELECT COALESCE(SUM(amount_agorot), 0)::bigint INTO v_pay_sum
    FROM ledger.document_payments
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

  -- Payment-only documents derive total_inc_vat_agorot from D120 payment lines;
  -- 320 (Tax Invoice + Receipt) keeps its total from D110 document_lines.
  IF btrim(v_doc.doc_type) IN ('400', '405', '410', '420') THEN
    UPDATE ledger.documents
       SET amount_before_discount_agorot = v_pay_sum + doc_discount_agorot,
           amount_after_discount_agorot  = v_pay_sum,
           vat_amount_agorot             = 0,
           total_inc_vat_agorot          = v_pay_sum
     WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  END IF;

  RETURN v_pay_sum;
END;
$function$;

ALTER FUNCTION ledger._gw_recalc_payment_doc(uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._gw_recalc_payment_doc(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._gw_recalc_payment_doc(uuid, uuid) TO il_erp_guard;

-- ----------------------------------------------------------------------------
-- 1. Upsert payment line on a DRAFT document (320, 400, 405, 410, 420)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_upsert_payment_line(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                   ledger.request_context;
  v_doc_id            uuid := NULLIF(p_payload ->> 'document_id', '')::uuid;
  v_doc               ledger.documents%ROWTYPE;
  v_line_id           uuid := NULLIF(p_payload ->> 'line_id', '')::uuid;
  v_line_no           integer;
  v_method            char(1);
  v_amount            bigint;
  v_check_id          uuid := NULLIF(p_payload ->> 'check_id', '')::uuid;
  v_chk               ledger.checks%ROWTYPE;
  v_bank_code         integer;
  v_bank_branch       integer;
  v_bank_account_norm varchar(15);
  v_check_no_norm     varchar(10);
  v_is_non_neg        boolean;
  v_payee_spec        boolean;
  v_payee_name        varchar(100);
  v_due_date          date;
  v_acquirer_code     char(1);
  v_card_brand        varchar(20);
  v_card_last4        char(4);
  v_credit_tx_type    char(1);
  v_installments      smallint;
  v_shva_auth         varchar(20);
  v_psp_tx_ref        varchar(80);
  v_card_acq_id       uuid;
  v_emv_tx_ref        varchar(64);
  v_entry_mode        text;
  v_psp_card_tok_id   uuid;
  v_cash_cap          bigint;
  v_other_cash        bigint;
  v_pay_sum           bigint;
BEGIN
  IF v_doc_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: document_id is required' USING ERRCODE = 'L5400';
  END IF;

  PERFORM ledger.l6_guard(
    'docs.draft_invoice',
    (SELECT d.branch_id FROM ledger.documents d WHERE d.tenant_id = ledger.current_tenant_id() AND d.id = v_doc_id),
    NULL,
    (SELECT d.doc_type::text FROM ledger.documents d WHERE d.tenant_id = ledger.current_tenant_id() AND d.id = v_doc_id),
    NULL,
    (SELECT COALESCE(d.customer_id, d.supplier_id) FROM ledger.documents d WHERE d.tenant_id = ledger.current_tenant_id() AND d.id = v_doc_id)
  );
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  SELECT * INTO v_doc
    FROM ledger.documents d
   WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id
   FOR UPDATE;

  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', v_doc_id USING ERRCODE = 'P0002';
  END IF;

  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %; payment lines can only be edited on DRAFT documents',
      v_doc_id, v_doc.status USING ERRCODE = 'L5409';
  END IF;

  IF btrim(v_doc.doc_type) NOT IN ('320', '400', '405', '410', '420') THEN
    RAISE EXCEPTION 'DOC_TYPE_NO_PAYMENTS: doc_type % does not accept payment lines',
      btrim(v_doc.doc_type) USING ERRCODE = 'L5422';
  END IF;

  v_method := NULLIF(p_payload ->> 'payment_method', '')::char(1);
  IF v_method IS NULL OR v_method NOT IN ('1','2','3','4','5','6','7','8','9') THEN
    RAISE EXCEPTION 'INVALID_PAYMENT_METHOD: payment_method must be 1..9' USING ERRCODE = 'L5400';
  END IF;

  v_amount := (p_payload ->> 'amount_agorot')::bigint;
  IF v_amount IS NULL OR v_amount = 0 THEN
    RAISE EXCEPTION 'INVALID_AMOUNT: amount_agorot must be a non-zero integer' USING ERRCODE = 'L5400';
  END IF;

  -- Optional receipt 400 signer / exemption metadata update while DRAFT
  IF btrim(v_doc.doc_type) = '400' AND (
       p_payload ? 'recipient_signer_name'
    OR p_payload ? 'recipient_ack_ref'
    OR p_payload ? 'receipt_signer_exemption_kind'
  ) THEN
    UPDATE ledger.documents
       SET recipient_signer_name = COALESCE(NULLIF(p_payload ->> 'recipient_signer_name', ''), recipient_signer_name),
           recipient_ack_ref = COALESCE(NULLIF(p_payload ->> 'recipient_ack_ref', ''), recipient_ack_ref),
           receipt_signer_exemption_kind = COALESCE(NULLIF(p_payload ->> 'receipt_signer_exemption_kind', ''), receipt_signer_exemption_kind)
     WHERE tenant_id = c.tenant_id AND id = v_doc_id;
  END IF;

  -- Extract D120 fields
  v_bank_code         := NULLIF(p_payload ->> 'bank_code', '')::integer;
  v_bank_branch       := NULLIF(p_payload ->> 'bank_branch', '')::integer;
  v_bank_account_norm := NULLIF(p_payload ->> 'bank_account_norm', '');
  v_check_no_norm     := NULLIF(p_payload ->> 'check_no_norm', '');
  v_is_non_neg        := (p_payload ->> 'is_non_negotiable_check')::boolean;
  v_payee_spec        := (p_payload ->> 'payee_name_specified')::boolean;
  v_payee_name        := NULLIF(p_payload ->> 'payee_name', '');
  v_due_date          := NULLIF(p_payload ->> 'due_date', '')::date;
  v_acquirer_code     := NULLIF(p_payload ->> 'acquirer_code', '')::char(1);
  v_card_brand        := NULLIF(p_payload ->> 'card_brand_name', '');
  v_card_last4        := NULLIF(p_payload ->> 'card_last4', '')::char(4);
  v_credit_tx_type    := NULLIF(p_payload ->> 'credit_tx_type', '')::char(1);
  v_installments      := NULLIF(p_payload ->> 'installments_count', '')::smallint;
  v_shva_auth         := NULLIF(p_payload ->> 'shva_auth_code', '');
  v_psp_tx_ref        := NULLIF(p_payload ->> 'psp_tx_ref', '');
  v_card_acq_id       := NULLIF(p_payload ->> 'card_acquirer_id', '')::uuid;
  v_emv_tx_ref        := NULLIF(p_payload ->> 'emv_tx_ref', '');
  v_entry_mode        := NULLIF(p_payload ->> 'entry_mode', '');
  v_psp_card_tok_id   := NULLIF(p_payload ->> 'psp_card_token_id', '')::uuid;

  -- If linked to a cheque register row, auto-populate matching paired fields if omitted
  IF v_check_id IS NOT NULL THEN
    SELECT * INTO v_chk
      FROM ledger.checks ch
     WHERE ch.tenant_id = c.tenant_id AND ch.id = v_check_id;
    IF v_chk.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: check %', v_check_id USING ERRCODE = 'P0002';
    END IF;
    v_bank_code         := COALESCE(v_bank_code, v_chk.bank_code);
    v_bank_branch       := COALESCE(v_bank_branch, v_chk.bank_branch);
    v_bank_account_norm := COALESCE(v_bank_account_norm, v_chk.bank_account_norm);
    v_check_no_norm     := COALESCE(v_check_no_norm, v_chk.check_no_norm);
    v_is_non_neg        := COALESCE(v_is_non_neg, v_chk.is_non_negotiable);
    v_payee_spec        := COALESCE(v_payee_spec, v_chk.payee_name_specified);
    v_payee_name        := COALESCE(v_payee_name, v_chk.payee_name);
    v_due_date          := COALESCE(v_due_date, v_chk.due_date);
  END IF;

  -- REG-14: Open checks strictly forbidden on cheque payment lines (method = '2')
  IF v_method = '2' THEN
    IF COALESCE(v_payee_spec, false) = false OR v_payee_name IS NULL OR length(btrim(v_payee_name)) < 2 THEN
      RAISE EXCEPTION 'CASH_LAW_OPEN_CHECK_FORBIDDEN: Cheque payment line requires payee_name_specified=true and payee_name (>=2 chars)'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- C-22 Cash Reduction Law early cap enforcement on cash payment lines (method = '1')
  IF v_method = '1' AND btrim(v_doc.doc_type) IN ('320', '400', '405', '410') THEN
    v_cash_cap := CASE COALESCE(v_doc.cash_deal_kind, 'DEALER_ANY')
      WHEN 'TOURIST'              THEN 5500000::bigint   -- 55,000 ILS
      WHEN 'PRIVATE_VEHICLE_SALE' THEN 5000000::bigint   -- 50,000 ILS
      WHEN 'PRIVATE_PERSON'       THEN 1500000::bigint   -- 15,000 ILS
      ELSE                              600000::bigint   -- 6,000 ILS dealer cap
    END;

    SELECT COALESCE(SUM(dp.amount_agorot), 0)::bigint INTO v_other_cash
      FROM ledger.document_payments dp
     WHERE dp.tenant_id = c.tenant_id
       AND dp.document_id = v_doc_id
       AND dp.payment_method = '1'
       AND (v_line_id IS NULL OR dp.id <> v_line_id);

    IF (v_other_cash + v_amount) > v_cash_cap THEN
      RAISE EXCEPTION 'CASH_LAW_LIMIT_EXCEEDED: Draft cash total % agorot exceeds statutory % cap of % agorot (C-22)',
        (v_other_cash + v_amount), COALESCE(v_doc.cash_deal_kind, 'DEALER_ANY'), v_cash_cap
        USING ERRCODE = '23514';
    END IF;
  END IF;

  IF v_line_id IS NOT NULL THEN
    UPDATE ledger.document_payments
       SET payment_method          = v_method,
           bank_code               = v_bank_code,
           bank_branch             = v_bank_branch,
           bank_account_norm       = v_bank_account_norm,
           check_no_norm           = v_check_no_norm,
           is_non_negotiable_check = v_is_non_neg,
           payee_name_specified    = v_payee_spec,
           payee_name              = v_payee_name,
           due_date                = v_due_date,
           amount_agorot           = v_amount,
           acquirer_code           = v_acquirer_code,
           card_brand_name         = v_card_brand,
           card_last4              = v_card_last4,
           credit_tx_type          = v_credit_tx_type,
           installments_count      = v_installments,
           shva_auth_code          = v_shva_auth,
           psp_tx_ref              = v_psp_tx_ref,
           check_id                = v_check_id,
           card_acquirer_id        = v_card_acq_id,
           emv_tx_ref              = v_emv_tx_ref,
           entry_mode              = v_entry_mode,
           psp_card_token_id       = v_psp_card_tok_id
     WHERE tenant_id = c.tenant_id AND document_id = v_doc_id AND id = v_line_id
    RETURNING payment_line_no INTO v_line_no;

    IF v_line_no IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: payment_line %', v_line_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    SELECT COALESCE(
             NULLIF(p_payload ->> 'payment_line_no', '')::integer,
             (SELECT COALESCE(MAX(payment_line_no), 0) + 1
                FROM ledger.document_payments
               WHERE tenant_id = c.tenant_id AND document_id = v_doc_id)
           )
      INTO v_line_no;

    INSERT INTO ledger.document_payments (
      tenant_id, document_id, payment_line_no, payment_method,
      bank_code, bank_branch, bank_account_norm, check_no_norm,
      is_non_negotiable_check, payee_name_specified, payee_name,
      due_date, amount_agorot,
      acquirer_code, card_brand_name, card_last4, credit_tx_type,
      installments_count, shva_auth_code, psp_tx_ref, check_id,
      card_acquirer_id, emv_tx_ref, entry_mode, psp_card_token_id
    )
    VALUES (
      c.tenant_id, v_doc_id, v_line_no, v_method,
      v_bank_code, v_bank_branch, v_bank_account_norm, v_check_no_norm,
      v_is_non_neg, v_payee_spec, v_payee_name,
      v_due_date, v_amount,
      v_acquirer_code, v_card_brand, v_card_last4, v_credit_tx_type,
      v_installments, v_shva_auth, v_psp_tx_ref, v_check_id,
      v_card_acq_id, v_emv_tx_ref, v_entry_mode, v_psp_card_tok_id
    )
    RETURNING id INTO v_line_id;
  END IF;

  v_pay_sum := ledger._gw_recalc_payment_doc(c.tenant_id, v_doc_id);
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = c.tenant_id AND id = v_doc_id;

  RETURN jsonb_build_object(
    'document_id',                  v_doc_id::text,
    'payment_line_id',              v_line_id::text,
    'payment_line_no',              v_line_no,
    'payment_method',               v_method,
    'amount_agorot',                v_amount,
    'check_id',                     v_check_id::text,
    'document_payments_sum_agorot', v_pay_sum,
    'document_total_inc_vat_agorot', v_doc.total_inc_vat_agorot
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_upsert_payment_line(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_upsert_payment_line(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_upsert_payment_line(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 2. Delete payment line on a DRAFT document (refuses finalized!)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_delete_payment_line(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c         ledger.request_context;
  v_doc_id  uuid := NULLIF(p_payload ->> 'document_id', '')::uuid;
  v_line_id uuid := NULLIF(p_payload ->> 'line_id', '')::uuid;
  v_doc     ledger.documents%ROWTYPE;
  v_line_no integer;
  v_pay_sum bigint;
BEGIN
  IF v_doc_id IS NULL OR v_line_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: document_id and line_id are required' USING ERRCODE = 'L5400';
  END IF;

  PERFORM ledger.l6_guard(
    'docs.draft_invoice',
    (SELECT d.branch_id FROM ledger.documents d WHERE d.tenant_id = ledger.current_tenant_id() AND d.id = v_doc_id),
    NULL,
    (SELECT d.doc_type::text FROM ledger.documents d WHERE d.tenant_id = ledger.current_tenant_id() AND d.id = v_doc_id),
    NULL,
    (SELECT COALESCE(d.customer_id, d.supplier_id) FROM ledger.documents d WHERE d.tenant_id = ledger.current_tenant_id() AND d.id = v_doc_id)
  );
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  SELECT * INTO v_doc
    FROM ledger.documents d
   WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id
   FOR UPDATE;

  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', v_doc_id USING ERRCODE = 'P0002';
  END IF;

  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: cannot delete payment line on % document %',
      v_doc.status, v_doc_id USING ERRCODE = 'L5409';
  END IF;

  DELETE FROM ledger.document_payments
   WHERE tenant_id = c.tenant_id AND document_id = v_doc_id AND id = v_line_id
  RETURNING payment_line_no INTO v_line_no;

  IF v_line_no IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment_line %', v_line_id USING ERRCODE = 'P0002';
  END IF;

  v_pay_sum := ledger._gw_recalc_payment_doc(c.tenant_id, v_doc_id);
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = c.tenant_id AND id = v_doc_id;

  RETURN jsonb_build_object(
    'document_id',                   v_doc_id::text,
    'deleted_payment_line_id',       v_line_id::text,
    'deleted_payment_line_no',       v_line_no,
    'document_payments_sum_agorot',  v_pay_sum,
    'document_total_inc_vat_agorot', v_doc.total_inc_vat_agorot
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_delete_payment_line(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_delete_payment_line(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_delete_payment_line(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 3. Create / register an incoming or outgoing cheque (optionally linked to a DRAFT doc)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_cheque_create(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                   ledger.request_context;
  v_direction         text := UPPER(COALESCE(NULLIF(p_payload ->> 'direction', ''), 'INCOMING'));
  v_is_foreign        boolean := COALESCE((p_payload ->> 'is_foreign')::boolean, false);
  v_bank_code         integer := NULLIF(p_payload ->> 'bank_code', '')::integer;
  v_bank_branch       integer := NULLIF(p_payload ->> 'bank_branch', '')::integer;
  v_bank_account_norm varchar(15) := NULLIF(p_payload ->> 'bank_account_norm', '');
  v_check_no_norm     varchar(10) := NULLIF(p_payload ->> 'check_no_norm', '');
  v_issuer_name       varchar(50) := NULLIF(p_payload ->> 'issuer_name', '');
  v_payee_name        varchar(100) := NULLIF(p_payload ->> 'payee_name', '');
  v_drawer_is_cp      boolean := COALESCE((p_payload ->> 'drawer_is_counterparty')::boolean, true);
  v_is_non_neg        boolean := COALESCE((p_payload ->> 'is_non_negotiable')::boolean, true);
  v_currency          char(3) := COALESCE(NULLIF(p_payload ->> 'currency_code', ''), 'ILS')::char(3);
  v_amount_agorot     bigint := COALESCE(
    NULLIF(p_payload ->> 'amount_agorot', '')::bigint,
    NULLIF(p_payload ->> 'base_agorot', '')::bigint
  );
  v_amount_minor      bigint := COALESCE(NULLIF(p_payload ->> 'amount_minor', '')::bigint, v_amount_agorot);
  v_due_date          date := NULLIF(p_payload ->> 'due_date', '')::date;
  v_customer_id       uuid := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  v_supplier_id       uuid := NULLIF(p_payload ->> 'supplier_id', '')::uuid;
  v_doc_id            uuid := NULLIF(p_payload ->> 'document_id', '')::uuid;
  v_tenant_name       text;
  v_cp_name           text;
  v_chk               ledger.checks%ROWTYPE;
  v_pay_res           jsonb;
BEGIN
  IF v_direction NOT IN ('INCOMING', 'OUTGOING') THEN
    RAISE EXCEPTION 'INVALID_DIRECTION: direction must be INCOMING or OUTGOING' USING ERRCODE = 'L5400';
  END IF;

  IF v_direction = 'INCOMING' AND (v_customer_id IS NULL OR v_supplier_id IS NOT NULL) THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: INCOMING cheque requires customer_id and no supplier_id' USING ERRCODE = 'L5400';
  END IF;
  IF v_direction = 'OUTGOING' AND (v_supplier_id IS NULL OR v_customer_id IS NOT NULL) THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: OUTGOING cheque requires supplier_id and no customer_id' USING ERRCODE = 'L5400';
  END IF;

  PERFORM ledger.l6_guard('docs.draft_invoice', NULL, NULL, NULL, NULL, COALESCE(v_customer_id, v_supplier_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF v_amount_agorot IS NULL OR v_amount_agorot <= 0 OR v_amount_minor IS NULL OR v_amount_minor <= 0 THEN
    RAISE EXCEPTION 'INVALID_AMOUNT: amount_agorot must be a positive integer' USING ERRCODE = 'L5400';
  END IF;
  IF v_due_date IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: due_date is required' USING ERRCODE = 'L5400';
  END IF;
  IF v_check_no_norm IS NULL OR v_check_no_norm !~ '^[0-9]{1,10}$' THEN
    RAISE EXCEPTION 'INVALID_CHECK_NO: check_no_norm must be 1..10 digits' USING ERRCODE = 'L5400';
  END IF;

  SELECT legal_name INTO v_tenant_name FROM ledger.tenants WHERE id = c.tenant_id;

  IF v_direction = 'INCOMING' THEN
    SELECT legal_name INTO v_cp_name
      FROM ledger.customers
     WHERE tenant_id = c.tenant_id AND id = v_customer_id;
    IF v_cp_name IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
    END IF;
    v_issuer_name := COALESCE(v_issuer_name, left(v_cp_name, 50));
    v_payee_name  := COALESCE(v_payee_name, left(v_tenant_name, 100));
  ELSE
    SELECT legal_name INTO v_cp_name
      FROM ledger.suppliers
     WHERE tenant_id = c.tenant_id AND id = v_supplier_id;
    IF v_cp_name IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: supplier %', v_supplier_id USING ERRCODE = 'P0002';
    END IF;
    v_issuer_name := COALESCE(v_issuer_name, left(v_tenant_name, 50));
    v_payee_name  := COALESCE(v_payee_name, left(v_cp_name, 100));
  END IF;

  IF length(btrim(COALESCE(v_payee_name, ''))) < 2 THEN
    RAISE EXCEPTION 'CASH_LAW_OPEN_CHECK_FORBIDDEN: payee_name (>=2 chars) is required' USING ERRCODE = '23514';
  END IF;

  INSERT INTO ledger.checks (
    tenant_id, direction, is_foreign,
    bank_code, bank_branch, bank_account_norm, check_no_norm,
    issuer_name, drawer_is_counterparty, payee_name_specified, payee_name,
    is_non_negotiable, endorsement_count,
    currency_code, amount_minor, base_agorot, due_date, status,
    customer_id, supplier_id
  )
  VALUES (
    c.tenant_id, v_direction, v_is_foreign,
    v_bank_code, v_bank_branch, v_bank_account_norm, v_check_no_norm,
    v_issuer_name, v_drawer_is_cp, true, v_payee_name,
    v_is_non_neg, 0,
    v_currency, v_amount_minor, v_amount_agorot, v_due_date, 'IN_DRAWER',
    v_customer_id, v_supplier_id
  )
  RETURNING * INTO v_chk;

  -- Optional immediate linkage to a DRAFT document as a D120 payment line
  IF v_doc_id IS NOT NULL THEN
    v_pay_res := ledger.gw_doc_upsert_payment_line(jsonb_build_object(
      'document_id',             v_doc_id::text,
      'payment_method',          '2',
      'check_id',                v_chk.id::text,
      'bank_code',               v_chk.bank_code,
      'bank_branch',             v_chk.bank_branch,
      'bank_account_norm',       v_chk.bank_account_norm,
      'check_no_norm',           v_chk.check_no_norm,
      'is_non_negotiable_check', v_chk.is_non_negotiable,
      'payee_name_specified',    true,
      'payee_name',              v_chk.payee_name,
      'due_date',                v_chk.due_date::text,
      'amount_agorot',           v_chk.base_agorot
    ));
  END IF;

  RETURN jsonb_build_object(
    'id',                 v_chk.id::text,
    'direction',          v_chk.direction,
    'status',             v_chk.status,
    'bank_code',          v_chk.bank_code,
    'bank_branch',        v_chk.bank_branch,
    'bank_account_norm',  v_chk.bank_account_norm,
    'check_no_norm',      v_chk.check_no_norm,
    'issuer_name',        v_chk.issuer_name,
    'payee_name',         v_chk.payee_name,
    'is_non_negotiable',  v_chk.is_non_negotiable,
    'currency_code',      btrim(v_chk.currency_code),
    'amount_minor',       v_chk.amount_minor,
    'base_agorot',        v_chk.base_agorot,
    'due_date',           v_chk.due_date::text,
    'customer_id',        v_chk.customer_id::text,
    'supplier_id',        v_chk.supplier_id::text,
    'linked_payment_line', v_pay_res
  );
END;
$function$;

ALTER FUNCTION ledger.gw_cheque_create(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_cheque_create(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_cheque_create(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 4. List tenant cheques with optional status / direction / counterparty filters
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_cheque_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_filter      jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_status      text := NULLIF(v_filter ->> 'status', '');
  v_direction   text := NULLIF(v_filter ->> 'direction', '');
  v_customer_id uuid := NULLIF(v_filter ->> 'customer_id', '')::uuid;
  v_supplier_id uuid := NULLIF(v_filter ->> 'supplier_id', '')::uuid;
  v_due_from    date := NULLIF(v_filter ->> 'due_from', '')::date;
  v_due_to      date := NULLIF(v_filter ->> 'due_to', '')::date;
  v_limit       integer := LEAST(GREATEST(COALESCE(NULLIF(v_filter ->> 'limit', '')::integer, 50), 1), 200);
  v_rows        jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read', NULL, NULL, NULL, NULL, COALESCE(v_customer_id, v_supplier_id));
  c := ledger.l5_ctx();

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id',                ch.id::text,
        'direction',         ch.direction,
        'status',            ch.status,
        'bank_code',         ch.bank_code,
        'bank_branch',       ch.bank_branch,
        'bank_account_norm', ch.bank_account_norm,
        'check_no_norm',     ch.check_no_norm,
        'issuer_name',       ch.issuer_name,
        'payee_name',        ch.payee_name,
        'is_non_negotiable', ch.is_non_negotiable,
        'currency_code',     btrim(ch.currency_code),
        'amount_minor',      ch.amount_minor,
        'base_agorot',       ch.base_agorot,
        'due_date',          ch.due_date::text,
        'cleared_at',        ch.cleared_at::text,
        'customer_id',       ch.customer_id::text,
        'supplier_id',       ch.supplier_id::text
      )
      ORDER BY ch.due_date ASC, ch.id DESC
    ),
    '[]'::jsonb
  )
    INTO v_rows
    FROM (
      SELECT *
        FROM ledger.checks ch
       WHERE ch.tenant_id = c.tenant_id
         AND (v_status IS NULL OR ch.status = v_status)
         AND (v_direction IS NULL OR ch.direction = v_direction)
         AND (v_customer_id IS NULL OR ch.customer_id = v_customer_id)
         AND (v_supplier_id IS NULL OR ch.supplier_id = v_supplier_id)
         AND (v_due_from IS NULL OR ch.due_date >= v_due_from)
         AND (v_due_to IS NULL OR ch.due_date <= v_due_to)
       ORDER BY ch.due_date ASC, ch.id DESC
       LIMIT v_limit
    ) ch;

  RETURN jsonb_build_object('cheques', v_rows);
END;
$function$;

ALTER FUNCTION ledger.gw_cheque_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_cheque_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_cheque_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 5. Create a DRAFT supplier payment run (Ring 3)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_payment_run_create(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_rail        text := NULLIF(p_payload ->> 'rail', '');
  v_bank_id     uuid := NULLIF(p_payload ->> 'source_bank_account_id', '')::uuid;
  v_pay_date    date := NULLIF(p_payload ->> 'payment_date', '')::date;
  v_req_ccy     char(3) := NULLIF(p_payload ->> 'currency_code', '')::char(3);
  v_bank_ccy    char(3);
  v_solo        boolean;
  v_run         ledger.payment_runs%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('payments.prepare_run');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF v_rail IS NULL OR v_rail NOT IN ('MASAV_IL','SWIFT_FX','DOMESTIC_WIRE','OUTGOING_CHECK','FX_BROKER','OPEN_BANKING_PISP') THEN
    RAISE EXCEPTION 'INVALID_RAIL: unsupported payment rail %', COALESCE(v_rail, '<null>') USING ERRCODE = 'L5400';
  END IF;
  IF v_bank_id IS NULL OR v_pay_date IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: source_bank_account_id and payment_date are required' USING ERRCODE = 'L5400';
  END IF;

  SELECT ba.currency_code INTO v_bank_ccy
    FROM ledger.bank_accounts ba
   WHERE ba.tenant_id = c.tenant_id AND ba.id = v_bank_id;

  IF v_bank_ccy IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: bank_account %', v_bank_id USING ERRCODE = 'P0002';
  END IF;

  IF v_req_ccy IS NOT NULL AND v_req_ccy <> v_bank_ccy THEN
    RAISE EXCEPTION 'CURRENCY_MISMATCH: run currency % does not match source bank account currency %',
      btrim(v_req_ccy), btrim(v_bank_ccy) USING ERRCODE = 'L5422';
  END IF;

  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = c.tenant_id;

  INSERT INTO ledger.payment_runs (
    tenant_id, rail, source_bank_account_id, payment_date, currency_code,
    total_gross_agorot, total_wht_agorot, total_net_payable_agorot,
    status, approval_mode, created_by
  )
  VALUES (
    c.tenant_id, v_rail, v_bank_id, v_pay_date, v_bank_ccy,
    0, 0, 0,
    'DRAFT', CASE WHEN v_solo THEN 'SOLO_OWNER_STEPUP' ELSE 'DUAL' END, c.actor_user_id
  )
  RETURNING * INTO v_run;

  RETURN jsonb_build_object(
    'id',                       v_run.id::text,
    'rail',                     v_run.rail,
    'source_bank_account_id',   v_run.source_bank_account_id::text,
    'payment_date',             v_run.payment_date::text,
    'currency_code',            btrim(v_run.currency_code),
    'status',                   v_run.status,
    'approval_mode',            v_run.approval_mode,
    'total_gross_agorot',       v_run.total_gross_agorot,
    'total_wht_agorot',         v_run.total_wht_agorot,
    'total_net_payable_agorot', v_run.total_net_payable_agorot,
    'created_by',               v_run.created_by::text
  );
END;
$function$;

ALTER FUNCTION ledger.gw_payment_run_create(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_payment_run_create(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_payment_run_create(jsonb) TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 6. Add supplier invoice/payment item to a DRAFT payment run (auto-resolves effective_wht_rate)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_payment_run_add_item(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                   ledger.request_context;
  v_run_id            uuid := NULLIF(p_payload ->> 'payment_run_id', '')::uuid;
  v_supplier_id       uuid := NULLIF(p_payload ->> 'supplier_id', '')::uuid;
  v_run               ledger.payment_runs%ROWTYPE;
  v_sup               ledger.suppliers%ROWTYPE;
  v_section_no        smallint := COALESCE(NULLIF(p_payload ->> 'wht_system1000_section_no', '')::smallint, 1);
  v_deduction_code    char(2) := COALESCE(NULLIF(p_payload ->> 'wht_deduction_type_code', ''), '01')::char(2);
  v_withheld_by       text := COALESCE(NULLIF(p_payload ->> 'wht_withheld_by', ''), 'PAYER');
  v_base_mode         text := COALESCE(NULLIF(p_payload ->> 'wht_base_mode', ''), 'INC_VAT');
  v_basis             text := COALESCE(NULLIF(p_payload ->> 'wht_basis', ''), 'GROSS');
  v_override_tok      uuid := NULLIF(p_payload ->> 'wht_override_token_id', '')::uuid;
  v_foreign_ref       varchar(60) := NULLIF(p_payload ->> 'foreign_exemption_ref', '');
  v_eff_rate          smallint;
  v_eff_cert_id       uuid;
  v_eff_reason        text;
  v_rate_applied      smallint;
  v_net_ex_vat        bigint;
  v_vat               bigint;
  v_expense_reimb     bigint;
  v_gross             bigint;
  v_wht_base          bigint;
  v_wht               bigint;
  v_gross_up_exp      bigint;
  v_net_payable       bigint;
  v_item_seq          integer;
  v_item              ledger.payment_run_items%ROWTYPE;
  v_alloc_el          jsonb;
  v_single_doc_id     uuid := NULLIF(p_payload ->> 'supplier_document_id', '')::uuid;
  v_alloc_rows        jsonb := '[]'::jsonb;
  v_alloc_id          uuid;
  v_alloc_kind        text;
  v_alloc_doc_type    char(3);
  v_alloc_doc_id      uuid;
  v_alloc_decl_id     uuid;
  v_alloc_case_id     uuid;
  v_alloc_gross       bigint;
  v_alloc_fx          bigint;
BEGIN
  IF v_run_id IS NULL OR v_supplier_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payment_run_id and supplier_id are required' USING ERRCODE = 'L5400';
  END IF;

  PERFORM ledger.l6_guard('payments.prepare_run', NULL, NULL, 'PAYMENT_RUN', NULL, v_supplier_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  SELECT * INTO v_run
    FROM ledger.payment_runs r
   WHERE r.tenant_id = c.tenant_id AND r.id = v_run_id
   FOR UPDATE;

  IF v_run.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment_run %', v_run_id USING ERRCODE = 'P0002';
  END IF;
  IF v_run.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R3_RUN_NOT_DRAFT: payment run % is %; items can only be added while DRAFT',
      v_run_id, v_run.status USING ERRCODE = 'L5409';
  END IF;

  SELECT * INTO v_sup
    FROM ledger.suppliers s
   WHERE s.tenant_id = c.tenant_id AND s.id = v_supplier_id;
  IF v_sup.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: supplier %', v_supplier_id USING ERRCODE = 'P0002';
  END IF;

  -- Resolve statutory / certificate WHT rate via ledger.effective_wht_rate()
  SELECT e.required_rate_pct, e.cert_id, e.rate_reason
    INTO v_eff_rate, v_eff_cert_id, v_eff_reason
    FROM ledger.effective_wht_rate(
      c.tenant_id, v_supplier_id, v_section_no, v_deduction_code, v_run.payment_date
    ) e;

  v_rate_applied := COALESCE(NULLIF(p_payload ->> 'wht_rate_pct_applied', '')::smallint, v_eff_rate);
  IF v_withheld_by = 'PAYER' AND v_rate_applied < v_eff_rate AND v_override_tok IS NULL THEN
    RAISE EXCEPTION 'SUPPLIER_WHT_RATE_BELOW_REQUIRED: applied rate %%% is below effective_wht_rate %%% (%)',
      v_rate_applied, v_eff_rate, v_eff_reason USING ERRCODE = '23514';
  END IF;

  -- Compute gross / WHT / net payable strictly in integer BIGINT agorot
  v_net_ex_vat    := COALESCE(NULLIF(p_payload ->> 'net_ex_vat_agorot', '')::bigint, 0);
  v_vat           := COALESCE(NULLIF(p_payload ->> 'vat_agorot', '')::bigint, 0);
  v_expense_reimb := COALESCE(NULLIF(p_payload ->> 'expense_reimbursement_agorot', '')::bigint, 0);
  v_gross         := v_net_ex_vat + v_vat + v_expense_reimb;

  IF v_gross <= 0 THEN
    RAISE EXCEPTION 'INVALID_AMOUNT: gross_agorot (net_ex_vat + vat + expense_reimbursement) must be > 0'
      USING ERRCODE = 'L5400';
  END IF;

  v_wht_base := CASE WHEN v_base_mode = 'EX_VAT' THEN v_net_ex_vat ELSE v_gross END;

  IF v_withheld_by IN ('BANK_SEC170', 'EXEMPT_IMPORT_GOODS') THEN
    v_wht          := 0;
    v_gross_up_exp := 0;
    v_net_payable  := v_gross;
  ELSIF v_basis = 'GROSS_UP' THEN
    IF v_rate_applied >= 100 THEN
      RAISE EXCEPTION 'INVALID_WHT_RATE: GROSS_UP rate must be < 100' USING ERRCODE = 'L5400';
    END IF;
    v_wht          := ledger.round_half_up_div((v_wht_base::numeric * v_rate_applied::numeric), (100 - v_rate_applied)::numeric);
    v_gross_up_exp := v_wht;
    v_net_payable  := v_gross;
  ELSE
    v_wht          := ledger.round_half_up_div((v_wht_base::numeric * v_rate_applied::numeric), 100::numeric);
    v_gross_up_exp := 0;
    v_net_payable  := v_gross - v_wht;
  END IF;

  IF v_net_payable <= 0 THEN
    RAISE EXCEPTION 'INVALID_AMOUNT: net_payable_agorot must be > 0 after WHT' USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(MAX(item_seq), 0) + 1 INTO v_item_seq
    FROM ledger.payment_run_items
   WHERE tenant_id = c.tenant_id AND payment_run_id = v_run_id;

  -- Note: tg_r3_payment_items_gate returns early for il_erp_guard, so we stamp
  -- the supplier bank snapshot explicitly here.
  INSERT INTO ledger.payment_run_items (
    tenant_id, payment_run_id, item_seq, supplier_id,
    wht_system1000_section_no, wht_deduction_type_code,
    wht_withheld_by, wht_base_mode, wht_basis,
    wht_rate_pct_applied, wht_cert_id_snapshot, wht_override_token_id, foreign_exemption_ref,
    net_ex_vat_agorot, vat_agorot, expense_reimbursement_agorot,
    gross_agorot, wht_agorot, wht_gross_up_expense_agorot, net_payable_agorot,
    fx_currency_code, fx_gross_minor, fx_wht_minor, fx_net_minor, fx_rate_micros,
    snapshot_bank_code, snapshot_bank_branch, snapshot_bank_account, snapshot_iban, snapshot_bic_swift,
    payee_reference_20, outgoing_check_id, item_status
  )
  VALUES (
    c.tenant_id, v_run_id, v_item_seq, v_supplier_id,
    v_section_no, v_deduction_code,
    v_withheld_by, v_base_mode, v_basis,
    v_rate_applied, v_eff_cert_id, v_override_tok, v_foreign_ref,
    v_net_ex_vat, v_vat, v_expense_reimb,
    v_gross, v_wht, v_gross_up_exp, v_net_payable,
    NULLIF(p_payload ->> 'fx_currency_code', '')::char(3),
    NULLIF(p_payload ->> 'fx_gross_minor', '')::bigint,
    NULLIF(p_payload ->> 'fx_wht_minor', '')::bigint,
    NULLIF(p_payload ->> 'fx_net_minor', '')::bigint,
    NULLIF(p_payload ->> 'fx_rate_micros', '')::bigint,
    v_sup.bank_code, v_sup.bank_branch, v_sup.bank_account, v_sup.iban, v_sup.bic_swift,
    NULLIF(p_payload ->> 'payee_reference_20', ''),
    NULLIF(p_payload ->> 'outgoing_check_id', '')::uuid,
    'INCLUDED'
  )
  RETURNING * INTO v_item;

  -- Insert allocations: either explicit `allocations` array or shorthand `supplier_document_id`
  IF jsonb_typeof(p_payload -> 'allocations') = 'array' AND jsonb_array_length(p_payload -> 'allocations') > 0 THEN
    FOR v_alloc_el IN SELECT * FROM jsonb_array_elements(p_payload -> 'allocations')
    LOOP
      v_alloc_kind     := COALESCE(NULLIF(v_alloc_el ->> 'allocation_target_kind', ''), 'SUPPLIER_DOC_700');
      v_alloc_doc_type := CASE v_alloc_kind
        WHEN 'SUPPLIER_DOC_700' THEN '700'::char(3)
        WHEN 'PO_PREPAYMENT'    THEN '500'::char(3)
        ELSE NULL
      END;
      v_alloc_doc_id  := NULLIF(v_alloc_el ->> 'supplier_document_id', '')::uuid;
      v_alloc_decl_id := NULLIF(v_alloc_el ->> 'customs_declaration_id', '')::uuid;
      v_alloc_case_id := NULLIF(v_alloc_el ->> 'import_case_id', '')::uuid;
      v_alloc_gross   := (v_alloc_el ->> 'allocated_gross_agorot')::bigint;
      v_alloc_fx      := NULLIF(v_alloc_el ->> 'allocated_fx_minor', '')::bigint;

      INSERT INTO ledger.payment_run_item_allocations (
        tenant_id, payment_run_item_id, supplier_id,
        allocation_target_kind, doc_type, supplier_document_id,
        customs_declaration_id, import_case_id,
        allocated_gross_agorot, allocated_fx_minor
      )
      VALUES (
        c.tenant_id, v_item.id, v_supplier_id,
        v_alloc_kind, v_alloc_doc_type, v_alloc_doc_id,
        v_alloc_decl_id, v_alloc_case_id,
        v_alloc_gross, v_alloc_fx
      )
      RETURNING id INTO v_alloc_id;

      v_alloc_rows := v_alloc_rows || jsonb_build_object(
        'id',                     v_alloc_id::text,
        'allocation_target_kind', v_alloc_kind,
        'supplier_document_id',   v_alloc_doc_id::text,
        'allocated_gross_agorot', v_alloc_gross
      );
    END LOOP;
  ELSIF v_single_doc_id IS NOT NULL THEN
    INSERT INTO ledger.payment_run_item_allocations (
      tenant_id, payment_run_item_id, supplier_id,
      allocation_target_kind, doc_type, supplier_document_id,
      allocated_gross_agorot
    )
    VALUES (
      c.tenant_id, v_item.id, v_supplier_id,
      'SUPPLIER_DOC_700', '700'::char(3), v_single_doc_id,
      v_gross
    )
    RETURNING id INTO v_alloc_id;

    v_alloc_rows := v_alloc_rows || jsonb_build_object(
      'id',                     v_alloc_id::text,
      'allocation_target_kind', 'SUPPLIER_DOC_700',
      'supplier_document_id',   v_single_doc_id::text,
      'allocated_gross_agorot', v_gross
    );
  END IF;

  -- Update draft run running totals
  UPDATE ledger.payment_runs r
     SET total_gross_agorot       = t.g,
         total_wht_agorot         = t.w,
         total_net_payable_agorot = t.n,
         revision                 = r.revision + 1
    FROM (
      SELECT COALESCE(SUM(gross_agorot), 0)::bigint g,
             COALESCE(SUM(wht_agorot), 0)::bigint w,
             COALESCE(SUM(net_payable_agorot), 0)::bigint n
        FROM ledger.payment_run_items
       WHERE tenant_id = c.tenant_id AND payment_run_id = v_run_id
    ) t
   WHERE r.tenant_id = c.tenant_id AND r.id = v_run_id;

  RETURN jsonb_build_object(
    'id',                     v_item.id::text,
    'payment_run_id',         v_run_id::text,
    'item_seq',               v_item.item_seq,
    'supplier_id',            v_supplier_id::text,
    'effective_wht_rate_pct', v_eff_rate,
    'wht_rate_pct_applied',   v_item.wht_rate_pct_applied,
    'wht_cert_id_snapshot',   v_item.wht_cert_id_snapshot::text,
    'wht_rate_reason',        v_eff_reason,
    'gross_agorot',           v_item.gross_agorot,
    'wht_agorot',             v_item.wht_agorot,
    'net_payable_agorot',     v_item.net_payable_agorot,
    'allocations',            v_alloc_rows
  );
END;
$function$;

ALTER FUNCTION ledger.gw_payment_run_add_item(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_payment_run_add_item(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_payment_run_add_item(jsonb) TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 7. Submit a DRAFT supplier payment run via ledger.submit_payment_run()
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_payment_run_submit(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_run_id   uuid := NULLIF(p_payload ->> 'payment_run_id', '')::uuid;
  v_run      ledger.payment_runs%ROWTYPE;
  v_item_cnt integer;
BEGIN
  IF v_run_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payment_run_id is required' USING ERRCODE = 'L5400';
  END IF;

  PERFORM ledger.l6_guard(
    'payments.prepare_run',
    NULL, NULL, 'PAYMENT_RUN', NULL,
    (SELECT CASE WHEN count(DISTINCT i.supplier_id) = 1 THEN (array_agg(i.supplier_id))[1] END
       FROM ledger.payment_run_items i
      WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = v_run_id)
  );
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  PERFORM ledger.submit_payment_run(c.tenant_id, v_run_id);

  SELECT * INTO v_run
    FROM ledger.payment_runs
   WHERE tenant_id = c.tenant_id AND id = v_run_id;

  SELECT COUNT(*)::int INTO v_item_cnt
    FROM ledger.payment_run_items
   WHERE tenant_id = c.tenant_id AND payment_run_id = v_run_id;

  RETURN jsonb_build_object(
    'payment_run_id',           v_run.id::text,
    'status',                   v_run.status,
    'approval_mode',            v_run.approval_mode,
    'total_gross_agorot',       v_run.total_gross_agorot,
    'total_wht_agorot',         v_run.total_wht_agorot,
    'total_net_payable_agorot', v_run.total_net_payable_agorot,
    'item_count',               v_item_cnt
  );
END;
$function$;

ALTER FUNCTION ledger.gw_payment_run_submit(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_payment_run_submit(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_payment_run_submit(jsonb) TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 8. Import / upsert System 1000 supplier WHT certificates (C-21)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_wht_cert_import_1000(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_records         jsonb;
  v_rec             jsonb;
  v_sup_id          uuid;
  v_sup_vat         text;
  v_section_no      smallint;
  v_code            text;
  v_status          text;
  v_rate            smallint;
  v_valid_from      date;
  v_valid_to        date;
  v_issued_at       date;
  v_has_bk          boolean;
  v_bk_from         date;
  v_bk_to           date;
  v_bk_issued       date;
  v_office          varchar(12);
  v_file_sha_hex    text;
  v_file_sha        bytea;
  v_existing_id     uuid;
  v_cert            ledger.supplier_withholding_certs%ROWTYPE;
  v_out             jsonb := '[]'::jsonb;
  v_cnt             integer := 0;
BEGIN
  PERFORM ledger.l6_guard('payments.prepare_run');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF jsonb_typeof(p_payload -> 'records') = 'array' THEN
    v_records := p_payload -> 'records';
  ELSE
    v_records := jsonb_build_array(p_payload);
  END IF;

  IF jsonb_array_length(v_records) = 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: at least one System 1000 certificate record is required'
      USING ERRCODE = 'L5400';
  END IF;

  v_file_sha_hex := NULLIF(p_payload ->> 'system1000_file_sha256', '');
  IF v_file_sha_hex IS NOT NULL THEN
    IF v_file_sha_hex !~ '^[0-9a-fA-F]{64}$' THEN
      RAISE EXCEPTION 'INVALID_SHA256: system1000_file_sha256 must be 64 hex characters' USING ERRCODE = 'L5400';
    END IF;
    v_file_sha := decode(v_file_sha_hex, 'hex');
  END IF;

  FOR v_rec IN SELECT * FROM jsonb_array_elements(v_records)
  LOOP
    v_sup_id  := NULLIF(v_rec ->> 'supplier_id', '')::uuid;
    v_sup_vat := NULLIF(v_rec ->> 'supplier_vat_id', '');

    IF v_sup_id IS NULL AND v_sup_vat IS NOT NULL THEN
      SELECT s.id INTO v_sup_id
        FROM ledger.suppliers s
       WHERE s.tenant_id = c.tenant_id AND s.vat_id = v_sup_vat
       ORDER BY s.is_active DESC, s.id ASC
       LIMIT 1;
    END IF;

    IF v_sup_id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: supplier not found for System 1000 record' USING ERRCODE = 'P0002';
    END IF;

    PERFORM 1 FROM ledger.suppliers s WHERE s.tenant_id = c.tenant_id AND s.id = v_sup_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: supplier %', v_sup_id USING ERRCODE = 'P0002';
    END IF;

    v_section_no := COALESCE(NULLIF(v_rec ->> 'system1000_section_no', '')::smallint, 1);
    IF v_section_no NOT BETWEEN 1 AND 6 THEN
      RAISE EXCEPTION 'INVALID_SECTION: system1000_section_no must be 1..6' USING ERRCODE = 'L5400';
    END IF;

    v_valid_from := NULLIF(v_rec ->> 'wht_valid_from', '')::date;
    v_valid_to   := NULLIF(v_rec ->> 'wht_valid_to', '')::date;
    v_issued_at  := NULLIF(v_rec ->> 'wht_issued_at', '')::date;
    IF v_valid_from IS NULL OR v_valid_to IS NULL OR v_valid_to < v_valid_from THEN
      RAISE EXCEPTION 'INVALID_DATE_RANGE: wht_valid_from and wht_valid_to are required with wht_valid_to >= wht_valid_from'
        USING ERRCODE = 'L5400';
    END IF;

    -- Parse System 1000 code ('99' = 0% full exemption, '00' = no cert / max withholding, '01'..'98' = reduced rate)
    v_code := UPPER(COALESCE(NULLIF(v_rec ->> 'system1000_code', ''), NULLIF(v_rec ->> 'cert_status', ''), ''));
    IF v_code IN ('99', 'EXEMPT_99') THEN
      v_status := 'EXEMPT_99';
      v_rate   := COALESCE(NULLIF(v_rec ->> 'withholding_rate_pct', '')::smallint, 0);
      IF v_rate <> 0 THEN
        RAISE EXCEPTION 'INVALID_SYSTEM1000_CODE: code 99 (EXEMPT_99) must have withholding_rate_pct = 0'
          USING ERRCODE = 'L5400';
      END IF;
      v_has_bk := COALESCE((v_rec ->> 'has_valid_bookkeeping_cert')::boolean, true);
    ELSIF v_code IN ('00', 'NO_CERT_00') THEN
      v_status := 'NO_CERT_00';
      v_has_bk := COALESCE((v_rec ->> 'has_valid_bookkeeping_cert')::boolean, false);
      v_rate   := COALESCE(
        NULLIF(v_rec ->> 'withholding_rate_pct', '')::smallint,
        CASE WHEN v_has_bk THEN 20::smallint ELSE 30::smallint END
      );
      IF (v_has_bk AND v_rate < 20) OR (NOT v_has_bk AND v_rate < 25) THEN
        RAISE EXCEPTION 'INVALID_SYSTEM1000_CODE: code 00 (NO_CERT_00) requires statutory max rate (>=25%% without bookkeeping cert, >=20%% with bookkeeping cert)'
          USING ERRCODE = 'L5400';
      END IF;
    ELSIF v_code = 'EXPIRED' THEN
      v_status := 'EXPIRED';
      v_has_bk := COALESCE((v_rec ->> 'has_valid_bookkeeping_cert')::boolean, false);
      v_rate   := COALESCE(
        NULLIF(v_rec ->> 'withholding_rate_pct', '')::smallint,
        CASE WHEN v_has_bk THEN 20::smallint ELSE 30::smallint END
      );
    ELSIF v_code ~ '^[0-9]{1,2}$' AND v_code::integer BETWEEN 1 AND 98 THEN
      v_status := 'REDUCED_RATE';
      v_rate   := v_code::smallint;
      v_has_bk := COALESCE((v_rec ->> 'has_valid_bookkeeping_cert')::boolean, true);
    ELSIF v_code = 'REDUCED_RATE' THEN
      v_status := 'REDUCED_RATE';
      v_rate   := NULLIF(v_rec ->> 'withholding_rate_pct', '')::smallint;
      IF v_rate IS NULL OR v_rate NOT BETWEEN 1 AND 98 THEN
        RAISE EXCEPTION 'INVALID_SYSTEM1000_CODE: REDUCED_RATE requires withholding_rate_pct between 1 and 98'
          USING ERRCODE = 'L5400';
      END IF;
      v_has_bk := COALESCE((v_rec ->> 'has_valid_bookkeeping_cert')::boolean, true);
    ELSE
      RAISE EXCEPTION 'INVALID_SYSTEM1000_CODE: unsupported System 1000 code % (expected 99, 00, 01..98, EXEMPT_99, NO_CERT_00, REDUCED_RATE, EXPIRED)',
        COALESCE(v_code, '<null>') USING ERRCODE = 'L5400';
    END IF;

    v_bk_from   := NULLIF(v_rec ->> 'bookkeeping_valid_from', '')::date;
    v_bk_to     := NULLIF(v_rec ->> 'bookkeeping_valid_to', '')::date;
    v_bk_issued := NULLIF(v_rec ->> 'bookkeeping_issued_at', '')::date;
    v_office    := NULLIF(v_rec ->> 'assessing_office_name_code', '');

    -- Exact-range upsert when an existing unreferenced certificate matches the same period
    SELECT swc.id INTO v_existing_id
      FROM ledger.supplier_withholding_certs swc
     WHERE swc.tenant_id = c.tenant_id
       AND swc.supplier_id = v_sup_id
       AND swc.system1000_section_no = v_section_no
       AND swc.wht_valid_from = v_valid_from
       AND swc.wht_valid_to = v_valid_to
     FOR UPDATE;

    IF v_existing_id IS NOT NULL THEN
      UPDATE ledger.supplier_withholding_certs
         SET cert_status                = v_status,
             withholding_rate_pct       = v_rate,
             wht_issued_at              = COALESCE(v_issued_at, wht_issued_at),
             has_valid_bookkeeping_cert = v_has_bk,
             bookkeeping_valid_from     = v_bk_from,
             bookkeeping_valid_to       = v_bk_to,
             bookkeeping_issued_at      = COALESCE(v_bk_issued, bookkeeping_issued_at),
             assessing_office_name_code = COALESCE(v_office, assessing_office_name_code),
             system1000_file_sha256     = COALESCE(v_file_sha, system1000_file_sha256),
             verified_at                = now()
       WHERE tenant_id = c.tenant_id AND id = v_existing_id
      RETURNING * INTO v_cert;
    ELSE
      INSERT INTO ledger.supplier_withholding_certs (
        tenant_id, supplier_id, system1000_section_no,
        cert_status, withholding_rate_pct,
        wht_valid_from, wht_valid_to, wht_issued_at,
        has_valid_bookkeeping_cert, bookkeeping_valid_from, bookkeeping_valid_to, bookkeeping_issued_at,
        assessing_office_name_code, system1000_file_sha256, verified_at
      )
      VALUES (
        c.tenant_id, v_sup_id, v_section_no,
        v_status, v_rate,
        v_valid_from, v_valid_to, v_issued_at,
        v_has_bk, v_bk_from, v_bk_to, v_bk_issued,
        v_office, v_file_sha, now()
      )
      RETURNING * INTO v_cert;
    END IF;

    PERFORM ledger.append_audit_event(
      c.tenant_id,
      'WHT_CERT_IMPORTED_1000',
      'supplier_withholding_certs',
      v_cert.id,
      c.actor_user_id,
      NULL,
      NULL,
      jsonb_build_object(
        'supplier_id',                v_cert.supplier_id::text,
        'system1000_section_no',      v_cert.system1000_section_no,
        'cert_status',                v_cert.cert_status,
        'withholding_rate_pct',       v_cert.withholding_rate_pct,
        'wht_valid_from',             v_cert.wht_valid_from::text,
        'wht_valid_to',               v_cert.wht_valid_to::text,
        'has_valid_bookkeeping_cert', v_cert.has_valid_bookkeeping_cert
      )
    );

    v_cnt := v_cnt + 1;
    v_out := v_out || jsonb_build_object(
      'id',                         v_cert.id::text,
      'supplier_id',                v_cert.supplier_id::text,
      'system1000_section_no',      v_cert.system1000_section_no,
      'cert_status',                v_cert.cert_status,
      'withholding_rate_pct',       v_cert.withholding_rate_pct,
      'wht_valid_from',             v_cert.wht_valid_from::text,
      'wht_valid_to',               v_cert.wht_valid_to::text,
      'has_valid_bookkeeping_cert', v_cert.has_valid_bookkeeping_cert
    );
  END LOOP;

  RETURN jsonb_build_object(
    'imported_count', v_cnt,
    'certificates',   v_out
  );
END;
$function$;

ALTER FUNCTION ledger.gw_wht_cert_import_1000(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_wht_cert_import_1000(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_wht_cert_import_1000(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 9. Lock monthly Form 102 withholding period (Console-only, irreversible, audited)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_wht_form102_lock(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  s                  ledger.console_sessions;
  v_filing_kind      text := COALESCE(NULLIF(p_payload ->> 'filing_kind', ''), 'SUPPLIER_WHT');
  v_tax_year         smallint := NULLIF(p_payload ->> 'tax_year', '')::smallint;
  v_tax_month        smallint := NULLIF(p_payload ->> 'tax_month', '')::smallint;
  v_approval_tok     uuid := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;
  v_shaam_receipt_id text := NULLIF(p_payload ->> 'shaam_receipt_id', '');
  v_existing_status  text;
  v_filing_id        uuid;
  v_filing           ledger.form102_filings%ROWTYPE;
BEGIN
  -- Console-only: refuses MCP, AGENT keys, and REST API keys with L5403
  s := ledger.l6a_console_ctx();

  IF v_filing_kind NOT IN ('SUPPLIER_WHT', 'PAYROLL') THEN
    RAISE EXCEPTION 'INVALID_FILING_KIND: filing_kind must be SUPPLIER_WHT or PAYROLL' USING ERRCODE = 'L5400';
  END IF;
  IF v_tax_year IS NULL OR v_tax_year NOT BETWEEN 2000 AND 2100 THEN
    RAISE EXCEPTION 'INVALID_TAX_YEAR: tax_year must be between 2000 and 2100' USING ERRCODE = 'L5400';
  END IF;
  IF v_tax_month IS NULL OR v_tax_month NOT BETWEEN 1 AND 12 THEN
    RAISE EXCEPTION 'INVALID_TAX_MONTH: tax_month must be between 1 and 12' USING ERRCODE = 'L5400';
  END IF;

  -- Clean 409 Conflict if already locked before invoking lock_form102_filing()
  SELECT f.status INTO v_existing_status
    FROM ledger.form102_filings f
   WHERE f.tenant_id = s.tenant_id
     AND f.filing_kind = v_filing_kind
     AND f.tax_year = v_tax_year
     AND f.tax_month = v_tax_month;

  IF v_existing_status = 'LOCKED' THEN
    RAISE EXCEPTION 'FORM102_ALREADY_LOCKED: Form 102 (% %-% ) is already permanently LOCKED',
      v_filing_kind, v_tax_year, lpad(v_tax_month::text, 2, '0')
      USING ERRCODE = 'L5409';
  END IF;

  -- Delegates to ledger.lock_form102_filing() which enforces l6_guard_irreversible('LOCK_FORM102_FILING', 'reports.file_form102'),
  -- validates/consumes approval_token_id if provided, snapshots Form 102 totals, and appends FORM102_LOCKED audit event.
  v_filing_id := ledger.lock_form102_filing(
    s.tenant_id,
    v_filing_kind,
    v_tax_year,
    v_tax_month,
    s.user_id,
    v_approval_tok,
    v_shaam_receipt_id
  );

  SELECT * INTO v_filing
    FROM ledger.form102_filings
   WHERE tenant_id = s.tenant_id AND id = v_filing_id;

  RETURN jsonb_build_object(
    'filing_id',               v_filing.id::text,
    'filing_kind',             v_filing.filing_kind,
    'tax_year',                v_filing.tax_year,
    'tax_month',               v_filing.tax_month,
    'status',                  v_filing.status,
    'filed_gross_non_div_nis', v_filing.filed_gross_non_div_nis,
    'filed_tax_non_div_nis',   v_filing.filed_tax_non_div_nis,
    'filed_gross_div_nis',     v_filing.filed_gross_div_nis,
    'filed_tax_div_nis',       v_filing.filed_tax_div_nis,
    'filed_vat_reg6a_nis',     v_filing.filed_vat_reg6a_nis,
    'shaam_receipt_id',        v_filing.shaam_receipt_id,
    'locked_by',               v_filing.locked_by::text,
    'locked_at',               v_filing.locked_at
  );
END;
$function$;

ALTER FUNCTION ledger.gw_wht_form102_lock(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_wht_form102_lock(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_wht_form102_lock(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
