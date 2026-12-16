-- ============================================================================
-- 1043 — WP-15 (bank-statements-and-reconciliation):
--   1. Wire APPROVE_RECON_RULE into approval_action_registry via
--      ledger.resolve_recon_rule_target(uuid, uuid) and update
--      ledger.tg_r3_token_mint_by_approver() so console-minted APPROVE_RECON_RULE
--      tokens flow cleanly while preserving non-self-approval outside solo-owner mode.
--   2. Gateway functions (all SECURITY DEFINER, owned by il_erp_guard,
--      REVOKE ALL FROM PUBLIC, pinned search_path, l6_guard preserved,
--      integer BIGINT agorot ONLY — ZERO floats):
--        - ledger.gw_bank_feed_import(jsonb)
--        - ledger.gw_bank_feed_open_lines(jsonb)
--        - ledger.gw_recon_rule_create(jsonb)
--        - ledger.gw_recon_rule_approve_preview(jsonb)
--        - ledger.gw_recon_rule_approve(jsonb)
--        - ledger.gw_recon_suggestions_generate(jsonb)
--        - ledger.gw_bank_recon_difference_entry(jsonb)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ============================================================================
-- PART 1: APPROVE_RECON_RULE Approval Plumbing
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.resolve_recon_rule_target(
  p_tenant_id uuid,
  p_target_id uuid,
  OUT target_revision bigint,
  OUT created_by uuid
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  SELECT r.revision, r.created_by
    INTO target_revision, created_by
    FROM ledger.recon_rules r
   WHERE r.tenant_id = p_tenant_id
     AND r.id = p_target_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: recon rule %', p_target_id USING ERRCODE = 'P0002';
  END IF;
END;
$$;

ALTER FUNCTION ledger.resolve_recon_rule_target(uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.resolve_recon_rule_target(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.resolve_recon_rule_target(uuid, uuid) TO il_erp_guard;

INSERT INTO ledger.approval_action_registry (
  action_type, resolver, console_only, allowed_approver_roles, registered_in_migration
)
VALUES (
  'APPROVE_RECON_RULE',
  'ledger.resolve_recon_rule_target(uuid,uuid)',
  false,
  ARRAY['OWNER', 'BOOKKEEPER'],
  '1043_wp15_bank_reconciliation.sql'
)
ON CONFLICT (action_type) DO NOTHING;

-- Allow console-minted APPROVE_RECON_RULE tokens via mint_approval_token()
CREATE OR REPLACE FUNCTION ledger.tg_r3_token_mint_by_approver()
RETURNS trigger
LANGUAGE plpgsql
SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  IF NEW.action_type IN (
       'APPROVE_SUPPLIER_BANK_CHANGE',
       'APPROVE_FX_REVAL', 'VOID_FX_REVAL',
       'APPROVE_PAYMENT_RUN', 'APPROVE_MASAV_DEBIT_RUN',
       'MANUAL_BANK_MATCH_OVERRIDE',
       'APPROVE_RECON_RULE'
     ) AND NEW.approved_via_console_session_id IS NOT NULL THEN
    c := ledger.l5_current_context();
    IF current_user <> 'il_erp_guard' OR c.xid IS NULL OR c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION'
       OR c.credential_id IS DISTINCT FROM NEW.approved_via_console_session_id
       OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: % approval can only be minted by its approver''s own console session', NEW.action_type
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW.action_type IN ('APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE','APPROVE_PAYMENT_RUN',
       'DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN','SETTLE_PAYMENT_RUN','APPROVE_FX_REVAL',
       'VOID_FX_REVAL','OVERRIDE_RESTRICTED_ACCOUNT','MANUAL_BANK_MATCH_OVERRIDE',
       'LINK_NON_BUSINESS_BANK_ACCOUNT','DECIDE_FEED_OVERLAP','APPROVE_RECON_RULE','VOID_MASAV_BATCH',
       'REVERSE_WHT_CROSS_YEAR','CREATE_RECON','CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON',
       'POST_TAX_ADVANCE_ACCRUAL','APPROVE_DUPLICATE_SUPPLIER_VAT','SOLO_OWNER_STEPUP','APPROVE_MASAV_DEBIT_RUN')
     AND NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
    RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
      USING ERRCODE = '42501';
  END IF;
  IF NEW.action_type IN ('MANAGE_WEBHOOK','MATCH_AR_PAYMENT','POST_LOAN_DRAWDOWN') THEN
    c := ledger.l5_current_context();
    IF c.xid IS NOT NULL AND c.credential_kind = 'CONSOLE_SESSION' THEN
      IF NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
        RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Layer 5 approval token can only be minted by its approver''s own console session'
          USING ERRCODE = '42501';
      END IF;
    ELSIF NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  IF COALESCE(ledger._approval_action_registered(NEW.action_type), false) THEN
    c := ledger.l5_current_context();
    IF c.xid IS NULL OR c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION' OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a registry-governed approval token can only be minted by its approver''s own console session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

ALTER FUNCTION ledger.tg_r3_token_mint_by_approver() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_r3_token_mint_by_approver() FROM PUBLIC;

-- ============================================================================
-- PART 2: ledger.gw_bank_feed_import(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_bank_feed_import(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                    ledger.request_context;
  v_source_kind        text;
  v_bank_account_id    uuid;
  v_corp_card_id       uuid;
  v_account_key        uuid;
  v_feed_scope         text;
  v_period_from        date;
  v_period_to          date;
  v_open_bal           bigint;
  v_close_bal          bigint;
  v_sha_hex            text;
  v_sha_bytes          bytea;
  v_batch_ccy          text;
  v_existing_batch     ledger.bank_feed_batches%ROWTYPE;
  v_batch_id           uuid;
  v_lines              jsonb;
  v_line               jsonb;
  v_booking_date       date;
  v_value_date         date;
  v_tx_date            date;
  v_billing_date       date;
  v_amt_signed         bigint;
  v_amt_abs            bigint;
  v_dir                text;
  v_ccy                text;
  v_base_agorot        bigint;
  v_ext_id             text;
  v_desc_raw           text;
  v_desc_norm          text;
  v_ref                text;
  v_op_code            text;
  v_counterparty       text;
  v_run_bal            bigint;
  v_inst_no            smallint;
  v_inst_tot           smallint;
  v_dedup_fp           bytea;
  v_tx_id              uuid;
  v_overlap            text;
  v_imported           integer := 0;
  v_skipped            integer := 0;
  v_suspected          integer := 0;
  v_tx_ids             jsonb := '[]'::jsonb;
  v_continuity         text := 'NOT_APPLICABLE';
BEGIN
  PERFORM ledger.l6_guard('bank.feed_review');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  v_source_kind     := NULLIF(upper(btrim(p_payload ->> 'source_kind')), '');
  v_bank_account_id := NULLIF(p_payload ->> 'bank_account_id', '')::uuid;
  v_corp_card_id    := NULLIF(p_payload ->> 'corporate_card_id', '')::uuid;
  v_period_from     := NULLIF(p_payload ->> 'period_from', '')::date;
  v_period_to       := NULLIF(p_payload ->> 'period_to', '')::date;
  v_open_bal        := NULLIF(p_payload ->> 'opening_balance_agorot', '')::bigint;
  v_close_bal       := NULLIF(p_payload ->> 'closing_balance_agorot', '')::bigint;
  v_sha_hex         := NULLIF(lower(btrim(p_payload ->> 'file_sha256_hex')), '');
  v_batch_ccy       := COALESCE(NULLIF(upper(btrim(p_payload ->> 'currency_code')), ''), 'ILS');
  v_lines           := p_payload -> 'lines';

  IF v_source_kind IS NULL OR v_source_kind NOT IN ('BANK_CSV', 'MT940', 'CARD_CSV') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: source_kind must be BANK_CSV, MT940, or CARD_CSV' USING ERRCODE = 'L5422';
  END IF;

  IF v_lines IS NULL OR jsonb_typeof(v_lines) <> 'array' OR jsonb_array_length(v_lines) = 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: lines must be a non-empty array' USING ERRCODE = 'L5422';
  END IF;

  IF v_period_from IS NULL OR v_period_to IS NULL OR v_period_to < v_period_from THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: valid period_from and period_to are required' USING ERRCODE = 'L5422';
  END IF;

  IF v_sha_hex IS NULL OR v_sha_hex !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: file_sha256_hex must be a 64-char hex SHA-256 digest' USING ERRCODE = 'L5422';
  END IF;
  v_sha_bytes := decode(v_sha_hex, 'hex');

  IF v_source_kind IN ('BANK_CSV', 'MT940') THEN
    IF v_bank_account_id IS NULL OR v_corp_card_id IS NOT NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: % requires bank_account_id (and no corporate_card_id)', v_source_kind
        USING ERRCODE = 'L5422';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ledger.bank_accounts b WHERE b.tenant_id = c.tenant_id AND b.id = v_bank_account_id) THEN
      RAISE EXCEPTION 'NOT_FOUND: bank_account %', v_bank_account_id USING ERRCODE = 'P0002';
    END IF;
    v_feed_scope  := 'BANK_CHECKING';
    v_account_key := v_bank_account_id;
  ELSE
    IF v_corp_card_id IS NULL OR v_bank_account_id IS NOT NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: CARD_CSV requires corporate_card_id (and no bank_account_id)'
        USING ERRCODE = 'L5422';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ledger.corporate_cards cc WHERE cc.tenant_id = c.tenant_id AND cc.id = v_corp_card_id) THEN
      RAISE EXCEPTION 'NOT_FOUND: corporate_card %', v_corp_card_id USING ERRCODE = 'P0002';
    END IF;
    v_feed_scope  := 'CORPORATE_CARD';
    v_account_key := v_corp_card_id;
  END IF;

  -- Batch-level idempotency by (tenant_id, file_sha256)
  SELECT * INTO v_existing_batch
    FROM ledger.bank_feed_batches b
   WHERE b.tenant_id = c.tenant_id
     AND b.file_sha256 = v_sha_bytes;

  IF FOUND THEN
    RETURN jsonb_build_object(
      'batch_id', v_existing_batch.id::text,
      'source_kind', v_existing_batch.source_kind,
      'duplicate_batch', true,
      'imported_count', 0,
      'skipped_count', jsonb_array_length(v_lines),
      'suspected_overlap_count', 0,
      'total_batch_rows', v_existing_batch.row_count,
      'balance_continuity_status', v_existing_batch.balance_continuity_status,
      'transaction_ids', '[]'::jsonb
    );
  END IF;

  INSERT INTO ledger.bank_feed_batches (
    tenant_id, source_kind, bank_account_id, corporate_card_id,
    period_from, period_to, opening_balance_minor, closing_balance_minor,
    file_sha256, row_count, imported_by
  )
  VALUES (
    c.tenant_id, v_source_kind, v_bank_account_id, v_corp_card_id,
    v_period_from, v_period_to, v_open_bal, v_close_bal,
    v_sha_bytes, 0, c.actor_user_id
  )
  RETURNING id INTO v_batch_id;

  FOR v_line IN SELECT e FROM jsonb_array_elements(v_lines) AS x(e)
  LOOP
    v_booking_date := NULLIF(v_line ->> 'booking_date', '')::date;
    v_value_date   := COALESCE(NULLIF(v_line ->> 'value_date', '')::date, v_booking_date);
    v_tx_date      := NULLIF(v_line ->> 'tx_date', '')::date;
    v_billing_date := CASE
      WHEN v_feed_scope = 'CORPORATE_CARD'
        THEN COALESCE(NULLIF(v_line ->> 'billing_cycle_date', '')::date, v_value_date, v_booking_date)
      ELSE NULLIF(v_line ->> 'billing_cycle_date', '')::date
    END;
    v_amt_signed   := (v_line ->> 'amount_agorot')::bigint;
    IF v_booking_date IS NULL OR v_value_date IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: each line requires booking_date and value_date' USING ERRCODE = 'L5422';
    END IF;
    IF v_amt_signed IS NULL OR v_amt_signed = 0 THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: each line requires a non-zero integer amount_agorot' USING ERRCODE = 'L5422';
    END IF;

    v_dir         := CASE WHEN v_amt_signed > 0 THEN 'INFLOW' ELSE 'OUTFLOW' END;
    v_amt_abs     := abs(v_amt_signed);
    v_ccy         := COALESCE(NULLIF(upper(btrim(v_line ->> 'currency_code')), ''), v_batch_ccy, 'ILS');
    v_base_agorot := CASE WHEN v_ccy = 'ILS' THEN v_amt_abs ELSE NULL END;
    v_ext_id      := left(NULLIF(btrim(v_line ->> 'external_tx_id'), ''), 120);
    v_desc_raw    := left(COALESCE(NULLIF(btrim(v_line ->> 'description'), ''), 'Bank statement line'), 250);
    v_desc_norm   := left(lower(regexp_replace(btrim(v_desc_raw), '\s+', ' ', 'g')), 250);
    v_ref         := left(COALESCE(btrim(v_line ->> 'reference'), ''), 64);
    v_op_code     := left(NULLIF(btrim(v_line ->> 'bank_op_code'), ''), 20);
    v_counterparty := left(NULLIF(btrim(v_line ->> 'counterparty'), ''), 120);
    v_run_bal     := NULLIF(v_line ->> 'running_balance_agorot', '')::bigint;
    v_inst_no     := NULLIF(v_line ->> 'installment_no', '')::smallint;
    v_inst_tot    := NULLIF(v_line ->> 'installment_total', '')::smallint;

    -- Line-level idempotency by (tenant_id, account_key, provider_tx_id)
    IF v_ext_id IS NOT NULL AND EXISTS (
      SELECT 1
        FROM ledger.bank_feed_transactions t
       WHERE t.tenant_id = c.tenant_id
         AND t.account_key = v_account_key
         AND t.provider_tx_id = v_ext_id
         AND t.tx_status <> 'DROPPED'
    ) THEN
      v_skipped := v_skipped + 1;
      CONTINUE;
    END IF;

    v_dedup_fp := public.digest(
      convert_to(
        v_account_key::text || '|' || v_booking_date::text || '|' || v_dir || '|' || v_amt_abs::text || '|' || v_ref || '|' || v_desc_norm,
        'UTF8'
      ),
      'sha256'
    );

    INSERT INTO ledger.bank_feed_transactions (
      tenant_id, feed_scope, bank_account_id, corporate_card_id, batch_id,
      provider_tx_id, normalized_ref, dedup_fingerprint, tx_status,
      tx_date, booking_date, value_date, billing_cycle_date,
      direction, currency_code, amount_minor, base_agorot,
      running_balance_minor, installment_no, installment_total,
      entry_reference, bank_op_code, counterparty_raw,
      description_raw, description_norm, raw_payload
    )
    VALUES (
      c.tenant_id, v_feed_scope, v_bank_account_id, v_corp_card_id, v_batch_id,
      v_ext_id, v_ref, v_dedup_fp, 'BOOKED',
      v_tx_date, v_booking_date, v_value_date, v_billing_date,
      v_dir, v_ccy, v_amt_abs, v_base_agorot,
      v_run_bal, v_inst_no, v_inst_tot,
      NULLIF(v_ref, ''), v_op_code, v_counterparty,
      v_desc_raw, v_desc_norm,
      jsonb_strip_nulls(jsonb_build_object(
        'source_kind', v_source_kind,
        'card_last4', NULLIF(btrim(v_line ->> 'card_last4'), '')
      ))
    )
    RETURNING id, overlap_status INTO v_tx_id, v_overlap;

    v_imported := v_imported + 1;
    IF v_overlap = 'SUSPECTED_OVERLAP' THEN
      v_suspected := v_suspected + 1;
    END IF;
    v_tx_ids := v_tx_ids || to_jsonb(v_tx_id::text);
  END LOOP;

  UPDATE ledger.bank_feed_batches
     SET row_count = v_imported
   WHERE tenant_id = c.tenant_id
     AND id = v_batch_id;

  IF v_open_bal IS NOT NULL AND v_close_bal IS NOT NULL THEN
    v_continuity := ledger.verify_feed_batch_continuity(c.tenant_id, v_batch_id);
  END IF;

  RETURN jsonb_build_object(
    'batch_id', v_batch_id::text,
    'source_kind', v_source_kind,
    'duplicate_batch', false,
    'imported_count', v_imported,
    'skipped_count', v_skipped,
    'suspected_overlap_count', v_suspected,
    'total_batch_rows', v_imported,
    'balance_continuity_status', v_continuity,
    'transaction_ids', v_tx_ids
  );
END;
$function$;

ALTER FUNCTION ledger.gw_bank_feed_import(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_bank_feed_import(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_bank_feed_import(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- PART 3: ledger.gw_bank_feed_open_lines(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_bank_feed_open_lines(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_bank_account_id uuid;
  v_corp_card_id    uuid;
  v_from_date       date;
  v_to_date         date;
  v_direction       text;
  v_inc_overlap     boolean;
  v_limit           integer;
  v_rows            jsonb;
BEGIN
  PERFORM ledger.l6_guard('treasury.read');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR');

  v_bank_account_id := NULLIF(p_payload ->> 'bank_account_id', '')::uuid;
  v_corp_card_id    := NULLIF(p_payload ->> 'corporate_card_id', '')::uuid;
  v_from_date       := NULLIF(p_payload ->> 'from_date', '')::date;
  v_to_date         := NULLIF(p_payload ->> 'to_date', '')::date;
  v_direction       := NULLIF(upper(btrim(p_payload ->> 'direction')), '');
  v_inc_overlap     := COALESCE((p_payload ->> 'include_suspected_overlap')::boolean, false);
  v_limit           := LEAST(GREATEST(COALESCE((p_payload ->> 'limit')::integer, 200), 1), 1000);

  IF v_direction IS NOT NULL AND v_direction NOT IN ('INFLOW', 'OUTFLOW') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: direction must be INFLOW or OUTFLOW' USING ERRCODE = 'L5422';
  END IF;

  WITH open_tx AS (
    SELECT
      t.id,
      t.batch_id,
      t.feed_scope,
      t.bank_account_id,
      t.corporate_card_id,
      t.booking_date,
      t.value_date,
      t.tx_date,
      t.billing_cycle_date,
      t.direction,
      t.currency_code,
      t.amount_minor,
      t.signed_amount_minor,
      t.description_raw,
      t.entry_reference,
      t.counterparty_raw,
      t.bank_op_code,
      t.provider_tx_id,
      t.triage_status,
      t.overlap_status,
      t.installment_no,
      t.installment_total,
      COALESCE((
        SELECT sum(abs(k.claimed_signed_minor))
          FROM ledger.bank_feed_tx_claims k
         WHERE k.tenant_id = t.tenant_id
           AND k.bank_feed_tx_id = t.id
           AND k.status = 'ACTIVE'
      ), 0)::bigint AS claimed_minor
    FROM ledger.bank_feed_transactions t
   WHERE t.tenant_id = c.tenant_id
     AND t.tx_status = 'BOOKED'
     AND NOT t.quarantined
     AND t.triage_status IN ('OPEN', 'RULE_IDENTIFIED', 'PARTIALLY_RECONCILED')
     AND (v_inc_overlap OR t.overlap_status IN ('UNIQUE_OK', 'CONFIRMED_DISTINCT'))
     AND (v_bank_account_id IS NULL OR t.bank_account_id = v_bank_account_id)
     AND (v_corp_card_id IS NULL OR t.corporate_card_id = v_corp_card_id)
     AND (v_from_date IS NULL OR COALESCE(t.booking_date, t.tx_date) >= v_from_date)
     AND (v_to_date IS NULL OR COALESCE(t.booking_date, t.tx_date) <= v_to_date)
     AND (v_direction IS NULL OR t.direction = v_direction)
  ),
  filtered AS (
    SELECT *
      FROM open_tx
     WHERE amount_minor > claimed_minor
     ORDER BY COALESCE(booking_date, tx_date) ASC, id ASC
     LIMIT v_limit
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'id', f.id::text,
    'batch_id', f.batch_id::text,
    'feed_scope', f.feed_scope,
    'bank_account_id', f.bank_account_id::text,
    'corporate_card_id', f.corporate_card_id::text,
    'booking_date', f.booking_date,
    'value_date', f.value_date,
    'tx_date', f.tx_date,
    'billing_cycle_date', f.billing_cycle_date,
    'direction', f.direction,
    'currency_code', f.currency_code,
    'amount_minor', f.amount_minor,
    'signed_amount_minor', f.signed_amount_minor,
    'claimed_minor', f.claimed_minor,
    'open_amount_minor', (f.amount_minor - f.claimed_minor),
    'open_signed_agorot', CASE WHEN f.direction = 'INFLOW' THEN (f.amount_minor - f.claimed_minor) ELSE -(f.amount_minor - f.claimed_minor) END,
    'description', f.description_raw,
    'reference', f.entry_reference,
    'counterparty', f.counterparty_raw,
    'bank_op_code', f.bank_op_code,
    'external_tx_id', f.provider_tx_id,
    'triage_status', f.triage_status,
    'overlap_status', f.overlap_status,
    'installment_no', f.installment_no,
    'installment_total', f.installment_total
  ) ORDER BY COALESCE(f.booking_date, f.tx_date) ASC, f.id ASC), '[]'::jsonb)
  INTO v_rows
  FROM filtered f;

  RETURN jsonb_build_object(
    'count', jsonb_array_length(v_rows),
    'lines', v_rows
  );
END;
$function$;

ALTER FUNCTION ledger.gw_bank_feed_open_lines(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_bank_feed_open_lines(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_bank_feed_open_lines(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ============================================================================
-- PART 4: ledger.gw_recon_rule_create(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_recon_rule_create(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context;
  v_rule ledger.recon_rules%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('recon.match');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  INSERT INTO ledger.recon_rules (
    tenant_id,
    rule_name,
    priority,
    feed_scope,
    bank_account_id,
    corporate_card_id,
    match_direction,
    match_field,
    match_operator,
    match_pattern,
    min_amount_agorot,
    max_amount_agorot,
    target_action,
    target_gl_account_id,
    target_supplier_id,
    target_customer_id,
    target_cashflow_category_id,
    requires_tax_invoice,
    evidence_ref,
    status,
    created_by
  )
  VALUES (
    c.tenant_id,
    btrim(p_payload ->> 'rule_name'),
    COALESCE((p_payload ->> 'priority')::smallint, 100),
    COALESCE(NULLIF(upper(btrim(p_payload ->> 'feed_scope')), ''), 'BANK_CHECKING'),
    NULLIF(p_payload ->> 'bank_account_id', '')::uuid,
    NULLIF(p_payload ->> 'corporate_card_id', '')::uuid,
    NULLIF(upper(btrim(p_payload ->> 'match_direction')), ''),
    COALESCE(NULLIF(upper(btrim(p_payload ->> 'match_field')), ''), 'DESCRIPTION_NORM'),
    COALESCE(NULLIF(upper(btrim(p_payload ->> 'match_operator')), ''), 'CONTAINS'),
    btrim(p_payload ->> 'match_pattern'),
    NULLIF(p_payload ->> 'min_amount_agorot', '')::bigint,
    NULLIF(p_payload ->> 'max_amount_agorot', '')::bigint,
    upper(btrim(p_payload ->> 'target_action')),
    NULLIF(p_payload ->> 'target_gl_account_id', '')::uuid,
    NULLIF(p_payload ->> 'target_supplier_id', '')::uuid,
    NULLIF(p_payload ->> 'target_customer_id', '')::uuid,
    NULLIF(p_payload ->> 'target_cashflow_category_id', '')::uuid,
    COALESCE((p_payload ->> 'requires_tax_invoice')::boolean, false),
    btrim(p_payload ->> 'evidence_ref'),
    'PENDING_APPROVAL',
    c.actor_user_id
  )
  RETURNING * INTO v_rule;

  RETURN jsonb_build_object(
    'rule_id', v_rule.id::text,
    'rule_name', v_rule.rule_name,
    'status', v_rule.status,
    'feed_scope', v_rule.feed_scope,
    'target_action', v_rule.target_action,
    'priority', v_rule.priority,
    'revision', v_rule.revision,
    'created_by', v_rule.created_by::text
  );
END;
$function$;

ALTER FUNCTION ledger.gw_recon_rule_create(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_recon_rule_create(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_recon_rule_create(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- PART 5: ledger.gw_recon_rule_approve_preview(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_recon_rule_approve_preview(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c         ledger.request_context;
  v_rule_id uuid;
  v_rule    ledger.recon_rules%ROWTYPE;
  v_pl      jsonb;
BEGIN
  PERFORM ledger.l6_guard('recon.approve');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  v_rule_id := NULLIF(p_payload ->> 'rule_id', '')::uuid;
  IF v_rule_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: rule_id is required' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_rule
    FROM ledger.recon_rules r
   WHERE r.tenant_id = c.tenant_id
     AND r.id = v_rule_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: recon rule %', v_rule_id USING ERRCODE = 'P0002';
  END IF;

  IF v_rule.status <> 'PENDING_APPROVAL' THEN
    RAISE EXCEPTION 'R3_RECON_RULE_NOT_PENDING: rule % is %', v_rule_id, v_rule.status USING ERRCODE = 'L5409';
  END IF;

  v_pl := jsonb_build_object(
    'action_type', 'APPROVE_RECON_RULE',
    'rule_id', v_rule.id::text,
    'rule_name', v_rule.rule_name,
    'priority', v_rule.priority,
    'feed_scope', v_rule.feed_scope,
    'bank_account_id', v_rule.bank_account_id::text,
    'corporate_card_id', v_rule.corporate_card_id::text,
    'match_direction', v_rule.match_direction,
    'match_field', v_rule.match_field,
    'match_operator', v_rule.match_operator,
    'match_pattern', v_rule.match_pattern,
    'min_amount_agorot', v_rule.min_amount_agorot,
    'max_amount_agorot', v_rule.max_amount_agorot,
    'target_action', v_rule.target_action,
    'target_gl_account_id', v_rule.target_gl_account_id::text,
    'target_supplier_id', v_rule.target_supplier_id::text,
    'target_customer_id', v_rule.target_customer_id::text,
    'requires_tax_invoice', v_rule.requires_tax_invoice,
    'evidence_ref', v_rule.evidence_ref,
    'created_by', v_rule.created_by::text,
    'revision', v_rule.revision
  );

  RETURN ledger.approval_preview_open('APPROVE_RECON_RULE', v_rule.id, v_pl);
END;
$function$;

ALTER FUNCTION ledger.gw_recon_rule_approve_preview(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_recon_rule_approve_preview(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_recon_rule_approve_preview(jsonb) TO il_erp_preview, il_erp_tier3_post;

-- ============================================================================
-- PART 6: ledger.gw_recon_rule_approve(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_recon_rule_approve(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_rule_id  uuid;
  v_token_id uuid;
  v_rule     ledger.recon_rules%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('recon.approve');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  v_rule_id  := NULLIF(p_payload ->> 'rule_id', '')::uuid;
  v_token_id := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;

  IF v_rule_id IS NULL OR v_token_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: rule_id and approval_token_id are required' USING ERRCODE = 'L5422';
  END IF;

  -- Delegates to Ring 3 approve_recon_rule (enforces l6_guard_irreversible, non-self-approval outside solo-owner mode,
  -- and single-use APPROVE_RECON_RULE token consumption).
  BEGIN
    PERFORM ledger.approve_recon_rule(c.tenant_id, v_rule_id, v_token_id);
  EXCEPTION
    WHEN SQLSTATE '42501' THEN
      IF SQLERRM LIKE 'R3_SELF_APPROVAL%' OR SQLERRM LIKE 'R3_TOKEN_%' OR SQLERRM LIKE 'R3_SOLO_STEPUP_%' THEN
        RAISE EXCEPTION '%', SQLERRM USING ERRCODE = 'L5403';
      END IF;
      RAISE;
    WHEN SQLSTATE '55000' THEN
      RAISE EXCEPTION '%', SQLERRM USING ERRCODE = 'L5409';
  END;

  SELECT * INTO v_rule
    FROM ledger.recon_rules r
   WHERE r.tenant_id = c.tenant_id
     AND r.id = v_rule_id;

  RETURN jsonb_build_object(
    'rule_id', v_rule.id::text,
    'rule_name', v_rule.rule_name,
    'status', v_rule.status,
    'approved_by', v_rule.approved_by::text,
    'approval_token_id', v_rule.approval_token_id::text,
    'approved_at', v_rule.approved_at,
    'revision', v_rule.revision
  );
END;
$function$;

ALTER FUNCTION ledger.gw_recon_rule_approve(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_recon_rule_approve(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_recon_rule_approve(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- PART 7: ledger.gw_recon_suggestions_generate(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_recon_suggestions_generate(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_bank_account_id uuid;
  v_bank_gl_id      uuid;
  v_from_date       date;
  v_to_date         date;
  v_created         integer;
  v_suggestions     jsonb;
  v_gl_candidates   jsonb;
BEGIN
  PERFORM ledger.l6_guard('recon.match');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  v_bank_account_id := NULLIF(p_payload ->> 'bank_account_id', '')::uuid;
  v_from_date       := NULLIF(p_payload ->> 'from_date', '')::date;
  v_to_date         := NULLIF(p_payload ->> 'to_date', '')::date;

  IF v_bank_account_id IS NULL OR v_from_date IS NULL OR v_to_date IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: bank_account_id, from_date, and to_date are required' USING ERRCODE = 'L5422';
  END IF;

  SELECT b.gl_account_id INTO v_bank_gl_id
    FROM ledger.bank_accounts b
   WHERE b.tenant_id = c.tenant_id
     AND b.id = v_bank_account_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: bank_account %', v_bank_account_id USING ERRCODE = 'P0002';
  END IF;

  v_created := ledger.generate_recon_suggestions(c.tenant_id, v_bank_account_id, v_from_date, v_to_date);

  -- Ranked persisted suggestions (payment run & active bank-fee rules)
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'suggestion_id', s.id::text,
    'feed_tx_id', s.feed_tx_id::text,
    'suggestion_kind', s.suggestion_kind,
    'suggested_target_id', s.suggested_target_id::text,
    'suggested_rule_id', s.suggested_rule_id::text,
    'suggested_gl_account_id', s.suggested_gl_account_id::text,
    'confidence_bps', s.confidence_bps,
    'status', s.status,
    'rationale', s.rationale_jsonb,
    'booking_date', t.booking_date,
    'direction', t.direction,
    'amount_minor', t.amount_minor,
    'signed_amount_minor', t.signed_amount_minor,
    'description', t.description_raw
  ) ORDER BY s.confidence_bps DESC, t.booking_date ASC, s.id ASC), '[]'::jsonb)
  INTO v_suggestions
  FROM ledger.recon_suggestions s
  JOIN ledger.bank_feed_transactions t
    ON t.tenant_id = s.tenant_id AND t.id = s.feed_tx_id
 WHERE s.tenant_id = c.tenant_id
   AND s.status = 'PENDING'
   AND t.bank_account_id = v_bank_account_id
   AND COALESCE(t.booking_date, t.tx_date) BETWEEN v_from_date AND v_to_date;

  -- Ranked GL-line match candidates for open feed lines (exact amount, same direction, within +/-7 days)
  WITH open_feed AS (
    SELECT t.id AS feed_tx_id, COALESCE(t.booking_date, t.tx_date) AS tx_dt,
           t.direction, t.amount_minor, t.signed_amount_minor, t.description_raw, t.entry_reference
      FROM ledger.bank_feed_transactions t
     WHERE t.tenant_id = c.tenant_id
       AND t.bank_account_id = v_bank_account_id
       AND t.tx_status = 'BOOKED'
       AND NOT t.quarantined
       AND t.overlap_status IN ('UNIQUE_OK', 'CONFIRMED_DISTINCT')
       AND t.triage_status IN ('OPEN', 'RULE_IDENTIFIED')
       AND COALESCE(t.booking_date, t.tx_date) BETWEEN v_from_date AND v_to_date
       AND NOT EXISTS (
         SELECT 1 FROM ledger.bank_feed_tx_claims k
          WHERE k.tenant_id = c.tenant_id AND k.bank_feed_tx_id = t.id AND k.status = 'ACTIVE'
       )
  ),
  gl_matches AS (
    SELECT
      f.feed_tx_id,
      jl.id AS journal_line_id,
      je.id AS journal_entry_id,
      je.posting_date,
      jl.side,
      jl.base_amount_agorot,
      je.description AS je_description,
      je.ref_1,
      abs(f.tx_dt - je.posting_date) AS day_diff,
      (9000 - LEAST(abs(f.tx_dt - je.posting_date), 7) * 200)::integer AS confidence_bps
    FROM open_feed f
    JOIN ledger.journal_lines jl
      ON jl.tenant_id = c.tenant_id
     AND jl.account_id = v_bank_gl_id
     AND jl.base_amount_agorot = f.amount_minor
     AND ((f.direction = 'INFLOW' AND jl.side = 'DEBIT') OR (f.direction = 'OUTFLOW' AND jl.side = 'CREDIT'))
    JOIN ledger.journal_entries je
      ON je.tenant_id = jl.tenant_id
     AND je.id = jl.journal_entry_id
     AND je.status = 'POSTED'
     AND je.posting_date BETWEEN f.tx_dt - 7 AND f.tx_dt + 7
    WHERE NOT EXISTS (
      SELECT 1
        FROM ledger.reconciliation_lines rl
        JOIN ledger.reconciliations r
          ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
       WHERE rl.tenant_id = c.tenant_id
         AND rl.journal_line_id = jl.id
         AND r.status = 'ACTIVE'
         AND r.recon_scope <> 'INTERNAL'
    )
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
    'feed_tx_id', m.feed_tx_id::text,
    'journal_line_id', m.journal_line_id::text,
    'journal_entry_id', m.journal_entry_id::text,
    'posting_date', m.posting_date,
    'side', m.side,
    'amount_agorot', m.base_amount_agorot,
    'day_diff', m.day_diff,
    'confidence_bps', m.confidence_bps,
    'je_description', m.je_description,
    'ref_1', m.ref_1
  ) ORDER BY m.confidence_bps DESC, m.day_diff ASC, m.journal_line_id ASC), '[]'::jsonb)
  INTO v_gl_candidates
  FROM gl_matches m;

  RETURN jsonb_build_object(
    'bank_account_id', v_bank_account_id::text,
    'from_date', v_from_date,
    'to_date', v_to_date,
    'newly_generated_count', v_created,
    'suggestions', v_suggestions,
    'gl_candidates', v_gl_candidates
  );
END;
$function$;

ALTER FUNCTION ledger.gw_recon_suggestions_generate(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_recon_suggestions_generate(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_recon_suggestions_generate(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- PART 8: ledger.gw_bank_recon_difference_entry(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_bank_recon_difference_entry(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                  ledger.request_context;
  v_bank_account_id  uuid;
  v_bank_gl_id       uuid;
  v_resolved_gl_id   uuid;
  v_contra_gl_id     uuid;
  v_amount_agorot    bigint;
  v_abs_agorot       bigint;
  v_posting_date     date;
  v_entry_kind       text;
  v_desc             text;
  v_ext_ref          text;
  v_feed_tx_id       uuid;
  v_tx               ledger.bank_feed_transactions%ROWTYPE;
  v_je_lines         jsonb;
  v_je_id            uuid;
  v_claim_kind       text;
  v_claim_id         uuid;
BEGIN
  PERFORM ledger.l6_guard('recon.match');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  v_bank_account_id := NULLIF(p_payload ->> 'bank_account_id', '')::uuid;
  v_bank_gl_id      := NULLIF(p_payload ->> 'bank_account_gl_id', '')::uuid;
  v_contra_gl_id    := NULLIF(p_payload ->> 'contra_account_id', '')::uuid;
  v_amount_agorot   := (p_payload ->> 'amount_agorot')::bigint;
  v_posting_date    := NULLIF(p_payload ->> 'posting_date', '')::date;
  v_entry_kind      := COALESCE(NULLIF(upper(btrim(p_payload ->> 'entry_kind')), ''), 'BANK_FEE');
  v_desc            := left(NULLIF(btrim(p_payload ->> 'description'), ''), 50);
  v_ext_ref         := left(NULLIF(btrim(p_payload ->> 'external_ref'), ''), 64);
  v_feed_tx_id      := NULLIF(p_payload ->> 'bank_feed_tx_id', '')::uuid;

  IF v_entry_kind NOT IN ('BANK_FEE', 'BANK_INTEREST', 'ROUNDING_DIFFERENCE') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: entry_kind must be BANK_FEE, BANK_INTEREST, or ROUNDING_DIFFERENCE'
      USING ERRCODE = 'L5422';
  END IF;

  IF v_contra_gl_id IS NULL OR v_posting_date IS NULL OR v_desc IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: contra_account_id, posting_date, and description are required'
      USING ERRCODE = 'L5422';
  END IF;

  IF v_amount_agorot IS NULL OR v_amount_agorot = 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: amount_agorot must be a non-zero integer' USING ERRCODE = 'L5422';
  END IF;

  IF v_bank_account_id IS NOT NULL THEN
    SELECT b.gl_account_id INTO v_resolved_gl_id
      FROM ledger.bank_accounts b
     WHERE b.tenant_id = c.tenant_id AND b.id = v_bank_account_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: bank_account %', v_bank_account_id USING ERRCODE = 'P0002';
    END IF;
    IF v_bank_gl_id IS NOT NULL AND v_bank_gl_id <> v_resolved_gl_id THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: bank_account_gl_id does not match bank_account.gl_account_id'
        USING ERRCODE = 'L5422';
    END IF;
    v_bank_gl_id := v_resolved_gl_id;
  END IF;

  IF v_bank_gl_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: bank_account_gl_id or bank_account_id is required' USING ERRCODE = 'L5422';
  END IF;

  IF v_bank_gl_id = v_contra_gl_id THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: bank_account_gl_id and contra_account_id must differ' USING ERRCODE = 'L5422';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM ledger.gl_accounts g WHERE g.tenant_id = c.tenant_id AND g.id = v_bank_gl_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: bank_account_gl_id %', v_bank_gl_id USING ERRCODE = 'P0002';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.gl_accounts g WHERE g.tenant_id = c.tenant_id AND g.id = v_contra_gl_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: contra_account_id %', v_contra_gl_id USING ERRCODE = 'P0002';
  END IF;

  IF v_feed_tx_id IS NOT NULL THEN
    SELECT * INTO v_tx
      FROM ledger.bank_feed_transactions t
     WHERE t.tenant_id = c.tenant_id
       AND t.id = v_feed_tx_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: bank_feed_tx %', v_feed_tx_id USING ERRCODE = 'P0002';
    END IF;
    IF v_tx.tx_status <> 'BOOKED' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: bank_feed_tx % is not BOOKED', v_feed_tx_id USING ERRCODE = 'L5409';
    END IF;
    IF (v_amount_agorot < 0 AND v_tx.direction <> 'OUTFLOW')
       OR (v_amount_agorot > 0 AND v_tx.direction <> 'INFLOW') THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: amount_agorot sign does not match bank_feed_tx direction (%)' , v_tx.direction
        USING ERRCODE = 'L5422';
    END IF;
  END IF;

  v_abs_agorot := abs(v_amount_agorot);

  -- Outflow (< 0, e.g. bank fee): DR contra_account_id / CR bank_account_gl_id
  -- Inflow  (> 0, e.g. interest): DR bank_account_gl_id / CR contra_account_id
  IF v_amount_agorot < 0 THEN
    v_je_lines := jsonb_build_array(
      jsonb_build_object('account_id', v_contra_gl_id, 'side', 'DEBIT',  'amount', v_abs_agorot, 'memo', v_desc),
      jsonb_build_object('account_id', v_bank_gl_id,   'side', 'CREDIT', 'amount', v_abs_agorot, 'memo', v_desc)
    );
  ELSE
    v_je_lines := jsonb_build_array(
      jsonb_build_object('account_id', v_bank_gl_id,   'side', 'DEBIT',  'amount', v_abs_agorot, 'memo', v_desc),
      jsonb_build_object('account_id', v_contra_gl_id, 'side', 'CREDIT', 'amount', v_abs_agorot, 'memo', v_desc)
    );
  END IF;

  IF v_ext_ref IS NULL THEN
    v_ext_ref := CASE
      WHEN v_feed_tx_id IS NOT NULL THEN 'DIFF:' || v_feed_tx_id::text
      ELSE 'DIFF:' || ledger.gen_uuid_v7()::text
    END;
  END IF;

  v_je_id := ledger._r3_post_je(
    c.tenant_id,
    c.actor_user_id,
    'BANK_FEE_INTEREST',
    v_posting_date,
    v_desc,
    'TREASURY:' || v_entry_kind,
    v_ext_ref,
    v_je_lines,
    NULL
  );

  IF v_feed_tx_id IS NOT NULL THEN
    v_claim_kind := CASE WHEN v_entry_kind = 'BANK_FEE' THEN 'BANK_FEE' ELSE 'MANUAL_GL' END;
    INSERT INTO ledger.bank_feed_tx_claims (
      tenant_id, bank_feed_tx_id, claim_kind, journal_entry_id,
      claimed_signed_minor, claimed_signed_base_agorot
    )
    VALUES (
      c.tenant_id, v_feed_tx_id, v_claim_kind, v_je_id,
      v_amount_agorot, v_amount_agorot
    )
    ON CONFLICT DO NOTHING
    RETURNING id INTO v_claim_id;
  END IF;

  RETURN jsonb_build_object(
    'journal_entry_id', v_je_id::text,
    'bank_account_gl_id', v_bank_gl_id::text,
    'contra_account_id', v_contra_gl_id::text,
    'amount_agorot', v_amount_agorot,
    'posting_date', v_posting_date,
    'entry_kind', v_entry_kind,
    'bank_feed_tx_id', v_feed_tx_id::text,
    'claim_id', v_claim_id::text
  );
END;
$function$;

ALTER FUNCTION ledger.gw_bank_recon_difference_entry(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_bank_recon_difference_entry(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_bank_recon_difference_entry(jsonb) TO il_erp_tier3_post;
