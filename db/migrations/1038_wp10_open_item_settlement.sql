-- ============================================================================
-- 1038 — WP-10: Open-Item Settlement, Internal Reconciliation, AR Settlement
--        over Opening Balances (with On-Account Remainder) & AP Payment Run
--        Allocation over Opening Journal Lines
--
-- Schema extensions:
--   * ledger.payment_run_item_allocations: nullable opening_journal_line_id
--     UUID + allocation_target_kind 'OPENING_JE' + open-balance guard in
--     tg_r3_allocation_open_balance() + hash inclusion in _r3_run_payload_sha256().
--
-- Exposes 5 SECURITY DEFINER gateway functions owned by `il_erp_guard`:
--   1. ledger.gw_open_items_list(p_filter jsonb)
--   2. ledger.gw_reconciliation_create(p_payload jsonb)
--   3. ledger.gw_reconciliation_cancel(p_payload jsonb)
--   4. ledger.gw_ar_settle_open_items(p_payload jsonb)
--   5. ledger.gw_payment_run_allocate_opening_je(p_payload jsonb)
--
-- Invariants:
--   * Zero floats: all monetary amounts are integer BIGINT agorot.
--   * Tenant & actor isolation strictly from ledger.l5_ctx() after l6_guard().
--   * REVOKE ALL FROM PUBLIC on every function; explicit role grants only.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- 0. Schema extension: AP payment run allocation over OPENING_BALANCE JE lines
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.payment_run_item_allocations
  ADD COLUMN IF NOT EXISTS opening_journal_line_id UUID;

DO $$
DECLARE
  v_con text;
BEGIN
  -- Drop existing allocation_target_kind CHECK constraint(s)
  FOR v_con IN
    SELECT conname
      FROM pg_constraint
     WHERE conrelid = 'ledger.payment_run_item_allocations'::regclass
       AND contype = 'c'
       AND conname <> 'ck_pria_target'
       AND pg_get_constraintdef(oid) LIKE '%allocation_target_kind%'
  LOOP
    EXECUTE format('ALTER TABLE ledger.payment_run_item_allocations DROP CONSTRAINT %I', v_con);
  END LOOP;
END;
$$;

ALTER TABLE ledger.payment_run_item_allocations
  DROP CONSTRAINT IF EXISTS ck_pria_target_kind,
  ADD CONSTRAINT ck_pria_target_kind
    CHECK (allocation_target_kind IN ('SUPPLIER_DOC_700','IMPORT_VAT_DECL','PO_PREPAYMENT','OPENING_JE'));

ALTER TABLE ledger.payment_run_item_allocations
  DROP CONSTRAINT IF EXISTS ck_pria_target,
  ADD CONSTRAINT ck_pria_target CHECK (
       (allocation_target_kind = 'SUPPLIER_DOC_700' AND doc_type = '700' AND supplier_document_id IS NOT NULL AND customs_declaration_id IS NULL AND opening_journal_line_id IS NULL)
    OR (allocation_target_kind = 'IMPORT_VAT_DECL'  AND doc_type IS NULL AND supplier_document_id IS NULL     AND customs_declaration_id IS NOT NULL AND opening_journal_line_id IS NULL)
    OR (allocation_target_kind = 'PO_PREPAYMENT'    AND doc_type = '500' AND supplier_document_id IS NOT NULL AND customs_declaration_id IS NULL AND opening_journal_line_id IS NULL)
    OR (allocation_target_kind = 'OPENING_JE'       AND doc_type IS NULL AND supplier_document_id IS NULL     AND customs_declaration_id IS NULL AND opening_journal_line_id IS NOT NULL)
  );

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.payment_run_item_allocations'::regclass
       AND conname = 'fk_pria_opening_jl'
  ) THEN
    ALTER TABLE ledger.payment_run_item_allocations
      ADD CONSTRAINT fk_pria_opening_jl
      FOREIGN KEY (tenant_id, opening_journal_line_id)
      REFERENCES ledger.journal_lines(tenant_id, id) ON DELETE RESTRICT;
  END IF;
END;
$$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_pria_opening_jl
  ON ledger.payment_run_item_allocations (tenant_id, payment_run_item_id, opening_journal_line_id)
  WHERE opening_journal_line_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_pria_opening_jl
  ON ledger.payment_run_item_allocations (tenant_id, opening_journal_line_id)
  WHERE opening_journal_line_id IS NOT NULL;

-- Update open-balance trigger to validate both SUPPLIER_DOC_700 and OPENING_JE
CREATE OR REPLACE FUNCTION ledger.tg_r3_allocation_open_balance()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_doc         RECORD;
  v_jl          RECORD;
  v_item_sup    UUID;
  v_item_ccy    CHAR(3);
  v_sup_ap_acct UUID;
  v_expect      BIGINT;
  v_pending     BIGINT;
  v_recon_alloc BIGINT;
  v_open        BIGINT;
BEGIN
  IF NEW.allocation_target_kind = 'SUPPLIER_DOC_700' THEN
    SELECT supplier_id, fx_currency_code INTO v_item_sup, v_item_ccy
      FROM ledger.payment_run_items
     WHERE tenant_id = NEW.tenant_id AND id = NEW.payment_run_item_id;

    SELECT id, status, supplier_id, total_inc_vat_agorot, currency_code, fx_total_minor INTO v_doc
      FROM ledger.documents
     WHERE tenant_id = NEW.tenant_id AND id = NEW.supplier_document_id
     FOR UPDATE;

    IF v_doc.status IS DISTINCT FROM 'FINALIZED' THEN
      RAISE EXCEPTION 'R3_ALLOCATION_DOC_NOT_FINAL: only a FINALIZED 700 can be paid' USING ERRCODE = '23514';
    END IF;
    IF v_doc.supplier_id IS DISTINCT FROM v_item_sup OR NEW.supplier_id IS DISTINCT FROM v_item_sup THEN
      RAISE EXCEPTION 'R3_ALLOCATION_SUPPLIER_MISMATCH: the 700 belongs to another supplier' USING ERRCODE = '23514';
    END IF;

    IF v_doc.currency_code <> 'ILS' OR v_item_ccy IS NOT NULL OR NEW.allocated_fx_minor IS NOT NULL THEN
      IF v_doc.currency_code = 'ILS' OR v_item_ccy IS DISTINCT FROM v_doc.currency_code OR NEW.allocated_fx_minor IS NULL THEN
        RAISE EXCEPTION 'R3_ALLOCATION_FX_MISMATCH: 700 is %, item pays %', v_doc.currency_code, COALESCE(v_item_ccy, 'ILS')
          USING ERRCODE = '23514';
      END IF;
      v_expect := ledger.round_half_up_div(v_doc.total_inc_vat_agorot::numeric * NEW.allocated_fx_minor, v_doc.fx_total_minor);
      IF abs(NEW.allocated_gross_agorot - v_expect) > 1 THEN
        RAISE EXCEPTION 'R3_ALLOCATION_FX_BASE_MISMATCH: % minor of the 700 is % agorot at its booked rate, not %',
          NEW.allocated_fx_minor, v_expect, NEW.allocated_gross_agorot USING ERRCODE = '23514';
      END IF;
    END IF;

    v_open := ledger._r3_doc_ap_open(NEW.tenant_id, NEW.supplier_document_id);
    SELECT COALESCE(sum(a.allocated_gross_agorot), 0) INTO v_pending
      FROM ledger.payment_run_item_allocations a
      JOIN ledger.payment_run_items i ON i.tenant_id = a.tenant_id AND i.id = a.payment_run_item_id
      JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
     WHERE a.tenant_id = NEW.tenant_id AND a.supplier_document_id = NEW.supplier_document_id AND a.id <> NEW.id
       AND r.status IN ('DRAFT','PENDING_APPROVAL','APPROVED') AND i.item_status = 'INCLUDED';

    IF v_pending + NEW.allocated_gross_agorot > v_open THEN
      RAISE EXCEPTION 'R3_ALLOCATION_EXCEEDS_OPEN_BALANCE: 700 % AP open %, in unposted runs %, requested %',
        NEW.supplier_document_id, v_open, v_pending, NEW.allocated_gross_agorot USING ERRCODE = '23514';
    END IF;
    RETURN NEW;

  ELSIF NEW.allocation_target_kind = 'OPENING_JE' THEN
    SELECT i.supplier_id, i.fx_currency_code, s.gl_account_id
      INTO v_item_sup, v_item_ccy, v_sup_ap_acct
      FROM ledger.payment_run_items i
      JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
     WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.payment_run_item_id;

    IF NEW.supplier_id IS DISTINCT FROM v_item_sup THEN
      RAISE EXCEPTION 'R3_ALLOCATION_SUPPLIER_MISMATCH: allocation supplier does not match payment run item'
        USING ERRCODE = '23514';
    END IF;

    -- Lock target journal line FOR UPDATE to serialize concurrent allocations
    SELECT jl.id, jl.account_id, jl.side, jl.base_amount_agorot,
           jl.fx_currency_code, jl.fx_amount_minor,
           je.status AS je_status, je.entry_mode
      INTO v_jl
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = NEW.tenant_id AND jl.id = NEW.opening_journal_line_id
     FOR UPDATE OF jl;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'R3_ALLOCATION_OPENING_JE_NOT_FOUND: opening journal line % not found', NEW.opening_journal_line_id
        USING ERRCODE = 'P0002';
    END IF;
    IF v_jl.je_status IS DISTINCT FROM 'POSTED' OR v_jl.entry_mode IS DISTINCT FROM 'OPENING_BALANCE' THEN
      RAISE EXCEPTION 'R3_ALLOCATION_NOT_OPENING_JE: journal line % is not a POSTED OPENING_BALANCE line', NEW.opening_journal_line_id
        USING ERRCODE = '23514';
    END IF;
    IF v_jl.account_id IS DISTINCT FROM v_sup_ap_acct THEN
      RAISE EXCEPTION 'R3_ALLOCATION_SUPPLIER_MISMATCH: opening journal line % does not belong to supplier AP account', NEW.opening_journal_line_id
        USING ERRCODE = '23514';
    END IF;
    IF v_jl.side IS DISTINCT FROM 'CREDIT' THEN
      RAISE EXCEPTION 'R3_ALLOCATION_NOT_AP_CREDIT: opening journal line % must be a CREDIT payable line', NEW.opening_journal_line_id
        USING ERRCODE = '23514';
    END IF;

    -- Open payable balance on CREDIT line = base_amount_agorot + sum(active INTERNAL recon allocations, which are <= 0)
    SELECT COALESCE(sum(rl.allocated_signed_agorot), 0)::bigint INTO v_recon_alloc
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
     WHERE rl.tenant_id = NEW.tenant_id
       AND rl.journal_line_id = NEW.opening_journal_line_id
       AND r.status = 'ACTIVE'
       AND r.recon_layer = 'INTERNAL';

    v_open := v_jl.base_amount_agorot + v_recon_alloc;

    SELECT COALESCE(sum(a.allocated_gross_agorot), 0)::bigint INTO v_pending
      FROM ledger.payment_run_item_allocations a
      JOIN ledger.payment_run_items i ON i.tenant_id = a.tenant_id AND i.id = a.payment_run_item_id
      JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
     WHERE a.tenant_id = NEW.tenant_id
       AND a.opening_journal_line_id = NEW.opening_journal_line_id
       AND a.id <> NEW.id
       AND r.status IN ('DRAFT','PENDING_APPROVAL','APPROVED')
       AND i.item_status = 'INCLUDED';

    IF v_pending + NEW.allocated_gross_agorot > v_open THEN
      RAISE EXCEPTION 'R3_ALLOCATION_EXCEEDS_OPEN_BALANCE: opening JE line % AP open %, in unposted runs %, requested %',
        NEW.opening_journal_line_id, v_open, v_pending, NEW.allocated_gross_agorot USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;

  RETURN NEW;
END;
$$;

ALTER FUNCTION ledger.tg_r3_allocation_open_balance() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_r3_allocation_open_balance() FROM PUBLIC;

-- Include opening_journal_line_id in payment run payload hash
CREATE OR REPLACE FUNCTION ledger._r3_run_payload_sha256(p_tenant_id UUID, p_run_id UUID, p_live_bank BOOLEAN)
RETURNS BYTEA
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  RETURN (SELECT digest(convert_to(COALESCE(string_agg(concat_ws('|',
           i.id, i.supplier_id, i.gross_agorot, i.wht_agorot, i.net_payable_agorot, i.wht_rate_pct_applied,
           CASE WHEN p_live_bank THEN s.bank_code    ELSE i.snapshot_bank_code    END,
           CASE WHEN p_live_bank THEN s.bank_branch  ELSE i.snapshot_bank_branch  END,
           CASE WHEN p_live_bank THEN s.bank_account ELSE i.snapshot_bank_account END,
           CASE WHEN p_live_bank THEN s.iban         ELSE i.snapshot_iban         END,
           (SELECT string_agg(
                     COALESCE(a.supplier_document_id, a.opening_journal_line_id, a.customs_declaration_id)::text
                     || ':' || a.allocated_gross_agorot,
                     ',' ORDER BY a.id)
              FROM ledger.payment_run_item_allocations a
             WHERE a.tenant_id = i.tenant_id AND a.payment_run_item_id = i.id)),
           E'\n' ORDER BY i.item_seq), ''), 'UTF8'), 'sha256')
    FROM ledger.payment_run_items i
    JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
   WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id);
END;
$$;

ALTER FUNCTION ledger._r3_run_payload_sha256(UUID, UUID, BOOLEAN) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._r3_run_payload_sha256(UUID, UUID, BOOLEAN) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._r3_run_payload_sha256(UUID, UUID, BOOLEAN) TO il_erp_guard;

-- ----------------------------------------------------------------------------
-- 1. ledger.gw_open_items_list(p_filter jsonb)
--    Lists open items from ledger.v_open_items (covering both finalized
--    documents AND OPENING_BALANCE journal lines from cutover).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_open_items_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                ledger.request_context;
  v_filter         jsonb   := COALESCE(p_filter, '{}'::jsonb);
  v_account_id     uuid    := NULLIF(v_filter ->> 'account_id', '')::uuid;
  v_customer_id    uuid    := NULLIF(v_filter ->> 'customer_id', '')::uuid;
  v_supplier_id    uuid    := NULLIF(v_filter ->> 'supplier_id', '')::uuid;
  v_party_id       uuid    := NULLIF(v_filter ->> 'party_id', '')::uuid;
  v_entry_mode     text    := NULLIF(v_filter ->> 'entry_mode', '');
  v_as_of_date     date    := NULLIF(v_filter ->> 'as_of_date', '')::date;
  v_only_open      boolean := COALESCE((v_filter ->> 'only_open')::boolean, true);
  v_limit          integer := LEAST(GREATEST(COALESCE(NULLIF(v_filter ->> 'limit', '')::integer, 200), 1), 1000);
  v_resolved_acct  uuid;
  v_items          jsonb;
  v_count          integer;
  v_total_open     bigint;
BEGIN
  PERFORM ledger.l6_guard('ledger.read', p_counterparty_id => COALESCE(v_customer_id, v_supplier_id, v_party_id));
  c := ledger.l5_ctx();

  -- Resolve optional customer_id / supplier_id / party_id to GL subledger account
  IF v_customer_id IS NOT NULL THEN
    SELECT gl_account_id INTO v_resolved_acct
      FROM ledger.customers
     WHERE tenant_id = c.tenant_id AND id = v_customer_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
    END IF;
    IF v_account_id IS NOT NULL AND v_account_id <> v_resolved_acct THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: account_id does not match customer gl_account_id' USING ERRCODE = 'L5400';
    END IF;
    v_account_id := v_resolved_acct;
  ELSIF v_supplier_id IS NOT NULL THEN
    SELECT gl_account_id INTO v_resolved_acct
      FROM ledger.suppliers
     WHERE tenant_id = c.tenant_id AND id = v_supplier_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: supplier %', v_supplier_id USING ERRCODE = 'P0002';
    END IF;
    IF v_account_id IS NOT NULL AND v_account_id <> v_resolved_acct THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: account_id does not match supplier gl_account_id' USING ERRCODE = 'L5400';
    END IF;
    v_account_id := v_resolved_acct;
  ELSIF v_party_id IS NOT NULL THEN
    SELECT gl_account_id INTO v_resolved_acct
      FROM ledger.customers
     WHERE tenant_id = c.tenant_id AND id = v_party_id;
    IF NOT FOUND THEN
      SELECT gl_account_id INTO v_resolved_acct
        FROM ledger.suppliers
       WHERE tenant_id = c.tenant_id AND id = v_party_id;
    END IF;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: party %', v_party_id USING ERRCODE = 'P0002';
    END IF;
    IF v_account_id IS NOT NULL AND v_account_id <> v_resolved_acct THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: account_id does not match party gl_account_id' USING ERRCODE = 'L5400';
    END IF;
    v_account_id := v_resolved_acct;
  END IF;

  IF v_as_of_date IS NULL AND v_only_open THEN
    -- Fast path directly over ledger.v_open_items
    WITH filtered AS (
      SELECT
        oi.journal_line_id,
        oi.journal_entry_id,
        oi.entry_no,
        oi.line_no,
        je.entry_mode,
        je.source_doc_id,
        btrim(d.doc_type) AS source_doc_type,
        d.doc_no          AS source_doc_no,
        oi.account_id,
        oi.account_no,
        oi.account_name,
        cu.id             AS customer_id,
        su.id             AS supplier_id,
        oi.posting_date,
        oi.value_date,
        oi.ref_1,
        oi.memo,
        oi.side,
        oi.line_signed_agorot,
        oi.allocated_signed_agorot,
        oi.open_signed_agorot,
        abs(oi.open_signed_agorot)::bigint AS open_abs_agorot,
        oi.fx_currency_code,
        oi.line_fx_signed_minor,
        oi.open_fx_signed_minor
      FROM ledger.v_open_items oi
      JOIN ledger.journal_entries je
        ON je.tenant_id = oi.tenant_id AND je.id = oi.journal_entry_id
      LEFT JOIN ledger.documents d
        ON d.tenant_id = je.tenant_id AND d.id = je.source_doc_id
      LEFT JOIN ledger.customers cu
        ON cu.tenant_id = oi.tenant_id AND cu.gl_account_id = oi.account_id
      LEFT JOIN ledger.suppliers su
        ON su.tenant_id = oi.tenant_id AND su.gl_account_id = oi.account_id
      WHERE oi.tenant_id = c.tenant_id
        AND (v_account_id IS NULL OR oi.account_id = v_account_id)
        AND (v_entry_mode IS NULL OR je.entry_mode = v_entry_mode)
      ORDER BY oi.posting_date, oi.entry_no, oi.line_no
      LIMIT v_limit
    )
    SELECT
      COALESCE(jsonb_agg(jsonb_build_object(
        'journal_line_id',         f.journal_line_id::text,
        'journal_entry_id',        f.journal_entry_id::text,
        'entry_no',                f.entry_no,
        'line_no',                 f.line_no,
        'entry_mode',              f.entry_mode,
        'source_doc_id',           f.source_doc_id::text,
        'source_doc_type',         f.source_doc_type,
        'source_doc_no',           f.source_doc_no,
        'account_id',              f.account_id::text,
        'account_no',              f.account_no,
        'account_name',            f.account_name,
        'customer_id',             f.customer_id::text,
        'supplier_id',             f.supplier_id::text,
        'posting_date',            f.posting_date,
        'value_date',              f.value_date,
        'ref_1',                   f.ref_1,
        'memo',                    f.memo,
        'side',                    f.side,
        'line_signed_agorot',      f.line_signed_agorot,
        'allocated_signed_agorot', f.allocated_signed_agorot,
        'open_signed_agorot',      f.open_signed_agorot,
        'open_abs_agorot',         f.open_abs_agorot,
        'fx_currency_code',        f.fx_currency_code,
        'line_fx_signed_minor',    f.line_fx_signed_minor,
        'open_fx_signed_minor',    f.open_fx_signed_minor
      ) ORDER BY f.posting_date, f.entry_no, f.line_no), '[]'::jsonb),
      COUNT(*)::integer,
      COALESCE(SUM(f.open_signed_agorot), 0)::bigint
    INTO v_items, v_count, v_total_open
    FROM filtered f;
  ELSE
    -- Historical as_of_date and/or only_open = false
    WITH active_allocs AS (
      SELECT
        rl.tenant_id,
        rl.journal_line_id,
        SUM(rl.allocated_signed_agorot)::bigint    AS allocated_signed_agorot,
        SUM(rl.allocated_fx_signed_minor)::bigint  AS allocated_fx_signed_minor
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
      WHERE rl.tenant_id = c.tenant_id
        AND r.status = 'ACTIVE'
        AND r.recon_layer = 'INTERNAL'
        AND (v_as_of_date IS NULL OR r.recon_date <= v_as_of_date)
      GROUP BY rl.tenant_id, rl.journal_line_id
    ),
    base AS (
      SELECT
        jl.id AS journal_line_id,
        jl.journal_entry_id,
        je.entry_no,
        jl.line_no,
        je.entry_mode,
        je.source_doc_id,
        btrim(d.doc_type) AS source_doc_type,
        d.doc_no          AS source_doc_no,
        jl.account_id,
        ga.account_no,
        ga.account_name,
        cu.id             AS customer_id,
        su.id             AS supplier_id,
        je.posting_date,
        COALESCE(jl.line_value_date, je.value_date) AS value_date,
        COALESCE(NULLIF(jl.line_ref_1::text, ''), je.ref_1::text) AS ref_1,
        COALESCE(NULLIF(jl.line_memo::text, ''), je.description::text) AS memo,
        jl.side,
        (CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)::bigint AS line_signed_agorot,
        COALESCE(aa.allocated_signed_agorot, 0)::bigint AS allocated_signed_agorot,
        ((CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
          - COALESCE(aa.allocated_signed_agorot, 0))::bigint AS open_signed_agorot,
        jl.fx_currency_code,
        CASE
          WHEN jl.fx_amount_minor IS NULL THEN NULL::bigint
          WHEN jl.side = 'DEBIT' THEN jl.fx_amount_minor
          ELSE -jl.fx_amount_minor
        END AS line_fx_signed_minor,
        CASE
          WHEN jl.fx_amount_minor IS NULL THEN NULL::bigint
          ELSE ((CASE jl.side WHEN 'DEBIT' THEN jl.fx_amount_minor ELSE -jl.fx_amount_minor END)
                - COALESCE(aa.allocated_fx_signed_minor, 0))::bigint
        END AS open_fx_signed_minor
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
      LEFT JOIN active_allocs aa
        ON aa.tenant_id = jl.tenant_id AND aa.journal_line_id = jl.id
      LEFT JOIN ledger.documents d
        ON d.tenant_id = je.tenant_id AND d.id = je.source_doc_id
      LEFT JOIN ledger.customers cu
        ON cu.tenant_id = jl.tenant_id AND cu.gl_account_id = jl.account_id
      LEFT JOIN ledger.suppliers su
        ON su.tenant_id = jl.tenant_id AND su.gl_account_id = jl.account_id
      WHERE jl.tenant_id = c.tenant_id
        AND je.status = 'POSTED'
        AND (v_account_id IS NULL OR jl.account_id = v_account_id)
        AND (v_entry_mode IS NULL OR je.entry_mode = v_entry_mode)
        AND (v_as_of_date IS NULL OR je.posting_date <= v_as_of_date)
    ),
    filtered AS (
      SELECT *, abs(open_signed_agorot)::bigint AS open_abs_agorot
        FROM base
       WHERE (NOT v_only_open OR open_signed_agorot <> 0)
       ORDER BY posting_date, entry_no, line_no
       LIMIT v_limit
    )
    SELECT
      COALESCE(jsonb_agg(jsonb_build_object(
        'journal_line_id',         f.journal_line_id::text,
        'journal_entry_id',        f.journal_entry_id::text,
        'entry_no',                f.entry_no,
        'line_no',                 f.line_no,
        'entry_mode',              f.entry_mode,
        'source_doc_id',           f.source_doc_id::text,
        'source_doc_type',         f.source_doc_type,
        'source_doc_no',           f.source_doc_no,
        'account_id',              f.account_id::text,
        'account_no',              f.account_no,
        'account_name',            f.account_name,
        'customer_id',             f.customer_id::text,
        'supplier_id',             f.supplier_id::text,
        'posting_date',            f.posting_date,
        'value_date',              f.value_date,
        'ref_1',                   f.ref_1,
        'memo',                    f.memo,
        'side',                    f.side,
        'line_signed_agorot',      f.line_signed_agorot,
        'allocated_signed_agorot', f.allocated_signed_agorot,
        'open_signed_agorot',      f.open_signed_agorot,
        'open_abs_agorot',         f.open_abs_agorot,
        'fx_currency_code',        f.fx_currency_code,
        'line_fx_signed_minor',    f.line_fx_signed_minor,
        'open_fx_signed_minor',    f.open_fx_signed_minor
      ) ORDER BY f.posting_date, f.entry_no, f.line_no), '[]'::jsonb),
      COUNT(*)::integer,
      COALESCE(SUM(f.open_signed_agorot), 0)::bigint
    INTO v_items, v_count, v_total_open
    FROM filtered f;
  END IF;

  RETURN jsonb_build_object(
    'items',                    v_items,
    'count',                    v_count,
    'total_open_signed_agorot', v_total_open
  );
END;
$function$;

ALTER FUNCTION ledger.gw_open_items_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_open_items_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_open_items_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 2. ledger.gw_reconciliation_create(p_payload jsonb)
--    Internal reconciliation over POSTED journal lines (including matching
--    a 2027 receipt 400 or credit 330 against a 2026 OPENING_BALANCE line).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_reconciliation_create(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_account_id      uuid  := NULLIF(p_payload ->> 'account_id', '')::uuid;
  v_recon_date      date  := COALESCE(NULLIF(p_payload ->> 'recon_date', '')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
  v_lines           jsonb := p_payload -> 'lines';
  v_contra_entry_id uuid  := NULLIF(p_payload ->> 'contra_entry_id', '')::uuid;
  v_first_jl_id     uuid;
  v_recon_id        uuid;
  v_recon_no        bigint;
BEGIN
  PERFORM ledger.l6_guard('ledger.reconcile');
  c := ledger.l5_ctx();

  IF v_lines IS NULL OR jsonb_typeof(v_lines) <> 'array' OR jsonb_array_length(v_lines) < 2 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: lines must be an array with at least 2 entries'
      USING ERRCODE = 'L5400';
  END IF;

  IF v_account_id IS NULL THEN
    v_first_jl_id := NULLIF((v_lines -> 0) ->> 'journal_line_id', '')::uuid;
    IF v_first_jl_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: account_id or valid lines[0].journal_line_id is required'
        USING ERRCODE = 'L5400';
    END IF;
    SELECT account_id INTO v_account_id
      FROM ledger.journal_lines
     WHERE tenant_id = c.tenant_id AND id = v_first_jl_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: journal_line %', v_first_jl_id USING ERRCODE = 'P0002';
    END IF;
  END IF;

  SELECT r.reconciliation_id, r.recon_no
    INTO v_recon_id, v_recon_no
    FROM ledger.create_reconciliation(
      c.tenant_id,
      v_account_id,
      v_recon_date,
      v_lines,
      c.actor_user_id,
      v_contra_entry_id,
      CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END
    ) r;

  RETURN jsonb_build_object(
    'reconciliation_id', v_recon_id::text,
    'recon_no',          v_recon_no,
    'account_id',        v_account_id::text,
    'recon_date',        v_recon_date,
    'status',            'ACTIVE',
    'line_count',        jsonb_array_length(v_lines)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_reconciliation_create(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_reconciliation_create(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_reconciliation_create(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 3. ledger.gw_reconciliation_cancel(p_payload jsonb)
--    Cancels an ACTIVE internal reconciliation via ledger.cancel_reconciliation()
--    with mandatory reason and audit event.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_reconciliation_cancel(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                    ledger.request_context;
  v_recon_id           uuid := NULLIF(p_payload ->> 'reconciliation_id', '')::uuid;
  v_reason             text := btrim(COALESCE(p_payload ->> 'reason', ''));
  v_reversal_period_id uuid := NULLIF(p_payload ->> 'reversal_period_id', '')::uuid;
  v_reversal_date      date := NULLIF(p_payload ->> 'reversal_date', '')::date;
  v_approval_token_id  uuid := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;
  v_rev_je_id          uuid;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CANCEL_RECONCILIATION', 'ledger.reconcile');
  c := ledger.l5_ctx();

  IF v_recon_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: reconciliation_id is required' USING ERRCODE = 'L5400';
  END IF;
  IF length(v_reason) < 3 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: reason must be at least 3 non-whitespace characters' USING ERRCODE = 'L5400';
  END IF;

  v_rev_je_id := ledger.cancel_reconciliation(
    c.tenant_id,
    v_recon_id,
    c.actor_user_id,
    v_reversal_period_id,
    v_reversal_date,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    v_approval_token_id
  );

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    'RECON_CANCEL_REASON',
    'reconciliations',
    v_recon_id,
    c.actor_user_id,
    NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object(
      'reason',                   v_reason,
      'contra_reversal_entry_id', v_rev_je_id
    )
  );

  RETURN jsonb_build_object(
    'reconciliation_id',        v_recon_id::text,
    'status',                   'CANCELLED',
    'reason',                   v_reason,
    'contra_reversal_entry_id', v_rev_je_id::text
  );
END;
$function$;

ALTER FUNCTION ledger.gw_reconciliation_cancel(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_reconciliation_cancel(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_reconciliation_cancel(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 4. ledger.gw_ar_settle_open_items(p_payload jsonb)
--    Settles a customer payment/receipt journal line (or finalized 400/405
--    receipt document) against one or more open AR debit items (BOTH finalized
--    305/310 documents AND OPENING_BALANCE journal lines).
--    When allow_on_account_remainder = true, any unapplied credit remainder
--    remains cleanly open on the customer's subledger account as on-account
--    credit instead of failing with UNAPPLIED_AMOUNT.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_ar_settle_open_items(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                      ledger.request_context;
  v_customer_id          uuid    := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  v_pay_jl_id            uuid    := NULLIF(p_payload ->> 'payment_journal_line_id', '')::uuid;
  v_pay_doc_id           uuid    := NULLIF(p_payload ->> 'payment_document_id', '')::uuid;
  v_recon_date           date    := COALESCE(NULLIF(p_payload ->> 'recon_date', '')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
  v_allow_remainder      boolean := COALESCE((p_payload ->> 'allow_on_account_remainder')::boolean, false);
  v_allocs               jsonb   := p_payload -> 'allocations';
  v_cu                   ledger.customers%ROWTYPE;
  v_pay_open_signed      bigint;
  v_pay_open_credit      bigint;
  v_elem                 jsonb;
  v_target_jl_id         uuid;
  v_target_doc_id        uuid;
  v_target_open_signed   bigint;
  v_amt                  bigint;
  v_total_alloc          bigint  := 0;
  v_unapplied            bigint;
  v_seen_ids             uuid[]  := ARRAY[]::uuid[];
  v_recon_lines          jsonb   := '[]'::jsonb;
  v_applied_summary      jsonb   := '[]'::jsonb;
  v_recon_id             uuid;
  v_recon_no             bigint;
BEGIN
  IF v_customer_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: customer_id is required' USING ERRCODE = 'L5400';
  END IF;

  PERFORM ledger.l6_guard('ledger.reconcile', p_counterparty_id => v_customer_id);
  c := ledger.l5_ctx();

  SELECT * INTO v_cu
    FROM ledger.customers
   WHERE tenant_id = c.tenant_id AND id = v_customer_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
  END IF;

  IF v_pay_jl_id IS NULL AND v_pay_doc_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payment_journal_line_id or payment_document_id is required'
      USING ERRCODE = 'L5400';
  END IF;

  -- Resolve payment_document_id to its open AR credit journal_line_id if needed
  IF v_pay_jl_id IS NULL THEN
    SELECT oi.journal_line_id
      INTO v_pay_jl_id
      FROM ledger.journal_entries je
      JOIN ledger.v_open_items oi
        ON oi.tenant_id = je.tenant_id AND oi.journal_entry_id = je.id
     WHERE je.tenant_id = c.tenant_id
       AND je.source_doc_id = v_pay_doc_id
       AND je.status = 'POSTED'
       AND oi.account_id = v_cu.gl_account_id
       AND oi.open_signed_agorot < 0
     ORDER BY oi.line_no
     LIMIT 1;
    IF v_pay_jl_id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: no open AR credit journal line for payment_document_id %', v_pay_doc_id
        USING ERRCODE = 'P0002';
    END IF;
  END IF;

  -- Verify payment journal line is an open CREDIT on customer's AR account
  SELECT oi.open_signed_agorot
    INTO v_pay_open_signed
    FROM ledger.v_open_items oi
   WHERE oi.tenant_id = c.tenant_id
     AND oi.journal_line_id = v_pay_jl_id
     AND oi.account_id = v_cu.gl_account_id;

  IF NOT FOUND OR v_pay_open_signed >= 0 THEN
    RAISE EXCEPTION 'PAYMENT_LINE_NOT_OPEN_CREDIT: journal_line % has no open credit on customer %',
      v_pay_jl_id, v_customer_id USING ERRCODE = 'L5422';
  END IF;

  v_pay_open_credit := -v_pay_open_signed;

  IF v_allocs IS NULL OR jsonb_typeof(v_allocs) <> 'array' OR jsonb_array_length(v_allocs) < 1 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: allocations must be a non-empty array' USING ERRCODE = 'L5400';
  END IF;

  FOR v_elem IN SELECT * FROM jsonb_array_elements(v_allocs)
  LOOP
    v_target_jl_id  := NULLIF(v_elem ->> 'journal_line_id', '')::uuid;
    v_target_doc_id := NULLIF(v_elem ->> 'document_id', '')::uuid;
    v_amt           := NULLIF(v_elem ->> 'amount_agorot', '')::bigint;

    IF v_amt IS NULL OR v_amt <= 0 THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: each allocation requires a positive integer amount_agorot'
        USING ERRCODE = 'L5400';
    END IF;

    IF v_target_jl_id IS NULL AND v_target_doc_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: each allocation requires journal_line_id or document_id'
        USING ERRCODE = 'L5400';
    END IF;

    -- Resolve finalized 305/310 document_id to its open AR debit journal_line_id
    IF v_target_jl_id IS NULL THEN
      SELECT oi.journal_line_id
        INTO v_target_jl_id
        FROM ledger.documents d
        JOIN ledger.journal_entries je
          ON je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
        JOIN ledger.v_open_items oi
          ON oi.tenant_id = je.tenant_id AND oi.journal_entry_id = je.id
       WHERE d.tenant_id = c.tenant_id
         AND d.id = v_target_doc_id
         AND d.customer_id = v_cu.id
         AND btrim(d.doc_type) IN ('305', '310')
         AND d.status = 'FINALIZED'
         AND oi.account_id = v_cu.gl_account_id
         AND oi.open_signed_agorot > 0
       ORDER BY oi.line_no
       LIMIT 1;

      IF v_target_jl_id IS NULL THEN
        RAISE EXCEPTION 'INVOICE_NOT_OPEN: document % has no open AR debit line for customer %',
          v_target_doc_id, v_customer_id USING ERRCODE = 'L5422';
      END IF;
    END IF;

    IF v_target_jl_id = v_pay_jl_id THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: target journal_line_id cannot equal payment_journal_line_id'
        USING ERRCODE = 'L5400';
    END IF;

    IF v_target_jl_id = ANY(v_seen_ids) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: duplicate target journal_line_id %', v_target_jl_id
        USING ERRCODE = 'L5422';
    END IF;
    v_seen_ids := array_append(v_seen_ids, v_target_jl_id);

    -- Verify target is an open AR DEBIT line on this customer's account (works for 305/310 AND OPENING_BALANCE)
    SELECT oi.open_signed_agorot
      INTO v_target_open_signed
      FROM ledger.v_open_items oi
     WHERE oi.tenant_id = c.tenant_id
       AND oi.journal_line_id = v_target_jl_id
       AND oi.account_id = v_cu.gl_account_id;

    IF NOT FOUND OR v_target_open_signed <= 0 THEN
      RAISE EXCEPTION 'ITEM_NOT_OPEN: journal_line % has no open AR debit balance on customer %',
        v_target_jl_id, v_customer_id USING ERRCODE = 'L5422';
    END IF;

    IF v_amt > v_target_open_signed THEN
      RAISE EXCEPTION 'ALLOCATION_EXCEEDS_OPEN: journal_line % open % agorot, requested % agorot',
        v_target_jl_id, v_target_open_signed, v_amt USING ERRCODE = 'L5422';
    END IF;

    v_total_alloc := v_total_alloc + v_amt;
    v_recon_lines := v_recon_lines || jsonb_build_object(
      'journal_line_id',         v_target_jl_id::text,
      'allocated_signed_agorot', v_amt
    );
    v_applied_summary := v_applied_summary || jsonb_build_object(
      'journal_line_id',         v_target_jl_id::text,
      'document_id',             v_target_doc_id::text,
      'applied_agorot',          v_amt,
      'open_before_agorot',      v_target_open_signed,
      'open_after_agorot',       v_target_open_signed - v_amt
    );
  END LOOP;

  IF v_total_alloc > v_pay_open_credit THEN
    RAISE EXCEPTION 'ALLOCATION_EXCEEDS_PAYMENT: total allocated % agorot exceeds available payment credit % agorot',
      v_total_alloc, v_pay_open_credit USING ERRCODE = 'L5422';
  END IF;

  v_unapplied := v_pay_open_credit - v_total_alloc;

  IF v_unapplied > 0 AND NOT v_allow_remainder THEN
    RAISE EXCEPTION 'UNAPPLIED_AMOUNT: payment credit % agorot has % agorot unapplied; set allow_on_account_remainder=true to leave remainder on account',
      v_pay_open_credit, v_unapplied USING ERRCODE = 'L5422';
  END IF;

  -- Append the payment CREDIT line with only the applied portion (-v_total_alloc),
  -- leaving any on-account remainder open in ledger.v_open_items.
  v_recon_lines := jsonb_build_array(
    jsonb_build_object(
      'journal_line_id',         v_pay_jl_id::text,
      'allocated_signed_agorot', -v_total_alloc
    )
  ) || v_recon_lines;

  SELECT r.reconciliation_id, r.recon_no
    INTO v_recon_id, v_recon_no
    FROM ledger.create_reconciliation(
      c.tenant_id,
      v_cu.gl_account_id,
      v_recon_date,
      v_recon_lines,
      c.actor_user_id,
      NULL,
      CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END
    ) r;

  RETURN jsonb_build_object(
    'reconciliation_id',           v_recon_id::text,
    'recon_no',                    v_recon_no,
    'customer_id',                 v_cu.id::text,
    'account_id',                  v_cu.gl_account_id::text,
    'payment_journal_line_id',     v_pay_jl_id::text,
    'recon_date',                  v_recon_date,
    'payment_open_before_agorot',  v_pay_open_credit,
    'applied_total_agorot',        v_total_alloc,
    'on_account_remainder_agorot', v_unapplied,
    'allocations',                 v_applied_summary
  );
END;
$function$;

ALTER FUNCTION ledger.gw_ar_settle_open_items(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_ar_settle_open_items(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_ar_settle_open_items(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 5. ledger.gw_payment_run_allocate_opening_je(p_payload jsonb)
--    Allocates a DRAFT supplier payment run item against an open AP
--    OPENING_BALANCE journal line, enforcing allocated_gross_agorot <= open.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_payment_run_allocate_opening_je(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                ledger.request_context;
  v_run_id         uuid   := NULLIF(p_payload ->> 'payment_run_id', '')::uuid;
  v_item_id        uuid   := NULLIF(p_payload ->> 'payment_run_item_id', '')::uuid;
  v_opening_jl_id  uuid   := NULLIF(p_payload ->> 'opening_journal_line_id', '')::uuid;
  v_alloc_gross    bigint := NULLIF(p_payload ->> 'allocated_gross_agorot', '')::bigint;
  v_alloc_fx       bigint := NULLIF(p_payload ->> 'allocated_fx_minor', '')::bigint;
  v_run            ledger.payment_runs%ROWTYPE;
  v_item           ledger.payment_run_items%ROWTYPE;
  v_sup            ledger.suppliers%ROWTYPE;
  v_recon_alloc    bigint;
  v_pending_before bigint;
  v_base_amt       bigint;
  v_open_before    bigint;
  v_alloc_id       uuid;
BEGIN
  IF v_run_id IS NULL OR v_item_id IS NULL OR v_opening_jl_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payment_run_id, payment_run_item_id, and opening_journal_line_id are required'
      USING ERRCODE = 'L5400';
  END IF;
  IF v_alloc_gross IS NULL OR v_alloc_gross <= 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: allocated_gross_agorot must be a positive integer'
      USING ERRCODE = 'L5400';
  END IF;

  PERFORM ledger.l6_guard('payments.prepare_run');
  c := ledger.l5_ctx();

  SELECT * INTO v_run
    FROM ledger.payment_runs
   WHERE tenant_id = c.tenant_id AND id = v_run_id
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: payment_run %', v_run_id USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_item
    FROM ledger.payment_run_items
   WHERE tenant_id = c.tenant_id AND id = v_item_id AND payment_run_id = v_run_id
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: payment_run_item % in run %', v_item_id, v_run_id USING ERRCODE = 'P0002';
  END IF;

  PERFORM ledger.l6_guard('payments.prepare_run', NULL, NULL, 'PAYMENT_RUN', v_alloc_gross, v_item.supplier_id);

  IF v_run.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'PAYMENT_RUN_NOT_DRAFT: cannot allocate opening JE on run in status %', v_run.status
      USING ERRCODE = 'L5409';
  END IF;

  SELECT * INTO v_sup
    FROM ledger.suppliers
   WHERE tenant_id = c.tenant_id AND id = v_item.supplier_id;

  -- Compute open amount before insert (trigger also enforces under FOR UPDATE lock)
  SELECT jl.base_amount_agorot INTO v_base_amt
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
   WHERE jl.tenant_id = c.tenant_id
     AND jl.id = v_opening_jl_id
     AND je.status = 'POSTED'
     AND je.entry_mode = 'OPENING_BALANCE'
     AND jl.account_id = v_sup.gl_account_id
     AND jl.side = 'CREDIT'
   FOR UPDATE OF jl;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'OPENING_JE_INVALID: journal_line % is not a POSTED OPENING_BALANCE CREDIT line on supplier % AP account',
      v_opening_jl_id, v_item.supplier_id USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(SUM(rl.allocated_signed_agorot), 0)::bigint INTO v_recon_alloc
    FROM ledger.reconciliation_lines rl
    JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
   WHERE rl.tenant_id = c.tenant_id
     AND rl.journal_line_id = v_opening_jl_id
     AND r.status = 'ACTIVE'
     AND r.recon_layer = 'INTERNAL';

  SELECT COALESCE(SUM(a.allocated_gross_agorot), 0)::bigint INTO v_pending_before
    FROM ledger.payment_run_item_allocations a
    JOIN ledger.payment_run_items i ON i.tenant_id = a.tenant_id AND i.id = a.payment_run_item_id
    JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
   WHERE a.tenant_id = c.tenant_id
     AND a.opening_journal_line_id = v_opening_jl_id
     AND r.status IN ('DRAFT','PENDING_APPROVAL','APPROVED')
     AND i.item_status = 'INCLUDED';

  v_open_before := (v_base_amt + v_recon_alloc) - v_pending_before;

  INSERT INTO ledger.payment_run_item_allocations (
    tenant_id, payment_run_item_id, supplier_id,
    allocation_target_kind, doc_type, supplier_document_id,
    opening_journal_line_id,
    allocated_gross_agorot, allocated_fx_minor
  )
  VALUES (
    c.tenant_id, v_item.id, v_item.supplier_id,
    'OPENING_JE', NULL, NULL,
    v_opening_jl_id,
    v_alloc_gross, v_alloc_fx
  )
  RETURNING id INTO v_alloc_id;

  UPDATE ledger.payment_runs
     SET revision = revision + 1
   WHERE tenant_id = c.tenant_id AND id = v_run_id;

  RETURN jsonb_build_object(
    'allocation_id',           v_alloc_id::text,
    'payment_run_id',          v_run_id::text,
    'payment_run_item_id',     v_item.id::text,
    'supplier_id',             v_item.supplier_id::text,
    'allocation_target_kind',  'OPENING_JE',
    'opening_journal_line_id', v_opening_jl_id::text,
    'allocated_gross_agorot',  v_alloc_gross,
    'allocated_fx_minor',      v_alloc_fx,
    'open_before_agorot',      v_open_before,
    'open_after_agorot',       v_open_before - v_alloc_gross
  );
END;
$function$;

ALTER FUNCTION ledger.gw_payment_run_allocate_opening_je(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_payment_run_allocate_opening_je(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_payment_run_allocate_opening_je(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
