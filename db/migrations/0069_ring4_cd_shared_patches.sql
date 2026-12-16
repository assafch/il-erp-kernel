-- 0069 — Ring 4 Packs C+D: the ONLY place Packs C/D touch shared (Core / base-Ring-4) objects.
-- Kept apart from 0060 (Pack C) and 0061 (Pack D) so the parent merge sees every shared diff in one file.
--
-- Shared objects touched here (merge hazards):
--   NEW    ledger._r4_pack_control_account_refs        (reference table, rows only; no tenant_id)
--   ROWS   ledger._r4_pack_control_roles                (+ PACK_FINANCE_OPS 'FX_DIFF')
--   NEW    ledger._r4_pack_may_post_locked(uuid,text,uuid)
--   REPLACE ledger.post_entry_from_pack(...)            2 diffs: (1) locked-account predicate calls _r4_pack_may_post_locked;
--                                                       (2) optional per-line "dimension_value_id" -> journal_line_dimensions
--   REPLACE ledger.r4_before_seal_migration(uuid)       dispatcher only (C + D)
--   REPLACE ledger.r4_before_disable_pack(uuid,text)    dispatcher only (C + D)
--   REPLACE ledger._r3_cashflow_rows(uuid,date,date)    + LOAN_LINE / PAYROLL arms (Pack D, pack-gated inside the helpers)
--   REPLACE ledger.post_tax_advance_accrual(...)        + one predicate: Pack C disposal entries are not turnover
-- Every REPLACE body is the base text verbatim plus the lines marked "[0069 DIFF]".

-- ---------------------------------------------------------------------------
-- 1. Locked accounts without a system_role that a pack may post to (R4 brief: widen _r4_pack_control_roles).
--    A locked (allow_manual_posting = false) account whose system_role IS NULL may be posted by a pack
--    only when one of that pack's own rows names it in one of these columns. Pack triggers (0060/0061)
--    refuse rows that name a bank / party / system-role account, so this cannot open a foreign control account.
-- ---------------------------------------------------------------------------
CREATE TABLE ledger._r4_pack_control_account_refs (
  pack_code   TEXT NOT NULL,
  table_name  TEXT NOT NULL,
  column_name TEXT NOT NULL,
  PRIMARY KEY (pack_code, table_name, column_name)
);
INSERT INTO ledger._r4_pack_control_account_refs (pack_code, table_name, column_name) VALUES
  ('PACK_FIXED_ASSETS', 'asset_categories',   'asset_cost_gl_account_id'),
  ('PACK_FIXED_ASSETS', 'asset_categories',   'accum_depr_gl_account_id'),
  ('PACK_FIXED_ASSETS', 'asset_categories',   'depr_expense_gl_account_id'),
  ('PACK_FIXED_ASSETS', 'asset_categories',   'capital_gain_loss_gl_account_id'),
  ('PACK_FINANCE_OPS',  'loans',              'principal_gl_account_id'),
  ('PACK_FINANCE_OPS',  'loans',              'short_term_maturity_gl_account_id'),
  ('PACK_FINANCE_OPS',  'loans',              'interest_expense_gl_account_id'),
  ('PACK_FINANCE_OPS',  'loans',              'linkage_income_gl_account_id'),
  ('PACK_FINANCE_OPS',  'loans',              'fee_gl_account_id'),
  ('PACK_FINANCE_OPS',  'deferral_schedules', 'balance_sheet_gl_account_id'),
  ('PACK_FINANCE_OPS',  'deferral_schedules', 'pnl_gl_account_id'),
  ('PACK_FINANCE_OPS',  'payroll_batch_lines','gl_account_id'),
  ('PACK_FINANCE_OPS',  'payroll_batches',    'other_deductions_gl_account_id'),
  ('PACK_FINANCE_OPS',  'bank_accounts',      'gl_account_id')          -- loan repayments / wage payments credit the bank
ON CONFLICT DO NOTHING;

INSERT INTO ledger._r4_pack_control_roles (pack_code, system_role_like) VALUES
  ('PACK_FINANCE_OPS', 'FX\_DIFF')                                    -- realised FX on foreign-currency loan repayments
ON CONFLICT DO NOTHING;

ALTER TABLE ledger._r4_pack_control_account_refs OWNER TO il_erp_owner;
REVOKE ALL ON ledger._r4_pack_control_account_refs FROM PUBLIC;
GRANT SELECT ON ledger._r4_pack_control_account_refs TO il_erp_guard, il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier3_post;

CREATE FUNCTION ledger._r4_pack_may_post_locked(p_tenant_id UUID, p_pack_code TEXT, p_account_id UUID)
RETURNS BOOLEAN LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_role TEXT;
  v_ref  RECORD;
  v_hit  BOOLEAN;
BEGIN
  SELECT system_role INTO v_role FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = p_account_id;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  IF v_role IS NOT NULL THEN
    RETURN EXISTS (SELECT 1 FROM ledger._r4_pack_control_roles r
                    WHERE r.pack_code = p_pack_code AND v_role LIKE r.system_role_like);
  END IF;
  FOR v_ref IN SELECT table_name, column_name FROM ledger._r4_pack_control_account_refs
                WHERE pack_code = p_pack_code ORDER BY table_name, column_name LOOP
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM ledger.%I WHERE tenant_id = $1 AND %I = $2)', v_ref.table_name, v_ref.column_name)
      INTO v_hit USING p_tenant_id, p_account_id;
    IF v_hit THEN
      RETURN true;
    END IF;
  END LOOP;
  RETURN false;
END;
$$;

-- ---------------------------------------------------------------------------
-- 2. post_entry_from_pack — base 0035 text + [0069 DIFF 1/2] + [0069 DIFF 2/2]
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.post_entry_from_pack(p_tenant_id UUID, p_je_payload JSONB, p_pack_code TEXT,
  p_source_table TEXT, p_external_ref TEXT)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_source TEXT;
  v_mode   TEXT := p_je_payload->>'entry_mode';
  v_date   DATE;
  v_actor  UUID;
  v_srcdoc UUID := (p_je_payload->>'source_doc_id')::uuid;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  v_je     UUID;
  v_old    RECORD;
  v_no     INTEGER := 0;
  v_l      RECORD;
  v_bad    TEXT;
  v_jl     UUID;   -- [0069 DIFF 2/2]
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, p_pack_code);
  IF p_source_table IS NULL OR NOT EXISTS (SELECT 1 FROM ledger._r4_pack_tables
                                            WHERE table_name = p_source_table AND pack_code = p_pack_code) THEN
    RAISE EXCEPTION 'PACK_SOURCE_TABLE_INVALID: % is not a table of %', p_source_table, p_pack_code USING ERRCODE = '42501';
  END IF;
  IF p_external_ref IS NULL OR length(p_external_ref) = 0 OR length(p_external_ref) > 64 THEN
    RAISE EXCEPTION 'PACK_EXTERNAL_REF_REQUIRED: 1..64 chars' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger._r4_pack_entry_modes WHERE pack_code = p_pack_code AND entry_mode = v_mode) THEN
    RAISE EXCEPTION 'PACK_ENTRY_MODE_FORBIDDEN: % may not post entry_mode %', p_pack_code, v_mode USING ERRCODE = '42501';
  END IF;
  v_date  := (p_je_payload->>'posting_date')::date;
  v_actor := (p_je_payload->>'actor_user_id')::uuid;
  IF v_date IS NULL OR v_actor IS NULL OR NULLIF(p_je_payload->>'description', '') IS NULL
     OR jsonb_typeof(p_je_payload->'lines') IS DISTINCT FROM 'array' OR jsonb_array_length(p_je_payload->'lines') < 2 THEN
    RAISE EXCEPTION 'PACK_JE_PAYLOAD_INVALID: posting_date, actor_user_id, description and >= 2 lines are required' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_je_payload->'lines') e
              WHERE (e->>'amount') IS NULL OR (e->>'amount')::bigint <= 0
                 OR e->>'side' NOT IN ('DEBIT','CREDIT') OR (e->>'account_id') IS NULL) THEN
    RAISE EXCEPTION 'PACK_JE_SIGN_MODE: every line needs account_id, side DEBIT|CREDIT and amount > 0 (sign_mode POSITIVE)'
      USING ERRCODE = '23514';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_actor AND is_active AND NOT is_system) THEN
    RAISE EXCEPTION 'PACK_ACTOR_INVALID: actor % is not an active user of the tenant', v_actor USING ERRCODE = '42501';
  END IF;

  v_source := 'PACK:' || p_source_table;
  -- ranks 1-5; a pack RPC already holds these (r4_prelock), so this re-acquires without waiting
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date],
    ARRAY(SELECT DISTINCT (e->>'account_id')::uuid FROM jsonb_array_elements(p_je_payload->'lines') e));

  -- idempotency AFTER the tenant lock: concurrent replays serialise on rank 1
  SELECT id, entry_mode INTO v_old FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND source_system = v_source AND external_ref = p_external_ref;
  IF FOUND THEN
    -- a replay must be the same entry: mode, line count and debit total (amounts are agorot, sign POSITIVE)
    IF v_old.entry_mode <> v_mode
       OR (SELECT count(*) FROM ledger.journal_lines WHERE tenant_id = p_tenant_id AND journal_entry_id = v_old.id)
          <> jsonb_array_length(p_je_payload->'lines')
       OR (SELECT COALESCE(sum(base_amount_agorot), 0) FROM ledger.journal_lines
            WHERE tenant_id = p_tenant_id AND journal_entry_id = v_old.id AND side = 'DEBIT')
          <> (SELECT COALESCE(sum((e->>'amount')::bigint), 0) FROM jsonb_array_elements(p_je_payload->'lines') e WHERE e->>'side' = 'DEBIT') THEN
      RAISE EXCEPTION 'PACK_EXTERNAL_REF_CONFLICT: % was already posted with a different mode, line count or total', p_external_ref
        USING ERRCODE = '23505';
    END IF;
    RETURN v_old.id;
  END IF;

  -- locked accounts: only the pack's own control roles
  SELECT string_agg(a.account_no, ',') INTO v_bad
    FROM ledger.gl_accounts a
   WHERE a.tenant_id = p_tenant_id
     AND a.id IN (SELECT (e->>'account_id')::uuid FROM jsonb_array_elements(p_je_payload->'lines') e)
     AND NOT a.allow_manual_posting
     AND NOT ledger._r4_pack_may_post_locked(p_tenant_id, p_pack_code, a.id);   -- [0069 DIFF 1/2]
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'PACK_CONTROL_ACCOUNT_FORBIDDEN: % may not post to locked account(s) %', p_pack_code, v_bad USING ERRCODE = '42501';
  END IF;

  v_fp := ledger._r3_period(p_tenant_id, v_date);
  v_je := ledger.gen_uuid_v7();
  INSERT INTO ledger.journal_entries (id, tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
    entry_type_label, posting_date, doc_date, value_date, description, source_system, external_ref, source_doc_id, created_by)
  VALUES (v_je, p_tenant_id, v_fp.fiscal_year_id, v_fp.id, 'DRAFT', 'POSITIVE', v_mode,
    left(v_mode, 15), v_date, COALESCE((p_je_payload->>'doc_date')::date, v_date), COALESCE((p_je_payload->>'value_date')::date, v_date),
    left(p_je_payload->>'description', 50), v_source, p_external_ref, v_srcdoc, v_actor);
  FOR v_l IN SELECT (e->>'account_id')::uuid AS acct, e->>'side' AS side, (e->>'amount')::bigint AS amt,
                    e->>'fx_currency_code' AS fxc, (e->>'fx_amount_minor')::bigint AS fxa, (e->>'fx_rate_micros')::bigint AS fxr,
                    e->>'memo' AS memo, (e->>'dimension_value_id')::uuid AS dimv
               FROM jsonb_array_elements(p_je_payload->'lines') WITH ORDINALITY AS x(e, n)
              ORDER BY n
  LOOP
    v_no := v_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot,
      fx_currency_code, fx_amount_minor, fx_rate_micros, line_memo)
    VALUES (p_tenant_id, v_je, v_no, v_l.acct, v_l.side, v_l.amt, v_l.fxc, v_l.fxa, v_l.fxr, left(v_l.memo, 50))
    RETURNING id INTO v_jl;
    -- [0069 DIFF 2/2] optional per-line dimension (journal_line_dimensions are frozen once POSTED)
    IF v_l.dimv IS NOT NULL THEN
      INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id)
      SELECT p_tenant_id, v_jl, dv.dimension_id, dv.id FROM ledger.dimension_values dv
       WHERE dv.tenant_id = p_tenant_id AND dv.id = v_l.dimv;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'PACK_DIMENSION_INVALID: % is not a dimension value of the tenant', v_l.dimv USING ERRCODE = '23503';
      END IF;
    END IF;
  END LOOP;
  -- guard-internal post: balance, period, FX, sign_mode and audit-chain checks of Ring 1 all apply
  PERFORM ledger._post_entry_internal(p_tenant_id, v_je, v_actor, NULL, NULL, true, NULL);
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_JE_POSTED', 'journal_entries', v_je, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'source_table', p_source_table, 'external_ref', p_external_ref, 'entry_mode', v_mode));
  RETURN v_je;
END;
$$;

-- ---------------------------------------------------------------------------
-- 3. Hook dispatchers (parent merges the A/B branches into these bodies)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.r4_before_seal_migration(p_tenant_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FIXED_ASSETS') THEN PERFORM ledger._r4c_before_seal_migration(p_tenant_id); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FINANCE_OPS') THEN PERFORM ledger._r4d_before_seal_migration(p_tenant_id); END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FIXED_ASSETS') THEN PERFORM ledger._r4c_before_disable_pack(p_tenant_id, p_pack_code); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FINANCE_OPS') THEN PERFORM ledger._r4d_before_disable_pack(p_tenant_id, p_pack_code); END IF;
END;
$$;

-- ---------------------------------------------------------------------------
-- 4. Ring 3 cashflow rows — base 0025 text + LOAN_LINE / PAYROLL arms (R4-ADJ-12, torture #36).
--    The arms read through Pack D helpers that return no rows while PACK_FINANCE_OPS is off,
--    so a tenant without the pack gets exactly the Ring 3 result.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._r3_cashflow_rows(p_tenant_id UUID, p_from DATE, p_to DATE)
RETURNS TABLE (source_kind TEXT, source_id UUID, document_id UUID, forecast_item_id UUID,
               cash_date DATE, currency_code CHAR(3), signed_minor BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_from IS NULL OR p_to IS NULL OR p_to < p_from THEN
    RAISE EXCEPTION 'R3_CASHFLOW_WINDOW: % .. % is not a window', p_from, p_to USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  WITH raw AS (
    -- OPEN_700
    SELECT 'OPEN_700'::text sk, d.id sid, d.id did, NULL::uuid fid, COALESCE(d.due_date, d.doc_date) dt, d.currency_code ccy,
           -(CASE WHEN d.currency_code = 'ILS' THEN o.remaining
                  ELSE ledger.round_half_up_div(d.fx_total_minor::numeric * o.remaining, d.total_inc_vat_agorot) END) amt
      FROM ledger.documents d
      CROSS JOIN LATERAL (
        SELECT ledger._r3_doc_ap_open(p_tenant_id, d.id)
               - COALESCE((SELECT sum(a.allocated_gross_agorot) FROM ledger.payment_run_item_allocations a
                             JOIN ledger.payment_run_items i ON i.tenant_id = a.tenant_id AND i.id = a.payment_run_item_id
                             JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
                            WHERE a.tenant_id = p_tenant_id AND a.supplier_document_id = d.id
                              AND r.status = 'APPROVED' AND i.item_status = 'INCLUDED'), 0)::bigint AS remaining) o
     WHERE d.tenant_id = p_tenant_id AND d.doc_type = '700' AND d.status = 'FINALIZED' AND o.remaining > 0
    UNION ALL
    -- RUN_ITEM
    SELECT 'RUN_ITEM', i.id, NULL, NULL, r.payment_date, COALESCE(i.fx_currency_code, 'ILS'),
           -COALESCE(i.fx_net_minor, i.net_payable_agorot)
      FROM ledger.payment_run_items i JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
     WHERE i.tenant_id = p_tenant_id
       AND ((r.status = 'APPROVED' AND i.item_status = 'INCLUDED')
         OR (r.status IN ('DISPATCHED','PARTIALLY_REJECTED') AND i.item_status = 'DISPATCHED' AND r.rail <> 'OUTGOING_CHECK'))
    UNION ALL
    -- RUN_WHT (PAYER-withheld part; leaves once the month's WHT_102_SUPPLIER statutory row exists)
    SELECT 'RUN_WHT', i.id, NULL, NULL,
           ledger._r3_tax_due_date(p_tenant_id, to_char(ledger._r3_item_wht_date(p_tenant_id, i.id), 'YYYYMM')::char(6), 15::smallint),
           'ILS', -i.wht_agorot
      FROM ledger.payment_run_items i JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
     WHERE i.tenant_id = p_tenant_id AND i.wht_agorot > 0 AND i.wht_withheld_by = 'PAYER'
       AND ((r.status = 'APPROVED' AND i.item_status = 'INCLUDED')
         OR (r.status IN ('DISPATCHED','SETTLED','PARTIALLY_REJECTED','FULLY_REJECTED') AND i.item_status IN ('DISPATCHED','SETTLED')))
       AND NOT EXISTS (SELECT 1 FROM ledger.statutory_tax_payments s
                        WHERE s.tenant_id = p_tenant_id AND s.tax_kind = 'WHT_102_SUPPLIER'
                          AND s.report_period_code = to_char(ledger._r3_item_wht_date(p_tenant_id, i.id), 'YYYYMM'))
    UNION ALL
    -- CHECK_OUT
    SELECT 'CHECK_OUT', c.id, NULL, NULL, c.due_date, c.currency_code, -c.amount_minor
      FROM ledger.checks c
     WHERE c.tenant_id = p_tenant_id AND c.direction = 'OUTGOING' AND c.status = 'ISSUED'
    UNION ALL
    -- ACQUIRER
    SELECT 'ACQUIRER', b.id, NULL, NULL, b.settlement_date, 'ILS'::char(3), b.net_deposit_agorot
      FROM ledger.acquirer_settlement_batches b
     WHERE b.tenant_id = p_tenant_id AND b.status = 'EXPECTED'
    UNION ALL
    -- TRANSFER_OUT (INITIATED only: an IN_TRANSIT source leg already left the bank)
    SELECT 'TRANSFER_OUT', t.id, NULL, NULL, t.transfer_date, t.source_currency_code, -t.source_amount_minor
      FROM ledger.treasury_transfers t
     WHERE t.tenant_id = p_tenant_id AND t.status = 'INITIATED'
    UNION ALL
    -- TRANSFER_IN
    SELECT 'TRANSFER_IN', t.id, NULL, NULL, t.transfer_date, t.dest_currency_code, t.dest_amount_minor
      FROM ledger.treasury_transfers t
     WHERE t.tenant_id = p_tenant_id AND t.status IN ('INITIATED','IN_TRANSIT')
    UNION ALL
    -- DEBIT_RUN
    SELECT 'DEBIT_RUN', i.id, NULL, NULL, r.debit_value_date, 'ILS'::char(3), i.debit_agorot
      FROM ledger.masav_debit_run_items i JOIN ledger.masav_debit_runs r ON r.tenant_id = i.tenant_id AND r.id = i.masav_debit_run_id
     WHERE i.tenant_id = p_tenant_id
       AND ((r.status = 'APPROVED' AND i.item_status = 'INCLUDED') OR (r.status = 'DISPATCHED' AND i.item_status = 'DISPATCHED'))
    UNION ALL
    -- STATUTORY
    SELECT 'STATUTORY', s.id, NULL, NULL, s.due_date, 'ILS'::char(3), -s.amount_due_agorot
      FROM ledger.statutory_tax_payments s
     WHERE s.tenant_id = p_tenant_id AND s.status = 'ACCRUED' AND s.amount_due_agorot > 0
    UNION ALL
    -- FORECAST
    SELECT 'FORECAST', f.id, NULL, f.id, f.expected_date, f.currency_code,
           CASE WHEN c.direction = 'INFLOW' THEN f.amount_minor ELSE -f.amount_minor END
      FROM ledger.cashflow_forecast_items f
      JOIN ledger.cashflow_categories c ON c.tenant_id = f.tenant_id AND c.id = f.category_id
     WHERE f.tenant_id = p_tenant_id AND f.status = 'PLANNED'
    UNION ALL
    -- [0069 DIFF] Pack D: LOAN_LINE (R4-ADJ-12) - PLANNED, or POSTED and not yet matched to a bank line (no ACTIVE claim)
    SELECT 'LOAN_LINE', l.source_id, NULL, NULL, l.cash_date, l.currency_code, l.signed_minor
      FROM ledger._r4d_cashflow_loan_rows(p_tenant_id) l
    UNION ALL
    -- [0069 DIFF] Pack D: PAYROLL - POSTED batch, net wages not yet claimed from the bank feed
    SELECT 'PAYROLL', p.source_id, NULL, NULL, p.cash_date, 'ILS'::char(3), p.signed_minor
      FROM ledger._r4d_cashflow_payroll_rows(p_tenant_id) p
  )
  SELECT raw.sk, raw.sid, raw.did, raw.fid, greatest(raw.dt, p_from), raw.ccy, raw.amt
    FROM raw WHERE raw.amt <> 0;
END;
$$;

-- ---------------------------------------------------------------------------
-- 5. Ring 3 income-tax advance — base 0023 text + one predicate (R4-ADJ-10 (4), torture #33):
--    output facts of an entry that credits ASSET_DISPOSAL_CLEARING (a Pack C disposal 305) are not turnover.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.post_tax_advance_accrual(
  p_tenant_id UUID, p_report_code CHAR(6), p_wht_offset_agorot BIGINT DEFAULT 0, p_token_id UUID DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor    UUID;
  v_fps      UUID[];
  v_first    ledger.fiscal_periods%ROWTYPE;
  v_last     ledger.fiscal_periods%ROWTYPE;
  v_rate     ledger.tenant_tax_advance_rates%ROWTYPE;
  v_turnover BIGINT;
  v_advance  BIGINT;
  v_used     BIGINT;
  v_due      BIGINT;
  v_adv      UUID;
  v_pay      UUID;
  v_whtr     UUID;
  v_tok      UUID;
  v_je       UUID;
  v_id       UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_wht_offset_agorot IS NULL OR p_wht_offset_agorot < 0 THEN
    RAISE EXCEPTION 'R3_TAX_ADVANCE_OFFSET_NEGATIVE: the WHT offset is >= 0' USING ERRCODE = '22023';
  END IF;
  v_fps := ledger._r3_report_periods(p_tenant_id, p_report_code);
  SELECT * INTO v_first FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_fps[1];
  SELECT * INTO v_last FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_fps[array_length(v_fps, 1)];
  -- the rate in force on the report's first day: a later notice never reaches back
  SELECT * INTO v_rate FROM ledger.tenant_tax_advance_rates
   WHERE tenant_id = p_tenant_id AND effective_from <= v_first.start_date
     AND (effective_to IS NULL OR effective_to >= v_first.start_date);
  IF v_rate.id IS NULL THEN
    RAISE EXCEPTION 'R3_TAX_ADVANCE_RATE_MISSING: no advance rate in force on %', v_first.start_date USING ERRCODE = 'P0002';
  END IF;
  -- net output turnover ex VAT, self-invoices ('M') excluded
  SELECT COALESCE(sum(jvf.base_agorot), 0) INTO v_turnover
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
   WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps) AND jvf.pcn874_tx_type IN ('S','L','Y','I')
     -- [0069 DIFF] Pack C (R4-ADJ-10): fixed-asset sale proceeds booked to ASSET_DISPOSAL_CLEARING are not turnover
     AND NOT ledger._r4c_is_disposal_fact(p_tenant_id, jvf.id);   -- [0069 DIFF: asset-sale facts are not turnover]
  v_advance := CASE v_rate.advance_mode
                 WHEN 'FIXED_AMOUNT' THEN v_rate.fixed_amount_agorot
                 ELSE GREATEST(ledger.round_half_up_div(v_turnover::numeric * v_rate.rate_bps, 10000), 0) END;
  v_used := LEAST(p_wht_offset_agorot, v_advance);
  v_due  := v_advance - v_used;
  v_adv  := ledger._r3_role_account(p_tenant_id, 'INCOME_TAX_ADVANCES');
  v_pay  := ledger._r3_role_account(p_tenant_id, 'INCOME_TAX_ADVANCES_PAYABLE');
  IF v_used > 0 THEN
    v_whtr := ledger._r3_role_account(p_tenant_id, 'WITHHOLDING_RECEIVABLE');
  END IF;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_last.end_date], ARRAY[v_adv, v_pay] || COALESCE(v_whtr, v_adv));
  PERFORM 1 FROM ledger.statutory_tax_payments                                                      -- 36
   WHERE tenant_id = p_tenant_id AND tax_kind = 'INCOME_TAX_ADVANCE' AND report_period_code = p_report_code FOR UPDATE;
  IF FOUND THEN
    RAISE EXCEPTION 'R3_STATUTORY_EXISTS: the advance for % is already accrued', p_report_code USING ERRCODE = '23505';
  END IF;
  IF p_wht_offset_agorot > 0 THEN
    v_tok := p_token_id;
    PERFORM ledger._r3_consume_token(p_tenant_id, p_token_id, 'POST_TAX_ADVANCE_ACCRUAL', v_last.id, v_actor);   -- 50
  END IF;
  IF v_advance > 0 THEN
    v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'TAX_ADVANCE_ACCRUAL', v_last.end_date, 'Tax advance ' || p_report_code,
      'TREASURY:TAX', 'TAXADV:' || p_report_code,
      jsonb_build_array(
        jsonb_build_object('account_id', v_adv, 'side', 'DEBIT', 'amount', v_advance),
        jsonb_build_object('account_id', v_whtr, 'side', 'CREDIT', 'amount', v_used, 'memo', 'WHT offset'),
        jsonb_build_object('account_id', v_pay, 'side', 'CREDIT', 'amount', v_due)), NULL);
  END IF;
  INSERT INTO ledger.statutory_tax_payments (id, tenant_id, tax_kind, report_period_code, fiscal_period_id, due_day_rule, due_date,
    calculated_turnover_base_agorot, rate_bps_applied, wht_receivable_offset_agorot, amount_due_agorot, accrual_je_id,
    approval_token_id, status, created_by)
  VALUES (v_id, p_tenant_id, 'INCOME_TAX_ADVANCE', p_report_code, v_last.id, 15,
    ledger._r3_tax_due_date(p_tenant_id, p_report_code, 15::smallint), v_turnover, v_rate.rate_bps, v_used, v_due, v_je, v_tok,
    CASE WHEN p_wht_offset_agorot > v_advance THEN 'CARRIED_FORWARD' ELSE 'ACCRUED' END, v_actor);
  RETURN v_id;
END;
$$;

-- ---------------------------------------------------------------------------
-- ownership: guard owns the new helper; nothing for PUBLIC (REPLACEd functions keep their ACLs)
-- ---------------------------------------------------------------------------
ALTER FUNCTION ledger._r4_pack_may_post_locked(uuid,text,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._r4_pack_may_post_locked(uuid,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._r4_pack_may_post_locked(uuid,text,uuid) TO il_erp_guard;
