-- ============================================================================
-- 0164  Ring 3 — FX revaluation of customer AR and supplier credit notes (torture #30)
-- ----------------------------------------------------------------------------
-- 0023's post_fx_revaluation revalued bank / cashbox / other FX balance-sheet
-- lines and the open part of foreign-currency 700s. Customer documents and
-- 710 credit notes in a foreign currency were never revalued: Ring 2 posts
-- their counterparty line in base only, so the FX GL scan cannot see them.
--
-- Replaced (signature, owner and grants unchanged; body copied from
-- pg_get_functiondef on a DB migrated 0001-0114): a new open_docs CTE adds,
-- per foreign-currency 305/310/330/331/340/345 (customer account) and 710
-- (supplier account), the open part of the document's counterparty line at
-- the period end (less ACTIVE INTERNAL matches up to that day) and the same
-- share of its FX total. The 700 logic (ap_docs) is unchanged, so every
-- existing 700 result is identical. Same rate rule, same reversal on day 1,
-- same INTERNAL system match of each revalued account.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.post_fx_revaluation(p_tenant_id uuid, p_period_id uuid, p_source text DEFAULT 'BOI_OFFICIAL'::text, p_token_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $fn$
DECLARE
  v_actor  UUID;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  v_next   ledger.fiscal_periods%ROWTYPE;
  v_fxd    UUID;
  v_rows   JSONB;
  v_total  BIGINT;
  v_lines  JSONB;
  v_rlines JSONB;
  v_accts  UUID[];
  v_tok    UUID;
  v_je     UUID;
  v_rje    UUID;
  v_r      RECORD;
  v_id     UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_source NOT IN ('BOI_OFFICIAL','MANUAL_OVERRIDE') THEN
    RAISE EXCEPTION 'R3_FX_SOURCE_INVALID: %', p_source USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = p_period_id AND period_kind = 'REGULAR';
  IF v_fp.id IS NULL THEN
    RAISE EXCEPTION 'R3_FX_REVAL_PERIOD: % is not a REGULAR period', p_period_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_next FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND period_kind = 'REGULAR' AND (v_fp.end_date + 1) BETWEEN start_date AND end_date;
  IF v_next.id IS NULL OR v_next.gl_status <> 'OPEN' THEN
    RAISE EXCEPTION 'R3_FX_REVAL_NEXT_PERIOD_CLOSED: the reversal day % must be in an OPEN period', v_fp.end_date + 1
      USING ERRCODE = '55000';
  END IF;
  v_fxd := ledger._r3_role_account(p_tenant_id, 'FX_DIFF');

  -- per (account, currency): FX balance, base balance, latest rate of the source within 10 days of the period end.
  -- Bank / cashbox / other balance-sheet accounts: their FX journal lines. Supplier AP: the open part of each
  -- foreign-currency 700 at the period end (Ring 2 posts the 700's AP line in base only), so the NIS
  -- documents of a multi-currency supplier are never touched.
  -- 0164: customer AR (sales invoices and credit notes) and supplier credit notes (710) the same way (open_docs).
  WITH gl AS (
    SELECT jl.account_id, jl.fx_currency_code AS ccy,
           CASE jl.side WHEN 'DEBIT' THEN COALESCE(jl.fx_amount_minor, 0) ELSE -COALESCE(jl.fx_amount_minor, 0) END AS fx_amt,
           CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END AS base_amt
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
      JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id AND ga.account_class IN ('ASSET','LIABILITY')
                                AND ga.subledger_kind NOT IN ('CUSTOMER','SUPPLIER')
     WHERE jl.tenant_id = p_tenant_id AND jl.fx_currency_code IS NOT NULL AND jl.fx_currency_code <> 'ILS'
       AND je.posting_date <= v_fp.end_date
  ), ap_docs AS (
    SELECT s.gl_account_id AS account_id, d.currency_code AS ccy, d.fx_total_minor, d.total_inc_vat_agorot,
           (SELECT COALESCE(sum(jl.base_amount_agorot + COALESCE((
                     SELECT sum(rl.allocated_signed_agorot) FROM ledger.reconciliation_lines rl
                       JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
                      WHERE rl.tenant_id = jl.tenant_id AND rl.journal_line_id = jl.id AND r.status = 'ACTIVE'
                        AND r.recon_layer = 'INTERNAL' AND r.recon_date <= v_fp.end_date), 0)), 0)
              FROM ledger.journal_entries je
              JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                                          AND jl.account_id = s.gl_account_id AND jl.side = 'CREDIT'
             WHERE je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
               AND je.entry_mode = 'SUPPLIER_INVOICE' AND je.posting_date <= v_fp.end_date) AS open_base
      FROM ledger.documents d
      JOIN ledger.suppliers s ON s.tenant_id = d.tenant_id AND s.id = d.supplier_id
     WHERE d.tenant_id = p_tenant_id AND d.doc_type = '700' AND d.currency_code <> 'ILS' AND d.doc_date <= v_fp.end_date
  ), open_docs AS (
    -- 0164 (#30): customer invoices / credit notes (305 310 330 331 340 345) and supplier credit notes (710) in a
    -- foreign currency: the open part of the document's counterparty line at the period end (DEBIT-positive), less
    -- its ACTIVE INTERNAL matches up to that day; the FX open part is the same share of the document's FX total.
    -- Ring 2 posts these counterparty lines in base only, so the gl CTE above never sees them (no double count).
    SELECT x.account_id, x.ccy, x.fx_total_minor, x.line_signed,
           x.line_signed + COALESCE((
             SELECT sum(rl.allocated_signed_agorot) FROM ledger.reconciliation_lines rl
               JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
              WHERE rl.tenant_id = p_tenant_id AND rl.journal_line_id = ANY (x.line_ids) AND r.status = 'ACTIVE'
                AND r.recon_layer = 'INTERNAL' AND r.recon_date <= v_fp.end_date), 0) AS open_signed
      FROM (SELECT cp.gl_account_id AS account_id, d.currency_code AS ccy, abs(d.fx_total_minor) AS fx_total_minor,
                   sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) AS line_signed,
                   array_agg(jl.id) AS line_ids
              FROM ledger.documents d
              JOIN LATERAL (SELECT c.gl_account_id FROM ledger.customers c
                             WHERE c.tenant_id = d.tenant_id AND c.id = d.customer_id AND d.doc_type <> '710'
                            UNION ALL
                            SELECT s.gl_account_id FROM ledger.suppliers s
                             WHERE s.tenant_id = d.tenant_id AND s.id = d.supplier_id AND d.doc_type = '710') cp ON true
              JOIN ledger.journal_entries je ON je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
                                            AND je.entry_mode IN ('SALES_INVOICE','SALES_CREDIT','SUPPLIER_CREDIT')
                                            AND je.posting_date <= v_fp.end_date
              JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id AND jl.account_id = cp.gl_account_id
             WHERE d.tenant_id = p_tenant_id AND d.doc_type IN ('305','310','330','331','340','345','710')
               AND d.currency_code <> 'ILS' AND d.fx_total_minor IS NOT NULL AND d.doc_date <= v_fp.end_date
             GROUP BY cp.gl_account_id, d.id, d.currency_code, d.fx_total_minor) x
  ), bal AS (
    SELECT account_id, ccy, sum(fx_amt) AS fx_bal, sum(base_amt) AS base_bal
      FROM (SELECT account_id, ccy, fx_amt, base_amt FROM gl
            UNION ALL
            SELECT account_id, ccy, -ledger.round_half_up_div(fx_total_minor::numeric * open_base, total_inc_vat_agorot), -open_base
              FROM ap_docs WHERE open_base <> 0 AND total_inc_vat_agorot > 0
            UNION ALL
            SELECT account_id, ccy, ledger.round_half_up_div(fx_total_minor::numeric * open_signed, abs(line_signed)), open_signed
              FROM open_docs WHERE open_signed <> 0 AND line_signed <> 0) u
     GROUP BY account_id, ccy
  ), rated AS (
    SELECT b.*, r.rate_micros, r.rate_unit, r.rate_date
      FROM bal b
      LEFT JOIN LATERAL (SELECT x.rate_micros, x.rate_unit, x.rate_date FROM ledger.fx_rates x
                          WHERE x.tenant_id = p_tenant_id AND x.from_currency = b.ccy AND x.to_currency = 'ILS'
                            AND x.source = p_source AND x.rate_date <= v_fp.end_date AND x.rate_date >= v_fp.end_date - 10
                          ORDER BY x.rate_date DESC LIMIT 1) r ON true
     WHERE b.fx_bal <> 0 OR b.base_bal <> 0
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'account_id', account_id, 'fx_currency_code', ccy, 'fx_balance_minor', fx_bal, 'base_before_agorot', base_bal,
           'rate_micros', rate_micros, 'rate_unit', rate_unit, 'rate_date', rate_date,
           'base_after_agorot', CASE WHEN rate_micros IS NULL THEN NULL
                                     ELSE ledger.convert_fx_to_base(fx_bal::bigint, rate_micros, rate_unit,
                                       (SELECT cu.minor_units FROM ledger.currencies cu WHERE cu.code = ccy), 2::smallint) END)
           ORDER BY account_id, ccy), '[]'::jsonb)
    INTO v_rows FROM rated;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_rows) e WHERE e->'rate_micros' = 'null'::jsonb) THEN
    RAISE EXCEPTION 'R3_FX_RATE_MISSING: no % rate within 10 days before % for %', p_source, v_fp.end_date,
      (SELECT string_agg(DISTINCT e->>'fx_currency_code', ',') FROM jsonb_array_elements(v_rows) e WHERE e->'rate_micros' = 'null'::jsonb)
      USING ERRCODE = 'P0002';
  END IF;
  SELECT jsonb_agg(e || jsonb_build_object('diff_agorot', (e->>'base_after_agorot')::bigint - (e->>'base_before_agorot')::bigint))
    INTO v_rows FROM jsonb_array_elements(v_rows) e;
  SELECT COALESCE(sum((e->>'diff_agorot')::bigint), 0) INTO v_total FROM jsonb_array_elements(COALESCE(v_rows, '[]')) e;
  IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE(v_rows, '[]')) e WHERE (e->>'diff_agorot')::bigint <> 0) THEN
    RAISE EXCEPTION 'R3_FX_REVAL_NOTHING: no foreign-currency balance moved in %', v_fp.period_code USING ERRCODE = 'P0002';
  END IF;
  SELECT jsonb_agg(jsonb_build_object('account_id', e->>'account_id', 'side', 'DEBIT', 'amount', (e->>'diff_agorot')::bigint,
                     'fx_currency_code', e->>'fx_currency_code', 'fx_amount_minor', 0, 'memo', 'FX reval ' || (e->>'fx_currency_code'))),
         jsonb_agg(jsonb_build_object('account_id', e->>'account_id', 'side', 'CREDIT', 'amount', (e->>'diff_agorot')::bigint,
                     'fx_currency_code', e->>'fx_currency_code', 'fx_amount_minor', 0, 'memo', 'FX reval reversal')),
         array_agg((e->>'account_id')::uuid)
    INTO v_lines, v_rlines, v_accts
    FROM jsonb_array_elements(v_rows) e WHERE (e->>'diff_agorot')::bigint <> 0;
  v_lines  := v_lines  || jsonb_build_array(jsonb_build_object('account_id', v_fxd, 'side', 'CREDIT', 'amount', v_total));
  v_rlines := v_rlines || jsonb_build_array(jsonb_build_object('account_id', v_fxd, 'side', 'DEBIT', 'amount', v_total));

  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_fp.end_date, v_fp.end_date + 1], v_accts || v_fxd);
  PERFORM 1 FROM ledger.fx_revaluation_runs                                                         -- 36
   WHERE tenant_id = p_tenant_id AND fiscal_period_id = p_period_id AND status IN ('POSTED','AUTO_REVERSED_NEXT_PERIOD') FOR UPDATE;
  IF FOUND THEN
    RAISE EXCEPTION 'R3_FX_REVAL_EXISTS: % is already revalued', v_fp.period_code USING ERRCODE = '23505';
  END IF;
  IF p_source = 'MANUAL_OVERRIDE' THEN
    v_tok := p_token_id;
    PERFORM ledger._r3_consume_token(p_tenant_id, p_token_id, 'APPROVE_FX_REVAL', p_period_id, v_actor);   -- 50
  END IF;
  v_je  := ledger._r3_post_je(p_tenant_id, v_actor, 'FX_REVAL', v_fp.end_date, 'FX revaluation ' || v_fp.period_code,
             'TREASURY:FXREVAL', 'FXREVAL:' || v_id, v_lines, NULL);
  v_rje := ledger._r3_post_je(p_tenant_id, v_actor, 'FX_REVAL', v_fp.end_date + 1, 'FX revaluation reversal ' || v_fp.period_code,
             'TREASURY:FXREVAL', 'FXREVALREV:' || v_id, v_rlines, NULL);
  INSERT INTO ledger.fx_revaluation_runs (id, tenant_id, fiscal_period_id, as_of_date, fx_rate_source, status,
    total_unrealized_gain_loss_agorot, reval_je_id, auto_reverse_on_date, auto_reverse_je_id, account_breakdown,
    approval_token_id, posted_by, posted_at)
  VALUES (v_id, p_tenant_id, p_period_id, v_fp.end_date, p_source, 'POSTED', v_total, v_je, v_fp.end_date + 1, v_rje, v_rows,
    v_tok, v_actor, now());
  -- each revalued account: the reval line and its reversal are matched INTERNAL on day 1 (never left for the bank)
  FOR v_r IN SELECT a.account_id, a.id AS l1, b.id AS l2, a.side AS s1, a.base_amount_agorot AS amt
               FROM ledger.journal_lines a
               JOIN ledger.journal_lines b ON b.tenant_id = a.tenant_id AND b.journal_entry_id = v_rje AND b.account_id = a.account_id
                AND b.fx_currency_code = a.fx_currency_code
              WHERE a.tenant_id = p_tenant_id AND a.journal_entry_id = v_je AND a.account_id <> v_fxd
              ORDER BY a.account_id, a.fx_currency_code
  LOOP
    PERFORM ledger._r3_system_recon(p_tenant_id, v_r.account_id, v_fp.end_date + 1, 'FX_REVAL', v_id, v_actor,
      jsonb_build_array(
        jsonb_build_object('journal_line_id', v_r.l1, 'allocated_signed_agorot', CASE v_r.s1 WHEN 'DEBIT' THEN v_r.amt ELSE -v_r.amt END),
        jsonb_build_object('journal_line_id', v_r.l2, 'allocated_signed_agorot', CASE v_r.s1 WHEN 'DEBIT' THEN -v_r.amt ELSE v_r.amt END)));
  END LOOP;
  RETURN v_id;
END;
$fn$;
