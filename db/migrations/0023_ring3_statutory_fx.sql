-- ============================================================================
-- 0023 — Ring 3 statutory taxes, VAT filings, FX revaluation (#12 #30 #31 #32)
-- ============================================================================
--   close_vat_period_with_settlement  VAT_PERIODIC from journal_vat_facts only, after every period of the
--                                     report is VAT-LOCKED; whole shekels per fact (PCN874 records), the sum of
--                                     the differences to VAT_ROUNDING; every VAT line must equal its facts;
--                                     due = first tax business day >= the 23rd of the next month
--   record_vat_filing                 ORIGINAL (seq 1) / AMENDMENT (seq > 1) against a PCN874 export;
--                                     the previous filing becomes SUPERSEDED_BY_AMENDMENT
--   post_tax_advance_accrual          income-tax advance from tenant_tax_advance_rates (PERCENT_OF_TURNOVER on
--                                     net output turnover without 'M', or FIXED_AMOUNT), minus the WHT
--                                     receivable offset; offset > advance => CARRIED_FORWARD
--   record_statutory_tax_payment      pays an ACCRUED row from one bank line (STATUTORY_PAYMENT claim; a run
--                                     or any other owner on the same line => R3_CLAIM_OWNER_CONFLICT, #12)
--   post_fx_revaluation               one run per period, latest rate <= period end (10-day window), per
--                                     (account, currency): FX lines of balance-sheet accounts (banks, cashboxes)
--                                     plus the open part of foreign-currency 700s on the supplier AP account,
--                                     FX_REVAL + positive reversal on day 1 of the next period (must be OPEN),
--                                     each pair matched INTERNAL; MANUAL_OVERRIDE needs APPROVE_FX_REVAL
--   void_fx_revaluation               same-period void (VOID_FX_REVAL token), frees the period for a rerun
-- Lock order: _r3_prelock (1-5) -> feed tx (35) -> statutory / vat_filings / fx runs (36) -> recons (38)
--             -> tokens (50) -> JEs (51..54).
-- ============================================================================

-- reconciliations may now name an FX revaluation as their business origin
ALTER TABLE ledger.reconciliations DROP CONSTRAINT IF EXISTS reconciliations_origin_kind_check;
ALTER TABLE ledger.reconciliations ADD CONSTRAINT reconciliations_origin_kind_check
  CHECK (origin_kind IN ('MANUAL','PAYMENT_RUN','CARD_CYCLE','ACQUIRER_BATCH','TREASURY_TRANSFER',
                         'CHECK_MATURITY','CHECK_BOUNCE','STATUTORY_PAYMENT','BANK_FEE','FX_REVAL'));

-- §1. helpers ---------------------------------------------------------------------
-- first tax business day on or after the given day of the month after the report month
CREATE FUNCTION ledger._r3_tax_due_date(p_tenant_id UUID, p_report_code CHAR(6), p_day SMALLINT)
RETURNS DATE
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_base DATE;
  v_due  DATE;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_base := (to_date(p_report_code, 'YYYYMM') + INTERVAL '1 month')::date + (p_day - 1);
  SELECT min(day) INTO v_due FROM ledger.business_calendar
   WHERE day >= v_base AND day < v_base + 15 AND is_tax_business_day;
  IF v_due IS NULL THEN
    RAISE EXCEPTION 'R3_CALENDAR_MISSING: business_calendar has no tax business day from %', v_base USING ERRCODE = 'P0002';
  END IF;
  RETURN v_due;
END;
$$;

-- REGULAR periods of a VAT report code; all must be VAT-LOCKED
CREATE FUNCTION ledger._r3_report_periods(p_tenant_id UUID, p_report_code CHAR(6))
RETURNS UUID[]
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_ids  UUID[];
  v_open INTEGER;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT array_agg(id ORDER BY start_date), count(*) FILTER (WHERE vat_status <> 'LOCKED')
    INTO v_ids, v_open
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND period_kind = 'REGULAR' AND vat_report_period = p_report_code;
  IF v_ids IS NULL THEN
    RAISE EXCEPTION 'R3_VAT_REPORT_UNKNOWN: no fiscal period reports VAT as %', p_report_code USING ERRCODE = 'P0002';
  END IF;
  IF v_open > 0 THEN
    RAISE EXCEPTION 'R3_VAT_PERIOD_NOT_LOCKED: % period(s) of report % are not VAT-LOCKED', v_open, p_report_code
      USING ERRCODE = '55000';
  END IF;
  RETURN v_ids;
END;
$$;

-- §2. VAT periodic settlement ---------------------------------------------------------
CREATE FUNCTION ledger.close_vat_period_with_settlement(p_tenant_id UUID, p_report_code CHAR(6))
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor   UUID;
  v_fps     UUID[];
  v_last    ledger.fiscal_periods%ROWTYPE;
  v_clear   UUID;
  v_round   UUID;
  v_net     BIGINT;
  v_due     BIGINT;
  v_count   INTEGER;
  v_stray   INTEGER;
  v_lines   JSONB;
  v_accts   UUID[];
  v_je      UUID;
  v_id      UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  v_fps := ledger._r3_report_periods(p_tenant_id, p_report_code);
  SELECT * INTO v_last FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_fps[array_length(v_fps, 1)];
  v_clear := ledger._r3_role_account(p_tenant_id, 'VAT_CLEARING');
  v_round := ledger._r3_role_account(p_tenant_id, 'VAT_ROUNDING');

  -- signed payable per fact: OUTPUT facts owe their VAT, INPUT facts recover their deductible part.
  -- PCN874 carries whole shekels per record, so each fact is rounded on its own (half up, sign kept)
  -- and the sum of those differences goes to VAT_ROUNDING (bounded by 50 agorot x fact count).
  SELECT count(*)::int,
         COALESCE(sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN jvf.vat_total_agorot ELSE -jvf.vat_deductible_agorot END), 0),
         COALESCE(sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN ledger.round_half_up_div(jvf.vat_total_agorot, 100)
                           ELSE -ledger.round_half_up_div(jvf.vat_deductible_agorot, 100) END), 0) * 100
    INTO v_count, v_net, v_due
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
   WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps);
  IF EXISTS (SELECT 1 FROM ledger.journal_vat_facts jvf
               JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
              WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps)
                AND jvf.vat_line_id IS NULL AND (jvf.vat_total_agorot <> 0)) THEN
    RAISE EXCEPTION 'R3_VAT_FACT_NO_LINE: a VAT fact with tax has no GL line' USING ERRCODE = '23514';
  END IF;
  -- each VAT line equals the facts written on it (a hand-made or edited fact cannot move the payable) ...
  SELECT count(*) INTO v_stray
    FROM (SELECT jl.id,
                 max(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) AS line_dr,
                 sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN -jvf.vat_total_agorot ELSE jvf.vat_deductible_agorot END) AS fact_dr
            FROM ledger.journal_vat_facts jvf
            JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
            JOIN ledger.journal_lines jl ON jl.tenant_id = jvf.tenant_id AND jl.id = jvf.vat_line_id
           WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps)
           GROUP BY jl.id) x
   WHERE x.line_dr <> x.fact_dr;
  IF v_stray > 0 THEN
    RAISE EXCEPTION 'R3_VAT_GL_FACTS_MISMATCH: % VAT line(s) in report % differ from their journal_vat_facts', v_stray, p_report_code
      USING ERRCODE = '23514';
  END IF;
  -- ... and no VAT-account line in these periods lacks facts (manual VAT postings); only this kernel's own
  -- earlier settlements (the JE a statutory_tax_payments row records) are exempt
  SELECT count(*) INTO v_stray
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
    JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
   WHERE jl.tenant_id = p_tenant_id AND je.fiscal_period_id = ANY (v_fps)
     AND ga.system_role IN ('VAT_OUTPUT','VAT_INPUT_OTHER','VAT_INPUT_EQUIPMENT','VAT_INPUT_IMPORT_OTHER','VAT_INPUT_IMPORT_EQUIPMENT')
     AND NOT EXISTS (SELECT 1 FROM ledger.journal_vat_facts jvf WHERE jvf.tenant_id = jl.tenant_id AND jvf.vat_line_id = jl.id)
     AND NOT EXISTS (SELECT 1 FROM ledger.statutory_tax_payments sp
                      WHERE sp.tenant_id = je.tenant_id AND sp.tax_kind = 'VAT_PERIODIC' AND sp.accrual_je_id = je.id);
  IF v_stray > 0 THEN
    RAISE EXCEPTION 'R3_VAT_GL_FACTS_MISMATCH: % VAT-account line(s) in report % carry no journal_vat_facts', v_stray, p_report_code
      USING ERRCODE = '23514';
  END IF;

  -- closing lines: each VAT account back to zero, payable (or refund) to VAT_CLEARING, rounding to VAT_ROUNDING
  SELECT COALESCE(jsonb_agg(jsonb_build_object('account_id', a.account_id, 'side', 'CREDIT', 'amount', a.dr) ORDER BY a.account_id), '[]'::jsonb),
         COALESCE(array_agg(a.account_id), '{}')
    INTO v_lines, v_accts
    FROM (SELECT jl.account_id,
                 sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN -jvf.vat_total_agorot ELSE jvf.vat_deductible_agorot END) AS dr
            FROM ledger.journal_vat_facts jvf
            JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
            JOIN ledger.journal_lines jl ON jl.tenant_id = jvf.tenant_id AND jl.id = jvf.vat_line_id
           WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps)
           GROUP BY jl.account_id) a;
  v_lines := v_lines
    || jsonb_build_array(jsonb_build_object('account_id', v_clear, 'side', 'CREDIT', 'amount', v_due, 'memo', 'VAT ' || p_report_code))
    || jsonb_build_array(jsonb_build_object('account_id', v_round, 'side', 'DEBIT', 'amount', v_due - v_net, 'memo', 'VAT rounding'));

  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_last.end_date], v_accts || v_clear || v_round);
  PERFORM 1 FROM ledger.statutory_tax_payments                                                      -- 36
   WHERE tenant_id = p_tenant_id AND tax_kind = 'VAT_PERIODIC' AND report_period_code = p_report_code FOR UPDATE;
  IF FOUND THEN
    RAISE EXCEPTION 'R3_STATUTORY_EXISTS: VAT for % is already settled', p_report_code USING ERRCODE = '23505';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_lines) e WHERE (e->>'amount')::bigint <> 0) THEN
    v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'VAT_SETTLEMENT', v_last.end_date, 'VAT settlement ' || p_report_code,
      'TREASURY:VAT', 'VAT:' || p_report_code, v_lines, NULL);
  END IF;
  INSERT INTO ledger.statutory_tax_payments (id, tenant_id, tax_kind, report_period_code, fiscal_period_id, due_day_rule, due_date,
    vat_fact_count, vat_rounding_diff_agorot, amount_due_agorot, accrual_je_id, status, created_by)
  VALUES (v_id, p_tenant_id, 'VAT_PERIODIC', p_report_code, v_last.id, 23, ledger._r3_tax_due_date(p_tenant_id, p_report_code, 23::smallint),
    v_count, v_due - v_net, v_due, v_je, 'ACCRUED', v_actor);
  RETURN v_id;
END;
$$;

-- §3. VAT filings ----------------------------------------------------------------------
CREATE FUNCTION ledger.record_vat_filing(p_tenant_id UUID, p_report_code CHAR(6), p_export_id UUID, p_portal_receipt_ref TEXT)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_fps   UUID[];
  v_from  DATE;
  v_to    DATE;
  v_exp   ledger.statutory_exports%ROWTYPE;
  v_sp    ledger.statutory_tax_payments%ROWTYPE;
  v_seq   SMALLINT;
  v_prev  UUID;
  v_id    UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF COALESCE(btrim(p_portal_receipt_ref), '') = '' THEN
    RAISE EXCEPTION 'R3_VAT_FILING_RECEIPT_REQUIRED: a filing records the portal receipt' USING ERRCODE = '22023';
  END IF;
  v_fps := ledger._r3_report_periods(p_tenant_id, p_report_code);
  SELECT min(start_date), max(end_date) INTO v_from, v_to FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = ANY (v_fps);
  SELECT * INTO v_exp FROM ledger.statutory_exports WHERE tenant_id = p_tenant_id AND id = p_export_id;
  IF v_exp.id IS NULL OR v_exp.export_type <> 'PCN874' OR v_exp.period_from <> v_from OR v_exp.period_to <> v_to THEN
    RAISE EXCEPTION 'R3_VAT_FILING_EXPORT: the filing needs a PCN874 export of exactly % .. %', v_from, v_to USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_to], '{}');
  SELECT * INTO v_sp FROM ledger.statutory_tax_payments                                             -- 36
   WHERE tenant_id = p_tenant_id AND tax_kind = 'VAT_PERIODIC' AND report_period_code = p_report_code FOR SHARE;
  IF v_sp.id IS NULL THEN
    RAISE EXCEPTION 'R3_VAT_NOT_SETTLED: settle VAT % before filing it', p_report_code USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.vat_filings WHERE tenant_id = p_tenant_id AND report_period_code = p_report_code
   ORDER BY filing_seq FOR UPDATE;                                                                  -- 36
  IF EXISTS (SELECT 1 FROM ledger.vat_filings WHERE tenant_id = p_tenant_id AND report_period_code = p_report_code
               AND statutory_export_id = p_export_id) THEN
    RAISE EXCEPTION 'R3_VAT_AMENDMENT_SAME_EXPORT: an amendment needs a new PCN874 export' USING ERRCODE = '23505';
  END IF;
  SELECT COALESCE(max(filing_seq), 0) + 1 INTO v_seq FROM ledger.vat_filings
   WHERE tenant_id = p_tenant_id AND report_period_code = p_report_code;
  SELECT id INTO v_prev FROM ledger.vat_filings
   WHERE tenant_id = p_tenant_id AND report_period_code = p_report_code AND status <> 'SUPERSEDED_BY_AMENDMENT';
  IF v_prev IS NOT NULL THEN
    UPDATE ledger.vat_filings SET status = 'SUPERSEDED_BY_AMENDMENT' WHERE tenant_id = p_tenant_id AND id = v_prev;
  END IF;
  INSERT INTO ledger.vat_filings (id, tenant_id, report_period_code, filing_seq, filing_kind, fiscal_period_id, statutory_export_id,
    statutory_tax_payment_id, settlement_je_id, net_vat_payable_agorot, carry_forward_credit_agorot,
    portal_receipt_ref, filed_at, filed_by, status)
  VALUES (v_id, p_tenant_id, p_report_code, v_seq, CASE WHEN v_seq = 1 THEN 'ORIGINAL' ELSE 'AMENDMENT' END,
    v_sp.fiscal_period_id, p_export_id, v_sp.id, v_sp.accrual_je_id, v_sp.amount_due_agorot, GREATEST(-v_sp.amount_due_agorot, 0),
    left(p_portal_receipt_ref, 60), now(), v_actor, 'FILED');
  RETURN v_id;
END;
$$;

-- §4. income-tax advance ------------------------------------------------------------------
-- An offset is the one hand-typed number in the calculation, so a non-zero offset needs a
-- POST_TAX_ADVANCE_ACCRUAL token (target = the report's last fiscal period).
CREATE FUNCTION ledger.post_tax_advance_accrual(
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
   WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps) AND jvf.pcn874_tx_type IN ('S','L','Y','I');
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

-- §5. statutory payment from a bank line -----------------------------------------------------
CREATE FUNCTION ledger.record_statutory_tax_payment(p_tenant_id UUID, p_statutory_id UUID, p_feed_tx_id UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_sp    ledger.statutory_tax_payments%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_bank  UUID;
  v_liab  UUID;
  v_je    UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_sp FROM ledger.statutory_tax_payments WHERE tenant_id = p_tenant_id AND id = p_statutory_id;
  IF v_sp.id IS NULL THEN
    RAISE EXCEPTION 'R3_STATUTORY_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_tx.bank_account_id;
  IF v_tx.id IS NULL OR v_bank IS NULL OR v_tx.currency_code <> 'ILS' OR v_tx.tx_status <> 'BOOKED' OR v_tx.quarantined
     OR v_tx.overlap_status NOT IN ('UNIQUE_OK','CONFIRMED_DISTINCT') THEN
    RAISE EXCEPTION 'R3_STATUTORY_BANK_LINE: a statutory payment needs a clean booked ILS bank line' USING ERRCODE = '23514';
  END IF;
  v_liab := ledger._r3_role_account(p_tenant_id,
              CASE v_sp.tax_kind WHEN 'VAT_PERIODIC' THEN 'VAT_CLEARING'
                                 WHEN 'INCOME_TAX_ADVANCE' THEN 'INCOME_TAX_ADVANCES_PAYABLE'
                                 ELSE 'UNSUPPORTED_' || v_sp.tax_kind END);
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_tx.booking_date], ARRAY[v_liab, v_bank]);
  PERFORM 1 FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id FOR SHARE;   -- 35
  SELECT * INTO v_sp FROM ledger.statutory_tax_payments WHERE tenant_id = p_tenant_id AND id = p_statutory_id FOR UPDATE;  -- 36
  IF v_sp.status <> 'ACCRUED' OR v_sp.amount_due_agorot = 0 THEN
    RAISE EXCEPTION 'R3_STATUTORY_NOT_ACCRUED: % % is %', v_sp.tax_kind, v_sp.report_period_code, v_sp.status USING ERRCODE = '55000';
  END IF;
  IF v_tx.direction <> (CASE WHEN v_sp.amount_due_agorot > 0 THEN 'OUTFLOW' ELSE 'INFLOW' END)
     OR v_tx.amount_minor <> abs(v_sp.amount_due_agorot) THEN
    RAISE EXCEPTION 'R3_STATUTORY_AMOUNT_MISMATCH: % due %, bank line % %', v_sp.tax_kind, v_sp.amount_due_agorot, v_tx.direction, v_tx.amount_minor
      USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, statutory_payment_id, claimed_signed_minor, claimed_signed_base_agorot)
  VALUES (p_tenant_id, p_feed_tx_id, 'STATUTORY_PAYMENT', p_statutory_id, -v_sp.amount_due_agorot, -v_sp.amount_due_agorot);
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'TAX_PAYMENT', v_tx.booking_date,
    v_sp.tax_kind || ' ' || v_sp.report_period_code, 'TREASURY:TAX', 'STATPAY:' || p_statutory_id,
    jsonb_build_array(
      jsonb_build_object('account_id', v_liab, 'side', 'DEBIT', 'amount', v_sp.amount_due_agorot),
      jsonb_build_object('account_id', v_bank, 'side', 'CREDIT', 'amount', v_sp.amount_due_agorot)), NULL);
  UPDATE ledger.statutory_tax_payments SET status = 'PAID_RECONCILED', payment_je_id = v_je, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_statutory_id;
  RETURN v_je;
END;
$$;

-- §6. FX revaluation ----------------------------------------------------------------------------
CREATE FUNCTION ledger.post_fx_revaluation(
  p_tenant_id UUID, p_period_id UUID, p_source TEXT DEFAULT 'BOI_OFFICIAL', p_token_id UUID DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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
  ), bal AS (
    SELECT account_id, ccy, sum(fx_amt) AS fx_bal, sum(base_amt) AS base_bal
      FROM (SELECT account_id, ccy, fx_amt, base_amt FROM gl
            UNION ALL
            SELECT account_id, ccy, -ledger.round_half_up_div(fx_total_minor::numeric * open_base, total_inc_vat_agorot), -open_base
              FROM ap_docs WHERE open_base <> 0 AND total_inc_vat_agorot > 0) u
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
$$;

CREATE FUNCTION ledger.void_fx_revaluation(p_tenant_id UUID, p_run_id UUID, p_token_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_run   ledger.fx_revaluation_runs%ROWTYPE;
  v_fp    ledger.fiscal_periods%ROWTYPE;
  v_rec   UUID;
  v_l1    JSONB;
  v_l2    JSONB;
  v_s1    UUID;
  v_s2    UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.fx_revaluation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  IF v_run.id IS NULL THEN
    RAISE EXCEPTION 'R3_FX_REVAL_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_run.fiscal_period_id;
  -- flipped copies of both entries, each on its own date (positive lines, not STORNO)
  SELECT jsonb_agg(jsonb_build_object('account_id', account_id, 'side', CASE side WHEN 'DEBIT' THEN 'CREDIT' ELSE 'DEBIT' END,
           'amount', base_amount_agorot, 'fx_currency_code', fx_currency_code, 'fx_amount_minor', fx_amount_minor, 'memo', 'FX reval void') ORDER BY line_no)
    INTO v_l1 FROM ledger.journal_lines WHERE tenant_id = p_tenant_id AND journal_entry_id = v_run.reval_je_id;
  SELECT jsonb_agg(jsonb_build_object('account_id', account_id, 'side', CASE side WHEN 'DEBIT' THEN 'CREDIT' ELSE 'DEBIT' END,
           'amount', base_amount_agorot, 'fx_currency_code', fx_currency_code, 'fx_amount_minor', fx_amount_minor, 'memo', 'FX reval void') ORDER BY line_no)
    INTO v_l2 FROM ledger.journal_lines WHERE tenant_id = p_tenant_id AND journal_entry_id = v_run.auto_reverse_je_id;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_run.as_of_date, v_run.auto_reverse_on_date],
    ARRAY(SELECT DISTINCT (e->>'account_id')::uuid FROM jsonb_array_elements(v_l1) e));
  SELECT * INTO v_run FROM ledger.fx_revaluation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;   -- 36
  IF v_run.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R3_FX_REVAL_NOT_POSTED: run is %', v_run.status USING ERRCODE = '55000';
  END IF;
  FOR v_rec IN SELECT id FROM ledger.reconciliations                                                 -- 38
                WHERE tenant_id = p_tenant_id AND origin_kind = 'FX_REVAL' AND origin_id = p_run_id AND status = 'ACTIVE'
                ORDER BY id FOR UPDATE
  LOOP
    PERFORM ledger._r3_cancel_system_recon(p_tenant_id, v_rec, v_actor);
  END LOOP;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_token_id, 'VOID_FX_REVAL', p_run_id, v_actor);  -- 50
  v_s1 := ledger._r3_post_je(p_tenant_id, v_actor, 'FX_REVAL', v_run.as_of_date, 'FX revaluation void ' || v_fp.period_code,
            'TREASURY:FXREVAL', 'FXREVALVOID:' || p_run_id, v_l1, NULL);
  v_s2 := ledger._r3_post_je(p_tenant_id, v_actor, 'FX_REVAL', v_run.auto_reverse_on_date, 'FX reversal void ' || v_fp.period_code,
            'TREASURY:FXREVAL', 'FXREVALREVVOID:' || p_run_id, v_l2, NULL);
  UPDATE ledger.fx_revaluation_runs
     SET status = 'VOIDED_SAME_PERIOD', void_storno_je_id = v_s1, void_auto_reverse_storno_je_id = v_s2,
         void_approval_token_id = p_token_id, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
END;
$$;

-- ============================================================================
-- §Z. ownership, PUBLIC revoke, grants
-- ============================================================================
DO $$
DECLARE f RECORD;
BEGIN
  FOR f IN SELECT p.oid::regprocedure AS sig FROM pg_proc p
            WHERE p.pronamespace = 'ledger'::regnamespace
              AND p.proname IN ('_r3_tax_due_date','_r3_report_periods','close_vat_period_with_settlement','record_vat_filing',
                                'post_tax_advance_accrual','record_statutory_tax_payment','post_fx_revaluation','void_fx_revaluation')
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION
  ledger._r3_tax_due_date(UUID, CHAR(6), SMALLINT), ledger._r3_report_periods(UUID, CHAR(6))
TO il_erp_guard;
GRANT EXECUTE ON FUNCTION
  ledger.close_vat_period_with_settlement(UUID, CHAR(6)), ledger.record_vat_filing(UUID, CHAR(6), UUID, TEXT),
  ledger.post_tax_advance_accrual(UUID, CHAR(6), BIGINT, UUID), ledger.record_statutory_tax_payment(UUID, UUID, UUID),
  ledger.post_fx_revaluation(UUID, UUID, TEXT, UUID), ledger.void_fx_revaluation(UUID, UUID, UUID)
TO il_erp_tier3_post, il_erp_guard;
