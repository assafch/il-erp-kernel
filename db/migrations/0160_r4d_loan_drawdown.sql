-- 0160 — Ring 4 Pack D: loan drawdown (spec §2ה #43 origination_je_id, R4-ADJ-11 LOAN_DRAWDOWN claim / origin).
-- One drawdown per loan card: the spec has one origination entry per loan and uq_claim_loan_active allows one
-- ACTIVE LOAN_DRAWDOWN claim per loan, so a multi-tranche facility is several loan cards (see TORTURE-MAP-D3.md).
--
--   post_loan_drawdown()            the lender pays the principal (less an up-front fee) into the loan bank account:
--                                   DR bank (net) / DR fee / CR principal (gross, FX loans carry the FX amount so the
--                                   repayment can relieve it at its carrying value). An employee loan (3(ט)) is the
--                                   other way round: DR principal (asset) / CR bank. Sets loans.origination_je_id.
--   match_loan_drawdown_bank_line() ties the drawdown to its bank line (one LOAN_DRAWDOWN claim, exact amount).
--   trg_r4d_04_loan_line_funded     an instalment posts only on a funded loan: drawn, or a cutover (opening) balance.
--
-- Additive only: new functions, one new trigger, one allowlist row (PACK_FINANCE_OPS may post GENERAL — there is no
-- LOAN_DRAWDOWN entry_mode and the entry_mode CHECK is not rewritten here). No existing function is replaced.
-- No approval-token action exists for a drawdown (approval_tokens CHECK is frozen for this lane): maker-checker
-- instead — the loan card's author may not post its drawdown unless the tenant is in solo_owner_mode.

INSERT INTO ledger._r4_pack_entry_modes (pack_code, entry_mode) VALUES ('PACK_FINANCE_OPS', 'GENERAL')
ON CONFLICT DO NOTHING;

-- ---------------------------------------------------------------------------
-- post_loan_drawdown
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.post_loan_drawdown(
  p_tenant_id UUID, p_loan_id UUID, p_value_date DATE, p_amount_minor BIGINT, p_fee_minor BIGINT,
  p_fx_rate_micros BIGINT, p_fx_rate_unit INTEGER)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor   UUID;
  v_loan    ledger.loans%ROWTYPE;
  v_bank_gl UUID;
  v_emp     BOOLEAN;
  v_fx      BOOLEAN;
  v_mu      SMALLINT;
  v_solo    BOOLEAN;
  v_sched   BIGINT;
  v_net     BIGINT;
  v_prn_b   BIGINT;
  v_bank_b  BIGINT;
  v_fee_b   BIGINT;
  v_fee_acc UUID;
  v_lines   JSONB := '[]'::jsonb;
  v_je      UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = p_loan_id;
  IF v_loan.id IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_NOT_FOUND: %', p_loan_id USING ERRCODE = 'P0002';
  END IF;
  SELECT gl_account_id INTO v_bank_gl FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_loan.bank_account_id;
  IF v_bank_gl IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_NO_BANK: loan % has no bank account to receive the drawdown', v_loan.loan_no USING ERRCODE = '22023';
  END IF;
  v_emp := v_loan.loan_kind = 'EMPLOYEE_LOAN_3T';
  v_fx  := v_loan.currency_code <> 'ILS';
  IF p_value_date IS NULL OR p_amount_minor IS NULL OR p_fee_minor IS NULL OR p_amount_minor <= 0 OR p_fee_minor < 0
     OR p_fee_minor >= p_amount_minor THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_ARGS: value date, amount > 0 and 0 <= fee < amount are required' USING ERRCODE = '22023';
  END IF;
  IF v_emp AND p_fee_minor <> 0 THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_ARGS: an employee loan (3(ט)) carries no lender fee' USING ERRCODE = '22023';
  END IF;
  IF v_fx AND (p_fx_rate_micros IS NULL OR p_fx_rate_unit IS NULL OR p_fx_rate_micros <= 0 OR p_fx_rate_unit NOT IN (1, 100, 1000)) THEN
    RAISE EXCEPTION 'R4D_LOAN_FX_RATE_REQUIRED: a % drawdown needs the value-date rate and its unit (1/100/1000)', v_loan.currency_code
      USING ERRCODE = '22023';
  END IF;
  IF NOT v_fx AND (p_fx_rate_micros IS NOT NULL OR p_fx_rate_unit IS NOT NULL) THEN
    RAISE EXCEPTION 'R4D_LOAN_FX_RATE_UNEXPECTED: an ILS drawdown takes no rate' USING ERRCODE = '22023';
  END IF;
  v_fee_acc := COALESCE(v_loan.fee_gl_account_id, v_loan.interest_expense_gl_account_id);

  -- lock order: ranks 1-5 + 17 (r4_prelock), then the loan (rank 34), then its schedule, then the JE
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[p_value_date],
    ARRAY(SELECT x FROM unnest(ARRAY[v_loan.principal_gl_account_id, v_bank_gl,
                                     CASE WHEN p_fee_minor > 0 THEN v_fee_acc END]) x WHERE x IS NOT NULL));
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = p_loan_id FOR NO KEY UPDATE;
  IF v_loan.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'R4D_LOAN_NOT_ACTIVE: loan % is %', v_loan.loan_no, v_loan.status USING ERRCODE = '55000';
  END IF;
  IF v_loan.origination_je_id IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_ALREADY_DRAWN: loan % was drawn by entry %; a further tranche is a new loan card',
      v_loan.loan_no, v_loan.origination_je_id USING ERRCODE = '55000';
  END IF;
  IF v_loan.opening_remaining_principal_minor IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_CUTOVER_NO_DRAWDOWN: loan % was loaded at cutover (opening balance); it was drawn before the books opened',
      v_loan.loan_no USING ERRCODE = '55000';
  END IF;
  IF p_amount_minor <> v_loan.principal_original_minor THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_AMOUNT: loan % is % %, the drawdown says %', v_loan.loan_no, v_loan.principal_original_minor,
      v_loan.currency_code, p_amount_minor USING ERRCODE = '23514';
  END IF;
  IF p_value_date < v_loan.start_date OR p_value_date >= v_loan.maturity_date THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_DATE: % is outside the loan term % .. %', p_value_date, v_loan.start_date, v_loan.maturity_date
      USING ERRCODE = '23514';
  END IF;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF NOT COALESCE(v_solo, false) AND v_actor = v_loan.created_by THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_SELF_APPROVAL: the author of loan % may not post its drawdown', v_loan.loan_no USING ERRCODE = '42501';
  END IF;
  -- the repayment schedule must exist and repay exactly what is drawn, every instalment after the value date
  PERFORM 1 FROM ledger.loan_amortization_lines
   WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id ORDER BY installment_no FOR UPDATE;
  IF EXISTS (SELECT 1 FROM ledger.loan_amortization_lines
              WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id AND status IN ('POSTED','RECONCILED')) THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_AFTER_REPAYMENT: loan % already has posted instalments', v_loan.loan_no USING ERRCODE = '55000';
  END IF;
  SELECT COALESCE(sum(principal_minor), 0) INTO v_sched FROM ledger.loan_amortization_lines
   WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id AND status = 'PLANNED';
  IF v_sched <> p_amount_minor THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_SCHEDULE_INCOMPLETE: the schedule of % repays % of the % drawn', v_loan.loan_no, v_sched, p_amount_minor
      USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.loan_amortization_lines
              WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id AND status = 'PLANNED' AND due_date <= p_value_date) THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_SCHEDULE_DATE: an instalment of % falls due on or before the drawdown date %', v_loan.loan_no, p_value_date
      USING ERRCODE = '23514';
  END IF;

  v_net := p_amount_minor - p_fee_minor;
  IF v_fx THEN
    SELECT minor_units INTO v_mu FROM ledger.currencies WHERE code = v_loan.currency_code;
    v_prn_b  := ledger.convert_fx_to_base(p_amount_minor, p_fx_rate_micros, p_fx_rate_unit, v_mu, 2::smallint);
    v_bank_b := ledger.convert_fx_to_base(v_net, p_fx_rate_micros, p_fx_rate_unit, v_mu, 2::smallint);
  ELSE
    v_prn_b := p_amount_minor; v_bank_b := v_net;
  END IF;
  v_fee_b := v_prn_b - v_bank_b;                -- the fee line absorbs the conversion agora
  IF v_prn_b <= 0 OR v_bank_b <= 0 THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_ARGS: the drawdown converts to % agorot', v_prn_b USING ERRCODE = '22023';
  END IF;

  v_lines := v_lines || jsonb_strip_nulls(jsonb_build_object('account_id', v_bank_gl,
    'side', CASE WHEN v_emp THEN 'CREDIT' ELSE 'DEBIT' END, 'amount', v_bank_b,
    'memo', CASE WHEN v_emp THEN 'הלוואת עובד ' ELSE 'משיכת הלוואה ' END || v_loan.loan_no,
    'fx_currency_code', CASE WHEN v_fx THEN v_loan.currency_code END,
    'fx_amount_minor', CASE WHEN v_fx THEN v_net END,
    'fx_rate_micros', CASE WHEN v_fx THEN p_fx_rate_micros END));
  IF v_fee_b > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_fee_acc, 'side', 'DEBIT', 'amount', v_fee_b,
      'memo', 'עמלת העמדה ' || v_loan.loan_no);
  END IF;
  v_lines := v_lines || jsonb_strip_nulls(jsonb_build_object('account_id', v_loan.principal_gl_account_id,
    'side', CASE WHEN v_emp THEN 'DEBIT' ELSE 'CREDIT' END, 'amount', v_prn_b,
    'memo', 'קרן ' || v_loan.loan_no,
    'fx_currency_code', CASE WHEN v_fx THEN v_loan.currency_code END,
    'fx_amount_minor', CASE WHEN v_fx THEN p_amount_minor END,
    'fx_rate_micros', CASE WHEN v_fx THEN p_fx_rate_micros END));

  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'GENERAL', 'posting_date', p_value_date, 'actor_user_id', v_actor,
                       'description', 'משיכת הלוואה ' || v_loan.loan_no, 'lines', v_lines),
    'PACK_FINANCE_OPS', 'loans', 'LOANDRAW:' || p_loan_id::text);
  UPDATE ledger.loans SET origination_je_id = v_je, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_loan_id;
  RETURN v_je;
END;
$$;

-- ---------------------------------------------------------------------------
-- match_loan_drawdown_bank_line: one LOAN_DRAWDOWN claim per loan (uq_claim_loan_active), exact net amount,
-- the loan bank account and currency, INFLOW for a bank loan / OUTFLOW for an employee loan.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.match_loan_drawdown_bank_line(p_tenant_id UUID, p_loan_id UUID, p_feed_tx_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_loan  ledger.loans%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_bank  UUID;
  v_emp   BOOLEAN;
  v_net   BIGINT;
  v_base  BIGINT;
  v_claim UUID;
  v_dir   TEXT;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = p_loan_id;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  IF v_loan.id IS NULL OR v_tx.id IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_MATCH_NOT_FOUND: loan % / feed line %', p_loan_id, p_feed_tx_id USING ERRCODE = 'P0002';
  END IF;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_loan.bank_account_id;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[v_tx.booking_date],
    ARRAY(SELECT x FROM unnest(ARRAY[v_bank]) x WHERE x IS NOT NULL));
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = p_loan_id FOR NO KEY UPDATE;
  PERFORM 1 FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id FOR SHARE;
  IF v_loan.origination_je_id IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_NOT_DRAWN: loan % has no drawdown entry to match', v_loan.loan_no USING ERRCODE = '55000';
  END IF;
  v_emp := v_loan.loan_kind = 'EMPLOYEE_LOAN_3T';
  v_dir := CASE WHEN v_emp THEN 'OUTFLOW' ELSE 'INFLOW' END;
  -- the bank side of the drawdown entry, in the loan currency (FX) and in agorot
  SELECT CASE WHEN v_loan.currency_code = 'ILS' THEN jl.base_amount_agorot ELSE jl.fx_amount_minor END, jl.base_amount_agorot
    INTO v_net, v_base
    FROM ledger.journal_lines jl
   WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = v_loan.origination_je_id AND jl.account_id = v_bank
   ORDER BY jl.line_no LIMIT 1;
  IF v_tx.bank_account_id IS DISTINCT FROM v_loan.bank_account_id OR v_tx.currency_code <> v_loan.currency_code
     OR v_tx.direction <> v_dir OR v_tx.amount_minor IS DISTINCT FROM v_net THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_MATCH_MISMATCH: drawdown of % moves % % %, feed line is % % %', v_loan.loan_no,
      v_dir, v_net, v_loan.currency_code, v_tx.direction, v_tx.amount_minor, v_tx.currency_code
      USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, loan_id, claimed_signed_minor, claimed_signed_base_agorot)
  VALUES (p_tenant_id, p_feed_tx_id, 'LOAN_DRAWDOWN', p_loan_id,
          CASE WHEN v_emp THEN -v_net ELSE v_net END, CASE WHEN v_emp THEN -v_base ELSE v_base END)
  RETURNING id INTO v_claim;
  RETURN v_claim;
END;
$$;

-- ---------------------------------------------------------------------------
-- An instalment posts only against a funded loan: one drawn through post_loan_drawdown(), or loaded at cutover.
-- (Repaying principal that never reached the books would leave a debit balance on a liability.)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4d_04_loan_line_funded()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_loan ledger.loans%ROWTYPE;
BEGIN
  IF NEW.status = 'POSTED' AND OLD.status = 'PLANNED' THEN
    SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = NEW.tenant_id AND id = NEW.loan_id;
    IF v_loan.origination_je_id IS NULL AND v_loan.opening_remaining_principal_minor IS NULL THEN
      RAISE EXCEPTION 'R4D_LOAN_NOT_DRAWN: loan % was never drawn (post_loan_drawdown) nor loaded at cutover; instalment % cannot post',
        v_loan.loan_no, NEW.installment_no USING ERRCODE = '55000';
    END IF;
    IF v_loan.origination_je_id IS NOT NULL AND NEW.actual_payment_date IS NOT NULL
       AND NEW.actual_payment_date < (SELECT posting_date FROM ledger.journal_entries
                                       WHERE tenant_id = NEW.tenant_id AND id = v_loan.origination_je_id) THEN
      RAISE EXCEPTION 'R4D_LOAN_PAID_BEFORE_DRAWDOWN: instalment % of % is paid before the drawdown', NEW.installment_no, v_loan.loan_no
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_r4d_04_loan_line_funded BEFORE UPDATE OF status ON ledger.loan_amortization_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_04_loan_line_funded();

DO $$
DECLARE
  f REGPROCEDURE;
BEGIN
  FOR f IN SELECT p.oid::regprocedure FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND p.proname IN ('post_loan_drawdown','match_loan_drawdown_bank_line','tg_r4d_04_loan_line_funded') LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
  GRANT EXECUTE ON FUNCTION ledger.post_loan_drawdown(uuid,uuid,date,bigint,bigint,bigint,integer) TO il_erp_tier3_post;
  GRANT EXECUTE ON FUNCTION ledger.match_loan_drawdown_bank_line(uuid,uuid,uuid) TO il_erp_tier3_post;
END $$;
