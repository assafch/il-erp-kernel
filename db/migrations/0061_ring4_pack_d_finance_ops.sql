-- 0061 — Ring 4 Pack D: PACK_FINANCE_OPS (spec §2ה #43–#48, v1.3 WP-2).
-- Loans (ILS / FX / CPI), amortization lines, deferral schedules, multi-batch payroll, budgets.
-- Builds on the C+D shared helpers in 0060 (_r4cd_*, pack_cd_token_payload).
-- Money: BIGINT agorot / minor units only; divisions via round_half_up_div / convert_fx_to_base.

-- ===========================================================================
-- §0. Hooks + cashflow arms (dispatched / unioned from 0069)
-- ===========================================================================

-- Loan instalments still to leave the bank: PLANNED lines of an ACTIVE loan (due date, scheduled amount), and POSTED
-- lines not yet matched to a bank line (payment date, actual amount) — once a LOAN_REPAYMENT claim exists the bank
-- balance already holds the outflow, so the row drops out (no double count). Loan currency; read_cashflow_* converts.
CREATE FUNCTION ledger._r4d_cashflow_loan_rows(p_tenant_id UUID)
RETURNS TABLE (source_id UUID, cash_date DATE, currency_code CHAR(3), signed_minor BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT l.id,
         CASE WHEN l.status = 'POSTED' THEN l.actual_payment_date ELSE l.due_date END,
         lo.currency_code::char(3),
         -(CASE WHEN l.status = 'POSTED'
                THEN l.actual_principal_minor + l.actual_interest_minor + l.actual_linkage_diff_minor + l.actual_fee_minor
                ELSE l.total_payment_minor END)::bigint
    FROM ledger.loan_amortization_lines l
    JOIN ledger.loans lo ON lo.tenant_id = l.tenant_id AND lo.id = l.loan_id
   WHERE l.tenant_id = p_tenant_id AND ledger.pack_enabled(p_tenant_id, 'PACK_FINANCE_OPS')
     AND ((lo.status = 'ACTIVE' AND l.status = 'PLANNED')
       OR (l.status = 'POSTED' AND NOT EXISTS (SELECT 1 FROM ledger.bank_feed_tx_claims c
                                                WHERE c.tenant_id = l.tenant_id AND c.loan_amortization_line_id = l.id AND c.status = 'ACTIVE')));
$$;

-- Net wages of a POSTED payroll batch not yet matched to bank lines, due on the 9th of the following
-- month (convention: Israeli wages are paid by the 9th; Wage Protection Law §9).
CREATE FUNCTION ledger._r4d_cashflow_payroll_rows(p_tenant_id UUID)
RETURNS TABLE (source_id UUID, cash_date DATE, signed_minor BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT b.id,
         (make_date(b.payroll_year, b.payroll_month, 1) + INTERVAL '1 month' + INTERVAL '8 days')::date,
         -(b.net_wages_payable_agorot
           - COALESCE((SELECT sum(-c.claimed_signed_minor) FROM ledger.bank_feed_tx_claims c
                        WHERE c.tenant_id = b.tenant_id AND c.payroll_batch_id = b.id AND c.status = 'ACTIVE'), 0))::bigint
    FROM ledger.payroll_batches b
   WHERE b.tenant_id = p_tenant_id AND ledger.pack_enabled(p_tenant_id, 'PACK_FINANCE_OPS')
     AND b.status = 'POSTED'
     AND b.net_wages_payable_agorot
         > COALESCE((SELECT sum(-c.claimed_signed_minor) FROM ledger.bank_feed_tx_claims c
                      WHERE c.tenant_id = b.tenant_id AND c.payroll_batch_id = b.id AND c.status = 'ACTIVE'), 0);
$$;

-- Cutover (R4-ADJ-19, torture #41 D part): per account, the opening GL balance equals what the cutover
-- loan and deferral cards claim. Loans: remaining principal is a credit on the principal account
-- (FX loans compared in the loan currency's minor units). Deferrals: the unrecognised remainder sits on the
-- balance-sheet account (debit for a prepaid expense, credit for deferred revenue).
CREATE FUNCTION ledger._r4d_before_seal_migration(p_tenant_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_r   RECORD;
  v_bal BIGINT;
BEGIN
  FOR v_r IN
    SELECT x.account_id, x.is_fx, sum(x.expected)::bigint AS expected
      FROM (SELECT lo.principal_gl_account_id AS account_id, lo.currency_code <> 'ILS' AS is_fx,
                   -lo.opening_remaining_principal_minor AS expected
              FROM ledger.loans lo
             WHERE lo.tenant_id = p_tenant_id AND lo.opening_remaining_principal_minor IS NOT NULL
            UNION ALL
            SELECT s.balance_sheet_gl_account_id, false,
                   CASE s.deferral_kind WHEN 'PREPAID_EXPENSE' THEN 1 ELSE -1 END * (s.total_amount_agorot - s.opening_recognized_agorot)
              FROM ledger.deferral_schedules s
             WHERE s.tenant_id = p_tenant_id AND s.is_opening_cutover) x
     GROUP BY x.account_id, x.is_fx ORDER BY x.account_id
  LOOP
    v_bal := ledger._r4cd_opening_balance(p_tenant_id, v_r.account_id, v_r.is_fx);
    IF v_bal <> v_r.expected THEN
      RAISE EXCEPTION 'R4D_CUTOVER_GAP: account % opens at % (%), cutover loans/deferrals claim %',
        (SELECT account_no FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = v_r.account_id),
        v_bal, CASE WHEN v_r.is_fx THEN 'FX minor' ELSE 'agorot' END, v_r.expected USING ERRCODE = '23514';
    END IF;
  END LOOP;
END;
$$;

CREATE FUNCTION ledger._r4d_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF p_pack_code = 'PACK_FINANCE_OPS'
     AND (EXISTS (SELECT 1 FROM ledger.loans WHERE tenant_id = p_tenant_id AND status = 'ACTIVE')
          OR EXISTS (SELECT 1 FROM ledger.deferral_schedules WHERE tenant_id = p_tenant_id AND status = 'ACTIVE')
          OR EXISTS (SELECT 1 FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND status = 'DRAFT')) THEN
    RAISE EXCEPTION 'R4D_DISABLE_OPEN_WORK: close active loans and deferral schedules and post or drop draft payroll batches before disabling PACK_FINANCE_OPS'
      USING ERRCODE = '55000';
  END IF;
END;
$$;

-- ===========================================================================
-- §1. Loans (R4-ADJ-12, torture #34 / #35 / #36)
-- ===========================================================================
-- Who may change a loan or a schedule line: the server functions (il_erp_guard). Tier-2 users draft the schedule.
CREATE FUNCTION ledger.tg_r4d_01_loan_state_gate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN COALESCE(NEW, OLD);
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'R4D_LOAN_STATE_RPC_ONLY: loans are never deleted; mark them REFINANCED through the server' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' AND (NEW.status <> 'ACTIVE' OR NEW.revision <> 0) THEN
    RAISE EXCEPTION 'R4D_LOAN_STATE_RPC_ONLY: a loan is inserted ACTIVE at revision 0' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND (NEW.status, NEW.revision, NEW.origination_je_id, NEW.created_by)
                          IS DISTINCT FROM (OLD.status, OLD.revision, OLD.origination_je_id, OLD.created_by) THEN
    RAISE EXCEPTION 'R4D_LOAN_STATE_RPC_ONLY: status / revision / origination entry change only through the server' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION ledger.tg_r4d_02_loan_validate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_emp  BOOLEAN := NEW.loan_kind = 'EMPLOYEE_LOAN_3T';
  v_ids  UUID[];
  v_bank ledger.bank_accounts%ROWTYPE;
BEGIN
  -- pack off: refuse a new row for every role, BYPASSRLS il_erp_guard included, before any validator runs
  -- (same 42501 'row-level security' refusal the pack-gated policy gives; freeze checks still run on UPDATE / DELETE)
  IF TG_OP = 'INSERT' AND NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_FINANCE_OPS') THEN
    RAISE EXCEPTION 'R4_PACK_DISABLED: new row violates row-level security policy for table "%" (PACK_FINANCE_OPS is not enabled)', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE'
     AND EXISTS (SELECT 1 FROM ledger.loan_amortization_lines l
                  WHERE l.tenant_id = NEW.tenant_id AND l.loan_id = NEW.id AND l.status IN ('POSTED','RECONCILED'))
     AND (NEW.loan_kind, NEW.currency_code, NEW.principal_original_minor, NEW.opening_remaining_principal_minor,
          NEW.principal_gl_account_id, NEW.short_term_maturity_gl_account_id, NEW.interest_expense_gl_account_id,
          NEW.linkage_income_gl_account_id, NEW.fee_gl_account_id, NEW.linkage_type, NEW.bank_account_id, NEW.start_date)
         IS DISTINCT FROM
         (OLD.loan_kind, OLD.currency_code, OLD.principal_original_minor, OLD.opening_remaining_principal_minor,
          OLD.principal_gl_account_id, OLD.short_term_maturity_gl_account_id, OLD.interest_expense_gl_account_id,
          OLD.linkage_income_gl_account_id, OLD.fee_gl_account_id, OLD.linkage_type, OLD.bank_account_id, OLD.start_date) THEN
    RAISE EXCEPTION 'R4D_LOAN_CORE_FROZEN: loan % has posted instalments; its terms and accounts are frozen', NEW.loan_no
      USING ERRCODE = '55000';
  END IF;
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.principal_gl_account_id,
    CASE WHEN v_emp THEN ARRAY['ASSET'] ELSE ARRAY['LIABILITY'] END, 'loan principal');
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.short_term_maturity_gl_account_id,
    CASE WHEN v_emp THEN ARRAY['ASSET'] ELSE ARRAY['LIABILITY'] END, 'loan current maturity');
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.interest_expense_gl_account_id,
    CASE WHEN v_emp THEN ARRAY['REVENUE'] ELSE ARRAY['EXPENSE'] END, 'loan interest');
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.linkage_income_gl_account_id, ARRAY['REVENUE','EXPENSE'], 'loan linkage');
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.fee_gl_account_id, ARRAY['EXPENSE','REVENUE'], 'loan fee');
  v_ids := ARRAY[NEW.principal_gl_account_id, NEW.short_term_maturity_gl_account_id, NEW.interest_expense_gl_account_id,
                 NEW.linkage_income_gl_account_id, NEW.fee_gl_account_id];
  IF (SELECT count(x) FROM unnest(v_ids) x) <> (SELECT count(DISTINCT x) FROM unnest(v_ids) x) THEN
    RAISE EXCEPTION 'R4D_LOAN_ACCOUNTS_DISTINCT: principal, current-maturity, interest, linkage and fee accounts must differ'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.bank_account_id IS NOT NULL THEN
    SELECT * INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = NEW.tenant_id AND id = NEW.bank_account_id;
    IF v_bank.id IS NULL OR v_bank.currency_code <> NEW.currency_code THEN
      RAISE EXCEPTION 'R4D_LOAN_BANK_CURRENCY: the repayment bank account must be a % account', NEW.currency_code USING ERRCODE = '23514';
    END IF;
  END IF;
  IF NEW.opening_remaining_principal_minor IS NOT NULL
     AND (TG_OP = 'INSERT' OR OLD.opening_remaining_principal_minor IS DISTINCT FROM NEW.opening_remaining_principal_minor)
     AND (SELECT migration_sealed_at FROM ledger.tenants WHERE id = NEW.tenant_id) IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_OPENING_AFTER_SEAL: an opening (cutover) loan balance loads only before seal_migration()'
      USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_r4d_01_loan_state_gate BEFORE INSERT OR UPDATE OR DELETE ON ledger.loans
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_01_loan_state_gate();
CREATE TRIGGER trg_r4d_02_loan_validate BEFORE INSERT OR UPDATE ON ledger.loans
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_02_loan_validate();

-- Schedule lines: tier-2 drafts PLANNED rows (and may skip a PLANNED one); posting columns are server-only.
CREATE FUNCTION ledger.tg_r4d_01_loan_line_state_gate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN COALESCE(NEW, OLD);
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.status <> 'PLANNED' THEN
      RAISE EXCEPTION 'R4D_LOAN_LINE_STATE_RPC_ONLY: only a PLANNED instalment may be deleted' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW.status NOT IN ('PLANNED','DEFERRED_SKIPPED') OR NEW.revision <> COALESCE(OLD.revision, 0)
     OR num_nonnulls(NEW.actual_payment_date, NEW.actual_principal_minor, NEW.actual_interest_minor, NEW.actual_linkage_diff_minor,
                     NEW.actual_fee_minor, NEW.payment_fx_rate_micros, NEW.fx_rate_unit, NEW.principal_base_agorot,
                     NEW.interest_base_agorot, NEW.linkage_base_agorot, NEW.fee_base_agorot, NEW.fx_diff_agorot,
                     NEW.payment_je_id, NEW.approval_token_id) > 0
     OR (TG_OP = 'UPDATE' AND OLD.status NOT IN ('PLANNED','DEFERRED_SKIPPED')) THEN
    RAISE EXCEPTION 'R4D_LOAN_LINE_STATE_RPC_ONLY: instalments are posted / matched only through post_loan_installment()'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION ledger.tg_r4d_02_loan_line_validate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_loan ledger.loans%ROWTYPE;
  v_sum  BIGINT;
BEGIN
  -- pack off: refuse a new row for every role, BYPASSRLS il_erp_guard included, before any validator runs
  -- (same 42501 'row-level security' refusal the pack-gated policy gives; freeze checks still run on UPDATE / DELETE)
  IF TG_OP = 'INSERT' AND NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_FINANCE_OPS') THEN
    RAISE EXCEPTION 'R4_PACK_DISABLED: new row violates row-level security policy for table "%" (PACK_FINANCE_OPS is not enabled)', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = NEW.tenant_id AND id = NEW.loan_id FOR NO KEY UPDATE;
  IF TG_OP = 'UPDATE' AND OLD.status IN ('POSTED','RECONCILED')
     AND (NEW.loan_id, NEW.installment_no, NEW.due_date, NEW.principal_minor, NEW.interest_minor, NEW.linkage_diff_minor, NEW.fee_minor)
         IS DISTINCT FROM
         (OLD.loan_id, OLD.installment_no, OLD.due_date, OLD.principal_minor, OLD.interest_minor, OLD.linkage_diff_minor, OLD.fee_minor) THEN
    RAISE EXCEPTION 'R4D_LOAN_LINE_FROZEN: instalment % of % is %', NEW.installment_no, v_loan.loan_no, OLD.status USING ERRCODE = '55000';
  END IF;
  IF NEW.linkage_diff_minor <> 0 AND v_loan.linkage_type NOT IN ('CPI_LINKED','FX_LINKED') THEN
    RAISE EXCEPTION 'R4D_LOAN_LINKAGE_NOT_LINKED: loan % is % and carries no linkage differences', v_loan.loan_no, v_loan.linkage_type
      USING ERRCODE = '23514';
  END IF;
  SELECT COALESCE(sum(l.principal_minor), 0) INTO v_sum FROM ledger.loan_amortization_lines l
   WHERE l.tenant_id = NEW.tenant_id AND l.loan_id = NEW.loan_id AND l.status <> 'DEFERRED_SKIPPED' AND l.id <> NEW.id;
  IF NEW.status <> 'DEFERRED_SKIPPED'
     AND v_sum + NEW.principal_minor > COALESCE(v_loan.opening_remaining_principal_minor, v_loan.principal_original_minor) THEN
    RAISE EXCEPTION 'R4D_LOAN_PRINCIPAL_EXCEEDS_ORIGINAL: schedule principal % exceeds the loan''s % of %',
      v_sum + NEW.principal_minor, COALESCE(v_loan.opening_remaining_principal_minor, v_loan.principal_original_minor), v_loan.loan_no
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_r4d_01_loan_line_state_gate BEFORE INSERT OR UPDATE OR DELETE ON ledger.loan_amortization_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_01_loan_line_state_gate();
CREATE TRIGGER trg_r4d_02_loan_line_validate BEFORE INSERT OR UPDATE ON ledger.loan_amortization_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_02_loan_line_validate();

-- Carrying ILS value of a foreign-currency loan's principal: the base / FX ratio of its POSTED principal-account
-- lines in the loan currency (credit-positive). Returns NULL when the account holds no FX balance.
CREATE FUNCTION ledger._r4d_fx_carrying(p_tenant_id UUID, p_account_id UUID, p_currency CHAR(3), p_fx_minor BIGINT)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT CASE WHEN s.fx = 0 OR p_fx_minor = 0 THEN NULL
              ELSE ledger.round_half_up_div(p_fx_minor::numeric * s.base, s.fx)::bigint END
    FROM (SELECT COALESCE(sum(CASE jl.side WHEN 'CREDIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END), 0) AS base,
                 COALESCE(sum(CASE jl.side WHEN 'CREDIT' THEN jl.fx_amount_minor ELSE -jl.fx_amount_minor END), 0) AS fx
            FROM ledger.journal_lines jl
            JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
           WHERE jl.tenant_id = p_tenant_id AND jl.account_id = p_account_id AND je.status = 'POSTED'
             AND jl.fx_currency_code = p_currency) s;
$$;

-- Post one instalment (torture #34): components converted at the payment rate (fx_rate_unit 1/100/1000),
-- principal relieved at its carrying ILS value, the difference booked as realised FX_DIFF; a negative linkage
-- difference is a CREDIT to linkage_income (every line positive under sign_mode POSITIVE).
CREATE FUNCTION ledger.post_loan_installment(
  p_tenant_id UUID, p_line_id UUID, p_payment_date DATE,
  p_actual_principal_minor BIGINT, p_actual_interest_minor BIGINT, p_actual_linkage_diff_minor BIGINT, p_actual_fee_minor BIGINT,
  p_fx_rate_micros BIGINT, p_fx_rate_unit INTEGER, p_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor   UUID;
  v_line    ledger.loan_amortization_lines%ROWTYPE;
  v_loan    ledger.loans%ROWTYPE;
  v_bank_gl UUID;
  v_fxacct  UUID;
  v_fx      BOOLEAN;
  v_mu      SMALLINT;
  v_total   BIGINT;
  v_bank_b  BIGINT;
  v_int_b   BIGINT;
  v_lnk_b   BIGINT;
  v_fee_b   BIGINT;
  v_prn_b   BIGINT;
  v_carry   BIGINT;
  v_diff    BIGINT;
  v_lines   JSONB := '[]'::jsonb;
  v_je      UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_line FROM ledger.loan_amortization_lines WHERE tenant_id = p_tenant_id AND id = p_line_id;
  IF v_line.id IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_LINE_NOT_FOUND: %', p_line_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = v_line.loan_id;
  SELECT gl_account_id INTO v_bank_gl FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_loan.bank_account_id;
  IF v_bank_gl IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_NO_BANK: loan % has no repayment bank account', v_loan.loan_no USING ERRCODE = '22023';
  END IF;
  IF p_payment_date IS NULL OR p_actual_principal_minor IS NULL OR p_actual_interest_minor IS NULL
     OR p_actual_linkage_diff_minor IS NULL OR p_actual_fee_minor IS NULL
     OR p_actual_principal_minor < 0 OR p_actual_interest_minor < 0 OR p_actual_fee_minor < 0 THEN
    RAISE EXCEPTION 'R4D_LOAN_ARGS: payment date and non-negative principal / interest / fee are required' USING ERRCODE = '22023';
  END IF;
  v_total := p_actual_principal_minor + p_actual_interest_minor + p_actual_linkage_diff_minor + p_actual_fee_minor;
  IF v_total <= 0 THEN
    RAISE EXCEPTION 'R4D_LOAN_ARGS: the instalment pays % (must be > 0)', v_total USING ERRCODE = '22023';
  END IF;
  v_fx := v_loan.currency_code <> 'ILS';
  IF v_fx AND (p_fx_rate_micros IS NULL OR p_fx_rate_unit IS NULL) THEN
    RAISE EXCEPTION 'R4D_LOAN_FX_RATE_REQUIRED: a % instalment needs the payment rate and its unit', v_loan.currency_code USING ERRCODE = '22023';
  END IF;
  IF NOT v_fx AND (p_fx_rate_micros IS NOT NULL OR p_fx_rate_unit IS NOT NULL) THEN
    RAISE EXCEPTION 'R4D_LOAN_FX_RATE_UNEXPECTED: an ILS instalment takes no rate' USING ERRCODE = '22023';
  END IF;
  IF p_actual_linkage_diff_minor <> 0 AND v_loan.linkage_type NOT IN ('CPI_LINKED','FX_LINKED') THEN
    RAISE EXCEPTION 'R4D_LOAN_LINKAGE_NOT_LINKED: loan % is %', v_loan.loan_no, v_loan.linkage_type USING ERRCODE = '23514';
  END IF;
  IF v_fx THEN
    v_fxacct := ledger._r3_role_account(p_tenant_id, 'FX_DIFF');
  END IF;
  -- lock order: ranks 1-5 + 17, then loan, then the instalment, then the token, then the JE
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[p_payment_date],
    ARRAY(SELECT x FROM unnest(ARRAY[v_loan.principal_gl_account_id, v_loan.interest_expense_gl_account_id,
                                     v_loan.linkage_income_gl_account_id, v_loan.fee_gl_account_id, v_bank_gl, v_fxacct]) x
           WHERE x IS NOT NULL));
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = v_line.loan_id FOR NO KEY UPDATE;
  SELECT * INTO v_line FROM ledger.loan_amortization_lines WHERE tenant_id = p_tenant_id AND id = p_line_id FOR UPDATE;
  IF v_loan.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'R4D_LOAN_NOT_ACTIVE: loan % is %', v_loan.loan_no, v_loan.status USING ERRCODE = '55000';
  END IF;
  IF v_line.status <> 'PLANNED' THEN
    RAISE EXCEPTION 'R4D_LOAN_LINE_NOT_PLANNED: instalment % of % is %', v_line.installment_no, v_loan.loan_no, v_line.status
      USING ERRCODE = '55000';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.loan_amortization_lines l
              WHERE l.tenant_id = p_tenant_id AND l.loan_id = v_loan.id AND l.status = 'PLANNED'
                AND l.installment_no < v_line.installment_no) THEN
    RAISE EXCEPTION 'R4D_LOAN_INSTALLMENT_ORDER: an earlier instalment of % is still PLANNED', v_loan.loan_no USING ERRCODE = '55000';
  END IF;
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'POST_LOAN_INSTALLMENT', p_line_id, v_actor,
    jsonb_build_object('payment_date', p_payment_date, 'actual_principal_minor', p_actual_principal_minor,
                       'actual_interest_minor', p_actual_interest_minor, 'actual_linkage_diff_minor', p_actual_linkage_diff_minor,
                       'actual_fee_minor', p_actual_fee_minor, 'fx_rate_micros', p_fx_rate_micros, 'fx_rate_unit', p_fx_rate_unit));
  IF v_fx THEN
    SELECT minor_units INTO v_mu FROM ledger.currencies WHERE code = v_loan.currency_code;
    v_bank_b := ledger.convert_fx_to_base(v_total, p_fx_rate_micros, p_fx_rate_unit, v_mu, 2::smallint);
    v_int_b  := ledger.convert_fx_to_base(p_actual_interest_minor, p_fx_rate_micros, p_fx_rate_unit, v_mu, 2::smallint);
    v_lnk_b  := sign(p_actual_linkage_diff_minor)
                * ledger.convert_fx_to_base(abs(p_actual_linkage_diff_minor), p_fx_rate_micros, p_fx_rate_unit, v_mu, 2::smallint);
    v_fee_b  := ledger.convert_fx_to_base(p_actual_fee_minor, p_fx_rate_micros, p_fx_rate_unit, v_mu, 2::smallint);
    v_prn_b  := v_bank_b - v_int_b - v_lnk_b - v_fee_b;     -- principal at the payment rate (absorbs the rounding agora)
    IF p_actual_principal_minor = 0 THEN
      v_carry := 0;
    ELSE
      v_carry := ledger._r4d_fx_carrying(p_tenant_id, v_loan.principal_gl_account_id, v_loan.currency_code, p_actual_principal_minor);
      IF v_carry IS NULL THEN
        RAISE EXCEPTION 'R4D_LOAN_FX_CARRYING_UNKNOWN: account of % holds no % balance to relieve', v_loan.loan_no, v_loan.currency_code
          USING ERRCODE = '55000';
      END IF;
    END IF;
  ELSE
    v_bank_b := v_total; v_int_b := p_actual_interest_minor; v_lnk_b := p_actual_linkage_diff_minor;
    v_fee_b := p_actual_fee_minor; v_prn_b := p_actual_principal_minor; v_carry := p_actual_principal_minor;
  END IF;
  v_diff := v_prn_b - v_carry;                               -- > 0: realised FX loss
  IF v_carry > 0 THEN
    v_lines := v_lines || jsonb_strip_nulls(jsonb_build_object('account_id', v_loan.principal_gl_account_id, 'side', 'DEBIT',
      'amount', v_carry, 'memo', 'קרן ' || v_loan.loan_no || '/' || v_line.installment_no,
      'fx_currency_code', CASE WHEN v_fx THEN v_loan.currency_code END,
      'fx_amount_minor', CASE WHEN v_fx THEN p_actual_principal_minor END,
      'fx_rate_micros', CASE WHEN v_fx THEN p_fx_rate_micros END));
  END IF;
  IF v_int_b > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_loan.interest_expense_gl_account_id, 'side', 'DEBIT', 'amount', v_int_b,
      'memo', 'ריבית ' || v_loan.loan_no);
  END IF;
  IF v_lnk_b <> 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_loan.linkage_income_gl_account_id,
      'side', CASE WHEN v_lnk_b > 0 THEN 'DEBIT' ELSE 'CREDIT' END, 'amount', abs(v_lnk_b), 'memo', 'הפרשי הצמדה ' || v_loan.loan_no);
  END IF;
  IF v_fee_b > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', COALESCE(v_loan.fee_gl_account_id, v_loan.interest_expense_gl_account_id),
      'side', 'DEBIT', 'amount', v_fee_b, 'memo', 'עמלה ' || v_loan.loan_no);
  END IF;
  IF v_diff <> 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_fxacct, 'side', CASE WHEN v_diff > 0 THEN 'DEBIT' ELSE 'CREDIT' END,
      'amount', abs(v_diff), 'memo', 'הפרשי שער ממומשים ' || v_loan.loan_no);
  END IF;
  v_lines := v_lines || jsonb_strip_nulls(jsonb_build_object('account_id', v_bank_gl, 'side', 'CREDIT', 'amount', v_bank_b,
    'memo', 'תשלום הלוואה ' || v_loan.loan_no,
    'fx_currency_code', CASE WHEN v_fx THEN v_loan.currency_code END,
    'fx_amount_minor', CASE WHEN v_fx THEN v_total END,
    'fx_rate_micros', CASE WHEN v_fx THEN p_fx_rate_micros END));
  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'LOAN_REPAYMENT', 'posting_date', p_payment_date, 'actor_user_id', v_actor,
                       'description', 'החזר הלוואה ' || v_loan.loan_no || ' תשלום ' || v_line.installment_no, 'lines', v_lines),
    'PACK_FINANCE_OPS', 'loan_amortization_lines', 'LOANPAY:' || p_line_id::text);
  UPDATE ledger.loan_amortization_lines
     SET status = 'POSTED', actual_payment_date = p_payment_date, actual_principal_minor = p_actual_principal_minor,
         actual_interest_minor = p_actual_interest_minor, actual_linkage_diff_minor = p_actual_linkage_diff_minor,
         actual_fee_minor = p_actual_fee_minor, payment_fx_rate_micros = p_fx_rate_micros, fx_rate_unit = p_fx_rate_unit,
         principal_base_agorot = v_prn_b, interest_base_agorot = v_int_b, linkage_base_agorot = v_lnk_b, fee_base_agorot = v_fee_b,
         fx_diff_agorot = v_diff, payment_je_id = v_je,
         approval_token_id = p_token_id, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_line_id;
  IF NOT EXISTS (SELECT 1 FROM ledger.loan_amortization_lines
                  WHERE tenant_id = p_tenant_id AND loan_id = v_loan.id AND status = 'PLANNED') THEN
    UPDATE ledger.loans SET status = 'PAID_OFF', revision = revision + 1 WHERE tenant_id = p_tenant_id AND id = v_loan.id;
  END IF;
  RETURN v_je;
END;
$$;

-- Match a POSTED instalment to its bank line (torture #35): one LOAN_REPAYMENT claim per instalment, exact amount,
-- same bank account and currency. The instalment entry already credited the bank; the claim ties the feed line to it.
CREATE FUNCTION ledger.match_loan_installment_bank_line(p_tenant_id UUID, p_line_id UUID, p_feed_tx_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_line  ledger.loan_amortization_lines%ROWTYPE;
  v_loan  ledger.loans%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_bank  UUID;
  v_total BIGINT;
  v_base  BIGINT;
  v_claim UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_line FROM ledger.loan_amortization_lines WHERE tenant_id = p_tenant_id AND id = p_line_id;
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = v_line.loan_id;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_loan.bank_account_id;
  IF v_line.id IS NULL OR v_tx.id IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_MATCH_NOT_FOUND: instalment % / feed line %', p_line_id, p_feed_tx_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[v_tx.booking_date], ARRAY[v_bank]);
  PERFORM 1 FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id FOR SHARE;
  SELECT * INTO v_line FROM ledger.loan_amortization_lines WHERE tenant_id = p_tenant_id AND id = p_line_id FOR UPDATE;
  IF v_line.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R4D_LOAN_LINE_NOT_POSTED: instalment % is %', v_line.installment_no, v_line.status USING ERRCODE = '55000';
  END IF;
  v_total := v_line.actual_principal_minor + v_line.actual_interest_minor + v_line.actual_linkage_diff_minor + v_line.actual_fee_minor;
  v_base := v_line.principal_base_agorot + v_line.interest_base_agorot + v_line.linkage_base_agorot + v_line.fee_base_agorot;
  IF v_tx.bank_account_id IS DISTINCT FROM v_loan.bank_account_id OR v_tx.currency_code <> v_loan.currency_code
     OR v_tx.direction <> 'OUTFLOW' OR v_tx.amount_minor <> v_total THEN
    RAISE EXCEPTION 'R4D_LOAN_MATCH_MISMATCH: instalment pays % % from the loan bank, feed line is % % %',
      v_total, v_loan.currency_code, v_tx.direction, v_tx.amount_minor, v_tx.currency_code USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, loan_amortization_line_id,
    claimed_signed_minor, claimed_signed_base_agorot)
  VALUES (p_tenant_id, p_feed_tx_id, 'LOAN_REPAYMENT', p_line_id, -v_total, -v_base)
  RETURNING id INTO v_claim;
  UPDATE ledger.loan_amortization_lines SET status = 'RECONCILED', revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_line_id;
  RETURN v_claim;
END;
$$;

-- Current maturities (torture #34): on the last day of the fiscal year, move the principal falling due in the next
-- 12 months to the current-maturity account; the entry is reversed (STORNO) automatically on the first day of the next year.
CREATE FUNCTION ledger.post_loan_current_portion_reclass(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS TABLE (reclass_je_id UUID, storno_je_id UUID) LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_fy    ledger.fiscal_years%ROWTYPE;
  v_next  ledger.fiscal_periods%ROWTYPE;
  v_lines JSONB;
  v_accts UUID[];
  v_je    UUID;
  v_st    UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_fy FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF v_fy.id IS NULL THEN
    RAISE EXCEPTION 'R4D_RECLASS_YEAR_NOT_FOUND: %', p_fiscal_year_id USING ERRCODE = 'P0002';
  END IF;
  SELECT fp.* INTO v_next FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = p_tenant_id AND fp.period_kind = 'REGULAR' AND fp.start_date = v_fy.end_date + 1;
  IF v_next.id IS NULL THEN
    RAISE EXCEPTION 'R4D_RECLASS_NEXT_YEAR_MISSING: open fiscal year % first; the reclass reverses on %', v_fy.tax_year + 1, v_fy.end_date + 1
      USING ERRCODE = 'P0002';
  END IF;
  SELECT array_agg(DISTINCT x) INTO v_accts FROM (
    SELECT lo.principal_gl_account_id x FROM ledger.loans lo
     WHERE lo.tenant_id = p_tenant_id AND lo.status = 'ACTIVE' AND lo.short_term_maturity_gl_account_id IS NOT NULL
    UNION SELECT lo.short_term_maturity_gl_account_id FROM ledger.loans lo
     WHERE lo.tenant_id = p_tenant_id AND lo.status = 'ACTIVE' AND lo.short_term_maturity_gl_account_id IS NOT NULL) s;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[v_fy.end_date, v_next.start_date], COALESCE(v_accts, '{}'));
  IF EXISTS (SELECT 1 FROM ledger.journal_entries WHERE tenant_id = p_tenant_id AND source_system = 'PACK:loans'
                AND external_ref = 'RECLASS:' || p_fiscal_year_id::text) THEN
    RAISE EXCEPTION 'R4D_RECLASS_DONE: current maturities of % were already reclassified', v_fy.tax_year USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.loans WHERE tenant_id = p_tenant_id AND status = 'ACTIVE' ORDER BY id FOR SHARE;
  -- ILS-denominated loans (FX loans are revalued, not reclassified, here: OPEN item in the report)
  SELECT jsonb_agg(x ORDER BY x->>'side' DESC, x->>'account_id') INTO v_lines FROM (
    SELECT jsonb_build_object('account_id', lo.principal_gl_account_id, 'side', 'DEBIT', 'amount', sum(l.principal_minor),
                              'memo', 'חלויות שוטפות ' || v_fy.tax_year) x
      FROM ledger.loans lo JOIN ledger.loan_amortization_lines l ON l.tenant_id = lo.tenant_id AND l.loan_id = lo.id
     WHERE lo.tenant_id = p_tenant_id AND lo.status = 'ACTIVE' AND lo.currency_code = 'ILS'
       AND lo.short_term_maturity_gl_account_id IS NOT NULL AND lo.loan_kind <> 'EMPLOYEE_LOAN_3T'
       AND l.status = 'PLANNED' AND l.principal_minor > 0
       AND l.due_date > v_fy.end_date AND l.due_date <= (v_fy.end_date + INTERVAL '12 months')::date
     GROUP BY lo.principal_gl_account_id
    UNION ALL
    SELECT jsonb_build_object('account_id', lo.short_term_maturity_gl_account_id, 'side', 'CREDIT', 'amount', sum(l.principal_minor),
                              'memo', 'חלויות שוטפות ' || v_fy.tax_year)
      FROM ledger.loans lo JOIN ledger.loan_amortization_lines l ON l.tenant_id = lo.tenant_id AND l.loan_id = lo.id
     WHERE lo.tenant_id = p_tenant_id AND lo.status = 'ACTIVE' AND lo.currency_code = 'ILS'
       AND lo.short_term_maturity_gl_account_id IS NOT NULL AND lo.loan_kind <> 'EMPLOYEE_LOAN_3T'
       AND l.status = 'PLANNED' AND l.principal_minor > 0
       AND l.due_date > v_fy.end_date AND l.due_date <= (v_fy.end_date + INTERVAL '12 months')::date
     GROUP BY lo.short_term_maturity_gl_account_id) s;
  IF v_lines IS NULL OR jsonb_array_length(v_lines) < 2 THEN
    RAISE EXCEPTION 'R4D_RECLASS_EMPTY: no principal falls due within 12 months of %', v_fy.end_date USING ERRCODE = '22023';
  END IF;
  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'LOAN_RECLASS', 'posting_date', v_fy.end_date, 'actor_user_id', v_actor,
                       'description', 'סיווג חלויות שוטפות ' || v_fy.tax_year, 'lines', v_lines),
    'PACK_FINANCE_OPS', 'loans', 'RECLASS:' || p_fiscal_year_id::text);
  SELECT r.storno_je_id INTO v_st
    FROM ledger._reverse_journal_entry_internal(p_tenant_id, v_je, v_next.id, v_next.start_date, v_actor, NULL, true, NULL) r;
  RETURN QUERY SELECT v_je, v_st;
END;
$$;

-- ===========================================================================
-- §2. Deferrals — prepaid expenses / deferred revenue (R4-ADJ-13, torture #37)
-- ===========================================================================
CREATE FUNCTION ledger.tg_r4d_01_deferral_state_gate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN COALESCE(NEW, OLD);
  END IF;
  IF TG_OP = 'INSERT' AND TG_TABLE_NAME = 'deferral_schedules' THEN
    IF NEW.status = 'ACTIVE'
       AND num_nonnulls(NEW.cancellation_mode, NEW.cancellation_je_id, NEW.cancellation_approval_token_id) = 0 THEN
      RETURN NEW;
    END IF;
  END IF;
  RAISE EXCEPTION 'R4D_DEFERRAL_STATE_RPC_ONLY: % rows are generated, posted and cancelled only by the server (%)', TG_TABLE_NAME, TG_OP
    USING ERRCODE = '42501';
END;
$$;

CREATE FUNCTION ledger.tg_r4d_02_deferral_validate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_prepaid BOOLEAN := NEW.deferral_kind = 'PREPAID_EXPENSE';
  v_doc     ledger.documents%ROWTYPE;
  v_dl      ledger.document_lines%ROWTYPE;
  v_net     BIGINT;
  v_booked  BIGINT;
  v_months  INTEGER;
BEGIN
  -- pack off: refuse a new row for every role, BYPASSRLS il_erp_guard included, before any validator runs
  -- (same 42501 'row-level security' refusal the pack-gated policy gives; freeze checks still run on UPDATE / DELETE)
  IF TG_OP = 'INSERT' AND NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_FINANCE_OPS') THEN
    RAISE EXCEPTION 'R4_PACK_DISABLED: new row violates row-level security policy for table "%" (PACK_FINANCE_OPS is not enabled)', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF (NEW.deferral_kind, NEW.is_opening_cutover, NEW.source_document_id, NEW.source_document_line_id, NEW.source_je_id,
        NEW.balance_sheet_gl_account_id, NEW.pnl_gl_account_id, NEW.total_amount_agorot, NEW.opening_recognized_agorot,
        NEW.start_date, NEW.end_date, NEW.periods_count, NEW.created_by)
       IS DISTINCT FROM
       (OLD.deferral_kind, OLD.is_opening_cutover, OLD.source_document_id, OLD.source_document_line_id, OLD.source_je_id,
        OLD.balance_sheet_gl_account_id, OLD.pnl_gl_account_id, OLD.total_amount_agorot, OLD.opening_recognized_agorot,
        OLD.start_date, OLD.end_date, OLD.periods_count, OLD.created_by) THEN
      RAISE EXCEPTION 'R4D_DEFERRAL_FROZEN: schedule % terms never change; cancel it and create a new one', OLD.schedule_no
        USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
  END IF;
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.balance_sheet_gl_account_id,
    CASE WHEN v_prepaid THEN ARRAY['ASSET'] ELSE ARRAY['LIABILITY'] END, 'deferral balance-sheet');
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.pnl_gl_account_id,
    CASE WHEN v_prepaid THEN ARRAY['EXPENSE','COGS'] ELSE ARRAY['REVENUE'] END, 'deferral P&L');
  v_months := (extract(year FROM NEW.end_date)::int * 12 + extract(month FROM NEW.end_date)::int)
            - (extract(year FROM NEW.start_date)::int * 12 + extract(month FROM NEW.start_date)::int) + 1;
  IF v_months <> NEW.periods_count THEN
    RAISE EXCEPTION 'R4D_DEFERRAL_PERIODS_MISMATCH: % .. % spans % months, schedule says %', NEW.start_date, NEW.end_date, v_months,
      NEW.periods_count USING ERRCODE = '22023';
  END IF;
  IF NEW.is_opening_cutover THEN
    IF (SELECT migration_sealed_at FROM ledger.tenants WHERE id = NEW.tenant_id) IS NOT NULL THEN
      RAISE EXCEPTION 'R4D_DEFERRAL_OPENING_AFTER_SEAL: opening (cutover) deferrals load only before seal_migration()' USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
  END IF;
  -- one schedule per source (document line, document or entry); serialise concurrent creators on the source
  PERFORM pg_advisory_xact_lock(hashtextextended('R4D_DEFL:' || NEW.tenant_id::text || ':'
          || COALESCE(NEW.source_document_id::text, NEW.source_je_id::text), 0));
  IF EXISTS (SELECT 1 FROM ledger.deferral_schedules s
              WHERE s.tenant_id = NEW.tenant_id AND s.id <> NEW.id AND s.status <> 'CANCELLED'
                AND ((NEW.source_je_id IS NOT NULL AND s.source_je_id = NEW.source_je_id)
                  OR (NEW.source_document_id IS NOT NULL AND s.source_document_id = NEW.source_document_id
                      AND (s.source_document_line_id IS NULL OR NEW.source_document_line_id IS NULL
                           OR s.source_document_line_id = NEW.source_document_line_id)))) THEN
    RAISE EXCEPTION 'R4D_DEFERRAL_SOURCE_TAKEN: the source of % already has a schedule', NEW.schedule_no USING ERRCODE = '23505';
  END IF;
  IF NEW.source_document_id IS NOT NULL THEN
    SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = NEW.tenant_id AND id = NEW.source_document_id;
    IF v_doc.id IS NULL OR v_doc.status <> 'FINALIZED'
       OR v_doc.doc_type <> ALL (CASE WHEN v_prepaid THEN ARRAY['700'] ELSE ARRAY['305','320'] END) THEN
      RAISE EXCEPTION 'R4D_DEFERRAL_SOURCE_INVALID: a % schedule starts from a FINALIZED % (got % %)', NEW.deferral_kind,
        CASE WHEN v_prepaid THEN '700' ELSE '305/320' END, v_doc.doc_type, v_doc.status USING ERRCODE = '23514';
    END IF;
    IF NEW.source_document_line_id IS NOT NULL THEN
      SELECT * INTO v_dl FROM ledger.document_lines
       WHERE tenant_id = NEW.tenant_id AND id = NEW.source_document_line_id AND document_id = v_doc.id;
      IF v_dl.id IS NULL THEN
        RAISE EXCEPTION 'R4D_DEFERRAL_SOURCE_INVALID: line % is not a line of the source document', NEW.source_document_line_id
          USING ERRCODE = '23514';
      END IF;
      v_net := v_dl.line_total_ex_vat_agorot - COALESCE(v_dl.line_doc_discount_alloc_agorot, 0);
    ELSE
      v_net := v_doc.amount_after_discount_agorot;
    END IF;
    -- net of VAT: never the VAT-inclusive total (118,000 on a 100,000 net line is refused)
    IF NEW.total_amount_agorot > v_net THEN
      RAISE EXCEPTION 'R4D_DEFERRAL_EXCEEDS_NET: schedule % of % agorot exceeds the source net (ex-VAT) %', NEW.schedule_no,
        NEW.total_amount_agorot, v_net USING ERRCODE = '23514';
    END IF;
    SELECT COALESCE(sum(jl.base_amount_agorot), 0) INTO v_booked
      FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = NEW.tenant_id AND je.source_doc_id = v_doc.id AND je.status = 'POSTED'
       AND jl.account_id = NEW.balance_sheet_gl_account_id AND jl.side = CASE WHEN v_prepaid THEN 'DEBIT' ELSE 'CREDIT' END
       AND (NEW.source_document_line_id IS NULL OR jl.source_doc_line_id IS NULL OR jl.source_doc_line_id = NEW.source_document_line_id);
  ELSE
    SELECT COALESCE(sum(jl.base_amount_agorot), 0) INTO v_booked
      FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = NEW.tenant_id AND je.id = NEW.source_je_id AND je.status = 'POSTED'
       AND jl.account_id = NEW.balance_sheet_gl_account_id AND jl.side = CASE WHEN v_prepaid THEN 'DEBIT' ELSE 'CREDIT' END;
  END IF;
  IF v_booked < NEW.total_amount_agorot THEN
    RAISE EXCEPTION 'R4D_DEFERRAL_SOURCE_NOT_ON_BALANCE_SHEET: the source booked % agorot to the balance-sheet account, schedule needs %',
      v_booked, NEW.total_amount_agorot USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

-- Monthly recognition lines, generated server-side. Remainder agorot go to the first lines; a cutover schedule
-- skips what was recognised before the cutover. Lines in years not opened yet carry no fiscal period (bound at post).
CREATE FUNCTION ledger.tg_r4d_03_deferral_generate_lines()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_n     INTEGER := NEW.periods_count;
  v_base  BIGINT := NEW.total_amount_agorot / NEW.periods_count;
  v_rem   BIGINT := NEW.total_amount_agorot % NEW.periods_count;
  v_skip  BIGINT := NEW.opening_recognized_agorot;
  v_amt   BIGINT;
  v_date  DATE;
  i       INTEGER;
BEGIN
  FOR i IN 1 .. v_n LOOP
    v_amt := v_base + CASE WHEN i <= v_rem THEN 1 ELSE 0 END;
    IF v_skip >= v_amt THEN
      v_skip := v_skip - v_amt;
      CONTINUE;
    END IF;
    v_amt := v_amt - v_skip;
    v_skip := 0;
    v_date := (date_trunc('month', NEW.start_date) + make_interval(months => i) - INTERVAL '1 day')::date;
    INSERT INTO ledger.deferral_schedule_lines (tenant_id, deferral_schedule_id, line_seq, fiscal_period_id, recognition_date, amount_agorot)
    VALUES (NEW.tenant_id, NEW.id, i,
            (SELECT fp.id FROM ledger.fiscal_periods fp
              WHERE fp.tenant_id = NEW.tenant_id AND fp.period_kind = 'REGULAR' AND v_date BETWEEN fp.start_date AND fp.end_date),
            v_date, v_amt);
  END LOOP;
  RETURN NULL;
END;
$$;

CREATE TRIGGER trg_r4d_01_deferral_state_gate BEFORE INSERT OR UPDATE OR DELETE ON ledger.deferral_schedules
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_01_deferral_state_gate();
CREATE TRIGGER trg_r4d_02_deferral_validate BEFORE INSERT OR UPDATE ON ledger.deferral_schedules
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_02_deferral_validate();
CREATE TRIGGER trg_r4d_03_deferral_generate_lines AFTER INSERT ON ledger.deferral_schedules
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_03_deferral_generate_lines();
CREATE TRIGGER trg_r4d_01_deferral_line_state_gate BEFORE INSERT OR UPDATE OR DELETE ON ledger.deferral_schedule_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_01_deferral_state_gate();

-- Recognise one month (in order). PREPAID: DR P&L / CR balance sheet; DEFERRED_REVENUE: DR balance sheet / CR revenue.
CREATE FUNCTION ledger.post_deferral_line(p_tenant_id UUID, p_line_id UUID, p_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_line  ledger.deferral_schedule_lines%ROWTYPE;
  v_s     ledger.deferral_schedules%ROWTYPE;
  v_fp    ledger.fiscal_periods%ROWTYPE;
  v_dr    UUID;
  v_cr    UUID;
  v_je    UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_line FROM ledger.deferral_schedule_lines WHERE tenant_id = p_tenant_id AND id = p_line_id;
  IF v_line.id IS NULL THEN
    RAISE EXCEPTION 'R4D_DEFERRAL_LINE_NOT_FOUND: %', p_line_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_s FROM ledger.deferral_schedules WHERE tenant_id = p_tenant_id AND id = v_line.deferral_schedule_id;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[v_line.recognition_date],
    ARRAY[v_s.balance_sheet_gl_account_id, v_s.pnl_gl_account_id]);
  SELECT * INTO v_s FROM ledger.deferral_schedules WHERE tenant_id = p_tenant_id AND id = v_line.deferral_schedule_id FOR UPDATE;
  SELECT * INTO v_line FROM ledger.deferral_schedule_lines WHERE tenant_id = p_tenant_id AND id = p_line_id FOR UPDATE;
  IF v_s.status <> 'ACTIVE' OR v_line.status <> 'PLANNED' THEN
    RAISE EXCEPTION 'R4D_DEFERRAL_NOT_PLANNED: schedule % is %, line % is %', v_s.schedule_no, v_s.status, v_line.line_seq, v_line.status
      USING ERRCODE = '55000';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.deferral_schedule_lines
              WHERE tenant_id = p_tenant_id AND deferral_schedule_id = v_s.id AND status = 'PLANNED' AND line_seq < v_line.line_seq) THEN
    RAISE EXCEPTION 'R4D_DEFERRAL_ORDER: an earlier month of % is still PLANNED', v_s.schedule_no USING ERRCODE = '55000';
  END IF;
  v_fp := ledger._r3_period(p_tenant_id, v_line.recognition_date);   -- binds future-year lines once their year exists
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'POST_DEFERRAL_LINE', p_line_id, v_actor);
  IF v_s.deferral_kind = 'PREPAID_EXPENSE' THEN
    v_dr := v_s.pnl_gl_account_id; v_cr := v_s.balance_sheet_gl_account_id;
  ELSE
    v_dr := v_s.balance_sheet_gl_account_id; v_cr := v_s.pnl_gl_account_id;
  END IF;
  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'ACCRUAL', 'posting_date', v_line.recognition_date, 'actor_user_id', v_actor,
                       'description', 'הכרה ' || v_s.schedule_no || ' ' || v_line.line_seq || '/' || v_s.periods_count,
                       'lines', jsonb_build_array(
                          jsonb_build_object('account_id', v_dr, 'side', 'DEBIT', 'amount', v_line.amount_agorot),
                          jsonb_build_object('account_id', v_cr, 'side', 'CREDIT', 'amount', v_line.amount_agorot))),
    'PACK_FINANCE_OPS', 'deferral_schedule_lines', 'DEFL:' || p_line_id::text);
  UPDATE ledger.deferral_schedule_lines
     SET status = 'POSTED', fiscal_period_id = v_fp.id, recognition_je_id = v_je,
         approval_token_id = p_token_id, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_line_id;
  IF NOT EXISTS (SELECT 1 FROM ledger.deferral_schedule_lines
                  WHERE tenant_id = p_tenant_id AND deferral_schedule_id = v_s.id AND status = 'PLANNED') THEN
    UPDATE ledger.deferral_schedules SET status = 'COMPLETED' WHERE tenant_id = p_tenant_id AND id = v_s.id;
  END IF;
  RETURN v_je;
END;
$$;

-- Cancel the unrecognised remainder (torture #37). ACCELERATE_TO_PNL posts it at once (cancellation_je_id) so the
-- schedule's balance-sheet balance drops to 0; OFFSET_BY_CREDIT_DOC accepts a FINALIZED credit document
-- (710 supplier credit for a prepaid expense, 330 credit note for deferred revenue) of exactly the remainder.
CREATE FUNCTION ledger.cancel_deferral_schedule(p_tenant_id UUID, p_schedule_id UUID, p_mode TEXT, p_cancel_date DATE,
  p_credit_document_id UUID, p_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_s     ledger.deferral_schedules%ROWTYPE;
  v_rem   BIGINT;
  v_doc   ledger.documents%ROWTYPE;
  v_dr    UUID;
  v_cr    UUID;
  v_je    UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_s FROM ledger.deferral_schedules WHERE tenant_id = p_tenant_id AND id = p_schedule_id;
  IF v_s.id IS NULL THEN
    RAISE EXCEPTION 'R4D_DEFERRAL_NOT_FOUND: %', p_schedule_id USING ERRCODE = 'P0002';
  END IF;
  IF p_mode IS NULL OR p_mode NOT IN ('ACCELERATE_TO_PNL','OFFSET_BY_CREDIT_DOC') OR p_cancel_date IS NULL
     OR (p_mode = 'OFFSET_BY_CREDIT_DOC') <> (p_credit_document_id IS NOT NULL) THEN
    RAISE EXCEPTION 'R4D_DEFERRAL_CANCEL_ARGS: ACCELERATE_TO_PNL takes a date; OFFSET_BY_CREDIT_DOC also takes the credit document'
      USING ERRCODE = '22023';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[p_cancel_date],
    ARRAY[v_s.balance_sheet_gl_account_id, v_s.pnl_gl_account_id]);
  SELECT * INTO v_s FROM ledger.deferral_schedules WHERE tenant_id = p_tenant_id AND id = p_schedule_id FOR UPDATE;
  IF v_s.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'R4D_DEFERRAL_NOT_ACTIVE: schedule % is %', v_s.schedule_no, v_s.status USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.deferral_schedule_lines WHERE tenant_id = p_tenant_id AND deferral_schedule_id = v_s.id ORDER BY id FOR UPDATE;
  SELECT COALESCE(sum(amount_agorot), 0) INTO v_rem FROM ledger.deferral_schedule_lines
   WHERE tenant_id = p_tenant_id AND deferral_schedule_id = v_s.id AND status = 'PLANNED';
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'CANCEL_DEFERRAL', p_schedule_id, v_actor,
    jsonb_build_object('mode', p_mode, 'cancel_date', p_cancel_date, 'credit_document_id', p_credit_document_id));
  IF p_mode = 'ACCELERATE_TO_PNL' THEN
    IF v_s.deferral_kind = 'PREPAID_EXPENSE' THEN
      v_dr := v_s.pnl_gl_account_id; v_cr := v_s.balance_sheet_gl_account_id;
    ELSE
      v_dr := v_s.balance_sheet_gl_account_id; v_cr := v_s.pnl_gl_account_id;
    END IF;
    v_je := ledger.post_entry_from_pack(p_tenant_id,
      jsonb_build_object('entry_mode', 'ACCRUAL', 'posting_date', p_cancel_date, 'actor_user_id', v_actor,
                         'description', 'ביטול האצה ' || v_s.schedule_no,
                         'lines', jsonb_build_array(
                            jsonb_build_object('account_id', v_dr, 'side', 'DEBIT', 'amount', v_rem),
                            jsonb_build_object('account_id', v_cr, 'side', 'CREDIT', 'amount', v_rem))),
      'PACK_FINANCE_OPS', 'deferral_schedules', 'DEFCANCEL:' || p_schedule_id::text);
  ELSE
    SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_credit_document_id;
    IF v_doc.id IS NULL OR v_doc.status <> 'FINALIZED'
       OR v_doc.doc_type <> (CASE WHEN v_s.deferral_kind = 'PREPAID_EXPENSE' THEN '710' ELSE '330' END)
       OR v_doc.amount_after_discount_agorot <> v_rem
       OR NOT EXISTS (SELECT 1 FROM ledger.journal_lines jl
                        JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
                       WHERE jl.tenant_id = p_tenant_id AND je.source_doc_id = v_doc.id AND je.status = 'POSTED'
                         AND jl.account_id = v_s.balance_sheet_gl_account_id) THEN
      RAISE EXCEPTION 'R4D_DEFERRAL_OFFSET_MISMATCH: the credit document must be a FINALIZED % of exactly % agorot ex-VAT on the schedule''s balance-sheet account',
        CASE WHEN v_s.deferral_kind = 'PREPAID_EXPENSE' THEN '710' ELSE '330' END, v_rem USING ERRCODE = '23514';
    END IF;
  END IF;
  UPDATE ledger.deferral_schedule_lines SET status = 'CANCELLED', revision = revision + 1
   WHERE tenant_id = p_tenant_id AND deferral_schedule_id = v_s.id AND status = 'PLANNED';
  UPDATE ledger.deferral_schedules
     SET status = 'CANCELLED', cancellation_mode = p_mode, cancellation_je_id = v_je,
         cancellation_approval_token_id = p_token_id
   WHERE tenant_id = p_tenant_id AND id = v_s.id;
  RETURN v_je;
END;
$$;

-- ===========================================================================
-- §3. Payroll — multi-batch months, side-aware lines, Form 102 PAYROLL, wages claims (R4-ADJ-11, #35 #38 #45)
-- Payroll never touches withholding_tax_ledger or the SUPPLIER_WHT Form 102 (supplier WHT / 856 is Ring 3's).
-- ===========================================================================
CREATE FUNCTION ledger.tg_r4d_01_payroll_state_gate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN COALESCE(NEW, OLD);
  END IF;
  IF TG_TABLE_NAME = 'payroll_batch_lines' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_STATE_RPC_ONLY: payroll lines are written by set_payroll_batch_lines() / import_payroll_batch()'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.status <> 'DRAFT' OR EXISTS (SELECT 1 FROM ledger.payroll_batch_lines l
                                          WHERE l.tenant_id = OLD.tenant_id AND l.payroll_batch_id = OLD.id) THEN
      RAISE EXCEPTION 'R4D_PAYROLL_STATE_RPC_ONLY: only an empty DRAFT batch may be deleted' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW.status <> 'DRAFT' OR (TG_OP = 'UPDATE' AND OLD.status <> 'DRAFT')
     OR num_nonnulls(NEW.payroll_je_id, NEW.reversal_je_id, NEW.approval_token_id,
                     NEW.reversal_approval_token_id, NEW.posted_by, NEW.posted_at,
                     NEW.reversed_by, NEW.reversed_at) > 0 THEN
    RAISE EXCEPTION 'R4D_PAYROLL_STATE_RPC_ONLY: batches are posted / reversed only through post_payroll_batch() / reverse_payroll_batch()'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION ledger.tg_r4d_02_payroll_validate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_fp ledger.fiscal_periods%ROWTYPE;
BEGIN
  -- pack off: refuse a new row for every role, BYPASSRLS il_erp_guard included, before any validator runs
  -- (same 42501 'row-level security' refusal the pack-gated policy gives; freeze checks still run on UPDATE / DELETE)
  IF TG_OP = 'INSERT' AND NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_FINANCE_OPS') THEN
    RAISE EXCEPTION 'R4_PACK_DISABLED: new row violates row-level security policy for table "%" (PACK_FINANCE_OPS is not enabled)', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.status <> 'DRAFT'
     AND (NEW.fiscal_period_id, NEW.payroll_year, NEW.payroll_month, NEW.batch_kind, NEW.batch_seq, NEW.file_sha256, NEW.employee_count,
          NEW.gross_wages_agorot, NEW.employer_ni_agorot, NEW.employee_ni_agorot, NEW.employee_health_agorot,
          NEW.employee_income_tax_102_agorot, NEW.employer_pension_agorot, NEW.employee_pension_agorot, NEW.employer_severance_agorot,
          NEW.employee_study_fund_agorot, NEW.employer_study_fund_agorot, NEW.employee_loan_3t_agorot, NEW.other_deductions_agorot,
          NEW.other_deductions_gl_account_id, NEW.net_wages_payable_agorot, NEW.created_by)
         IS DISTINCT FROM
         (OLD.fiscal_period_id, OLD.payroll_year, OLD.payroll_month, OLD.batch_kind, OLD.batch_seq, OLD.file_sha256, OLD.employee_count,
          OLD.gross_wages_agorot, OLD.employer_ni_agorot, OLD.employee_ni_agorot, OLD.employee_health_agorot,
          OLD.employee_income_tax_102_agorot, OLD.employer_pension_agorot, OLD.employee_pension_agorot, OLD.employer_severance_agorot,
          OLD.employee_study_fund_agorot, OLD.employer_study_fund_agorot, OLD.employee_loan_3t_agorot, OLD.other_deductions_agorot,
          OLD.other_deductions_gl_account_id, OLD.net_wages_payable_agorot, OLD.created_by) THEN
    RAISE EXCEPTION 'R4D_PAYROLL_HEADER_FROZEN: batch %/% % #% is %', NEW.payroll_year, NEW.payroll_month, NEW.batch_kind, NEW.batch_seq,
      OLD.status USING ERRCODE = '55000';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = NEW.tenant_id AND id = NEW.fiscal_period_id;
  IF v_fp.id IS NULL OR v_fp.period_kind <> 'REGULAR'
     OR make_date(NEW.payroll_year, NEW.payroll_month, 1) NOT BETWEEN v_fp.start_date AND v_fp.end_date THEN
    RAISE EXCEPTION 'R4D_PAYROLL_PERIOD_MISMATCH: %/% is not in fiscal period %', NEW.payroll_month, NEW.payroll_year, v_fp.period_code
      USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.other_deductions_gl_account_id,
    ARRAY['ASSET','LIABILITY','EXPENSE','REVENUE'], 'payroll other deductions', ARRAY['PAYROLL_OTHER_DEDUCTIONS_CLEARING']);
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_r4d_01_payroll_state_gate BEFORE INSERT OR UPDATE OR DELETE ON ledger.payroll_batches
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_01_payroll_state_gate();
CREATE TRIGGER trg_r4d_02_payroll_validate BEFORE INSERT OR UPDATE ON ledger.payroll_batches
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_02_payroll_validate();
CREATE TRIGGER trg_r4d_01_payroll_line_state_gate BEFORE INSERT OR UPDATE OR DELETE ON ledger.payroll_batch_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_01_payroll_state_gate();

-- The header amount and the sides each component's lines must carry (the side-aware reconciliation of #45).
CREATE FUNCTION ledger._r4d_payroll_expected(p_b ledger.payroll_batches)
RETURNS TABLE (component TEXT, side TEXT, amount BIGINT) LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, ledger
AS $$
  SELECT * FROM (VALUES
    ('GROSS_WAGES', 'DEBIT', p_b.gross_wages_agorot),
    ('EMPLOYER_NI', 'DEBIT', p_b.employer_ni_agorot),          ('EMPLOYER_NI', 'CREDIT', p_b.employer_ni_agorot),
    ('EMPLOYER_PENSION', 'DEBIT', p_b.employer_pension_agorot), ('EMPLOYER_PENSION', 'CREDIT', p_b.employer_pension_agorot),
    ('EMPLOYER_SEVERANCE', 'DEBIT', p_b.employer_severance_agorot), ('EMPLOYER_SEVERANCE', 'CREDIT', p_b.employer_severance_agorot),
    ('EMPLOYER_STUDY_FUND', 'DEBIT', p_b.employer_study_fund_agorot), ('EMPLOYER_STUDY_FUND', 'CREDIT', p_b.employer_study_fund_agorot),
    ('EMPLOYEE_NI', 'CREDIT', p_b.employee_ni_agorot),
    ('EMPLOYEE_HEALTH', 'CREDIT', p_b.employee_health_agorot),
    ('INCOME_TAX_102', 'CREDIT', p_b.employee_income_tax_102_agorot),
    ('EMPLOYEE_PENSION', 'CREDIT', p_b.employee_pension_agorot),
    ('EMPLOYEE_STUDY_FUND', 'CREDIT', p_b.employee_study_fund_agorot),
    ('EMPLOYEE_LOAN_3T', 'CREDIT', p_b.employee_loan_3t_agorot),
    ('OTHER_DEDUCTION', CASE WHEN p_b.other_deductions_agorot >= 0 THEN 'CREDIT' ELSE 'DEBIT' END, abs(p_b.other_deductions_agorot)),
    ('NET_WAGES', 'CREDIT', p_b.net_wages_payable_agorot)) v(component, side, amount);
$$;

-- Routing (per line): which side and which account each component may use.
CREATE FUNCTION ledger.tg_r4d_03_payroll_line_routing()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_b    ledger.payroll_batches%ROWTYPE;
  v_a    ledger.gl_accounts%ROWTYPE;
  v_role TEXT;
  v_ok   BOOLEAN;
BEGIN
  -- pack off: refuse a new row for every role, BYPASSRLS il_erp_guard included, before any validator runs
  -- (same 42501 'row-level security' refusal the pack-gated policy gives; freeze checks still run on UPDATE / DELETE)
  IF TG_OP = 'INSERT' AND NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_FINANCE_OPS') THEN
    RAISE EXCEPTION 'R4_PACK_DISABLED: new row violates row-level security policy for table "%" (PACK_FINANCE_OPS is not enabled)', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_b FROM ledger.payroll_batches WHERE tenant_id = NEW.tenant_id AND id = NEW.payroll_batch_id;
  IF v_b.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_BATCH_NOT_DRAFT: batch is %', v_b.status USING ERRCODE = '55000';
  END IF;
  SELECT * INTO v_a FROM ledger.gl_accounts WHERE tenant_id = NEW.tenant_id AND id = NEW.gl_account_id;
  v_role := CASE NEW.payroll_component
    WHEN 'EMPLOYER_NI' THEN 'SOCIAL_SECURITY_PAYABLE'    WHEN 'EMPLOYEE_NI' THEN 'SOCIAL_SECURITY_PAYABLE'
    WHEN 'EMPLOYEE_HEALTH' THEN 'SOCIAL_SECURITY_PAYABLE' WHEN 'INCOME_TAX_102' THEN 'PAYROLL_TAX_102_PAYABLE'
    WHEN 'EMPLOYER_PENSION' THEN 'PAYROLL_PENSION_PAYABLE' WHEN 'EMPLOYEE_PENSION' THEN 'PAYROLL_PENSION_PAYABLE'
    WHEN 'EMPLOYER_SEVERANCE' THEN 'PAYROLL_SEVERANCE_PAYABLE'
    WHEN 'EMPLOYER_STUDY_FUND' THEN 'PAYROLL_STUDY_FUND_PAYABLE' WHEN 'EMPLOYEE_STUDY_FUND' THEN 'PAYROLL_STUDY_FUND_PAYABLE'
    WHEN 'NET_WAGES' THEN 'PAYROLL_WAGES_PAYABLE' ELSE NULL END;
  v_ok := v_a.id IS NOT NULL AND v_a.is_active AND CASE
    -- expense sides: gross wages, and the DEBIT half of each employer contribution (pack-ownable or a PAYROLL_*_EXPENSE role)
    WHEN NEW.payroll_component = 'GROSS_WAGES' OR (NEW.payroll_component LIKE 'EMPLOYER\_%' AND NEW.side = 'DEBIT') THEN
         NEW.side = 'DEBIT' AND v_a.account_class IN ('EXPENSE','COGS') AND v_a.subledger_kind = 'GENERAL'
         AND (v_a.system_role IS NULL OR v_a.system_role LIKE 'PAYROLL\_%\_EXPENSE')
    WHEN NEW.payroll_component = 'EMPLOYEE_LOAN_3T' THEN
         NEW.side = 'CREDIT' AND EXISTS (SELECT 1 FROM ledger.loans lo WHERE lo.tenant_id = NEW.tenant_id AND lo.id = NEW.employee_loan_id
                                           AND lo.loan_kind = 'EMPLOYEE_LOAN_3T' AND lo.principal_gl_account_id = NEW.gl_account_id)
    WHEN NEW.payroll_component = 'OTHER_DEDUCTION' THEN
         NEW.side = CASE WHEN v_b.other_deductions_agorot >= 0 THEN 'CREDIT' ELSE 'DEBIT' END
         AND NEW.gl_account_id = v_b.other_deductions_gl_account_id
    ELSE NEW.side = 'CREDIT' AND v_a.system_role = v_role END;
  IF NOT v_ok THEN
    RAISE EXCEPTION 'R4D_PAYROLL_ROUTING: line % % % may not use account % (class %, role %)', NEW.line_seq, NEW.payroll_component, NEW.side,
      v_a.account_no, v_a.account_class, COALESCE(v_a.system_role, '-') USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_r4d_03_payroll_line_routing BEFORE INSERT OR UPDATE ON ledger.payroll_batch_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_03_payroll_line_routing();

-- Header <-> lines reconciliation (#47 CHECK holds on the header; every component's side sums equal the header;
-- every employer contribution has both its expense DEBIT and its liability CREDIT; debits = credits).
CREATE FUNCTION ledger._r4d_payroll_reconcile(p_tenant_id UUID, p_batch_id UUID, p_allow_empty BOOLEAN)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_b   ledger.payroll_batches%ROWTYPE;
  v_bad RECORD;
  v_n   INTEGER;
BEGIN
  SELECT * INTO v_b FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id;
  IF v_b.id IS NULL THEN
    RETURN;   -- batch row gone in the same transaction
  END IF;
  SELECT count(*) INTO v_n FROM ledger.payroll_batch_lines WHERE tenant_id = p_tenant_id AND payroll_batch_id = p_batch_id;
  IF v_n = 0 AND p_allow_empty THEN
    RETURN;
  END IF;
  IF v_n < 2 THEN
    RAISE EXCEPTION 'R4D_PAYROLL_RECONCILE: batch %/% has % line(s); a payroll entry needs lines', v_b.payroll_month, v_b.payroll_year, v_n
      USING ERRCODE = '23514';
  END IF;
  SELECT e.component, e.side, e.amount, COALESCE(s.amt, 0) AS lines INTO v_bad
    FROM ledger._r4d_payroll_expected(v_b) e
    FULL JOIN (SELECT l.payroll_component, l.side, sum(l.amount_agorot)::bigint AS amt FROM ledger.payroll_batch_lines l
                WHERE l.tenant_id = p_tenant_id AND l.payroll_batch_id = p_batch_id GROUP BY 1, 2) s
      ON s.payroll_component = e.component AND s.side = e.side
   WHERE COALESCE(e.amount, 0) IS DISTINCT FROM COALESCE(s.amt, 0)
   ORDER BY 1, 2 LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'R4D_PAYROLL_RECONCILE: % % lines total % agorot, header says %', v_bad.component, v_bad.side, v_bad.lines,
      COALESCE(v_bad.amount, 0) USING ERRCODE = '23514';
  END IF;
  IF (SELECT sum(CASE side WHEN 'DEBIT' THEN amount_agorot ELSE -amount_agorot END) FROM ledger.payroll_batch_lines
       WHERE tenant_id = p_tenant_id AND payroll_batch_id = p_batch_id) <> 0 THEN
    RAISE EXCEPTION 'R4D_PAYROLL_UNBALANCED: batch lines do not balance' USING ERRCODE = '23514';
  END IF;
END;
$$;

CREATE FUNCTION ledger.tg_payroll_batch_lines_balance_and_header_reconcile()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger._r4d_payroll_reconcile(COALESCE(NEW.tenant_id, OLD.tenant_id), COALESCE(NEW.payroll_batch_id, OLD.payroll_batch_id), true);
  RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_payroll_batch_lines_balance_and_header_reconcile
  AFTER INSERT OR UPDATE OR DELETE ON ledger.payroll_batch_lines
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
  EXECUTE FUNCTION ledger.tg_payroll_batch_lines_balance_and_header_reconcile();

-- Replace a DRAFT batch's lines (JSON array of {payroll_component, gl_account_id, side, amount_agorot,
-- dimension_value_id?, employee_loan_id?, description?}); reconciles before returning.
CREATE FUNCTION ledger.set_payroll_batch_lines(p_tenant_id UUID, p_batch_id UUID, p_lines JSONB)
RETURNS INTEGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_b     ledger.payroll_batches%ROWTYPE;
  v_n     INTEGER;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_b FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id FOR UPDATE;
  IF v_b.id IS NULL THEN
    RAISE EXCEPTION 'R4D_PAYROLL_NOT_FOUND: %', p_batch_id USING ERRCODE = 'P0002';
  END IF;
  IF v_b.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_BATCH_NOT_DRAFT: batch is %', v_b.status USING ERRCODE = '55000';
  END IF;
  IF jsonb_typeof(p_lines) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_LINES_INVALID: lines must be a JSON array' USING ERRCODE = '22023';
  END IF;
  DELETE FROM ledger.payroll_batch_lines WHERE tenant_id = p_tenant_id AND payroll_batch_id = p_batch_id;
  INSERT INTO ledger.payroll_batch_lines (tenant_id, payroll_batch_id, line_seq, payroll_component, gl_account_id, dimension_value_id,
    employee_loan_id, side, amount_agorot, description)
  SELECT p_tenant_id, p_batch_id, n::int, e->>'payroll_component', (e->>'gl_account_id')::uuid, (e->>'dimension_value_id')::uuid,
         (e->>'employee_loan_id')::uuid, e->>'side', (e->>'amount_agorot')::bigint, left(e->>'description', 100)
    FROM jsonb_array_elements(p_lines) WITH ORDINALITY AS x(e, n) ORDER BY n;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  PERFORM ledger._r4d_payroll_reconcile(p_tenant_id, p_batch_id, false);
  RETURN v_n;
END;
$$;

-- Form 102 PAYROLL part (never SUPPLIER_WHT): whole-shekel gross and tax of the month's POSTED batches.
CREATE FUNCTION ledger._r4d_recompute_form102_payroll(p_tenant_id UUID, p_year SMALLINT, p_month SMALLINT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_gross BIGINT;
  v_tax   BIGINT;
  v_f     ledger.form102_filings%ROWTYPE;
BEGIN
  SELECT COALESCE(sum(gross_wages_agorot), 0), COALESCE(sum(employee_income_tax_102_agorot), 0) INTO v_gross, v_tax
    FROM ledger.payroll_batches
   WHERE tenant_id = p_tenant_id AND payroll_year = p_year AND payroll_month = p_month AND status = 'POSTED';
  SELECT * INTO v_f FROM ledger.form102_filings
   WHERE tenant_id = p_tenant_id AND filing_kind = 'PAYROLL' AND tax_year = p_year AND tax_month = p_month FOR UPDATE;
  IF v_f.id IS NULL THEN
    INSERT INTO ledger.form102_filings (tenant_id, filing_kind, tax_year, tax_month, status, filed_payroll_gross_nis, filed_payroll_tax_nis)
    VALUES (p_tenant_id, 'PAYROLL', p_year, p_month, 'OPEN', ledger.round_half_up_div(v_gross, 100), ledger.round_half_up_div(v_tax, 100));
  ELSIF v_f.status = 'LOCKED' THEN
    RAISE EXCEPTION 'R4D_FORM102_PAYROLL_LOCKED: Form 102 payroll %/% is locked; post a correction in an open month', p_month, p_year
      USING ERRCODE = '55000';
  ELSE
    UPDATE ledger.form102_filings
       SET filed_payroll_gross_nis = ledger.round_half_up_div(v_gross, 100), filed_payroll_tax_nis = ledger.round_half_up_div(v_tax, 100),
           revision = revision + 1
     WHERE tenant_id = p_tenant_id AND id = v_f.id;
  END IF;
END;
$$;

CREATE FUNCTION ledger.post_payroll_batch(p_tenant_id UUID, p_batch_id UUID, p_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_b     ledger.payroll_batches%ROWTYPE;
  v_date  DATE;
  v_lines JSONB;
  v_je    UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_b FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id;
  IF v_b.id IS NULL THEN
    RAISE EXCEPTION 'R4D_PAYROLL_NOT_FOUND: %', p_batch_id USING ERRCODE = 'P0002';
  END IF;
  v_date := (make_date(v_b.payroll_year, v_b.payroll_month, 1) + INTERVAL '1 month' - INTERVAL '1 day')::date;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[v_date],
    ARRAY(SELECT DISTINCT gl_account_id FROM ledger.payroll_batch_lines WHERE tenant_id = p_tenant_id AND payroll_batch_id = p_batch_id));
  SELECT * INTO v_b FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id FOR UPDATE;
  IF v_b.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_BATCH_NOT_DRAFT: batch is %', v_b.status USING ERRCODE = '55000';
  END IF;
  IF v_b.batch_kind = 'REGULAR' AND EXISTS (
       SELECT 1 FROM ledger.payroll_batches b WHERE b.tenant_id = p_tenant_id AND b.id <> p_batch_id AND b.batch_kind = 'REGULAR'
          AND b.status = 'POSTED' AND b.payroll_year = v_b.payroll_year AND b.payroll_month = v_b.payroll_month) THEN
    RAISE EXCEPTION 'R4D_PAYROLL_DUPLICATE_REGULAR: %/% already has a POSTED REGULAR batch; use SUPPLEMENTARY / BONUS_SEVERANCE',
      v_b.payroll_month, v_b.payroll_year USING ERRCODE = '23505';
  END IF;
  PERFORM ledger._r4d_payroll_reconcile(p_tenant_id, p_batch_id, false);
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'POST_PAYROLL_BATCH', p_batch_id, v_actor);
  SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('account_id', l.gl_account_id, 'side', l.side, 'amount', l.amount_agorot,
                     'memo', COALESCE(l.description, l.payroll_component), 'dimension_value_id', l.dimension_value_id)) ORDER BY l.line_seq)
    INTO v_lines FROM ledger.payroll_batch_lines l WHERE l.tenant_id = p_tenant_id AND l.payroll_batch_id = p_batch_id;
  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'PAYROLL', 'posting_date', v_date, 'actor_user_id', v_actor,
                       'description', 'שכר ' || lpad(v_b.payroll_month::text, 2, '0') || '/' || v_b.payroll_year || ' ' || v_b.batch_kind
                                      || ' #' || v_b.batch_seq, 'lines', v_lines),
    'PACK_FINANCE_OPS', 'payroll_batches', 'PAYROLL:' || p_batch_id::text);
  UPDATE ledger.payroll_batches
     SET status = 'POSTED', payroll_je_id = v_je, approval_token_id = p_token_id,
         posted_by = v_actor, posted_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_batch_id;
  PERFORM ledger._r4d_recompute_form102_payroll(p_tenant_id, v_b.payroll_year, v_b.payroll_month);
  RETURN v_je;
END;
$$;

-- Reverse a POSTED batch that has not been paid (no ACTIVE wages claim): STORNO of its entry, Form 102 recomputed.
CREATE FUNCTION ledger.reverse_payroll_batch(p_tenant_id UUID, p_batch_id UUID, p_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_b     ledger.payroll_batches%ROWTYPE;
  v_je    ledger.journal_entries%ROWTYPE;
  v_st    UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_b FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id;
  IF v_b.id IS NULL THEN
    RAISE EXCEPTION 'R4D_PAYROLL_NOT_FOUND: %', p_batch_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_je FROM ledger.journal_entries WHERE tenant_id = p_tenant_id AND id = v_b.payroll_je_id;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[COALESCE(v_je.posting_date, CURRENT_DATE)],
    ARRAY(SELECT DISTINCT account_id FROM ledger.journal_lines WHERE tenant_id = p_tenant_id AND journal_entry_id = v_b.payroll_je_id));
  SELECT * INTO v_b FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id FOR NO KEY UPDATE;
  IF v_b.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_NOT_POSTED: batch is %', v_b.status USING ERRCODE = '55000';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.bank_feed_tx_claims
              WHERE tenant_id = p_tenant_id AND payroll_batch_id = p_batch_id AND status = 'ACTIVE') THEN
    RAISE EXCEPTION 'R4D_PAYROLL_HAS_ACTIVE_CLAIM: wages of this batch were already matched to the bank; release the claims first'
      USING ERRCODE = '55000';
  END IF;
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'REVERSE_PAYROLL_BATCH', p_batch_id, v_actor);
  SELECT r.storno_je_id INTO v_st
    FROM ledger._reverse_journal_entry_internal(p_tenant_id, v_je.id, v_je.fiscal_period_id, v_je.posting_date, v_actor, NULL, true, NULL) r;
  UPDATE ledger.payroll_batches
     SET status = 'REVERSED', reversal_je_id = v_st, reversal_approval_token_id = p_token_id,
         reversed_by = v_actor, reversed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_batch_id;
  PERFORM ledger._r4d_recompute_form102_payroll(p_tenant_id, v_b.payroll_year, v_b.payroll_month);
  RETURN v_st;
END;
$$;

-- Pay (part of) a batch's net wages from one bank line (torture #35): PAYROLL_WAGES_BATCH claim (the base claim
-- trigger caps the running total at net_wages_payable and serialises claimers on the batch row), DR wages payable /
-- CR bank; when the batch is fully paid, a system reconciliation (origin PAYROLL_WAGES_BATCH) closes wages payable.
CREATE FUNCTION ledger.pay_payroll_wages(p_tenant_id UUID, p_batch_id UUID, p_feed_tx_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_b     ledger.payroll_batches%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_bank  UUID;
  v_wages UUID;
  v_je    UUID;
  v_paid  BIGINT;
  v_rl    JSONB;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_tx.bank_account_id;
  IF v_tx.id IS NULL OR v_bank IS NULL OR v_tx.currency_code <> 'ILS' OR v_tx.direction <> 'OUTFLOW' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_BANK_LINE: wages are paid from an ILS bank outflow' USING ERRCODE = '23514';
  END IF;
  v_wages := ledger._r3_role_account(p_tenant_id, 'PAYROLL_WAGES_PAYABLE');
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[v_tx.booking_date], ARRAY[v_wages, v_bank]);
  PERFORM 1 FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id FOR SHARE;
  SELECT * INTO v_b FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id FOR NO KEY UPDATE;
  IF v_b.id IS NULL OR v_b.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_NOT_POSTED: batch is %', COALESCE(v_b.status, 'missing') USING ERRCODE = '55000';
  END IF;
  INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, payroll_batch_id, claimed_signed_minor, claimed_signed_base_agorot)
  VALUES (p_tenant_id, p_feed_tx_id, 'PAYROLL_WAGES_BATCH', p_batch_id, -v_tx.amount_minor, -v_tx.amount_minor);
  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'PAYROLL', 'posting_date', v_tx.booking_date, 'actor_user_id', v_actor,
                       'description', 'תשלום שכר ' || lpad(v_b.payroll_month::text, 2, '0') || '/' || v_b.payroll_year,
                       'lines', jsonb_build_array(
                          jsonb_build_object('account_id', v_wages, 'side', 'DEBIT', 'amount', v_tx.amount_minor),
                          jsonb_build_object('account_id', v_bank, 'side', 'CREDIT', 'amount', v_tx.amount_minor))),
    'PACK_FINANCE_OPS', 'payroll_batches', 'PAYWAGE:' || p_feed_tx_id::text);
  SELECT COALESCE(sum(-claimed_signed_base_agorot), 0) INTO v_paid FROM ledger.bank_feed_tx_claims
   WHERE tenant_id = p_tenant_id AND payroll_batch_id = p_batch_id AND status = 'ACTIVE';
  IF v_paid = v_b.net_wages_payable_agorot THEN
    SELECT jsonb_agg(jsonb_build_object('journal_line_id', jl.id,
                     'allocated_signed_agorot', CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END))
      INTO v_rl
      FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = p_tenant_id AND jl.account_id = v_wages AND je.status = 'POSTED'
       AND (je.id = v_b.payroll_je_id
            OR (je.source_system = 'PACK:payroll_batches'
                AND je.external_ref IN (SELECT 'PAYWAGE:' || c.bank_feed_tx_id::text FROM ledger.bank_feed_tx_claims c
                                         WHERE c.tenant_id = p_tenant_id AND c.payroll_batch_id = p_batch_id AND c.status = 'ACTIVE')));
    PERFORM ledger._r3_system_recon(p_tenant_id, v_wages, v_tx.booking_date, 'PAYROLL_WAGES_BATCH', p_batch_id, v_actor, v_rl);
  END IF;
  RETURN v_je;
END;
$$;

-- Statutory due dates for payroll withholding (#45): WHT_102_PAYROLL (income tax) and SOCIAL_SECURITY (employer + employee
-- NI + health) of the month's POSTED batches, ACCRUED on the 15 / 16 / 19 rule moved to a business day. WHT_102_SUPPLIER untouched.
CREATE FUNCTION ledger.reconcile_payroll_statutory_due_dates(p_tenant_id UUID, p_report_code CHAR(6), p_due_day SMALLINT)
RETURNS TABLE (tax_kind TEXT, amount_due_agorot BIGINT, due_date DATE) LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_y     SMALLINT := substr(p_report_code, 1, 4)::smallint;
  v_m     SMALLINT := substr(p_report_code, 5, 2)::smallint;
  v_fp    ledger.fiscal_periods%ROWTYPE;
  v_tax   BIGINT;
  v_ss    BIGINT;
  v_due   DATE;
  v_k     RECORD;
  v_old   ledger.statutory_tax_payments%ROWTYPE;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_due_day IS NULL OR p_due_day NOT IN (15, 16, 19) THEN
    RAISE EXCEPTION 'R4D_PAYROLL_DUE_DAY: payroll withholding is due on the 15th, 16th or 19th (got %)', p_due_day USING ERRCODE = '22023';
  END IF;
  v_fp := ledger._r3_period(p_tenant_id, make_date(v_y, v_m, 1));
  PERFORM 1 FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND payroll_year = v_y AND payroll_month = v_m ORDER BY id FOR SHARE;
  SELECT COALESCE(sum(employee_income_tax_102_agorot), 0),
         COALESCE(sum(employer_ni_agorot + employee_ni_agorot + employee_health_agorot), 0) INTO v_tax, v_ss
    FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND payroll_year = v_y AND payroll_month = v_m AND status = 'POSTED';
  v_due := ledger._r3_tax_due_date(p_tenant_id, p_report_code, p_due_day);
  FOR v_k IN SELECT * FROM (VALUES ('WHT_102_PAYROLL', v_tax), ('SOCIAL_SECURITY', v_ss)) x(kind, amt) LOOP
    SELECT * INTO v_old FROM ledger.statutory_tax_payments s
     WHERE s.tenant_id = p_tenant_id AND s.tax_kind = v_k.kind AND s.report_period_code = p_report_code FOR UPDATE;
    IF v_old.id IS NULL THEN
      INSERT INTO ledger.statutory_tax_payments (tenant_id, tax_kind, report_period_code, fiscal_period_id, due_day_rule, due_date,
        amount_due_agorot, status, created_by)
      VALUES (p_tenant_id, v_k.kind, p_report_code, v_fp.id, p_due_day, v_due, v_k.amt, 'ACCRUED', v_actor);
    ELSIF v_old.status IN ('PAID_RECONCILED','CARRIED_FORWARD') THEN
      IF v_old.amount_due_agorot <> v_k.amt THEN
        RAISE EXCEPTION 'R4D_PAYROLL_STATUTORY_PAID: % % is % at % agorot; payroll now gives %', v_k.kind, p_report_code, v_old.status,
          v_old.amount_due_agorot, v_k.amt USING ERRCODE = '55000';
      END IF;
    ELSE
      UPDATE ledger.statutory_tax_payments s
         SET amount_due_agorot = v_k.amt, due_day_rule = p_due_day, due_date = v_due, status = 'ACCRUED', revision = s.revision + 1
       WHERE s.tenant_id = p_tenant_id AND s.id = v_old.id;
    END IF;
    tax_kind := v_k.kind; amount_due_agorot := v_k.amt; due_date := v_due;
    RETURN NEXT;
  END LOOP;
END;
$$;

-- ===========================================================================
-- §4. Payroll import templates — PayrollColumnMapV1 (additionalProperties: false) + the 7 vendor normaliser (#45)
-- column_map_jsonb:  {schema_version:'1.0', delimiter?, header_rows?, amount_unit?: AGOROT|NIS, sheet_name?,
--                     columns?: {COMPONENT: 0-based index | header text}            (CSV / XLSX)
--                     fixed_width_slices?: {COMPONENT: {start >= 1, length >= 1}}   (TXT_FIXED / MOVEIN / FNC)
--                     record_type_filter?: {start, length, value}}                 (fixed-width only)
-- component_gl_map_jsonb: {COMPONENT: {debit?: account_no, credit?: account_no, account?: account_no, loan_no?: loan_no}}
-- ===========================================================================
CREATE FUNCTION ledger._r4d_payroll_components()
RETURNS TEXT[] LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT ARRAY['GROSS_WAGES','NET_WAGES','EMPLOYER_NI','EMPLOYEE_NI','EMPLOYEE_HEALTH','INCOME_TAX_102','EMPLOYER_PENSION',
               'EMPLOYEE_PENSION','EMPLOYER_SEVERANCE','EMPLOYEE_STUDY_FUND','EMPLOYER_STUDY_FUND','EMPLOYEE_LOAN_3T','OTHER_DEDUCTION'];
$$;

CREATE FUNCTION ledger.tg_r4d_payroll_template_validate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  m        JSONB := NEW.column_map_jsonb;
  v_fixed  BOOLEAN := NEW.file_format IN ('TXT_FIXED','MOVEIN','FNC');
  v_map    JSONB;
  v_k      TEXT;
  v_v      JSONB;
  v_bad    TEXT;
BEGIN
  -- pack off: refuse a new row for every role, BYPASSRLS il_erp_guard included, before any validator runs
  -- (same 42501 'row-level security' refusal the pack-gated policy gives; freeze checks still run on UPDATE / DELETE)
  IF TG_OP = 'INSERT' AND NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_FINANCE_OPS') THEN
    RAISE EXCEPTION 'R4_PACK_DISABLED: new row violates row-level security policy for table "%" (PACK_FINANCE_OPS is not enabled)', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  SELECT string_agg(k, ',') INTO v_bad FROM jsonb_object_keys(m) k
   WHERE k NOT IN ('schema_version','delimiter','header_rows','amount_unit','sheet_name','columns','fixed_width_slices','record_type_filter');
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_PAYROLL_COLUMN_MAP_INVALID: unknown key(s) % (PayrollColumnMapV1 allows no additional properties)', v_bad
      USING ERRCODE = '23514';
  END IF;
  IF m ? 'amount_unit' AND m->>'amount_unit' NOT IN ('AGOROT','NIS') THEN
    RAISE EXCEPTION 'R4D_PAYROLL_COLUMN_MAP_INVALID: amount_unit is AGOROT or NIS' USING ERRCODE = '23514';
  END IF;
  IF m ? 'header_rows' AND (jsonb_typeof(m->'header_rows') <> 'number' OR (m->>'header_rows')::numeric NOT IN (0, 1, 2, 3)) THEN
    RAISE EXCEPTION 'R4D_PAYROLL_COLUMN_MAP_INVALID: header_rows is 0..3' USING ERRCODE = '23514';
  END IF;
  IF v_fixed THEN
    IF jsonb_typeof(m->'fixed_width_slices') IS DISTINCT FROM 'object' OR m->'fixed_width_slices' = '{}'::jsonb OR m ? 'columns' THEN
      RAISE EXCEPTION 'R4D_PAYROLL_COLUMN_MAP_INVALID: % needs fixed_width_slices (and no columns)', NEW.file_format USING ERRCODE = '23514';
    END IF;
    v_map := m->'fixed_width_slices';
    FOR v_k, v_v IN SELECT * FROM jsonb_each(v_map) LOOP
      IF jsonb_typeof(v_v) <> 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_v) x WHERE x NOT IN ('start','length')) > 0
         OR jsonb_typeof(v_v->'start') IS DISTINCT FROM 'number' OR jsonb_typeof(v_v->'length') IS DISTINCT FROM 'number'
         OR (v_v->>'start')::numeric < 1 OR (v_v->>'length')::numeric < 1 THEN
        RAISE EXCEPTION 'R4D_PAYROLL_COLUMN_MAP_INVALID: slice % must be {start >= 1, length >= 1}', v_k USING ERRCODE = '23514';
      END IF;
    END LOOP;
    IF m ? 'record_type_filter' AND (jsonb_typeof(m->'record_type_filter') <> 'object'
       OR (SELECT count(*) FROM jsonb_object_keys(m->'record_type_filter') x WHERE x NOT IN ('start','length','value')) > 0) THEN
      RAISE EXCEPTION 'R4D_PAYROLL_COLUMN_MAP_INVALID: record_type_filter is {start, length, value}' USING ERRCODE = '23514';
    END IF;
  ELSE
    IF jsonb_typeof(m->'columns') IS DISTINCT FROM 'object' OR m->'columns' = '{}'::jsonb OR m ? 'fixed_width_slices' OR m ? 'record_type_filter' THEN
      RAISE EXCEPTION 'R4D_PAYROLL_COLUMN_MAP_INVALID: % needs columns (and no fixed_width_slices)', NEW.file_format USING ERRCODE = '23514';
    END IF;
    v_map := m->'columns';
    IF EXISTS (SELECT 1 FROM jsonb_each(v_map) e WHERE jsonb_typeof(e.value) NOT IN ('number','string')
                OR (jsonb_typeof(e.value) = 'number' AND (e.value::text)::numeric < 0)) THEN
      RAISE EXCEPTION 'R4D_PAYROLL_COLUMN_MAP_INVALID: a column is a 0-based index or a header name' USING ERRCODE = '23514';
    END IF;
  END IF;
  SELECT string_agg(k, ',') INTO v_bad FROM jsonb_object_keys(v_map) k WHERE NOT (k = ANY (ledger._r4d_payroll_components()));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_PAYROLL_COMPONENT_INVALID: % is not a payroll_component', v_bad USING ERRCODE = '23514';
  END IF;
  IF NOT (v_map ? 'GROSS_WAGES' AND v_map ? 'NET_WAGES') THEN
    RAISE EXCEPTION 'R4D_PAYROLL_COLUMN_MAP_INVALID: GROSS_WAGES and NET_WAGES are required' USING ERRCODE = '23514';
  END IF;
  SELECT string_agg(k, ',') INTO v_bad FROM jsonb_object_keys(NEW.component_gl_map_jsonb) k
   WHERE NOT (k = ANY (ledger._r4d_payroll_components()));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_PAYROLL_COMPONENT_INVALID: % is not a payroll_component', v_bad USING ERRCODE = '23514';
  END IF;
  FOR v_k, v_v IN SELECT * FROM jsonb_each(NEW.component_gl_map_jsonb) LOOP
    IF jsonb_typeof(v_v) <> 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_v) x WHERE x NOT IN ('debit','credit','account','loan_no')) > 0 THEN
      RAISE EXCEPTION 'R4D_PAYROLL_COLUMN_MAP_INVALID: gl map % is {debit?, credit?, account?, loan_no?}', v_k USING ERRCODE = '23514';
    END IF;
    SELECT string_agg(v_v->>x, ',') INTO v_bad FROM unnest(ARRAY['debit','credit','account']) x
     WHERE v_v ? x AND NOT EXISTS (SELECT 1 FROM ledger.gl_accounts a WHERE a.tenant_id = NEW.tenant_id AND a.account_no = v_v->>x);
    IF v_bad IS NOT NULL THEN
      RAISE EXCEPTION 'R4D_PAYROLL_TEMPLATE_ACCOUNT: gl map % names unknown account(s) %', v_k, v_bad USING ERRCODE = '23503';
    END IF;
  END LOOP;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_r4d_payroll_template_validate BEFORE INSERT OR UPDATE ON ledger.payroll_import_templates
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4d_payroll_template_validate();

-- One amount cell -> agorot (AGOROT: signed integer; NIS: at most 2 decimals). Anything else is refused, never rounded.
CREATE FUNCTION ledger._r4d_payroll_amount(p_raw TEXT, p_unit TEXT, p_where TEXT)
RETURNS BIGINT LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  v TEXT := btrim(COALESCE(p_raw, ''), E' \t\r"');
BEGIN
  IF v = '' THEN
    RETURN 0;
  END IF;
  IF p_unit = 'NIS' THEN
    IF v !~ '^[+-]?[0-9]+(\.[0-9]{1,2})?$' THEN
      RAISE EXCEPTION 'R4D_PAYROLL_IMPORT_VALUE: % is not a shekel amount (%)', v, p_where USING ERRCODE = '22023';
    END IF;
    RETURN (v::numeric * 100)::bigint;
  END IF;
  IF v !~ '^[+-]?[0-9]+$' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_IMPORT_VALUE: % is not an agorot integer (%)', v, p_where USING ERRCODE = '22023';
  END IF;
  RETURN v::bigint;
END;
$$;

-- Normalise one vendor file into a DRAFT batch + side-aware lines (#45). CSV / TXT_FIXED / MOVEIN / FNC are parsed from
-- the text payload; XLSX arrives as the sheet's rows already extracted to a JSON array of arrays (the binary workbook is
-- read by the API layer). Each data row is one employee; components are summed per batch.
CREATE FUNCTION ledger.import_payroll_batch(p_tenant_id UUID, p_template_code TEXT, p_year SMALLINT, p_month SMALLINT,
  p_batch_kind TEXT, p_batch_seq SMALLINT, p_payload TEXT, p_dimension_value_id UUID DEFAULT NULL)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor  UUID;
  v_t      ledger.payroll_import_templates%ROWTYPE;
  m        JSONB;
  v_unit   TEXT;
  v_skip   INTEGER;
  v_rows   TEXT[][];
  v_lines  TEXT[];
  v_hdr    TEXT[];
  v_cells  TEXT[];
  v_sum    JSONB := '{}'::jsonb;
  v_n      INTEGER := 0;
  v_comp   TEXT;
  v_spec   JSONB;
  v_raw    TEXT;
  v_idx    INTEGER;
  v_line   TEXT;
  v_xrow   JSONB;
  i        INTEGER;
  a        JSONB;
  v_b      ledger.payroll_batches%ROWTYPE;
  v_id     UUID;
  v_out    JSONB := '[]'::jsonb;
  v_amt    BIGINT;
  v_dr     UUID;
  v_cr     UUID;
  v_loan   ledger.loans%ROWTYPE;
  v_fp     ledger.fiscal_periods%ROWTYPE;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_t FROM ledger.payroll_import_templates WHERE tenant_id = p_tenant_id AND template_code = p_template_code AND is_active;
  IF v_t.id IS NULL THEN
    RAISE EXCEPTION 'R4D_PAYROLL_TEMPLATE_NOT_FOUND: %', p_template_code USING ERRCODE = 'P0002';
  END IF;
  m := v_t.column_map_jsonb;
  v_unit := COALESCE(m->>'amount_unit', 'AGOROT');
  v_skip := COALESCE((m->>'header_rows')::int, CASE WHEN v_t.file_format IN ('CSV','XLSX') THEN 1 ELSE 0 END);
  IF v_t.file_format = 'XLSX' THEN
    IF jsonb_typeof(p_payload::jsonb) <> 'array' THEN
      RAISE EXCEPTION 'R4D_PAYROLL_IMPORT_VALUE: an XLSX payload is the sheet as a JSON array of rows' USING ERRCODE = '22023';
    END IF;
    i := 0;
    FOR v_xrow IN SELECT value FROM jsonb_array_elements(p_payload::jsonb) LOOP
      i := i + 1;
      v_cells := ARRAY(SELECT COALESCE(c #>> '{}', '') FROM jsonb_array_elements(v_xrow) c);
      IF i <= v_skip THEN v_hdr := v_cells; CONTINUE; END IF;
      IF array_length(v_cells, 1) IS NULL THEN CONTINUE; END IF;
      v_n := v_n + 1;
      FOR v_comp, v_spec IN SELECT * FROM jsonb_each(m->'columns') LOOP
        v_idx := CASE WHEN jsonb_typeof(v_spec) = 'number' THEN (v_spec::text)::int ELSE array_position(v_hdr, v_spec #>> '{}') - 1 END;
        IF v_idx IS NULL THEN
          RAISE EXCEPTION 'R4D_PAYROLL_IMPORT_VALUE: header % not found', v_spec #>> '{}' USING ERRCODE = '22023';
        END IF;
        v_sum := jsonb_set(v_sum, ARRAY[v_comp], to_jsonb(COALESCE((v_sum->>v_comp)::bigint, 0)
                  + ledger._r4d_payroll_amount(v_cells[v_idx + 1], v_unit, v_comp || ' row ' || i)));
      END LOOP;
    END LOOP;
  ELSE
    v_lines := regexp_split_to_array(replace(p_payload, E'\r', ''), E'\n');
    i := 0;
    FOREACH v_line IN ARRAY v_lines LOOP
      i := i + 1;
      IF i <= v_skip THEN
        v_hdr := string_to_array(v_line, COALESCE(m->>'delimiter', ','));
        CONTINUE;
      END IF;
      IF btrim(v_line) = '' THEN CONTINUE; END IF;
      IF v_t.file_format = 'CSV' THEN
        v_cells := string_to_array(v_line, COALESCE(m->>'delimiter', ','));
        v_n := v_n + 1;
        FOR v_comp, v_spec IN SELECT * FROM jsonb_each(m->'columns') LOOP
          v_idx := CASE WHEN jsonb_typeof(v_spec) = 'number' THEN (v_spec::text)::int ELSE array_position(v_hdr, v_spec #>> '{}') - 1 END;
          IF v_idx IS NULL THEN
            RAISE EXCEPTION 'R4D_PAYROLL_IMPORT_VALUE: header % not found', v_spec #>> '{}' USING ERRCODE = '22023';
          END IF;
          v_sum := jsonb_set(v_sum, ARRAY[v_comp], to_jsonb(COALESCE((v_sum->>v_comp)::bigint, 0)
                    + ledger._r4d_payroll_amount(v_cells[v_idx + 1], v_unit, v_comp || ' line ' || i)));
        END LOOP;
      ELSE
        IF m ? 'record_type_filter' AND substr(v_line, (m#>>'{record_type_filter,start}')::int, (m#>>'{record_type_filter,length}')::int)
                                        <> m#>>'{record_type_filter,value}' THEN
          CONTINUE;
        END IF;
        v_n := v_n + 1;
        FOR v_comp, v_spec IN SELECT * FROM jsonb_each(m->'fixed_width_slices') LOOP
          v_raw := substr(v_line, (v_spec->>'start')::int, (v_spec->>'length')::int);
          v_sum := jsonb_set(v_sum, ARRAY[v_comp], to_jsonb(COALESCE((v_sum->>v_comp)::bigint, 0)
                    + ledger._r4d_payroll_amount(v_raw, v_unit, v_comp || ' line ' || i)));
        END LOOP;
      END IF;
    END LOOP;
  END IF;
  IF v_n = 0 THEN
    RAISE EXCEPTION 'R4D_PAYROLL_IMPORT_EMPTY: no employee rows in the file' USING ERRCODE = '22023';
  END IF;
  -- header (#47): the CHECK gross - employee deductions = net is enforced by the table; refuse earlier with the numbers
  IF COALESCE((v_sum->>'GROSS_WAGES')::bigint, 0) - COALESCE((v_sum->>'INCOME_TAX_102')::bigint, 0) - COALESCE((v_sum->>'EMPLOYEE_NI')::bigint, 0)
     - COALESCE((v_sum->>'EMPLOYEE_HEALTH')::bigint, 0) - COALESCE((v_sum->>'EMPLOYEE_PENSION')::bigint, 0)
     - COALESCE((v_sum->>'EMPLOYEE_STUDY_FUND')::bigint, 0) - COALESCE((v_sum->>'EMPLOYEE_LOAN_3T')::bigint, 0)
     - COALESCE((v_sum->>'OTHER_DEDUCTION')::bigint, 0) <> COALESCE((v_sum->>'NET_WAGES')::bigint, 0) THEN
    RAISE EXCEPTION 'R4D_PAYROLL_IMPORT_UNBALANCED: file totals % do not satisfy gross - deductions = net', v_sum USING ERRCODE = '23514';
  END IF;
  v_fp := ledger._r3_period(p_tenant_id, make_date(p_year, p_month, 1));
  a := v_t.component_gl_map_jsonb;
  INSERT INTO ledger.payroll_batches (tenant_id, fiscal_period_id, payroll_year, payroll_month, batch_kind, batch_seq, source_payroll_system,
    employee_count, gross_wages_agorot, employer_ni_agorot, employee_ni_agorot, employee_health_agorot, employee_income_tax_102_agorot,
    employer_pension_agorot, employee_pension_agorot, employer_severance_agorot, employee_study_fund_agorot, employer_study_fund_agorot,
    employee_loan_3t_agorot, other_deductions_agorot, other_deductions_gl_account_id, net_wages_payable_agorot, file_sha256, created_by)
  VALUES (p_tenant_id, v_fp.id, p_year, p_month, p_batch_kind, p_batch_seq, v_t.vendor_name || ':' || v_t.template_code, v_n,
    COALESCE((v_sum->>'GROSS_WAGES')::bigint, 0), COALESCE((v_sum->>'EMPLOYER_NI')::bigint, 0), COALESCE((v_sum->>'EMPLOYEE_NI')::bigint, 0),
    COALESCE((v_sum->>'EMPLOYEE_HEALTH')::bigint, 0), COALESCE((v_sum->>'INCOME_TAX_102')::bigint, 0),
    COALESCE((v_sum->>'EMPLOYER_PENSION')::bigint, 0), COALESCE((v_sum->>'EMPLOYEE_PENSION')::bigint, 0),
    COALESCE((v_sum->>'EMPLOYER_SEVERANCE')::bigint, 0), COALESCE((v_sum->>'EMPLOYEE_STUDY_FUND')::bigint, 0),
    COALESCE((v_sum->>'EMPLOYER_STUDY_FUND')::bigint, 0), COALESCE((v_sum->>'EMPLOYEE_LOAN_3T')::bigint, 0),
    COALESCE((v_sum->>'OTHER_DEDUCTION')::bigint, 0),
    (SELECT id FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND account_no = a#>>'{OTHER_DEDUCTION,account}'),
    COALESCE((v_sum->>'NET_WAGES')::bigint, 0), sha256(convert_to(p_payload, 'UTF8')), v_actor)
  RETURNING * INTO v_b;
  FOREACH v_comp IN ARRAY ledger._r4d_payroll_components() LOOP
    v_amt := COALESCE((v_sum->>v_comp)::bigint, 0);
    CONTINUE WHEN v_amt = 0;
    v_dr := (SELECT id FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND account_no = a->v_comp->>'debit');
    v_cr := (SELECT id FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND account_no = a->v_comp->>'credit');
    IF v_comp = 'GROSS_WAGES' OR v_comp LIKE 'EMPLOYER\_%' THEN
      v_out := v_out || jsonb_strip_nulls(jsonb_build_object('payroll_component', v_comp, 'gl_account_id', v_dr, 'side', 'DEBIT',
                 'amount_agorot', v_amt, 'dimension_value_id', p_dimension_value_id));
    END IF;
    IF v_comp LIKE 'EMPLOYER\_%' OR v_comp IN ('NET_WAGES','EMPLOYEE_NI','EMPLOYEE_HEALTH','INCOME_TAX_102','EMPLOYEE_PENSION','EMPLOYEE_STUDY_FUND') THEN
      v_out := v_out || jsonb_build_object('payroll_component', v_comp, 'gl_account_id', v_cr, 'side', 'CREDIT', 'amount_agorot', v_amt);
    ELSIF v_comp = 'EMPLOYEE_LOAN_3T' THEN
      SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND loan_no = a->v_comp->>'loan_no';
      v_out := v_out || jsonb_build_object('payroll_component', v_comp, 'gl_account_id', v_loan.principal_gl_account_id,
                 'employee_loan_id', v_loan.id, 'side', 'CREDIT', 'amount_agorot', v_amt);
    ELSIF v_comp = 'OTHER_DEDUCTION' THEN
      v_out := v_out || jsonb_build_object('payroll_component', v_comp, 'gl_account_id', v_b.other_deductions_gl_account_id,
                 'side', CASE WHEN v_amt > 0 THEN 'CREDIT' ELSE 'DEBIT' END, 'amount_agorot', abs(v_amt));
    END IF;
  END LOOP;
  PERFORM ledger.set_payroll_batch_lines(p_tenant_id, v_b.id, v_out);
  RETURN v_b.id;
END;
$$;

-- ===========================================================================
-- §5. Budgets (v1.3 WP-2) — minimal: draft lines, maker-checker approval, budget vs actual
-- ===========================================================================
CREATE FUNCTION ledger.create_budget(p_tenant_id UUID, p_code TEXT, p_name TEXT, p_fiscal_year_id UUID, p_version SMALLINT DEFAULT 1)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_id UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  INSERT INTO ledger.budgets (tenant_id, budget_code, budget_name, fiscal_year_id, version_no, created_by)
  VALUES (p_tenant_id, p_code, p_name, p_fiscal_year_id, p_version, ledger._r3_actor(p_tenant_id)) RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.set_budget_line(p_tenant_id UUID, p_budget_id UUID, p_fiscal_period_id UUID, p_account_id UUID,
  p_dimension_value_id UUID, p_amount_agorot BIGINT)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_b  ledger.budgets%ROWTYPE;
  v_id UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  PERFORM ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_b FROM ledger.budgets WHERE tenant_id = p_tenant_id AND id = p_budget_id FOR UPDATE;
  IF v_b.id IS NULL OR v_b.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R4D_BUDGET_NOT_DRAFT: budget % is %', p_budget_id, COALESCE(v_b.status, 'missing') USING ERRCODE = '55000';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
                    AND fiscal_year_id = v_b.fiscal_year_id AND period_kind = 'REGULAR') THEN
    RAISE EXCEPTION 'R4D_BUDGET_PERIOD: the period is not a regular period of the budget year' USING ERRCODE = '23514';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = p_account_id AND is_active) THEN
    RAISE EXCEPTION 'R4D_BUDGET_ACCOUNT: not an active account of the tenant' USING ERRCODE = '23503';
  END IF;
  SELECT id INTO v_id FROM ledger.budget_lines
   WHERE tenant_id = p_tenant_id AND budget_id = p_budget_id AND fiscal_period_id = p_fiscal_period_id AND gl_account_id = p_account_id
     AND dimension_value_id IS NOT DISTINCT FROM p_dimension_value_id;
  IF v_id IS NULL THEN
    INSERT INTO ledger.budget_lines (tenant_id, budget_id, fiscal_year_id, fiscal_period_id, gl_account_id, dimension_value_id, budget_amount_agorot)
    VALUES (p_tenant_id, p_budget_id, v_b.fiscal_year_id, p_fiscal_period_id, p_account_id, p_dimension_value_id, p_amount_agorot)
    RETURNING id INTO v_id;
  ELSE
    UPDATE ledger.budget_lines SET budget_amount_agorot = p_amount_agorot WHERE tenant_id = p_tenant_id AND id = v_id;
  END IF;
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.approve_budget(p_tenant_id UUID, p_budget_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_b     ledger.budgets%ROWTYPE;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_b FROM ledger.budgets WHERE tenant_id = p_tenant_id AND id = p_budget_id FOR UPDATE;
  IF v_b.id IS NULL OR v_b.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R4D_BUDGET_NOT_DRAFT: budget % is %', p_budget_id, COALESCE(v_b.status, 'missing') USING ERRCODE = '55000';
  END IF;
  IF v_b.created_by = v_actor THEN
    RAISE EXCEPTION 'R4D_BUDGET_SELF_APPROVAL: the budget''s author may not approve it' USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.budgets SET status = 'ARCHIVED'
   WHERE tenant_id = p_tenant_id AND budget_code = v_b.budget_code AND fiscal_year_id = v_b.fiscal_year_id AND status = 'APPROVED';
  UPDATE ledger.budgets SET status = 'APPROVED', approved_by = v_actor, approved_at = now() WHERE tenant_id = p_tenant_id AND id = p_budget_id;
END;
$$;

CREATE FUNCTION ledger.read_budget_vs_actual(p_tenant_id UUID, p_budget_id UUID)
RETURNS TABLE (fiscal_period_id UUID, gl_account_id UUID, dimension_value_id UUID, budget_agorot BIGINT, actual_agorot BIGINT, variance_agorot BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  RETURN QUERY
  SELECT bl.fiscal_period_id, bl.gl_account_id, bl.dimension_value_id, bl.budget_amount_agorot, act.amt,
         act.amt - bl.budget_amount_agorot
    FROM ledger.budget_lines bl
    JOIN ledger.gl_accounts a ON a.tenant_id = bl.tenant_id AND a.id = bl.gl_account_id
    CROSS JOIN LATERAL (
      SELECT COALESCE(sum(CASE WHEN jl.side = a.normal_side THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END), 0)::bigint AS amt
        FROM ledger.journal_lines jl
        JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
       WHERE jl.tenant_id = bl.tenant_id AND jl.account_id = bl.gl_account_id AND je.status = 'POSTED'
         AND je.fiscal_period_id = bl.fiscal_period_id
         AND (bl.dimension_value_id IS NULL OR EXISTS (
               SELECT 1 FROM ledger.journal_line_dimensions d
                WHERE d.tenant_id = jl.tenant_id AND d.journal_line_id = jl.id AND d.dimension_value_id = bl.dimension_value_id))) act
   WHERE bl.tenant_id = p_tenant_id AND bl.budget_id = p_budget_id
   ORDER BY 1, 2, 3;
END;
$$;


-- ===========================================================================
-- ownership + EXECUTE (every Pack D function: owner il_erp_guard, nothing for PUBLIC)
-- ===========================================================================
DO $$
DECLARE
  f   REGPROCEDURE;
  rpc TEXT[] := ARRAY['post_loan_installment','match_loan_installment_bank_line','post_loan_current_portion_reclass',
                      'post_deferral_line','cancel_deferral_schedule','set_payroll_batch_lines','post_payroll_batch',
                      'reverse_payroll_batch','pay_payroll_wages','reconcile_payroll_statutory_due_dates','import_payroll_batch',
                      'create_budget','set_budget_line','approve_budget','read_budget_vs_actual'];
BEGIN
  FOR f IN SELECT p.oid::regprocedure FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger'
              AND (p.proname LIKE '\_r4d\_%' OR p.proname LIKE 'tg\_r4d\_%' OR p.proname = ANY (rpc)
                   OR p.proname = 'tg_payroll_batch_lines_balance_and_header_reconcile') LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
  FOR f IN SELECT p.oid::regprocedure FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND p.proname = ANY (rpc) LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_tier3_post', f);
  END LOOP;
  GRANT EXECUTE ON FUNCTION ledger.read_budget_vs_actual(uuid,uuid) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_cpa_auditor;
  -- the INVOKER state gates run as the writing tier role
  FOR f IN SELECT p.oid::regprocedure FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND p.proname LIKE 'tg\_r4d\_01\_%' LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_tier2_draft, il_erp_tier3_post', f);
  END LOOP;
END $$;
