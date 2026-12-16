-- 0333  Layer 6 phase 2, lane S4: permission guards on Ring 4 pack D (budgets, deferrals, loans, payroll posting) + tax advance accrual (0069).
--
-- Each body below is pg_get_functiondef() from a fresh full migrate of main (through 0299), with ONE change: the
-- first statement is ledger.l6_guard(...) (READ / WRITE) or ledger.l6_guard_irreversible(...) (posting, approval,
-- payment, reconciliation, reversal, statutory filing). CREATE OR REPLACE keeps owner, ACL, SECURITY DEFINER,
-- volatility and search_path. Codes: 0330. Classification table: tests/layer6-s4/SWEEP.md.
--
--   create_budget                        WRITE        finance.budget_manage
--   set_budget_line                      WRITE        finance.budget_manage
--   approve_budget                       IRREVERSIBLE finance.budget_approve / APPROVE_BUDGET
--   read_budget_vs_actual                READ         finance.budget_read
--   post_deferral_line                   IRREVERSIBLE finance.deferrals_post / POST_DEFERRAL_LINE
--   cancel_deferral_schedule             IRREVERSIBLE finance.deferrals_post / CANCEL_DEFERRAL
--   post_loan_installment                IRREVERSIBLE finance.loans_post / POST_LOAN_INSTALLMENT
--   match_loan_installment_bank_line     IRREVERSIBLE finance.loans / MATCH_LOAN_INSTALLMENT_BANK_LINE
--   match_loan_drawdown_bank_line        IRREVERSIBLE finance.loans / MATCH_LOAN_DRAWDOWN_BANK_LINE
--   post_loan_current_portion_reclass    IRREVERSIBLE finance.loans / POST_LOAN_CURRENT_PORTION_RECLASS
--   set_payroll_batch_lines              WRITE        finance.payroll_edit
--   post_payroll_batch                   IRREVERSIBLE finance.payroll_post / POST_PAYROLL_BATCH
--   reverse_payroll_batch                IRREVERSIBLE finance.payroll_post / REVERSE_PAYROLL_BATCH
--   pay_payroll_wages                    IRREVERSIBLE finance.payroll_post / PAY_PAYROLL_WAGES
--   post_tax_advance_accrual             IRREVERSIBLE finance.tax_advance_post / POST_TAX_ADVANCE_ACCRUAL

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.create_budget(p_tenant_id uuid, p_code text, p_name text, p_fiscal_year_id uuid, p_version smallint DEFAULT 1)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_id UUID;
BEGIN
  PERFORM ledger.l6_guard('finance.budget_manage');  -- L6 phase 2 (S4)
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  INSERT INTO ledger.budgets (tenant_id, budget_code, budget_name, fiscal_year_id, version_no, created_by)
  VALUES (p_tenant_id, p_code, p_name, p_fiscal_year_id, p_version, ledger._r3_actor(p_tenant_id)) RETURNING id INTO v_id;
  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.set_budget_line(p_tenant_id uuid, p_budget_id uuid, p_fiscal_period_id uuid, p_account_id uuid, p_dimension_value_id uuid, p_amount_agorot bigint)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_b  ledger.budgets%ROWTYPE;
  v_id UUID;
BEGIN
  PERFORM ledger.l6_guard('finance.budget_manage');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.approve_budget(p_tenant_id uuid, p_budget_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_b     ledger.budgets%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard_irreversible('APPROVE_BUDGET', 'finance.budget_approve');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.read_budget_vs_actual(p_tenant_id uuid, p_budget_id uuid)
 RETURNS TABLE(fiscal_period_id uuid, gl_account_id uuid, dimension_value_id uuid, budget_agorot bigint, actual_agorot bigint, variance_agorot bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard('finance.budget_read');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.post_deferral_line(p_tenant_id uuid, p_line_id uuid, p_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_line  ledger.deferral_schedule_lines%ROWTYPE;
  v_s     ledger.deferral_schedules%ROWTYPE;
  v_fp    ledger.fiscal_periods%ROWTYPE;
  v_dr    UUID;
  v_cr    UUID;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_DEFERRAL_LINE', 'finance.deferrals_post');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.cancel_deferral_schedule(p_tenant_id uuid, p_schedule_id uuid, p_mode text, p_cancel_date date, p_credit_document_id uuid, p_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_s     ledger.deferral_schedules%ROWTYPE;
  v_rem   BIGINT;
  v_doc   ledger.documents%ROWTYPE;
  v_dr    UUID;
  v_cr    UUID;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CANCEL_DEFERRAL', 'finance.deferrals_post');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.post_loan_installment(p_tenant_id uuid, p_line_id uuid, p_payment_date date, p_actual_principal_minor bigint, p_actual_interest_minor bigint, p_actual_linkage_diff_minor bigint, p_actual_fee_minor bigint, p_fx_rate_micros bigint, p_fx_rate_unit integer, p_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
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
  PERFORM ledger.l6_guard_irreversible('POST_LOAN_INSTALLMENT', 'finance.loans_post');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.match_loan_installment_bank_line(p_tenant_id uuid, p_line_id uuid, p_feed_tx_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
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
  PERFORM ledger.l6_guard_irreversible('MATCH_LOAN_INSTALLMENT_BANK_LINE', 'finance.loans');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.match_loan_drawdown_bank_line(p_tenant_id uuid, p_loan_id uuid, p_feed_tx_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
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
  PERFORM ledger.l6_guard_irreversible('MATCH_LOAN_DRAWDOWN_BANK_LINE', 'finance.loans');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.post_loan_current_portion_reclass(p_tenant_id uuid, p_fiscal_year_id uuid)
 RETURNS TABLE(reclass_je_id uuid, storno_je_id uuid)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_fy    ledger.fiscal_years%ROWTYPE;
  v_next  ledger.fiscal_periods%ROWTYPE;
  v_lines JSONB;
  v_accts UUID[];
  v_je    UUID;
  v_st    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_LOAN_CURRENT_PORTION_RECLASS', 'finance.loans');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.set_payroll_batch_lines(p_tenant_id uuid, p_batch_id uuid, p_lines jsonb)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_b     ledger.payroll_batches%ROWTYPE;
  v_n     INTEGER;
BEGIN
  PERFORM ledger.l6_guard('finance.payroll_edit');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.post_payroll_batch(p_tenant_id uuid, p_batch_id uuid, p_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_b     ledger.payroll_batches%ROWTYPE;
  v_date  DATE;
  v_lines JSONB;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_PAYROLL_BATCH', 'finance.payroll_post');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.reverse_payroll_batch(p_tenant_id uuid, p_batch_id uuid, p_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_b     ledger.payroll_batches%ROWTYPE;
  v_je    ledger.journal_entries%ROWTYPE;
  v_st    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REVERSE_PAYROLL_BATCH', 'finance.payroll_post');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.pay_payroll_wages(p_tenant_id uuid, p_batch_id uuid, p_feed_tx_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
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
  PERFORM ledger.l6_guard_irreversible('PAY_PAYROLL_WAGES', 'finance.payroll_post');  -- L6 phase 2 (S4)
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
$function$;

CREATE OR REPLACE FUNCTION ledger.post_tax_advance_accrual(p_tenant_id uuid, p_report_code character, p_wht_offset_agorot bigint DEFAULT 0, p_token_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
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
  PERFORM ledger.l6_guard_irreversible('POST_TAX_ADVANCE_ACCRUAL', 'finance.tax_advance_post');  -- L6 phase 2 (S4)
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
$function$;
