-- 0060 — Ring 4 Pack C: PACK_FIXED_ASSETS (spec §2ד #38–#42, §3 #8, R4-ADJ-10/19).
-- Also hosts the C+D shared helpers (_r4cd_*, pack_cd_token_payload) that 0061 builds on.
--
-- RPCs (TIER3, SECURITY DEFINER, owned by il_erp_guard):
--   activate_fixed_asset(tenant, asset, token)                                   ACTIVATE_FIXED_ASSET
--   preview_depreciation_run(tenant, fiscal_period)                -> run id      (no token; computes + stores PREVIEW)
--   post_depreciation_run(tenant, run, token)                      -> je          POST_DEPRECIATION_RUN
--   reverse_depreciation_run(tenant, run, token)                   -> storno je   REVERSE_DEPRECIATION_RUN (LIFO only)
--   dispose_fixed_asset(tenant, asset, date, proceeds, doc, line, token) -> je   DISPOSE_FIXED_ASSET
--   read_form_1342_fixed_assets(tenant, tax_year)                  -> 16 cols     (Form 1342 / טופס י"א, 13 spec columns)
--   pack_cd_token_payload(tenant, action, target, params)          -> sha256      (what an approver signs)
-- Lock order (spec §1.3): r4_prelock (ranks 1–5 + 17) → fixed_assets (33, id order) → fixed_asset_sources →
--   depreciation_runs → approval token (50) → JE (51+). Every RPC calls r4_prelock FIRST with all dates/accounts.
-- Money: BIGINT agorot only; every division goes through ledger.round_half_up_div (no floating point).

-- ===========================================================================
-- §0. C+D shared helpers
-- ===========================================================================

-- A pack-owned GL account: GENERAL subledger, no system_role (unless allowed), not a bank/cashbox GL, active,
-- and of one of the expected classes. This is what keeps _r4_pack_may_post_locked (0069) from opening
-- a foreign control account: a pack row can only name accounts that belong to no other subsystem.
CREATE FUNCTION ledger._r4cd_assert_pack_account(p_tenant_id UUID, p_account_id UUID, p_classes TEXT[], p_label TEXT,
  p_allow_roles TEXT[] DEFAULT ARRAY[]::text[])
RETURNS VOID LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_a ledger.gl_accounts%ROWTYPE;
BEGIN
  IF p_account_id IS NULL THEN
    RETURN;
  END IF;
  SELECT * INTO v_a FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = p_account_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R4CD_ACCOUNT_NOT_FOUND: % account % is not an account of the tenant', p_label, p_account_id USING ERRCODE = '23503';
  END IF;
  IF NOT (v_a.account_class = ANY (p_classes)) THEN
    RAISE EXCEPTION 'R4CD_ACCOUNT_CLASS: % account % must be class %, is %', p_label, v_a.account_no, p_classes, v_a.account_class
      USING ERRCODE = '23514';
  END IF;
  IF NOT v_a.is_active OR v_a.subledger_kind <> 'GENERAL'
     OR (v_a.system_role IS NOT NULL AND NOT (v_a.system_role = ANY (p_allow_roles)))
     OR EXISTS (SELECT 1 FROM ledger.bank_accounts b WHERE b.tenant_id = p_tenant_id AND b.gl_account_id = p_account_id) THEN
    RAISE EXCEPTION 'R4CD_ACCOUNT_NOT_PACK_OWNABLE: % account % belongs to another subsystem (subledger %, role %)',
      p_label, v_a.account_no, v_a.subledger_kind, COALESCE(v_a.system_role, '-') USING ERRCODE = '42501';
  END IF;
END;
$$;

-- The digest an approver signs for a C/D action (R4-ADJ-02, torture #39): action + target + the target's
-- current state + the call parameters. Changing any amount after signing changes the digest.
CREATE FUNCTION ledger.pack_cd_token_payload(p_tenant_id UUID, p_action TEXT, p_target_id UUID, p_params JSONB DEFAULT '{}'::jsonb)
RETURNS BYTEA LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_state TEXT;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  v_state := CASE p_action
    WHEN 'ACTIVATE_FIXED_ASSET' THEN
      (SELECT concat_ws('|', a.id, a.category_id, a.cost_ex_vat_agorot, a.non_deductible_vat_capitalized_agorot,
                        a.annual_rate_bps, a.in_service_date, a.status, a.revision)
         FROM ledger.fixed_assets a WHERE a.tenant_id = p_tenant_id AND a.id = p_target_id)
    WHEN 'DISPOSE_FIXED_ASSET' THEN
      (SELECT concat_ws('|', a.id, a.status, a.accumulated_depreciation_agorot, a.depreciated_through, a.revision)
         FROM ledger.fixed_assets a WHERE a.tenant_id = p_tenant_id AND a.id = p_target_id)
    WHEN 'POST_DEPRECIATION_RUN' THEN
      (SELECT concat_ws('|', r.id, r.fiscal_period_id, r.status, r.total_depreciation_agorot, r.revision,
                        (SELECT string_agg(l.fixed_asset_id::text || ':' || l.depreciation_agorot, ',' ORDER BY l.fixed_asset_id)
                           FROM ledger.depreciation_lines l
                          WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = r.id AND l.reversed_at IS NULL))
         FROM ledger.depreciation_runs r WHERE r.tenant_id = p_tenant_id AND r.id = p_target_id)
    WHEN 'REVERSE_DEPRECIATION_RUN' THEN
      (SELECT concat_ws('|', r.id, r.status, r.depreciation_je_id, r.total_depreciation_agorot, r.revision)
         FROM ledger.depreciation_runs r WHERE r.tenant_id = p_tenant_id AND r.id = p_target_id)
    WHEN 'POST_LOAN_INSTALLMENT' THEN
      (SELECT concat_ws('|', l.id, l.loan_id, l.status, l.principal_minor, l.interest_minor, l.linkage_diff_minor, l.fee_minor, l.revision)
         FROM ledger.loan_amortization_lines l WHERE l.tenant_id = p_tenant_id AND l.id = p_target_id)
    WHEN 'POST_DEFERRAL_LINE' THEN
      (SELECT concat_ws('|', l.id, l.deferral_schedule_id, l.status, l.amount_agorot, l.recognition_date, l.revision)
         FROM ledger.deferral_schedule_lines l WHERE l.tenant_id = p_tenant_id AND l.id = p_target_id)
    WHEN 'CANCEL_DEFERRAL' THEN
      (SELECT concat_ws('|', s.id, s.status, s.total_amount_agorot,
                        (SELECT COALESCE(sum(l.amount_agorot), 0) FROM ledger.deferral_schedule_lines l
                          WHERE l.tenant_id = p_tenant_id AND l.deferral_schedule_id = s.id AND l.status = 'POSTED'))
         FROM ledger.deferral_schedules s WHERE s.tenant_id = p_tenant_id AND s.id = p_target_id)
    WHEN 'POST_PAYROLL_BATCH' THEN
      (SELECT concat_ws('|', b.id, b.status, b.fiscal_period_id, b.payroll_year, b.payroll_month, b.batch_kind, b.batch_seq,
                        encode(b.file_sha256, 'hex'), b.gross_wages_agorot, b.employer_ni_agorot, b.employee_ni_agorot,
                        b.employee_health_agorot, b.employee_income_tax_102_agorot, b.employer_pension_agorot,
                        b.employee_pension_agorot, b.employer_severance_agorot, b.employee_study_fund_agorot,
                        b.employer_study_fund_agorot, b.employee_loan_3t_agorot, b.other_deductions_agorot,
                        b.other_deductions_gl_account_id, b.net_wages_payable_agorot,
                        (SELECT string_agg(concat_ws(':', l.line_seq, l.payroll_component, l.gl_account_id, l.dimension_value_id,
                                                     l.employee_loan_id, l.side, l.amount_agorot), ',' ORDER BY l.line_seq)
                           FROM ledger.payroll_batch_lines l WHERE l.tenant_id = p_tenant_id AND l.payroll_batch_id = b.id))
         FROM ledger.payroll_batches b WHERE b.tenant_id = p_tenant_id AND b.id = p_target_id)
    WHEN 'REVERSE_PAYROLL_BATCH' THEN
      (SELECT concat_ws('|', b.id, b.status, b.payroll_je_id, b.net_wages_payable_agorot)
         FROM ledger.payroll_batches b WHERE b.tenant_id = p_tenant_id AND b.id = p_target_id)
    ELSE NULL END;
  IF v_state IS NULL THEN
    RAISE EXCEPTION 'R4CD_TOKEN_TARGET_NOT_FOUND: % has no target % for this tenant', p_action, p_target_id USING ERRCODE = 'P0002';
  END IF;
  RETURN sha256(convert_to(p_action || '|' || p_target_id::text || '|' || v_state || '|'
                           || jsonb_strip_nulls(COALESCE(p_params, '{}'::jsonb))::text, 'UTF8'));
END;
$$;

-- Consume a C/D token: Ring 3 one-shot rules first (replay, expiry, target, action, self-approval),
-- then the payload binding. Any failure rolls the whole call back, so a refused token stays unconsumed.
CREATE FUNCTION ledger._r4cd_consume_token(p_tenant_id UUID, p_token_id UUID, p_action TEXT, p_target_id UUID,
  p_actor UUID, p_params JSONB DEFAULT '{}'::jsonb)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_approver UUID;
  v_signed   BYTEA;
BEGIN
  v_approver := ledger._r3_consume_token(p_tenant_id, p_token_id, p_action, p_target_id, p_actor);
  SELECT payload_sha256 INTO v_signed FROM ledger.approval_tokens WHERE tenant_id = p_tenant_id AND id = p_token_id;
  IF v_signed IS DISTINCT FROM ledger.pack_cd_token_payload(p_tenant_id, p_action, p_target_id, p_params) THEN
    RAISE EXCEPTION 'R4CD_TOKEN_PAYLOAD_MISMATCH: token % was signed for different % data', p_token_id, p_action USING ERRCODE = '42501';
  END IF;
  RETURN v_approver;
END;
$$;

-- Signed (debit-positive) POSTED balance of an account in the tenant's cutover OPENING period
-- (the OPENING period of the earliest fiscal year that has posted entries there). Used by the seal hooks.
CREATE FUNCTION ledger._r4cd_opening_balance(p_tenant_id UUID, p_account_id UUID, p_fx BOOLEAN DEFAULT false)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  WITH op AS (
    SELECT fp.id FROM ledger.fiscal_periods fp JOIN ledger.fiscal_years fy ON fy.tenant_id = fp.tenant_id AND fy.id = fp.fiscal_year_id
     WHERE fp.tenant_id = p_tenant_id AND fp.period_kind = 'OPENING'
       AND EXISTS (SELECT 1 FROM ledger.journal_entries je WHERE je.tenant_id = p_tenant_id AND je.fiscal_period_id = fp.id AND je.status = 'POSTED')
     ORDER BY fy.tax_year LIMIT 1)
  SELECT COALESCE(sum(CASE WHEN p_fx THEN COALESCE(jl.fx_amount_minor, 0) ELSE jl.base_amount_agorot END
                      * CASE jl.side WHEN 'DEBIT' THEN 1 ELSE -1 END), 0)::bigint
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
   WHERE jl.tenant_id = p_tenant_id AND jl.account_id = p_account_id AND je.fiscal_period_id = (SELECT id FROM op);
$$;

-- ===========================================================================
-- §1. asset_categories (#38): account classes, pack-owned accounts, land = 0%, frozen once used
-- ===========================================================================
CREATE FUNCTION ledger.tg_r4c_asset_category()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_depreciable BOOLEAN;
BEGIN
  -- pack off: refuse a new row for every role, BYPASSRLS il_erp_guard included, before any validator runs
  -- (same 42501 'row-level security' refusal the pack-gated policy gives; freeze checks still run on UPDATE / DELETE)
  IF TG_OP = 'INSERT' AND NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_FIXED_ASSETS') THEN
    RAISE EXCEPTION 'R4_PACK_DISABLED: new row violates row-level security policy for table "%" (PACK_FIXED_ASSETS is not enabled)', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  SELECT is_depreciable INTO v_depreciable FROM ledger.il_statutory_depreciation_rates WHERE rate_code = NEW.statutory_rate_code;
  IF NOT v_depreciable AND NEW.default_annual_rate_bps <> 0 THEN
    RAISE EXCEPTION 'R4C_LAND_NOT_DEPRECIABLE: rate code % is not depreciable, default rate must be 0 (is % bps)',
      NEW.statutory_rate_code, NEW.default_annual_rate_bps USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.asset_cost_gl_account_id, ARRAY['ASSET'], 'asset_cost');
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.accum_depr_gl_account_id, ARRAY['ASSET'], 'accum_depr');
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.depr_expense_gl_account_id, ARRAY['EXPENSE'], 'depr_expense');
  PERFORM ledger._r4cd_assert_pack_account(NEW.tenant_id, NEW.capital_gain_loss_gl_account_id, ARRAY['EXPENSE','REVENUE'], 'capital_gain_loss');
  IF NEW.asset_cost_gl_account_id = NEW.accum_depr_gl_account_id THEN
    RAISE EXCEPTION 'R4C_CATEGORY_ACCOUNTS_DISTINCT: cost and accumulated depreciation need two accounts' USING ERRCODE = '23514';
  END IF;
  IF TG_OP = 'UPDATE'
     AND (NEW.statutory_rate_code, NEW.asset_cost_gl_account_id, NEW.accum_depr_gl_account_id, NEW.depr_expense_gl_account_id,
          NEW.capital_gain_loss_gl_account_id, NEW.category_code)
         IS DISTINCT FROM (OLD.statutory_rate_code, OLD.asset_cost_gl_account_id, OLD.accum_depr_gl_account_id, OLD.depr_expense_gl_account_id,
          OLD.capital_gain_loss_gl_account_id, OLD.category_code)
     AND EXISTS (SELECT 1 FROM ledger.fixed_assets a WHERE a.tenant_id = NEW.tenant_id AND a.category_id = NEW.id AND a.status <> 'DRAFT') THEN
    RAISE EXCEPTION 'R4C_CATEGORY_FROZEN: category % has active assets; its rate code and accounts are frozen', OLD.category_code
      USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4c_asset_category BEFORE INSERT OR UPDATE ON ledger.asset_categories
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4c_asset_category();
ALTER TABLE ledger.asset_categories ENABLE ALWAYS TRIGGER trg_r4c_asset_category;

-- ===========================================================================
-- §2. fixed_assets (#39)
-- ===========================================================================
-- who may write state columns: guard RPCs only (SECURITY INVOKER: current_user is the caller)
CREATE FUNCTION ledger.tg_r4c_fixed_asset_state_gate()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF (NEW.status <> 'DRAFT' AND NOT (NEW.is_opening_cutover AND NEW.status = 'ACTIVE'))
       OR NEW.activation_approval_token_id IS NOT NULL OR NEW.disposal_approval_token_id IS NOT NULL
       OR NEW.disposal_je_id IS NOT NULL OR NEW.disposal_date IS NOT NULL OR NEW.disposal_proceeds_ex_vat_agorot IS NOT NULL
       OR NEW.disposal_document_id IS NOT NULL OR NEW.depreciated_through IS NOT NULL
       OR NEW.accumulated_depreciation_agorot <> NEW.opening_accumulated_depreciation_agorot THEN
      RAISE EXCEPTION 'R4C_ASSET_STATE_RPC_ONLY: a fixed asset starts DRAFT (or ACTIVE as a pre-seal cutover asset); state moves only through the Pack C RPCs'
        USING ERRCODE = '42501';
    END IF;
  ELSIF (NEW.status, NEW.accumulated_depreciation_agorot, NEW.depreciated_through, NEW.disposal_date, NEW.disposal_proceeds_ex_vat_agorot,
         NEW.disposal_document_id, NEW.disposal_document_line_id, NEW.disposal_je_id, NEW.activation_approval_token_id,
         NEW.disposal_approval_token_id, NEW.revision)
        IS DISTINCT FROM
        (OLD.status, OLD.accumulated_depreciation_agorot, OLD.depreciated_through, OLD.disposal_date, OLD.disposal_proceeds_ex_vat_agorot,
         OLD.disposal_document_id, OLD.disposal_document_line_id, OLD.disposal_je_id, OLD.activation_approval_token_id,
         OLD.disposal_approval_token_id, OLD.revision) THEN
    RAISE EXCEPTION 'R4C_ASSET_STATE_RPC_ONLY: status, depreciation and disposal columns move only through the Pack C RPCs'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4c_01_fixed_asset_state_gate BEFORE INSERT OR UPDATE ON ledger.fixed_assets
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4c_fixed_asset_state_gate();
ALTER TABLE ledger.fixed_assets ENABLE ALWAYS TRIGGER trg_r4c_01_fixed_asset_state_gate;

CREATE FUNCTION ledger.tg_r4c_fixed_asset_validate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_cat   ledger.asset_categories%ROWTYPE;
  v_rate  ledger.il_statutory_depreciation_rates%ROWTYPE;
  v_ver   ledger.il_statutory_depreciation_rate_versions%ROWTYPE;
  v_seal  TIMESTAMPTZ;
BEGIN
  -- pack off: refuse a new row for every role, BYPASSRLS il_erp_guard included, before any validator runs
  -- (same 42501 'row-level security' refusal the pack-gated policy gives; freeze checks still run on UPDATE / DELETE)
  IF TG_OP = 'INSERT' AND NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_FIXED_ASSETS') THEN
    RAISE EXCEPTION 'R4_PACK_DISABLED: new row violates row-level security policy for table "%" (PACK_FIXED_ASSETS is not enabled)', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  -- core fields are frozen once the asset leaves DRAFT (R4-ADJ-10 (2))
  IF TG_OP = 'UPDATE' AND OLD.status <> 'DRAFT'
     AND (NEW.asset_no, NEW.category_id, NEW.is_opening_cutover, NEW.acquisition_date, NEW.in_service_date, NEW.cost_ex_vat_agorot,
          NEW.non_deductible_vat_capitalized_agorot, NEW.acq_vat_deductible_num, NEW.acq_vat_deductible_den, NEW.acq_input_vat_regime,
          NEW.tax_salvage_value_agorot, NEW.book_salvage_value_agorot, NEW.annual_rate_bps, NEW.rate_override_basis,
          NEW.opening_accumulated_depreciation_agorot, NEW.created_by)
         IS DISTINCT FROM
         (OLD.asset_no, OLD.category_id, OLD.is_opening_cutover, OLD.acquisition_date, OLD.in_service_date, OLD.cost_ex_vat_agorot,
          OLD.non_deductible_vat_capitalized_agorot, OLD.acq_vat_deductible_num, OLD.acq_vat_deductible_den, OLD.acq_input_vat_regime,
          OLD.tax_salvage_value_agorot, OLD.book_salvage_value_agorot, OLD.annual_rate_bps, OLD.rate_override_basis,
          OLD.opening_accumulated_depreciation_agorot, OLD.created_by) THEN
    RAISE EXCEPTION 'R4C_ASSET_CORE_FROZEN: asset % is %; its core fields are frozen', OLD.asset_no, OLD.status USING ERRCODE = '55000';
  END IF;
  IF TG_OP = 'INSERT' OR OLD.status = 'DRAFT' THEN
    SELECT * INTO v_cat FROM ledger.asset_categories WHERE tenant_id = NEW.tenant_id AND id = NEW.category_id;
    SELECT * INTO v_rate FROM ledger.il_statutory_depreciation_rates WHERE rate_code = v_cat.statutory_rate_code;
    IF NOT v_rate.is_depreciable THEN
      IF NEW.annual_rate_bps <> 0 THEN
        RAISE EXCEPTION 'R4C_LAND_NOT_DEPRECIABLE: % (%) is not depreciable; annual_rate_bps must be 0, is %',
          v_rate.rate_code, v_rate.category_he, NEW.annual_rate_bps USING ERRCODE = '23514';
      END IF;
    ELSE
      SELECT * INTO v_ver FROM ledger.il_statutory_depreciation_rate_versions
       WHERE rate_code = v_rate.rate_code AND NEW.in_service_date >= effective_from
         AND (effective_to IS NULL OR NEW.in_service_date <= effective_to);
      IF NOT FOUND THEN
        RAISE EXCEPTION 'R4C_RATE_VERSION_MISSING: no statutory rate version of % covers %', v_rate.rate_code, NEW.in_service_date
          USING ERRCODE = 'P0002';
      END IF;
      IF NEW.annual_rate_bps <> v_ver.annual_rate_bps AND NULLIF(btrim(NEW.rate_override_basis), '') IS NULL THEN
        RAISE EXCEPTION 'R4C_RATE_OVERRIDE_BASIS_REQUIRED: % bps differs from the statutory % bps; rate_override_basis is required',
          NEW.annual_rate_bps, v_ver.annual_rate_bps USING ERRCODE = '23514';
      END IF;
      IF NEW.annual_rate_bps > COALESCE(v_ver.max_accelerated_rate_bps, v_ver.annual_rate_bps) THEN
        RAISE EXCEPTION 'R4C_RATE_ABOVE_MAX_ACCELERATED: % bps exceeds the % bps ceiling of %',
          NEW.annual_rate_bps, COALESCE(v_ver.max_accelerated_rate_bps, v_ver.annual_rate_bps), v_rate.rate_code USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;
  -- Cutover 1.1 rows only while the migration is unsealed (R4-ADJ-19)
  IF NEW.is_opening_cutover AND (TG_OP = 'INSERT' OR NOT OLD.is_opening_cutover) THEN
    SELECT migration_sealed_at INTO v_seal FROM ledger.tenants WHERE id = NEW.tenant_id;
    IF v_seal IS NOT NULL THEN
      RAISE EXCEPTION 'R4C_CUTOVER_AFTER_SEAL: opening (cutover) assets load only before seal_migration()' USING ERRCODE = '55000';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4c_02_fixed_asset_validate BEFORE INSERT OR UPDATE ON ledger.fixed_assets
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4c_fixed_asset_validate();
ALTER TABLE ledger.fixed_assets ENABLE ALWAYS TRIGGER trg_r4c_02_fixed_asset_validate;

-- one asset per disposal document line
CREATE UNIQUE INDEX uq_r4c_fixed_asset_disposal_line ON ledger.fixed_assets (tenant_id, disposal_document_line_id)
  WHERE disposal_document_line_id IS NOT NULL;

-- ===========================================================================
-- §3. fixed_asset_sources (#40): cumulative caps under an advisory lock
-- ===========================================================================
CREATE FUNCTION ledger._r4c_doc_line_vat_fact(p_tenant_id UUID, p_doc_line_id UUID)
RETURNS ledger.journal_vat_facts LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_f  ledger.journal_vat_facts%ROWTYPE;
  v_dl ledger.document_lines%ROWTYPE;
  v_je UUID;
BEGIN
  SELECT * INTO v_dl FROM ledger.document_lines WHERE tenant_id = p_tenant_id AND id = p_doc_line_id;
  SELECT jl.journal_entry_id INTO v_je
    FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
   WHERE jl.tenant_id = p_tenant_id AND jl.source_doc_line_id = p_doc_line_id AND je.status = 'POSTED' AND je.entry_mode <> 'STORNO'
   ORDER BY jl.line_no LIMIT 1;
  -- 1) the fact whose VAT journal line carries this document line
  SELECT f.* INTO v_f
    FROM ledger.journal_vat_facts f JOIN ledger.journal_lines vl ON vl.tenant_id = f.tenant_id AND vl.id = f.vat_line_id
   WHERE f.tenant_id = p_tenant_id AND f.journal_entry_id = v_je AND vl.source_doc_line_id = p_doc_line_id
   ORDER BY f.id LIMIT 1;
  IF FOUND THEN
    RETURN v_f;
  END IF;
  -- 2) fully non-deductible VAT has no VAT line: same entry, same rule, same net
  SELECT f.* INTO v_f FROM ledger.journal_vat_facts f
   WHERE f.tenant_id = p_tenant_id AND f.journal_entry_id = v_je AND f.vat_line_id IS NULL AND f.vat_rule_id = v_dl.vat_rule_id
     AND f.base_agorot = v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot
   ORDER BY f.id LIMIT 1;
  IF FOUND THEN
    RETURN v_f;
  END IF;
  RETURN NULL;
END;
$$;

CREATE FUNCTION ledger.tg_r4c_fixed_asset_source()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_asset  ledger.fixed_assets%ROWTYPE;
  v_cat    ledger.asset_categories%ROWTYPE;
  v_doc    ledger.documents%ROWTYPE;
  v_dl     ledger.document_lines%ROWTYPE;
  v_fact   ledger.journal_vat_facts%ROWTYPE;
  v_decl   RECORD;
  v_net    BIGINT;
  v_sumnet BIGINT;
  v_sumnd  BIGINT;
  v_acct   UUID;
  v_role   TEXT;
BEGIN
  -- pack off: refuse a new row for every role, BYPASSRLS il_erp_guard included, before any validator runs
  -- (same 42501 'row-level security' refusal the pack-gated policy gives; freeze checks still run on UPDATE / DELETE)
  IF TG_OP = 'INSERT' AND NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_FIXED_ASSETS') THEN
    RAISE EXCEPTION 'R4_PACK_DISABLED: new row violates row-level security policy for table "%" (PACK_FIXED_ASSETS is not enabled)', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP IN ('UPDATE','DELETE') THEN
    SELECT * INTO v_asset FROM ledger.fixed_assets WHERE tenant_id = OLD.tenant_id AND id = OLD.fixed_asset_id;
    IF v_asset.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'R4C_ASSET_CORE_FROZEN: sources of % are frozen once it leaves DRAFT', v_asset.asset_no USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'DELETE' THEN
      RETURN OLD;
    END IF;
  END IF;
  SELECT * INTO v_asset FROM ledger.fixed_assets WHERE tenant_id = NEW.tenant_id AND id = NEW.fixed_asset_id;
  IF v_asset.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R4C_ASSET_CORE_FROZEN: sources of % are frozen once it leaves DRAFT', v_asset.asset_no USING ERRCODE = '55000';
  END IF;
  SELECT * INTO v_cat FROM ledger.asset_categories WHERE tenant_id = NEW.tenant_id AND id = v_asset.category_id;
  -- serialise every writer of the same source (two assets capitalising one 700 line race here)
  PERFORM pg_advisory_xact_lock(hashtextextended('R4C_SRC:' || NEW.tenant_id::text || ':'
                                                 || COALESCE(NEW.source_document_line_id, NEW.customs_declaration_id)::text, 0));
  IF NEW.source_document_line_id IS NOT NULL THEN
    SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = NEW.tenant_id AND id = NEW.source_document_id;
    SELECT * INTO v_dl FROM ledger.document_lines WHERE tenant_id = NEW.tenant_id AND id = NEW.source_document_line_id;
    IF v_doc.doc_type <> '700' OR v_doc.status <> 'FINALIZED' THEN
      RAISE EXCEPTION 'R4C_SOURCE_DOC_INVALID: a capitalised source is a FINALIZED 700 line (doc % is % %)', v_doc.id, v_doc.doc_type, v_doc.status
        USING ERRCODE = '23514';
    END IF;
    v_net := v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot;
    SELECT COALESCE(sum(capitalized_net_agorot), 0) + NEW.capitalized_net_agorot,
           COALESCE(sum(capitalized_non_deductible_vat_agorot), 0) + NEW.capitalized_non_deductible_vat_agorot
      INTO v_sumnet, v_sumnd
      FROM ledger.fixed_asset_sources
     WHERE tenant_id = NEW.tenant_id AND source_document_line_id = NEW.source_document_line_id AND id <> NEW.id;
    IF v_sumnet > v_net THEN
      RAISE EXCEPTION 'R4C_SOURCE_CAP_EXCEEDED: 700 line % has net %, capitalised % across all assets', v_dl.id, v_net, v_sumnet
        USING ERRCODE = '23514';
    END IF;
    -- the 700 line must have been charged to this category's asset-cost account or to ASSETS_UNDER_CONSTRUCTION
    SELECT jl.account_id INTO v_acct
      FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = NEW.tenant_id AND jl.source_doc_line_id = v_dl.id AND je.status = 'POSTED' AND je.entry_mode <> 'STORNO'
     ORDER BY jl.line_no LIMIT 1;
    SELECT system_role INTO v_role FROM ledger.gl_accounts WHERE tenant_id = NEW.tenant_id AND id = v_acct;
    IF v_acct IS NULL OR (v_acct <> v_cat.asset_cost_gl_account_id AND v_role IS DISTINCT FROM 'ASSETS_UNDER_CONSTRUCTION') THEN
      RAISE EXCEPTION 'R4C_SOURCE_NOT_CAPITALIZED: 700 line % was charged to an expense account, not to asset cost / assets under construction', v_dl.id
        USING ERRCODE = '23514';
    END IF;
    v_fact := ledger._r4c_doc_line_vat_fact(NEW.tenant_id, v_dl.id);
    IF v_fact.id IS NULL OR v_fact.input_category IS DISTINCT FROM 'EQUIPMENT' OR v_fact.pcn874_tx_type NOT IN ('T','R') THEN
      RAISE EXCEPTION 'R4C_SOURCE_NOT_EQUIPMENT: 700 line % must carry a T/R + EQUIPMENT input VAT fact (found %/%)',
        v_dl.id, COALESCE(v_fact.pcn874_tx_type, '-'), COALESCE(v_fact.input_category, '-') USING ERRCODE = '23514';
    END IF;
    IF v_sumnd > ledger.round_half_up_div(v_fact.vat_non_deductible_agorot::numeric * v_sumnet, v_net) THEN
      RAISE EXCEPTION 'R4C_SOURCE_NONDEDUCTIBLE_CAP: capitalised blocked VAT % exceeds the pro-rata % of the fact''s non-deductible %',
        v_sumnd, ledger.round_half_up_div(v_fact.vat_non_deductible_agorot::numeric * v_sumnet, v_net), v_fact.vat_non_deductible_agorot
        USING ERRCODE = '23514';
    END IF;
  ELSE
    SELECT d.* INTO v_decl FROM ledger.customs_declarations d WHERE d.tenant_id = NEW.tenant_id AND d.id = NEW.customs_declaration_id;
    IF v_decl.input_category IS DISTINCT FROM 'EQUIPMENT' THEN
      RAISE EXCEPTION 'R4C_SOURCE_NOT_EQUIPMENT: customs declaration % is not an EQUIPMENT (R) import', NEW.customs_declaration_id
        USING ERRCODE = '23514';
    END IF;
    SELECT COALESCE(sum(capitalized_net_agorot), 0) + NEW.capitalized_net_agorot,
           COALESCE(sum(capitalized_non_deductible_vat_agorot), 0) + NEW.capitalized_non_deductible_vat_agorot
      INTO v_sumnet, v_sumnd
      FROM ledger.fixed_asset_sources
     WHERE tenant_id = NEW.tenant_id AND customs_declaration_id = NEW.customs_declaration_id AND id <> NEW.id;
    IF v_sumnet > v_decl.customs_taxable_base_agorot + v_decl.duty_agorot + v_decl.purchase_tax_agorot THEN
      RAISE EXCEPTION 'R4C_SOURCE_CAP_EXCEEDED: declaration % caps at %, capitalised %', NEW.customs_declaration_id,
        v_decl.customs_taxable_base_agorot + v_decl.duty_agorot + v_decl.purchase_tax_agorot, v_sumnet USING ERRCODE = '23514';
    END IF;
    IF v_sumnd > v_decl.import_vat_agorot THEN
      RAISE EXCEPTION 'R4C_SOURCE_NONDEDUCTIBLE_CAP: capitalised import VAT % exceeds %', v_sumnd, v_decl.import_vat_agorot USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4c_fixed_asset_source BEFORE INSERT OR UPDATE OR DELETE ON ledger.fixed_asset_sources
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4c_fixed_asset_source();
ALTER TABLE ledger.fixed_asset_sources ENABLE ALWAYS TRIGGER trg_r4c_fixed_asset_source;

-- ===========================================================================
-- §4. Depreciation math (§3 #8): YTD target, no monthly rounding drift
-- ===========================================================================
-- ytd_target = ROUND_HALF_UP(total * bps * active / (10000 * denom)); EXACT_DAYS: days/days_in_year,
-- WHOLE_MONTHS: months/12 with the in-service month counted in full.
CREATE FUNCTION ledger._r4c_ytd_target(p_total BIGINT, p_bps INTEGER, p_in_service DATE, p_through DATE, p_mode TEXT)
RETURNS BIGINT LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_jan1   DATE := make_date(extract(year FROM p_through)::int, 1, 1);
  v_active INTEGER;
  v_denom  INTEGER;
BEGIN
  IF p_in_service > p_through OR p_bps = 0 THEN
    RETURN 0;
  END IF;
  IF p_mode = 'EXACT_DAYS' THEN
    v_active := p_through - GREATEST(p_in_service, v_jan1) + 1;
    v_denom  := (v_jan1 + INTERVAL '1 year')::date - v_jan1;
  ELSE
    v_active := extract(month FROM p_through)::int
                - CASE WHEN p_in_service < v_jan1 THEN 0 ELSE extract(month FROM p_in_service)::int - 1 END;
    v_denom  := 12;
  END IF;
  RETURN ledger.round_half_up_div(p_total::numeric * p_bps * v_active, 10000::numeric * v_denom);
END;
$$;

-- depreciation already booked for an asset inside the calendar year of p_through (posted runs + disposal partial)
CREATE FUNCTION ledger._r4c_ytd_posted(p_tenant_id UUID, p_asset_id UUID, p_through DATE)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(sum(l.depreciation_agorot), 0)::bigint
    FROM ledger.depreciation_lines l
    LEFT JOIN ledger.depreciation_runs r ON r.tenant_id = l.tenant_id AND r.id = l.depreciation_run_id
   WHERE l.tenant_id = p_tenant_id AND l.fixed_asset_id = p_asset_id AND l.reversed_at IS NULL
     AND (l.line_kind = 'DISPOSAL_PARTIAL' OR r.status = 'POSTED')
     AND l.period_to >= make_date(extract(year FROM p_through)::int, 1, 1) AND l.period_to <= p_through;
$$;

CREATE FUNCTION ledger._r4c_proration_mode(p_tenant_id UUID)
RETURNS TEXT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT depreciation_proration_mode FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = 'PACK_FIXED_ASSETS' AND disabled_at IS NULL;
$$;

-- the lines a run over [p_from, p_to] would book (amount > 0 only)
CREATE FUNCTION ledger._r4c_compute_run_lines(p_tenant_id UUID, p_from DATE, p_to DATE)
RETURNS TABLE (fixed_asset_id UUID, period_from DATE, period_to DATE, days_in_period SMALLINT, days_in_year SMALLINT,
               depreciation_agorot BIGINT, accum_after_agorot BIGINT, nbv_after_agorot BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  WITH m AS (SELECT ledger._r4c_proration_mode(p_tenant_id) AS mode),
  calc AS (
    SELECT a.id, a.total_depreciable_cost_agorot AS total, a.accumulated_depreciation_agorot AS accum,
           GREATEST(p_from, a.in_service_date, COALESCE(a.depreciated_through + 1, p_from),
                    make_date(extract(year FROM p_to)::int, 1, 1)) AS pf,
           LEAST(a.total_depreciable_cost_agorot - a.accumulated_depreciation_agorot,
                 GREATEST(0, ledger._r4c_ytd_target(a.total_depreciable_cost_agorot, a.annual_rate_bps, a.in_service_date, p_to, m.mode)
                             - ledger._r4c_ytd_posted(p_tenant_id, a.id, p_to))) AS amt
      FROM ledger.fixed_assets a CROSS JOIN m
     WHERE a.tenant_id = p_tenant_id AND a.status = 'ACTIVE' AND a.annual_rate_bps > 0
       AND a.in_service_date <= p_to AND a.accumulated_depreciation_agorot < a.total_depreciable_cost_agorot
       AND (a.depreciated_through IS NULL OR a.depreciated_through < p_to))
  SELECT c.id, LEAST(c.pf, p_to), p_to, (p_to - LEAST(c.pf, p_to) + 1)::smallint,
         ((make_date(extract(year FROM p_to)::int + 1, 1, 1) - make_date(extract(year FROM p_to)::int, 1, 1)))::smallint,
         c.amt, c.accum + c.amt, c.total - c.accum - c.amt
    FROM calc c WHERE c.amt > 0
   ORDER BY c.id;
$$;

-- chronology: after the latest POSTED run, only the very next REGULAR period (by date) may run
CREATE FUNCTION ledger._r4c_assert_run_chronology(p_tenant_id UUID, p_period_id UUID)
RETURNS VOID LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_fp   ledger.fiscal_periods%ROWTYPE;
  v_last ledger.fiscal_periods%ROWTYPE;
  v_next UUID;
BEGIN
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = p_period_id;
  SELECT fp.* INTO v_last FROM ledger.depreciation_runs r
    JOIN ledger.fiscal_periods fp ON fp.tenant_id = r.tenant_id AND fp.id = r.fiscal_period_id
   WHERE r.tenant_id = p_tenant_id AND r.status = 'POSTED'
   ORDER BY fp.start_date DESC LIMIT 1;
  IF v_last.id IS NULL THEN
    RETURN;
  END IF;
  IF v_fp.start_date <= v_last.start_date THEN
    RAISE EXCEPTION 'R4C_RUN_NOT_CHRONOLOGICAL: % is not after the last posted run (%); reverse LIFO first', v_fp.period_code, v_last.period_code
      USING ERRCODE = '55000';
  END IF;
  SELECT id INTO v_next FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND period_kind = 'REGULAR' AND start_date > v_last.end_date
   ORDER BY start_date LIMIT 1;
  IF v_next IS DISTINCT FROM v_fp.id THEN
    RAISE EXCEPTION 'R4C_RUN_SKIPS_PERIOD: the next depreciation run after % must be the following month, not %', v_last.period_code, v_fp.period_code
      USING ERRCODE = '55000';
  END IF;
END;
$$;

-- ===========================================================================
-- §5. RPCs
-- ===========================================================================
CREATE FUNCTION ledger.activate_fixed_asset(p_tenant_id UUID, p_asset_id UUID, p_token_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_a     ledger.fixed_assets%ROWTYPE;
  v_net   BIGINT;
  v_nd    BIGINT;
  v_n     INTEGER;
  v_last  INTEGER;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FIXED_ASSETS', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO v_a FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND id = p_asset_id FOR UPDATE;          -- 33
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R4C_ASSET_NOT_FOUND: %', p_asset_id USING ERRCODE = 'P0002';
  END IF;
  -- the token is judged first (replay / action / target / self-approval / payload), against the locked row
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'ACTIVATE_FIXED_ASSET', p_asset_id, v_actor);
  IF v_a.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R4C_ASSET_NOT_DRAFT: % is %', v_a.asset_no, v_a.status USING ERRCODE = '55000';
  END IF;
  SELECT count(*), COALESCE(sum(capitalized_net_agorot), 0), COALESCE(sum(capitalized_non_deductible_vat_agorot), 0)
    INTO v_n, v_net, v_nd
    FROM (SELECT * FROM ledger.fixed_asset_sources WHERE tenant_id = p_tenant_id AND fixed_asset_id = p_asset_id ORDER BY id FOR SHARE) s;
  IF v_n = 0 OR v_net <> v_a.cost_ex_vat_agorot OR v_nd <> v_a.non_deductible_vat_capitalized_agorot THEN
    RAISE EXCEPTION 'R4C_SOURCES_DO_NOT_MATCH_COST: % sources give net % / blocked VAT %, asset says % / %',
      v_n, v_net, v_nd, v_a.cost_ex_vat_agorot, v_a.non_deductible_vat_capitalized_agorot USING ERRCODE = '23514';
  END IF;
  -- YTD catch-up never reaches back into a year whose runs are already posted
  SELECT max(extract(year FROM r.period_to))::int INTO v_last FROM ledger.depreciation_runs r
   WHERE r.tenant_id = p_tenant_id AND r.status = 'POSTED';
  IF v_last IS NOT NULL AND extract(year FROM v_a.in_service_date)::int < v_last THEN
    RAISE EXCEPTION 'R4C_ACTIVATION_PRIOR_YEAR: in-service % is before depreciation year %; load it as a cutover asset or correct the date',
      v_a.in_service_date, v_last USING ERRCODE = '55000';
  END IF;
  UPDATE ledger.fixed_assets SET status = 'ACTIVE', activation_approval_token_id = p_token_id, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_asset_id;
END;
$$;

CREATE FUNCTION ledger.preview_depreciation_run(p_tenant_id UUID, p_fiscal_period_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_fp    ledger.fiscal_periods%ROWTYPE;
  v_run   UUID := ledger.gen_uuid_v7();
  v_total BIGINT;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;
  IF NOT FOUND OR v_fp.period_kind <> 'REGULAR' THEN
    RAISE EXCEPTION 'R4C_RUN_PERIOD_NOT_REGULAR: depreciation runs over a REGULAR month' USING ERRCODE = '22023';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FIXED_ASSETS', ARRAY[v_fp.end_date], ARRAY[]::uuid[]);
  PERFORM 1 FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND status = 'ACTIVE' ORDER BY id FOR SHARE;   -- 33
  PERFORM ledger._r4c_assert_run_chronology(p_tenant_id, p_fiscal_period_id);
  PERFORM 1 FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND fiscal_period_id = p_fiscal_period_id
     AND status = 'PREVIEW' ORDER BY id FOR UPDATE;
  DELETE FROM ledger.depreciation_lines l USING ledger.depreciation_runs r
   WHERE l.tenant_id = p_tenant_id AND r.tenant_id = l.tenant_id AND r.id = l.depreciation_run_id
     AND r.fiscal_period_id = p_fiscal_period_id AND r.status = 'PREVIEW';
  DELETE FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND fiscal_period_id = p_fiscal_period_id AND status = 'PREVIEW';
  INSERT INTO ledger.depreciation_runs (id, tenant_id, fiscal_year_id, fiscal_period_id, period_from, period_to, status)
  VALUES (v_run, p_tenant_id, v_fp.fiscal_year_id, v_fp.id, v_fp.start_date, v_fp.end_date, 'PREVIEW');
  INSERT INTO ledger.depreciation_lines (tenant_id, depreciation_run_id, fixed_asset_id, line_kind, period_from, period_to,
    days_in_period, days_in_year, depreciation_agorot, accum_after_agorot, nbv_after_agorot)
  SELECT p_tenant_id, v_run, c.fixed_asset_id, 'PERIODIC_RUN', c.period_from, c.period_to, c.days_in_period, c.days_in_year,
         c.depreciation_agorot, c.accum_after_agorot, c.nbv_after_agorot
    FROM ledger._r4c_compute_run_lines(p_tenant_id, v_fp.start_date, v_fp.end_date) c;
  SELECT COALESCE(sum(depreciation_agorot), 0) INTO v_total FROM ledger.depreciation_lines WHERE tenant_id = p_tenant_id AND depreciation_run_id = v_run;
  UPDATE ledger.depreciation_runs SET total_depreciation_agorot = v_total WHERE tenant_id = p_tenant_id AND id = v_run;
  RETURN v_run;
END;
$$;

CREATE FUNCTION ledger.post_depreciation_run(p_tenant_id UUID, p_run_id UUID, p_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor  UUID;
  v_run    ledger.depreciation_runs%ROWTYPE;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  v_accts  UUID[];
  v_lines  JSONB;
  v_je     UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R4C_RUN_NOT_FOUND: %', p_run_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_run.fiscal_period_id;
  SELECT array_agg(DISTINCT x) INTO v_accts FROM (
    SELECT c.depr_expense_gl_account_id x FROM ledger.asset_categories c WHERE c.tenant_id = p_tenant_id
    UNION SELECT c.accum_depr_gl_account_id FROM ledger.asset_categories c WHERE c.tenant_id = p_tenant_id) s;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FIXED_ASSETS', ARRAY[v_fp.end_date], v_accts);
  PERFORM 1 FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND status = 'ACTIVE' ORDER BY id FOR UPDATE;  -- 33
  SELECT * INTO v_run FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;
  IF v_run.status <> 'PREVIEW' THEN
    RAISE EXCEPTION 'R4C_RUN_NOT_PREVIEW: run % is %', p_run_id, v_run.status USING ERRCODE = '55000';
  END IF;
  PERFORM ledger._r4c_assert_run_chronology(p_tenant_id, v_run.fiscal_period_id);
  -- the preview must still be what the server computes now
  IF EXISTS (
       (SELECT c.fixed_asset_id, c.depreciation_agorot FROM ledger._r4c_compute_run_lines(p_tenant_id, v_run.period_from, v_run.period_to) c
        EXCEPT SELECT l.fixed_asset_id, l.depreciation_agorot FROM ledger.depreciation_lines l
                WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id)
       UNION ALL
       (SELECT l.fixed_asset_id, l.depreciation_agorot FROM ledger.depreciation_lines l
         WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id
        EXCEPT SELECT c.fixed_asset_id, c.depreciation_agorot FROM ledger._r4c_compute_run_lines(p_tenant_id, v_run.period_from, v_run.period_to) c)) THEN
    RAISE EXCEPTION 'R4C_RUN_PREVIEW_STALE: assets changed since the preview; preview again' USING ERRCODE = '55000';
  END IF;
  IF v_run.total_depreciation_agorot = 0 THEN
    RAISE EXCEPTION 'R4C_RUN_EMPTY: nothing to depreciate in %', v_fp.period_code USING ERRCODE = '22023';
  END IF;
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'POST_DEPRECIATION_RUN', p_run_id, v_actor);
  SELECT jsonb_agg(x ORDER BY x->>'side' DESC, x->>'account_id') INTO v_lines FROM (
    SELECT jsonb_build_object('account_id', c.depr_expense_gl_account_id, 'side', 'DEBIT', 'amount', sum(l.depreciation_agorot),
                              'memo', 'פחת ' || v_fp.period_code) x
      FROM ledger.depreciation_lines l
      JOIN ledger.fixed_assets a ON a.tenant_id = l.tenant_id AND a.id = l.fixed_asset_id
      JOIN ledger.asset_categories c ON c.tenant_id = a.tenant_id AND c.id = a.category_id
     WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id GROUP BY c.depr_expense_gl_account_id
    UNION ALL
    SELECT jsonb_build_object('account_id', c.accum_depr_gl_account_id, 'side', 'CREDIT', 'amount', sum(l.depreciation_agorot),
                              'memo', 'פחת נצבר ' || v_fp.period_code)
      FROM ledger.depreciation_lines l
      JOIN ledger.fixed_assets a ON a.tenant_id = l.tenant_id AND a.id = l.fixed_asset_id
      JOIN ledger.asset_categories c ON c.tenant_id = a.tenant_id AND c.id = a.category_id
     WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id GROUP BY c.accum_depr_gl_account_id) s;
  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'DEPRECIATION', 'posting_date', v_fp.end_date, 'actor_user_id', v_actor,
                       'description', 'פחת ' || v_fp.period_code, 'lines', v_lines),
    'PACK_FIXED_ASSETS', 'depreciation_runs', 'DEPR:' || p_run_id::text);
  UPDATE ledger.fixed_assets a
     SET accumulated_depreciation_agorot = a.accumulated_depreciation_agorot + l.depreciation_agorot,
         depreciated_through = l.period_to,
         status = CASE WHEN a.accumulated_depreciation_agorot + l.depreciation_agorot = a.total_depreciable_cost_agorot
                       THEN 'FULLY_DEPRECIATED' ELSE a.status END,
         revision = a.revision + 1
    FROM ledger.depreciation_lines l
   WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id AND a.tenant_id = l.tenant_id AND a.id = l.fixed_asset_id;
  UPDATE ledger.depreciation_runs
     SET status = 'POSTED', depreciation_je_id = v_je, approval_token_id = p_token_id, posted_by = v_actor, posted_at = now(),
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_je;
END;
$$;

CREATE FUNCTION ledger.reverse_depreciation_run(p_tenant_id UUID, p_run_id UUID, p_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor  UUID;
  v_run    ledger.depreciation_runs%ROWTYPE;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  v_accts  UUID[];
  v_storno UUID;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R4C_RUN_NOT_FOUND: %', p_run_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_run.fiscal_period_id;
  SELECT array_agg(DISTINCT account_id) INTO v_accts FROM ledger.journal_lines
   WHERE tenant_id = p_tenant_id AND journal_entry_id = v_run.depreciation_je_id;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FIXED_ASSETS', ARRAY[v_fp.end_date], v_accts);
  PERFORM 1 FROM ledger.fixed_assets a WHERE a.tenant_id = p_tenant_id
     AND a.id IN (SELECT fixed_asset_id FROM ledger.depreciation_lines WHERE tenant_id = p_tenant_id AND depreciation_run_id = p_run_id)
   ORDER BY a.id FOR UPDATE;                                                                                        -- 33
  SELECT * INTO v_run FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;
  IF v_run.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R4C_RUN_NOT_POSTED: run % is %', p_run_id, v_run.status USING ERRCODE = '55000';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.depreciation_runs r JOIN ledger.fiscal_periods fp ON fp.tenant_id = r.tenant_id AND fp.id = r.fiscal_period_id
              WHERE r.tenant_id = p_tenant_id AND r.status = 'POSTED' AND fp.start_date > v_fp.start_date) THEN
    RAISE EXCEPTION 'R4C_REVERSE_NOT_LIFO: a later run is posted; reverse runs last-in-first-out' USING ERRCODE = '55000';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.depreciation_lines l JOIN ledger.fixed_assets a ON a.tenant_id = l.tenant_id AND a.id = l.fixed_asset_id
              WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id AND a.status IN ('DISPOSED','WRITTEN_OFF')) THEN
    RAISE EXCEPTION 'R4C_REVERSE_BLOCKED_BY_DISPOSAL: an asset of this run was disposed after it' USING ERRCODE = '55000';
  END IF;
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'REVERSE_DEPRECIATION_RUN', p_run_id, v_actor);
  SELECT storno_je_id INTO v_storno
    FROM ledger._reverse_journal_entry_internal(p_tenant_id, v_run.depreciation_je_id, v_fp.id, v_fp.end_date, v_actor, NULL, true, NULL);
  UPDATE ledger.depreciation_lines SET reversed_at = now()
   WHERE tenant_id = p_tenant_id AND depreciation_run_id = p_run_id AND reversed_at IS NULL;
  UPDATE ledger.fixed_assets a
     SET accumulated_depreciation_agorot = a.accumulated_depreciation_agorot - l.depreciation_agorot,
         depreciated_through = (SELECT max(l2.period_to) FROM ledger.depreciation_lines l2
                                  JOIN ledger.depreciation_runs r2 ON r2.tenant_id = l2.tenant_id AND r2.id = l2.depreciation_run_id
                                 WHERE l2.tenant_id = p_tenant_id AND l2.fixed_asset_id = a.id AND l2.reversed_at IS NULL AND r2.status = 'POSTED'),
         status = CASE WHEN a.status = 'FULLY_DEPRECIATED' THEN 'ACTIVE' ELSE a.status END,
         revision = a.revision + 1
    FROM ledger.depreciation_lines l
   WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id AND a.tenant_id = l.tenant_id AND a.id = l.fixed_asset_id;
  UPDATE ledger.depreciation_runs
     SET status = 'REVERSED', reversal_je_id = v_storno, reversal_approval_token_id = p_token_id, reversed_by = v_actor,
         reversed_at = now(), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_storno;
END;
$$;

CREATE FUNCTION ledger.dispose_fixed_asset(p_tenant_id UUID, p_asset_id UUID, p_disposal_date DATE, p_proceeds_ex_vat_agorot BIGINT,
  p_document_id UUID, p_document_line_id UUID, p_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor    UUID;
  v_a        ledger.fixed_assets%ROWTYPE;
  v_cat      ledger.asset_categories%ROWTYPE;
  v_clear    UUID;
  v_policy   TEXT;
  v_doc      ledger.documents%ROWTYPE;
  v_dl       ledger.document_lines%ROWTYPE;
  v_doc_je   UUID;
  v_acct     UUID;
  v_partial  BIGINT := 0;
  v_from     DATE;
  v_accum    BIGINT;
  v_gain     BIGINT;
  v_lines    JSONB := '[]'::jsonb;
  v_je       UUID;
  v_params   JSONB;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_disposal_date IS NULL OR p_proceeds_ex_vat_agorot IS NULL OR p_proceeds_ex_vat_agorot < 0
     OR (p_document_id IS NULL) <> (p_document_line_id IS NULL) THEN
    RAISE EXCEPTION 'R4C_DISPOSAL_ARGS: disposal date, proceeds >= 0 and (document, line) together are required' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_a FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND id = p_asset_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R4C_ASSET_NOT_FOUND: %', p_asset_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_cat FROM ledger.asset_categories WHERE tenant_id = p_tenant_id AND id = v_a.category_id;
  v_clear := ledger._r3_role_account(p_tenant_id, 'ASSET_DISPOSAL_CLEARING');
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FIXED_ASSETS', ARRAY[p_disposal_date],
    ARRAY[v_cat.asset_cost_gl_account_id, v_cat.accum_depr_gl_account_id, v_cat.depr_expense_gl_account_id,
          v_cat.capital_gain_loss_gl_account_id, v_clear]);
  SELECT * INTO v_a FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND id = p_asset_id FOR UPDATE;          -- 33
  IF v_a.status NOT IN ('ACTIVE','FULLY_DEPRECIATED') THEN
    RAISE EXCEPTION 'R4C_ASSET_NOT_ACTIVE: % is %', v_a.asset_no, v_a.status USING ERRCODE = '55000';
  END IF;
  IF p_disposal_date < v_a.in_service_date
     OR (v_a.depreciated_through IS NOT NULL AND p_disposal_date < v_a.depreciated_through) THEN
    RAISE EXCEPTION 'R4C_DISPOSAL_BEFORE_DEPRECIATED_THROUGH: % is depreciated through %; reverse runs (LIFO) before disposing on %',
      v_a.asset_no, v_a.depreciated_through, p_disposal_date USING ERRCODE = '55000';
  END IF;
  SELECT disposal_vat_policy INTO v_policy FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = 'PACK_FIXED_ASSETS' AND disabled_at IS NULL;
  IF p_document_line_id IS NOT NULL THEN
    SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_document_id;
    SELECT * INTO v_dl FROM ledger.document_lines WHERE tenant_id = p_tenant_id AND id = p_document_line_id AND document_id = p_document_id;
    IF v_dl.id IS NULL OR v_doc.status <> 'FINALIZED' OR v_doc.doc_type NOT IN ('305','320') THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_DOC_INVALID: the sale is a line of a FINALIZED 305/320 tax invoice' USING ERRCODE = '23514';
    END IF;
    IF v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot <> p_proceeds_ex_vat_agorot THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_PROCEEDS_MISMATCH: proceeds % differ from the invoice line net %',
        p_proceeds_ex_vat_agorot, v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND disposal_document_line_id = p_document_line_id) THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_DOC_LINE_USED: invoice line % already disposes another asset', p_document_line_id USING ERRCODE = '23505';
    END IF;
    SELECT jl.journal_entry_id, jl.account_id INTO v_doc_je, v_acct
      FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = p_tenant_id AND jl.source_doc_line_id = p_document_line_id AND je.status = 'POSTED'
       AND je.entry_mode <> 'STORNO' AND jl.side = 'CREDIT'
     ORDER BY jl.line_no LIMIT 1;
    IF v_acct IS DISTINCT FROM v_clear THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_NOT_VIA_CLEARING: the invoice line must credit ASSET_DISPOSAL_CLEARING (it is excluded from advance turnover)'
        USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.journal_lines jl JOIN ledger.gl_accounts a ON a.tenant_id = jl.tenant_id AND a.id = jl.account_id
                WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = v_doc_je AND jl.side = 'CREDIT'
                  AND jl.source_doc_line_id IS NOT NULL AND jl.account_id <> v_clear
                  AND COALESCE(a.system_role, '') NOT LIKE 'VAT\_%') THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_DOC_MIXED: an asset-sale invoice carries asset lines only' USING ERRCODE = '23514';
    END IF;
    -- disposal VAT must follow the acquisition regime (R4-ADJ-10 (4))
    IF v_a.acq_input_vat_regime = 'BLOCKED_REG14' AND v_dl.vat_rate_bps_snapshot <> 0 THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_VAT_REGIME: input VAT on % was blocked (reg. 14); its sale is VAT-exempt, not % bps',
        v_a.asset_no, v_dl.vat_rate_bps_snapshot USING ERRCODE = '23514';
    ELSIF v_a.acq_input_vat_regime = 'FULL_DEDUCTIBLE' AND v_dl.vat_rate_bps_snapshot = 0 THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_VAT_REGIME: input VAT on % was fully deducted; its sale carries full VAT', v_a.asset_no USING ERRCODE = '23514';
    ELSIF v_a.acq_input_vat_regime = 'PARTIAL_REG18' AND v_policy = 'PRO_RATA_PARTIAL'
          AND v_dl.line_vat_agorot <> ledger.round_half_up_div(
                (v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot)::numeric * v_dl.vat_rate_bps_snapshot * v_a.acq_vat_deductible_num,
                10000::numeric * v_a.acq_vat_deductible_den) THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_VAT_REGIME: partial (reg. 18) asset: sale VAT must be % / % of full VAT',
        v_a.acq_vat_deductible_num, v_a.acq_vat_deductible_den USING ERRCODE = '23514';
    END IF;
  ELSIF p_proceeds_ex_vat_agorot <> 0 THEN
    RAISE EXCEPTION 'R4C_DISPOSAL_PROCEEDS_WITHOUT_DOC: proceeds need their 305/320 invoice line' USING ERRCODE = '23514';
  END IF;
  v_params := jsonb_build_object('disposal_date', p_disposal_date, 'proceeds_ex_vat_agorot', p_proceeds_ex_vat_agorot,
                                 'document_line_id', p_document_line_id);
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'DISPOSE_FIXED_ASSET', p_asset_id, v_actor, v_params);
  -- partial-year depreciation up to the disposal day
  IF v_a.status = 'ACTIVE' AND v_a.annual_rate_bps > 0 THEN
    v_partial := LEAST(v_a.total_depreciable_cost_agorot - v_a.accumulated_depreciation_agorot,
                       GREATEST(0, ledger._r4c_ytd_target(v_a.total_depreciable_cost_agorot, v_a.annual_rate_bps, v_a.in_service_date,
                                                          p_disposal_date, ledger._r4c_proration_mode(p_tenant_id))
                                   - ledger._r4c_ytd_posted(p_tenant_id, p_asset_id, p_disposal_date)));
  END IF;
  v_from := GREATEST(make_date(extract(year FROM p_disposal_date)::int, 1, 1), v_a.in_service_date,
                     COALESCE(v_a.depreciated_through + 1, v_a.in_service_date));
  v_accum := v_a.accumulated_depreciation_agorot + v_partial;
  IF v_from <= p_disposal_date THEN
    INSERT INTO ledger.depreciation_lines (tenant_id, depreciation_run_id, fixed_asset_id, line_kind, period_from, period_to,
      days_in_period, days_in_year, depreciation_agorot, accum_after_agorot, nbv_after_agorot)
    VALUES (p_tenant_id, NULL, p_asset_id, 'DISPOSAL_PARTIAL', v_from, p_disposal_date, (p_disposal_date - v_from + 1)::smallint,
            (make_date(extract(year FROM p_disposal_date)::int + 1, 1, 1) - make_date(extract(year FROM p_disposal_date)::int, 1, 1))::smallint,
            v_partial, v_accum, v_a.total_depreciable_cost_agorot - v_accum);
  END IF;
  v_gain := p_proceeds_ex_vat_agorot + v_accum - v_a.total_depreciable_cost_agorot;
  IF v_partial > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_cat.depr_expense_gl_account_id, 'side', 'DEBIT', 'amount', v_partial, 'memo', 'פחת עד מימוש');
  END IF;
  -- the partial year's DR expense / CR accum nets against closing the contra account, so only the
  -- accumulation booked before today is debited here: DR exp partial + DR accum before + DR clearing (+ loss) = CR cost (+ gain)
  IF v_a.accumulated_depreciation_agorot > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_cat.accum_depr_gl_account_id, 'side', 'DEBIT',
                                             'amount', v_a.accumulated_depreciation_agorot, 'memo', 'סגירת פחת נצבר');
  END IF;
  IF p_proceeds_ex_vat_agorot > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_clear, 'side', 'DEBIT', 'amount', p_proceeds_ex_vat_agorot, 'memo', 'תמורת מימוש');
  END IF;
  IF v_gain < 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_cat.capital_gain_loss_gl_account_id, 'side', 'DEBIT', 'amount', -v_gain, 'memo', 'הפסד הון');
  END IF;
  v_lines := v_lines || jsonb_build_object('account_id', v_cat.asset_cost_gl_account_id, 'side', 'CREDIT',
                                           'amount', v_a.total_depreciable_cost_agorot, 'memo', 'גריעת עלות');
  IF v_gain > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_cat.capital_gain_loss_gl_account_id, 'side', 'CREDIT', 'amount', v_gain, 'memo', 'רווח הון');
  END IF;
  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'ASSET_DISPOSAL', 'posting_date', p_disposal_date, 'actor_user_id', v_actor,
                       'description', 'מימוש ' || v_a.asset_no, 'lines', v_lines),
    'PACK_FIXED_ASSETS', 'fixed_assets', 'DISP:' || p_asset_id::text);
  UPDATE ledger.fixed_assets
     SET status = CASE WHEN p_document_line_id IS NULL AND p_proceeds_ex_vat_agorot = 0 THEN 'WRITTEN_OFF' ELSE 'DISPOSED' END,
         disposal_date = p_disposal_date, disposal_proceeds_ex_vat_agorot = p_proceeds_ex_vat_agorot,
         disposal_document_id = p_document_id, disposal_document_line_id = p_document_line_id, disposal_je_id = v_je,
         disposal_approval_token_id = p_token_id, accumulated_depreciation_agorot = v_accum,
         depreciated_through = GREATEST(COALESCE(depreciated_through, p_disposal_date), p_disposal_date), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_asset_id;
  RETURN v_je;
END;
$$;

-- ===========================================================================
-- §6. Form 1342 (טופס י"א) — spec §3 #8 locked column map (spec names it v_form_1342_fixed_assets(p_tax_year);
--     a parameterised read is a function here, like Ring 3's read_cashflow_*)
-- ===========================================================================
CREATE FUNCTION ledger.read_form_1342_fixed_assets(p_tenant_id UUID, p_tax_year INTEGER)
RETURNS TABLE (category_he TEXT, statutory_rate_code TEXT, asset_no TEXT, asset_name TEXT, acquisition_date DATE,
               original_cost_agorot BIGINT, additions_in_year_agorot BIGINT, disposals_original_cost_agorot BIGINT,
               annual_rate_bps INTEGER, opening_accum_depr_agorot BIGINT, current_year_depr_agorot BIGINT,
               disposal_accum_depr_removed_agorot BIGINT, closing_accum_depr_agorot BIGINT, closing_nbv_agorot BIGINT,
               disposal_proceeds_agorot BIGINT, capital_gain_loss_agorot BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_jan1 DATE := make_date(p_tax_year, 1, 1);
  v_dec31 DATE := make_date(p_tax_year, 12, 31);
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  RETURN QUERY
  WITH booked AS (   -- only POSTED, non-reversed periodic lines + non-reversed disposal partials
    SELECT l.fixed_asset_id, l.period_to, l.depreciation_agorot
      FROM ledger.depreciation_lines l
      LEFT JOIN ledger.depreciation_runs r ON r.tenant_id = l.tenant_id AND r.id = l.depreciation_run_id
     WHERE l.tenant_id = p_tenant_id AND l.reversed_at IS NULL AND (l.line_kind = 'DISPOSAL_PARTIAL' OR r.status = 'POSTED')),
  a AS (
    SELECT fa.*, rt.category_he::text AS cat_he, c.statutory_rate_code::text AS rcode,
           fa.opening_accumulated_depreciation_agorot
             + COALESCE((SELECT sum(b.depreciation_agorot) FROM booked b WHERE b.fixed_asset_id = fa.id AND b.period_to < v_jan1), 0) AS op_acc,
           COALESCE((SELECT sum(b.depreciation_agorot) FROM booked b WHERE b.fixed_asset_id = fa.id
                       AND b.period_to BETWEEN v_jan1 AND v_dec31), 0) AS cur,
           (fa.disposal_date BETWEEN v_jan1 AND v_dec31) AS disp_in_y
      FROM ledger.fixed_assets fa
      JOIN ledger.asset_categories c ON c.tenant_id = fa.tenant_id AND c.id = fa.category_id
      JOIN ledger.il_statutory_depreciation_rates rt ON rt.rate_code = c.statutory_rate_code
     WHERE fa.tenant_id = p_tenant_id AND fa.status <> 'DRAFT' AND fa.in_service_date <= v_dec31
       AND (fa.disposal_date IS NULL OR fa.disposal_date >= v_jan1))
  SELECT a.cat_he, a.rcode, a.asset_no::text, a.asset_name::text, a.acquisition_date,
         a.total_depreciable_cost_agorot,
         CASE WHEN NOT a.is_opening_cutover AND a.acquisition_date BETWEEN v_jan1 AND v_dec31 THEN a.total_depreciable_cost_agorot ELSE 0 END::bigint,
         CASE WHEN a.disp_in_y THEN a.total_depreciable_cost_agorot ELSE 0 END::bigint,
         a.annual_rate_bps,
         a.op_acc::bigint, a.cur::bigint,
         CASE WHEN a.disp_in_y THEN a.op_acc + a.cur ELSE 0 END::bigint,
         CASE WHEN a.disp_in_y THEN 0 ELSE a.op_acc + a.cur END::bigint,
         CASE WHEN a.disp_in_y THEN 0 ELSE a.total_depreciable_cost_agorot - a.op_acc - a.cur END::bigint,
         CASE WHEN a.disp_in_y THEN a.disposal_proceeds_ex_vat_agorot ELSE NULL END::bigint,
         CASE WHEN a.disp_in_y THEN a.disposal_proceeds_ex_vat_agorot - (a.total_depreciable_cost_agorot - a.op_acc - a.cur) ELSE NULL END::bigint
    FROM a
   ORDER BY a.rcode, a.asset_no;
END;
$$;

-- ===========================================================================
-- §7. Hooks (dispatched from 0069) + the tax-advance predicate
-- ===========================================================================
-- An output VAT fact is an asset sale when the document line it describes credited ASSET_DISPOSAL_CLEARING:
-- matched through the fact's VAT line (same source document line), or — for a 0% (exempt) sale, which has
-- no VAT line — a clearing credit of exactly the fact's base in the same entry. Deliberately not gated on
-- pack_enabled(): a later disable must not turn historical asset sales back into advance turnover.
CREATE FUNCTION ledger._r4c_is_disposal_fact(p_tenant_id UUID, p_fact_id UUID)
RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT EXISTS (
    SELECT 1
      FROM ledger.journal_vat_facts f
      LEFT JOIN ledger.journal_lines vl ON vl.tenant_id = f.tenant_id AND vl.id = f.vat_line_id
      JOIN ledger.journal_lines jl ON jl.tenant_id = f.tenant_id AND jl.journal_entry_id = f.journal_entry_id AND jl.side = 'CREDIT'
      JOIN ledger.gl_accounts a ON a.tenant_id = jl.tenant_id AND a.id = jl.account_id AND a.system_role = 'ASSET_DISPOSAL_CLEARING'
     WHERE f.tenant_id = p_tenant_id AND f.id = p_fact_id
       AND ((f.vat_line_id IS NOT NULL AND jl.source_doc_line_id = vl.source_doc_line_id)
            OR (f.vat_line_id IS NULL AND jl.base_amount_agorot = f.base_agorot)));
$$;

-- Cutover 1.1 (R4-ADJ-19, torture #41): per account, the opening (period 0) GL balance equals what the
-- cutover asset cards claim — cost on the cost account, opening accumulated depreciation on the contra account.
CREATE FUNCTION ledger._r4c_before_seal_migration(p_tenant_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_r RECORD;
BEGIN
  FOR v_r IN
    SELECT x.account_id, sum(x.expected)::bigint AS expected
      FROM (SELECT c.asset_cost_gl_account_id AS account_id, a.total_depreciable_cost_agorot AS expected
              FROM ledger.fixed_assets a JOIN ledger.asset_categories c ON c.tenant_id = a.tenant_id AND c.id = a.category_id
             WHERE a.tenant_id = p_tenant_id AND a.is_opening_cutover
            UNION ALL
            SELECT c.accum_depr_gl_account_id, -a.opening_accumulated_depreciation_agorot
              FROM ledger.fixed_assets a JOIN ledger.asset_categories c ON c.tenant_id = a.tenant_id AND c.id = a.category_id
             WHERE a.tenant_id = p_tenant_id AND a.is_opening_cutover) x
     GROUP BY x.account_id ORDER BY x.account_id
  LOOP
    IF ledger._r4cd_opening_balance(p_tenant_id, v_r.account_id) <> v_r.expected THEN
      RAISE EXCEPTION 'R4C_CUTOVER_GAP: account % opens at % agorot, cutover assets claim %',
        (SELECT account_no FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = v_r.account_id),
        ledger._r4cd_opening_balance(p_tenant_id, v_r.account_id), v_r.expected USING ERRCODE = '23514';
    END IF;
  END LOOP;
END;
$$;

CREATE FUNCTION ledger._r4c_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF p_pack_code = 'PACK_FIXED_ASSETS'
     AND (EXISTS (SELECT 1 FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND status IN ('ACTIVE','FULLY_DEPRECIATED'))
          OR EXISTS (SELECT 1 FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND status = 'PREVIEW')) THEN
    RAISE EXCEPTION 'R4C_DISABLE_OPEN_ASSETS: dispose or write off every asset (and drop previews) before disabling PACK_FIXED_ASSETS'
      USING ERRCODE = '55000';
  END IF;
END;
$$;

-- ===========================================================================
-- §8. ownership + EXECUTE (guard owns everything; nothing for PUBLIC)
-- ===========================================================================
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._r4cd_assert_pack_account(uuid,uuid,text[],text,text[])',
    'ledger.pack_cd_token_payload(uuid,text,uuid,jsonb)',
    'ledger._r4cd_consume_token(uuid,uuid,text,uuid,uuid,jsonb)',
    'ledger._r4cd_opening_balance(uuid,uuid,boolean)',
    'ledger.tg_r4c_asset_category()', 'ledger.tg_r4c_fixed_asset_state_gate()', 'ledger.tg_r4c_fixed_asset_validate()',
    'ledger._r4c_doc_line_vat_fact(uuid,uuid)', 'ledger.tg_r4c_fixed_asset_source()',
    'ledger._r4c_ytd_target(bigint,integer,date,date,text)', 'ledger._r4c_ytd_posted(uuid,uuid,date)',
    'ledger._r4c_proration_mode(uuid)', 'ledger._r4c_compute_run_lines(uuid,date,date)',
    'ledger._r4c_assert_run_chronology(uuid,uuid)',
    'ledger.activate_fixed_asset(uuid,uuid,uuid)', 'ledger.preview_depreciation_run(uuid,uuid)',
    'ledger.post_depreciation_run(uuid,uuid,uuid)', 'ledger.reverse_depreciation_run(uuid,uuid,uuid)',
    'ledger.dispose_fixed_asset(uuid,uuid,date,bigint,uuid,uuid,uuid)',
    'ledger.read_form_1342_fixed_assets(uuid,integer)',
    'ledger._r4c_is_disposal_fact(uuid,uuid)', 'ledger._r4c_before_seal_migration(uuid)',
    'ledger._r4c_before_disable_pack(uuid,text)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
-- the state gate is SECURITY INVOKER: every writer role must be able to run it
GRANT EXECUTE ON FUNCTION ledger.tg_r4c_fixed_asset_state_gate() TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION
  ledger.activate_fixed_asset(uuid,uuid,uuid), ledger.preview_depreciation_run(uuid,uuid),
  ledger.post_depreciation_run(uuid,uuid,uuid), ledger.reverse_depreciation_run(uuid,uuid,uuid),
  ledger.dispose_fixed_asset(uuid,uuid,date,bigint,uuid,uuid,uuid)
TO il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.pack_cd_token_payload(uuid,text,uuid,jsonb) TO il_erp_tier3_post, il_erp_tier2_draft, il_erp_tier2_issue;
GRANT EXECUTE ON FUNCTION ledger.read_form_1342_fixed_assets(uuid,integer)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
