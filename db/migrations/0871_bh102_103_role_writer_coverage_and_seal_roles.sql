-- ============================================================================
-- 0871 — BH-102 / BH-103: before the seal a guarded writer can assign every system role a kernel function reads, and
-- the seal refuses a tenant that lacks a role a posting of an enabled pack reads.
--
-- BH-103. gl_accounts.system_role (CHECK) lists 58 roles. Since 0790 (BH-80) only two guarded writers set a role:
-- ledger.assign_account_system_role (cut-over roles, 0791: 12 roles) and ledger.assign_history_vat_role (VAT_OUTPUT,
-- VAT_INPUT_OTHER, VAT_INPUT_IMPORT_OTHER). The kernel reads many more roles at post time, for example
-- VAT_INPUT_IMPORT_EQUIPMENT (a 700 / a customs declaration with import VAT on equipment), CUSTOMS_AUTHORITY_PAYABLE and
-- LANDED_COST_ACCRUAL (ledger._r4b_post_import_vat), VAT_CLEARING and VAT_ROUNDING
-- (ledger.close_vat_period_with_settlement), CUSTOMER_DISCOUNT_EXPENSE (ledger._resolve_gl_rule). No client path set them,
-- before or after the seal.
-- BH-102. ledger.seal_migration (0791) checked only INVENTORY_NON_BONDED, COGS_DEFAULT, GRNI_CLEARING (+ INVENTORY_BONDED)
-- in PERPETUAL and nothing in PERIODIC. A sealed PERPETUAL tenant then refused 820 / 810 (INV_GL_ROLE_UNMAPPED), and a
-- PERIODIC tenant sealed without INVENTORY_CHANGE_PERIODIC (ledger.post_periodic_closing_inventory reads it).
--
-- The rule is unchanged: no system role changes after the seal (docs/history-runbook.md §2a). This migration adds no path
-- that adds a role after the seal.
--
-- 1. ledger._system_role_rules() (new, IMMUTABLE): one row per (role, writer, class, side, sub-ledger kinds) a writer
--    accepts. The roles are every role of the CHECK constraint that a kernel function body reads. Search used:
--    "system_role = '<R>'", "system_role IN (...)", "system_role LIKE ...", ledger._r3_role_account(.., '<R>'),
--    ledger._r4a_role(.., '<R>'[, '<fallback>']), ledger._r4a_inventory_account (INVENTORY_NON_BONDED / _BONDED) and the
--    CASE expressions that feed them. The rule of each role follows how the posting uses the account:
--
--    role                                   writer       class / side                              sub-ledger   read by (main)
--    RETAINED_EARNINGS                      CUT_OVER     EQUITY / CREDIT                           GENERAL      close_fiscal_year, v_trial_balance_dynamic
--    VAT_OUTPUT                             HISTORY_VAT  ASSET / DEBIT or LIABILITY / CREDIT       GENERAL      _post_document_to_gl, _post_entry_internal
--    VAT_INPUT_OTHER                        HISTORY_VAT  ASSET / DEBIT or LIABILITY / CREDIT       GENERAL      _post_document_to_gl, _post_entry_internal
--    VAT_INPUT_IMPORT_OTHER                 HISTORY_VAT  ASSET / DEBIT or LIABILITY / CREDIT       GENERAL      _post_document_to_gl, _r4b_post_import_vat
--    VAT_INPUT_EQUIPMENT                    CUT_OVER     as VAT_INPUT_OTHER when held, else        GENERAL      _post_document_to_gl, _post_entry_internal
--                                                        ASSET / DEBIT or LIABILITY / CREDIT
--    VAT_INPUT_IMPORT_EQUIPMENT             CUT_OVER     as VAT_INPUT_IMPORT_OTHER when held,      GENERAL      _post_document_to_gl, _r4b_post_import_vat
--                                                        else ASSET / DEBIT or LIABILITY / CREDIT
--    VAT_CLEARING                           CUT_OVER     ASSET / DEBIT or LIABILITY / CREDIT       GENERAL      close_vat_period_with_settlement, record_statutory_tax_payment
--    VAT_ROUNDING                           CUT_OVER     EXPENSE / DEBIT or REVENUE / CREDIT       GENERAL      close_vat_period_with_settlement
--    FX_DIFF                                CUT_OVER     EXPENSE / DEBIT or REVENUE / CREDIT       GENERAL      _r4a_grni_clear_700, payments, treasury, loans, revaluation
--    CUSTOMER_DISCOUNT_EXPENSE              CUT_OVER     EXPENSE / DEBIT or REVENUE (either side,  GENERAL      _resolve_gl_rule (SALES_DISCOUNT line)
--                                                        a contra-revenue account)
--    WHT_PAYABLE                            CUT_OVER     LIABILITY / CREDIT                        GENERAL      _post_document_to_gl (410), payment runs
--    WHT_GROSS_UP_EXPENSE                   CUT_OVER     EXPENSE / DEBIT                           GENERAL      dispatch_payment_run, _r3_reject_payment_item
--    WITHHOLDING_RECEIVABLE                 CUT_OVER     ASSET / DEBIT                             GENERAL      _post_document_to_gl, post_tax_advance_accrual
--    INCOME_TAX_ADVANCES                    CUT_OVER     ASSET / DEBIT                             GENERAL      post_tax_advance_accrual
--    INCOME_TAX_ADVANCES_PAYABLE            CUT_OVER     LIABILITY / CREDIT                        GENERAL      post_tax_advance_accrual, record_statutory_tax_payment
--    CASH_IN_TRANSIT                        CUT_OVER     ASSET / DEBIT                             GENERAL      start / settle / cancel_treasury_transfer
--    BANK_FEE_EXPENSE                       CUT_OVER     EXPENSE / DEBIT                           GENERAL      settle_treasury_transfer
--    MASAV_CLEARING                         CUT_OVER     LIABILITY / CREDIT or ASSET / DEBIT       GENERAL      _r3_rail_credit_account, ingest_masav_return_file
--    MASAV_DEBIT_CLEARING                   CUT_OVER     ASSET / DEBIT or LIABILITY / CREDIT       GENERAL      masav debit runs
--    POSTDATED_CHECKS_PAYABLE               CUT_OVER     LIABILITY / CREDIT                        GENERAL      _r3_rail_credit_account, settle_payment_run_item
--    BANK_MAIN, BANK_FOREIGN, BANK_USD,     CUT_OVER     ASSET / DEBIT                             BANK or      check_bank_accounts_completeness
--    BANK_EUR                                                                                      GENERAL
--    INVENTORY_NON_BONDED, INVENTORY_BONDED CUT_OVER     ASSET / DEBIT                             GENERAL      _r4a_inventory_account (stock postings)
--    COGS_DEFAULT, INVENTORY_SHRINKAGE_ADJ, CUT_OVER     COGS or EXPENSE / DEBIT                   GENERAL      _r4a_on_finalized, post_stock_count,
--    INVENTORY_SCRAP_EXPENSE,                                                                                   post_inventory_nrv_writedown,
--    INVENTORY_NRV_WRITEDOWN,                                                                                   post_periodic_closing_inventory,
--    INVENTORY_CHANGE_PERIODIC,                                                                                 _r4b_emit_landed_cost_adjustments
--    PURCHASE_PRICE_VARIANCE
--    GRNI_CLEARING                          CUT_OVER     LIABILITY / CREDIT                        GENERAL      _r4a_kind_gl, _r4a_grni_clear_700, periodic close
--    LANDED_COST_ACCRUAL                    CUT_OVER     LIABILITY / CREDIT                        GENERAL      _r4b_post_import_vat, _r4b_cost_line_checks
--    CUSTOMS_AUTHORITY_PAYABLE              CUT_OVER     LIABILITY / CREDIT                        GENERAL      _r4b_post_import_vat, release_from_bonded_warehouse
--    ASSET_DISPOSAL_CLEARING                CUT_OVER     ASSET / DEBIT or LIABILITY / CREDIT       GENERAL      dispose_fixed_asset
--    ASSETS_UNDER_CONSTRUCTION              CUT_OVER     ASSET / DEBIT                             GENERAL      tg_r4c_fixed_asset_source
--    PAYROLL_WAGES_PAYABLE, SOCIAL_SECURITY_PAYABLE, PAYROLL_TAX_102_PAYABLE, PAYROLL_PENSION_PAYABLE,
--    PAYROLL_SEVERANCE_PAYABLE, PAYROLL_STUDY_FUND_PAYABLE
--                                           CUT_OVER     LIABILITY / CREDIT                        GENERAL      tg_r4d_03_payroll_line_routing, pay_payroll_wages
--    PAYROLL_WAGES_EXPENSE, PAYROLL_EMPLOYER_NI_EXPENSE, PAYROLL_PENSION_EXPENSE, PAYROLL_SEVERANCE_EXPENSE,
--    PAYROLL_STUDY_FUND_EXPENSE             CUT_OVER     COGS or EXPENSE / DEBIT                   GENERAL      tg_r4d_03_payroll_line_routing (LIKE PAYROLL\_%\_EXPENSE)
--    PAYROLL_OTHER_DEDUCTIONS_CLEARING      CUT_OVER     ASSET / DEBIT or LIABILITY / CREDIT       GENERAL      tg_r4d_02_payroll_validate
--
--    Roles of the CHECK constraint that no function reads as a role (no writer): AR_CONTROL and AP_CONTROL (only
--    ledger.set_gl_posting_rule names them, to refuse them), RECON_ADJ (the literal in bulk_writeoff_small_balances is an
--    entry mode), CASH_OVER_SHORT, CUSTOMER_INTEREST_INCOME, FX_BROKER_CLEARING, PURCHASE_TAX_PAYABLE, SUPPLIER_ADVANCES,
--    SUPPLIER_DISCOUNT_INCOME.
-- 2. ledger.assign_account_system_role: same signature, owner, SECURITY DEFINER, volatility, search_path, grants, guard,
--    TENANT_CONTEXT_MISMATCH, seal refusal, taken check, audit event and refusal order as 0791. It now assigns every
--    CUT_OVER role of ledger._system_role_rules() with the class rule of the table. The three HISTORY_VAT roles stay with
--    ledger.assign_history_vat_role (unchanged; the history loader calls it): the cut-over writer still refuses them
--    (SYSTEM_ROLE_NOT_ASSIGNABLE).
-- 3. ledger._seal_required_roles(tenant) (new, STABLE, not executable by a client role): every role a posting of a pack
--    enabled at the seal reads, as (role, needed_by):
--      PACK_INVENTORY_COMMERCE PERPETUAL: INVENTORY_NON_BONDED, COGS_DEFAULT, GRNI_CLEARING (0791), INVENTORY_SHRINKAGE_ADJ
--        (810, 840 stock count, and 820 when INVENTORY_SCRAP_EXPENSE is absent: _r4a_on_finalized reads
--        INVENTORY_SCRAP_EXPENSE with the fallback INVENTORY_SHRINKAGE_ADJ), INVENTORY_NRV_WRITEDOWN
--        (post_inventory_nrv_writedown), FX_DIFF (a 700 linked to a 600 with a rate difference, _r4a_grni_clear_700);
--        INVENTORY_BONDED with an active BONDED warehouse (0791).
--      PACK_INVENTORY_COMMERCE PERIODIC: INVENTORY_NON_BONDED, GRNI_CLEARING, INVENTORY_CHANGE_PERIODIC
--        (post_periodic_closing_inventory), INVENTORY_SHRINKAGE_ADJ and COGS_DEFAULT (ledger.post_stock_count reads both,
--        and the inventory account of the pool, in every GL mode: a count with a valued variance, a count-in that trues up
--        a shortfall); INVENTORY_BONDED with an active BONDED warehouse (the count of a bonded warehouse).
--      PACK_IMPORT_LANDED_COST: CUSTOMS_AUTHORITY_PAYABLE, LANDED_COST_ACCRUAL, VAT_INPUT_IMPORT_OTHER,
--        VAT_INPUT_IMPORT_EQUIPMENT (_r4b_post_import_vat), PURCHASE_PRICE_VARIANCE, INVENTORY_NON_BONDED, COGS_DEFAULT,
--        INVENTORY_SHRINKAGE_ADJ (_r4b_emit_landed_cost_adjustments); INVENTORY_BONDED with an active BONDED warehouse
--        (release_from_bonded_warehouse).
--      PACK_FIXED_ASSETS: ASSET_DISPOSAL_CLEARING (dispose_fixed_asset).
--      PACK_FINANCE_OPS: PAYROLL_WAGES_PAYABLE, SOCIAL_SECURITY_PAYABLE, PAYROLL_TAX_102_PAYABLE, PAYROLL_PENSION_PAYABLE,
--        PAYROLL_SEVERANCE_PAYABLE, PAYROLL_STUDY_FUND_PAYABLE (tg_r4d_03_payroll_line_routing, pay_payroll_wages),
--        FX_DIFF (post_loan_installment of a foreign-currency loan).
--    Not required (an alternative account exists): INVENTORY_SCRAP_EXPENSE (falls back to INVENTORY_SHRINKAGE_ADJ),
--    ASSETS_UNDER_CONSTRUCTION (or the category asset-cost account), PAYROLL_*_EXPENSE (or an account with no role),
--    PAYROLL_OTHER_DEDUCTIONS_CLEARING (or a pack-ownable account).
-- 4. ledger.seal_migration: same signature, owner, definer, grants, guard, TENANT_CONTEXT_MISMATCH and audit event as
--    0791. Before it seals, every role of ledger._seal_required_roles must be held by an active account; else
--    MIGRATION_SEAL_ROLE_MISSING (P0001, a 422) naming the role and the pack. A tenant without packs seals as before; a
--    sealed tenant answers as before (no check). The auto-seal of the first LIVE posting (_post_entry_internal) does not
--    run this check (not changed here).
-- 5. Known gaps (owner question OQ-46; no path adds a role after the seal): a pack enabled after the seal; a BONDED
--    warehouse created after the seal (INVENTORY_BONDED); and the core roles no pack owns (VAT_CLEARING, VAT_ROUNDING,
--    VAT_INPUT_IMPORT_EQUIPMENT on a 700 without the import pack, CUSTOMER_DISCOUNT_EXPENSE, WHT_GROSS_UP_EXPENSE,
--    WITHHOLDING_RECEIVABLE, INCOME_TAX_ADVANCES / _PAYABLE, CASH_IN_TRANSIT, BANK_FEE_EXPENSE, MASAV_CLEARING,
--    MASAV_DEBIT_CLEARING, POSTDATED_CHECKS_PAYABLE, FX_DIFF without a pack, RETAINED_EARNINGS, WHT_PAYABLE and the VAT
--    roles): assign them before the seal.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- 1. the rule table
CREATE FUNCTION ledger._system_role_rules()
 RETURNS TABLE (system_role text, writer text, account_class text, normal_side text, subledger_kinds text[])
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'pg_catalog'
AS $function$
  SELECT r.role, r.writer, r.cls, r.side, r.subs
    FROM (VALUES
      ('RETAINED_EARNINGS',                 'CUT_OVER',    'EQUITY',    'CREDIT', ARRAY['GENERAL']),
      ('VAT_OUTPUT',                        'HISTORY_VAT', 'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('VAT_OUTPUT',                        'HISTORY_VAT', 'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('VAT_INPUT_OTHER',                   'HISTORY_VAT', 'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('VAT_INPUT_OTHER',                   'HISTORY_VAT', 'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('VAT_INPUT_IMPORT_OTHER',            'HISTORY_VAT', 'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('VAT_INPUT_IMPORT_OTHER',            'HISTORY_VAT', 'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('VAT_INPUT_EQUIPMENT',               'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('VAT_INPUT_EQUIPMENT',               'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('VAT_INPUT_IMPORT_EQUIPMENT',        'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('VAT_INPUT_IMPORT_EQUIPMENT',        'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('VAT_CLEARING',                      'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('VAT_CLEARING',                      'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('VAT_ROUNDING',                      'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('VAT_ROUNDING',                      'CUT_OVER',    'REVENUE',   'CREDIT', ARRAY['GENERAL']),
      ('FX_DIFF',                           'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('FX_DIFF',                           'CUT_OVER',    'REVENUE',   'CREDIT', ARRAY['GENERAL']),
      ('CUSTOMER_DISCOUNT_EXPENSE',         'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('CUSTOMER_DISCOUNT_EXPENSE',         'CUT_OVER',    'REVENUE',   'DEBIT',  ARRAY['GENERAL']),
      ('CUSTOMER_DISCOUNT_EXPENSE',         'CUT_OVER',    'REVENUE',   'CREDIT', ARRAY['GENERAL']),
      ('WHT_PAYABLE',                       'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('WHT_GROSS_UP_EXPENSE',              'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('WITHHOLDING_RECEIVABLE',            'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('INCOME_TAX_ADVANCES',               'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('INCOME_TAX_ADVANCES_PAYABLE',       'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('CASH_IN_TRANSIT',                   'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('BANK_FEE_EXPENSE',                  'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('MASAV_CLEARING',                    'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('MASAV_CLEARING',                    'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('MASAV_DEBIT_CLEARING',              'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('MASAV_DEBIT_CLEARING',              'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('POSTDATED_CHECKS_PAYABLE',          'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('BANK_MAIN',                         'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['BANK', 'GENERAL']),
      ('BANK_FOREIGN',                      'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['BANK', 'GENERAL']),
      ('BANK_USD',                          'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['BANK', 'GENERAL']),
      ('BANK_EUR',                          'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['BANK', 'GENERAL']),
      ('INVENTORY_NON_BONDED',              'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('INVENTORY_BONDED',                  'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('COGS_DEFAULT',                      'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('COGS_DEFAULT',                      'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('INVENTORY_SHRINKAGE_ADJ',           'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('INVENTORY_SHRINKAGE_ADJ',           'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('INVENTORY_SCRAP_EXPENSE',           'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('INVENTORY_SCRAP_EXPENSE',           'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('INVENTORY_NRV_WRITEDOWN',           'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('INVENTORY_NRV_WRITEDOWN',           'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('INVENTORY_CHANGE_PERIODIC',         'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('INVENTORY_CHANGE_PERIODIC',         'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('PURCHASE_PRICE_VARIANCE',           'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('PURCHASE_PRICE_VARIANCE',           'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('GRNI_CLEARING',                     'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('LANDED_COST_ACCRUAL',               'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('CUSTOMS_AUTHORITY_PAYABLE',         'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('ASSET_DISPOSAL_CLEARING',           'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('ASSET_DISPOSAL_CLEARING',           'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('ASSETS_UNDER_CONSTRUCTION',         'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_WAGES_PAYABLE',             'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('SOCIAL_SECURITY_PAYABLE',           'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('PAYROLL_TAX_102_PAYABLE',           'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('PAYROLL_PENSION_PAYABLE',           'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('PAYROLL_SEVERANCE_PAYABLE',         'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('PAYROLL_STUDY_FUND_PAYABLE',        'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL']),
      ('PAYROLL_WAGES_EXPENSE',             'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_WAGES_EXPENSE',             'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_EMPLOYER_NI_EXPENSE',       'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_EMPLOYER_NI_EXPENSE',       'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_PENSION_EXPENSE',           'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_PENSION_EXPENSE',           'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_SEVERANCE_EXPENSE',         'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_SEVERANCE_EXPENSE',         'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_STUDY_FUND_EXPENSE',        'CUT_OVER',    'COGS',      'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_STUDY_FUND_EXPENSE',        'CUT_OVER',    'EXPENSE',   'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_OTHER_DEDUCTIONS_CLEARING', 'CUT_OVER',    'ASSET',     'DEBIT',  ARRAY['GENERAL']),
      ('PAYROLL_OTHER_DEDUCTIONS_CLEARING', 'CUT_OVER',    'LIABILITY', 'CREDIT', ARRAY['GENERAL'])
    ) AS r(role, writer, cls, side, subs)
$function$;
ALTER FUNCTION ledger._system_role_rules() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._system_role_rules() FROM PUBLIC;

-- ---------------------------------------------------------------------------- 2. the cut-over role writer
CREATE OR REPLACE FUNCTION ledger.assign_account_system_role(p_tenant_id uuid, p_account_id uuid, p_system_role text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant uuid := ledger.current_tenant_id();
  v_actor      uuid;
  v_sealed     timestamptz;
  a            ledger.gl_accounts;
  v_holder     text;
  v_pair       ledger.gl_accounts;
  v_pair_role  text;
  v_needs      text;
BEGIN
  PERFORM ledger.l6_guard_irreversible('ASSIGN_ACCOUNT_SYSTEM_ROLE', 'ledger.migration_import');   -- 0442/0521/0532/0791/0871: IRREVERSIBLE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: assign_account_system_role forbidden after %', v_sealed USING ERRCODE = '42501';
  END IF;
  -- 0871 (BH-103): every CUT_OVER role of ledger._system_role_rules() (every role a kernel function reads, but the three
  -- VAT roles of a history load, which ledger.assign_history_vat_role assigns)
  IF p_system_role IS NULL OR NOT EXISTS (SELECT 1 FROM ledger._system_role_rules() r
                                           WHERE r.system_role = p_system_role AND r.writer = 'CUT_OVER') THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_NOT_ASSIGNABLE: % (a cut-over assigns only the CUT_OVER roles of ledger._system_role_rules(): %; VAT_OUTPUT, VAT_INPUT_OTHER and VAT_INPUT_IMPORT_OTHER come from ledger.assign_history_vat_role)',
      p_system_role, (SELECT string_agg(DISTINCT r.system_role, ', ') FROM ledger._system_role_rules() r WHERE r.writer = 'CUT_OVER')
      USING ERRCODE = '22023';
  END IF;
  SELECT * INTO a FROM ledger.gl_accounts x WHERE x.tenant_id = p_tenant_id AND x.id = p_account_id FOR UPDATE;
  IF a.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: gl account %', p_account_id USING ERRCODE = 'P0002';
  END IF;
  IF a.system_role IS NOT NULL THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_ALREADY_SET: account % holds %', a.account_no, a.system_role USING ERRCODE = '23505';
  END IF;
  IF NOT a.is_active THEN
    RAISE EXCEPTION 'ACCOUNT_INACTIVE: account % is inactive', a.account_no USING ERRCODE = '22023';
  END IF;
  -- an equipment VAT account takes the class and side of its non-equipment pair when the tenant holds it (0532 rule)
  v_pair_role := CASE p_system_role WHEN 'VAT_INPUT_EQUIPMENT' THEN 'VAT_INPUT_OTHER'
                                    WHEN 'VAT_INPUT_IMPORT_EQUIPMENT' THEN 'VAT_INPUT_IMPORT_OTHER' END;
  IF v_pair_role IS NOT NULL THEN
    SELECT * INTO v_pair FROM ledger.gl_accounts x WHERE x.tenant_id = p_tenant_id AND x.system_role = v_pair_role ORDER BY x.id LIMIT 1;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger._system_role_rules() r
                  WHERE r.system_role = p_system_role AND r.writer = 'CUT_OVER'
                    AND r.account_class = a.account_class AND r.normal_side = a.normal_side AND a.subledger_kind = ANY (r.subledger_kinds))
     OR (v_pair.id IS NOT NULL AND (a.account_class, a.normal_side) <> (v_pair.account_class, v_pair.normal_side)) THEN
    SELECT string_agg(r.account_class || '/' || r.normal_side || '/' || array_to_string(r.subledger_kinds, '|'), ' or ' ORDER BY r.account_class, r.normal_side)
      INTO v_needs FROM ledger._system_role_rules() r WHERE r.system_role = p_system_role AND r.writer = 'CUT_OVER';
    IF v_pair.id IS NOT NULL THEN
      v_needs := v_pair.account_class || '/' || v_pair.normal_side || '/GENERAL (as ' || v_pair_role || ')';
    END IF;
    RAISE EXCEPTION 'SYSTEM_ROLE_CLASS_MISMATCH: % needs %, account % is %/%/%', p_system_role, v_needs,
      a.account_no, a.account_class, a.normal_side, a.subledger_kind USING ERRCODE = '22023';
  END IF;
  SELECT x.account_no INTO v_holder FROM ledger.gl_accounts x
   WHERE x.tenant_id = p_tenant_id AND x.system_role = p_system_role AND x.id <> p_account_id;
  IF v_holder IS NOT NULL THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_TAKEN: % is already held by account %', p_system_role, v_holder USING ERRCODE = '23505';
  END IF;
  UPDATE ledger.gl_accounts SET system_role = p_system_role WHERE tenant_id = p_tenant_id AND id = p_account_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'GL_ACCOUNT_SYSTEM_ROLE_ASSIGNED', 'gl_accounts', p_account_id, v_actor, NULL, NULL,
    jsonb_build_object('account_no', a.account_no, 'system_role', p_system_role));
  RETURN p_account_id;
END;
$function$;
ALTER FUNCTION ledger.assign_account_system_role(uuid, uuid, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.assign_account_system_role(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.assign_account_system_role(uuid, uuid, text) TO il_erp_tier3_post;

-- ---------------------------------------------------------------------------- 3. the roles the seal requires
CREATE FUNCTION ledger._seal_required_roles(p_tenant_id uuid)
 RETURNS TABLE (system_role text, needed_by text)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
  WITH packs AS (
    SELECT p.pack_code, p.inventory_gl_mode
      FROM ledger.tenant_enabled_packs p
     WHERE p.tenant_id = p_tenant_id AND p.disabled_at IS NULL
  ), bonded AS (
    SELECT EXISTS (SELECT 1 FROM ledger.warehouses w
                    WHERE w.tenant_id = p_tenant_id AND w.valuation_pool = 'BONDED' AND w.is_active) AS has
  ), req (ord, pack_code, mode, role, bonded_only) AS (VALUES
    (1,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_NON_BONDED',       false),
    (2,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'COGS_DEFAULT',               false),
    (3,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'GRNI_CLEARING',              false),
    (4,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_SHRINKAGE_ADJ',    false),
    (5,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_NRV_WRITEDOWN',    false),
    (6,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'FX_DIFF',                    false),
    (7,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_BONDED',           true),
    (11, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'INVENTORY_NON_BONDED',       false),
    (12, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'GRNI_CLEARING',              false),
    (13, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'INVENTORY_CHANGE_PERIODIC',  false),
    (14, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'INVENTORY_SHRINKAGE_ADJ',    false),
    (15, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'COGS_DEFAULT',               false),
    (16, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'INVENTORY_BONDED',           true),
    (21, 'PACK_IMPORT_LANDED_COST', NULL,        'CUSTOMS_AUTHORITY_PAYABLE',  false),
    (22, 'PACK_IMPORT_LANDED_COST', NULL,        'LANDED_COST_ACCRUAL',        false),
    (23, 'PACK_IMPORT_LANDED_COST', NULL,        'VAT_INPUT_IMPORT_OTHER',     false),
    (24, 'PACK_IMPORT_LANDED_COST', NULL,        'VAT_INPUT_IMPORT_EQUIPMENT', false),
    (25, 'PACK_IMPORT_LANDED_COST', NULL,        'PURCHASE_PRICE_VARIANCE',    false),
    (26, 'PACK_IMPORT_LANDED_COST', NULL,        'INVENTORY_NON_BONDED',       false),
    (27, 'PACK_IMPORT_LANDED_COST', NULL,        'COGS_DEFAULT',               false),
    (28, 'PACK_IMPORT_LANDED_COST', NULL,        'INVENTORY_SHRINKAGE_ADJ',    false),
    (29, 'PACK_IMPORT_LANDED_COST', NULL,        'INVENTORY_BONDED',           true),
    (31, 'PACK_FIXED_ASSETS',       NULL,        'ASSET_DISPOSAL_CLEARING',    false),
    (41, 'PACK_FINANCE_OPS',        NULL,        'PAYROLL_WAGES_PAYABLE',      false),
    (42, 'PACK_FINANCE_OPS',        NULL,        'SOCIAL_SECURITY_PAYABLE',    false),
    (43, 'PACK_FINANCE_OPS',        NULL,        'PAYROLL_TAX_102_PAYABLE',    false),
    (44, 'PACK_FINANCE_OPS',        NULL,        'PAYROLL_PENSION_PAYABLE',    false),
    (45, 'PACK_FINANCE_OPS',        NULL,        'PAYROLL_SEVERANCE_PAYABLE',  false),
    (46, 'PACK_FINANCE_OPS',        NULL,        'PAYROLL_STUDY_FUND_PAYABLE', false),
    (47, 'PACK_FINANCE_OPS',        NULL,        'FX_DIFF',                    false)
  )
  SELECT q.role, q.pack_code || COALESCE(' ' || q.mode, '')
    FROM req q
    JOIN packs p ON p.pack_code = q.pack_code AND (q.mode IS NULL OR p.inventory_gl_mode = q.mode)
   CROSS JOIN bonded b
   WHERE NOT q.bonded_only OR b.has
   ORDER BY q.ord
$function$;
ALTER FUNCTION ledger._seal_required_roles(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._seal_required_roles(uuid) FROM PUBLIC;

-- ---------------------------------------------------------------------------- 4. the seal checks every required role
CREATE OR REPLACE FUNCTION ledger.seal_migration(p_tenant_id uuid, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS timestamp with time zone
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_sealed_at  TIMESTAMPTZ;
  r            RECORD;
BEGIN
  PERFORM ledger.l6_guard_irreversible('SEAL_MIGRATION', 'ledger.migration_seal');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT migration_sealed_at INTO v_sealed_at
    FROM ledger.tenants
   WHERE id = p_tenant_id
   FOR UPDATE;

  IF v_sealed_at IS NULL THEN
    -- 0791 (BH-81) / 0871 (BH-102): after the seal no system role can be assigned (assign_account_system_role refuses),
    -- so every role a posting of an enabled pack reads must be held by an active account now
    FOR r IN SELECT s.system_role, s.needed_by FROM ledger._seal_required_roles(p_tenant_id) s LOOP
      IF NOT EXISTS (SELECT 1 FROM ledger.gl_accounts g
                      WHERE g.tenant_id = p_tenant_id AND g.system_role = r.system_role AND g.is_active) THEN
        RAISE EXCEPTION 'MIGRATION_SEAL_ROLE_MISSING: % needs an active account with system role %; assign it with ledger.assign_account_system_role (or ledger.assign_history_vat_role for a history VAT role) before the seal',
          r.needed_by, r.system_role USING ERRCODE = 'P0001';
      END IF;
    END LOOP;

    v_sealed_at := now();
    UPDATE ledger.tenants
       SET migration_sealed_at = v_sealed_at
     WHERE id = p_tenant_id;

    PERFORM ledger.append_audit_event(
      p_tenant_id,
      'MIGRATION_SEALED',
      'tenants',
      p_tenant_id,
      p_actor_user_id,
      NULL,
      p_api_key_id,
      jsonb_build_object('sealed_at', v_sealed_at)
    );
  END IF;

  RETURN v_sealed_at;
END;
$function$;
ALTER FUNCTION ledger.seal_migration(uuid, uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.seal_migration(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.seal_migration(uuid, uuid, uuid) TO il_erp_tier3_post;
