-- ============================================================================
-- 0551 — Fiscal years and fiscal periods: the guarded writers are the only write path.
--
-- il_erp_tier3_post still held direct INSERT / UPDATE / DELETE on ledger.fiscal_years and ledger.fiscal_periods
-- (grants from 0003 / 0008). A TIER3 caller could bypass ledger.open_fiscal_year (0550): no guard, no next-year check,
-- no audit event; or change a period status without close_period / reopen_period / lock_vat_period.
--
-- After this migration:
--   - fiscal_years, fiscal_periods: SELECT only for every runtime role.
--     Create: ledger.open_fiscal_year. Status: ledger.close_period, ledger.reopen_period, ledger.lock_vat_period,
--     ledger.close_fiscal_year (all SECURITY DEFINER, il_erp_guard; unchanged).
-- The il_erp_guard grants are unchanged. Admin / owner connections (migrations, test harnesses) are unchanged.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

REVOKE INSERT, UPDATE, DELETE ON ledger.fiscal_years, ledger.fiscal_periods FROM il_erp_tier3_post;
