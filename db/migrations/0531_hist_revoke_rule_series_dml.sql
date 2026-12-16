-- ============================================================================
-- 0531 — Posting rules and document series: the guarded writers are the only write path.
--
-- il_erp_tier3_post still held direct INSERT / UPDATE / DELETE on ledger.gl_posting_rules and INSERT / DELETE /
-- UPDATE (is_active, is_default) on ledger.document_series (grants from 0007 / 0011). A TIER3 caller could bypass
-- ledger.set_gl_posting_rule (0520) and ledger.create_document_series / ledger.retire_document_series (0530): no
-- guard, no class or overlap check, no audit event.
--
-- After this migration:
--   - gl_posting_rules: SELECT only for every runtime role. Write: ledger.set_gl_posting_rule.
--     No function ends or replaces a rule yet: set_gl_posting_rule never updates, and its overlap check refuses a second
--     rule for the same key. A wrong rule needs a new guarded "end rule" writer (not in this migration).
--   - document_series: SELECT only for every runtime role. Write: ledger.create_document_series,
--     ledger.retire_document_series; the number counter: finalize_document (il_erp_guard, unchanged).
-- The SECURITY DEFINER writers run as il_erp_guard; its grants are unchanged. Admin / owner connections (migrations,
-- test harnesses) are unchanged.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

REVOKE INSERT, UPDATE, DELETE ON ledger.gl_posting_rules FROM il_erp_tier3_post;
REVOKE INSERT, UPDATE, DELETE ON ledger.document_series FROM il_erp_tier3_post;
REVOKE UPDATE (is_active, is_default) ON ledger.document_series FROM il_erp_tier3_post;
