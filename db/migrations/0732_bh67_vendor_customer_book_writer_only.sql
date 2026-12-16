-- ============================================================================
-- 0732 — BH-67: the software-house customer book is written only through ledger.record_vendor_customer_entry.
--
-- Defect. ledger.vendor_customers_ledger (0011; Appendix E (e); compliance rule C-08: gap-free numbering under a locked
-- counter) was not gap-free. il_erp_vendor_admin held UPDATE on ledger.vendor_customers_seq_counter and INSERT on
-- ledger.vendor_customers_ledger (0011 grants). Shown by the tester: SET LOCAL ROLE il_erp_vendor_admin;
-- UPDATE ledger.vendor_customers_seq_counter SET last_seq = last_seq + 5; then record_vendor_customer_entry(...) gave
-- customer_seq 7 after 1 (a gap of 5); a direct INSERT with customer_seq 1000 succeeded. UPDATE and DELETE of book rows
-- were already refused (append-only trigger, no grant).
-- Rules: C-08 (research/04-blueprint/01-compliance-matrix.md); research/05-schema/05-api-mcp-audit-console-spec.md table
-- row 5 (vendor_customers_ledger: gap-free counter, append-only); CLAUDE.md gap-free numbering.
--
-- Fix (the 0550 / 0551 pattern): the SECURITY DEFINER writer ledger.record_vendor_customer_entry (owner il_erp_guard)
-- is the only write path. It takes the counter row lock (UPDATE ... SET last_seq = last_seq + 1) and inserts the row
-- with that number in one transaction. Revoked from il_erp_vendor_admin: UPDATE on the counter, INSERT on the book.
-- Kept: SELECT on both tables for il_erp_vendor_admin; EXECUTE on record_vendor_customer_entry for il_erp_vendor_admin
-- (signature and result unchanged); the il_erp_guard grants; the append-only and no-truncate triggers.
-- tests/bughunt/bh-66-67-73-helpers-vendor-book.test.ts
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

REVOKE UPDATE ON ledger.vendor_customers_seq_counter FROM il_erp_vendor_admin;
REVOKE INSERT ON ledger.vendor_customers_ledger FROM il_erp_vendor_admin;
