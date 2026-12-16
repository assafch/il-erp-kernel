-- ============================================================================
-- 0443 — Cut-over 2: keep a legacy customer tax number that fails the Israeli check digit, as unverified.
--
-- A legacy system can hold a customer VAT / company number with a typo. customers.vat_id accepts only a number that
-- passes ledger.is_valid_il_id, and B2B_DEALER needs vat_id, so such a customer could not load at all.
--
-- customers.legacy_tax_no_unverified (varchar 20, NULL): the number as the legacy system held it.
--   - Set only when vat_id is NULL (CHECK): the customer loads without a verified id (B2C_PRIVATE), and the kernel
--     never reads this column for SHAAM allocation numbers, PCN874, Form 856, the 1.31 file or any report.
--   - The owner fixes the number in the legacy system or in the kernel: a valid vat_id is set and this column is
--     cleared in the same UPDATE (the CHECK refuses both together).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

ALTER TABLE ledger.customers ADD COLUMN legacy_tax_no_unverified varchar(20);
ALTER TABLE ledger.customers ADD CONSTRAINT customers_legacy_tax_no_unverified_check CHECK (
  legacy_tax_no_unverified IS NULL
  OR (vat_id IS NULL AND btrim(legacy_tax_no_unverified) <> '' AND NOT ledger.is_valid_il_id(legacy_tax_no_unverified::text))
);
COMMENT ON COLUMN ledger.customers.legacy_tax_no_unverified IS
  'Legacy tax number that fails the Israeli check digit. Unverified: never used for SHAAM, PCN874, Form 856 or the 1.31 file. Fix = set a valid vat_id and clear this.';
