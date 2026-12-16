-- ============================================================================
-- 0444 — Cut-over 2: a source row the importer skips on purpose, with a reason a human fixes in the legacy system.
--
-- The Priority importer commits only with 0 errors. A party / item row the kernel must not hold as it is (for example
-- a local supplier without a VAT number) blocked the whole cut-over. With the opt-in --allow-skipped-rows the importer
-- leaves such a row out, loads the rest, and reports the row and its fix. Without the option the row stays an ERROR.
--
-- 1. mig_staged_rows.verdict takes SKIPPED (the row is staged with its issues but not loaded).
-- 2. mig_import_runs.skipped_count (>= 0, default 0): how many issues of the run are SKIPPED.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

ALTER TABLE ledger.mig_staged_rows DROP CONSTRAINT mig_staged_rows_verdict_check;
ALTER TABLE ledger.mig_staged_rows ADD CONSTRAINT mig_staged_rows_verdict_check
  CHECK (verdict = ANY (ARRAY['OK'::text, 'WARNING'::text, 'SKIPPED'::text, 'ERROR'::text]));

ALTER TABLE ledger.mig_import_runs ADD COLUMN skipped_count integer NOT NULL DEFAULT 0;
ALTER TABLE ledger.mig_import_runs ADD CONSTRAINT mig_import_runs_skipped_count_check CHECK (skipped_count >= 0);
COMMENT ON COLUMN ledger.mig_import_runs.skipped_count IS
  'Issues of severity SKIPPED: source rows left out on purpose (--allow-skipped-rows), each with a reason to fix in the source.';
-- the importer updates its run row like warning_count (column grant)
GRANT UPDATE (skipped_count) ON ledger.mig_import_runs TO il_erp_tier3_post;
