-- ============================================================================
-- il-erp-kernel | Legacy ERP -> kernel cut-over staging RLS & grants
-- Migration 0141: ENABLE + FORCE RLS (same p_tenant_iso policy as Rings 1-4),
--                 BEFORE TRUNCATE blocks, least-privilege grants.
--   * tier 3 writes runs + staged rows + key map under its own tenant context;
--   * mig_key_map and mig_staged_rows are insert-only for tier 3 (no UPDATE/DELETE),
--     so a mapping, once made, cannot be re-pointed by the importer;
--   * mig_import_runs: tier 3 may update only the verdict columns.
-- No new functions (nothing new to expose to PUBLIC).
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY['mig_import_runs','mig_staged_rows','mig_key_map'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE  ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format(
      'CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
         USING      (tenant_id = ledger.current_tenant_id())
         WITH CHECK (tenant_id = ledger.current_tenant_id());',
      v_tbl
    );
    EXECUTE format(
      'CREATE TRIGGER trg_%I_no_truncate BEFORE TRUNCATE ON ledger.%I
         FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();',
      v_tbl, v_tbl
    );
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%I_no_truncate;', v_tbl, v_tbl);

    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC;', v_tbl);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.%I TO il_erp_guard;', v_tbl);
    EXECUTE format('GRANT SELECT ON ledger.%I TO il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier3_post;', v_tbl);
    EXECUTE format('GRANT INSERT ON ledger.%I TO il_erp_tier3_post;', v_tbl);
  END LOOP;
END
$$;

GRANT UPDATE (status, error_count, warning_count, report, failure_message, finished_at)
  ON ledger.mig_import_runs TO il_erp_tier3_post;

RESET ROLE;
