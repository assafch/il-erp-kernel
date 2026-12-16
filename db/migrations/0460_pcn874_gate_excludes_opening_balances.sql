-- ============================================================================
-- 0460 — PCN874 GL gate: an opening-balance entry is not a VAT transaction.
--
-- v_pcn874_workpaper (0131) compares the VAT facts of a period with the movement on the GL VAT accounts in the same
-- fiscal period. An OPENING_BALANCE entry carries the VAT account balances of the previous year into the OPENING period.
-- It has no VAT facts, so the gate showed PCN874_GL_MISMATCH for the OPENING period of every migrated tenant.
-- This migration excludes OPENING_BALANCE entries from the GL side of the gate. Everything else stays the same.
-- It starts from pg_get_viewdef on the migrated view and replaces only the GL filter. CREATE OR REPLACE VIEW keeps the
-- owner, the grants and security_invoker.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

DO $$
DECLARE
  v_def text := pg_get_viewdef('ledger.v_pcn874_workpaper'::regclass);
  v_old text := 'WHERE ((je.status = ''POSTED''::text) AND ((ga.system_role = ''VAT_OUTPUT''::text) OR (ga.system_role ~~ ''VAT\_INPUT\_%''::text)))';
  v_new text := 'WHERE ((je.status = ''POSTED''::text) AND (je.entry_mode IS DISTINCT FROM ''OPENING_BALANCE''::text) AND ((ga.system_role = ''VAT_OUTPUT''::text) OR (ga.system_role ~~ ''VAT\_INPUT\_%''::text)))';
BEGIN
  IF position(v_old IN v_def) = 0 THEN
    RAISE EXCEPTION '0460: v_pcn874_workpaper GL filter not in the expected form';
  END IF;
  EXECUTE 'SET LOCAL ROLE il_erp_owner';
  EXECUTE 'CREATE OR REPLACE VIEW ledger.v_pcn874_workpaper WITH (security_invoker = true) AS ' || replace(v_def, v_old, v_new);
  EXECUTE 'RESET ROLE';
END $$;
