-- ============================================================================
-- 0641 — BH-40 + BH-23: every RLS policy in schema ledger calls ledger.current_tenant_id() once per statement.
--
-- 0640 makes current_tenant_id() look up the authenticated context (one indexed lookup per call on the gateway login).
-- A bare call in a policy runs once per row: a round 1 draft of the same fix made the reports about 40 times slower.
-- This migration rewrites every policy expression that calls ledger.current_tenant_id() to the scalar sub-select
-- (SELECT ledger.current_tenant_id()). PostgreSQL plans it as an InitPlan: one call per statement, and the result is a
-- parameter that an index scan on tenant_id can use.
--
-- Generated from pg_policies: ALTER POLICY ... USING (...) / WITH CHECK (...) on each policy whose USING or WITH CHECK
-- text calls the function. Nothing else changes: no DROP, the same command, roles and PERMISSIVE / RESTRICTIVE kind, and
-- the same predicate (the WITH CHECK refusal of a row with another tenant id stays). USING is written only where the
-- policy has one (not on INSERT policies), WITH CHECK only where it has one (not on SELECT / DELETE policies).
-- The search_path is pg_catalog while the expressions are read, so pg_get_expr prints the call schema-qualified
-- (ledger.current_tenant_id()) and the text replace finds every call. The migration fails when a bare call remains.
-- tests/bughunt/bh23-bh40-rls-request-tenant.test.ts (catalog) fails when a later policy calls the function bare.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog;

DO $$
DECLARE
  r        record;
  v_bare   constant text := 'ledger.current_tenant_id()';
  v_once   constant text := '(SELECT ledger.current_tenant_id())';
  v_mark   constant text := '#BH40_ONCE#';
  v_sql    text;
  v_n      integer := 0;
  v_left   integer;
BEGIN
  FOR r IN
    SELECT n.nspname AS sch, c.relname AS tbl, p.polname AS pol,
           pg_get_expr(p.polqual, p.polrelid) AS qual,
           pg_get_expr(p.polwithcheck, p.polrelid) AS wchk
      FROM pg_policy p
      JOIN pg_class c ON c.oid = p.polrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'ledger'
       AND (pg_get_expr(p.polqual, p.polrelid) LIKE '%current_tenant_id()%'
         OR pg_get_expr(p.polwithcheck, p.polrelid) LIKE '%current_tenant_id()%')
     ORDER BY c.relname, p.polname
  LOOP
    v_sql := format('ALTER POLICY %I ON %I.%I', r.pol, r.sch, r.tbl);
    -- an already wrapped call (printed as "( SELECT ledger.current_tenant_id() AS current_tenant_id)") stays as it is
    IF r.qual IS NOT NULL THEN
      v_sql := v_sql || ' USING (' ||
        replace(replace(replace(r.qual, '( SELECT ledger.current_tenant_id() AS current_tenant_id)', v_mark), v_bare, v_once),
                v_mark, v_once) || ')';
    END IF;
    IF r.wchk IS NOT NULL THEN
      v_sql := v_sql || ' WITH CHECK (' ||
        replace(replace(replace(r.wchk, '( SELECT ledger.current_tenant_id() AS current_tenant_id)', v_mark), v_bare, v_once),
                v_mark, v_once) || ')';
    END IF;
    EXECUTE v_sql;
    v_n := v_n + 1;
  END LOOP;

  IF v_n = 0 THEN
    RAISE EXCEPTION 'BH40_POLICY_REWRITE: no policy calls ledger.current_tenant_id(); the catalog text did not match';
  END IF;

  SELECT count(*) INTO v_left
    FROM pg_policy p
    JOIN pg_class c ON c.oid = p.polrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'ledger'
     AND (replace(coalesce(pg_get_expr(p.polqual, p.polrelid), ''), '( SELECT ledger.current_tenant_id() AS current_tenant_id)', '')
            LIKE '%current_tenant_id(%'
       OR replace(coalesce(pg_get_expr(p.polwithcheck, p.polrelid), ''), '( SELECT ledger.current_tenant_id() AS current_tenant_id)', '')
            LIKE '%current_tenant_id(%');
  IF v_left > 0 THEN
    RAISE EXCEPTION 'BH40_POLICY_REWRITE: % policies still call ledger.current_tenant_id() once per row', v_left;
  END IF;
  RAISE NOTICE 'BH40_POLICY_REWRITE: % policies call ledger.current_tenant_id() once per statement', v_n;
END;
$$;

SET search_path = pg_catalog, public, ledger;
