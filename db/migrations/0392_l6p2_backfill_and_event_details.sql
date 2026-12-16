-- ============================================================================
-- 0392 — Layer 6 phase 2 integration: system-role backfill for existing tenants; kill-switch event details.
--
-- 1. System roles get their permission codes only once, at tenant bootstrap (iam_seed_system_role_permissions, 0192).
--    Phase 2 added about 100 codes (0300-0364). A tenant created before those migrations holds none of them, so its
--    users, OWNER included, would be refused on every guarded function. ledger.iam_backfill_system_role_permissions()
--    grants each system role the codes of _iam_system_role_grants() that it does not hold yet, under one change set of
--    the new kind CATALOG_BACKFILL (lane B allows BOOTSTRAP_SEED only once per tenant), granted by the tenant's first
--    active OWNER. CATALOG_BACKFILL: no token, no target role / user / request; on tenant_role_permissions it may only
--    INSERT, only on a system role, and only a code that _iam_system_role_grants() gives that role. It only adds rows;
--    custom roles are never touched. This migration runs it for every tenant; run it again after any later catalog
--    INSERT (admin login only: no grant to any tier role).
-- 2. The security-event cleaner (_sec_clean_details, 0201; + invitation_id/target_role in 0351) dropped the details of
--    TENANT_MODE_DOWNGRADED (0352). The identifier keys from_mode, to_mode, transition_id, offboarding_id and
--    offboarded_user_id are added to its allowlist (values are modes and uuids; free-text and timestamps stay out).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- change_kind CATALOG_BACKFILL (lane B tables and guards)
DO $$
DECLARE
  r record;
  v_def text;
  v_new text;
BEGIN
  FOR r IN SELECT c.conname, pg_get_constraintdef(c.oid) AS def FROM pg_constraint c
            WHERE c.conrelid = 'ledger.iam_change_sets'::regclass AND c.contype = 'c' AND pg_get_constraintdef(c.oid) LIKE '%BOOTSTRAP_SEED%'
  LOOP
    IF r.def LIKE '%CATALOG_BACKFILL%' THEN
      CONTINUE;
    END IF;
    IF r.def LIKE '%approval_token_id IS NULL%' THEN
      CONTINUE;                                   -- "BOOTSTRAP_SEED has no token": unchanged, CATALOG_BACKFILL is covered below
    END IF;
    v_new := replace(replace(r.def,
               '''BOOTSTRAP_SEED''::text]', '''BOOTSTRAP_SEED''::text, ''CATALOG_BACKFILL''::text]'),
               '(change_kind = ''BOOTSTRAP_SEED''::text) OR', '(change_kind = ANY (ARRAY[''BOOTSTRAP_SEED''::text, ''CATALOG_BACKFILL''::text])) OR');
    IF v_new = r.def THEN
      RAISE EXCEPTION '0392: iam_change_sets constraint % not in the expected form: %', r.conname, r.def;
    END IF;
    EXECUTE format('ALTER TABLE ledger.iam_change_sets DROP CONSTRAINT %I', r.conname);
    EXECUTE format('ALTER TABLE ledger.iam_change_sets ADD CONSTRAINT %I %s', r.conname, v_new);
  END LOOP;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conrelid = 'ledger.iam_change_sets'::regclass
                    AND c.conname = 'ck_ics_catalog_backfill_shape') THEN
    ALTER TABLE ledger.iam_change_sets ADD CONSTRAINT ck_ics_catalog_backfill_shape
      CHECK (change_kind <> 'CATALOG_BACKFILL' OR (approval_token_id IS NULL AND target_role_id IS NULL
                                                    AND beneficiary_user_id IS NULL AND change_request_id IS NULL));
  END IF;

  v_def := pg_get_functiondef('ledger.tg_l6b_iam_change_sets_guard()'::regprocedure);
  IF v_def NOT LIKE '%CATALOG_BACKFILL%' THEN
    v_new := replace(v_def, '  IF NEW.change_kind = ''APPROVAL_POLICY_UPDATE'' THEN',
      '  IF NEW.change_kind = ''CATALOG_BACKFILL'' THEN' || chr(10) ||
      '    -- 0392: system-role grants of codes added to the catalog after the tenant''s bootstrap (adds only; see the' || chr(10) ||
      '    -- tenant_role_permissions guard). No token, no target, no user, no request.' || chr(10) ||
      '    IF NEW.target_role_id IS NOT NULL OR NEW.beneficiary_user_id IS NOT NULL OR NEW.change_request_id IS NOT NULL' || chr(10) ||
      '       OR NEW.approval_token_id IS NOT NULL THEN' || chr(10) ||
      '      RAISE EXCEPTION ''IAM_BACKFILL_SHAPE: CATALOG_BACKFILL has no token, target role, user or request'' USING ERRCODE = ''42501'';' || chr(10) ||
      '    END IF;' || chr(10) ||
      '    RETURN NEW;' || chr(10) ||
      '  END IF;' || chr(10) ||
      '  IF NEW.change_kind = ''APPROVAL_POLICY_UPDATE'' THEN');
    IF v_new = v_def THEN
      RAISE EXCEPTION '0392: tg_l6b_iam_change_sets_guard not in the expected form';
    END IF;
    EXECUTE v_new;
  END IF;

  v_def := pg_get_functiondef('ledger.tg_l6b_tenant_role_permissions_guard()'::regprocedure);
  IF v_def NOT LIKE '%CATALOG_BACKFILL%' THEN
    v_new := replace(v_def, '  IF r.is_system_role AND s.change_kind <> ''BOOTSTRAP_SEED'' THEN',
      '  IF s.change_kind = ''CATALOG_BACKFILL'' AND (TG_OP <> ''INSERT'' OR NOT r.is_system_role OR NOT EXISTS (' || chr(10) ||
      '       SELECT 1 FROM ledger._iam_system_role_grants() g WHERE g.role_code = r.role_code AND g.permission_code = NEW.permission_code)) THEN' || chr(10) ||
      '    RAISE EXCEPTION ''IAM_BACKFILL_SCOPE: CATALOG_BACKFILL only adds the system grants of a system role'' USING ERRCODE = ''42501'';' || chr(10) ||
      '  END IF;' || chr(10) ||
      '  IF r.is_system_role AND s.change_kind NOT IN (''BOOTSTRAP_SEED'', ''CATALOG_BACKFILL'') THEN');
    IF v_new = v_def THEN
      RAISE EXCEPTION '0392: tg_l6b_tenant_role_permissions_guard not in the expected form';
    END IF;
    EXECUTE v_new;
  END IF;
END $$;

CREATE FUNCTION ledger.iam_backfill_system_role_permissions(p_tenant_id uuid)
RETURNS integer
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_owner uuid;
  v_cs    uuid;
  v_n     integer;
BEGIN
  IF NOT EXISTS (
       SELECT 1 FROM ledger._iam_system_role_grants() g
         JOIN ledger.tenant_roles r ON r.tenant_id = p_tenant_id AND r.role_code = g.role_code AND r.is_system_role
        WHERE NOT EXISTS (SELECT 1 FROM ledger.tenant_role_permissions p
                           WHERE p.tenant_id = p_tenant_id AND p.tenant_role_id = r.id AND p.permission_code = g.permission_code)) THEN
    RETURN 0;
  END IF;
  SELECT u.id INTO v_owner FROM ledger.users u
   WHERE u.tenant_id = p_tenant_id AND u.role = 'OWNER' AND u.is_active AND u.offboarded_at IS NULL AND NOT u.is_system
   ORDER BY u.created_at, u.id LIMIT 1;
  IF v_owner IS NULL THEN
    RAISE NOTICE '0392: tenant % has no active OWNER; system-role backfill skipped', p_tenant_id;
    RETURN 0;
  END IF;
  v_cs := ledger._iam_open_change_set(p_tenant_id, 'CATALOG_BACKFILL', NULL, NULL, NULL,
    public.digest(convert_to('L6P2_SYSTEM_ROLE_BACKFILL:' || p_tenant_id::text || ':' || clock_timestamp()::text, 'UTF8'), 'sha256'),
    NULL, NULL);
  INSERT INTO ledger.tenant_role_permissions (tenant_id, tenant_role_id, permission_code, change_set_id, granted_by)
  SELECT p_tenant_id, r.id, g.permission_code, v_cs, v_owner
    FROM ledger._iam_system_role_grants() g
    JOIN ledger.tenant_roles r ON r.tenant_id = p_tenant_id AND r.role_code = g.role_code AND r.is_system_role
   WHERE NOT EXISTS (SELECT 1 FROM ledger.tenant_role_permissions p
                      WHERE p.tenant_id = p_tenant_id AND p.tenant_role_id = r.id AND p.permission_code = g.permission_code);
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$$;

ALTER FUNCTION ledger.iam_backfill_system_role_permissions(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.iam_backfill_system_role_permissions(uuid) FROM PUBLIC;
COMMENT ON FUNCTION ledger.iam_backfill_system_role_permissions(uuid) IS
  'L6 phase 2 (0392): grants each system role the _iam_system_role_grants() codes it lacks; adds only. Admin login only.';

DO $$
DECLARE
  t record;
  v_total integer := 0;
BEGIN
  FOR t IN SELECT DISTINCT r.tenant_id FROM ledger.tenant_roles r WHERE r.is_system_role ORDER BY r.tenant_id LOOP
    PERFORM set_config('app.tenant_id', t.tenant_id::text, true);
    v_total := v_total + ledger.iam_backfill_system_role_permissions(t.tenant_id);
  END LOOP;
  RAISE NOTICE '0392: system-role backfill added % grants', v_total;
END $$;

-- ---------------------------------------------------------------- security-event cleaner: kill-switch identifier keys
DO $$
DECLARE
  v_def text := pg_get_functiondef('ledger._sec_clean_details(jsonb)'::regprocedure);
  v_old CONSTANT text := '''invitation_id'',''target_role''];';
BEGIN
  IF v_def LIKE '%''transition_id''%' THEN
    RETURN;
  END IF;
  IF position(v_old IN v_def) = 0 THEN
    RAISE EXCEPTION '0392: _sec_clean_details allowlist not found in the expected form';
  END IF;
  EXECUTE replace(v_def, v_old,
    '''invitation_id'',''target_role'',''from_mode'',''to_mode'',''transition_id'',''offboarding_id'',''offboarded_user_id''];');
END $$;
