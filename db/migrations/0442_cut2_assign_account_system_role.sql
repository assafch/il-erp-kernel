-- ============================================================================
-- 0442 — Cut-over 2: give an existing GL account a system role during the migration window.
--
-- A history load (scripts/load-history.ts) creates the accounts of the legacy chart without the roles the packs read
-- (INVENTORY_NON_BONDED, RETAINED_EARNINGS). The cut-over importer adopts those accounts, so a role mapped in
-- account-classes.json had no route to the kernel and became ADOPT_CONFLICT.
--
-- ledger.assign_account_system_role(tenant, account, role): IRREVERSIBLE, guard ledger.migration_import (the permission
-- of import_journal_entry). It refuses unless:
--   - the request tenant is p_tenant_id and the migration window is not sealed;
--   - the role is one of the roles a cut-over maps onto a legacy account (INVENTORY_NON_BONDED, RETAINED_EARNINGS);
--   - the account exists, is active, holds no role yet, and its class / side / subledger fit the role
--     (inventory: ASSET / DEBIT / GENERAL; retained earnings: EQUITY / CREDIT / GENERAL);
--   - no other account of the tenant holds the role.
-- It writes the audit event GL_ACCOUNT_SYSTEM_ROLE_ASSIGNED.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.assign_account_system_role(p_tenant_id uuid, p_account_id uuid, p_system_role text)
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
BEGIN
  PERFORM ledger.l6_guard_irreversible('ASSIGN_ACCOUNT_SYSTEM_ROLE', 'ledger.migration_import');   -- 0442: IRREVERSIBLE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: assign_account_system_role forbidden after %', v_sealed USING ERRCODE = '42501';
  END IF;
  IF p_system_role IS NULL OR p_system_role NOT IN ('INVENTORY_NON_BONDED', 'RETAINED_EARNINGS') THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_NOT_ASSIGNABLE: % (a cut-over assigns only INVENTORY_NON_BONDED or RETAINED_EARNINGS)', p_system_role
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
  IF (p_system_role = 'INVENTORY_NON_BONDED' AND (a.account_class, a.normal_side) <> ('ASSET', 'DEBIT'))
     OR (p_system_role = 'RETAINED_EARNINGS' AND (a.account_class, a.normal_side) <> ('EQUITY', 'CREDIT'))
     OR a.subledger_kind <> 'GENERAL' THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_CLASS_MISMATCH: % needs %, account % is %/%/%', p_system_role,
      CASE p_system_role WHEN 'INVENTORY_NON_BONDED' THEN 'ASSET/DEBIT/GENERAL' ELSE 'EQUITY/CREDIT/GENERAL' END,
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
