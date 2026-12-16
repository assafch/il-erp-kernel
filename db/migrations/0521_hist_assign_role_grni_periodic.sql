-- ============================================================================
-- 0521 — Cut-over: ledger.assign_account_system_role also assigns GRNI_CLEARING and INVENTORY_CHANGE_PERIODIC.
--
-- A PERIODIC tenant closes the fiscal year with ledger.post_periodic_inventory_close. It reads two roles:
-- INVENTORY_CHANGE_PERIODIC (the counter account of the inventory change) and GRNI_CLEARING (the year-end accrual of
-- goods received and not invoiced). A history load creates the legacy accounts without these roles, so the close stops
-- with INV_GL_ROLE_UNMAPPED. The cut-over may now give these roles to existing legacy accounts.
--
-- Same function, same signature, same guard (IRREVERSIBLE, ledger.migration_import), same refusals as 0442. New:
--   - GRNI_CLEARING              : the account must be LIABILITY / CREDIT / GENERAL;
--   - INVENTORY_CHANGE_PERIODIC  : the account must be COGS or EXPENSE / DEBIT / GENERAL.
-- It is still refused after the seal: assign the roles before ledger.seal_migration.
-- Owner and grants are unchanged (CREATE OR REPLACE keeps them); they are set again below.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.assign_account_system_role(p_tenant_id uuid, p_account_id uuid, p_system_role text)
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
  PERFORM ledger.l6_guard_irreversible('ASSIGN_ACCOUNT_SYSTEM_ROLE', 'ledger.migration_import');   -- 0442/0521: IRREVERSIBLE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: assign_account_system_role forbidden after %', v_sealed USING ERRCODE = '42501';
  END IF;
  IF p_system_role IS NULL OR p_system_role NOT IN ('INVENTORY_NON_BONDED', 'RETAINED_EARNINGS', 'GRNI_CLEARING', 'INVENTORY_CHANGE_PERIODIC') THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_NOT_ASSIGNABLE: % (a cut-over assigns only INVENTORY_NON_BONDED, RETAINED_EARNINGS, GRNI_CLEARING or INVENTORY_CHANGE_PERIODIC)', p_system_role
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
     OR (p_system_role = 'GRNI_CLEARING' AND (a.account_class, a.normal_side) <> ('LIABILITY', 'CREDIT'))
     OR (p_system_role = 'INVENTORY_CHANGE_PERIODIC' AND (a.account_class NOT IN ('COGS', 'EXPENSE') OR a.normal_side <> 'DEBIT'))
     OR a.subledger_kind <> 'GENERAL' THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_CLASS_MISMATCH: % needs %, account % is %/%/%', p_system_role,
      CASE p_system_role WHEN 'INVENTORY_NON_BONDED' THEN 'ASSET/DEBIT/GENERAL' WHEN 'RETAINED_EARNINGS' THEN 'EQUITY/CREDIT/GENERAL'
                         WHEN 'GRNI_CLEARING' THEN 'LIABILITY/CREDIT/GENERAL' ELSE 'COGS or EXPENSE/DEBIT/GENERAL' END,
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
