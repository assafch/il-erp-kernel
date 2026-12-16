-- ============================================================================
-- 0532 — Cut-over: ledger.assign_account_system_role also assigns WHT_PAYABLE and VAT_INPUT_EQUIPMENT.
--
-- The posting engine reads both roles:
--   - WHT_PAYABLE: a 410 disbursement with withholding tax credits the WHT_PAYABLE account and refuses with
--     WHT_PAYABLE_ACCOUNT_MISSING when no active account holds it (0011, REG-12). The payment runs read it too (0021).
--   - VAT_INPUT_EQUIPMENT: input VAT of a fixed-asset (equipment) purchase line goes to this account (0008 / 0011);
--     PCN874 and the VAT workpaper read it for the equipment input total.
-- A history load sets the VAT roles it finds in the data (VAT_OUTPUT, VAT_INPUT_OTHER, VAT_INPUT_IMPORT_OTHER), so a
-- tenant whose history has no equipment purchase and no supplier withholding has neither role.
--
-- Same function, same signature, same guard (IRREVERSIBLE, ledger.migration_import), same refusals as 0521. New:
--   - WHT_PAYABLE          : the account must be LIABILITY / CREDIT / GENERAL;
--   - VAT_INPUT_EQUIPMENT  : the account must be GENERAL and have the class and normal side of the account that holds
--                            VAT_INPUT_OTHER (a legacy chart may keep input VAT as LIABILITY / CREDIT); with no such
--                            account: ASSET / DEBIT or LIABILITY / CREDIT.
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
  v_vat_in     ledger.gl_accounts;
BEGIN
  PERFORM ledger.l6_guard_irreversible('ASSIGN_ACCOUNT_SYSTEM_ROLE', 'ledger.migration_import');   -- 0442/0521/0532: IRREVERSIBLE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: assign_account_system_role forbidden after %', v_sealed USING ERRCODE = '42501';
  END IF;
  IF p_system_role IS NULL OR p_system_role NOT IN ('INVENTORY_NON_BONDED', 'RETAINED_EARNINGS', 'GRNI_CLEARING', 'INVENTORY_CHANGE_PERIODIC',
                                                   'WHT_PAYABLE', 'VAT_INPUT_EQUIPMENT') THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_NOT_ASSIGNABLE: % (a cut-over assigns only INVENTORY_NON_BONDED, RETAINED_EARNINGS, GRNI_CLEARING, INVENTORY_CHANGE_PERIODIC, WHT_PAYABLE or VAT_INPUT_EQUIPMENT)', p_system_role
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
  SELECT * INTO v_vat_in FROM ledger.gl_accounts x WHERE x.tenant_id = p_tenant_id AND x.system_role = 'VAT_INPUT_OTHER' ORDER BY x.id LIMIT 1;
  IF (p_system_role = 'INVENTORY_NON_BONDED' AND (a.account_class, a.normal_side) <> ('ASSET', 'DEBIT'))
     OR (p_system_role = 'RETAINED_EARNINGS' AND (a.account_class, a.normal_side) <> ('EQUITY', 'CREDIT'))
     OR (p_system_role = 'GRNI_CLEARING' AND (a.account_class, a.normal_side) <> ('LIABILITY', 'CREDIT'))
     OR (p_system_role = 'INVENTORY_CHANGE_PERIODIC' AND (a.account_class NOT IN ('COGS', 'EXPENSE') OR a.normal_side <> 'DEBIT'))
     OR (p_system_role = 'WHT_PAYABLE' AND (a.account_class, a.normal_side) <> ('LIABILITY', 'CREDIT'))
     OR (p_system_role = 'VAT_INPUT_EQUIPMENT' AND v_vat_in.id IS NOT NULL
         AND (a.account_class, a.normal_side) <> (v_vat_in.account_class, v_vat_in.normal_side))
     OR (p_system_role = 'VAT_INPUT_EQUIPMENT' AND v_vat_in.id IS NULL
         AND (a.account_class, a.normal_side) NOT IN (('ASSET', 'DEBIT'), ('LIABILITY', 'CREDIT')))
     OR a.subledger_kind <> 'GENERAL' THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_CLASS_MISMATCH: % needs %, account % is %/%/%', p_system_role,
      CASE p_system_role WHEN 'INVENTORY_NON_BONDED' THEN 'ASSET/DEBIT/GENERAL' WHEN 'RETAINED_EARNINGS' THEN 'EQUITY/CREDIT/GENERAL'
                         WHEN 'GRNI_CLEARING' THEN 'LIABILITY/CREDIT/GENERAL' WHEN 'WHT_PAYABLE' THEN 'LIABILITY/CREDIT/GENERAL'
                         WHEN 'VAT_INPUT_EQUIPMENT' THEN COALESCE(v_vat_in.account_class || '/' || v_vat_in.normal_side, 'ASSET/DEBIT or LIABILITY/CREDIT') || '/GENERAL (as VAT_INPUT_OTHER)'
                         ELSE 'COGS or EXPENSE/DEBIT/GENERAL' END,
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
