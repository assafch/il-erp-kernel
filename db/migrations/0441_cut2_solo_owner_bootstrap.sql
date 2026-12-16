-- ============================================================================
-- 0441 — Cut-over 2: an explicit bootstrap-time choice of solo-owner mode.
--
-- A tenant row INSERTed with solo_owner_mode = true already records PROVISIONING -> SOLO_OWNER (INITIAL_PROVISIONING,
-- iam_record_initial_mode). Nothing confirmed that choice or logged it. This migration adds the confirmation:
--
-- ledger.iam_confirm_solo_owner_bootstrap(tenant): platform bootstrap only (no grant to any tenant role; the loader
-- runs it as the admin login inside the bootstrap transaction, after it created the OWNER). It refuses unless:
--   - the tenant is in solo-owner mode and its ONLY mode transition is PROVISIONING -> SOLO_OWNER (INITIAL_PROVISIONING),
--     so a tenant that ever was DUAL never comes back here (the one-way trigger stays as it is);
--   - exactly one active, non-system OWNER exists and no other active approver (OWNER / BOOKKEEPER);
--   - the choice was not confirmed before.
-- It logs a HIGH security event SOLO_OWNER_BOOTSTRAP and an audit event. In solo mode every approval still needs a
-- fresh WebAuthn step-up (mint_approval_token). A second approver later moves the tenant to DUAL
-- (SECOND_APPROVER_ACTIVATED), as before. DUAL stays the default: a tenant row without the flag is DUAL.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.iam_confirm_solo_owner_bootstrap(p_tenant_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  t        ledger.tenants;
  v_modes  int;
  v_first  ledger.tenant_mode_transitions;
  v_owners int;
  v_owner  uuid;
  v_others int;
BEGIN
  SELECT * INTO t FROM ledger.tenants x WHERE x.id = p_tenant_id FOR NO KEY UPDATE;
  IF t.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: tenant %', p_tenant_id USING ERRCODE = 'P0002';
  END IF;
  IF NOT t.solo_owner_mode THEN
    RAISE EXCEPTION 'SOLO_BOOTSTRAP_NOT_SOLO: the tenant was not created in solo-owner mode (DUAL is the default; a DUAL tenant never becomes solo here)'
      USING ERRCODE = '42501';
  END IF;
  SELECT count(*) INTO v_modes FROM ledger.tenant_mode_transitions m WHERE m.tenant_id = p_tenant_id;
  SELECT * INTO v_first FROM ledger.tenant_mode_transitions m WHERE m.tenant_id = p_tenant_id ORDER BY m.created_at, m.id LIMIT 1;
  IF v_modes <> 1 OR v_first.from_mode IS DISTINCT FROM 'PROVISIONING' OR v_first.to_mode IS DISTINCT FROM 'SOLO_OWNER'
     OR v_first.transition_reason IS DISTINCT FROM 'INITIAL_PROVISIONING' THEN
    RAISE EXCEPTION 'SOLO_BOOTSTRAP_NOT_INITIAL: solo-owner mode is confirmed only for a tenant provisioned solo and never changed since'
      USING ERRCODE = '42501';
  END IF;
  SELECT count(*), min(u.id::text)::uuid INTO v_owners, v_owner FROM ledger.users u
   WHERE u.tenant_id = p_tenant_id AND u.role = 'OWNER' AND u.is_active AND NOT u.is_system;
  SELECT count(*) INTO v_others FROM ledger.users u
   WHERE u.tenant_id = p_tenant_id AND u.role = 'BOOKKEEPER' AND u.is_active AND NOT u.is_system;
  IF v_owners <> 1 OR v_others <> 0 THEN
    RAISE EXCEPTION 'SOLO_BOOTSTRAP_APPROVERS: solo-owner mode needs exactly one active OWNER and no other approver (found % OWNER, % BOOKKEEPER)',
      v_owners, v_others USING ERRCODE = '42501';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.audit_events a WHERE a.tenant_id = p_tenant_id AND a.event_type = 'TENANT_SOLO_OWNER_BOOTSTRAP') THEN
    RAISE EXCEPTION 'SOLO_BOOTSTRAP_DONE: solo-owner mode was already confirmed for this tenant' USING ERRCODE = '23505';
  END IF;
  PERFORM ledger._sec_stage('TENANT', p_tenant_id, 'SOLO_OWNER_BOOTSTRAP', 'HIGH',
    jsonb_build_object('owner_user_id', v_owner, 'environment', t.environment,
                       'rule', 'one OWNER approves alone; every approval needs a fresh WebAuthn step-up'),
    NULL, v_owner);
  PERFORM ledger.append_audit_event(p_tenant_id, 'TENANT_SOLO_OWNER_BOOTSTRAP', 'tenants', p_tenant_id, v_owner, NULL, NULL,
    jsonb_build_object('owner_user_id', v_owner, 'mode_transition_id', v_first.id));
  RETURN jsonb_build_object('tenant_id', p_tenant_id, 'mode', 'SOLO_OWNER', 'owner_user_id', v_owner,
                            'security_event', 'SOLO_OWNER_BOOTSTRAP');
END;
$function$;
ALTER FUNCTION ledger.iam_confirm_solo_owner_bootstrap(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.iam_confirm_solo_owner_bootstrap(uuid) FROM PUBLIC;
