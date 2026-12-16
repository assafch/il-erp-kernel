-- ============================================================================
-- 0812 — BH-88: four SECURITY DEFINER functions that take a tenant id argument compare it with the authenticated request:
--        _iam_role_class, _get_tenant_retention_years, _get_statutory_export_type (refuse) and pack_enabled (false).
--
-- Defect. The four functions (owner il_erp_guard = BYPASSRLS) read ledger.tenant_roles, tenant_residency_and_retention,
-- statutory_exports and tenant_enabled_packs for the tenant the caller passes and never compare it with the request. The
-- tester (round 5, ADVERSARIAL finding 1): a gateway request bound to tenant A (authenticate_api_key, begin_request,
-- SET LOCAL ROLE il_erp_tier3_post) called _iam_role_class(<B>, NULL, 'OWNER') and got tenant B's OWNER role row id, and
-- _get_tenant_retention_years(<B>) returned B's 12 years (also from il_erp_tier1_ro); a direct SELECT of the same tables
-- is refused by RLS. _get_statutory_export_type and pack_enabled answer for B the same way (EXECUTE for every request
-- role). The BH-66 catalog (0730) missed them: they call no tenant helper and read no tenant setting.
-- Rule: round 4 rule of BH-53 / BH-54 / BH-55 / BH-66 (0691, 0692, 0730): a definer that a request role can execute takes
-- its tenant from the authenticated request and refuses another tenant with TENANT_CONTEXT_MISMATCH (42501).
--
-- Fix.
--   ledger._l6_require_request_tenant(uuid) (new, SECURITY INVOKER, owner il_erp_guard, no grant: only the kernel
--     definers below call it). On the gateway login with a request context or a session bound by API key in this
--     transaction (the 0640 lookup, request_context first) it raises
--     'TENANT_CONTEXT_MISMATCH: function called for tenant % from context %' (42501) when the argument is another tenant
--     or NULL. With no context it raises REQUEST_CONTEXT_REQUIRED (L5401, as 0691) for the request roles (the tier
--     roles, il_erp_cpa_auditor, il_erp_preview). The worker / console roles with no context keep their answer (owner
--     decision OD-05). The bare gateway login with no context also keeps its answer: it has no EXECUTE on the four
--     functions; it reaches them only through the pre-authentication definers, which take the tenant from their own
--     checked rows. Paths (static call graph from the functions EXECUTE-granted to il_erp_gateway / PUBLIC):
--     l6a_invitation_accept -> INSERT users -> tg_l6b_users_tenant_role_authority -> _iam_role_class (NEW.tenant_id), and
--     l6a_invitation_accept -> ... -> tg_l6b_user_scope_limits_guard -> _r4_ref_check -> pack_enabled. Covered by
--     tests/layer6-a/identity.test.ts #14 #15 and tests/layer6-p2id/identity-request-path.test.ts task 3 (they fail with
--     REQUEST_CONTEXT_REQUIRED if this shape refuses). This shape is not named by OD-05: new owner question.
--     On any other login (migrations, the admin login, the Ring harnesses) it does nothing.
--   _iam_role_class, _get_tenant_retention_years, _get_statutory_export_type: the check runs first. The rest of each
--     body is the same; the SQL bodies stay SQL (the check is a FROM item, one row).
--   ledger._l6_request_tenant_ok(uuid) (new, SECURITY INVOKER, owner il_erp_guard, no grant): the same decision without
--     raising. On the gateway login with a request context or a session bound by API key in this transaction (the 0640
--     lookup, request_context first): argument = that tenant. With no context: false for the request roles (the tier
--     roles, il_erp_cpa_auditor, il_erp_preview); true for the worker and console roles (OD-05) and the bare gateway
--     login (pre-authentication, as above). Any other login: true.
--   pack_enabled: true only when _l6_request_tenant_ok(p_tenant_id) and the pack row is active. It never raises: 93
--     row-security policies call it in WITH CHECK with the row's tenant_id (a raise there would fail an ordinary
--     statement), and about 30 kernel functions call it for the request tenant. On a mismatch it answers false, so a
--     request of A learns nothing about B. Cost: one primary-key lookup (request_context.xid, then
--     _session_auth_contexts) per call on the gateway login; nothing on other logins (performance gate in the commit).
--   Grants. _get_statutory_export_type: EXECUTE revoked from the request roles (il_erp_tier1_ro, il_erp_tier2_draft,
--     il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor): its only caller, tg_open_format_tx_guard, refuses
--     every current_user but il_erp_guard first. _get_tenant_retention_years: EXECUTE revoked from il_erp_tier1_ro and
--     il_erp_cpa_auditor: its only caller, tg_retention_delete_block (SECURITY INVOKER), fires on INSERT into
--     statutory_exports / ap_inbox_files, which these two roles cannot do. Every other grant is kept (tier2 / tier3
--     insert ap_inbox_files; tier3 writes users, whose invoker trigger calls _iam_role_class; pack_enabled is read by
--     every role that writes a pack table).
-- Kept: signatures, owner il_erp_guard, SECURITY DEFINER, STABLE, language, search_path and the other grants
-- (CREATE OR REPLACE; started from pg_get_functiondef() on a DB with all migrations through 0770).
-- tests/bughunt/bh-88-definer-tenant-arg-catalog.test.ts
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger._l6_require_request_tenant(p_tenant_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_xid xid8;
  v_ctx uuid;
BEGIN
  IF session_user <> 'il_erp_gateway' THEN
    RETURN;
  END IF;
  -- the authenticated context of this transaction (the 0640 lookup): request_context first, then a session bound by key
  v_xid := pg_current_xact_id_if_assigned();
  IF v_xid IS NOT NULL THEN
    SELECT rc.tenant_id INTO v_ctx FROM ledger.request_context rc WHERE rc.xid = v_xid;
    IF v_ctx IS NULL THEN
      SELECT s.tenant_id INTO v_ctx FROM ledger._session_auth_contexts s
       WHERE s.backend_pid = pg_backend_pid() AND s.tx_id = v_xid;
    END IF;
    IF v_ctx IS NOT NULL THEN
      IF p_tenant_id IS DISTINCT FROM v_ctx THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: function called for tenant % from context %', p_tenant_id, v_ctx
          USING ERRCODE = '42501';
      END IF;
      RETURN;
    END IF;
  END IF;
  -- no context: a request role fails closed (0299 rule 4, as 0691). The bare gateway login has no EXECUTE on the callers;
  -- it reaches them only through kernel definers before authentication (invitation acceptance inserts users, whose
  -- trigger calls _iam_role_class with the row's tenant). It keeps its answer (pre-authentication shape; owner question),
  -- as do the worker / console roles (OD-05).
  IF current_setting('role', true) IN ('il_erp_tier1_ro', 'il_erp_tier2_draft', 'il_erp_tier2_issue', 'il_erp_tier3_post',
                                       'il_erp_cpa_auditor', 'il_erp_preview') THEN
    RAISE EXCEPTION 'REQUEST_CONTEXT_REQUIRED: this function runs only inside a gateway request (call ledger.begin_request first)'
      USING ERRCODE = 'L5401';
  END IF;
END;
$function$;
ALTER FUNCTION ledger._l6_require_request_tenant(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._l6_require_request_tenant(uuid) FROM PUBLIC;

CREATE FUNCTION ledger._l6_request_tenant_ok(p_tenant_id uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_xid xid8;
  v_ctx uuid;
BEGIN
  IF session_user <> 'il_erp_gateway' THEN
    RETURN true;
  END IF;
  -- the authenticated context of this transaction (the 0640 lookup): request_context first, then a session bound by key
  v_xid := pg_current_xact_id_if_assigned();
  IF v_xid IS NOT NULL THEN
    SELECT rc.tenant_id INTO v_ctx FROM ledger.request_context rc WHERE rc.xid = v_xid;
    IF v_ctx IS NULL THEN
      SELECT s.tenant_id INTO v_ctx FROM ledger._session_auth_contexts s
       WHERE s.backend_pid = pg_backend_pid() AND s.tx_id = v_xid;
    END IF;
    IF v_ctx IS NOT NULL THEN
      RETURN p_tenant_id IS NOT DISTINCT FROM v_ctx;
    END IF;
  END IF;
  -- no context: the request roles get nothing; the bare gateway login (no EXECUTE of its own: pre-authentication kernel
  -- definers only; owner question) and the worker and console roles (OD-05) keep their present answer
  RETURN current_setting('role', true) NOT IN ('il_erp_tier1_ro', 'il_erp_tier2_draft', 'il_erp_tier2_issue',
                                               'il_erp_tier3_post', 'il_erp_cpa_auditor', 'il_erp_preview');
END;
$function$;
ALTER FUNCTION ledger._l6_request_tenant_ok(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._l6_request_tenant_ok(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger._iam_role_class(p_tenant_id uuid, p_role_id uuid, p_legacy text, OUT role_id uuid, OUT role_class text, OUT role_active boolean)
 RETURNS record
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  PERFORM ledger._l6_require_request_tenant(p_tenant_id);   -- 0812 (BH-88): the request tenant only
  IF p_role_id IS NULL THEN
    SELECT r.id, r.legacy_role_class, r.is_active INTO role_id, role_class, role_active FROM ledger.tenant_roles r
     WHERE r.tenant_id = p_tenant_id AND r.is_system_role AND r.role_code = p_legacy;
  ELSE
    SELECT r.id, r.legacy_role_class, r.is_active INTO role_id, role_class, role_active FROM ledger.tenant_roles r
     WHERE r.tenant_id = p_tenant_id AND r.id = p_role_id;
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._get_tenant_retention_years(p_tenant_id uuid)
 RETURNS smallint
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT GREATEST(7, COALESCE((
    SELECT accounting_retention_years
      FROM ledger.tenant_residency_and_retention
     WHERE tenant_id = p_tenant_id
  ), 10))::smallint
    FROM ledger._l6_require_request_tenant(p_tenant_id);   -- 0812 (BH-88): the request tenant only (one row)
$function$;

CREATE OR REPLACE FUNCTION ledger._get_statutory_export_type(p_tenant_id uuid, p_export_id uuid)
 RETURNS text
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT (SELECT export_type
            FROM ledger.statutory_exports
           WHERE tenant_id = p_tenant_id AND id = p_export_id)
    FROM ledger._l6_require_request_tenant(p_tenant_id);   -- 0812 (BH-88): the request tenant only (one row)
$function$;

CREATE OR REPLACE FUNCTION ledger.pack_enabled(p_tenant_id uuid, p_pack_code text)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  -- 0812 (BH-88): false for a tenant that is not the request tenant (never raises: row-security policies call it)
  SELECT ledger._l6_request_tenant_ok(p_tenant_id) AND EXISTS (
    SELECT 1 FROM ledger.tenant_enabled_packs p
     WHERE p.tenant_id = p_tenant_id AND p.pack_code = p_pack_code AND p.disabled_at IS NULL
  );
$function$;

REVOKE EXECUTE ON FUNCTION ledger._get_statutory_export_type(uuid, uuid)
  FROM il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
REVOKE EXECUTE ON FUNCTION ledger._get_tenant_retention_years(uuid) FROM il_erp_tier1_ro, il_erp_cpa_auditor;
