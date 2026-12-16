-- ============================================================================
-- 0730 — BH-66: the tenant helpers ledger.require_tenant (0031) and ledger.r3_require_tenant (0015) take the tenant from
--        ledger._l6_definer_tenant_id() (0691), so a SECURITY DEFINER body that uses them no longer trusts a setting
--        that the caller can change.
--
-- Defect. Both helpers are SECURITY INVOKER and compared p_tenant_id with ledger.current_tenant_id(). Inside a
-- SECURITY DEFINER body owned by il_erp_guard, current_user is il_erp_guard, so current_tenant_id() returns the raw
-- setting app.tenant_id (0640 rule 1). Shown by the tester in two shapes:
--   (a) a valid gateway request of tenant A, SET LOCAL ROLE il_erp_tier3_post, set_config('app.tenant_id', B):
--       _r3_doc_ap_open(B, <B document>) returned tenant B's open AP balance; r4_check_compliance_readiness put a tenant
--       B item SKU in its error text; pack_cd_token_payload passed the guard;
--   (b) the gateway login with no request context, SET LOCAL ROLE il_erp_tier3_post and a self-set app.tenant_id = B.
-- About 75 definer bodies call r3_require_tenant and 60 call require_tenant. For _r3_actor, _r3_check_external_shape,
-- _r3_doc_ap_open, pack_cd_token_payload and the four r4_check_* functions, the helper was the only tenant check.
-- Rules: CLAUDE.md tenant isolation and zero-trust boundary; 0640 header (a request role on the gateway login gets the
-- context tenant only); 0299 rule 4 (no request context on the gateway login fails closed); 0691.
--
-- Fix: close the class at the helpers. Each helper reads ledger._l6_definer_tenant_id() once and compares p_tenant_id
-- with it. That function decides by session_user and the session role setting, not by current_user, so the answer is
-- the same in a direct call and inside a definer body:
--   - not the gateway login (migrations, admin, history loader admin steps, Ring 1-4 harnesses): the setting, as before;
--   - gateway login with a request context or a session bound by API key: its tenant; a re-pointed setting raises
--     TENANT_CONTEXT_MISMATCH (42501, the 0691 text, also from r3_require_tenant);
--   - gateway login, no context, request role: REQUEST_CONTEXT_REQUIRED (L5401);
--   - gateway login, no context, worker or console role: the setting (0640 by design; open owner decision OQ-23/OQ-25).
-- A wrong p_tenant_id with no re-point keeps the helper's own error: TENANT_CONTEXT_MISMATCH / R3_TENANT_CONTEXT_MISMATCH
-- "function called for tenant % from context %", SQLSTATE 42501.
-- The helpers are SECURITY INVOKER: every role that may execute a helper now also gets EXECUTE on
-- _l6_definer_tenant_id() (the union of the two helper ACLs). That function only returns the caller's own context
-- tenant or the caller's own setting; it reads no other tenant's data.
-- Kept: signatures, owner il_erp_guard, SECURITY INVOKER, STABLE, search_path and grants of both helpers (CREATE OR
-- REPLACE; started from pg_get_functiondef() on a DB with all migrations through 0720). 0690-0692 unchanged.
-- tests/bughunt/bh-66-67-73-helpers-vendor-book.test.ts
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

GRANT EXECUTE ON FUNCTION ledger._l6_definer_tenant_id() TO il_erp_owner, il_erp_tier1_ro, il_erp_tier2_draft,
  il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_treasury_worker,
  il_erp_vendor_admin, il_erp_security_officer;

CREATE OR REPLACE FUNCTION ledger.require_tenant(p_tenant_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant uuid := ledger._l6_definer_tenant_id();   -- 0730: the authenticated tenant on the gateway login
BEGIN
  IF p_tenant_id IS NULL OR v_ctx_tenant IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: function called for tenant % from context %',
      p_tenant_id, v_ctx_tenant USING ERRCODE = '42501';
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.r3_require_tenant(p_tenant_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant uuid := ledger._l6_definer_tenant_id();   -- 0730: the authenticated tenant on the gateway login
BEGIN
  IF p_tenant_id IS NULL OR v_ctx_tenant IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'R3_TENANT_CONTEXT_MISMATCH: function called for tenant % from context %',
      p_tenant_id, v_ctx_tenant USING ERRCODE = '42501';
  END IF;
END;
$function$;
