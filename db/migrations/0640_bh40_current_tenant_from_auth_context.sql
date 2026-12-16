-- ============================================================================
-- 0640 — BH-40 + BH-23: on the gateway login, ledger.current_tenant_id() returns the authenticated tenant, not a value
--        that the role can set.
--
-- Defect: ledger.current_tenant_id() (0001) only read the GUC app.tenant_id. 269 of the 279 RLS policies in schema ledger
-- are (tenant_id = ledger.current_tenant_id()), and a tier role can change the GUC with set_config().
--   BH-40: inside a valid gateway request of tenant A (authenticate_api_key, begin_request, SET LOCAL ROLE tier3 / tier1),
--          set_config('app.tenant_id', B) made the policies show tenant B: the request read B's documents, customers,
--          users and journal lines, and committed an INSERT of a B draft and an UPDATE of a B customer. Kernel functions
--          still refused (l5_ctx: TENANT_CONTEXT_MISMATCH); only the policies were open.
--   BH-23: on the gateway login with no request context, SET LOCAL ROLE <tier> plus a self-set app.tenant_id read any
--          tenant's rows.
-- Rules: CLAUDE.md tenant isolation and the zero-trust client boundary; 0096 header (a re-pointed app.tenant_id must
-- raise; l5_ctx); 0299 rule 4 (a context-less call from session user il_erp_gateway is a bug or an injection: fail
-- closed); tests/layer5/security.test.ts #1.
--
-- Fix. ledger.current_tenant_id() keeps its signature, owner (il_erp_owner), grants, SECURITY INVOKER, STABLE and
-- search_path. Its result:
--   1. Session user is not il_erp_gateway (the admin login: migrations, platform admin, Ring 1-4 harnesses), or the
--      current user is il_erp_guard / il_erp_owner (SECURITY DEFINER kernel code, e.g. l5_ctx, bind_authenticated_session,
--      the worker entry points that set the GUC themselves): the GUC, as before.
--   2. Gateway login, any other current user (the tier roles, the worker and console roles it can SET ROLE to):
--      a. a request context of this transaction (ledger.request_context, xid = pg_current_xact_id_if_assigned(), written
--         by begin_request / break-glass / the L6 request core): its tenant when the GUC equals it, else NULL.
--      b. else a session bound to an API key in this transaction (ledger._session_auth_contexts of this backend and xid,
--         written by bind_authenticated_session; the history loader and the cut-over scripts): the bound tenant when the
--         GUC equals it, else NULL.
--      c. else (no context): NULL for the request roles (il_erp_tier1_ro, tier2_draft, tier2_issue, tier3_post,
--         cpa_auditor, il_erp_preview and the bare gateway login), so their policies show no row; the GUC for the worker
--         and console roles (webhook / backup / SHAAM / treasury workers, SIEM exporter, security writer, vendor admin,
--         security officer, break-glass), which run outside a request on the GUC as before.
--   A re-pointed GUC gives NULL, not the context tenant: the policies show no row, WITH CHECK refuses every row, and every
--   kernel function that compares current_tenant_id() with its tenant (l5_ctx, reopen_period, append_audit_event, ...)
--   still refuses with TENANT_CONTEXT_MISMATCH.
-- The context lookup runs in the new helper ledger._l6_gateway_tenant_id(): SECURITY DEFINER, owner il_erp_guard
-- (BYPASSRLS: request_context and _session_auth_contexts carry a current_tenant_id() policy themselves, so a non-bypass
-- owner would recurse), pinned search_path, no PUBLIC execute; EXECUTE to every role that may execute
-- current_tenant_id(). Direct calls give nothing: the helper returns the caller's own GUC argument or the tenant of the
-- caller's own context.
-- Cost: one indexed lookup per call. 0641 rewrites every policy to call current_tenant_id() once per statement.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger._l6_gateway_tenant_id(p_guc uuid, p_request_role boolean)
 RETURNS uuid
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_xid xid8 := pg_current_xact_id_if_assigned();
  v_ten uuid;
BEGIN
  IF v_xid IS NOT NULL THEN
    SELECT rc.tenant_id INTO v_ten FROM ledger.request_context rc WHERE rc.xid = v_xid;
    IF v_ten IS NULL THEN
      SELECT s.tenant_id INTO v_ten FROM ledger._session_auth_contexts s
       WHERE s.backend_pid = pg_backend_pid() AND s.tx_id = v_xid;
    END IF;
    IF v_ten IS NOT NULL THEN
      -- an authenticated context: its tenant, and no tenant at all when app.tenant_id was re-pointed
      RETURN CASE WHEN v_ten = p_guc THEN v_ten END;
    END IF;
  END IF;
  -- no context: the request roles see nothing; the worker and console roles keep the GUC
  RETURN CASE WHEN p_request_role THEN NULL ELSE p_guc END;
END;
$function$;
ALTER FUNCTION ledger._l6_gateway_tenant_id(uuid, boolean) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._l6_gateway_tenant_id(uuid, boolean) FROM PUBLIC;

-- EXECUTE to every grantee of current_tenant_id() (the policies call the helper as the querying role)
DO $$
DECLARE
  r record;
BEGIN
  FOR r IN
    SELECT DISTINCT a.grantee::regrole::text AS g
      FROM pg_proc p, LATERAL aclexplode(p.proacl) a
     WHERE p.oid = 'ledger.current_tenant_id()'::regprocedure AND a.privilege_type = 'EXECUTE' AND a.grantee <> 0
  LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger._l6_gateway_tenant_id(uuid, boolean) TO %s', r.g);
  END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.current_tenant_id()
 RETURNS uuid
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT CASE
           WHEN session_user <> 'il_erp_gateway' OR current_user IN ('il_erp_guard', 'il_erp_owner') THEN v.guc
           ELSE ledger._l6_gateway_tenant_id(v.guc, current_user IN ('il_erp_tier1_ro', 'il_erp_tier2_draft', 'il_erp_tier2_issue',
                                                                     'il_erp_tier3_post', 'il_erp_cpa_auditor', 'il_erp_preview',
                                                                     'il_erp_gateway'))
         END
    FROM (SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid AS guc) v;
$function$;
