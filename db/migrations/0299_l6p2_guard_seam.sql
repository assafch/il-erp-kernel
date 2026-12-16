-- 0299  Layer 6 phase 2 seam: one guard entry point for the Ring 1-5 permission sweep.
--
-- Phase 2 lanes add a permission check to the Ring 1-5 functions that user roles can call. They call ONLY these two
-- functions, so no lane needs to change a shared body:
--   ledger.l6_guard(code, branch, warehouses, doc_type, amount_agorot, counterparty)
--   ledger.l6_guard_irreversible(action, code, branch, warehouses, doc_type, amount_agorot, counterparty)
--     = sec_assert_not_break_glass(action) + l6_guard(...)
--
-- Rules:
--   1. Inside a gateway request with a user actor: lane B's assert_permission_and_scope (catalog, role, scope, limits).
--   2. WORKER request (no user actor): allowed only for the SYSTEM_WORKER codes of _iam_system_role_grants().
--   3. BREAK_GLASS request: no user permission applies. The il_erp_break_glass role grants decide what runs, and
--      l6_guard_irreversible blocks every irreversible action.
--   4. No request context:
--      - a session bound by API key (bind_authenticated_session; the Priority importer): that verified user is checked
--        with iam_evaluate_access (no payment-velocity usage row: there is no request id).
--      - session_user = il_erp_gateway (the only application login): refused. The gateway always opens a context first,
--        so a context-less call from that login is a bug or an injection (fail closed).
--      - any other session user (migrations, the platform admin, the test harness): allowed. Tier roles are NOLOGIN,
--        so only an admin session can reach this branch; the table and function grants of the tier role still apply.
--   5. The permission code must exist in permission_catalog. An unknown code is a build error, never a silent pass.

CREATE FUNCTION ledger.l6_guard(p_permission_code text, p_branch_id uuid DEFAULT NULL, p_warehouse_ids uuid[] DEFAULT NULL,
                                p_doc_type text DEFAULT NULL, p_amount_agorot bigint DEFAULT NULL,
                                p_counterparty_id uuid DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c       ledger.request_context;
  v_actor uuid;
  d       jsonb;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM ledger.permission_catalog pc WHERE pc.permission_code = p_permission_code) THEN
    RAISE EXCEPTION 'L6_GUARD_UNKNOWN_PERMISSION: % is not in permission_catalog', p_permission_code USING ERRCODE = 'P0001';
  END IF;
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    -- a legacy session bound by API key (bind_authenticated_session, e.g. the Priority importer): check that user
    v_actor := CASE WHEN ledger.current_tenant_id() IS NULL THEN NULL
                    ELSE ledger.current_verified_session_actor(ledger.current_tenant_id()) END;
    IF v_actor IS NOT NULL THEN
      d := ledger.iam_evaluate_access(ledger.current_tenant_id(), v_actor, p_permission_code, p_branch_id, p_warehouse_ids,
                                      p_doc_type, p_amount_agorot, p_counterparty_id);
      IF NOT (d ->> 'allowed')::boolean THEN
        RAISE EXCEPTION '%: %', d ->> 'code', d ->> 'detail' USING ERRCODE = 'L5403';
      END IF;
      RETURN;
    END IF;
    IF session_user = 'il_erp_gateway' THEN
      RAISE EXCEPTION 'REQUEST_CONTEXT_REQUIRED: % needs a gateway request (call ledger.begin_request first)', p_permission_code
        USING ERRCODE = 'L5401';
    END IF;
    RETURN;
  END IF;
  IF c.credential_kind = 'BREAK_GLASS' THEN
    RETURN;
  END IF;
  IF c.actor_user_id IS NULL THEN
    IF c.credential_kind = 'WORKER' AND EXISTS (SELECT 1 FROM ledger._iam_system_role_grants() g
                                                 WHERE g.role_code = 'SYSTEM_WORKER' AND g.permission_code = p_permission_code) THEN
      RETURN;
    END IF;
    RAISE EXCEPTION 'PERMISSION_DENIED: % needs a user actor (credential %)', p_permission_code, c.credential_kind
      USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.assert_permission_and_scope(p_permission_code, p_branch_id, p_warehouse_ids, p_doc_type, p_amount_agorot,
                                             p_counterparty_id);
END;
$$;

CREATE FUNCTION ledger.l6_guard_irreversible(p_action text, p_permission_code text, p_branch_id uuid DEFAULT NULL,
                                             p_warehouse_ids uuid[] DEFAULT NULL, p_doc_type text DEFAULT NULL,
                                             p_amount_agorot bigint DEFAULT NULL, p_counterparty_id uuid DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  PERFORM ledger.sec_assert_not_break_glass(p_action);
  PERFORM ledger.l6_guard(p_permission_code, p_branch_id, p_warehouse_ids, p_doc_type, p_amount_agorot, p_counterparty_id);
END;
$$;

ALTER FUNCTION ledger.l6_guard(text, uuid, uuid[], text, bigint, uuid) OWNER TO il_erp_guard;
ALTER FUNCTION ledger.l6_guard_irreversible(text, text, uuid, uuid[], text, bigint, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6_guard(text, uuid, uuid[], text, bigint, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION ledger.l6_guard_irreversible(text, text, uuid, uuid[], text, bigint, uuid) FROM PUBLIC;
-- Callers are SECURITY DEFINER functions owned by il_erp_guard (they run as il_erp_guard). A SECURITY INVOKER guard
-- runs as the caller's tier role, so the tier roles may call the guard too; it only ever refuses.
GRANT EXECUTE ON FUNCTION ledger.l6_guard(text, uuid, uuid[], text, bigint, uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
GRANT EXECUTE ON FUNCTION ledger.l6_guard_irreversible(text, text, uuid, uuid[], text, bigint, uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
COMMENT ON FUNCTION ledger.l6_guard(text, uuid, uuid[], text, bigint, uuid) IS
  'L6 phase 2 seam (0299): the only permission entry point for Ring 1-5 functions. See the header of 0299.';
COMMENT ON FUNCTION ledger.l6_guard_irreversible(text, text, uuid, uuid[], text, bigint, uuid) IS
  'L6 phase 2 seam (0299): break-glass block + l6_guard, for irreversible Ring 1-5 actions.';
