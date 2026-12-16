-- ============================================================================
-- 0690 — BH-53: ledger.l6_guard checks the tenant of the request before each early return.
--
-- Defect: l6_guard (0299, latest 0391) returned at once for credential_kind BREAK_GLASS, for a WORKER credential with a
-- SYSTEM_WORKER grant, and on the amount path when iam_evaluate_access allowed the actor. None of these paths compared
-- app.tenant_id with the tenant of the request context (only the last path, assert_permission_and_scope, does it through
-- l5_ctx). A break-glass session opened for tenant A, then SET LOCAL ROLE il_erp_tier1_ro (or il_erp_cpa_auditor,
-- il_erp_shaam_worker), then set_config('app.tenant_id', B): the guarded readers (e.g. the 0650 readers
-- v_legacy_m100_sources, v_legacy_blank_name_docs, v_legacy_export_m100) passed the guard and filtered on the raw setting
-- (current_tenant_id() is the raw GUC inside a definer owned by il_erp_guard, 0640), so they returned tenant B rows.
-- The same applies to every function that calls l6_guard / l6_guard_irreversible and then reads current_tenant_id()
-- (39 more functions in the round 3 adversarial list).
-- Rules: 0640 header (a re-pointed setting must not read or write another tenant); 0299 rule 3 (the guard runs with the
-- context of this transaction) and rule 4 (fail closed); a break-glass grant covers one target tenant; C-02, C-07.
--
-- Fix: one check right after the no-context branch: current_tenant_id() IS DISTINCT FROM c.tenant_id raises
-- TENANT_CONTEXT_MISMATCH (SQLSTATE 42501, the l5_ctx text: the gateway maps it as before). It covers all three early
-- returns, for every credential kind. Every legitimate request has the setting equal to its context: begin_request, the
-- L6 request core and sec_begin_break_glass_session write both.
-- Tested: the break-glass path and the amount path (a re-pointed request passed both before this fix). The WORKER path
-- takes the same check; no test harness opens a WORKER request context, so it has no separate test.
-- Started from pg_get_functiondef() on a DB with all migrations through 0660. Owner il_erp_guard, SECURITY DEFINER,
-- VOLATILE, search_path and grants are kept (CREATE OR REPLACE keeps the ACL and the owner).
-- tests/bughunt/bh-53-54-55-definer-tenant.test.ts
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.l6_guard(p_permission_code text, p_branch_id uuid DEFAULT NULL::uuid, p_warehouse_ids uuid[] DEFAULT NULL::uuid[], p_doc_type text DEFAULT NULL::text, p_amount_agorot bigint DEFAULT NULL::bigint, p_counterparty_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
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
  -- 0690 (BH-53): one tenant check before every early return below (BREAK_GLASS, WORKER with a system grant, the amount
  -- path). In this definer body current_tenant_id() is the raw app.tenant_id: a re-pointed setting must not pass.
  IF ledger.current_tenant_id() IS DISTINCT FROM c.tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: app.tenant_id does not match the authenticated request' USING ERRCODE = '42501';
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
  IF p_amount_agorot IS NOT NULL AND upper(COALESCE(p_doc_type, '')) NOT IN ('PAYMENT','PAYMENT_RUN') THEN
    -- 0391: an amount over the actor's own limit answers OWNER_APPROVAL_REQUIRED. It passes only when this transaction
    -- already consumed a token that an active OWNER minted on a preview marked OWNER-required (the over-limit approval
    -- the commit path just checked). Payments keep the strict path (velocity usage rows) below.
    d := ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, p_permission_code, p_branch_id, p_warehouse_ids,
                                    p_doc_type, p_amount_agorot, p_counterparty_id);
    IF (d ->> 'allowed')::boolean THEN
      RETURN;
    END IF;
    IF d ->> 'code' = 'OWNER_APPROVAL_REQUIRED' AND EXISTS (
         SELECT 1 FROM ledger.approval_tokens t
           JOIN ledger.approval_previews p ON p.tenant_id = t.tenant_id AND p.id = t.preview_id
           JOIN ledger.users u ON u.tenant_id = t.tenant_id AND u.id = t.approved_by
          WHERE t.tenant_id = c.tenant_id AND t.consumed_in_xid = pg_current_xact_id()
            AND p.required_approver_role = 'OWNER'
            AND u.role = 'OWNER' AND u.is_active AND u.offboarded_at IS NULL) THEN
      RETURN;
    END IF;
    RAISE EXCEPTION '%: %', d ->> 'code', d ->> 'detail' USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.assert_permission_and_scope(p_permission_code, p_branch_id, p_warehouse_ids, p_doc_type, p_amount_agorot,
                                             p_counterparty_id);
END;
$function$;
