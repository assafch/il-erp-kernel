-- ============================================================================
-- 0391 — Layer 6 phase 2 integration: l6_guard accepts an OWNER-approved over-limit amount.
--
-- Found when S3 and S5 met: commit_ar_payment_match / commit_ap_inbox_booking (S5) consume an approval token that an
-- OWNER minted because the requester was over its amount limit (preview marked required_approver_role = 'OWNER'), then
-- call finalize_document (S3), whose guard checks the same requester's limit again and refused with
-- OWNER_APPROVAL_REQUIRED. The OWNER already approved that amount.
--
-- Rule: for a non-payment amount check, OWNER_APPROVAL_REQUIRED passes only when THIS transaction consumed a token
-- (consumed_in_xid = pg_current_xact_id()) of the same tenant, minted by an active OWNER on a preview marked
-- OWNER-required. Permission, scope and every other refusal are unchanged. Payment amounts (PAYMENT, PAYMENT_RUN) keep
-- assert_permission_and_scope (velocity usage rows; no exemption). Owner, grants and comment of l6_guard are kept.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.l6_guard(p_permission_code text, p_branch_id uuid DEFAULT NULL, p_warehouse_ids uuid[] DEFAULT NULL,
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
$$;
