-- ============================================================================
-- 0741 — BH-70: the console supplier bank change answers 404 for an unknown request and 409 for one that is not pending.
--
-- Defect: POST /v1/treasury/supplier-bank-changes/<unknown id>/approve with a console session answered HTTP 500.
-- ledger.approve_supplier_bank_change_console (0242) raised R3_SBCR_NOT_PENDING with SQLSTATE 55000 for both an unknown
-- id and a request that is not PENDING_APPROVAL, and src/layer5/errors.ts does not map 55000. The console preview
-- ledger.supplier_bank_change_approval_preview (POST /v1/previews/supplier-bank-change) raised the same 55000 for a
-- request that is not pending (its unknown-id branch already raised P0002 -> 404).
-- Rules: the gateway error contract (src/layer5/errors.ts): a client error is a 4xx, never a 500. SQLSTATE 55000 is NOT
-- mapped as a class: about 90 Ring 3 / Ring 4 functions and triggers raise 55000 for state errors (payment runs, VAT
-- periods, checks, treasury transfers, stock counts, ...), and the Ring 3 tests assert 55000 on the direct-SQL path.
--
-- Fix: these two console-only functions raise the kernel codes that already map:
--   unknown id (or a request of another tenant)  -> 'NOT_FOUND: ...'            SQLSTATE P0002 -> 404 NOT_FOUND
--   status <> 'PENDING_APPROVAL'                 -> 'R3_SBCR_NOT_PENDING: ...'  SQLSTATE L5409 -> 409 R3_SBCR_NOT_PENDING
-- The stable error name R3_SBCR_NOT_PENDING stays. Nothing else changes: the same checks in the same order with the same
-- locks (rank 1 money gate, rank 15 request row, rank 50 token). The Ring 3 functions approve_supplier_bank_change and
-- reject_supplier_bank_change (direct SQL, not on the gateway) keep 55000.
--
-- Both functions keep their signature, owner il_erp_guard, ACL, SECURITY DEFINER, VOLATILE and search_path. Started
-- from pg_get_functiondef on a DB migrated through 0720.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.approve_supplier_bank_change_console(p_request_id uuid, p_approval_token_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  s          ledger.console_sessions := ledger.l6a_console_ctx();
  v_req      ledger.supplier_bank_change_requests%ROWTYPE;
  v_approver uuid;
  v_solo     boolean;
BEGIN
  IF NOT COALESCE((ledger.iam_evaluate_access(s.tenant_id, s.user_id, 'treasury.supplier_bank_change') ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: a supplier bank change commit needs treasury.supplier_bank_change' USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.l6a_money_gate(s.tenant_id, ARRAY[s.user_id]);                         -- rank 1 before the rank-15 lock
  SELECT * INTO v_req FROM ledger.supplier_bank_change_requests
   WHERE tenant_id = s.tenant_id AND id = p_request_id FOR UPDATE;                       -- rank 15
  -- 0741 (BH-70): an unknown id is a 404, a request that is not pending a 409 (was one 55000 -> HTTP 500)
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: supplier bank change request %', p_request_id USING ERRCODE = 'P0002';
  END IF;
  IF v_req.status <> 'PENDING_APPROVAL' THEN
    RAISE EXCEPTION 'R3_SBCR_NOT_PENDING: the request is %', v_req.status USING ERRCODE = 'L5409';
  END IF;
  PERFORM ledger.l6a_money_actors_active(s.tenant_id, ARRAY[v_req.requested_by]);
  PERFORM ledger._l5_consume_console_token(s.tenant_id, p_approval_token_id, 'APPROVE_SUPPLIER_BANK_CHANGE', p_request_id,
            v_req.revision, ledger.jcs_sha256(ledger._sbc_approval_payload(s.tenant_id, p_request_id)), s.user_id);   -- rank 50
  SELECT t.approved_by INTO v_approver FROM ledger.approval_tokens t WHERE t.tenant_id = s.tenant_id AND t.id = p_approval_token_id;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = s.tenant_id;
  IF NOT v_solo AND v_approver = v_req.requested_by THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: the requester cannot approve its own bank change' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM ledger.suppliers WHERE tenant_id = s.tenant_id AND id = v_req.supplier_id FOR UPDATE;
  UPDATE ledger.suppliers
     SET bank_code = v_req.new_bank_code, bank_branch = v_req.new_bank_branch, bank_account = v_req.new_bank_account,
         iban = v_req.new_iban, bic_swift = v_req.new_bic_swift
   WHERE tenant_id = s.tenant_id AND id = v_req.supplier_id;
  UPDATE ledger.supplier_bank_change_requests
     SET status = 'APPROVED', approved_by = v_approver, approval_token_id = p_approval_token_id, decided_at = now(),
         revision = revision + 1
   WHERE tenant_id = s.tenant_id AND id = p_request_id;
  RETURN jsonb_build_object('ok', true, 'request_id', p_request_id, 'approved_by', v_approver, 'status', 'APPROVED');
END $function$;

CREATE OR REPLACE FUNCTION ledger.supplier_bank_change_approval_preview(p_request_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  s       ledger.console_sessions := ledger.l6a_console_ctx();
  c       ledger.request_context := ledger.l5_ctx();
  b       ledger.supplier_bank_change_requests;
  v_pay   jsonb;
  v_sha   bytea;
  v_id    uuid;
  v_exp   timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  IF NOT COALESCE((ledger.iam_evaluate_access(s.tenant_id, s.user_id, 'treasury.supplier_bank_change') ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: a supplier bank change preview needs treasury.supplier_bank_change' USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO b FROM ledger.supplier_bank_change_requests x
   WHERE x.tenant_id = s.tenant_id AND x.id = p_request_id FOR SHARE;                   -- rank 15
  IF b.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: supplier bank change request %', p_request_id USING ERRCODE = 'P0002';
  END IF;
  IF b.status <> 'PENDING_APPROVAL' THEN   -- 0741 (BH-70): 409, not 55000 (HTTP 500)
    RAISE EXCEPTION 'R3_SBCR_NOT_PENDING: the request is %', b.status USING ERRCODE = 'L5409';
  END IF;
  v_pay := ledger._sbc_approval_payload(s.tenant_id, b.id);
  v_sha := ledger.jcs_sha256(v_pay);
  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'                           -- rank 49
   WHERE p.tenant_id = s.tenant_id AND p.action_type = 'APPROVE_SUPPLIER_BANK_CHANGE' AND p.target_id = b.id
     AND p.status = 'PENDING';
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (s.tenant_id, c.environment, 'APPROVE_SUPPLIER_BANK_CHANGE', b.id, b.revision, v_pay, v_sha, s.user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', 'APPROVE_SUPPLIER_BANK_CHANGE', 'target_id', b.id::text,
                            'target_revision', b.revision, 'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pay,
                            'expires_at', v_exp, 'console_only', true,
                            'approval', 'a human other than the preview requester and the bank change requester approves in a console session with a hardware key');
END $function$;

-- CREATE OR REPLACE keeps the owner and the ACL; restate them so a rebuilt DB matches 0242.
ALTER FUNCTION ledger.approve_supplier_bank_change_console(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.approve_supplier_bank_change_console(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.approve_supplier_bank_change_console(uuid,uuid) TO il_erp_tier3_post;
ALTER FUNCTION ledger.supplier_bank_change_approval_preview(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.supplier_bank_change_approval_preview(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.supplier_bank_change_approval_preview(uuid) TO il_erp_preview;
