-- ============================================================================
-- 0183 — Layer 6 lane A (identity) part 4: OFFBOARD_USER and ENROLL_MFA_RECOVERY through the approval registry
--        (recipe of the 0175 header), the offboarding kill-switch, MFA recovery requests, and the tenant money freeze.
--
--   l6a_resolve_user_target   resolver for both types. target = the users row. created_by = THE TARGET USER, so the
--                             mint's DUAL rule (approver <> requester AND <> resolver created_by) means the target can
--                             never approve its own offboarding or recovery. users has no revision column; the
--                             resolver derives one: 0 while the user is active and not offboarded, 1 after (reported).
--   registry rows             OFFBOARD_USER (console_only, approver roles {OWNER}); ENROLL_MFA_RECOVERY (console_only).
--   l6a_offboard_preview / l6a_offboard_user        preview (il_erp_preview) / commit (tier roles)
--   l6a_recovery_preview / l6a_recovery_commit      preview / commit of an OWNER_APPROVED recovery
--   l6a_recovery_session_open_request (gateway)     a MFA_RECOVERY_ONLY session opens a 72h-cooldown request, nothing else
--   l6a_recovery_enroll_begin (gateway)             after the cooldown, the OIDC-verified user gets an enrol challenge
--   l6a_recovery_cancel                             the target (any FULL session) or an IAM manager cancels
--   l6a_money_freeze_extend                         OWNER + step-up: freeze money movement (never shortened, 0180 trigger)
--
-- Canonical lock order inside l6a_offboard_user (00-skeleton-design.md §4):
--   tenants(1) -> users(2, ORDER BY id) -> supplier_bank_change_requests(15) -> webhook_endpoints(38)
--   -> user_mfa_factors / trusted_devices / mfa_recovery_requests / mfa_recovery_batches + codes(40)
--   -> user_invitations / cpa_engagements(41) -> console_sessions / api_keys(44) -> approval_previews(49)
--   -> approval_tokens(50, inside require_human_approval)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ============================================================== resolver + registry
CREATE FUNCTION ledger.l6a_resolve_user_target(p_tenant_id uuid, p_target_id uuid,
                                               OUT target_revision bigint, OUT created_by uuid)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  SELECT CASE WHEN u.is_active AND u.offboarded_at IS NULL THEN 0 ELSE 1 END, u.id
    INTO target_revision, created_by
    FROM ledger.users u WHERE u.tenant_id = p_tenant_id AND u.id = p_target_id AND NOT u.is_system;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: user %', p_target_id USING ERRCODE = 'P0002';
  END IF;
END;
$$;
ALTER FUNCTION ledger.l6a_resolve_user_target(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_resolve_user_target(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.l6a_resolve_user_target(uuid,uuid) TO il_erp_guard;

INSERT INTO ledger.approval_action_registry (action_type, resolver, console_only, allowed_approver_roles, registered_in_migration)
VALUES ('OFFBOARD_USER', 'ledger.l6a_resolve_user_target(uuid,uuid)', true, '{OWNER}', '0183_l6a_identity_approvals.sql'),
       ('ENROLL_MFA_RECOVERY', 'ledger.l6a_resolve_user_target(uuid,uuid)', true, NULL, '0183_l6a_identity_approvals.sql');

-- ============================================================== seams
-- SEAM (lane B): approval_previews status REVOKED and approval_tokens.revoked_at do not exist yet. Until lane B lands,
-- PENDING previews requested by the offboarded user are REJECTED, and the tokens are counted. A token approved by the
-- offboarded user is already dead: require_human_approval() refuses a token whose approver is inactive.
CREATE FUNCTION ledger.l6a_revoke_previews_and_tokens_seam(p_tenant_id uuid, p_user_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_prev integer;
  v_tok  integer;
BEGIN
  UPDATE ledger.approval_previews p SET status = 'REJECTED'
   WHERE p.tenant_id = p_tenant_id AND p.requested_by = p_user_id AND p.status = 'PENDING';
  GET DIAGNOSTICS v_prev = ROW_COUNT;
  SELECT count(*) INTO v_tok FROM ledger.approval_tokens t
   WHERE t.tenant_id = p_tenant_id AND t.consumed_at IS NULL AND t.expires_at > now()
     AND (t.requested_by = p_user_id OR t.approved_by = p_user_id);
  RETURN jsonb_build_object('approval_previews_rejected', v_prev, 'approval_tokens_open', v_tok,
                            'approval_tokens_note', 'INTEGRATION_PENDING: approval_tokens.revoked_at (lane B)');
END;
$$;

-- SEAM (lane B): DUAL -> SOLO_OWNER needs tenant_mode_transitions (#26) and a lift of tg_r3_users_dual_floor /
-- tg_r3_tenants_solo_owner_one_way for this one audited path. Until then the unilateral kill-switch stops here.
CREATE FUNCTION ledger.l6a_dual_to_solo_transition_seam(p_tenant_id uuid, p_offboarded_user_id uuid, p_owner_user_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  RAISE EXCEPTION 'L6A_INTEGRATION_PENDING: LAST_SECOND_APPROVER_OFFBOARDED needs tenant_mode_transitions (lane B)'
    USING ERRCODE = 'L5501';
END;
$$;

-- ============================================================== offboarding (#7 #8 #9 #10)
CREATE FUNCTION ledger.l6a_offboard_payload(p_tenant_id uuid, p_target_user_id uuid, p_reason text, p_handover_user_id uuid,
                                            p_force_revoke_integration_keys boolean)
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT jsonb_build_object('action', 'OFFBOARD_USER', 'target_user_id', u.id, 'target_username', u.username,
                            'target_role', u.role, 'reason', btrim(p_reason), 'handover_user_id', p_handover_user_id,
                            'force_revoke_integration_keys', COALESCE(p_force_revoke_integration_keys, false))
    FROM ledger.users u WHERE u.tenant_id = p_tenant_id AND u.id = p_target_user_id
$$;

CREATE FUNCTION ledger.l6a_offboard_preview(p_target_user_id uuid, p_reason text, p_handover_user_id uuid DEFAULT NULL,
                                            p_force_revoke_integration_keys boolean DEFAULT false)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
  v jsonb;
BEGIN
  IF p_reason IS NULL OR length(btrim(p_reason)) < 10 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: an offboarding reason of at least 10 characters' USING ERRCODE = 'L5422';
  END IF;
  v := ledger.l6a_offboard_payload(s.tenant_id, p_target_user_id, p_reason, p_handover_user_id, p_force_revoke_integration_keys);
  IF v IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: user %', p_target_user_id USING ERRCODE = 'P0002';
  END IF;
  RETURN ledger.approval_preview_open('OFFBOARD_USER', p_target_user_id, v);
END;
$$;

CREATE FUNCTION ledger.l6a_offboard_user(p_target_user_id uuid, p_reason text, p_approval_token_id uuid DEFAULT NULL,
                                         p_handover_user_id uuid DEFAULT NULL,
                                         p_force_revoke_integration_keys boolean DEFAULT false)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s         ledger.console_sessions := ledger.l6a_console_ctx();
  t         ledger.tenants;
  tu        ledger.users;
  au        ledger.users;
  v_payload jsonb;
  v_mode    text;
  v_n       integer;
  v_sum     jsonb := '{}'::jsonb;
  v_owners  integer;
  v_appr    integer;
BEGIN
  IF p_reason IS NULL OR length(btrim(p_reason)) < 10 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: an offboarding reason of at least 10 characters' USING ERRCODE = 'L5422';
  END IF;
  IF p_target_user_id = s.user_id THEN
    RAISE EXCEPTION 'L6A_SELF_OFFBOARD: a user cannot offboard itself' USING ERRCODE = 'L5403';
  END IF;
  -- rank 1, then rank 2 (every user row this call reads for a decision, ORDER BY id)
  SELECT * INTO t FROM ledger.tenants x WHERE x.id = s.tenant_id FOR NO KEY UPDATE;
  PERFORM 1 FROM ledger.users u
   WHERE u.tenant_id = s.tenant_id AND u.id IN (p_target_user_id, s.user_id, p_handover_user_id)
   ORDER BY u.id FOR UPDATE;
  SELECT * INTO tu FROM ledger.users u WHERE u.tenant_id = s.tenant_id AND u.id = p_target_user_id;
  SELECT * INTO au FROM ledger.users u WHERE u.tenant_id = s.tenant_id AND u.id = s.user_id;
  IF tu.id IS NULL OR tu.is_system THEN
    RAISE EXCEPTION 'NOT_FOUND: user %', p_target_user_id USING ERRCODE = 'P0002';
  END IF;
  IF tu.offboarded_at IS NOT NULL THEN
    RAISE EXCEPTION 'L6A_ALREADY_OFFBOARDED: user % was offboarded at %', tu.id, tu.offboarded_at USING ERRCODE = 'L5409';
  END IF;
  IF p_handover_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = s.tenant_id
       AND u.id = p_handover_user_id AND u.is_active AND u.offboarded_at IS NULL AND NOT u.is_system
       AND u.id <> p_target_user_id) THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: the handover user must be another active user of this tenant' USING ERRCODE = 'L5422';
  END IF;
  -- #10: the last active OWNER is never offboarded
  IF tu.role = 'OWNER' THEN
    SELECT count(*) INTO v_owners FROM ledger.users u
     WHERE u.tenant_id = s.tenant_id AND u.id <> tu.id AND u.role = 'OWNER' AND u.is_active AND u.offboarded_at IS NULL
       AND NOT u.is_system;
    IF v_owners = 0 THEN
      RAISE EXCEPTION 'L6A_LAST_OWNER: the last active OWNER cannot be offboarded' USING ERRCODE = 'L5409';
    END IF;
  END IF;
  -- #10: an active INTEGRATION key needs a handover user or an explicit force flag
  IF p_handover_user_id IS NULL AND NOT COALESCE(p_force_revoke_integration_keys, false) AND EXISTS (
       SELECT 1 FROM ledger.api_keys k WHERE k.tenant_id = s.tenant_id AND k.actor_user_id = tu.id
          AND k.key_class = 'INTEGRATION' AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now())) THEN
    RAISE EXCEPTION 'L6A_INTEGRATION_HANDOVER_REQUIRED: the user holds an active INTEGRATION key; name a handover user or force the revocation'
      USING ERRCODE = 'L5409';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    v_mode := 'APPROVED_TOKEN';
  ELSE
    -- §1.2 item 4.5 kill-switch: an OWNER with a fresh WebAuthn step-up may offboard the LAST OTHER approver of a DUAL tenant
    SELECT count(*) INTO v_appr FROM ledger.users u
     WHERE u.tenant_id = s.tenant_id AND u.id NOT IN (tu.id, au.id) AND u.is_active AND u.offboarded_at IS NULL
       AND NOT u.is_system AND u.role IN ('OWNER','BOOKKEEPER');
    IF NOT COALESCE(au.role = 'OWNER' AND au.is_active AND NOT t.solo_owner_mode AND v_appr = 0
            AND tu.role IN ('OWNER','BOOKKEEPER') AND tu.is_active
            AND s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes', false) THEN
      RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: OFFBOARD_USER on % needs a human-approved console token', tu.id
        USING ERRCODE = 'L5403';
    END IF;
    v_mode := 'OWNER_UNILATERAL_STEPUP';
  END IF;

  -- remaining ranks: 15, 38, 40, 41, 44, 49 (tokens 50 are locked inside require_human_approval)
  PERFORM 1 FROM ledger.supplier_bank_change_requests r WHERE r.tenant_id = s.tenant_id
     AND ((r.status = 'PENDING_APPROVAL' AND r.requested_by = tu.id)
          OR (r.status = 'APPROVED' AND r.approved_by = tu.id AND r.decided_at > now() - INTERVAL '30 days'))
   ORDER BY r.id FOR UPDATE;
  PERFORM 1 FROM ledger.webhook_endpoints w WHERE w.tenant_id = s.tenant_id AND w.created_by = tu.id AND w.is_active
   ORDER BY w.id FOR UPDATE;
  PERFORM 1 FROM ledger.user_mfa_factors f WHERE f.tenant_id = s.tenant_id AND f.user_id = tu.id ORDER BY f.id FOR UPDATE;
  PERFORM 1 FROM ledger.trusted_devices d WHERE d.tenant_id = s.tenant_id AND d.user_id = tu.id ORDER BY d.id FOR UPDATE;
  PERFORM 1 FROM ledger.mfa_recovery_requests r WHERE r.tenant_id = s.tenant_id AND r.user_id = tu.id ORDER BY r.id FOR UPDATE;
  PERFORM 1 FROM ledger.mfa_recovery_batches b WHERE b.tenant_id = s.tenant_id AND b.user_id = tu.id ORDER BY b.id FOR UPDATE;
  PERFORM 1 FROM ledger.user_recovery_codes c WHERE c.tenant_id = s.tenant_id AND c.user_id = tu.id ORDER BY c.id FOR UPDATE;
  PERFORM 1 FROM ledger.user_invitations i WHERE i.tenant_id = s.tenant_id AND i.status = 'PENDING'
     AND (i.invited_by = tu.id OR i.email_norm = lower(btrim(tu.email))) ORDER BY i.id FOR UPDATE;
  PERFORM 1 FROM ledger.cpa_engagements e WHERE e.tenant_id = s.tenant_id AND e.user_id = tu.id AND e.revoked_at IS NULL
   ORDER BY e.id FOR UPDATE;
  PERFORM 1 FROM ledger.console_sessions x WHERE x.tenant_id = s.tenant_id AND x.user_id = tu.id AND x.revoked_at IS NULL
   ORDER BY x.id FOR UPDATE;
  PERFORM 1 FROM ledger.api_keys k WHERE k.tenant_id = s.tenant_id AND k.actor_user_id = tu.id AND k.revoked_at IS NULL
   ORDER BY k.id FOR UPDATE;
  PERFORM 1 FROM ledger.approval_previews p WHERE p.tenant_id = s.tenant_id AND p.requested_by = tu.id AND p.status = 'PENDING'
   ORDER BY p.id FOR UPDATE;

  IF v_mode = 'APPROVED_TOKEN' THEN
    v_payload := ledger.l6a_offboard_payload(s.tenant_id, tu.id, p_reason, p_handover_user_id, p_force_revoke_integration_keys);
    PERFORM ledger.require_human_approval('OFFBOARD_USER', tu.id, p_approval_token_id, ledger.jcs_sha256(v_payload));
  ELSE
    UPDATE ledger.tenants x SET money_freeze_until = GREATEST(COALESCE(x.money_freeze_until, now()), now() + INTERVAL '72 hours')
     WHERE x.id = s.tenant_id;
    PERFORM ledger.l6a_dual_to_solo_transition_seam(s.tenant_id, tu.id, au.id);
  END IF;

  -- writes. API keys first: tg_api_keys_validate needs the key's user still active.
  UPDATE ledger.api_keys k SET revoked_at = now()
   WHERE k.tenant_id = s.tenant_id AND k.actor_user_id = tu.id AND k.revoked_at IS NULL;
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('api_keys', v_n);
  UPDATE ledger.console_sessions x SET revoked_at = now()
   WHERE x.tenant_id = s.tenant_id AND x.user_id = tu.id AND x.revoked_at IS NULL;
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('console_sessions', v_n);
  PERFORM set_config('il_erp.l6a_factor_revoke_ctx', 'OFFBOARD', true);
  UPDATE ledger.user_mfa_factors f SET revoked_at = now(), revoked_reason = 'OFFBOARDED', is_primary = false
   WHERE f.tenant_id = s.tenant_id AND f.user_id = tu.id AND f.revoked_at IS NULL;
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('user_mfa_factors', v_n);
  PERFORM set_config('il_erp.l6a_factor_revoke_ctx', '', true);
  UPDATE ledger.trusted_devices d SET revoked_at = now(), revoked_reason = 'OFFBOARDED'
   WHERE d.tenant_id = s.tenant_id AND d.user_id = tu.id AND d.revoked_at IS NULL;
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('trusted_devices', v_n);
  UPDATE ledger.mfa_recovery_requests r SET status = 'CANCELLED', cancelled_by = au.id, cancel_reason = 'OFFBOARDED'
   WHERE r.tenant_id = s.tenant_id AND r.user_id = tu.id AND r.status IN ('PENDING_COOLDOWN','READY_TO_ENROLL');
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('mfa_recovery_requests', v_n);
  UPDATE ledger.user_recovery_codes c SET revoked_at = now()
   WHERE c.tenant_id = s.tenant_id AND c.user_id = tu.id AND c.consumed_at IS NULL AND c.revoked_at IS NULL;
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('user_recovery_codes', v_n);
  UPDATE ledger.mfa_recovery_batches b SET revoked_at = now()
   WHERE b.tenant_id = s.tenant_id AND b.user_id = tu.id AND b.revoked_at IS NULL;
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('mfa_recovery_batches', v_n);
  UPDATE ledger.user_invitations i SET status = 'REVOKED', revoked_at = now()
   WHERE i.tenant_id = s.tenant_id AND i.status = 'PENDING' AND (i.invited_by = tu.id OR i.email_norm = lower(btrim(tu.email)));
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('user_invitations', v_n);
  UPDATE ledger.cpa_engagements e SET revoked_at = now(), revoked_by = au.id
   WHERE e.tenant_id = s.tenant_id AND e.user_id = tu.id AND e.revoked_at IS NULL;
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('cpa_engagements', v_n);
  UPDATE ledger.webhook_endpoints w SET is_active = false
   WHERE w.tenant_id = s.tenant_id AND w.created_by = tu.id AND w.is_active;
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('webhook_endpoints', v_n);
  UPDATE ledger.supplier_bank_change_requests r SET status = 'CANCELLED', decided_at = now(), revision = r.revision + 1
   WHERE r.tenant_id = s.tenant_id AND r.status = 'PENDING_APPROVAL' AND r.requested_by = tu.id;
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('supplier_bank_changes_cancelled', v_n);
  UPDATE ledger.supplier_bank_change_requests r SET needs_reverification_at = now(), revision = r.revision + 1
   WHERE r.tenant_id = s.tenant_id AND r.status = 'APPROVED' AND r.approved_by = tu.id
     AND r.decided_at > now() - INTERVAL '30 days' AND r.needs_reverification_at IS NULL;
  GET DIAGNOSTICS v_n = ROW_COUNT; v_sum := v_sum || jsonb_build_object('supplier_bank_changes_reverify', v_n);
  v_sum := v_sum || ledger.l6a_revoke_previews_and_tokens_seam(s.tenant_id, tu.id);

  INSERT INTO ledger.user_offboardings (tenant_id, user_id, reason, offboard_mode, approval_token_id, stepup_console_session_id,
         handover_target_user_id, offboarded_by, revocation_summary)
  VALUES (s.tenant_id, tu.id, btrim(p_reason), v_mode, p_approval_token_id,
          CASE WHEN v_mode = 'OWNER_UNILATERAL_STEPUP' THEN s.id END, p_handover_user_id, au.id, v_sum);
  UPDATE ledger.users u SET is_active = false, offboarded_at = now() WHERE u.tenant_id = s.tenant_id AND u.id = tu.id;
  RETURN jsonb_build_object('ok', true, 'user_id', tu.id, 'offboard_mode', v_mode, 'revoked', v_sum);
END;
$$;

-- ============================================================== MFA recovery (#19 #20 #21)
CREATE FUNCTION ledger.l6a_recovery_payload(p_tenant_id uuid, p_target_user_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT jsonb_build_object('action', 'ENROLL_MFA_RECOVERY', 'target_user_id', u.id, 'target_username', u.username,
                            'recovery_mode', 'OWNER_APPROVED', 'mint_cooldown_hours', 24)
    FROM ledger.users u WHERE u.tenant_id = p_tenant_id AND u.id = p_target_user_id
$$;

CREATE FUNCTION ledger.l6a_recovery_preview(p_target_user_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
  v jsonb;
BEGIN
  v := ledger.l6a_recovery_payload(s.tenant_id, p_target_user_id);
  IF v IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: user %', p_target_user_id USING ERRCODE = 'P0002';
  END IF;
  RETURN ledger.approval_preview_open('ENROLL_MFA_RECOVERY', p_target_user_id, v);
END;
$$;

CREATE FUNCTION ledger.l6a_recovery_commit(p_target_user_id uuid, p_approval_token_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s    ledger.console_sessions := ledger.l6a_console_ctx();
  u    ledger.users;
  v_id uuid;
BEGIN
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = s.tenant_id AND x.id = p_target_user_id FOR UPDATE;   -- rank 2
  IF u.id IS NULL OR NOT u.is_active OR u.offboarded_at IS NOT NULL OR u.is_system THEN
    RAISE EXCEPTION 'NOT_FOUND: active user %', p_target_user_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM 1 FROM ledger.mfa_recovery_requests r WHERE r.tenant_id = s.tenant_id AND r.user_id = u.id
     AND r.status IN ('PENDING_COOLDOWN','READY_TO_ENROLL') FOR UPDATE;                                        -- rank 40
  IF FOUND THEN
    RAISE EXCEPTION 'L6A_RECOVERY_ALREADY_OPEN: this user already has an open MFA recovery request' USING ERRCODE = 'L5409';
  END IF;
  PERFORM ledger.require_human_approval('ENROLL_MFA_RECOVERY', u.id, p_approval_token_id,
                                        ledger.jcs_sha256(ledger.l6a_recovery_payload(s.tenant_id, u.id)));
  -- dual-approved: the user may enrol now, but the new factor cannot mint for 24 hours
  INSERT INTO ledger.mfa_recovery_requests (tenant_id, user_id, recovery_mode, approval_token_id, status, cooldown_until,
         mint_eligible_after, expires_at, requested_by)
  VALUES (s.tenant_id, u.id, 'OWNER_APPROVED', p_approval_token_id, 'READY_TO_ENROLL', now(), now() + INTERVAL '24 hours',
          now() + INTERVAL '7 days', s.user_id)
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('ok', true, 'recovery_request_id', v_id, 'status', 'READY_TO_ENROLL',
                            'mint_eligible_after', now() + INTERVAL '24 hours');
END;
$$;

-- pre-auth: the ONLY thing a MFA_RECOVERY_ONLY session can do (#20). Self-service = 72h cooldown before enrolment.
CREATE FUNCTION ledger.l6a_recovery_session_open_request(p_session_token_hash bytea, p_ip_hash bytea, p_ua_hash bytea)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s      ledger.console_sessions;
  u      ledger.users;
  v_solo boolean;
  v_mode text;
  v_id   uuid;
  v_cool timestamptz := now() + INTERVAL '72 hours';
BEGIN
  SELECT * INTO s FROM ledger.console_sessions x WHERE x.session_token_hash = p_session_token_hash;
  IF s.id IS NULL OR NOT ledger._l5_ct_equal(s.session_token_hash, p_session_token_hash)
     OR s.session_scope <> 'MFA_RECOVERY_ONLY' OR s.revoked_at IS NOT NULL OR s.expires_at <= now()
     OR s.ip_hash <> p_ip_hash OR s.user_agent_hash <> p_ua_hash THEN
    RAISE EXCEPTION 'AUTH_INVALID: not a live recovery session' USING ERRCODE = 'L5401';
  END IF;
  SELECT t.solo_owner_mode INTO v_solo FROM ledger.tenants t WHERE t.id = s.tenant_id FOR NO KEY UPDATE;      -- rank 1
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = s.tenant_id AND x.id = s.user_id FOR UPDATE;       -- rank 2
  IF NOT u.is_active OR u.offboarded_at IS NOT NULL THEN
    RAISE EXCEPTION 'AUTH_INVALID: user not active' USING ERRCODE = 'L5401';
  END IF;
  PERFORM 1 FROM ledger.mfa_recovery_requests r WHERE r.tenant_id = s.tenant_id AND r.user_id = u.id
     AND r.status IN ('PENDING_COOLDOWN','READY_TO_ENROLL') FOR UPDATE;                                        -- rank 40
  IF FOUND THEN
    RAISE EXCEPTION 'L6A_RECOVERY_ALREADY_OPEN: this user already has an open MFA recovery request' USING ERRCODE = 'L5409';
  END IF;
  v_mode := CASE WHEN v_solo AND u.role = 'OWNER' THEN 'SOLO_OWNER_COOLDOWN' ELSE 'RECOVERY_CODE_RESET' END;
  INSERT INTO ledger.mfa_recovery_requests (tenant_id, user_id, recovery_mode, status, cooldown_until, mint_eligible_after,
         expires_at, requested_by)
  VALUES (s.tenant_id, u.id, v_mode, 'PENDING_COOLDOWN', v_cool, v_cool, v_cool + INTERVAL '7 days', u.id)
  RETURNING id INTO v_id;
  UPDATE ledger.console_sessions x SET revoked_at = now() WHERE x.tenant_id = s.tenant_id AND x.id = s.id;    -- rank 44
  RETURN jsonb_build_object('ok', true, 'recovery_request_id', v_id, 'recovery_mode', v_mode, 'cooldown_until', v_cool);
END;
$$;

-- pre-auth: after the cooldown, the OIDC-verified user receives an OWNER_RECOVERY enrol challenge
CREATE FUNCTION ledger.l6a_recovery_enroll_begin(p_issuer text, p_subject text, p_tenant_id uuid, p_environment text,
                                                 p_factor_kind text, p_challenge_sha bytea, p_rp_id text, p_origin text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  g  ledger.global_identities;
  u  ledger.users;
  rr ledger.mfa_recovery_requests;
BEGIN
  SELECT * INTO g FROM ledger.global_identities x WHERE x.oidc_issuer = p_issuer AND x.oidc_subject = p_subject;
  IF g.id IS NULL OR g.is_suspended THEN
    RAISE EXCEPTION 'AUTH_INVALID: unknown or suspended identity' USING ERRCODE = 'L5401';
  END IF;
  u := ledger.l6a_login_user(g.id, p_tenant_id, p_environment);
  IF ledger.l6a_auth_locked_until(g.id, p_tenant_id, p_environment) IS NOT NULL THEN
    RAISE EXCEPTION 'L6A_AUTH_LOCKED: identity locked' USING ERRCODE = 'L5429';
  END IF;
  SELECT * INTO rr FROM ledger.mfa_recovery_requests r WHERE r.tenant_id = p_tenant_id AND r.user_id = u.id
     AND r.status IN ('PENDING_COOLDOWN','READY_TO_ENROLL') FOR UPDATE;
  IF rr.id IS NULL OR rr.expires_at <= now() OR now() < rr.cooldown_until THEN
    RAISE EXCEPTION 'L6A_RECOVERY_NOT_READY: no recovery request past its cooldown' USING ERRCODE = 'L5409';
  END IF;
  IF rr.status = 'PENDING_COOLDOWN' THEN
    UPDATE ledger.mfa_recovery_requests r SET status = 'READY_TO_ENROLL' WHERE r.tenant_id = rr.tenant_id AND r.id = rr.id;
  END IF;
  RETURN ledger.l6a_new_enroll_challenge(p_tenant_id, p_environment, u.id, g.id, 'OWNER_RECOVERY', p_factor_kind,
                                         p_challenge_sha, p_rp_id, p_origin, rr.id, NULL)
         || jsonb_build_object('recovery_request_id', rr.id, 'mint_eligible_after', rr.mint_eligible_after);
END;
$$;

CREATE FUNCTION ledger.l6a_recovery_cancel(p_request_id uuid, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s  ledger.console_sessions := ledger.l6a_console_ctx();
  rr ledger.mfa_recovery_requests;
BEGIN
  SELECT * INTO rr FROM ledger.mfa_recovery_requests r WHERE r.tenant_id = s.tenant_id AND r.id = p_request_id FOR UPDATE;
  IF rr.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: recovery request %', p_request_id USING ERRCODE = 'P0002';
  END IF;
  IF rr.user_id <> s.user_id THEN
    PERFORM ledger.l6a_assert_can_manage_iam(s.tenant_id, s.user_id, s.id);
  END IF;
  IF rr.status NOT IN ('PENDING_COOLDOWN','READY_TO_ENROLL') THEN
    RAISE EXCEPTION 'L6A_RECOVERY_REQUEST_FINAL: request is %', rr.status USING ERRCODE = 'L5409';
  END IF;
  UPDATE ledger.mfa_recovery_requests r SET status = 'CANCELLED', cancelled_by = s.user_id,
         cancel_reason = COALESCE(NULLIF(btrim(p_reason), ''), 'cancelled')
   WHERE r.tenant_id = rr.tenant_id AND r.id = rr.id;
  RETURN jsonb_build_object('ok', true);
END;
$$;

-- ============================================================== money freeze (kill-switch side, #9)
CREATE FUNCTION ledger.l6a_money_freeze_extend(p_hours integer, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s     ledger.console_sessions := ledger.l6a_console_ctx();
  v_new timestamptz;
BEGIN
  PERFORM ledger.l6a_assert_can_manage_iam(s.tenant_id, s.user_id, s.id);
  IF p_hours IS NULL OR p_hours NOT BETWEEN 1 AND 168 OR p_reason IS NULL OR length(btrim(p_reason)) < 10 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: 1..168 hours and a reason of at least 10 characters' USING ERRCODE = 'L5422';
  END IF;
  UPDATE ledger.tenants t SET money_freeze_until = GREATEST(COALESCE(t.money_freeze_until, now()), now() + make_interval(hours => p_hours))
   WHERE t.id = s.tenant_id
  RETURNING t.money_freeze_until INTO v_new;
  RETURN jsonb_build_object('ok', true, 'money_freeze_until', v_new);
END;
$$;

-- ============================================================== ownership and grants
DO $$
DECLARE
  r record;
BEGIN
  FOR r IN
    SELECT p.oid::regprocedure AS sig, p.proname
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'ledger' AND p.proname IN (
       'l6a_revoke_previews_and_tokens_seam','l6a_dual_to_solo_transition_seam','l6a_offboard_payload',
       'l6a_offboard_preview','l6a_offboard_user','l6a_recovery_payload','l6a_recovery_preview','l6a_recovery_commit',
       'l6a_recovery_session_open_request','l6a_recovery_enroll_begin','l6a_recovery_cancel','l6a_money_freeze_extend')
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', r.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', r.sig);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', r.sig);
    IF r.proname IN ('l6a_offboard_preview','l6a_recovery_preview') THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_preview', r.sig);
    ELSIF r.proname IN ('l6a_offboard_user','l6a_recovery_commit','l6a_recovery_cancel','l6a_money_freeze_extend') THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, '
                     'il_erp_tier3_post, il_erp_cpa_auditor', r.sig);
    ELSIF r.proname IN ('l6a_recovery_session_open_request','l6a_recovery_enroll_begin') THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_gateway', r.sig);
    END IF;
  END LOOP;
END $$;
