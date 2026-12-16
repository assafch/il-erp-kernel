-- ============================================================================
-- 0352 — Layer 6 phase 2, lane P2, tasks 4 and 5: offboarding REVOKES previews; DUAL -> SOLO_OWNER kill-switch path.
--   06-iam spec §1.2 item 4.5 (kill-switch), §1.3 #25 / #26, torture #9.
--
--   l6a_revoke_previews_and_tokens_seam   REPLACED (0241): the offboarded user's PENDING previews become REVOKED (lane B
--                                         status), not REJECTED. Result key approval_previews_revoked.
--   l6a_assert_hardware_stepup (new)      the console session's step-up is a fresh (15 min) WebAuthn assertion of a
--                                         WEBAUTHN_ROAMING_HW factor of the session user (403 L6A_HARDWARE_STEPUP_REQUIRED).
--   l6a_offboard_user                     REPLACED (0241): the OWNER_UNILATERAL_STEPUP branch (an OWNER offboards the last
--                                         other approver of a DUAL tenant) now needs a hardware step-up, and the mode
--                                         transition runs after the user_offboardings INSERT (the FK target of
--                                         tenant_mode_transitions.trigger_offboarding_id) and before the users UPDATE (so
--                                         the Ring 3 approver floor sees a SOLO_OWNER tenant). Result: + offboarding_id,
--                                         + tenant_mode ('SOLO_OWNER' or null).
--   l6a_dual_to_solo_transition_seam      REPLACED (0183, 501 L6A_INTEGRATION_PENDING): implemented. Console only (the
--                                         session of the acting OWNER), hardware step-up, the tenant is DUAL, the target
--                                         was the last other active approver, the tenant money freeze is set; records
--                                         tenant_mode_transitions (LAST_SECOND_APPROVER_OFFBOARDED, money_freeze_until,
--                                         trigger_offboarding_id) through _iam_record_mode_transition and stages a HIGH
--                                         security event TENANT_MODE_DOWNGRADED (l6a_emit_security_event -> lane C outbox).
--   _iam_record_mode_transition           REPLACED (0194): LAST_SECOND_APPROVER_OFFBOARDED is served (DUAL -> SOLO_OWNER sets
--                                         tenants.solo_owner_mode = true). OWNER_REQUESTED_DOWNGRADE stays refused
--                                         (TENANT_MODE_DOWNGRADE_UNAVAILABLE): no product path asks for it yet.
--   tg_r3_tenants_solo_owner_one_way      REPLACED (0015): false -> true is allowed ONLY when the newest
--                                         tenant_mode_transitions row of the tenant is DUAL -> SOLO_OWNER
--                                         (LAST_SECOND_APPROVER_OFFBOARDED) written in this transaction (created_at is
--                                         forced to now() by the lane B guard, and only il_erp_guard writes that table).
--                                         Every other false -> true is still R3_SOLO_OWNER_ONE_WAY.
--   tg_r3_users_dual_floor                unchanged (the tenant is SOLO_OWNER when the approver is deactivated).
--
-- Lock order: tenants (1) -> users (2) -> ... ranks 15-44 -> previews 49 / tokens 50 (as 0241) -> user_offboardings (42,
-- new row) -> tenant_mode_transitions (42, new row, advisory lock l6b_tenant_mode:<tenant>) -> tenants (1, the row already
-- held FOR NO KEY UPDATE since the start; upgraded to FOR UPDATE by _iam_record_mode_transition) -> users UPDATE (2, held).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- task 4: previews of an offboarded user are REVOKED
CREATE OR REPLACE FUNCTION ledger.l6a_revoke_previews_and_tokens_seam(p_tenant_id uuid, p_user_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_lk   record;
  v_rv   record;
  v_prev integer;
BEGIN
  -- the caller (l6a_offboard_user) already holds these locks (rank 49, then 50); taking them again is a no-op
  SELECT * INTO v_lk FROM ledger._iam_lock_affected(p_tenant_id, ARRAY[p_user_id], NULL::uuid);
  UPDATE ledger.approval_previews p SET status = 'REVOKED'
   WHERE p.tenant_id = p_tenant_id AND p.id = ANY (v_lk.preview_ids) AND p.status = 'PENDING';
  GET DIAGNOSTICS v_prev = ROW_COUNT;
  SELECT * INTO v_rv FROM ledger._iam_revoke_locked(p_tenant_id, '{}'::uuid[], v_lk.token_ids, 'OFFBOARDED');
  RETURN jsonb_build_object('approval_previews_revoked', v_prev, 'approval_tokens_revoked', v_rv.tokens_revoked);
END;
$function$;

-- ---------------------------------------------------------------- hardware step-up
CREATE FUNCTION ledger.l6a_assert_hardware_stepup(p_tenant_id uuid, p_console_session_id uuid)
RETURNS void
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NOT EXISTS (
       SELECT 1 FROM ledger.console_sessions s
         JOIN ledger.user_mfa_factors f ON f.tenant_id = s.tenant_id AND f.id = s.stepup_factor_id AND f.user_id = s.user_id
        WHERE s.tenant_id = p_tenant_id AND s.id = p_console_session_id AND s.revoked_at IS NULL
          AND s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes'
          AND f.factor_kind = 'WEBAUTHN_ROAMING_HW' AND f.revoked_at IS NULL) THEN
    RAISE EXCEPTION 'L6A_HARDWARE_STEPUP_REQUIRED: this action needs a fresh step-up with a hardware security key'
      USING ERRCODE = 'L5403';
  END IF;
END;
$$;
ALTER FUNCTION ledger.l6a_assert_hardware_stepup(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_assert_hardware_stepup(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.l6a_assert_hardware_stepup(uuid,uuid) TO il_erp_guard;

-- ---------------------------------------------------------------- task 5: the mode transition (lane B helper, P2 owns it)
CREATE OR REPLACE FUNCTION ledger._iam_record_mode_transition(p_tenant_id uuid, p_to_mode text, p_reason text, p_approval_token_id uuid, p_trigger_offboarding_id uuid, p_money_freeze_until timestamp with time zone, p_actor_user_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_from text;
  v_id   uuid;
BEGIN
  -- P2 (0352): LAST_SECOND_APPROVER_OFFBOARDED is served (l6a_dual_to_solo_transition_seam); a voluntary downgrade is not
  IF p_reason = 'OWNER_REQUESTED_DOWNGRADE' THEN
    RAISE EXCEPTION 'TENANT_MODE_DOWNGRADE_UNAVAILABLE: % has no product path; DUAL -> SOLO_OWNER only through the offboarding kill-switch',
      p_reason USING ERRCODE = 'L5409';
  END IF;
  SELECT CASE WHEN t.solo_owner_mode THEN 'SOLO_OWNER' ELSE 'DUAL' END INTO v_from
    FROM ledger.tenants t WHERE t.id = p_tenant_id FOR UPDATE;
  IF v_from IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: tenant %', p_tenant_id USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO ledger.tenant_mode_transitions (tenant_id, from_mode, to_mode, transition_reason, trigger_offboarding_id,
                                              approval_token_id, money_freeze_until, actor_user_id)
  VALUES (p_tenant_id, v_from, p_to_mode, p_reason, p_trigger_offboarding_id, p_approval_token_id, p_money_freeze_until,
          p_actor_user_id)
  RETURNING id INTO v_id;
  IF p_to_mode = 'DUAL' THEN
    UPDATE ledger.tenants t SET solo_owner_mode = false WHERE t.id = p_tenant_id;
  ELSIF p_to_mode = 'SOLO_OWNER' AND p_reason = 'LAST_SECOND_APPROVER_OFFBOARDED' THEN
    -- tg_r3_tenants_solo_owner_one_way allows this one flip: the row above is the newest one, written in this transaction
    UPDATE ledger.tenants t SET solo_owner_mode = true WHERE t.id = p_tenant_id;
  END IF;
  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.tg_r3_tenants_solo_owner_one_way()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF OLD.solo_owner_mode = false AND NEW.solo_owner_mode = true THEN
    -- P2 (0352): the one audited exception is the kill-switch DUAL -> SOLO_OWNER, recorded in this very transaction
    IF EXISTS (SELECT 1 FROM (SELECT m.to_mode, m.transition_reason, m.created_at FROM ledger.tenant_mode_transitions m
                               WHERE m.tenant_id = NEW.id ORDER BY m.created_at DESC, m.id DESC LIMIT 1) l
                WHERE l.to_mode = 'SOLO_OWNER' AND l.transition_reason = 'LAST_SECOND_APPROVER_OFFBOARDED'
                  AND l.created_at = now()) THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION 'R3_SOLO_OWNER_ONE_WAY: solo_owner_mode cannot be re-enabled (true -> false is one-way)'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l6a_dual_to_solo_transition_seam(p_tenant_id uuid, p_offboarded_user_id uuid, p_owner_user_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  s      ledger.console_sessions := ledger.l6a_console_ctx();
  t      ledger.tenants;
  v_off  uuid;
  v_left integer;
  v_tr   uuid;
BEGIN
  -- console only: the acting OWNER's own console session
  IF s.tenant_id IS DISTINCT FROM p_tenant_id OR s.user_id IS DISTINCT FROM p_owner_user_id THEN
    RAISE EXCEPTION 'L6A_KILL_SWITCH_INVALID: the transition runs only for the console session of the acting OWNER'
      USING ERRCODE = 'L5403';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = p_tenant_id AND u.id = p_owner_user_id
                    AND u.role = 'OWNER' AND u.is_active AND u.offboarded_at IS NULL AND NOT u.is_system) THEN
    RAISE EXCEPTION 'L6A_KILL_SWITCH_INVALID: only an active OWNER may switch the tenant to SOLO_OWNER' USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.l6a_assert_hardware_stepup(p_tenant_id, s.id);
  SELECT * INTO t FROM ledger.tenants x WHERE x.id = p_tenant_id;
  IF t.solo_owner_mode THEN
    RAISE EXCEPTION 'TENANT_MODE_CONFLICT: the tenant is already SOLO_OWNER' USING ERRCODE = 'L5409';
  END IF;
  IF t.money_freeze_until IS NULL OR t.money_freeze_until < now() + INTERVAL '71 hours' THEN
    RAISE EXCEPTION 'L6A_KILL_SWITCH_INVALID: the 72 h money freeze must be set first' USING ERRCODE = 'L5409';
  END IF;
  -- the target was the last OTHER approver: after it only the acting OWNER approves
  SELECT count(*) INTO v_left FROM ledger.users u
   WHERE u.tenant_id = p_tenant_id AND u.id NOT IN (p_offboarded_user_id, p_owner_user_id) AND u.is_active
     AND u.offboarded_at IS NULL AND NOT u.is_system AND u.role IN ('OWNER','BOOKKEEPER');
  IF v_left > 0 THEN
    RAISE EXCEPTION 'L6A_KILL_SWITCH_INVALID: % other approvers remain; use an approved OFFBOARD_USER token', v_left
      USING ERRCODE = 'L5409';
  END IF;
  SELECT o.id INTO v_off FROM ledger.user_offboardings o
   WHERE o.tenant_id = p_tenant_id AND o.user_id = p_offboarded_user_id AND o.offboard_mode = 'OWNER_UNILATERAL_STEPUP'
     AND o.stepup_console_session_id = s.id;
  IF v_off IS NULL THEN
    RAISE EXCEPTION 'L6A_KILL_SWITCH_INVALID: no unilateral offboarding of % in this session', p_offboarded_user_id
      USING ERRCODE = 'L5409';
  END IF;
  v_tr := ledger._iam_record_mode_transition(p_tenant_id, 'SOLO_OWNER', 'LAST_SECOND_APPROVER_OFFBOARDED', NULL, v_off,
                                             t.money_freeze_until, p_owner_user_id);
  PERFORM ledger.l6a_emit_security_event(p_tenant_id, 'TENANT_MODE_DOWNGRADED', 'HIGH',
    jsonb_build_object('from_mode', 'DUAL', 'to_mode', 'SOLO_OWNER', 'reason', 'LAST_SECOND_APPROVER_OFFBOARDED',
                       'transition_id', v_tr, 'offboarding_id', v_off, 'offboarded_user_id', p_offboarded_user_id,
                       'actor_user_id', p_owner_user_id, 'money_freeze_until', t.money_freeze_until));
END;
$function$;

-- ---------------------------------------------------------------- offboarding: hardware step-up + transition order
CREATE OR REPLACE FUNCTION ledger.l6a_offboard_user(p_target_user_id uuid, p_reason text, p_approval_token_id uuid DEFAULT NULL::uuid, p_handover_user_id uuid DEFAULT NULL::uuid, p_force_revoke_integration_keys boolean DEFAULT false)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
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
  v_off     uuid;
  v_tmode   text;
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
    -- P2 (0352): the unilateral kill-switch needs a hardware key step-up (WEBAUTHN_ROAMING_HW), not a synced passkey
    PERFORM ledger.l6a_assert_hardware_stepup(s.tenant_id, s.id);
    v_mode := 'OWNER_UNILATERAL_STEPUP';
  END IF;

  -- remaining ranks: 15, 38, 40, 41, 44, then 49 and 50 through _iam_lock_affected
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
  -- I2 item 4: lane B's lock helper takes rank 49 (the target's PENDING previews) and rank 50 (its unconsumed tokens and
  -- the offboarding token itself), before require_human_approval consumes that token
  PERFORM 1 FROM ledger._iam_lock_affected(s.tenant_id, ARRAY[tu.id], p_approval_token_id);

  IF v_mode = 'APPROVED_TOKEN' THEN
    v_payload := ledger.l6a_offboard_payload(s.tenant_id, tu.id, p_reason, p_handover_user_id, p_force_revoke_integration_keys);
    PERFORM ledger.require_human_approval('OFFBOARD_USER', tu.id, p_approval_token_id, ledger.jcs_sha256(v_payload));
  ELSE
    UPDATE ledger.tenants x SET money_freeze_until = GREATEST(COALESCE(x.money_freeze_until, now()), now() + INTERVAL '72 hours')
     WHERE x.id = s.tenant_id;
    -- P2 (0352): the DUAL -> SOLO_OWNER transition is recorded after the user_offboardings row exists (its FK target)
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
          CASE WHEN v_mode = 'OWNER_UNILATERAL_STEPUP' THEN s.id END, p_handover_user_id, au.id, v_sum)
  RETURNING id INTO v_off;
  IF v_mode = 'OWNER_UNILATERAL_STEPUP' THEN
    -- rank 42 (tenant_mode_transitions) and tenants.solo_owner_mode before the approver is deactivated, so the Ring 3
    -- DUAL approver floor sees a SOLO_OWNER tenant
    PERFORM ledger.l6a_dual_to_solo_transition_seam(s.tenant_id, tu.id, au.id);
    v_tmode := 'SOLO_OWNER';
  END IF;
  UPDATE ledger.users u SET is_active = false, offboarded_at = now() WHERE u.tenant_id = s.tenant_id AND u.id = tu.id;
  RETURN jsonb_build_object('ok', true, 'user_id', tu.id, 'offboard_mode', v_mode, 'revoked', v_sum, 'offboarding_id', v_off,
                            'tenant_mode', v_tmode);
END;
$function$;

-- CREATE OR REPLACE keeps owner and ACL; restate the definer owner for a self-evident fresh migrate
ALTER FUNCTION ledger.l6a_revoke_previews_and_tokens_seam(uuid,uuid) OWNER TO il_erp_guard;
ALTER FUNCTION ledger._iam_record_mode_transition(uuid,text,text,uuid,uuid,timestamptz,uuid) OWNER TO il_erp_guard;
ALTER FUNCTION ledger.tg_r3_tenants_solo_owner_one_way() OWNER TO il_erp_guard;
ALTER FUNCTION ledger.l6a_dual_to_solo_transition_seam(uuid,uuid,uuid) OWNER TO il_erp_guard;
ALTER FUNCTION ledger.l6a_offboard_user(uuid,text,uuid,uuid,boolean) OWNER TO il_erp_guard;
