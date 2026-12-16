-- ============================================================================
-- 0241 — Layer 6 integration lane I2: tenant bootstrap seeding order, offboarding revokes approvals, offboarding FK.
--
--   Item 3  l6a_bootstrap_tenant_owner (replaced)    calls lane B seeding once, in a fixed order: iam_seed_tenant_roles,
--                                                    iam_record_initial_mode, (OWNER INSERT), iam_seed_system_role_permissions.
--                                                    The ALWAYS tenant trigger trg_tenants_l6b_iam_seed stays the first
--                                                    caller at tenant INSERT (it also fires under session_replication_role
--                                                    = replica, which the ORIGIN-only tg_tenant_bootstrap does not), so the
--                                                    bootstrap calls are idempotent no-ops on a normal tenant.
--   Item 4  l6a_offboard_user (replaced)             rank 49 / 50 through lane B's _iam_lock_affected (the target's PENDING
--                                                    previews, its unconsumed tokens and the offboarding token), before
--                                                    require_human_approval.
--           l6a_revoke_previews_and_tokens_seam (replaced)
--                                                    unconsumed tokens of the target (approver or requester) get
--                                                    approval_tokens.revoked_at through lane B's _iam_revoke_locked
--                                                    (reason OFFBOARDED). PENDING previews keep the lane A status REJECTED:
--                                                    tests/layer6-a/identity.test.ts:466 and :473 pin it (see the I2 report;
--                                                    REVOKED is a one-line change here once those two lines change).
--           FK tenant_mode_transitions (tenant_id, trigger_offboarding_id) -> user_offboardings (tenant_id, id)
--                                                    composite, ON DELETE RESTRICT, added NOT VALID then VALIDATEd.
--   Item 7  l6a_dual_to_solo_transition_seam stays 501. tests/layer6-a/identity.test.ts:521 pins 501
--           L6A_INTEGRATION_PENDING and :524 pins "nothing changed". See the I2 report for the exact reasons.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- item 4: the offboarding FK (I2 owns it, not I3)
DO $$
BEGIN
  IF to_regclass('ledger.tenant_mode_transitions') IS NOT NULL AND to_regclass('ledger.user_offboardings') IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'ledger.tenant_mode_transitions'::regclass
                        AND conname = 'tenant_mode_transitions_trigger_offboarding_fkey') THEN
    ALTER TABLE ledger.tenant_mode_transitions
      ADD CONSTRAINT tenant_mode_transitions_trigger_offboarding_fkey
      FOREIGN KEY (tenant_id, trigger_offboarding_id) REFERENCES ledger.user_offboardings (tenant_id, id)
      ON DELETE RESTRICT NOT VALID;
    ALTER TABLE ledger.tenant_mode_transitions VALIDATE CONSTRAINT tenant_mode_transitions_trigger_offboarding_fkey;
  END IF;
END $$;

-- ---------------------------------------------------------------- item 4: previews and tokens of an offboarded user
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
  UPDATE ledger.approval_previews p SET status = 'REJECTED'
   WHERE p.tenant_id = p_tenant_id AND p.id = ANY (v_lk.preview_ids) AND p.status = 'PENDING';
  GET DIAGNOSTICS v_prev = ROW_COUNT;
  SELECT * INTO v_rv FROM ledger._iam_revoke_locked(p_tenant_id, '{}'::uuid[], v_lk.token_ids, 'OFFBOARDED');
  RETURN jsonb_build_object('approval_previews_rejected', v_prev, 'approval_tokens_revoked', v_rv.tokens_revoked);
END;
$function$;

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
$function$;

-- ---------------------------------------------------------------- item 3: bootstrap seeding order
CREATE OR REPLACE FUNCTION ledger.l6a_bootstrap_tenant_owner(p_tenant_id uuid, p_issuer text, p_subject text, p_email_norm text, p_email_verified boolean, p_username text, p_full_name text, p_factor_kind text, p_challenge_sha bytea, p_rp_id text, p_origin text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  t     ledger.tenants;
  v_gi  uuid;
  v_uid uuid;
BEGIN
  IF NOT COALESCE(p_email_verified, false) THEN
    RAISE EXCEPTION 'L6A_EMAIL_NOT_VERIFIED: the OIDC provider did not verify this email' USING ERRCODE = 'L5422';
  END IF;
  UPDATE ledger.tenants x SET owner_bootstrapped_at = now()
   WHERE x.id = p_tenant_id AND x.owner_bootstrapped_at IS NULL
  RETURNING * INTO t;                                                                   -- rank 1
  IF t.id IS NULL THEN
    RAISE EXCEPTION 'L6A_OWNER_ALREADY_BOOTSTRAPPED: the first OWNER of this tenant was already created' USING ERRCODE = 'L5409';
  END IF;
  -- I2 item 3: lane B seeding, once and in a fixed order. 1 default tenant_roles (the users INSERT below resolves the
  -- OWNER's tenant_role_id from them), 2 the initial tenant mode, 3 the system role permissions granted by the new OWNER.
  -- All three are idempotent: when the ALWAYS tenant trigger (trg_tenants_l6b_iam_seed) and the first-OWNER user trigger
  -- already ran them, these calls write nothing.
  PERFORM ledger.iam_seed_tenant_roles(p_tenant_id);
  PERFORM ledger.iam_record_initial_mode(p_tenant_id);
  v_gi := ledger.l6a_find_or_create_identity(p_issuer, p_subject, p_email_norm, p_email_verified);
  INSERT INTO ledger.users (tenant_id, username, full_name, email, role, global_identity_id)
  VALUES (p_tenant_id, p_username, p_full_name, p_email_norm, 'OWNER', v_gi)
  RETURNING id INTO v_uid;
  PERFORM ledger.iam_seed_system_role_permissions(p_tenant_id, v_uid);
  RETURN ledger.l6a_new_enroll_challenge(p_tenant_id, t.environment, v_uid, v_gi, 'BOOTSTRAP_OWNER', p_factor_kind,
                                         p_challenge_sha, p_rp_id, p_origin);
END;
$function$;
