-- ============================================================================
-- 0182 — Layer 6 lane A (identity) part 3: login, closed onboarding, WebAuthn / TOTP / recovery-code factors,
--        step-up, trusted devices, brute-force locks, and authenticate_console_session (replaced, same signature).
--
-- Trust boundary: the gateway (TypeScript, src/layer6/a-identity) verifies the OIDC id_token and the WebAuthn
-- signature through pluggable verifiers (local stubs in this repo) and hands the DB only VERIFIED facts:
-- (issuer, subject, email_verified), (credential_id, new sign_count), a matched TOTP timestep, an HMAC of a recovery
-- code. The DB owns every state rule: single-use challenges with TTL, sign-count clone detection, TOTP replay,
-- lock windows, factor ladder, cooldowns, single-use invitations and codes.
--
-- Function families and who may EXECUTE them:
--   pre-auth   l6a_login_* / l6a_invitation_* / l6a_enroll_complete         il_erp_gateway (no request context yet)
--   platform   l6a_register_oidc_issuer / l6a_bootstrap_tenant_owner / l6a_migrate_legacy_user_to_oidc
--                                                                            il_erp_vendor_admin
--   console    l6a_stepup_* / l6a_enroll_begin / l6a_enroll_totp / l6a_factor_* / l6a_recovery_codes_issue /
--              l6a_trusted_device_* / l6a_invite_user / l6a_invitation_revoke / l6a_identity_lock_unlock /
--              l6a_set_mfa_rollout_grace / l6a_my_identity                  tier roles + il_erp_cpa_auditor; every one
--              calls l6a_console_ctx(): CONSOLE channel + CONSOLE_SESSION credential only (an AGENT key, an MCP call
--              or a REST API key gets 403 MCP_BLOCKED_SECURITY_DOMAIN, torture #40)
-- Persisted failures (failed MFA, clone detection, wrong OOB code) RETURN jsonb {ok:false,...} instead of raising, so the
-- counter / lock / revocation is committed.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ============================================================== internal helpers (guard-only)

CREATE FUNCTION ledger.l6a_factor_rank(p_kind text)
RETURNS integer
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, ledger
AS $$
  SELECT CASE p_kind WHEN 'WEBAUTHN_ROAMING_HW' THEN 3 WHEN 'WEBAUTHN_PLATFORM' THEN 2 WHEN 'TOTP' THEN 1 ELSE 0 END
$$;

-- the console-only gate of every authenticated lane-A function (#40)
CREATE FUNCTION ledger.l6a_console_ctx()
RETURNS ledger.console_sessions
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  s ledger.console_sessions;
BEGIN
  c := ledger.l5_ctx();
  IF c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION' OR c.channel IS DISTINCT FROM 'CONSOLE' THEN
    RAISE EXCEPTION 'MCP_BLOCKED_SECURITY_DOMAIN: identity, MFA and offboarding actions run only from a human console session'
      USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO s FROM ledger.console_sessions x WHERE x.tenant_id = c.tenant_id AND x.id = c.credential_id;
  IF s.id IS NULL OR s.revoked_at IS NOT NULL OR s.session_scope <> 'FULL' THEN
    RAISE EXCEPTION 'SESSION_SCOPE_RESTRICTED: this console session cannot run identity actions' USING ERRCODE = 'L5403';
  END IF;
  RETURN s;
END;
$$;

-- SEAM (lane B): today "may manage IAM" = an active OWNER with a WebAuthn step-up from the last 15 minutes.
-- Lane B replaces the body with the tenant_roles permission check; the signature stays.
CREATE FUNCTION ledger.l6a_assert_can_manage_iam(p_tenant_id uuid, p_actor_user_id uuid, p_console_session_id uuid)
RETURNS void
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  ok boolean;
BEGIN
  SELECT (u.is_active AND u.offboarded_at IS NULL AND u.role = 'OWNER'
          AND s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes') INTO ok
    FROM ledger.users u
    JOIN ledger.console_sessions s ON s.tenant_id = u.tenant_id AND s.id = p_console_session_id AND s.user_id = u.id
   WHERE u.tenant_id = p_tenant_id AND u.id = p_actor_user_id;
  IF NOT COALESCE(ok, false) THEN
    RAISE EXCEPTION 'IAM_FORBIDDEN: identity administration needs an active OWNER with a WebAuthn step-up from the last 15 minutes'
      USING ERRCODE = 'L5403';
  END IF;
END;
$$;

-- SEAM (lane C): security_events does not exist yet. The event is returned to the caller in the jsonb result.
CREATE FUNCTION ledger.l6a_emit_security_event(p_tenant_id uuid, p_event_type text, p_severity text, p_details jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  RETURN jsonb_build_object('event_type', p_event_type, 'severity', p_severity, 'tenant_id', p_tenant_id, 'details', p_details,
                            'delivered', false, 'note', 'INTEGRATION_PENDING: security_events (lane C)');
END;
$$;

CREATE FUNCTION ledger.l6a_auth_locked_until(p_gi uuid, p_tenant_id uuid, p_environment text)
RETURNS timestamptz
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT l.locked_until FROM ledger.identity_auth_locks l
   WHERE l.scope_kind = 'TENANT_MFA' AND l.global_identity_id = p_gi AND l.tenant_id = p_tenant_id
     AND l.environment = p_environment AND l.locked_until > now()
$$;

-- 5 failures in a rolling 15 minutes lock (gi, tenant, environment) for 15 minutes (#13)
CREATE FUNCTION ledger.l6a_record_auth_failure(p_gi uuid, p_tenant_id uuid, p_environment text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  l ledger.identity_auth_locks;
BEGIN
  INSERT INTO ledger.identity_auth_locks AS x (scope_kind, global_identity_id, tenant_id, environment, failed_count, window_started_at)
  VALUES ('TENANT_MFA', p_gi, p_tenant_id, p_environment, 1, now())
  ON CONFLICT (global_identity_id, tenant_id, environment) WHERE scope_kind = 'TENANT_MFA'
  DO UPDATE SET
    failed_count = CASE WHEN x.window_started_at <= now() - INTERVAL '15 minutes' THEN 1 ELSE x.failed_count + 1 END,
    window_started_at = CASE WHEN x.window_started_at <= now() - INTERVAL '15 minutes' THEN now() ELSE x.window_started_at END,
    unlocked_by_user_id = NULL,
    unlock_reason = NULL
  RETURNING * INTO l;
  IF l.failed_count >= 5 AND (l.locked_until IS NULL OR l.locked_until <= now()) THEN
    UPDATE ledger.identity_auth_locks x SET locked_until = now() + INTERVAL '15 minutes'
     WHERE x.id = l.id RETURNING * INTO l;
  END IF;
  RETURN jsonb_build_object('failed_count', l.failed_count, 'locked_until', l.locked_until);
END;
$$;

CREATE FUNCTION ledger.l6a_auth_success(p_gi uuid, p_tenant_id uuid, p_environment text)
RETURNS void
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  UPDATE ledger.identity_auth_locks l SET failed_count = 0, locked_until = NULL, window_started_at = now()
   WHERE l.scope_kind = 'TENANT_MFA' AND l.global_identity_id = p_gi AND l.tenant_id = p_tenant_id
     AND l.environment = p_environment AND (l.failed_count <> 0 OR l.locked_until IS NOT NULL)
$$;

-- bound by (issuer, subject), never by email (#11 / #14)
CREATE FUNCTION ledger.l6a_find_or_create_identity(p_issuer text, p_subject text, p_email_norm text, p_email_verified boolean)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_id uuid;
BEGIN
  IF p_issuer IS NULL OR p_subject IS NULL OR length(p_subject) = 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: issuer and subject are required' USING ERRCODE = 'L5422';
  END IF;
  SELECT g.id INTO v_id FROM ledger.global_identities g WHERE g.oidc_issuer = p_issuer AND g.oidc_subject = p_subject;
  IF v_id IS NULL THEN
    INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
    VALUES (p_issuer, p_subject, p_email_norm, COALESCE(p_email_verified, false))
    ON CONFLICT (oidc_issuer, oidc_subject) DO NOTHING
    RETURNING id INTO v_id;
    IF v_id IS NULL THEN
      SELECT g.id INTO v_id FROM ledger.global_identities g WHERE g.oidc_issuer = p_issuer AND g.oidc_subject = p_subject;
    END IF;
  END IF;
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.l6a_open_session(p_tenant_id uuid, p_environment text, p_user_id uuid, p_method text, p_factor_id uuid,
                                        p_verified_at timestamptz, p_token_hash bytea, p_ip_hash bytea, p_ua_hash bytea,
                                        p_scope text DEFAULT 'FULL')
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_id uuid;
BEGIN
  INSERT INTO ledger.console_sessions (tenant_id, environment, user_id, session_token_hash, mfa_method, mfa_verified_at,
         ip_hash, user_agent_hash, expires_at, session_scope, mfa_factor_id)
  VALUES (p_tenant_id, p_environment, p_user_id, p_token_hash, p_method, p_verified_at, p_ip_hash, p_ua_hash,
          now() + CASE WHEN p_scope = 'FULL' THEN INTERVAL '8 hours' ELSE INTERVAL '30 minutes' END, p_scope, p_factor_id)
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;

-- W3C WebAuthn §6.1.1: a counter of 0 means "no counter" (synced passkeys); otherwise it must grow (#16)
CREATE FUNCTION ledger.l6a_apply_sign_count(p_tenant_id uuid, p_factor_id uuid, p_new_count bigint)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  f   ledger.user_mfa_factors;
  ev  jsonb;
BEGIN
  SELECT * INTO f FROM ledger.user_mfa_factors x WHERE x.tenant_id = p_tenant_id AND x.id = p_factor_id FOR UPDATE;
  IF p_new_count IS NULL OR p_new_count < 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: sign_count must be >= 0' USING ERRCODE = 'L5422';
  END IF;
  IF COALESCE(f.sign_count, 0) > 0 AND p_new_count <= f.sign_count THEN
    PERFORM set_config('il_erp.l6a_factor_revoke_ctx', 'CLONE_DETECTED', true);
    UPDATE ledger.user_mfa_factors x SET revoked_at = now(), revoked_reason = 'MFA_CLONE_DETECTED', is_primary = false
     WHERE x.tenant_id = f.tenant_id AND x.id = f.id;
    PERFORM set_config('il_erp.l6a_factor_revoke_ctx', '', true);
    ev := ledger.l6a_emit_security_event(f.tenant_id, 'MFA_CLONE_DETECTED', 'CRITICAL',
            jsonb_build_object('factor_id', f.id, 'user_id', f.user_id, 'stored_sign_count', f.sign_count,
                               'presented_sign_count', p_new_count));
    RETURN jsonb_build_object('ok', false, 'reason', 'MFA_CLONE_DETECTED', 'security_event', ev);
  END IF;
  UPDATE ledger.user_mfa_factors x SET sign_count = GREATEST(COALESCE(x.sign_count, 0), p_new_count), last_used_at = now()
   WHERE x.tenant_id = f.tenant_id AND x.id = f.id;
  RETURN jsonb_build_object('ok', true);
END;
$$;

-- consume a LOGIN challenge (single use, TTL) and load the bound identity
CREATE FUNCTION ledger.l6a_consume_challenge(p_challenge_sha bytea, p_purpose text)
RETURNS ledger.webauthn_challenges
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  ch ledger.webauthn_challenges;
BEGIN
  UPDATE ledger.webauthn_challenges w SET consumed_at = now()
   WHERE w.challenge_sha256 = p_challenge_sha AND w.purpose = p_purpose AND w.consumed_at IS NULL AND w.expires_at > now()
  RETURNING * INTO ch;
  IF ch.id IS NULL THEN
    RAISE EXCEPTION 'CHALLENGE_INVALID: unknown, already used or expired challenge' USING ERRCODE = 'L5401';
  END IF;
  RETURN ch;
END;
$$;

-- the login target: an active, non-offboarded user of this tenant bound to this identity
CREATE FUNCTION ledger.l6a_login_user(p_gi uuid, p_tenant_id uuid, p_environment text)
RETURNS ledger.users
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u ledger.users;
BEGIN
  SELECT x.* INTO u FROM ledger.users x JOIN ledger.tenants t ON t.id = x.tenant_id
   WHERE x.tenant_id = p_tenant_id AND x.global_identity_id = p_gi AND t.environment = p_environment;
  IF u.id IS NULL OR NOT u.is_active OR u.offboarded_at IS NOT NULL OR u.is_system
     OR (u.access_valid_until IS NOT NULL AND u.access_valid_until <= now()) THEN
    RAISE EXCEPTION 'AUTH_INVALID: no active user for this identity in this tenant' USING ERRCODE = 'L5401';
  END IF;
  RETURN u;
END;
$$;

-- ============================================================== platform (vendor admin)

CREATE FUNCTION ledger.l6a_register_oidc_issuer(p_issuer text, p_jwks_uri text, p_allowed_for_tenant_id uuid DEFAULT NULL,
                                                 p_pinned_jwks_sha256 bytea DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  INSERT INTO ledger.oidc_issuers (issuer, jwks_uri, allowed_for_tenant_id, pinned_jwks_sha256)
  VALUES (p_issuer, p_jwks_uri, p_allowed_for_tenant_id, p_pinned_jwks_sha256);
END;
$$;

CREATE FUNCTION ledger.l6a_new_enroll_challenge(p_tenant_id uuid, p_environment text, p_user_id uuid, p_gi uuid,
                                                p_via text, p_kind text, p_challenge_sha bytea, p_rp_id text, p_origin text,
                                                p_recovery_request_id uuid DEFAULT NULL, p_console_session_id uuid DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_id  uuid;
  v_exp timestamptz := now() + INTERVAL '3 minutes';
BEGIN
  IF p_kind NOT IN ('WEBAUTHN_ROAMING_HW','WEBAUTHN_PLATFORM') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: a WebAuthn enrolment needs WEBAUTHN_ROAMING_HW or WEBAUTHN_PLATFORM' USING ERRCODE = 'L5422';
  END IF;
  INSERT INTO ledger.webauthn_challenges (challenge_sha256, purpose, global_identity_id, tenant_id, environment, user_id,
         enroll_via, enroll_factor_kind, recovery_request_id, console_session_id, rp_id, origin, expires_at)
  VALUES (p_challenge_sha, 'MFA_ENROLL', p_gi, p_tenant_id, p_environment, p_user_id, p_via, p_kind, p_recovery_request_id,
          p_console_session_id, p_rp_id, p_origin, v_exp)
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('challenge_id', v_id, 'enroll_via', p_via, 'factor_kind', p_kind, 'expires_at', v_exp,
                            'user_id', p_user_id, 'tenant_id', p_tenant_id);
END;
$$;

-- the first OWNER of a tenant, exactly once (#15)
CREATE FUNCTION ledger.l6a_bootstrap_tenant_owner(p_tenant_id uuid, p_issuer text, p_subject text, p_email_norm text,
                                                   p_email_verified boolean, p_username text, p_full_name text,
                                                   p_factor_kind text, p_challenge_sha bytea, p_rp_id text, p_origin text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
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
  v_gi := ledger.l6a_find_or_create_identity(p_issuer, p_subject, p_email_norm, p_email_verified);
  INSERT INTO ledger.users (tenant_id, username, full_name, email, role, global_identity_id)
  VALUES (p_tenant_id, p_username, p_full_name, p_email_norm, 'OWNER', v_gi)
  RETURNING id INTO v_uid;
  -- SEAM (lane B): seed the default tenant_roles for the new tenant here
  RETURN ledger.l6a_new_enroll_challenge(p_tenant_id, t.environment, v_uid, v_gi, 'BOOTSTRAP_OWNER', p_factor_kind,
                                         p_challenge_sha, p_rp_id, p_origin);
END;
$$;

-- a pre-L6 user (no identity) is bound to an OIDC identity once, by the vendor (#15 legacy migration)
CREATE FUNCTION ledger.l6a_migrate_legacy_user_to_oidc(p_tenant_id uuid, p_user_id uuid, p_issuer text, p_subject text,
                                                        p_email_norm text, p_email_verified boolean, p_factor_kind text,
                                                        p_challenge_sha bytea, p_rp_id text, p_origin text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u    ledger.users;
  v_gi uuid;
  v_env text;
BEGIN
  IF NOT COALESCE(p_email_verified, false) THEN
    RAISE EXCEPTION 'L6A_EMAIL_NOT_VERIFIED: the OIDC provider did not verify this email' USING ERRCODE = 'L5422';
  END IF;
  SELECT environment INTO v_env FROM ledger.tenants WHERE id = p_tenant_id FOR NO KEY UPDATE;            -- rank 1
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = p_tenant_id AND x.id = p_user_id FOR UPDATE;  -- rank 2
  IF u.id IS NULL OR NOT u.is_active OR u.is_system OR u.offboarded_at IS NOT NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: active user %', p_user_id USING ERRCODE = 'P0002';
  END IF;
  IF u.global_identity_id IS NOT NULL THEN
    RAISE EXCEPTION 'L6A_ALREADY_BOUND: this user is already bound to an OIDC identity' USING ERRCODE = 'L5409';
  END IF;
  v_gi := ledger.l6a_find_or_create_identity(p_issuer, p_subject, p_email_norm, p_email_verified);
  UPDATE ledger.users x SET global_identity_id = v_gi WHERE x.tenant_id = p_tenant_id AND x.id = p_user_id;
  RETURN ledger.l6a_new_enroll_challenge(p_tenant_id, v_env, p_user_id, v_gi, 'INVITATION', p_factor_kind,
                                         p_challenge_sha, p_rp_id, p_origin);
END;
$$;

-- ============================================================== pre-auth: login

CREATE FUNCTION ledger.l6a_login_begin(p_issuer text, p_subject text, p_tenant_id uuid, p_environment text,
                                       p_challenge_sha bytea, p_rp_id text, p_origin text, p_ttl_seconds integer DEFAULT 180)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  g      ledger.global_identities;
  u      ledger.users;
  v_lock timestamptz;
  v_exp  timestamptz := now() + make_interval(secs => LEAST(GREATEST(COALESCE(p_ttl_seconds, 180), 1), 180));
  v_ch   uuid;
  v_fac  jsonb;
  v_rkv  integer;
BEGIN
  SELECT * INTO g FROM ledger.global_identities x WHERE x.oidc_issuer = p_issuer AND x.oidc_subject = p_subject;
  IF g.id IS NULL OR g.is_suspended THEN
    RAISE EXCEPTION 'AUTH_INVALID: unknown or suspended identity' USING ERRCODE = 'L5401';
  END IF;
  u := ledger.l6a_login_user(g.id, p_tenant_id, p_environment);
  v_lock := ledger.l6a_auth_locked_until(g.id, p_tenant_id, p_environment);
  IF v_lock IS NOT NULL THEN
    RAISE EXCEPTION 'L6A_AUTH_LOCKED: too many failed MFA attempts; locked until %', v_lock USING ERRCODE = 'L5429';
  END IF;
  INSERT INTO ledger.webauthn_challenges (challenge_sha256, purpose, global_identity_id, tenant_id, environment, user_id,
         rp_id, origin, expires_at)
  VALUES (p_challenge_sha, 'LOGIN', g.id, p_tenant_id, p_environment, u.id, p_rp_id, p_origin, v_exp)
  RETURNING id INTO v_ch;
  SELECT COALESCE(jsonb_agg(jsonb_build_object('factor_id', f.id, 'factor_kind', f.factor_kind,
                    'credential_id', encode(f.credential_id, 'base64'),
                    'totp_secret_enc', encode(f.totp_secret_enc, 'base64'), 'totp_key_version', f.totp_key_version)
                  ORDER BY f.id), '[]'::jsonb) INTO v_fac
    FROM ledger.user_mfa_factors f
   WHERE f.tenant_id = p_tenant_id AND f.user_id = u.id AND f.revoked_at IS NULL;
  SELECT b.hmac_key_version INTO v_rkv FROM ledger.mfa_recovery_batches b
   WHERE b.tenant_id = p_tenant_id AND b.user_id = u.id AND b.revoked_at IS NULL AND b.expires_at > now();
  RETURN jsonb_build_object('challenge_id', v_ch, 'expires_at', v_exp, 'user_id', u.id, 'tenant_id', p_tenant_id,
                            'environment', p_environment, 'factors', v_fac, 'recovery_hmac_key_version', v_rkv);
END;
$$;

CREATE FUNCTION ledger.l6a_login_complete_webauthn(p_challenge_sha bytea, p_credential_id bytea, p_sign_count bigint,
                                                   p_session_token_hash bytea, p_ip_hash bytea, p_ua_hash bytea,
                                                   p_trust_device_token_hash bytea DEFAULT NULL,
                                                   p_trust_device_label text DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  ch    ledger.webauthn_challenges;
  f     ledger.user_mfa_factors;
  r     jsonb;
  v_sid uuid;
  v_dev uuid;
BEGIN
  ch := ledger.l6a_consume_challenge(p_challenge_sha, 'LOGIN');
  IF ledger.l6a_auth_locked_until(ch.global_identity_id, ch.tenant_id, ch.environment) IS NOT NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'L6A_AUTH_LOCKED');
  END IF;
  -- the factor must be registered IN THIS TENANT for THIS user (#18: no cross-tenant factor reuse)
  SELECT * INTO f FROM ledger.user_mfa_factors x
   WHERE x.tenant_id = ch.tenant_id AND x.user_id = ch.user_id AND x.credential_id = p_credential_id
     AND x.revoked_at IS NULL AND x.factor_kind <> 'TOTP';
  IF f.id IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'MFA_FAILED',
                              'lock', ledger.l6a_record_auth_failure(ch.global_identity_id, ch.tenant_id, ch.environment));
  END IF;
  r := ledger.l6a_apply_sign_count(ch.tenant_id, f.id, p_sign_count);
  IF NOT (r ->> 'ok')::boolean THEN
    RETURN r || jsonb_build_object('lock', ledger.l6a_record_auth_failure(ch.global_identity_id, ch.tenant_id, ch.environment));
  END IF;
  PERFORM ledger.l6a_auth_success(ch.global_identity_id, ch.tenant_id, ch.environment);
  v_sid := ledger.l6a_open_session(ch.tenant_id, ch.environment, ch.user_id, 'WEBAUTHN', f.id, now(),
                                   p_session_token_hash, p_ip_hash, p_ua_hash);
  IF p_trust_device_token_hash IS NOT NULL THEN
    INSERT INTO ledger.trusted_devices (tenant_id, user_id, device_token_hash, device_label, trusted_via_mfa_factor_id, expires_at)
    VALUES (ch.tenant_id, ch.user_id, p_trust_device_token_hash, COALESCE(p_trust_device_label, 'device'), f.id,
            now() + INTERVAL '30 days')
    RETURNING id INTO v_dev;
  END IF;
  RETURN jsonb_build_object('ok', true, 'console_session_id', v_sid, 'tenant_id', ch.tenant_id, 'environment', ch.environment,
                            'user_id', ch.user_id, 'factor_id', f.id, 'trusted_device_id', v_dev);
END;
$$;

-- TOTP: the gateway matched the code against the decrypted secret and passes the matched timestep (NULL = no match).
-- A timestep at or below the last accepted one is a replay (#20).
CREATE FUNCTION ledger.l6a_login_complete_totp(p_challenge_sha bytea, p_factor_id uuid, p_matched_timestep bigint,
                                               p_session_token_hash bytea, p_ip_hash bytea, p_ua_hash bytea)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  ch    ledger.webauthn_challenges;
  f     ledger.user_mfa_factors;
  v_sid uuid;
BEGIN
  ch := ledger.l6a_consume_challenge(p_challenge_sha, 'LOGIN');
  IF ledger.l6a_auth_locked_until(ch.global_identity_id, ch.tenant_id, ch.environment) IS NOT NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'L6A_AUTH_LOCKED');
  END IF;
  SELECT * INTO f FROM ledger.user_mfa_factors x
   WHERE x.tenant_id = ch.tenant_id AND x.user_id = ch.user_id AND x.id = p_factor_id
     AND x.revoked_at IS NULL AND x.factor_kind = 'TOTP'
   FOR UPDATE;
  IF f.id IS NULL OR p_matched_timestep IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'MFA_FAILED',
                              'lock', ledger.l6a_record_auth_failure(ch.global_identity_id, ch.tenant_id, ch.environment));
  END IF;
  IF f.totp_last_timestep IS NOT NULL AND p_matched_timestep <= f.totp_last_timestep THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'TOTP_REPLAY',
                              'lock', ledger.l6a_record_auth_failure(ch.global_identity_id, ch.tenant_id, ch.environment));
  END IF;
  UPDATE ledger.user_mfa_factors x SET totp_last_timestep = p_matched_timestep, last_used_at = now()
   WHERE x.tenant_id = f.tenant_id AND x.id = f.id;
  PERFORM ledger.l6a_auth_success(ch.global_identity_id, ch.tenant_id, ch.environment);
  v_sid := ledger.l6a_open_session(ch.tenant_id, ch.environment, ch.user_id, 'TOTP', f.id, now(),
                                   p_session_token_hash, p_ip_hash, p_ua_hash);
  RETURN jsonb_build_object('ok', true, 'console_session_id', v_sid, 'tenant_id', ch.tenant_id, 'environment', ch.environment,
                            'user_id', ch.user_id, 'factor_id', f.id);
END;
$$;

-- a recovery code opens a MFA_RECOVERY_ONLY session and nothing else (#20)
CREATE FUNCTION ledger.l6a_login_complete_recovery_code(p_challenge_sha bytea, p_code_hmac bytea,
                                                        p_session_token_hash bytea, p_ip_hash bytea, p_ua_hash bytea)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  ch    ledger.webauthn_challenges;
  v_cid uuid;
  v_sid uuid;
BEGIN
  ch := ledger.l6a_consume_challenge(p_challenge_sha, 'LOGIN');
  IF ledger.l6a_auth_locked_until(ch.global_identity_id, ch.tenant_id, ch.environment) IS NOT NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'L6A_AUTH_LOCKED');
  END IF;
  UPDATE ledger.user_recovery_codes rc SET consumed_at = now()
    FROM ledger.mfa_recovery_batches b
   WHERE rc.tenant_id = ch.tenant_id AND rc.user_id = ch.user_id AND rc.code_hmac = p_code_hmac
     AND rc.consumed_at IS NULL AND rc.revoked_at IS NULL
     AND b.tenant_id = rc.tenant_id AND b.id = rc.batch_id AND b.revoked_at IS NULL AND b.expires_at > now()
  RETURNING rc.id INTO v_cid;
  IF v_cid IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'MFA_FAILED',
                              'lock', ledger.l6a_record_auth_failure(ch.global_identity_id, ch.tenant_id, ch.environment));
  END IF;
  PERFORM ledger.l6a_auth_success(ch.global_identity_id, ch.tenant_id, ch.environment);
  v_sid := ledger.l6a_open_session(ch.tenant_id, ch.environment, ch.user_id, 'RECOVERY_CODE', NULL, now(),
                                   p_session_token_hash, p_ip_hash, p_ua_hash, 'MFA_RECOVERY_ONLY');
  RETURN jsonb_build_object('ok', true, 'console_session_id', v_sid, 'session_scope', 'MFA_RECOVERY_ONLY',
                            'tenant_id', ch.tenant_id, 'user_id', ch.user_id);
END;
$$;

-- a trusted device skips the second factor. The session keeps the ORIGINAL verification time (device creation), so it
-- is never a "fresh WebAuthn": step-up stays mandatory for minting and for Tier 3.
CREATE FUNCTION ledger.l6a_login_trusted_device(p_challenge_sha bytea, p_device_token_hash bytea,
                                                p_session_token_hash bytea, p_ip_hash bytea, p_ua_hash bytea)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  ch    ledger.webauthn_challenges;
  d     ledger.trusted_devices;
  f     ledger.user_mfa_factors;
  v_sid uuid;
BEGIN
  ch := ledger.l6a_consume_challenge(p_challenge_sha, 'LOGIN');
  IF ledger.l6a_auth_locked_until(ch.global_identity_id, ch.tenant_id, ch.environment) IS NOT NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'L6A_AUTH_LOCKED');
  END IF;
  SELECT * INTO d FROM ledger.trusted_devices x
   WHERE x.device_token_hash = p_device_token_hash AND x.tenant_id = ch.tenant_id AND x.user_id = ch.user_id
     AND x.revoked_at IS NULL AND x.expires_at > now();
  SELECT * INTO f FROM ledger.user_mfa_factors x
   WHERE x.tenant_id = d.tenant_id AND x.id = d.trusted_via_mfa_factor_id AND x.revoked_at IS NULL;
  IF d.id IS NULL OR f.id IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'TRUSTED_DEVICE_INVALID',
                              'lock', ledger.l6a_record_auth_failure(ch.global_identity_id, ch.tenant_id, ch.environment));
  END IF;
  PERFORM ledger.l6a_auth_success(ch.global_identity_id, ch.tenant_id, ch.environment);
  v_sid := ledger.l6a_open_session(ch.tenant_id, ch.environment, ch.user_id,
                                   CASE WHEN f.factor_kind = 'TOTP' THEN 'TOTP' ELSE 'WEBAUTHN' END, f.id, d.created_at,
                                   p_session_token_hash, p_ip_hash, p_ua_hash);
  RETURN jsonb_build_object('ok', true, 'console_session_id', v_sid, 'tenant_id', ch.tenant_id, 'environment', ch.environment,
                            'user_id', ch.user_id, 'mfa_verified_at', d.created_at);
END;
$$;

-- ============================================================== pre-auth: closed onboarding (#14, #15)

CREATE FUNCTION ledger.l6a_invitation_peek(p_token_hash bytea)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  i ledger.user_invitations;
BEGIN
  SELECT * INTO i FROM ledger.user_invitations x WHERE x.token_hash = p_token_hash;
  IF i.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: invitation' USING ERRCODE = 'P0002';
  END IF;
  -- read-only: a GET (link preview, mail scanner) never consumes or changes the invitation
  RETURN jsonb_build_object('invitation_id', i.id,
                            'status', CASE WHEN i.status = 'PENDING' AND i.expires_at <= now() THEN 'EXPIRED' ELSE i.status END,
                            'expected_oidc_issuer', i.expected_oidc_issuer, 'target_role', i.target_role,
                            'email_hint', regexp_replace(i.email_norm, '^(.).*(@.*)$', '\1***\2'),
                            'expires_at', i.expires_at);
END;
$$;

CREATE FUNCTION ledger.l6a_invitation_accept(p_token_hash bytea, p_issuer text, p_subject text, p_email_norm text,
                                             p_email_verified boolean, p_oob_code_hash bytea, p_factor_kind text,
                                             p_challenge_sha bytea, p_rp_id text, p_origin text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  i     ledger.user_invitations;
  v_gi  uuid;
  v_uid uuid;
  v_eng uuid;
  v_att smallint;
BEGIN
  SELECT x.tenant_id INTO i.tenant_id FROM ledger.user_invitations x WHERE x.token_hash = p_token_hash;
  IF i.tenant_id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: invitation' USING ERRCODE = 'P0002';
  END IF;
  PERFORM 1 FROM ledger.tenants t WHERE t.id = i.tenant_id FOR NO KEY UPDATE;                       -- rank 1
  SELECT * INTO i FROM ledger.user_invitations x WHERE x.token_hash = p_token_hash FOR UPDATE;      -- rank 41
  IF i.status <> 'PENDING' THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'INVITATION_' || i.status);
  END IF;
  IF i.expires_at <= now() THEN
    UPDATE ledger.user_invitations x SET status = 'EXPIRED' WHERE x.tenant_id = i.tenant_id AND x.id = i.id;
    RETURN jsonb_build_object('ok', false, 'reason', 'INVITATION_EXPIRED');
  END IF;
  IF NOT COALESCE(ledger._l5_ct_equal(i.oob_code_hash, p_oob_code_hash), false) THEN
    v_att := i.oob_attempts + 1;
    UPDATE ledger.user_invitations x
       SET oob_attempts = v_att,
           status = CASE WHEN v_att >= 5 THEN 'REVOKED' ELSE x.status END,
           revoked_at = CASE WHEN v_att >= 5 THEN now() ELSE x.revoked_at END
     WHERE x.tenant_id = i.tenant_id AND x.id = i.id;
    RETURN jsonb_build_object('ok', false, 'reason', CASE WHEN v_att >= 5 THEN 'INVITATION_REVOKED_OOB_LIMIT' ELSE 'OOB_CODE_WRONG' END,
                              'oob_attempts', v_att);
  END IF;
  IF p_issuer IS DISTINCT FROM i.expected_oidc_issuer THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'OIDC_ISSUER_MISMATCH');
  END IF;
  IF NOT COALESCE(p_email_verified, false) THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'EMAIL_NOT_VERIFIED');
  END IF;
  IF lower(btrim(p_email_norm)) IS DISTINCT FROM i.email_norm THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'EMAIL_MISMATCH');
  END IF;
  v_gi := ledger.l6a_find_or_create_identity(p_issuer, p_subject, i.email_norm, true);
  IF EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = i.tenant_id AND u.global_identity_id = v_gi) THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'IDENTITY_ALREADY_IN_TENANT');
  END IF;
  INSERT INTO ledger.users (tenant_id, username, full_name, email, role, created_by, global_identity_id)
  VALUES (i.tenant_id, i.target_username, i.target_full_name, i.email_norm, i.target_role, i.invited_by, v_gi)
  RETURNING id INTO v_uid;
  IF i.target_role = 'CPA_AUDITOR' THEN
    INSERT INTO ledger.cpa_engagements (tenant_id, user_id, engagement_ref, starts_at, ends_at, allowed_scopes, granted_by)
    VALUES (i.tenant_id, v_uid, COALESCE(i.cpa_engagement_ref, 'INV-' || left(i.id::text, 8)), now(),
            i.cpa_engagement_expires_at, i.cpa_allowed_scopes, i.invited_by)
    RETURNING id INTO v_eng;
  END IF;
  UPDATE ledger.user_invitations x SET status = 'ACCEPTED', accepted_at = now(), accepted_user_id = v_uid
   WHERE x.tenant_id = i.tenant_id AND x.id = i.id;
  RETURN jsonb_build_object('ok', true, 'user_id', v_uid, 'cpa_engagement_id', v_eng)
         || ledger.l6a_new_enroll_challenge(i.tenant_id, i.environment, v_uid, v_gi, 'INVITATION', p_factor_kind,
                                            p_challenge_sha, p_rp_id, p_origin);
END;
$$;

-- every WebAuthn enrolment ends here (invitation, bootstrap, legacy migration, recovery, or a FULL console session)
CREATE FUNCTION ledger.l6a_enroll_complete(p_challenge_sha bytea, p_credential_id bytea, p_public_key_cose bytea, p_aaguid uuid,
                                           p_attestation_fmt text, p_attestation_verified boolean, p_mds_status text,
                                           p_backup_eligible boolean, p_backup_state boolean, p_sign_count bigint,
                                           p_friendly_name text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  ch     ledger.webauthn_challenges;
  s      ledger.console_sessions;
  rr     ledger.mfa_recovery_requests;
  v_fid  uuid;
  v_mint timestamptz := now();
  v_prim boolean;
  v_by   uuid;
BEGIN
  ch := ledger.l6a_consume_challenge(p_challenge_sha, 'MFA_ENROLL');
  v_by := ch.user_id;
  IF ch.console_session_id IS NOT NULL THEN
    SELECT * INTO s FROM ledger.console_sessions x WHERE x.tenant_id = ch.tenant_id AND x.id = ch.console_session_id;
    IF s.revoked_at IS NOT NULL OR s.expires_at <= now() THEN
      RAISE EXCEPTION 'SESSION_EXPIRED: the enrolling console session ended' USING ERRCODE = 'L5401';
    END IF;
  END IF;
  PERFORM 1 FROM ledger.users u WHERE u.tenant_id = ch.tenant_id AND u.id = ch.user_id AND u.is_active AND u.offboarded_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'AUTH_INVALID: user not active' USING ERRCODE = 'L5401';
  END IF;
  IF ch.enroll_via = 'OWNER_RECOVERY' THEN
    SELECT * INTO rr FROM ledger.mfa_recovery_requests x
     WHERE x.tenant_id = ch.tenant_id AND x.id = ch.recovery_request_id FOR UPDATE;                              -- rank 40
    IF NOT COALESCE(rr.status = 'READY_TO_ENROLL' AND rr.expires_at > now() AND now() >= rr.cooldown_until, false) THEN
      RAISE EXCEPTION 'L6A_RECOVERY_NOT_READY: recovery request is % (cooldown until %)', rr.status, rr.cooldown_until
        USING ERRCODE = 'L5409';
    END IF;
    v_mint := GREATEST(rr.mint_eligible_after, now());
  END IF;
  SELECT NOT EXISTS (SELECT 1 FROM ledger.user_mfa_factors f WHERE f.tenant_id = ch.tenant_id AND f.user_id = ch.user_id
                       AND f.is_primary AND f.revoked_at IS NULL) INTO v_prim;
  -- WEBAUTHN_ROAMING_HW requires verified attestation, FIDO_CERTIFIED and backup_eligible = false (CHECK, #17)
  INSERT INTO ledger.user_mfa_factors (tenant_id, environment, user_id, factor_kind, rp_id, credential_id, public_key_cose,
         aaguid, attestation_fmt, attestation_verified, mds_status, backup_eligible, backup_state, sign_count, friendly_name,
         is_primary, enrolled_via, mint_eligible_after, enrolled_by)
  VALUES (ch.tenant_id, ch.environment, ch.user_id, ch.enroll_factor_kind, ch.rp_id, p_credential_id, p_public_key_cose,
          p_aaguid, p_attestation_fmt, COALESCE(p_attestation_verified, false), p_mds_status, p_backup_eligible, p_backup_state,
          COALESCE(p_sign_count, 0), COALESCE(NULLIF(btrim(p_friendly_name), ''), 'security key'), v_prim, ch.enroll_via,
          v_mint, v_by)
  RETURNING id INTO v_fid;
  IF ch.enroll_via = 'OWNER_RECOVERY' THEN
    UPDATE ledger.mfa_recovery_requests x SET status = 'COMPLETED', enrolled_mfa_factor_id = v_fid, completed_at = now()
     WHERE x.tenant_id = rr.tenant_id AND x.id = rr.id;
    -- the lost factors are revoked now that a replacement exists
    UPDATE ledger.user_mfa_factors f SET revoked_at = now(), revoked_reason = 'REPLACED_BY_MFA_RECOVERY', is_primary = false
     WHERE f.tenant_id = ch.tenant_id AND f.user_id = ch.user_id AND f.id <> v_fid AND f.revoked_at IS NULL;
    UPDATE ledger.user_mfa_factors f SET is_primary = true
     WHERE f.tenant_id = ch.tenant_id AND f.id = v_fid AND NOT f.is_primary;
  END IF;
  RETURN jsonb_build_object('ok', true, 'factor_id', v_fid, 'factor_kind', ch.enroll_factor_kind, 'enrolled_via', ch.enroll_via,
                            'mint_eligible_after', v_mint, 'is_primary', v_prim OR ch.enroll_via = 'OWNER_RECOVERY');
END;
$$;

-- ============================================================== console: step-up, enrolment, factors, devices

CREATE FUNCTION ledger.l6a_stepup_begin(p_challenge_sha bytea, p_rp_id text, p_origin text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s     ledger.console_sessions := ledger.l6a_console_ctx();
  v_id  uuid;
  v_exp timestamptz := now() + INTERVAL '3 minutes';
  v_gi  uuid;
BEGIN
  SELECT u.global_identity_id INTO v_gi FROM ledger.users u WHERE u.tenant_id = s.tenant_id AND u.id = s.user_id;
  INSERT INTO ledger.webauthn_challenges (challenge_sha256, purpose, global_identity_id, tenant_id, environment, user_id,
         console_session_id, rp_id, origin, expires_at)
  VALUES (p_challenge_sha, 'APPROVAL_MINT', v_gi, s.tenant_id, s.environment, s.user_id, s.id, p_rp_id, p_origin, v_exp)
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('challenge_id', v_id, 'expires_at', v_exp);
END;
$$;

CREATE FUNCTION ledger.l6a_stepup_complete_webauthn(p_challenge_sha bytea, p_credential_id bytea, p_sign_count bigint)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s  ledger.console_sessions := ledger.l6a_console_ctx();
  ch ledger.webauthn_challenges;
  f  ledger.user_mfa_factors;
  r  jsonb;
BEGIN
  ch := ledger.l6a_consume_challenge(p_challenge_sha, 'APPROVAL_MINT');
  IF ch.console_session_id IS DISTINCT FROM s.id THEN
    RAISE EXCEPTION 'CHALLENGE_INVALID: challenge belongs to another session' USING ERRCODE = 'L5401';
  END IF;
  SELECT * INTO f FROM ledger.user_mfa_factors x
   WHERE x.tenant_id = s.tenant_id AND x.user_id = s.user_id AND x.credential_id = p_credential_id
     AND x.revoked_at IS NULL AND x.factor_kind <> 'TOTP';
  IF f.id IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'MFA_FAILED')
        || jsonb_build_object('lock', ledger.l6a_record_auth_failure(ch.global_identity_id, s.tenant_id, s.environment));
  END IF;
  r := ledger.l6a_apply_sign_count(s.tenant_id, f.id, p_sign_count);
  IF NOT (r ->> 'ok')::boolean THEN
    RETURN r || jsonb_build_object('lock', ledger.l6a_record_auth_failure(ch.global_identity_id, s.tenant_id, s.environment));
  END IF;
  UPDATE ledger.console_sessions x SET stepup_method = 'WEBAUTHN', stepup_verified_at = now(), stepup_factor_id = f.id
   WHERE x.tenant_id = s.tenant_id AND x.id = s.id;
  RETURN jsonb_build_object('ok', true, 'factor_id', f.id, 'factor_kind', f.factor_kind, 'stepup_verified_at', now());
END;
$$;

-- anti-downgrade ladder (#19): a session can enrol only a factor of the same or a lower rank than the factor that
-- verified it (HW 3 > PLATFORM 2 > TOTP 1). A TOTP session can never add a passkey.
CREATE FUNCTION ledger.l6a_enroll_begin(p_factor_kind text, p_challenge_sha bytea, p_rp_id text, p_origin text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s     ledger.console_sessions := ledger.l6a_console_ctx();
  v_k   text;
  v_via text;
  v_gi  uuid;
BEGIN
  SELECT f.factor_kind INTO v_k FROM ledger.user_mfa_factors f
   WHERE f.tenant_id = s.tenant_id AND f.id = COALESCE(s.stepup_factor_id, s.mfa_factor_id) AND f.revoked_at IS NULL;
  IF v_k IS NULL THEN
    RAISE EXCEPTION 'L6A_ENROLL_NEEDS_FACTOR_SESSION: enrol a new factor from a session verified by an enrolled factor'
      USING ERRCODE = 'L5403';
  END IF;
  IF ledger.l6a_factor_rank(p_factor_kind) > ledger.l6a_factor_rank(v_k) THEN
    RAISE EXCEPTION 'L6A_MFA_DOWNGRADE_BLOCKED: a % session cannot enrol a % factor', v_k, p_factor_kind USING ERRCODE = 'L5403';
  END IF;
  v_via := CASE v_k WHEN 'WEBAUTHN_ROAMING_HW' THEN 'EXISTING_WEBAUTHN_HW' ELSE 'EXISTING_WEBAUTHN_PLATFORM' END;
  SELECT u.global_identity_id INTO v_gi FROM ledger.users u WHERE u.tenant_id = s.tenant_id AND u.id = s.user_id;
  RETURN ledger.l6a_new_enroll_challenge(s.tenant_id, s.environment, s.user_id, v_gi, v_via, p_factor_kind,
                                         p_challenge_sha, p_rp_id, p_origin, NULL, s.id);
END;
$$;

CREATE FUNCTION ledger.l6a_enroll_totp(p_secret_enc bytea, p_key_version integer, p_matched_timestep bigint, p_friendly_name text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s     ledger.console_sessions := ledger.l6a_console_ctx();
  v_k   text;
  v_fid uuid;
BEGIN
  SELECT f.factor_kind INTO v_k FROM ledger.user_mfa_factors f
   WHERE f.tenant_id = s.tenant_id AND f.id = COALESCE(s.stepup_factor_id, s.mfa_factor_id) AND f.revoked_at IS NULL;
  IF v_k IS NULL THEN
    RAISE EXCEPTION 'L6A_ENROLL_NEEDS_FACTOR_SESSION: enrol a new factor from a session verified by an enrolled factor'
      USING ERRCODE = 'L5403';
  END IF;
  IF p_matched_timestep IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: the confirmation code did not match' USING ERRCODE = 'L5422';
  END IF;
  INSERT INTO ledger.user_mfa_factors (tenant_id, environment, user_id, factor_kind, totp_secret_enc, totp_key_version,
         totp_last_timestep, friendly_name, enrolled_via, enrolled_by)
  VALUES (s.tenant_id, s.environment, s.user_id, 'TOTP', p_secret_enc, p_key_version, p_matched_timestep,
          COALESCE(NULLIF(btrim(p_friendly_name), ''), 'authenticator app'),
          CASE v_k WHEN 'WEBAUTHN_ROAMING_HW' THEN 'EXISTING_WEBAUTHN_HW' ELSE 'EXISTING_WEBAUTHN_PLATFORM' END, s.user_id)
  RETURNING id INTO v_fid;
  RETURN jsonb_build_object('ok', true, 'factor_id', v_fid);
END;
$$;

CREATE FUNCTION ledger.l6a_factor_revoke(p_factor_id uuid, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
BEGIN
  IF p_reason IS NULL OR length(btrim(p_reason)) < 3 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: a reason is required' USING ERRCODE = 'L5422';
  END IF;
  PERFORM 1 FROM ledger.users u WHERE u.tenant_id = s.tenant_id AND u.id = s.user_id FOR SHARE;              -- rank 2
  PERFORM 1 FROM ledger.user_mfa_factors f WHERE f.tenant_id = s.tenant_id AND f.user_id = s.user_id
     AND f.revoked_at IS NULL ORDER BY f.id FOR UPDATE;                                                          -- rank 40
  UPDATE ledger.user_mfa_factors f SET revoked_at = now(), revoked_reason = btrim(p_reason), is_primary = false
   WHERE f.tenant_id = s.tenant_id AND f.user_id = s.user_id AND f.id = p_factor_id AND f.revoked_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: factor %', p_factor_id USING ERRCODE = 'P0002';
  END IF;
  -- sessions verified by that factor end with it; trusted devices made with it too
  UPDATE ledger.console_sessions x SET revoked_at = now()
   WHERE x.tenant_id = s.tenant_id AND (x.mfa_factor_id = p_factor_id OR x.stepup_factor_id = p_factor_id) AND x.revoked_at IS NULL;
  UPDATE ledger.trusted_devices d SET revoked_at = now(), revoked_reason = 'FACTOR_REVOKED'
   WHERE d.tenant_id = s.tenant_id AND d.trusted_via_mfa_factor_id = p_factor_id AND d.revoked_at IS NULL;
  RETURN jsonb_build_object('ok', true, 'factor_id', p_factor_id);
END;
$$;

CREATE FUNCTION ledger.l6a_my_identity()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
BEGIN
  RETURN jsonb_build_object(
    'user_id', s.user_id, 'session_id', s.id, 'mfa_factor_id', s.mfa_factor_id, 'stepup_factor_id', s.stepup_factor_id,
    'factors', (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', f.id, 'factor_kind', f.factor_kind, 'friendly_name',
                       f.friendly_name, 'is_primary', f.is_primary, 'enrolled_via', f.enrolled_via,
                       'mint_eligible_after', f.mint_eligible_after, 'last_used_at', f.last_used_at, 'revoked_at', f.revoked_at)
                       ORDER BY f.id), '[]'::jsonb)
                  FROM ledger.user_mfa_factors f WHERE f.tenant_id = s.tenant_id AND f.user_id = s.user_id),
    'trusted_devices', (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', d.id, 'device_label', d.device_label,
                       'expires_at', d.expires_at, 'revoked_at', d.revoked_at) ORDER BY d.id), '[]'::jsonb)
                  FROM ledger.trusted_devices d WHERE d.tenant_id = s.tenant_id AND d.user_id = s.user_id),
    'recovery_codes_left', (SELECT count(*) FROM ledger.user_recovery_codes c JOIN ledger.mfa_recovery_batches b
                              ON b.tenant_id = c.tenant_id AND b.id = c.batch_id
                             WHERE c.tenant_id = s.tenant_id AND c.user_id = s.user_id AND c.consumed_at IS NULL
                               AND c.revoked_at IS NULL AND b.revoked_at IS NULL AND b.expires_at > now()));
END;
$$;

-- 8 codes, HMAC-SHA256 computed by the gateway with the MFA_SECRETS key; a new batch revokes the old one
CREATE FUNCTION ledger.l6a_recovery_codes_issue(p_code_hmacs bytea[], p_hmac_key_version integer)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s     ledger.console_sessions := ledger.l6a_console_ctx();
  v_bid uuid;
  h     bytea;
BEGIN
  IF NOT COALESCE(s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes', false) THEN
    RAISE EXCEPTION 'APPROVAL_MFA_INSUFFICIENT: issuing recovery codes needs a WebAuthn step-up from the last 15 minutes'
      USING ERRCODE = 'L5403';
  END IF;
  IF cardinality(p_code_hmacs) <> 8 OR (SELECT count(DISTINCT x) FROM unnest(p_code_hmacs) x) <> 8 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: exactly 8 distinct codes' USING ERRCODE = 'L5422';
  END IF;
  PERFORM 1 FROM ledger.mfa_recovery_batches b WHERE b.tenant_id = s.tenant_id AND b.user_id = s.user_id
     AND b.revoked_at IS NULL FOR UPDATE;                                                                        -- rank 40
  UPDATE ledger.user_recovery_codes c SET revoked_at = now()
   WHERE c.tenant_id = s.tenant_id AND c.user_id = s.user_id AND c.consumed_at IS NULL AND c.revoked_at IS NULL;
  UPDATE ledger.mfa_recovery_batches b SET revoked_at = now()
   WHERE b.tenant_id = s.tenant_id AND b.user_id = s.user_id AND b.revoked_at IS NULL;
  INSERT INTO ledger.mfa_recovery_batches (tenant_id, environment, user_id, code_count, hmac_key_version, issued_by, expires_at)
  VALUES (s.tenant_id, s.environment, s.user_id, 8, p_hmac_key_version, s.user_id, now() + INTERVAL '365 days')
  RETURNING id INTO v_bid;
  FOREACH h IN ARRAY p_code_hmacs LOOP
    INSERT INTO ledger.user_recovery_codes (tenant_id, user_id, batch_id, code_hmac) VALUES (s.tenant_id, s.user_id, v_bid, h);
  END LOOP;
  RETURN jsonb_build_object('ok', true, 'batch_id', v_bid, 'code_count', 8);
END;
$$;

CREATE FUNCTION ledger.l6a_trusted_device_revoke(p_device_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
BEGIN
  UPDATE ledger.trusted_devices d SET revoked_at = now(), revoked_reason = 'USER_REVOKED'
   WHERE d.tenant_id = s.tenant_id AND d.user_id = s.user_id AND d.id = p_device_id AND d.revoked_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: trusted device %', p_device_id USING ERRCODE = 'P0002';
  END IF;
  RETURN jsonb_build_object('ok', true);
END;
$$;

-- ============================================================== console: invitations and tenant identity settings

CREATE FUNCTION ledger.l6a_invite_user(p_email_norm text, p_oidc_issuer text, p_target_role text, p_target_username text,
                                       p_target_full_name text, p_token_hash bytea, p_oob_code_hash bytea,
                                       p_ttl_hours integer DEFAULT 72, p_cpa_firm_name text DEFAULT NULL,
                                       p_cpa_license_no text DEFAULT NULL, p_cpa_engagement_ref text DEFAULT NULL,
                                       p_cpa_allowed_scopes text[] DEFAULT NULL,
                                       p_cpa_engagement_expires_at timestamptz DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s    ledger.console_sessions := ledger.l6a_console_ctx();
  v_id uuid;
  v_ex timestamptz;
BEGIN
  PERFORM ledger.l6a_assert_can_manage_iam(s.tenant_id, s.user_id, s.id);
  IF NOT EXISTS (SELECT 1 FROM ledger.oidc_issuers o WHERE o.issuer = p_oidc_issuer AND o.is_active
                   AND (o.allowed_for_tenant_id IS NULL OR o.allowed_for_tenant_id = s.tenant_id)) THEN
    RAISE EXCEPTION 'L6A_OIDC_ISSUER_NOT_ALLOWED: % is not an allowed OIDC issuer for this tenant', p_oidc_issuer
      USING ERRCODE = 'L5422';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = s.tenant_id AND u.username = p_target_username) THEN
    RAISE EXCEPTION 'L6A_USERNAME_TAKEN: username % already exists in this tenant', p_target_username USING ERRCODE = 'L5409';
  END IF;
  v_ex := now() + make_interval(hours => LEAST(GREATEST(COALESCE(p_ttl_hours, 72), 1), 72));
  -- SEAM (lane B): target_tenant_role_id and approval_token_id (MANAGE_IAM) stay NULL until lane B lands
  INSERT INTO ledger.user_invitations (tenant_id, environment, email_norm, expected_oidc_issuer, target_role, target_username,
         target_full_name, cpa_firm_name, cpa_license_no, cpa_engagement_ref, cpa_allowed_scopes, cpa_engagement_expires_at,
         token_hash, oob_code_hash, invited_by, expires_at)
  VALUES (s.tenant_id, s.environment, lower(btrim(p_email_norm)), p_oidc_issuer, p_target_role, p_target_username,
          p_target_full_name, p_cpa_firm_name, p_cpa_license_no, p_cpa_engagement_ref, p_cpa_allowed_scopes,
          p_cpa_engagement_expires_at, p_token_hash, p_oob_code_hash, s.user_id, v_ex)
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('invitation_id', v_id, 'expires_at', v_ex);
END;
$$;

CREATE FUNCTION ledger.l6a_invitation_revoke(p_invitation_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
BEGIN
  PERFORM ledger.l6a_assert_can_manage_iam(s.tenant_id, s.user_id, s.id);
  UPDATE ledger.user_invitations i SET status = 'REVOKED', revoked_at = now()
   WHERE i.tenant_id = s.tenant_id AND i.id = p_invitation_id AND i.status = 'PENDING';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: pending invitation %', p_invitation_id USING ERRCODE = 'P0002';
  END IF;
  RETURN jsonb_build_object('ok', true);
END;
$$;

CREATE FUNCTION ledger.l6a_invitations_list()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
BEGIN
  PERFORM ledger.l6a_assert_can_manage_iam(s.tenant_id, s.user_id, s.id);
  RETURN (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', i.id, 'email_norm', i.email_norm, 'target_role', i.target_role,
                   'target_username', i.target_username, 'status', i.status, 'expires_at', i.expires_at,
                   'oob_attempts', i.oob_attempts, 'accepted_user_id', i.accepted_user_id) ORDER BY i.id), '[]'::jsonb)
            FROM ledger.user_invitations i WHERE i.tenant_id = s.tenant_id);
END;
$$;

CREATE FUNCTION ledger.l6a_identity_lock_unlock(p_global_identity_id uuid, p_environment text, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
BEGIN
  PERFORM ledger.l6a_assert_can_manage_iam(s.tenant_id, s.user_id, s.id);
  IF p_reason IS NULL OR length(btrim(p_reason)) < 10 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unlock reason of at least 10 characters' USING ERRCODE = 'L5422';
  END IF;
  UPDATE ledger.identity_auth_locks l SET failed_count = 0, locked_until = NULL, unlocked_by_user_id = s.user_id,
         unlock_reason = btrim(p_reason)
   WHERE l.scope_kind = 'TENANT_MFA' AND l.tenant_id = s.tenant_id AND l.global_identity_id = p_global_identity_id
     AND l.environment = p_environment;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: lock' USING ERRCODE = 'P0002';
  END IF;
  RETURN jsonb_build_object('ok', true);
END;
$$;

CREATE FUNCTION ledger.l6a_set_mfa_rollout_grace(p_until timestamptz)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
BEGIN
  PERFORM ledger.l6a_assert_can_manage_iam(s.tenant_id, s.user_id, s.id);
  UPDATE ledger.tenants t SET mfa_rollout_grace_until = p_until WHERE t.id = s.tenant_id;
  RETURN jsonb_build_object('ok', true, 'mfa_rollout_grace_until', p_until);
END;
$$;

-- ============================================================== authenticate_console_session (replaced, same signature)
-- Base: pg_get_functiondef() on a DB migrated 0001-0176 (owner, grants, SECURITY DEFINER, volatility kept).
-- Added: MFA_RECOVERY_ONLY sessions are refused (they open only a recovery request, #20); a session whose verifying
-- factor was revoked, or whose user was offboarded, is refused.
CREATE OR REPLACE FUNCTION ledger.authenticate_console_session(p_token_hash bytea, p_ip_hash bytea, p_ua_hash bytea)
 RETURNS TABLE(console_session_id uuid, tenant_id uuid, environment text, user_id uuid)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  s ledger.console_sessions;
BEGIN
  SELECT * INTO s FROM ledger.console_sessions cs WHERE cs.session_token_hash = p_token_hash;
  IF s.id IS NULL OR NOT ledger._l5_ct_equal(s.session_token_hash, p_token_hash) THEN
    RAISE EXCEPTION 'AUTH_INVALID: unknown console session' USING ERRCODE = 'L5401';
  END IF;
  IF s.revoked_at IS NOT NULL OR s.expires_at <= now() OR s.last_seen_at <= now() - INTERVAL '30 minutes' THEN
    RAISE EXCEPTION 'SESSION_EXPIRED: console session revoked, idle > 30m or older than 8h' USING ERRCODE = 'L5401';
  END IF;
  IF s.ip_hash <> p_ip_hash OR s.user_agent_hash <> p_ua_hash THEN
    RAISE EXCEPTION 'AUTH_INVALID: console session binding mismatch' USING ERRCODE = 'L5401';
  END IF;
  -- L6 lane A
  IF s.session_scope <> 'FULL' THEN
    RAISE EXCEPTION 'SESSION_SCOPE_RESTRICTED: a recovery-code session can only open an MFA recovery request'
      USING ERRCODE = 'L5403';
  END IF;
  IF s.mfa_factor_id IS NOT NULL AND EXISTS (SELECT 1 FROM ledger.user_mfa_factors f
       WHERE f.tenant_id = s.tenant_id AND f.id = s.mfa_factor_id AND f.revoked_at IS NOT NULL) THEN
    RAISE EXCEPTION 'SESSION_EXPIRED: the factor that verified this session was revoked' USING ERRCODE = 'L5401';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = s.tenant_id AND u.id = s.user_id AND u.offboarded_at IS NOT NULL) THEN
    RAISE EXCEPTION 'SESSION_EXPIRED: user offboarded' USING ERRCODE = 'L5401';
  END IF;
  RETURN QUERY SELECT s.id, s.tenant_id, s.environment, s.user_id;
END;
$function$;

-- ============================================================== ownership and grants
DO $$
DECLARE
  f   regprocedure;
  grp text;
  r   record;
BEGIN
  FOR r IN
    SELECT p.oid::regprocedure AS sig, p.proname
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'ledger' AND p.proname LIKE 'l6a\_%' ESCAPE '\'
       AND p.proname NOT LIKE 'l6a\_tg\_%' ESCAPE '\' AND p.proname <> 'l6a_is_public_https_url'
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', r.sig);
    EXECUTE format('ALTER FUNCTION %s SECURITY DEFINER', r.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', r.sig);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', r.sig);
    grp := CASE
      WHEN r.proname IN ('l6a_login_begin','l6a_login_complete_webauthn','l6a_login_complete_totp',
                         'l6a_login_complete_recovery_code','l6a_login_trusted_device','l6a_invitation_peek',
                         'l6a_invitation_accept','l6a_enroll_complete') THEN 'GATEWAY'
      WHEN r.proname IN ('l6a_register_oidc_issuer','l6a_bootstrap_tenant_owner','l6a_migrate_legacy_user_to_oidc') THEN 'VENDOR'
      WHEN r.proname IN ('l6a_stepup_begin','l6a_stepup_complete_webauthn','l6a_enroll_begin','l6a_enroll_totp',
                         'l6a_factor_revoke','l6a_my_identity','l6a_recovery_codes_issue','l6a_trusted_device_revoke',
                         'l6a_invite_user','l6a_invitation_revoke','l6a_invitations_list','l6a_identity_lock_unlock',
                         'l6a_set_mfa_rollout_grace') THEN 'CONSOLE'
      ELSE 'INTERNAL' END;
    IF grp = 'GATEWAY' THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_gateway', r.sig);
    ELSIF grp = 'VENDOR' THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_vendor_admin', r.sig);
    ELSIF grp = 'CONSOLE' THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, '
                     'il_erp_tier3_post, il_erp_cpa_auditor', r.sig);
    END IF;
  END LOOP;
END $$;
