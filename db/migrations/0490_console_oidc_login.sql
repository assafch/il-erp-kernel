-- ============================================================================
-- 0490 — Console real login (OIDC Authorization Code + PKCE, WebAuthn, TOTP step-up). New functions only; no existing
--        function is replaced and no table is added.
--
-- The console gateway (apps/console, src/layer6/a-identity/webauthn.ts + oidc-rp.ts) verifies the id_token and the
-- WebAuthn signature itself. The DB still owns every state rule (0182): single-use challenges, sign-count clone
-- detection, TOTP replay, locks, session binding. These functions close the four gaps the real verifier found:
--
--   l6a_challenge_credentials(challenge_sha)   GATEWAY  The active WebAuthn credentials (id, COSE public key, counter)
--                                                       of the user bound to a LIVE, unconsumed LOGIN or APPROVAL_MINT
--                                                       challenge. The real verifier needs the stored public key to check
--                                                       the signature; the stub never did. It never consumes the challenge.
--   l6a_stepup_totp_factors()                  CONSOLE  The session user's active TOTP factors (ciphertext + key version)
--                                                       so the gateway can match a code. Refused while the identity is
--                                                       locked.
--   l6a_stepup_complete_totp(factor, step)     CONSOLE  Records a TOTP step-up (stepup_method = 'TOTP'). Same replay and
--                                                       lock rules as l6a_login_complete_totp. A TOTP step-up never
--                                                       satisfies mint_approval_token (it asks for WebAuthn); it serves
--                                                       the actions that accept TOTP (0351 direct invitations).
--   l6a_console_session_rotate(new_hash)       CONSOLE  Session-ID rotation after a step-up (spec 05 §1.1): the current
--                                                       session row gets a new token hash; the old cookie stops working.
--   l6a_console_logout(token_hash)             GATEWAY  Revokes the session that owns this token hash (logout, and the
--                                                       old session at a new login). Knowing the token is the authority.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.l6a_challenge_credentials(p_challenge_sha bytea)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  ch ledger.webauthn_challenges;
BEGIN
  SELECT * INTO ch FROM ledger.webauthn_challenges w
   WHERE w.challenge_sha256 = p_challenge_sha AND w.purpose IN ('LOGIN','APPROVAL_MINT')
     AND w.consumed_at IS NULL AND w.expires_at > now();
  IF ch.id IS NULL OR ch.user_id IS NULL THEN
    RAISE EXCEPTION 'CHALLENGE_INVALID: unknown, already used or expired challenge' USING ERRCODE = 'L5401';
  END IF;
  RETURN jsonb_build_object(
    'purpose', ch.purpose, 'rp_id', ch.rp_id, 'origin', ch.origin, 'expires_at', ch.expires_at,
    'credentials', (SELECT COALESCE(jsonb_agg(jsonb_build_object(
                      'factor_id', f.id, 'factor_kind', f.factor_kind,
                      'credential_id', encode(f.credential_id, 'base64'),
                      'public_key_cose', encode(f.public_key_cose, 'base64'),
                      'sign_count', COALESCE(f.sign_count, 0)) ORDER BY f.id), '[]'::jsonb)
                      FROM ledger.user_mfa_factors f
                     WHERE f.tenant_id = ch.tenant_id AND f.user_id = ch.user_id AND f.revoked_at IS NULL
                       AND f.factor_kind <> 'TOTP' AND f.rp_id = ch.rp_id));
END;
$$;

CREATE FUNCTION ledger.l6a_stepup_totp_factors()
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s    ledger.console_sessions := ledger.l6a_console_ctx();
  v_gi uuid;
BEGIN
  SELECT u.global_identity_id INTO v_gi FROM ledger.users u WHERE u.tenant_id = s.tenant_id AND u.id = s.user_id;
  IF v_gi IS NOT NULL AND ledger.l6a_auth_locked_until(v_gi, s.tenant_id, s.environment) IS NOT NULL THEN
    RAISE EXCEPTION 'L6A_AUTH_LOCKED: too many failed MFA attempts' USING ERRCODE = 'L5429';
  END IF;
  RETURN (SELECT COALESCE(jsonb_agg(jsonb_build_object('factor_id', f.id, 'friendly_name', f.friendly_name,
                    'totp_secret_enc', encode(f.totp_secret_enc, 'base64'), 'totp_key_version', f.totp_key_version)
                  ORDER BY f.id), '[]'::jsonb)
            FROM ledger.user_mfa_factors f
           WHERE f.tenant_id = s.tenant_id AND f.user_id = s.user_id AND f.revoked_at IS NULL AND f.factor_kind = 'TOTP');
END;
$$;

-- the gateway matched the code against the decrypted secret and passes the matched timestep (NULL = no match)
CREATE FUNCTION ledger.l6a_stepup_complete_totp(p_factor_id uuid, p_matched_timestep bigint)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s    ledger.console_sessions := ledger.l6a_console_ctx();
  f    ledger.user_mfa_factors;
  v_gi uuid;
BEGIN
  SELECT u.global_identity_id INTO v_gi FROM ledger.users u WHERE u.tenant_id = s.tenant_id AND u.id = s.user_id;
  IF v_gi IS NOT NULL AND ledger.l6a_auth_locked_until(v_gi, s.tenant_id, s.environment) IS NOT NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'L6A_AUTH_LOCKED');
  END IF;
  SELECT * INTO f FROM ledger.user_mfa_factors x
   WHERE x.tenant_id = s.tenant_id AND x.user_id = s.user_id AND x.id = p_factor_id
     AND x.revoked_at IS NULL AND x.factor_kind = 'TOTP'
   FOR UPDATE;
  IF f.id IS NULL OR p_matched_timestep IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'MFA_FAILED',
                              'lock', CASE WHEN v_gi IS NULL THEN NULL
                                            ELSE ledger.l6a_record_auth_failure(v_gi, s.tenant_id, s.environment) END);
  END IF;
  IF f.totp_last_timestep IS NOT NULL AND p_matched_timestep <= f.totp_last_timestep THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'TOTP_REPLAY',
                              'lock', CASE WHEN v_gi IS NULL THEN NULL
                                            ELSE ledger.l6a_record_auth_failure(v_gi, s.tenant_id, s.environment) END);
  END IF;
  UPDATE ledger.user_mfa_factors x SET totp_last_timestep = p_matched_timestep, last_used_at = now()
   WHERE x.tenant_id = f.tenant_id AND x.id = f.id;
  UPDATE ledger.console_sessions x SET stepup_method = 'TOTP', stepup_verified_at = now(), stepup_factor_id = f.id
   WHERE x.tenant_id = s.tenant_id AND x.id = s.id;
  RETURN jsonb_build_object('ok', true, 'factor_id', f.id, 'factor_kind', 'TOTP', 'stepup_verified_at', now());
END;
$$;

CREATE FUNCTION ledger.l6a_console_session_rotate(p_new_token_hash bytea)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
BEGIN
  IF p_new_token_hash IS NULL OR octet_length(p_new_token_hash) <> 32 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: the new session token hash must be 32 bytes' USING ERRCODE = 'L5422';
  END IF;
  UPDATE ledger.console_sessions x SET session_token_hash = p_new_token_hash
   WHERE x.tenant_id = s.tenant_id AND x.id = s.id AND x.revoked_at IS NULL;
  RETURN jsonb_build_object('ok', true, 'console_session_id', s.id);
END;
$$;

CREATE FUNCTION ledger.l6a_console_logout(p_token_hash bytea)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_id uuid;
BEGIN
  IF p_token_hash IS NULL OR octet_length(p_token_hash) <> 32 THEN
    RETURN false;
  END IF;
  UPDATE ledger.console_sessions x SET revoked_at = now()
   WHERE x.session_token_hash = p_token_hash AND x.revoked_at IS NULL
  RETURNING x.id INTO v_id;
  RETURN v_id IS NOT NULL;
END;
$$;

-- ============================================================== ownership and grants (the 0182 grant block ran before these)
DO $$
DECLARE
  r record;
BEGIN
  FOR r IN
    SELECT * FROM (VALUES
      ('ledger.l6a_challenge_credentials(bytea)', 'GATEWAY'),
      ('ledger.l6a_console_logout(bytea)', 'GATEWAY'),
      ('ledger.l6a_stepup_totp_factors()', 'CONSOLE'),
      ('ledger.l6a_stepup_complete_totp(uuid,bigint)', 'CONSOLE'),
      ('ledger.l6a_console_session_rotate(bytea)', 'CONSOLE')) AS v(sig, grp)
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', r.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', r.sig);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', r.sig);
    IF r.grp = 'GATEWAY' THEN
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_gateway', r.sig);
    ELSE
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, '
                     'il_erp_tier3_post, il_erp_cpa_auditor', r.sig);
    END IF;
  END LOOP;
END $$;
