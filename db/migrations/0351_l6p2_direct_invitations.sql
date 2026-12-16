-- ============================================================================
-- 0351 — Layer 6 phase 2, lane P2, task 3: direct invitations (owner decision: no second approver).
--
-- An OWNER-class user who holds iam.manage invites directly from a console session. There is no preview, no MANAGE_IAM
-- approval token and no other OWNER. This works in a DUAL tenant with exactly one OWNER (a fresh tenant).
--
--   ledger.l6a_assert_can_invite(tenant, actor, session)  NEW  the invite-only check: an active, non-system OWNER
--                                                         (users.role, the mirror of legacy_role_class), iam.manage
--                                                         through lane B (iam_evaluate_access), and a fresh step-up of
--                                                         the normal login factor on the same console session:
--                                                         stepup_method IN ('WEBAUTHN','TOTP') within 15 minutes.
--                                                         l6a_assert_can_manage_iam is NOT changed: every other identity
--                                                         operation keeps the WebAuthn step-up.
--   ledger.l6a_invite_user(13 args)                REPLACED (0182 body, same signature, owner, definer, search_path and
--                                                         grants): uses l6a_assert_can_invite, stores the invitation with
--                                                         approval_token_id NULL, and stages a USER_INVITED security event
--                                                         (WARN) in the same transaction.
--   ledger._sec_clean_details                      ALLOWLIST + 'invitation_id', 'target_role' (lane C function; the live
--                                                         body is rebuilt, nothing else changes). Without them the cleaner
--                                                         drops both fields of USER_INVITED.
--
-- USER_INVITED: tenant scope, severity WARN, actor_user_id = the inviting user (outbox column), details_clean =
-- { invitation_id, target_role }. Never the invitation token, the OOB code, their hashes or the invitee's e-mail.
-- Notification of the other OWNERs: no generic path exists (break_glass_notifications serves break-glass only); the event
-- goes to the SIEM outbox like every lane A event.
-- Severity: the owner asked for MEDIUM. The security-event scale is INFO / WARN / HIGH / CRITICAL (0201 CHECK on
-- security_events and security_event_outbox, and the TS types); WARN is its middle level. The scale is not changed here.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- security-event cleaner: two more identifier keys
DO $$
DECLARE
  v_def text := pg_get_functiondef('ledger._sec_clean_details(jsonb)'::regprocedure);
  v_old CONSTANT text := '''source'',''note_code''];';
BEGIN
  IF v_def LIKE '%''invitation_id''%' AND v_def LIKE '%''target_role''%' THEN
    RETURN;
  END IF;
  IF position(v_old IN v_def) = 0 THEN
    RAISE EXCEPTION '0351: _sec_clean_details allowlist not found in the expected form';
  END IF;
  EXECUTE replace(v_def, v_old, '''source'',''note_code'',''invitation_id'',''target_role''];');
END $$;

-- ---------------------------------------------------------------- the invite-only check
CREATE FUNCTION ledger.l6a_assert_can_invite(p_tenant_id uuid, p_actor_user_id uuid, p_console_session_id uuid)
RETURNS void
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  ok boolean;
BEGIN
  -- owner decision (P2): an OWNER with iam.manage invites alone; the step-up is the normal login factor (WebAuthn or TOTP)
  SELECT (u.role = 'OWNER' AND u.is_active AND u.offboarded_at IS NULL AND NOT u.is_system
          AND COALESCE((ledger.iam_evaluate_access(p_tenant_id, p_actor_user_id, 'iam.manage') ->> 'allowed')::boolean, false)
          AND s.stepup_method IN ('WEBAUTHN','TOTP') AND s.stepup_verified_at > now() - INTERVAL '15 minutes') INTO ok
    FROM ledger.users u
    JOIN ledger.console_sessions s ON s.tenant_id = u.tenant_id AND s.id = p_console_session_id AND s.user_id = u.id
   WHERE u.tenant_id = p_tenant_id AND u.id = p_actor_user_id;
  IF NOT COALESCE(ok, false) THEN
    RAISE EXCEPTION 'IAM_FORBIDDEN: inviting a user needs an OWNER with iam.manage and a step-up (WebAuthn or TOTP) from the last 15 minutes'
      USING ERRCODE = 'L5403';
  END IF;
END;
$$;

-- ---------------------------------------------------------------- direct invitation (0182 body + the check + the event)
CREATE OR REPLACE FUNCTION ledger.l6a_invite_user(p_email_norm text, p_oidc_issuer text, p_target_role text, p_target_username text, p_target_full_name text, p_token_hash bytea, p_oob_code_hash bytea, p_ttl_hours integer DEFAULT 72, p_cpa_firm_name text DEFAULT NULL::text, p_cpa_license_no text DEFAULT NULL::text, p_cpa_engagement_ref text DEFAULT NULL::text, p_cpa_allowed_scopes text[] DEFAULT NULL::text[], p_cpa_engagement_expires_at timestamp with time zone DEFAULT NULL::timestamp with time zone)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  s    ledger.console_sessions := ledger.l6a_console_ctx();
  v_id uuid;
  v_ex timestamptz;
BEGIN
  -- 0351: OWNER + iam.manage + fresh WebAuthn/TOTP step-up; no MANAGE_IAM token, no second OWNER (owner decision)
  PERFORM ledger.l6a_assert_can_invite(s.tenant_id, s.user_id, s.id);
  IF NOT EXISTS (SELECT 1 FROM ledger.oidc_issuers o WHERE o.issuer = p_oidc_issuer AND o.is_active
                   AND (o.allowed_for_tenant_id IS NULL OR o.allowed_for_tenant_id = s.tenant_id)) THEN
    RAISE EXCEPTION 'L6A_OIDC_ISSUER_NOT_ALLOWED: % is not an allowed OIDC issuer for this tenant', p_oidc_issuer
      USING ERRCODE = 'L5422';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = s.tenant_id AND u.username = p_target_username) THEN
    RAISE EXCEPTION 'L6A_USERNAME_TAKEN: username % already exists in this tenant', p_target_username USING ERRCODE = 'L5409';
  END IF;
  v_ex := now() + make_interval(hours => LEAST(GREATEST(COALESCE(p_ttl_hours, 72), 1), 72));
  -- target_tenant_role_id stays NULL (lane B seam); approval_token_id stays NULL: an invitation needs no MANAGE_IAM token
  INSERT INTO ledger.user_invitations (tenant_id, environment, email_norm, expected_oidc_issuer, target_role, target_username,
         target_full_name, cpa_firm_name, cpa_license_no, cpa_engagement_ref, cpa_allowed_scopes, cpa_engagement_expires_at,
         token_hash, oob_code_hash, invited_by, expires_at)
  VALUES (s.tenant_id, s.environment, lower(btrim(p_email_norm)), p_oidc_issuer, p_target_role, p_target_username,
          p_target_full_name, p_cpa_firm_name, p_cpa_license_no, p_cpa_engagement_ref, p_cpa_allowed_scopes,
          p_cpa_engagement_expires_at, p_token_hash, p_oob_code_hash, s.user_id, v_ex)
  RETURNING id INTO v_id;
  -- staged with the invitation (rolled back with it); the inviter is the outbox actor; no token, OOB code or e-mail
  PERFORM ledger._sec_stage('TENANT', s.tenant_id, 'USER_INVITED', 'WARN',
                            jsonb_build_object('invitation_id', v_id, 'target_role', p_target_role),
                            NULL, s.user_id);
  RETURN jsonb_build_object('invitation_id', v_id, 'expires_at', v_ex);
END;
$function$;

-- ---------------------------------------------------------------- ownership + ACLs
-- l6a_invite_user keeps its 0182 owner (il_erp_guard) and grants: CREATE OR REPLACE does not change them.
ALTER FUNCTION ledger.l6a_assert_can_invite(uuid,uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_assert_can_invite(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.l6a_assert_can_invite(uuid,uuid,uuid) TO il_erp_guard;
