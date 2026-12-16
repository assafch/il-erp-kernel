-- ============================================================================
-- 1003 — OQ-23, OQ-25 & OQ-36 (OD-05):
--   1. Create dedicated LOGIN NOINHERIT role `il_erp_worker` for all background
--      worker and security roles, and revoke those roles from `il_erp_gateway`.
--   2. Close the bare-gateway-login exception in _l6_require_request_tenant /
--      _l6_request_tenant_ok: pre-auth invitation acceptance passes its verified
--      tenant via transaction-local `app._l6_preauth_tenant_id` (checked only
--      when current_user = 'il_erp_guard'). Any other context-less call from
--      `il_erp_gateway` fails closed.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- 1. Separate worker/security login role
DO $$
DECLARE
  r text;
  v_worker_roles text[] := ARRAY[
    'il_erp_backup_verifier',
    'il_erp_break_glass',
    'il_erp_break_glass_admin',
    'il_erp_cdr_worker',
    'il_erp_retention_worker',
    'il_erp_security_officer',
    'il_erp_shaam_worker',
    'il_erp_siem_exporter',
    'il_erp_sig_verifier',
    'il_erp_treasury_worker',
    'il_erp_webhook_worker'
  ];
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_worker') THEN
    CREATE ROLE il_erp_worker LOGIN NOINHERIT PASSWORD 'il_erp_worker_dev';
  END IF;
  ALTER ROLE il_erp_worker NOINHERIT;
  GRANT USAGE ON SCHEMA ledger TO il_erp_worker;

  -- il_erp_security_writer (append-only security_events logger) stays on both il_erp_gateway and il_erp_worker
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_security_writer') THEN
    GRANT il_erp_security_writer TO il_erp_worker WITH INHERIT FALSE, SET TRUE;
  END IF;

  -- Break-glass session entry now runs on il_erp_worker (not il_erp_gateway)
  IF to_regprocedure('ledger.sec_begin_break_glass_session(text,uuid,inet)') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION ledger.sec_begin_break_glass_session(text,uuid,inet) TO il_erp_worker;
    REVOKE EXECUTE ON FUNCTION ledger.sec_begin_break_glass_session(text,uuid,inet) FROM il_erp_gateway;
  END IF;

  FOREACH r IN ARRAY v_worker_roles LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('GRANT %I TO il_erp_worker WITH INHERIT FALSE, SET TRUE', r);
      EXECUTE format('REVOKE %I FROM il_erp_gateway', r);
    END IF;
  END LOOP;
END
$$;

-- ---------------------------------------------------------------------------- 2. OQ-36: tighten pre-auth tenant check
CREATE OR REPLACE FUNCTION ledger._l6_require_request_tenant(p_tenant_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_xid xid8;
  v_ctx uuid;
  v_pre text;
BEGIN
  IF session_user <> 'il_erp_gateway' THEN
    RETURN;
  END IF;
  v_xid := pg_current_xact_id_if_assigned();
  IF v_xid IS NOT NULL THEN
    SELECT rc.tenant_id INTO v_ctx FROM ledger.request_context rc WHERE rc.xid = v_xid;
    IF v_ctx IS NULL THEN
      SELECT s.tenant_id INTO v_ctx FROM ledger._session_auth_contexts s
       WHERE s.backend_pid = pg_backend_pid() AND s.tx_id = v_xid;
    END IF;
    IF v_ctx IS NOT NULL THEN
      IF p_tenant_id IS DISTINCT FROM v_ctx THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: function called for tenant % from context %', p_tenant_id, v_ctx
          USING ERRCODE = '42501';
      END IF;
      RETURN;
    END IF;
  END IF;
  -- OQ-36: allow only inside a verified il_erp_guard pre-auth definer (e.g. l6a_invitation_accept) for its exact tenant
  v_pre := nullif(current_setting('app._l6_preauth_tenant_id', true), '');
  IF current_user = 'il_erp_guard' AND v_pre IS NOT NULL AND v_pre = p_tenant_id::text THEN
    RETURN;
  END IF;
  RAISE EXCEPTION 'REQUEST_CONTEXT_REQUIRED: this function runs only inside a gateway request (call ledger.begin_request first)'
    USING ERRCODE = 'L5401';
END;
$function$;
ALTER FUNCTION ledger._l6_require_request_tenant(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._l6_require_request_tenant(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger._l6_request_tenant_ok(p_tenant_id uuid)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_xid xid8;
  v_ctx uuid;
  v_pre text;
BEGIN
  IF session_user <> 'il_erp_gateway' THEN
    RETURN true;
  END IF;
  v_xid := pg_current_xact_id_if_assigned();
  IF v_xid IS NOT NULL THEN
    SELECT rc.tenant_id INTO v_ctx FROM ledger.request_context rc WHERE rc.xid = v_xid;
    IF v_ctx IS NULL THEN
      SELECT s.tenant_id INTO v_ctx FROM ledger._session_auth_contexts s
       WHERE s.backend_pid = pg_backend_pid() AND s.tx_id = v_xid;
    END IF;
    IF v_ctx IS NOT NULL THEN
      RETURN p_tenant_id IS NOT DISTINCT FROM v_ctx;
    END IF;
  END IF;
  v_pre := nullif(current_setting('app._l6_preauth_tenant_id', true), '');
  IF current_user = 'il_erp_guard' AND v_pre IS NOT NULL AND v_pre = p_tenant_id::text THEN
    RETURN true;
  END IF;
  RETURN false;
END;
$function$;
ALTER FUNCTION ledger._l6_request_tenant_ok(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._l6_request_tenant_ok(uuid) FROM PUBLIC;

-- ---------------------------------------------------------------------------- 3. l6a_invitation_accept sets verified pre-auth tenant
CREATE OR REPLACE FUNCTION ledger.l6a_invitation_accept(
  p_token_hash bytea,
  p_issuer text,
  p_subject text,
  p_email_norm text,
  p_email_verified boolean,
  p_oob_code_hash bytea,
  p_factor_kind text,
  p_challenge_sha bytea,
  p_rp_id text,
  p_origin text
)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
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
  PERFORM 1 FROM ledger.tenants t WHERE t.id = i.tenant_id FOR NO KEY UPDATE;
  SELECT * INTO i FROM ledger.user_invitations x WHERE x.token_hash = p_token_hash FOR UPDATE;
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

  -- Bind verified pre-auth tenant for triggers on users / cpa_engagements (cleared immediately after)
  PERFORM set_config('app._l6_preauth_tenant_id', i.tenant_id::text, true);
  BEGIN
    INSERT INTO ledger.users (tenant_id, username, full_name, email, role, created_by, global_identity_id)
    VALUES (i.tenant_id, i.target_username, i.target_full_name, i.email_norm, i.target_role, i.invited_by, v_gi)
    RETURNING id INTO v_uid;
    IF i.target_role = 'CPA_AUDITOR' THEN
      INSERT INTO ledger.cpa_engagements (tenant_id, user_id, engagement_ref, starts_at, ends_at, allowed_scopes, granted_by)
      VALUES (i.tenant_id, v_uid, COALESCE(i.cpa_engagement_ref, 'INV-' || left(i.id::text, 8)), now(),
              i.cpa_engagement_expires_at, i.cpa_allowed_scopes, i.invited_by)
      RETURNING id INTO v_eng;
    END IF;
  EXCEPTION WHEN OTHERS THEN
    PERFORM set_config('app._l6_preauth_tenant_id', '', true);
    RAISE;
  END;
  PERFORM set_config('app._l6_preauth_tenant_id', '', true);

  UPDATE ledger.user_invitations x SET status = 'ACCEPTED', accepted_at = now(), accepted_user_id = v_uid
   WHERE x.tenant_id = i.tenant_id AND x.id = i.id;
  RETURN jsonb_build_object('ok', true, 'user_id', v_uid, 'cpa_engagement_id', v_eng)
         || ledger.l6a_new_enroll_challenge(i.tenant_id, i.environment, v_uid, v_gi, 'INVITATION', p_factor_kind,
                                            p_challenge_sha, p_rp_id, p_origin);
END;
$function$;
