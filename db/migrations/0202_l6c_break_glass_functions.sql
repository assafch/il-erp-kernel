-- ============================================================================
-- 0202 — Layer 6 lane C (part 3): break-glass lifecycle (06-iam spec §2.3, L6-ADJ-14, torture #35 #38).
--
--   Platform side (il_erp_break_glass_admin; operators authenticate with WebAuthn out of band, in the platform tool):
--     sec_break_glass_open(...)                 two different operators + two challenge hashes, TTL <= 60 minutes.
--                                               Returns the one-time session token (only its SHA-256 is stored) and the
--                                               recipients that MUST be notified (every active OWNER of the tenant,
--                                               the privacy officer, or the platform SOC).
--     sec_break_glass_record_notification(...)  one row per delivery attempt / status (append-only)
--     sec_break_glass_revoke_by_operator(...)   early revocation (#9)
--   Tenant side (console, OWNER):
--     sec_console_break_glass_list()            this tenant's grants with status and notifications
--     sec_console_break_glass_revoke(...)       the tenant OWNER revokes a grant on the tenant (#9 trigger re-checks)
--   Session (il_erp_gateway -> SET ROLE il_erp_break_glass):
--     sec_begin_break_glass_session(token, request_id, client_ip)
--         valid #8 row, not expired, no #9 row, and the mandatory notifications recorded (tenant scope: at least one
--         TENANT_OWNER and one PRIVACY_OFFICER recipient whose latest status is not FAILED). Binds request_context
--         (credential_kind BREAK_GLASS, effective_tier TIER1_READ, client_ip) and app.tenant_id / app.break_glass_id.
--         PLATFORM_CLUSTER_MAINT is not served by a tenant request context (no tenant to bind): refused here.
--     sec_bg_tenant_summary()                   the read surface of a session: re-checks expiry and revocation on
--                                               EVERY call (so a revocation stops a running session at its next read)
--                                               and logs BREAK_GLASS_READ in security_events.
--   il_erp_break_glass has NO table grants. A direct read or write of any ledger table is 42501 (torture #35).
--
--   Irreversible actions under break-glass (spec §2.3: "blocks direct writes to statutory tables"):
--     * tg_sec_break_glass_statutory_block — statement-level BEFORE INSERT/UPDATE/DELETE on journal_entries,
--       journal_lines, documents, document_lines: refused (42501) whenever this transaction's request_context is a
--       BREAK_GLASS context, whoever the SQL role is (a SECURITY DEFINER path included). Legacy paths (no
--       request_context) are untouched.
--     * a break-glass context has no actor and no console session, so it can never mint or consume an approval
--       token (tg_l5_approval_token_insert_gate / mint_approval_token require CONSOLE_SESSION), never finalize a
--       document (finalize gate: actor mismatch) and never post a journal entry (post gate: actor mismatch).
--     * sec_assert_not_break_glass(action) — a helper for other lanes' irreversible functions (INTEGRATION NEEDED).
--   TENANT_EMERGENCY_WRITE therefore grants no statutory write in this slice; any emergency repair must be a guard
--   function that calls sec_assert_not_break_glass() or explicitly accepts the scope (none exists yet).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- helpers
CREATE FUNCTION ledger._sec_bg_status(b ledger.break_glass_access_logs)
RETURNS text
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT CASE
           WHEN EXISTS (SELECT 1 FROM ledger.break_glass_revocations r WHERE r.break_glass_id = b.id) THEN 'REVOKED'
           WHEN b.expires_at <= now() THEN 'EXPIRED'
           ELSE 'ACTIVE'
         END
$$;

-- roles whose latest notification for at least one recipient is not FAILED
CREATE FUNCTION ledger._sec_bg_notified_roles(p_break_glass_id uuid)
RETURNS text[]
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT COALESCE(array_agg(DISTINCT x.recipient_role ORDER BY x.recipient_role), '{}')
    FROM (SELECT DISTINCT ON (n.recipient_role, n.recipient_ref) n.recipient_role, n.delivery_status
            FROM ledger.break_glass_notifications n
           WHERE n.break_glass_id = p_break_glass_id
           ORDER BY n.recipient_role, n.recipient_ref, n.recorded_at DESC, n.id DESC) x
   WHERE x.delivery_status <> 'FAILED'
$$;

CREATE FUNCTION ledger._sec_bg_required_roles(p_scope_kind text)
RETURNS text[]
LANGUAGE sql
IMMUTABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT CASE WHEN p_scope_kind = 'PLATFORM_CLUSTER_MAINT' THEN ARRAY['PLATFORM_SOC']
              ELSE ARRAY['PRIVACY_OFFICER','TENANT_OWNER'] END
$$;

-- ---------------------------------------------------------------- open (platform)
CREATE FUNCTION ledger.sec_break_glass_open(
  p_target_tenant_id          uuid,
  p_scope_kind                text,
  p_operator_id               uuid,
  p_co_approver_id            uuid,
  p_operator_challenge_sha256 bytea,
  p_co_approver_challenge_sha256 bytea,
  p_incident_ticket_ref       text,
  p_justification             text,
  p_ttl_minutes               integer,
  p_client_ip                 inet)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_token  text := 'bg_' || encode(public.gen_random_bytes(32), 'hex');
  v_id     uuid;
  v_exp    timestamptz;
  v_owners jsonb;
BEGIN
  IF p_ttl_minutes IS NULL OR p_ttl_minutes < 1 OR p_ttl_minutes > 60 THEN
    RAISE EXCEPTION 'BREAK_GLASS_TTL: a break-glass grant lasts 1..60 minutes (got %)', p_ttl_minutes USING ERRCODE = '22023';
  END IF;
  IF p_operator_id IS NULL OR p_co_approver_id IS NULL OR p_operator_id = p_co_approver_id THEN
    RAISE EXCEPTION 'BREAK_GLASS_TWO_OPERATORS: two different platform operators must sign' USING ERRCODE = '42501';
  END IF;
  IF p_target_tenant_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ledger.tenants t WHERE t.id = p_target_tenant_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: tenant %', p_target_tenant_id USING ERRCODE = 'P0002';
  END IF;
  v_exp := now() + make_interval(mins => p_ttl_minutes);
  INSERT INTO ledger.break_glass_access_logs (target_tenant_id, scope_kind, operator_id, co_approver_id,
         operator_webauthn_challenge_sha256, co_approver_webauthn_challenge_sha256, pg_session_token_hash,
         incident_ticket_ref, justification, expires_at)
  VALUES (p_target_tenant_id, p_scope_kind, p_operator_id, p_co_approver_id, p_operator_challenge_sha256,
          p_co_approver_challenge_sha256, public.digest(convert_to(v_token, 'UTF8'), 'sha256'),
          p_incident_ticket_ref, p_justification, v_exp)
  RETURNING id INTO v_id;

  SELECT COALESCE(jsonb_agg(u.id::text ORDER BY u.id), '[]'::jsonb) INTO v_owners
    FROM ledger.users u
   WHERE u.tenant_id = p_target_tenant_id AND u.role = 'OWNER' AND u.is_active AND NOT u.is_system;

  PERFORM ledger._sec_stage(CASE WHEN p_target_tenant_id IS NULL THEN 'PLATFORM' ELSE 'TENANT' END, p_target_tenant_id,
                           'BREAK_GLASS_OPENED', 'CRITICAL',
                           jsonb_build_object('break_glass_id', v_id, 'scope_kind', p_scope_kind), p_client_ip,
                           NULL, NULL, v_id);

  RETURN jsonb_build_object('break_glass_id', v_id::text, 'session_token', v_token, 'scope_kind', p_scope_kind,
                            'target_tenant_id', p_target_tenant_id::text, 'expires_at', v_exp,
                            'required_recipient_roles', to_jsonb(ledger._sec_bg_required_roles(p_scope_kind)),
                            'tenant_owner_user_ids', v_owners);
END;
$$;

-- ---------------------------------------------------------------- notifications (platform)
CREATE FUNCTION ledger.sec_break_glass_record_notification(
  p_break_glass_id      uuid,
  p_channel             text,
  p_recipient_role      text,
  p_recipient_ref       text,
  p_delivery_status     text,
  p_provider_message_id text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  b    ledger.break_glass_access_logs;
  v_id uuid;
BEGIN
  SELECT * INTO b FROM ledger.break_glass_access_logs x WHERE x.id = p_break_glass_id;
  IF b.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: break-glass grant %', p_break_glass_id USING ERRCODE = 'P0002';
  END IF;
  IF p_recipient_role = 'TENANT_OWNER' AND NOT EXISTS (
       SELECT 1 FROM ledger.users u
        WHERE u.tenant_id = b.target_tenant_id AND u.id::text = p_recipient_ref
          AND u.role = 'OWNER' AND u.is_active AND NOT u.is_system) THEN
    RAISE EXCEPTION 'BREAK_GLASS_RECIPIENT_INVALID: TENANT_OWNER recipient must be an active OWNER user id of the target tenant'
      USING ERRCODE = '22023';
  END IF;
  -- a SOC copy of a tenant grant is allowed as an extra recipient; it never replaces the owner / privacy officer
  INSERT INTO ledger.break_glass_notifications (break_glass_id, channel, recipient_role, recipient_ref, delivery_status,
                                                provider_message_id)
  VALUES (b.id, p_channel, p_recipient_role, p_recipient_ref, p_delivery_status, p_provider_message_id)
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('notification_id', v_id::text, 'notified_roles', to_jsonb(ledger._sec_bg_notified_roles(b.id)));
END;
$$;

-- ---------------------------------------------------------------- revoke (platform operator)
CREATE FUNCTION ledger.sec_break_glass_revoke_by_operator(p_break_glass_id uuid, p_operator_id uuid, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  b ledger.break_glass_access_logs;
BEGIN
  SELECT * INTO b FROM ledger.break_glass_access_logs x WHERE x.id = p_break_glass_id;
  IF b.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: break-glass grant %', p_break_glass_id USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO ledger.break_glass_revocations (break_glass_id, revoked_by_operator_id, revoke_reason)
  VALUES (b.id, p_operator_id, p_reason);
  PERFORM ledger._sec_stage(CASE WHEN b.target_tenant_id IS NULL THEN 'PLATFORM' ELSE 'TENANT' END, b.target_tenant_id,
                           'BREAK_GLASS_REVOKED', 'HIGH', jsonb_build_object('break_glass_id', b.id, 'source', 'OPERATOR'),
                           NULL, NULL, NULL, b.id);
  RETURN jsonb_build_object('break_glass_id', b.id::text, 'status', 'REVOKED');
END;
$$;

-- ---------------------------------------------------------------- console (tenant OWNER)
CREATE FUNCTION ledger._sec_require_owner_console()
RETURNS ledger.request_context
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_ctx();
  IF c.credential_kind = 'BREAK_GLASS' OR c.actor_user_id IS NULL OR NOT EXISTS (
       SELECT 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = c.actor_user_id
          AND u.role = 'OWNER' AND u.is_active AND NOT u.is_system) THEN
    -- seam: lane B's permission_catalog ('security.read' / 'security.manage') replaces this OWNER rule at integration
    RAISE EXCEPTION 'PERMISSION_DENIED: the security console is for the tenant OWNER' USING ERRCODE = '42501';
  END IF;
  RETURN c;
END;
$$;

CREATE FUNCTION ledger.sec_console_break_glass_list()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._sec_require_owner_console();
BEGIN
  RETURN jsonb_build_object('grants', COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
             'break_glass_id', b.id::text, 'scope_kind', b.scope_kind, 'incident_ticket_ref', b.incident_ticket_ref,
             'justification', b.justification, 'granted_at', b.granted_at, 'expires_at', b.expires_at,
             'status', ledger._sec_bg_status(b), 'notified_roles', to_jsonb(ledger._sec_bg_notified_roles(b.id)),
             'revoked_at', (SELECT r.revoked_at FROM ledger.break_glass_revocations r WHERE r.break_glass_id = b.id))
           ORDER BY b.granted_at DESC)
      FROM ledger.break_glass_access_logs b WHERE b.target_tenant_id = c.tenant_id), '[]'::jsonb));
END;
$$;

CREATE FUNCTION ledger.sec_console_break_glass_revoke(p_break_glass_id uuid, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._sec_require_owner_console();
  b ledger.break_glass_access_logs;
BEGIN
  SELECT * INTO b FROM ledger.break_glass_access_logs x WHERE x.id = p_break_glass_id AND x.target_tenant_id = c.tenant_id;
  IF b.id IS NULL THEN   -- unknown or another tenant's grant: the same answer
    RAISE EXCEPTION 'NOT_FOUND: break-glass grant %', p_break_glass_id USING ERRCODE = 'P0002';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.break_glass_revocations r WHERE r.break_glass_id = b.id) THEN
    RAISE EXCEPTION 'BREAK_GLASS_ALREADY_REVOKED: grant % is already revoked', b.id USING ERRCODE = 'L5409';
  END IF;
  INSERT INTO ledger.break_glass_revocations (break_glass_id, revoked_by_tenant_owner_user_id, revoke_reason)
  VALUES (b.id, c.actor_user_id, p_reason);
  PERFORM ledger._sec_stage('TENANT', c.tenant_id, 'BREAK_GLASS_REVOKED', 'HIGH',
                           jsonb_build_object('break_glass_id', b.id, 'source', 'TENANT_OWNER'),
                           c.client_ip, c.actor_user_id, NULL, b.id);
  RETURN jsonb_build_object('break_glass_id', b.id::text, 'status', 'REVOKED');
END;
$$;

-- ---------------------------------------------------------------- session
CREATE FUNCTION ledger.sec_begin_break_glass_session(p_session_token text, p_request_id uuid, p_client_ip inet)
RETURNS TABLE (break_glass_id uuid, tenant_id uuid, scope_kind text, expires_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  b       ledger.break_glass_access_logs;
  v_env   text;
  v_need  text[];
  v_have  text[];
BEGIN
  IF p_session_token IS NULL OR p_request_id IS NULL OR p_client_ip IS NULL THEN
    RAISE EXCEPTION 'AUTH_INVALID: session token, request id and client IP are required' USING ERRCODE = 'L5401';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.request_context rc WHERE rc.xid = pg_current_xact_id()) THEN
    RAISE EXCEPTION 'REQUEST_CONTEXT_ALREADY_BOUND: one request context per transaction' USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO b FROM ledger.break_glass_access_logs x
   WHERE x.pg_session_token_hash = public.digest(convert_to(p_session_token, 'UTF8'), 'sha256');
  IF b.id IS NULL THEN
    RAISE EXCEPTION 'AUTH_INVALID: unknown break-glass token' USING ERRCODE = 'L5401';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.break_glass_revocations r WHERE r.break_glass_id = b.id) THEN
    RAISE EXCEPTION 'BREAK_GLASS_REVOKED: grant % was revoked' , b.id USING ERRCODE = 'L5401';
  END IF;
  IF b.expires_at <= now() THEN
    RAISE EXCEPTION 'BREAK_GLASS_EXPIRED: grant % expired at %', b.id, b.expires_at USING ERRCODE = 'L5401';
  END IF;
  IF b.scope_kind = 'PLATFORM_CLUSTER_MAINT' THEN
    RAISE EXCEPTION 'BREAK_GLASS_SCOPE_NOT_SERVED: cluster maintenance has no tenant request context' USING ERRCODE = 'L5403';
  END IF;
  v_need := ledger._sec_bg_required_roles(b.scope_kind);
  v_have := ledger._sec_bg_notified_roles(b.id);
  IF NOT (v_need <@ v_have) THEN
    RAISE EXCEPTION 'BREAK_GLASS_NOTIFICATION_REQUIRED: % must be notified before the session starts (notified: %)',
      v_need, v_have USING ERRCODE = 'L5403';
  END IF;
  SELECT t.environment INTO v_env FROM ledger.tenants t WHERE t.id = b.target_tenant_id;

  DELETE FROM ledger.request_context rc WHERE rc.created_at < now() - INTERVAL '1 hour';   -- UNLOGGED housekeeping
  INSERT INTO ledger.request_context (xid, tenant_id, environment, actor_user_id, credential_kind, credential_id, key_class,
                                      effective_tier, channel, request_id, client_ip, client_ip_source, break_glass_id)
  VALUES (pg_current_xact_id(), b.target_tenant_id, v_env, NULL, 'BREAK_GLASS', NULL, NULL,
          'TIER1_READ', 'CONSOLE', p_request_id, p_client_ip, 'BREAK_GLASS', b.id);
  PERFORM set_config('app.tenant_id', b.target_tenant_id::text, true);
  PERFORM set_config('app.break_glass_id', b.id::text, true);
  PERFORM ledger._sec_stage('TENANT', b.target_tenant_id, 'BREAK_GLASS_SESSION_BEGIN', 'HIGH',
                           jsonb_build_object('break_glass_id', b.id, 'scope_kind', b.scope_kind, 'request_id', p_request_id),
                           p_client_ip, NULL, NULL, b.id);
  RETURN QUERY SELECT b.id, b.target_tenant_id, b.scope_kind, b.expires_at;
END;
$$;

-- every break-glass read re-checks the grant (expiry + revocation), not only the session start
CREATE FUNCTION ledger._sec_bg_assert_live()
RETURNS ledger.break_glass_access_logs
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  b ledger.break_glass_access_logs;
BEGIN
  c := ledger.l5_ctx();
  IF c.credential_kind <> 'BREAK_GLASS' THEN
    RAISE EXCEPTION 'BREAK_GLASS_CONTEXT_REQUIRED: this read serves break-glass sessions only' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO b FROM ledger.break_glass_access_logs x WHERE x.id = c.break_glass_id;
  IF EXISTS (SELECT 1 FROM ledger.break_glass_revocations r WHERE r.break_glass_id = b.id) THEN
    RAISE EXCEPTION 'BREAK_GLASS_REVOKED: grant % was revoked; the session is over', b.id USING ERRCODE = 'L5401';
  END IF;
  IF b.expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'BREAK_GLASS_EXPIRED: grant % expired at %', b.id, b.expires_at USING ERRCODE = 'L5401';
  END IF;
  RETURN b;
END;
$$;

CREATE FUNCTION ledger.sec_bg_tenant_summary()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  b ledger.break_glass_access_logs := ledger._sec_bg_assert_live();
  c ledger.request_context := ledger.l5_ctx();
  v jsonb;
BEGIN
  v := jsonb_build_object(
    'tenant_id', b.target_tenant_id::text,
    'documents', (SELECT count(*) FROM ledger.documents d WHERE d.tenant_id = b.target_tenant_id),
    'journal_entries', (SELECT count(*) FROM ledger.journal_entries j WHERE j.tenant_id = b.target_tenant_id),
    'active_users', (SELECT count(*) FROM ledger.users u WHERE u.tenant_id = b.target_tenant_id AND u.is_active),
    'expires_at', b.expires_at);
  PERFORM ledger._sec_stage('TENANT', b.target_tenant_id, 'BREAK_GLASS_READ', 'WARN',
                           jsonb_build_object('break_glass_id', b.id, 'dataset', 'TENANT_SUMMARY', 'request_id', c.request_id),
                           c.client_ip, NULL, NULL, b.id);
  RETURN v;
END;
$$;

-- ---------------------------------------------------------------- irreversible-action helpers / block
CREATE FUNCTION ledger.sec_assert_not_break_glass(p_action text)
RETURNS void
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF (ledger.l5_current_context()).credential_kind = 'BREAK_GLASS' THEN
    RAISE EXCEPTION 'BREAK_GLASS_IRREVERSIBLE_BLOCKED: % is not allowed inside a break-glass session', p_action
      USING ERRCODE = '42501';
  END IF;
END;
$$;

CREATE FUNCTION ledger.tg_sec_break_glass_statutory_block()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF (ledger.l5_current_context()).credential_kind = 'BREAK_GLASS' THEN
    RAISE EXCEPTION 'BREAK_GLASS_IRREVERSIBLE_BLOCKED: % on % is not allowed inside a break-glass session', TG_OP, TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  RETURN NULL;
END;
$$;

DO $$
DECLARE
  v_tbl text;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY['journal_entries','journal_lines','documents','document_lines'] LOOP
    EXECUTE format('CREATE TRIGGER trg_sec_%s_break_glass_block BEFORE INSERT OR UPDATE OR DELETE ON ledger.%I
                      FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_sec_break_glass_statutory_block()', v_tbl, v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_sec_%s_break_glass_block', v_tbl, v_tbl);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------- ownership + ACLs
-- ---------------------------------------------------------------- refused break-glass action (independent line)
-- A refused action rolls back its request, and the staged BREAK_GLASS_SESSION_BEGIN goes with it. The TS session
-- wrapper calls this in a NEW short transaction (il_erp_security_writer), so every refused attempt leaves one
-- chained security_events row. Codes only: a 5-char SQLSTATE and an UPPER_SNAKE reason code; free text is dropped.
CREATE FUNCTION ledger.sec_break_glass_record_refusal(p_break_glass_id uuid, p_request_id uuid, p_sqlstate text,
                                                      p_reason_code text, p_client_ip inet)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  b ledger.break_glass_access_logs;
  v ledger.security_events;
BEGIN
  SELECT * INTO b FROM ledger.break_glass_access_logs WHERE id = p_break_glass_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'BREAK_GLASS_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  v := ledger._sec_emit(CASE WHEN b.target_tenant_id IS NULL THEN 'PLATFORM' ELSE 'TENANT' END, b.target_tenant_id,
                        'BREAK_GLASS_ACTION_REFUSED', 'HIGH',
                        jsonb_build_object('break_glass_id', b.id, 'scope_kind', b.scope_kind, 'request_id', p_request_id,
                          'code', CASE WHEN p_sqlstate ~ '^[0-9A-Z]{5}$' THEN p_sqlstate END,
                          'reason', CASE WHEN p_reason_code ~ '^[A-Z][A-Z0-9_]{2,59}$' THEN p_reason_code END),
                        p_client_ip, NULL, NULL, b.id, NULL, 1);
  RETURN jsonb_build_object('event_id', v.event_id::text, 'event_seq', v.event_seq);
END;
$$;

DO $$
DECLARE
  f text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._sec_bg_status(ledger.break_glass_access_logs)', 'ledger._sec_bg_notified_roles(uuid)',
    'ledger._sec_bg_required_roles(text)',
    'ledger.sec_break_glass_open(uuid,text,uuid,uuid,bytea,bytea,text,text,integer,inet)',
    'ledger.sec_break_glass_record_notification(uuid,text,text,text,text,text)',
    'ledger.sec_break_glass_revoke_by_operator(uuid,uuid,text)',
    'ledger._sec_require_owner_console()', 'ledger.sec_console_break_glass_list()',
    'ledger.sec_console_break_glass_revoke(uuid,text)',
    'ledger.sec_begin_break_glass_session(text,uuid,inet)', 'ledger._sec_bg_assert_live()', 'ledger.sec_bg_tenant_summary()',
    'ledger.sec_assert_not_break_glass(text)', 'ledger.tg_sec_break_glass_statutory_block()',
    'ledger.sec_break_glass_record_refusal(uuid,uuid,text,text,inet)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION
  ledger.sec_break_glass_open(uuid,text,uuid,uuid,bytea,bytea,text,text,integer,inet),
  ledger.sec_break_glass_record_notification(uuid,text,text,text,text,text),
  ledger.sec_break_glass_revoke_by_operator(uuid,uuid,text)
TO il_erp_break_glass_admin;
GRANT EXECUTE ON FUNCTION ledger.sec_begin_break_glass_session(text,uuid,inet) TO il_erp_gateway;
GRANT EXECUTE ON FUNCTION ledger.sec_bg_tenant_summary() TO il_erp_break_glass;
GRANT EXECUTE ON FUNCTION ledger.sec_break_glass_record_refusal(uuid,uuid,text,text,inet) TO il_erp_security_writer;
GRANT EXECUTE ON FUNCTION ledger.sec_console_break_glass_list(), ledger.sec_console_break_glass_revoke(uuid,text)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
-- the helper is for every runtime role that runs an irreversible function (wired at integration)
DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'il\_erp\_%' AND rolname NOT IN ('il_erp_guard','il_erp_break_glass') LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.sec_assert_not_break_glass(text) TO %I', r.rolname);
  END LOOP;
END
$$;
