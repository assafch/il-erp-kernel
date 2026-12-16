-- ============================================================================
-- 0230 — Layer 6 integration lane I1 (request path): one begin_request body for both overloads, with the client
--        address check (lane D) and the tier re-check after a role downgrade (lane B item #4).
--        06-iam spec §1.4 item 5 (request_context.client_ip), §2.3 (L6-ADJ-13 trusted client IP), torture #4, #31, #32.
--
--   ledger._l6i_begin_request_core(kind, credential_id, request_id, channel, agent_id, agent_session_id,
--                                  client_ip, client_ip_source)                                         NEW
--     The body of the 6-argument begin_request() (pg_get_functiondef on a fresh migrate of main, 0096), plus:
--       a) tier re-check: the effective tier is capped by the actor's CURRENT tenant role (users.tenant_role_id ->
--          tenant_roles.base_pg_tier / legacy_role_class), through lane B's ledger._iam_key_tier_allowed().
--          A role lowered after the key was issued or after the console step-up gives the lower tier on the very
--          next request. TIER3_POST over a TIER2_* role becomes that TIER2_* tier; any other excess becomes
--          TIER1_READ. An inactive role gives TIER1_READ.
--       b) ledger.l6d_assert_client_ip(tenant, channel, actor, client_ip) runs on EVERY request, before the
--          request_context row exists. Mode OFF: always allowed. Mode ENFORCE: the address must be on the
--          allowlist (or an OWNER's usable CONSOLE bypass grant); a NULL address is refused (403 IP_BLOCKED).
--       c) client_ip and client_ip_source are written in the INSERT itself (no UPDATE after the fact).
--
--   ledger.begin_request(text,uuid,uuid,text,text,text,inet)  REPLACED (0200): thin wrapper over the core with
--     client_ip_source = 'GATEWAY'. Still refuses a NULL address (CLIENT_IP_REQUIRED, 401). The gateway calls this form.
--   ledger.begin_request(text,uuid,uuid,text,text,text)       REPLACED (0096): thin wrapper over the core with
--     client_ip = NULL, client_ip_source = 'LEGACY_6ARG'. Kept because tests outside lane I1 call it directly
--     (INTEGRATION NEEDED in the I1 report). Defaults, owner, grants and SECURITY DEFINER are unchanged.
--     Under an ENFORCE allowlist this path is always refused: it has no address.
--
--   ck_rc_client_ip keeps its LEGACY_6ARG clause for the same reason (a CHECK cannot tell a test from a caller).
--   No gateway path writes LEGACY_6ARG any more: REST, MCP and CONSOLE all use the 7-argument form.
--
-- Lock order: unchanged from 0096 (api_keys / console_sessions -> users -> tenants -> request_context). The address
-- check reads tenants, tenant_ip_allowlists (43) and may update ip_allowlist_bypass_grants (43) of the same tenant.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- the shared body
CREATE FUNCTION ledger._l6i_begin_request_core(
  p_credential_kind  text,
  p_credential_id    uuid,
  p_request_id       uuid,
  p_channel          text,
  p_agent_id         text,
  p_agent_session_id text,
  p_client_ip        inet,
  p_client_ip_source text)
RETURNS TABLE (tenant_id uuid, environment text, actor_user_id uuid, credential_kind text, key_class text, effective_tier text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $function$
DECLARE
  k       ledger.api_keys;
  s       ledger.console_sessions;
  u       ledger.users;
  t       ledger.tenants;
  r       ledger.tenant_roles;
  v_tier  text;
  v_actor uuid;
  v_ten   uuid;
  v_env   text;
  v_class text;
BEGIN
  IF p_client_ip_source IS NULL OR p_client_ip_source NOT IN ('GATEWAY','LEGACY_6ARG') THEN
    RAISE EXCEPTION 'CLIENT_IP_SOURCE_INVALID: %', p_client_ip_source USING ERRCODE = 'L5401';
  END IF;
  IF p_request_id IS NULL OR p_credential_id IS NULL THEN
    RAISE EXCEPTION 'AUTH_INVALID: request_id and credential_id are required' USING ERRCODE = 'L5401';
  END IF;
  IF p_channel IS NULL OR p_channel NOT IN ('REST','MCP','CONSOLE') THEN
    RAISE EXCEPTION 'CHANNEL_FORBIDDEN: unknown channel %', p_channel USING ERRCODE = 'L5403';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.request_context rc WHERE rc.xid = pg_current_xact_id()) THEN
    RAISE EXCEPTION 'REQUEST_CONTEXT_ALREADY_BOUND: one begin_request() per transaction' USING ERRCODE = 'L5409';
  END IF;

  IF p_credential_kind = 'API_KEY' THEN
    SELECT * INTO k FROM ledger.api_keys a WHERE a.id = p_credential_id;
    IF k.id IS NULL OR k.revoked_at IS NOT NULL OR (k.expires_at IS NOT NULL AND k.expires_at <= now()) THEN
      RAISE EXCEPTION 'AUTH_INVALID: unknown, revoked or expired API key' USING ERRCODE = 'L5401';
    END IF;
    IF p_channel = 'CONSOLE' OR NOT (p_channel = ANY (k.allowed_channels)) THEN
      RAISE EXCEPTION 'CHANNEL_FORBIDDEN: % key may not be used on channel %', k.key_class, p_channel USING ERRCODE = 'L5403';
    END IF;
    IF k.key_class = 'AGENT' AND (p_channel <> 'MCP' OR k.expires_at IS NULL) THEN
      RAISE EXCEPTION 'CHANNEL_FORBIDDEN: AGENT keys are MCP-only' USING ERRCODE = 'L5403';
    END IF;
    v_ten := k.tenant_id; v_env := k.environment; v_actor := k.actor_user_id; v_tier := k.tier; v_class := k.key_class;
  ELSIF p_credential_kind = 'CONSOLE_SESSION' THEN
    SELECT * INTO s FROM ledger.console_sessions cs WHERE cs.id = p_credential_id;
    IF s.id IS NULL OR s.revoked_at IS NOT NULL OR s.expires_at <= now() OR s.last_seen_at <= now() - INTERVAL '30 minutes' THEN
      RAISE EXCEPTION 'SESSION_EXPIRED: console session revoked, idle > 30m or older than 8h' USING ERRCODE = 'L5401';
    END IF;
    IF p_channel <> 'CONSOLE' THEN
      RAISE EXCEPTION 'CHANNEL_FORBIDDEN: console sessions are CONSOLE-only' USING ERRCODE = 'L5403';
    END IF;
    v_ten := s.tenant_id; v_env := s.environment; v_actor := s.user_id; v_class := NULL;
    v_tier := 'TIER1_READ';   -- elevated below only inside a fresh step-up window
    UPDATE ledger.console_sessions cs SET last_seen_at = now() WHERE cs.id = s.id;
  ELSE
    RAISE EXCEPTION 'CREDENTIAL_KIND_UNSUPPORTED: % is not served by this gateway slice', p_credential_kind USING ERRCODE = 'L5403';
  END IF;

  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = v_ten AND x.id = v_actor;
  IF u.id IS NULL OR NOT u.is_active OR u.is_system
     OR (u.access_valid_until IS NOT NULL AND u.access_valid_until <= now()) THEN
    RAISE EXCEPTION 'AUTH_INVALID: actor user inactive or access expired' USING ERRCODE = 'L5401';
  END IF;
  IF u.role = 'CPA_AUDITOR' OR v_tier = 'CPA_AUDITOR' THEN
    IF NOT EXISTS (SELECT 1 FROM ledger.cpa_engagements e
                    WHERE e.tenant_id = v_ten AND e.user_id = u.id AND e.revoked_at IS NULL
                      AND now() >= e.starts_at AND now() < e.ends_at) THEN
      RAISE EXCEPTION 'AUTH_INVALID: no active cpa_engagements row for this auditor' USING ERRCODE = 'L5401';
    END IF;
  END IF;
  IF p_credential_kind = 'CONSOLE_SESSION' AND u.role IN ('OWNER','BOOKKEEPER')
     AND s.stepup_verified_at IS NOT NULL AND s.stepup_verified_at > now() - INTERVAL '15 minutes' THEN
    v_tier := 'TIER3_POST';
  END IF;

  -- I1 (lane B #4): the tier never exceeds what the actor's CURRENT role allows (re-checked on every request)
  SELECT * INTO r FROM ledger.tenant_roles x WHERE x.tenant_id = v_ten AND x.id = u.tenant_role_id;
  IF r.id IS NULL OR NOT r.is_active THEN
    v_tier := 'TIER1_READ';
  ELSIF NOT ledger._iam_key_tier_allowed(r.base_pg_tier, r.legacy_role_class, v_tier) THEN
    v_tier := CASE
                WHEN v_tier = 'TIER3_POST' AND r.base_pg_tier IN ('TIER2_DRAFT','TIER2_ISSUE')
                     AND ledger._iam_key_tier_allowed(r.base_pg_tier, r.legacy_role_class, r.base_pg_tier)
                  THEN r.base_pg_tier
                ELSE 'TIER1_READ'
              END;
  END IF;

  SELECT * INTO t FROM ledger.tenants x WHERE x.id = v_ten;
  IF t.lifecycle_status = 'READ_ONLY_ARCHIVE' THEN
    v_tier := CASE WHEN v_tier = 'CPA_AUDITOR' THEN 'CPA_AUDITOR' ELSE 'TIER1_READ' END;
  END IF;

  -- I1 (lane D #31/#32): the tenant's IP allowlist for this channel (OFF = allowed; ENFORCE + unknown address = refused)
  PERFORM ledger.l6d_assert_client_ip(v_ten, p_channel, v_actor, p_client_ip);

  DELETE FROM ledger.request_context rc WHERE rc.created_at < now() - INTERVAL '1 hour';   -- UNLOGGED housekeeping

  INSERT INTO ledger.request_context (xid, tenant_id, environment, actor_user_id, credential_kind, credential_id, key_class,
                                      effective_tier, channel, request_id, actor_agent_id, agent_session_id,
                                      client_ip, client_ip_source)
  VALUES (pg_current_xact_id(), v_ten, v_env, v_actor, p_credential_kind, p_credential_id, v_class,
          v_tier, p_channel, p_request_id, left(p_agent_id, 64), left(p_agent_session_id, 64),
          p_client_ip, p_client_ip_source);

  -- bridge for the Ring 3/4 guards that read the verified actor from _session_auth_contexts
  IF p_credential_kind = 'API_KEY' THEN
    INSERT INTO ledger._session_auth_contexts (backend_pid, tx_id, tenant_id, actor_user_id, api_key_id)
    VALUES (pg_backend_pid(), pg_current_xact_id(), v_ten, v_actor, p_credential_id)
    ON CONFLICT (backend_pid, tx_id) DO UPDATE
      SET tenant_id = EXCLUDED.tenant_id, actor_user_id = EXCLUDED.actor_user_id,
          api_key_id = EXCLUDED.api_key_id, bound_at = now();
  END IF;

  PERFORM set_config('app.tenant_id', v_ten::text, true);
  RETURN QUERY SELECT v_ten, v_env, v_actor, p_credential_kind, v_class, v_tier;
END;
$function$;
ALTER FUNCTION ledger._l6i_begin_request_core(text,uuid,uuid,text,text,text,inet,text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._l6i_begin_request_core(text,uuid,uuid,text,text,text,inet,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._l6i_begin_request_core(text,uuid,uuid,text,text,text,inet,text) TO il_erp_guard;

-- ---------------------------------------------------------------- 6-argument form (0096): legacy wrapper
CREATE OR REPLACE FUNCTION ledger.begin_request(p_credential_kind text, p_credential_id uuid, p_request_id uuid, p_channel text,
                                                p_agent_id text DEFAULT NULL::text, p_agent_session_id text DEFAULT NULL::text)
 RETURNS TABLE(tenant_id uuid, environment text, actor_user_id uuid, credential_kind text, key_class text, effective_tier text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  -- no client address: the row is marked LEGACY_6ARG and an ENFORCE allowlist refuses it (403 IP_BLOCKED)
  RETURN QUERY SELECT * FROM ledger._l6i_begin_request_core(p_credential_kind, p_credential_id, p_request_id, p_channel,
                                                            p_agent_id, p_agent_session_id, NULL::inet, 'LEGACY_6ARG');
END;
$function$;

-- ---------------------------------------------------------------- 7-argument form (0200): the gateway path
CREATE OR REPLACE FUNCTION ledger.begin_request(p_credential_kind text, p_credential_id uuid, p_request_id uuid, p_channel text,
                                                p_agent_id text, p_agent_session_id text, p_client_ip inet)
 RETURNS TABLE(tenant_id uuid, environment text, actor_user_id uuid, credential_kind text, key_class text, effective_tier text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  IF p_client_ip IS NULL AND p_channel IS DISTINCT FROM 'WORKER' THEN
    RAISE EXCEPTION 'CLIENT_IP_REQUIRED: the 7-argument begin_request() needs the edge-derived client IP' USING ERRCODE = 'L5401';
  END IF;
  RETURN QUERY SELECT * FROM ledger._l6i_begin_request_core(p_credential_kind, p_credential_id, p_request_id, p_channel,
                                                            p_agent_id, p_agent_session_id, p_client_ip, 'GATEWAY');
END;
$function$;

-- CREATE OR REPLACE keeps owner and ACL; restate them so a fresh migrate is self-evidently right
ALTER FUNCTION ledger.begin_request(text,uuid,uuid,text,text,text) OWNER TO il_erp_guard;
ALTER FUNCTION ledger.begin_request(text,uuid,uuid,text,text,text,inet) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.begin_request(text,uuid,uuid,text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION ledger.begin_request(text,uuid,uuid,text,text,text,inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.begin_request(text,uuid,uuid,text,text,text) TO il_erp_guard, il_erp_gateway;
GRANT EXECUTE ON FUNCTION ledger.begin_request(text,uuid,uuid,text,text,text,inet) TO il_erp_guard, il_erp_gateway;

COMMENT ON COLUMN ledger.request_context.client_ip_source IS
  '0200 / 0230: GATEWAY = the 7-argument begin_request() (every REST, MCP and CONSOLE request of the gateway since 0230). '
  'LEGACY_6ARG = a direct 6-argument call (tests outside the gateway only; no address, so an ENFORCE allowlist refuses it). '
  'Integration drops LEGACY_6ARG from ck_rc_client_ip once no caller uses the 6-argument form.';
