-- ============================================================================
-- 1031 — WP-01: Console-Only API Key Management (C-25(b), L5-ADJ-02, L6-ADJ-03)
--
-- Adds three SECURITY DEFINER functions owned by `il_erp_guard` for managing
-- personal and agent API keys from an authenticated human console session:
--   * ledger.gw_api_key_list(p_actor_user_id, p_include_revoked)
--   * ledger.gw_api_key_create(p_actor_user_id, p_tier, p_key_class, p_allowed_channels, p_expires_at)
--   * ledger.gw_api_key_revoke(p_api_key_id, p_reason)
--
-- Security & Compliance Invariants:
--   * Naming uses `gw_` prefix (never `l5_`/`preview_`/`commit_`/`mint_`),
--     preserving Layer 5 base contract test #43.
--   * Every function starts with `ledger.l6a_console_ctx()`: requires
--     CONSOLE channel + active FULL-scope console_session (refuses MCP,
--     AGENT keys, and REST API keys with L5403).
--   * Issue and revoke require `ledger.l6a_assert_can_manage_iam(...)`
--     (`iam.manage` permission + fresh WebAuthn step-up within 15 minutes).
--   * C-25(b): every issued key is bound to an active human `actor_user_id`
--     in the same tenant (`tg_api_keys_validate` also enforces role ceiling).
--   * The plaintext bearer token is generated inside PostgreSQL with
--     `public.gen_random_bytes(24)`, returned ONCE in the JSONB response,
--     and NEVER stored in `api_keys` or `audit_events` (only SHA-256 hash
--     is stored in `api_keys.key_hash`).
--   * Every issue and revoke appends a hash-chained `audit_events` entry
--     (`API_KEY_ISSUED` / `API_KEY_REVOKED`) in the same transaction.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- 1. List API keys
CREATE OR REPLACE FUNCTION ledger.gw_api_key_list(
  p_actor_user_id   uuid    DEFAULT NULL,
  p_include_revoked boolean DEFAULT false
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  s             ledger.console_sessions;
  v_can_manage  boolean;
  v_filter_user uuid;
  v_rows        jsonb;
BEGIN
  s := ledger.l6a_console_ctx();

  v_can_manage := COALESCE(
    (ledger.iam_evaluate_access(s.tenant_id, s.user_id, 'iam.manage') ->> 'allowed')::boolean,
    false
  );

  IF v_can_manage THEN
    v_filter_user := p_actor_user_id;
  ELSE
    IF p_actor_user_id IS NOT NULL AND p_actor_user_id <> s.user_id THEN
      RAISE EXCEPTION 'IAM_FORBIDDEN: listing another user''s API keys requires the iam.manage permission'
        USING ERRCODE = 'L5403';
    END IF;
    v_filter_user := s.user_id;
  END IF;

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id',               k.id,
        'actor_user_id',    k.actor_user_id,
        'actor_username',   u.username,
        'actor_full_name',  u.full_name,
        'environment',      k.environment,
        'tier',             k.tier,
        'key_class',        k.key_class,
        'allowed_channels', to_jsonb(k.allowed_channels),
        'key_prefix',       k.key_prefix,
        'expires_at',       k.expires_at,
        'revoked_at',       k.revoked_at,
        'created_at',       k.created_at,
        'is_active',        (k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now()))
      )
      ORDER BY k.created_at DESC, k.id DESC
    ),
    '[]'::jsonb
  )
    INTO v_rows
    FROM ledger.api_keys k
    JOIN ledger.users u
      ON u.tenant_id = k.tenant_id AND u.id = k.actor_user_id
   WHERE k.tenant_id = s.tenant_id
     AND (v_filter_user IS NULL OR k.actor_user_id = v_filter_user)
     AND (COALESCE(p_include_revoked, false) OR k.revoked_at IS NULL);

  RETURN jsonb_build_object('api_keys', v_rows);
END;
$function$;

ALTER FUNCTION ledger.gw_api_key_list(uuid, boolean) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_api_key_list(uuid, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_api_key_list(uuid, boolean)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ---------------------------------------------------------------------------- 2. Create / issue API key
CREATE OR REPLACE FUNCTION ledger.gw_api_key_create(
  p_actor_user_id    uuid,
  p_tier             text,
  p_key_class        text,
  p_allowed_channels text[]      DEFAULT NULL,
  p_expires_at       timestamptz DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  s          ledger.console_sessions;
  v_user     ledger.users;
  v_channels text[];
  v_env_tag  text;
  v_head     text;
  v_prefix   text;
  v_token    text;
  v_hash     bytea;
  v_row      ledger.api_keys;
BEGIN
  s := ledger.l6a_console_ctx();
  PERFORM ledger.l6a_assert_can_manage_iam(s.tenant_id, s.user_id, s.id);

  IF p_actor_user_id IS NULL THEN
    RAISE EXCEPTION 'ACTOR_USER_REQUIRED: every API key must bind to a human actor_user_id (C-25(b))'
      USING ERRCODE = 'L5400';
  END IF;

  IF p_tier NOT IN ('TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR') THEN
    RAISE EXCEPTION 'INVALID_TIER: unsupported API key tier %', COALESCE(p_tier, '<null>')
      USING ERRCODE = 'L5400';
  END IF;

  IF p_key_class NOT IN ('HUMAN_UI', 'AGENT', 'INTEGRATION') THEN
    RAISE EXCEPTION 'INVALID_KEY_CLASS: unsupported key_class %', COALESCE(p_key_class, '<null>')
      USING ERRCODE = 'L5400';
  END IF;

  IF p_expires_at IS NOT NULL AND p_expires_at <= now() THEN
    RAISE EXCEPTION 'INVALID_EXPIRES_AT: expires_at must be in the future'
      USING ERRCODE = 'L5400';
  END IF;

  v_channels := COALESCE(
    p_allowed_channels,
    CASE WHEN p_key_class = 'AGENT' THEN ARRAY['MCP']::text[] ELSE ARRAY['REST']::text[] END
  );

  IF cardinality(v_channels) = 0 OR NOT (v_channels <@ ARRAY['REST', 'MCP']::text[]) THEN
    RAISE EXCEPTION 'INVALID_CHANNELS: allowed_channels must be a non-empty subset of REST, MCP'
      USING ERRCODE = 'L5400';
  END IF;

  IF p_key_class = 'AGENT' THEN
    IF v_channels <> ARRAY['MCP']::text[] THEN
      RAISE EXCEPTION 'AGENT_CHANNEL_FORBIDDEN: AGENT keys may only allow channel MCP'
        USING ERRCODE = 'L5400';
    END IF;
    IF p_expires_at IS NULL THEN
      RAISE EXCEPTION 'AGENT_EXPIRY_REQUIRED: AGENT keys must set expires_at'
        USING ERRCODE = 'L5400';
    END IF;
  END IF;

  IF p_tier = 'CPA_AUDITOR' AND p_expires_at IS NULL THEN
    RAISE EXCEPTION 'CPA_AUDITOR_EXPIRY_REQUIRED: CPA_AUDITOR keys must set expires_at'
      USING ERRCODE = 'L5400';
  END IF;

  SELECT * INTO v_user
    FROM ledger.users u
   WHERE u.tenant_id = s.tenant_id AND u.id = p_actor_user_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'USER_NOT_FOUND: target user does not exist in this tenant'
      USING ERRCODE = 'L5404';
  END IF;

  IF NOT v_user.is_active OR v_user.offboarded_at IS NOT NULL THEN
    RAISE EXCEPTION 'USER_INACTIVE: cannot issue an API key for an inactive or offboarded user'
      USING ERRCODE = 'L5422';
  END IF;

  v_env_tag := CASE WHEN s.environment = 'LIVE' THEN 'live' ELSE 'test' END;
  v_head := CASE p_key_class
    WHEN 'AGENT'    THEN 'sk_agent_' || v_env_tag || '_'
    WHEN 'HUMAN_UI' THEN 'sk_' || v_env_tag || '_usr'
    ELSE                 'sk_' || v_env_tag || '_int'
  END;

  v_prefix := v_head || encode(public.gen_random_bytes(3), 'hex');
  v_token  := v_prefix || '_' || encode(public.gen_random_bytes(24), 'hex');
  v_hash   := public.digest(convert_to(v_token, 'UTF8'), 'sha256');

  INSERT INTO ledger.api_keys (
    tenant_id, environment, actor_user_id, tier,
    key_prefix, key_hash, key_class, allowed_channels, expires_at
  ) VALUES (
    s.tenant_id, s.environment, p_actor_user_id, p_tier,
    v_prefix, v_hash, p_key_class, v_channels, p_expires_at
  )
  RETURNING * INTO v_row;

  PERFORM ledger.append_audit_event(
    s.tenant_id,
    'API_KEY_ISSUED',
    'api_keys',
    v_row.id,
    s.user_id,
    NULL,
    NULL,
    jsonb_build_object(
      'key_prefix',           v_row.key_prefix,
      'target_actor_user_id', v_row.actor_user_id,
      'tier',                 v_row.tier,
      'key_class',            v_row.key_class,
      'allowed_channels',     to_jsonb(v_row.allowed_channels),
      'expires_at',           v_row.expires_at,
      'console_session_id',   s.id
    )
  );

  RETURN jsonb_build_object(
    'id',               v_row.id,
    'actor_user_id',    v_row.actor_user_id,
    'environment',      v_row.environment,
    'tier',             v_row.tier,
    'key_class',        v_row.key_class,
    'allowed_channels', to_jsonb(v_row.allowed_channels),
    'key_prefix',       v_row.key_prefix,
    'expires_at',       v_row.expires_at,
    'created_at',       v_row.created_at,
    'token',            v_token
  );
END;
$function$;

ALTER FUNCTION ledger.gw_api_key_create(uuid, text, text, text[], timestamptz) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_api_key_create(uuid, text, text, text[], timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_api_key_create(uuid, text, text, text[], timestamptz)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ---------------------------------------------------------------------------- 3. Revoke API key
CREATE OR REPLACE FUNCTION ledger.gw_api_key_revoke(
  p_api_key_id uuid,
  p_reason     text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  s     ledger.console_sessions;
  v_row ledger.api_keys;
BEGIN
  s := ledger.l6a_console_ctx();
  PERFORM ledger.l6a_assert_can_manage_iam(s.tenant_id, s.user_id, s.id);

  SELECT * INTO v_row
    FROM ledger.api_keys k
   WHERE k.tenant_id = s.tenant_id AND k.id = p_api_key_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'API_KEY_NOT_FOUND: API key does not exist in this tenant'
      USING ERRCODE = 'L5404';
  END IF;

  IF v_row.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'API_KEY_ALREADY_REVOKED: API key was already revoked at %', v_row.revoked_at
      USING ERRCODE = 'L5409';
  END IF;

  UPDATE ledger.api_keys
     SET revoked_at = now()
   WHERE tenant_id = s.tenant_id AND id = p_api_key_id
   RETURNING * INTO v_row;

  PERFORM ledger.append_audit_event(
    s.tenant_id,
    'API_KEY_REVOKED',
    'api_keys',
    v_row.id,
    s.user_id,
    NULL,
    NULL,
    jsonb_build_object(
      'key_prefix',           v_row.key_prefix,
      'target_actor_user_id', v_row.actor_user_id,
      'tier',                 v_row.tier,
      'key_class',            v_row.key_class,
      'reason',               p_reason,
      'console_session_id',   s.id
    )
  );

  RETURN jsonb_build_object(
    'id',            v_row.id,
    'actor_user_id', v_row.actor_user_id,
    'key_prefix',    v_row.key_prefix,
    'tier',          v_row.tier,
    'key_class',     v_row.key_class,
    'revoked_at',    v_row.revoked_at
  );
END;
$function$;

ALTER FUNCTION ledger.gw_api_key_revoke(uuid, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_api_key_revoke(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_api_key_revoke(uuid, text)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
