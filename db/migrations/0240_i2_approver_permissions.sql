-- ============================================================================
-- 0240 — Layer 6 integration lane I2: approver permissions, IAM authority, console-only IAM commits, server timestamps.
--
--   Item 1  _approval_approver_permitted (new)       true when the approver holds a permission whose
--                                                    permission_catalog.approves_action_types lists the action type.
--                                                    An action type that no catalog row lists keeps the old rule
--                                                    (true): see the I2 report for the uncovered types.
--           _approval_assert_approver_permitted (new) raises APPROVAL_PERMISSION_DENIED (L5403).
--           tg_i2_approval_tokens_approver_permission (new) + trg_approval_tokens_i2_approver_permission
--                                                    BEFORE INSERT, ALWAYS: every mint path (console mint, Ring 3
--                                                    approval APIs, guard inserts) is checked once, in one place.
--           require_human_approval (consuming overload), _l5_consume_approval_token, _l5_consume_console_token,
--           _r3_consume_token (replaced)             re-check at consume time (a revoked grant kills an unused token).
--                                                    _r4cd_consume_token wraps _r3_consume_token and is unchanged.
--                                                    A SOLO_OWNER_STEPUP token is checked against the action it is
--                                                    consumed for (p_action).
--           approval_preview_open (replaced)         marks the preview OWNER-required (iam_mark_preview_owner_required)
--                                                    when the registry allows only OWNER, or when the requester's own
--                                                    access evaluation answers OWNER_APPROVAL_REQUIRED (limit escalation,
--                                                    06-iam §1.1 item 24).
--   Item 2  l6a_assert_can_manage_iam (replaced)     lane B authority: iam.manage through iam_evaluate_access (tenant
--                                                    roles + scope), not the users.role = 'OWNER' placeholder. The
--                                                    fresh WebAuthn step-up stays. Same error code IAM_FORBIDDEN.
--   Item 6  tg_l6b_server_created_at (replaced)      approval_tokens: the client created_at is ignored (always now())
--                                                    unless the writer is il_erp_guard (the definer of every mint path).
--                                                    approval_previews keep the future clamp.
--   Item 10 _approval_registry_gate (replaced)       IAM action types (_approval_iam_action_types: MANAGE_IAM,
--                                                    OFFBOARD_USER, ENROLL_MFA_RECOVERY) need credential_kind
--                                                    CONSOLE_SESSION on channel CONSOLE: an INTEGRATION (or any) API key
--                                                    is refused with CONSOLE_ONLY_ACTION. Enforced in SQL because
--                                                    gateway.ts belongs to lane I1.
--
-- Every replaced body is pg_get_functiondef from a fresh full migrate of main, then edited. Owner, grants, SECURITY,
-- volatility and search_path stay (CREATE OR REPLACE keeps owner and ACL).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- item 1: approver permission helper
CREATE FUNCTION ledger._approval_approver_permitted(p_tenant_id uuid, p_user_id uuid, p_action_type text)
RETURNS boolean
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM ledger.permission_catalog c WHERE p_action_type = ANY (c.approves_action_types)) THEN
    RETURN true;   -- no catalog row approves this type yet: the per-function role checks stay the only rule
  END IF;
  RETURN EXISTS (SELECT 1 FROM ledger.permission_catalog c
                  WHERE p_action_type = ANY (c.approves_action_types)
                    AND COALESCE((ledger.iam_evaluate_access(p_tenant_id, p_user_id, c.permission_code) ->> 'allowed')::boolean, false));
END $$;

CREATE FUNCTION ledger._approval_assert_approver_permitted(p_tenant_id uuid, p_user_id uuid, p_action_type text)
RETURNS void
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NOT ledger._approval_approver_permitted(p_tenant_id, p_user_id, p_action_type) THEN
    RAISE EXCEPTION 'APPROVAL_PERMISSION_DENIED: the approver holds no permission that approves %', p_action_type
      USING ERRCODE = 'L5403';
  END IF;
END $$;

CREATE FUNCTION ledger.tg_i2_approval_tokens_approver_permission()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  -- SOLO_OWNER_STEPUP (legacy Ring 3) names no action; it is checked at consume time against the action it serves
  PERFORM ledger._approval_assert_approver_permitted(NEW.tenant_id, NEW.approved_by, NEW.action_type);
  RETURN NEW;
END $$;

CREATE TRIGGER trg_approval_tokens_i2_approver_permission
  BEFORE INSERT ON ledger.approval_tokens
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_i2_approval_tokens_approver_permission();
ALTER TABLE ledger.approval_tokens ENABLE ALWAYS TRIGGER trg_approval_tokens_i2_approver_permission;

-- ---------------------------------------------------------------- item 10: IAM action types are console-session only
CREATE FUNCTION ledger._approval_iam_action_types()
RETURNS text[]
LANGUAGE sql
IMMUTABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$ SELECT ARRAY['MANAGE_IAM','OFFBOARD_USER','ENROLL_MFA_RECOVERY']::text[] $$;

DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._approval_approver_permitted(uuid,uuid,text)'::regprocedure,
      'ledger._approval_assert_approver_permitted(uuid,uuid,text)'::regprocedure,
      'ledger.tg_i2_approval_tokens_approver_permission()'::regprocedure,
      'ledger._approval_iam_action_types()'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;

CREATE OR REPLACE FUNCTION ledger._approval_registry_gate(p_action_type text)
 RETURNS ledger.approval_action_registry
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  r ledger.approval_action_registry;
  c ledger.request_context;
BEGIN
  SELECT * INTO r FROM ledger.approval_action_registry x WHERE x.action_type = p_action_type;
  IF r.action_type IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_ACTION_NOT_REGISTERED: % is registry-governed but has no row in ledger.approval_action_registry yet',
      p_action_type USING ERRCODE = 'L5422';
  END IF;
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: % runs only inside a gateway request with a human-approved console token',
      p_action_type USING ERRCODE = 'L5403';
  END IF;
  IF r.console_only AND (c.channel = 'MCP' OR c.key_class = 'AGENT') THEN
    RAISE EXCEPTION 'CONSOLE_ONLY_ACTION: % is console-only (refused on channel % / key class %)', p_action_type, c.channel,
      COALESCE(c.key_class, c.credential_kind) USING ERRCODE = 'L5403';
  END IF;
  -- I2 item 10 (owner's decision): IAM actions run only in a human console session; every API key (INTEGRATION too) is refused
  IF p_action_type = ANY (ledger._approval_iam_action_types())
     AND (c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION' OR c.channel IS DISTINCT FROM 'CONSOLE') THEN
    RAISE EXCEPTION 'CONSOLE_ONLY_ACTION: % needs a console session (refused for credential % on channel %)', p_action_type,
      COALESCE(c.key_class, c.credential_kind), c.channel USING ERRCODE = 'L5403';
  END IF;
  RETURN r;
END;
$function$;

-- ---------------------------------------------------------------- item 2: lane B authority for identity administration
CREATE OR REPLACE FUNCTION ledger.l6a_assert_can_manage_iam(p_tenant_id uuid, p_actor_user_id uuid, p_console_session_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  ok boolean;
BEGIN
  -- lane B tenant roles decide (iam.manage); lane A keeps the fresh WebAuthn step-up on the same console session
  SELECT (u.is_active AND u.offboarded_at IS NULL
          AND COALESCE((ledger.iam_evaluate_access(p_tenant_id, p_actor_user_id, 'iam.manage') ->> 'allowed')::boolean, false)
          AND s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes') INTO ok
    FROM ledger.users u
    JOIN ledger.console_sessions s ON s.tenant_id = u.tenant_id AND s.id = p_console_session_id AND s.user_id = u.id
   WHERE u.tenant_id = p_tenant_id AND u.id = p_actor_user_id;
  IF NOT COALESCE(ok, false) THEN
    RAISE EXCEPTION 'IAM_FORBIDDEN: identity administration needs the iam.manage permission and a WebAuthn step-up from the last 15 minutes'
      USING ERRCODE = 'L5403';
  END IF;
END;
$function$;

-- ---------------------------------------------------------------- item 6: server-set approval_tokens.created_at
CREATE OR REPLACE FUNCTION ledger.tg_l6b_server_created_at()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  -- approval_tokens (I2 item 6): the server sets created_at; a client value is ignored. Only il_erp_guard (the definer of
  -- every mint path) may pass its own value, and never a future one.
  IF TG_TABLE_NAME = 'approval_tokens' AND current_user <> 'il_erp_guard' THEN
    NEW.created_at := now();
    RETURN NEW;
  END IF;
  -- a future created_at would stretch a TTL CHECK (expires_at <= created_at + n): it becomes now(); a past one can only
  -- shorten the row's life and is kept (see the migration header)
  IF NEW.created_at IS NULL OR NEW.created_at > now() THEN
    NEW.created_at := now();
  END IF;
  RETURN NEW;
END;
$function$;

-- ---------------------------------------------------------------- item 1: previews mark OWNER-required approvals
CREATE OR REPLACE FUNCTION ledger.approval_preview_open(p_action_type text, p_target_id uuid, p_payload jsonb, p_ttl_minutes integer DEFAULT 30)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  r       ledger.approval_action_registry;
  v_rev   bigint;
  v_creat uuid;
  v_sha   bytea;
  v_id    uuid;
  v_exp   timestamptz := now() + make_interval(mins => LEAST(GREATEST(COALESCE(p_ttl_minutes, 30), 1), 1440));
  v_amt   bigint;
  v_owner boolean;
BEGIN
  IF NOT COALESCE(ledger._approval_action_governed(p_action_type), false) THEN
    RAISE EXCEPTION 'APPROVAL_ACTION_NOT_REGISTERED: approval_preview_open() serves registry-governed types only (not %)',
      p_action_type USING ERRCODE = 'L5422';
  END IF;
  r := ledger._approval_registry_gate(p_action_type);
  c := ledger.l5_ctx();
  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: the preview payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;
  SELECT x.target_revision, x.created_by INTO v_rev, v_creat
    FROM ledger._approval_registry_resolve(p_action_type, c.tenant_id, p_target_id) x;
  v_sha := ledger.jcs_sha256(p_payload);

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.action_type = p_action_type AND p.target_id = p_target_id AND p.status = 'PENDING';
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (c.tenant_id, c.environment, p_action_type, p_target_id, v_rev, p_payload, v_sha, c.actor_user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;

  -- I2 item 1: lane B's OWNER escalation. OWNER-only registry actions, and a requester over its own limit
  -- (iam_evaluate_access answers OWNER_APPROVAL_REQUIRED), lock the preview to an OWNER approver.
  IF jsonb_typeof(p_payload -> 'amount_agorot') = 'number' THEN
    v_amt := (p_payload ->> 'amount_agorot')::numeric::bigint;
  END IF;
  v_owner := r.allowed_approver_roles IS NOT NULL AND r.allowed_approver_roles = ARRAY['OWNER']::text[];
  IF NOT v_owner AND c.actor_user_id IS NOT NULL THEN
    v_owner := EXISTS (SELECT 1 FROM ledger.permission_catalog pc
                        WHERE p_action_type = ANY (pc.approves_action_types)
                          AND ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, pc.permission_code, NULL, NULL, NULL, v_amt)
                              ->> 'code' = 'OWNER_APPROVAL_REQUIRED');
  END IF;
  IF v_owner THEN
    PERFORM ledger.iam_mark_preview_owner_required(v_id);
  END IF;

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', p_action_type, 'target_id', p_target_id::text,
                            'target_revision', v_rev, 'payload_sha256', encode(v_sha, 'hex'), 'payload', p_payload,
                            'expires_at', v_exp, 'console_only', r.console_only,
                            'required_approver_role', CASE WHEN v_owner THEN 'OWNER' END,
                            'approval', 'a human other than the requester and the target''s creator must approve this preview in a console session');
END;
$function$;

-- ---------------------------------------------------------------- item 1: consume-time re-checks
CREATE OR REPLACE FUNCTION ledger.require_human_approval(p_action_type text, p_target_id uuid, p_approval_token_id uuid, p_payload_sha256 bytea DEFAULT NULL::bytea, p_target_revision bigint DEFAULT NULL::bigint)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  r       ledger.approval_action_registry;
  t       ledger.approval_tokens;
  v_rev   bigint;
  v_creat uuid;
  ok      boolean;
BEGIN
  IF NOT COALESCE(ledger._approval_action_governed(p_action_type), false) THEN
    RAISE EXCEPTION 'APPROVAL_ACTION_NOT_REGISTERED: the consuming require_human_approval() serves registry-governed types only (% keeps its own commit path)',
      p_action_type USING ERRCODE = 'L5422';
  END IF;
  r := ledger._approval_registry_gate(p_action_type);
  c := ledger.l5_ctx();
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: % on % needs a human-approved console token', p_action_type, p_target_id
      USING ERRCODE = 'L5403';
  END IF;
  SELECT x.target_revision, x.created_by INTO v_rev, v_creat
    FROM ledger._approval_registry_resolve(p_action_type, c.tenant_id, p_target_id) x;
  IF p_target_revision IS NOT NULL AND p_target_revision IS DISTINCT FROM v_rev THEN
    RAISE EXCEPTION 'REVISION_CONFLICT: caller revision % is not the current revision %', p_target_revision, v_rev
      USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = c.tenant_id AND x.id = p_approval_token_id FOR UPDATE;
  IF t.id IS NULL OR t.preview_id IS NULL OR t.approved_via_console_session_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: unknown token or not minted by a human console approval' USING ERRCODE = 'L5403';
  END IF;
  IF t.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REPLAYED: token was already used at %', t.consumed_at USING ERRCODE = 'L5409';
  END IF;
  IF t.expires_at <= now() THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_EXPIRED: token expired at %', t.expires_at USING ERRCODE = 'L5403';
  END IF;
  IF t.action_type <> p_action_type OR t.target_id IS DISTINCT FROM p_target_id THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_SCOPE_MISMATCH: token approves % on %', t.action_type, t.target_id USING ERRCODE = 'L5403';
  END IF;
  IF t.target_revision IS DISTINCT FROM v_rev THEN
    RAISE EXCEPTION 'REVISION_CONFLICT: target changed after approval (approved rev %, now %)', t.target_revision, v_rev
      USING ERRCODE = 'L5409';
  END IF;
  IF p_payload_sha256 IS NOT NULL AND NOT ledger._l5_ct_equal(t.payload_sha256, p_payload_sha256) THEN
    RAISE EXCEPTION 'APPROVAL_PAYLOAD_MISMATCH: what would be committed differs from what the human approved'
      USING ERRCODE = 'L5409';
  END IF;
  SELECT (u.is_active AND u.role IN ('OWNER','BOOKKEEPER')
          AND (r.allowed_approver_roles IS NULL OR u.role = ANY (r.allowed_approver_roles))
          AND s.revoked_at IS NULL) INTO ok
    FROM ledger.users u JOIN ledger.console_sessions s ON s.tenant_id = u.tenant_id AND s.id = t.approved_via_console_session_id
   WHERE u.tenant_id = t.tenant_id AND u.id = t.approved_by;
  IF NOT COALESCE(ok, false) THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: approver deactivated, no longer an allowed approver, or approving session revoked'
      USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger._approval_assert_approver_permitted(t.tenant_id, t.approved_by, t.action_type);   -- I2 item 1
  UPDATE ledger.approval_tokens x SET consumed_at = now(), consumed_in_xid = pg_current_xact_id(), consumed_by = c.actor_user_id
   WHERE x.tenant_id = t.tenant_id AND x.id = t.id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._l5_consume_approval_token(p_token_id uuid, p_action_type text, p_target_id uuid, p_revision bigint, p_payload_sha256 bytea)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
  t ledger.approval_tokens;
  ok boolean;
BEGIN
  c := ledger.l5_ctx();
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = c.tenant_id AND x.id = p_token_id FOR UPDATE;
  IF t.id IS NULL OR t.preview_id IS NULL OR t.approved_via_console_session_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: unknown token or not minted by a human console approval' USING ERRCODE = 'L5403';
  END IF;
  IF t.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REPLAYED: token was already used at %', t.consumed_at USING ERRCODE = 'L5409';
  END IF;
  IF t.expires_at <= now() THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_EXPIRED: token expired at %', t.expires_at USING ERRCODE = 'L5403';
  END IF;
  IF t.action_type <> p_action_type OR t.target_id IS DISTINCT FROM p_target_id THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_SCOPE_MISMATCH: token approves % on %', t.action_type, t.target_id USING ERRCODE = 'L5403';
  END IF;
  IF t.target_revision IS DISTINCT FROM p_revision THEN
    RAISE EXCEPTION 'REVISION_CONFLICT: target changed after approval (approved rev %, now %)', t.target_revision, p_revision
      USING ERRCODE = 'L5409';
  END IF;
  IF NOT ledger._l5_ct_equal(t.payload_sha256, p_payload_sha256) THEN
    RAISE EXCEPTION 'APPROVAL_PAYLOAD_MISMATCH: what would be committed differs from what the human approved'
      USING ERRCODE = 'L5409';
  END IF;
  SELECT (u.is_active AND u.role IN ('OWNER','BOOKKEEPER') AND s.revoked_at IS NULL) INTO ok
    FROM ledger.users u JOIN ledger.console_sessions s ON s.tenant_id = u.tenant_id AND s.id = t.approved_via_console_session_id
   WHERE u.tenant_id = t.tenant_id AND u.id = t.approved_by;
  IF NOT COALESCE(ok, false) THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: approver deactivated or approving session revoked' USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger._approval_assert_approver_permitted(t.tenant_id, t.approved_by, t.action_type);   -- I2 item 1
  UPDATE ledger.approval_tokens x SET consumed_at = now(), consumed_in_xid = pg_current_xact_id(), consumed_by = c.actor_user_id
   WHERE x.tenant_id = t.tenant_id AND x.id = t.id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._l5_consume_console_token(p_tenant_id uuid, p_token_id uuid, p_action_type text, p_target_id uuid, p_revision bigint, p_payload_sha256 bytea, p_actor uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c  ledger.request_context;
  t  ledger.approval_tokens;
  ok boolean;
BEGIN
  IF p_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: % on % needs a human-approved console token', p_action_type, p_target_id
      USING ERRCODE = 'L5403';
  END IF;
  c := ledger.l5_current_context();
  IF c.xid IS NOT NULL AND c.tenant_id IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'ACTOR_CONTEXT_MISMATCH: request context tenant % is not %', c.tenant_id, p_tenant_id USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = p_tenant_id AND x.id = p_token_id FOR UPDATE;
  IF t.id IS NULL OR t.preview_id IS NULL OR t.approved_via_console_session_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: unknown token or not minted by a human console approval' USING ERRCODE = 'L5403';
  END IF;
  IF t.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REPLAYED: token was already used at %', t.consumed_at USING ERRCODE = 'L5409';
  END IF;
  IF t.expires_at <= now() THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_EXPIRED: token expired at %', t.expires_at USING ERRCODE = 'L5403';
  END IF;
  IF t.action_type <> p_action_type OR t.target_id IS DISTINCT FROM p_target_id THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_SCOPE_MISMATCH: token approves % on %', t.action_type, t.target_id USING ERRCODE = 'L5403';
  END IF;
  IF t.target_revision IS DISTINCT FROM p_revision THEN
    RAISE EXCEPTION 'REVISION_CONFLICT: target changed after approval (approved rev %, now %)', t.target_revision, p_revision
      USING ERRCODE = 'L5409';
  END IF;
  IF NOT ledger._l5_ct_equal(t.payload_sha256, p_payload_sha256) THEN
    RAISE EXCEPTION 'APPROVAL_PAYLOAD_MISMATCH: what would be committed differs from what the human approved'
      USING ERRCODE = 'L5409';
  END IF;
  SELECT (u.is_active AND u.role IN ('OWNER','BOOKKEEPER') AND s.revoked_at IS NULL) INTO ok
    FROM ledger.users u JOIN ledger.console_sessions s ON s.tenant_id = u.tenant_id AND s.id = t.approved_via_console_session_id
   WHERE u.tenant_id = t.tenant_id AND u.id = t.approved_by;
  IF NOT COALESCE(ok, false) THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: approver deactivated or approving session revoked' USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger._approval_assert_approver_permitted(t.tenant_id, t.approved_by, t.action_type);   -- I2 item 1
  UPDATE ledger.approval_tokens x SET consumed_at = now(), consumed_in_xid = pg_current_xact_id(),
         consumed_by = COALESCE(c.actor_user_id, p_actor)
   WHERE x.tenant_id = t.tenant_id AND x.id = t.id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._r3_consume_token(p_tenant_id uuid, p_token_id uuid, p_action text, p_target_id uuid, p_actor uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_tok  ledger.approval_tokens%ROWTYPE;
  v_solo BOOLEAN;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_token_id IS NULL THEN
    RAISE EXCEPTION 'R3_TOKEN_REQUIRED: % requires an approval token', p_action USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_tok FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_token_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_TOKEN_INVALID: token % not found for tenant', p_token_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'R3_TOKEN_REPLAY: token % was already consumed', p_token_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'R3_TOKEN_EXPIRED: token % expired', p_token_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.target_id IS DISTINCT FROM p_target_id THEN
    RAISE EXCEPTION 'R3_TOKEN_TARGET_MISMATCH: token % targets %, not %', p_token_id, v_tok.target_id, p_target_id
      USING ERRCODE = '42501';
  END IF;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF v_tok.action_type = 'SOLO_OWNER_STEPUP' THEN
    IF NOT v_solo THEN
      RAISE EXCEPTION 'R3_SOLO_STEPUP_DENIED: tenant is in DUAL mode' USING ERRCODE = '42501';
    END IF;
  ELSIF v_tok.action_type <> p_action THEN
    RAISE EXCEPTION 'R3_TOKEN_ACTION_MISMATCH: token is %, % required', v_tok.action_type, p_action
      USING ERRCODE = '42501';
  ELSIF v_tok.approved_by = p_actor THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: approver must differ from the acting user' USING ERRCODE = '42501';
  END IF;
  -- both users locked FOR SHARE so neither can be deactivated mid-approval (R3-ADJ-03)
  PERFORM 1 FROM ledger.users
    WHERE tenant_id = p_tenant_id AND id IN (v_tok.approved_by, p_actor)
      AND is_active AND NOT is_system AND role IN ('OWNER','BOOKKEEPER')
    FOR SHARE;
  IF NOT EXISTS (SELECT 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_tok.approved_by
                   AND is_active AND NOT is_system AND role IN ('OWNER','BOOKKEEPER')) THEN
    RAISE EXCEPTION 'R3_APPROVER_INVALID: approver is not an active approver user' USING ERRCODE = '42501';
  END IF;
  -- I2 item 1: the approver still holds a permission that approves the action (a SOLO_OWNER_STEPUP token: the action it serves)
  PERFORM ledger._approval_assert_approver_permitted(p_tenant_id, v_tok.approved_by,
            CASE WHEN v_tok.action_type = 'SOLO_OWNER_STEPUP' THEN p_action ELSE v_tok.action_type END);
  UPDATE ledger.approval_tokens SET consumed_at = now() WHERE tenant_id = p_tenant_id AND id = p_token_id;
  RETURN v_tok.approved_by;
END;
$function$;
