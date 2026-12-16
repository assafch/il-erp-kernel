-- ============================================================================
-- 0176 — Layer 6 foundation (part 2 of 2): generic approval handling for registry-governed action types.
--
-- "Registry-governed" (0175 ledger._approval_action_governed): the type has a row in ledger.approval_action_registry, or
-- it is not one of the legacy types live before 0175. Legacy types keep their exact pre-0176 behaviour; every branch
-- below is reached only by governed types, and the hard-coded legacy branches keep priority.
--
--   _approval_registry_gate (new)          guard-only: the registry row must exist, a gateway request must be bound, and
--                                          a console_only type refuses channel MCP and AGENT keys (CONSOLE_ONLY_ACTION)
--   mint_approval_token                    replaced (from pg_get_functiondef): + ELSIF for governed types — refused while
--                                          unregistered; revision + creator from the resolver; allowed_approver_roles.
--                                          Console-session-only, WebAuthn, DUAL / SOLO_OWNER_STEPUP and TTL unchanged.
--   tg_r3_token_mint_by_approver           replaced (from pg_get_functiondef): + REGISTERED types are inserted only inside
--                                          a console-session request by that session's own user (no Ring 3 fallback)
--   require_human_approval(text,uuid)      replaced (from pg_get_functiondef): + governed types fail closed (no tenant
--                                          policy fallback, no "no request context" pass): a console-minted token
--                                          consumed in this transaction, or a bundle grant of it, is required
--   require_human_approval(text,uuid,uuid,bytea,bigint)  (new overload, VOLATILE) consumes the token for a governed type:
--                                          replay, expiry, scope, revision (resolver now; + caller's if given), payload
--                                          hash (if given), approver still active / allowed role / session not revoked
--   approval_preview_open (new)            generic preview for governed types: revision from the resolver, supersedes the
--                                          PENDING preview of the same (type, target), stores the JCS payload + SHA-256
--   tg_approval_previews_registry_gate     (new BEFORE INSERT trigger on approval_previews) governed previews only:
--                                          registered, console_only channel rule, requester = context actor, revision =
--                                          the resolver's
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- registry gate (guard-only)
CREATE FUNCTION ledger._approval_registry_gate(p_action_type text)
RETURNS ledger.approval_action_registry
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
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
  RETURN r;
END;
$$;

-- ---------------------------------------------------------------- mint_approval_token (from pg_get_functiondef, 0170 body)
-- One change: an ELSIF branch for registry-governed types after the three hard-coded branches.
CREATE OR REPLACE FUNCTION ledger.mint_approval_token(p_preview_id uuid, p_ttl_seconds integer DEFAULT 600)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  s        ledger.console_sessions;
  u        ledger.users;
  p        ledger.approval_previews;
  r        ledger.approval_action_registry;
  v_rev    bigint;
  v_creat  uuid;
  v_solo   boolean;
  v_mode   text;
  v_fresh  boolean;
  v_ttl    integer := LEAST(GREATEST(COALESCE(p_ttl_seconds, 600), 60), 900);
  v_tok    uuid;
  v_exp    timestamptz;
BEGIN
  c := ledger.l5_ctx();
  IF c.credential_kind <> 'CONSOLE_SESSION' THEN
    RAISE EXCEPTION 'APPROVAL_MINT_CONSOLE_ONLY: approval tokens are minted only from a human console session (got %)',
      c.credential_kind USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO s FROM ledger.console_sessions x WHERE x.tenant_id = c.tenant_id AND x.id = c.credential_id FOR SHARE;
  v_fresh := (s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes')
          OR (s.mfa_method = 'WEBAUTHN' AND s.mfa_verified_at > now() - INTERVAL '15 minutes');
  IF NOT COALESCE(v_fresh, false) THEN
    RAISE EXCEPTION 'APPROVAL_MFA_INSUFFICIENT: minting needs a WebAuthn assertion from the last 15 minutes (TOTP is not enough)'
      USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = c.tenant_id AND x.id = c.actor_user_id;
  IF u.id IS NULL OR NOT u.is_active OR u.role NOT IN ('OWNER','BOOKKEEPER') THEN
    RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: only an active OWNER or BOOKKEEPER may approve' USING ERRCODE = 'L5403';
  END IF;

  SELECT * INTO p FROM ledger.approval_previews x WHERE x.tenant_id = c.tenant_id AND x.id = p_preview_id FOR UPDATE;
  IF p.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: approval preview %', p_preview_id USING ERRCODE = 'P0002';
  END IF;
  IF p.status <> 'PENDING' OR p.expires_at <= now() THEN
    RAISE EXCEPTION 'APPROVAL_PREVIEW_NOT_PENDING: preview is % (expires %)', p.status, p.expires_at USING ERRCODE = 'L5409';
  END IF;
  IF p.action_type = 'FINALIZE_DOCUMENT' THEN
    SELECT d.revision, d.created_by INTO v_rev, v_creat FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: document changed after the preview (preview rev %, now %)', p.target_revision, v_rev
        USING ERRCODE = 'L5409';
    END IF;
  ELSIF p.action_type = 'MATCH_AR_PAYMENT' THEN
    SELECT d.revision, d.created_by INTO v_rev, v_creat
      FROM ledger.ar_payment_matches m
      JOIN ledger.documents d ON d.tenant_id = m.tenant_id AND d.id = m.proposed_document_id
     WHERE m.tenant_id = c.tenant_id AND m.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: the draft receipt changed after the preview (preview rev %, now %)', p.target_revision, v_rev
        USING ERRCODE = 'L5409';
    END IF;
  ELSIF p.action_type = 'POST_LOAN_DRAWDOWN' THEN
    SELECT l.revision, l.created_by INTO v_rev, v_creat FROM ledger.loans l WHERE l.tenant_id = c.tenant_id AND l.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: the loan changed after the preview (preview rev %, now %)', p.target_revision, v_rev
        USING ERRCODE = 'L5409';
    END IF;
  ELSIF COALESCE(ledger._approval_action_governed(p.action_type), false) THEN
    -- 0176: registry-governed types (Layer 6+). Not registered -> refused. Revision and creator come from the resolver.
    r := ledger._approval_registry_gate(p.action_type);
    IF r.allowed_approver_roles IS NOT NULL AND NOT (u.role = ANY (r.allowed_approver_roles)) THEN
      RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: % may be approved only by %', p.action_type, r.allowed_approver_roles
        USING ERRCODE = 'L5403';
    END IF;
    SELECT x.target_revision, x.created_by INTO v_rev, v_creat
      FROM ledger._approval_registry_resolve(p.action_type, c.tenant_id, p.target_id) x;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: % target changed after the preview (preview rev %, now %)', p.action_type,
        p.target_revision, v_rev USING ERRCODE = 'L5409';
    END IF;
  END IF;

  SELECT t.solo_owner_mode INTO v_solo FROM ledger.tenants t WHERE t.id = c.tenant_id;
  IF u.id <> p.requested_by AND u.id IS DISTINCT FROM v_creat THEN
    v_mode := 'DUAL';
  ELSIF v_solo AND u.role = 'OWNER' AND s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes' THEN
    v_mode := 'SOLO_OWNER_STEPUP';
  ELSE
    RAISE EXCEPTION 'APPROVAL_DUAL_CONTROL_VIOLATION: the approver requested or created this change' USING ERRCODE = 'L5403';
  END IF;

  v_exp := now() + make_interval(secs => v_ttl);
  INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at, preview_id,
         target_revision, requested_by, approved_via_console_session_id, approval_mode, mfa_challenge_sha256)
  VALUES (c.tenant_id, p.action_type, p.target_id, p.payload_sha256, u.id, v_exp, p.id, p.target_revision, p.requested_by,
          s.id, v_mode,
          public.digest(convert_to(c.tenant_id::text || p.id::text, 'UTF8') || p.payload_sha256 || public.gen_random_bytes(32), 'sha256'))
  RETURNING id INTO v_tok;
  UPDATE ledger.approval_previews x SET status = 'APPROVED' WHERE x.tenant_id = c.tenant_id AND x.id = p.id;

  RETURN jsonb_build_object('approval_token_id', v_tok::text, 'preview_id', p.id::text, 'action_type', p.action_type,
                            'target_id', p.target_id::text, 'approval_mode', v_mode, 'expires_at', v_exp);
END;
$function$;

-- ---------------------------------------------------------------- tg_r3_token_mint_by_approver (from pg_get_functiondef, 0170 body)
-- One change: a branch for registry-governed types before RETURN NEW.
CREATE OR REPLACE FUNCTION ledger.tg_r3_token_mint_by_approver()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  IF NEW.action_type IN ('APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE','APPROVE_PAYMENT_RUN',
       'DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN','SETTLE_PAYMENT_RUN','APPROVE_FX_REVAL',
       'VOID_FX_REVAL','OVERRIDE_RESTRICTED_ACCOUNT','MANUAL_BANK_MATCH_OVERRIDE',
       'LINK_NON_BUSINESS_BANK_ACCOUNT','DECIDE_FEED_OVERLAP','APPROVE_RECON_RULE','VOID_MASAV_BATCH',
       'REVERSE_WHT_CROSS_YEAR','CREATE_RECON','CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON',
       'POST_TAX_ADVANCE_ACCRUAL','APPROVE_DUPLICATE_SUPPLIER_VAT','SOLO_OWNER_STEPUP','APPROVE_MASAV_DEBIT_RUN')
     AND NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
    RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
      USING ERRCODE = '42501';
  END IF;
  -- Layer 5 types: a console session (0097 mint_approval_token) is the approver's own verified session; anywhere
  -- else the Ring 3 bound-actor rule applies unchanged.
  IF NEW.action_type IN ('MANAGE_WEBHOOK','MATCH_AR_PAYMENT','POST_LOAN_DRAWDOWN') THEN
    c := ledger.l5_current_context();
    IF c.xid IS NOT NULL AND c.credential_kind = 'CONSOLE_SESSION' THEN
      IF NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
        RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Layer 5 approval token can only be minted by its approver''s own console session'
          USING ERRCODE = '42501';
      END IF;
    ELSIF NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  -- 0176: registered types (Layer 6+): minted ONLY by ledger.mint_approval_token() inside a console-session request,
  -- by that session's own user. No Ring 3 bound-actor fallback. (Unregistered types are left to the CHECK / the mint:
  -- an unknown value still fails approval_tokens_action_type_check with 23514 as before.)
  IF COALESCE(ledger._approval_action_registered(NEW.action_type), false) THEN
    c := ledger.l5_current_context();
    IF c.xid IS NULL OR c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION' OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a registry-governed approval token can only be minted by its approver''s own console session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;  -- field immutability after INSERT is Ring 1 tg_approval_tokens_guard
END;
$function$;

-- ---------------------------------------------------------------- require_human_approval(text,uuid) (from pg_get_functiondef, 0170 body)
-- One change: a fail-closed branch for registry-governed types right after the context read.
CREATE OR REPLACE FUNCTION ledger.require_human_approval(p_action_type text, p_target_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_pol    text;
  v_tok    boolean;
  v_role   text;
  v_solo   boolean;
BEGIN
  c := ledger.l5_current_context();
  -- 0176: registry-governed types (Layer 6+) fail closed: a gateway request, the console-only channel rule, and a
  -- console-minted token consumed in THIS transaction (or a bundle grant of it). No tenant-policy fallback.
  IF COALESCE(ledger._approval_action_governed(p_action_type), false) THEN
    PERFORM ledger._approval_registry_gate(p_action_type);
    IF EXISTS (SELECT 1 FROM ledger.approval_tokens t
                WHERE t.tenant_id = c.tenant_id AND t.action_type = p_action_type AND t.target_id = p_target_id
                  AND t.preview_id IS NOT NULL AND t.approved_via_console_session_id IS NOT NULL
                  AND t.consumed_in_xid = pg_current_xact_id())
       OR EXISTS (SELECT 1 FROM ledger.approval_bundle_grants b
                    JOIN ledger.approval_tokens t ON t.tenant_id = b.tenant_id AND t.id = b.approval_token_id
                   WHERE b.xid = pg_current_xact_id() AND b.tenant_id = c.tenant_id
                     AND b.gated_action_type = p_action_type AND b.target_id = p_target_id
                     AND t.action_type = b.bundle_action_type
                     AND t.preview_id IS NOT NULL AND t.approved_via_console_session_id IS NOT NULL
                     AND t.consumed_in_xid = pg_current_xact_id()) THEN
      RETURN;
    END IF;
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: % on % needs a human-approved console token consumed in this transaction',
      p_action_type, p_target_id USING ERRCODE = 'L5403';
  END IF;
  IF c.xid IS NULL THEN
    RETURN;
  END IF;
  SELECT EXISTS (
    SELECT 1 FROM ledger.approval_tokens t
     WHERE t.tenant_id = c.tenant_id AND t.action_type = p_action_type AND t.target_id = p_target_id
       AND t.preview_id IS NOT NULL AND t.approved_via_console_session_id IS NOT NULL
       AND t.consumed_in_xid = pg_current_xact_id()) INTO v_tok;
  IF v_tok THEN
    RETURN;
  END IF;
  -- 0170: one console-approved bundle token (e.g. MATCH_AR_PAYMENT) consumed in THIS xact, recorded for exactly this target
  SELECT EXISTS (
    SELECT 1 FROM ledger.approval_bundle_grants b
      JOIN ledger.approval_tokens t ON t.tenant_id = b.tenant_id AND t.id = b.approval_token_id
     WHERE b.xid = pg_current_xact_id() AND b.tenant_id = c.tenant_id
       AND b.gated_action_type = p_action_type AND b.target_id = p_target_id
       AND t.action_type = b.bundle_action_type
       AND t.preview_id IS NOT NULL AND t.approved_via_console_session_id IS NOT NULL
       AND t.consumed_in_xid = pg_current_xact_id()) INTO v_tok;
  IF v_tok THEN
    RETURN;
  END IF;
  IF c.key_class = 'AGENT' THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: AGENT credentials need a human-approved % token for %', p_action_type, p_target_id
      USING ERRCODE = 'L5403';
  END IF;
  SELECT p.human_ui_policy INTO v_pol FROM ledger.tenant_approval_policies p
   WHERE p.tenant_id = c.tenant_id AND p.action_type = p_action_type;
  IF v_pol IS NULL THEN
    RETURN;
  END IF;
  IF v_pol IN ('SESSION_ONLY_SOLO_OWNER','SESSION_ONLY_OWNER') AND c.credential_kind = 'CONSOLE_SESSION' THEN
    SELECT u.role INTO v_role FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = c.actor_user_id;
    SELECT tn.solo_owner_mode INTO v_solo FROM ledger.tenants tn WHERE tn.id = c.tenant_id;
    IF v_role = 'OWNER' AND (v_pol = 'SESSION_ONLY_OWNER' OR v_solo) THEN
      RETURN;
    END IF;
  END IF;
  RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: tenant policy % requires a human-approved % token for %', v_pol, p_action_type, p_target_id
    USING ERRCODE = 'L5403';
END;
$function$;

-- ---------------------------------------------------------------- require_human_approval: consuming overload (new)
CREATE FUNCTION ledger.require_human_approval(p_action_type text, p_target_id uuid, p_approval_token_id uuid,
                                              p_payload_sha256 bytea DEFAULT NULL, p_target_revision bigint DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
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
  UPDATE ledger.approval_tokens x SET consumed_at = now(), consumed_in_xid = pg_current_xact_id(), consumed_by = c.actor_user_id
   WHERE x.tenant_id = t.tenant_id AND x.id = t.id;
END;
$$;

-- ---------------------------------------------------------------- generic preview for governed types (new)
CREATE FUNCTION ledger.approval_preview_open(p_action_type text, p_target_id uuid, p_payload jsonb,
                                             p_ttl_minutes integer DEFAULT 30)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c       ledger.request_context;
  r       ledger.approval_action_registry;
  v_rev   bigint;
  v_creat uuid;
  v_sha   bytea;
  v_id    uuid;
  v_exp   timestamptz := now() + make_interval(mins => LEAST(GREATEST(COALESCE(p_ttl_minutes, 30), 1), 1440));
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

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', p_action_type, 'target_id', p_target_id::text,
                            'target_revision', v_rev, 'payload_sha256', encode(v_sha, 'hex'), 'payload', p_payload,
                            'expires_at', v_exp, 'console_only', r.console_only,
                            'approval', 'a human other than the requester and the target''s creator must approve this preview in a console session');
END;
$$;

-- ---------------------------------------------------------------- approval_previews gate for governed types (new trigger)
CREATE FUNCTION ledger.tg_approval_previews_registry_gate()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c       ledger.request_context;
  v_rev   bigint;
  v_creat uuid;
BEGIN
  IF NOT COALESCE(ledger._approval_action_governed(NEW.action_type), false) THEN
    RETURN NEW;   -- legacy types: unchanged
  END IF;
  PERFORM ledger._approval_registry_gate(NEW.action_type);   -- registered + gateway request + console_only channel rule
  c := ledger.l5_current_context();
  IF NEW.tenant_id IS DISTINCT FROM c.tenant_id OR NEW.requested_by IS DISTINCT FROM c.actor_user_id
     OR NEW.requested_via_credential_id IS DISTINCT FROM c.credential_id THEN
    RAISE EXCEPTION 'APPROVAL_PREVIEW_FORGERY_BLOCKED: a registry-governed preview is opened only by ledger.approval_preview_open() for the request actor'
      USING ERRCODE = '42501';
  END IF;
  SELECT x.target_revision, x.created_by INTO v_rev, v_creat
    FROM ledger._approval_registry_resolve(NEW.action_type, NEW.tenant_id, NEW.target_id) x;
  IF NEW.target_revision IS DISTINCT FROM v_rev THEN
    RAISE EXCEPTION 'REVISION_CONFLICT: preview revision % is not the current revision %', NEW.target_revision, v_rev
      USING ERRCODE = 'L5409';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_approval_previews_registry_gate
  BEFORE INSERT ON ledger.approval_previews
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_approval_previews_registry_gate();
ALTER TABLE ledger.approval_previews ENABLE ALWAYS TRIGGER trg_approval_previews_registry_gate;

-- ---------------------------------------------------------------- ownership and grants of the new functions
DO $$
DECLARE
  f REGPROCEDURE;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._approval_registry_gate(text)'::regprocedure,
      'ledger.require_human_approval(text,uuid,uuid,bytea,bigint)'::regprocedure,
      'ledger.approval_preview_open(text,uuid,jsonb,integer)'::regprocedure,
      'ledger.tg_approval_previews_registry_gate()'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
