-- ============================================================================
-- 0096 — Layer 5 slice 1: request_context identity, API-key / console authentication, idempotency v2,
--        require_human_approval(), revision bumps, JCS canonicalisation
--
-- Gateway-only (EXECUTE to il_erp_gateway, nobody else):
--   ledger.authenticate_api_key(prefix, key_hash)                       constant-time key check
--   ledger.authenticate_console_session(token_hash, ip_hash, ua_hash)   30m idle / 8h absolute
--   ledger.begin_request(kind, credential_id, request_id, channel, agent_id, agent_session_id)
--   ledger.idem_acquire / idem_complete / idem_release                  Idempotency-Key v2 (60 s lease)
-- Runtime helpers (EXECUTE to every il_erp_* runtime role; they only read the caller's own context or raise):
--   ledger.l5_current_context()     the request_context row of THIS transaction (NULL when none)
--   ledger.l5_ctx()                 same, raising when missing or when app.tenant_id was re-pointed
--   ledger.require_human_approval(action_type, target_id)
-- Additive triggers (no existing function body is replaced in this file):
--   documents      BEFORE UPDATE OF status (DRAFT -> *)  : actor must equal request_context actor; AGENT needs a
--                                                          console-minted FINALIZE_DOCUMENT token consumed in this xact
--   journal_entries BEFORE UPDATE OF status (DRAFT -> POSTED, manual entries): same with POST_ENTRY
--   approval_tokens BEFORE INSERT : inside a gateway request only il_erp_guard in a CONSOLE_SESSION context may insert
--   documents BEFORE UPDATE + document_lines / document_line_links / document_payments BEFORE I/U/D : revision bump
--                                                          while the document is DRAFT
-- Legacy paths (no request_context row: Ring 1-4 harnesses, workers) pass these gates unchanged; 0098 stops AGENT keys
-- from binding the legacy session bridge, so an AGENT credential cannot take that path.
--
-- Error contract: SQLSTATE 'L5' || <HTTP status>, message '<STABLE_CODE>: <detail>'. The gateway maps L5xxx -> HTTP xxx.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- JCS (RFC 8785) for the payloads this slice hashes
-- Scope: ASCII object keys, strings, booleans, null, integers within the IEEE-754 safe range. Anything else raises,
-- so a payload can never be hashed in a form the TypeScript canonicaliser (src/layer5/jcs.ts) would print differently.
CREATE FUNCTION ledger.jcs(p jsonb)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE STRICT
SET search_path = pg_catalog
AS $$
DECLARE
  t   text := jsonb_typeof(p);
  r   text;
  k   text;
  e   jsonb;
  sep text := '';
  n   numeric;
BEGIN
  IF t = 'object' THEN
    r := '{';
    FOR k IN SELECT x FROM jsonb_object_keys(p) x ORDER BY x COLLATE "C" LOOP
      IF k !~ '^[\x20-\x7e]*$' THEN
        RAISE EXCEPTION 'JCS_UNSUPPORTED: non-ASCII object key' USING ERRCODE = 'L5422';
      END IF;
      r := r || sep || to_jsonb(k)::text || ':' || ledger.jcs(p -> k);
      sep := ',';
    END LOOP;
    RETURN r || '}';
  ELSIF t = 'array' THEN
    r := '[';
    FOR e IN SELECT x FROM jsonb_array_elements(p) x LOOP
      r := r || sep || ledger.jcs(e);
      sep := ',';
    END LOOP;
    RETURN r || ']';
  ELSIF t = 'number' THEN
    n := p::text::numeric;
    IF n <> trunc(n) OR abs(n) > 9007199254740991 THEN
      RAISE EXCEPTION 'JCS_UNSUPPORTED: only safe integers are canonicalised (got %)', p::text USING ERRCODE = 'L5422';
    END IF;
    RETURN trunc(n)::text;
  ELSE
    RETURN p::text;   -- string (jsonb escapes exactly like ES JSON.stringify), true, false, null
  END IF;
END;
$$;

CREATE FUNCTION ledger.jcs_sha256(p jsonb)
RETURNS bytea
LANGUAGE sql
IMMUTABLE STRICT
SET search_path = pg_catalog, public
AS $$ SELECT public.digest(convert_to(ledger.jcs(p), 'UTF8'), 'sha256') $$;

-- ---------------------------------------------------------------- constant-time bytea equality
CREATE FUNCTION ledger._l5_ct_equal(a bytea, b bytea)
RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  acc integer := 0;
  i   integer;
BEGIN
  IF a IS NULL OR b IS NULL OR octet_length(a) <> 32 OR octet_length(b) <> 32 THEN
    -- still walk 32 bytes so the miss path costs the same as the hit path
    FOR i IN 0..31 LOOP acc := acc | 1; END LOOP;
    RETURN false;
  END IF;
  FOR i IN 0..31 LOOP
    acc := acc | (get_byte(a, i) # get_byte(b, i));
  END LOOP;
  RETURN acc = 0;
END;
$$;

-- ---------------------------------------------------------------- request context readers
CREATE FUNCTION ledger.l5_current_context()
RETURNS ledger.request_context
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT rc.* FROM ledger.request_context rc
   WHERE rc.xid = pg_current_xact_id_if_assigned()
$$;

CREATE FUNCTION ledger.l5_ctx()
RETURNS ledger.request_context
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    RAISE EXCEPTION 'REQUEST_CONTEXT_REQUIRED: this function runs only inside a gateway request (call ledger.begin_request first)'
      USING ERRCODE = 'L5401';
  END IF;
  IF ledger.current_tenant_id() IS DISTINCT FROM c.tenant_id THEN
    -- app.tenant_id was re-pointed after begin_request(): refuse (uniform 404 at the gateway)
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: app.tenant_id does not match the authenticated request' USING ERRCODE = '42501';
  END IF;
  RETURN c;
END;
$$;

-- ---------------------------------------------------------------- authentication (gateway only)
CREATE FUNCTION ledger.authenticate_api_key(p_key_prefix text, p_key_hash bytea)
RETURNS TABLE (api_key_id uuid, tenant_id uuid, environment text, key_class text, allowed_channels text[], tier text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  k  ledger.api_keys;
  ok boolean;
BEGIN
  SELECT * INTO k FROM ledger.api_keys a WHERE a.key_prefix = p_key_prefix;
  ok := ledger._l5_ct_equal(COALESCE(k.key_hash, '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea), p_key_hash);
  IF k.id IS NULL OR NOT ok OR k.revoked_at IS NOT NULL OR (k.expires_at IS NOT NULL AND k.expires_at <= now()) THEN
    RAISE EXCEPTION 'AUTH_INVALID: unknown, revoked or expired API key' USING ERRCODE = 'L5401';
  END IF;
  RETURN QUERY SELECT k.id, k.tenant_id, k.environment, k.key_class, k.allowed_channels, k.tier;
END;
$$;

CREATE FUNCTION ledger.authenticate_console_session(p_token_hash bytea, p_ip_hash bytea, p_ua_hash bytea)
RETURNS TABLE (console_session_id uuid, tenant_id uuid, environment text, user_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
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
  RETURN QUERY SELECT s.id, s.tenant_id, s.environment, s.user_id;
END;
$$;

-- ---------------------------------------------------------------- begin_request (gateway only)
CREATE FUNCTION ledger.begin_request(
  p_credential_kind  text,
  p_credential_id    uuid,
  p_request_id       uuid,
  p_channel          text,
  p_agent_id         text DEFAULT NULL,
  p_agent_session_id text DEFAULT NULL)
RETURNS TABLE (tenant_id uuid, environment text, actor_user_id uuid, credential_kind text, key_class text, effective_tier text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  k       ledger.api_keys;
  s       ledger.console_sessions;
  u       ledger.users;
  t       ledger.tenants;
  v_tier  text;
  v_actor uuid;
  v_ten   uuid;
  v_env   text;
  v_class text;
BEGIN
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

  SELECT * INTO t FROM ledger.tenants x WHERE x.id = v_ten;
  IF t.lifecycle_status = 'READ_ONLY_ARCHIVE' THEN
    v_tier := CASE WHEN v_tier = 'CPA_AUDITOR' THEN 'CPA_AUDITOR' ELSE 'TIER1_READ' END;
  END IF;

  DELETE FROM ledger.request_context rc WHERE rc.created_at < now() - INTERVAL '1 hour';   -- UNLOGGED housekeeping

  INSERT INTO ledger.request_context (xid, tenant_id, environment, actor_user_id, credential_kind, credential_id, key_class,
                                      effective_tier, channel, request_id, actor_agent_id, agent_session_id)
  VALUES (pg_current_xact_id(), v_ten, v_env, v_actor, p_credential_kind, p_credential_id, v_class,
          v_tier, p_channel, p_request_id, left(p_agent_id, 64), left(p_agent_session_id, 64));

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
$$;

-- ---------------------------------------------------------------- require_human_approval (§1.1.3)
-- Passes when no request_context exists (legacy Ring 1-4 paths). Inside a gateway request:
--   AGENT key                         -> a console-minted token for (action, target) must have been consumed in THIS xact
--   tenant_approval_policies REQUIRED_* -> same, for every credential
--   SESSION_ONLY_*                    -> a CONSOLE_SESSION of an OWNER (solo-owner tenant for the SOLO variant) suffices
CREATE FUNCTION ledger.require_human_approval(p_action_type text, p_target_id uuid)
RETURNS void
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c        ledger.request_context;
  v_pol    text;
  v_tok    boolean;
  v_role   text;
  v_solo   boolean;
BEGIN
  c := ledger.l5_current_context();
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
$$;

-- ---------------------------------------------------------------- gate: DRAFT -> * on documents
CREATE FUNCTION ledger.tg_l5_document_finalize_gate()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    RETURN NEW;
  END IF;
  IF NEW.tenant_id <> c.tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: document tenant differs from the authenticated request' USING ERRCODE = '42501';
  END IF;
  IF NEW.finalized_by IS DISTINCT FROM c.actor_user_id THEN
    RAISE EXCEPTION 'ACTOR_CONTEXT_MISMATCH: finalized_by % is not the authenticated actor %', NEW.finalized_by, c.actor_user_id
      USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.require_human_approval('FINALIZE_DOCUMENT', OLD.id);
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l5_document_finalize_gate
  BEFORE UPDATE OF status ON ledger.documents
  FOR EACH ROW WHEN (OLD.status = 'DRAFT' AND NEW.status <> 'DRAFT')
  EXECUTE FUNCTION ledger.tg_l5_document_finalize_gate();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_l5_document_finalize_gate;

-- ---------------------------------------------------------------- gate: DRAFT -> POSTED on manual journal entries
CREATE FUNCTION ledger.tg_l5_journal_post_gate()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_current_context();
  IF c.xid IS NULL OR NEW.source_doc_id IS NOT NULL THEN
    RETURN NEW;   -- document-generated entries are covered by the document's own FINALIZE_DOCUMENT approval
  END IF;
  IF NEW.posted_by IS DISTINCT FROM c.actor_user_id THEN
    RAISE EXCEPTION 'ACTOR_CONTEXT_MISMATCH: posted_by % is not the authenticated actor %', NEW.posted_by, c.actor_user_id
      USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.require_human_approval('POST_ENTRY', OLD.id);
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l5_journal_post_gate
  BEFORE UPDATE OF status ON ledger.journal_entries
  FOR EACH ROW WHEN (OLD.status = 'DRAFT' AND NEW.status = 'POSTED')
  EXECUTE FUNCTION ledger.tg_l5_journal_post_gate();
ALTER TABLE ledger.journal_entries ENABLE ALWAYS TRIGGER trg_l5_journal_post_gate;

-- ---------------------------------------------------------------- gate: approval_tokens INSERT inside a gateway request
CREATE FUNCTION ledger.tg_l5_approval_token_insert_gate()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    IF NEW.preview_id IS NOT NULL OR NEW.approved_via_console_session_id IS NOT NULL THEN
      RAISE EXCEPTION 'APPROVAL_TOKEN_FORGERY_BLOCKED: console-approval tokens are minted only by ledger.mint_approval_token()'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;   -- legacy Ring 1-4 path (no gateway request): unchanged
  END IF;
  IF current_user <> 'il_erp_guard' OR c.credential_kind <> 'CONSOLE_SESSION' OR NEW.preview_id IS NULL
     OR NEW.approved_via_console_session_id IS DISTINCT FROM c.credential_id OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_FORGERY_BLOCKED: inside a gateway request approval tokens are minted only from a console session via ledger.mint_approval_token()'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l5_approval_token_insert_gate
  BEFORE INSERT ON ledger.approval_tokens
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5_approval_token_insert_gate();
ALTER TABLE ledger.approval_tokens ENABLE ALWAYS TRIGGER trg_l5_approval_token_insert_gate;

-- ---------------------------------------------------------------- documents.revision bump
CREATE FUNCTION ledger.tg_l5_documents_revision()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF OLD.status = 'DRAFT' AND NEW.revision = OLD.revision THEN
    NEW.revision := OLD.revision + 1;
  ELSIF NEW.revision < OLD.revision THEN
    RAISE EXCEPTION 'REVISION_MONOTONIC: documents.revision cannot go backwards' USING ERRCODE = 'L5409';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_zz_l5_documents_revision
  BEFORE UPDATE ON ledger.documents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5_documents_revision();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_zz_l5_documents_revision;

-- child rows: runs FIRST (trg_000 sorts before the draft-only guard), takes the parent's row lock with the UPDATE
-- before the guard's FOR SHARE, so two writers on one draft queue instead of deadlocking on a lock upgrade.
CREATE FUNCTION ledger.tg_l5_doc_child_revision()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tid uuid;
  v_doc uuid;
BEGIN
  v_tid := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
  IF TG_TABLE_NAME = 'document_line_links' THEN
    v_doc := CASE WHEN TG_OP = 'DELETE' THEN OLD.target_doc_id ELSE NEW.target_doc_id END;
  ELSE
    v_doc := CASE WHEN TG_OP = 'DELETE' THEN OLD.document_id ELSE NEW.document_id END;
  END IF;
  UPDATE ledger.documents d SET revision = d.revision + 1
   WHERE d.tenant_id = v_tid AND d.id = v_doc AND d.status = 'DRAFT';
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
DO $$
DECLARE
  v_tbl text;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY['document_lines','document_line_links','document_payments'] LOOP
    EXECUTE format('CREATE TRIGGER trg_000_l5_revision_bump BEFORE INSERT OR UPDATE OR DELETE ON ledger.%I
                      FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5_doc_child_revision()', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_000_l5_revision_bump', v_tbl);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------- Idempotency-Key v2 (gateway only)
CREATE FUNCTION ledger.idem_acquire(p_idem_key varchar, p_http_method text, p_canonical_path text, p_fingerprint bytea)
RETURNS TABLE (outcome text, response_status smallint, response_body jsonb, result_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c     ledger.request_context;
  r     ledger.idempotency_keys;
  v_ins integer;
BEGIN
  c := ledger.l5_ctx();
  IF c.credential_kind <> 'API_KEY' THEN
    RAISE EXCEPTION 'IDEMPOTENCY_UNSUPPORTED: v2 keys are scoped to API keys in this slice' USING ERRCODE = 'L5400';
  END IF;
  IF p_idem_key IS NULL OR p_idem_key !~ '^[0-9a-fA-F-]{36}$' THEN
    RAISE EXCEPTION 'IDEMPOTENCY_KEY_INVALID: Idempotency-Key must be a UUID' USING ERRCODE = 'L5400';
  END IF;
  IF p_fingerprint IS NULL OR octet_length(p_fingerprint) <> 32 THEN
    RAISE EXCEPTION 'IDEMPOTENCY_KEY_INVALID: request fingerprint must be a SHA-256' USING ERRCODE = 'L5400';
  END IF;

  INSERT INTO ledger.idempotency_keys AS ik (tenant_id, api_key_id, idem_key, request_hash, status, expires_at,
                                             http_method, canonical_path, credential_kind, locked_until, owner_request_id)
  VALUES (c.tenant_id, c.credential_id, p_idem_key, p_fingerprint, 'IN_PROGRESS', now() + INTERVAL '72 hours',
          p_http_method, p_canonical_path, 'API_KEY', now() + INTERVAL '60 seconds', c.request_id)
  ON CONFLICT (tenant_id, api_key_id, idem_key) DO NOTHING;
  GET DIAGNOSTICS v_ins = ROW_COUNT;
  IF v_ins = 1 THEN
    RETURN QUERY SELECT 'ACQUIRED'::text, NULL::smallint, NULL::jsonb, NULL::uuid;
    RETURN;
  END IF;

  SELECT * INTO r FROM ledger.idempotency_keys ik
   WHERE ik.tenant_id = c.tenant_id AND ik.api_key_id = c.credential_id AND ik.idem_key = p_idem_key
   FOR UPDATE;
  IF r.owner_request_id IS NULL OR r.request_hash <> p_fingerprint
     OR r.http_method IS DISTINCT FROM p_http_method OR r.canonical_path IS DISTINCT FROM p_canonical_path THEN
    RAISE EXCEPTION 'IDEMPOTENCY_CONFLICT: Idempotency-Key reused with a different request' USING ERRCODE = 'L5409';
  END IF;
  IF r.status IN ('COMPLETED','FAILED_FINAL') THEN
    RETURN QUERY SELECT 'REPLAY'::text, r.response_status, r.response_payload, r.result_id;
    RETURN;
  END IF;
  IF r.locked_until > now() THEN
    RETURN QUERY SELECT 'IN_PROGRESS'::text, NULL::smallint, NULL::jsonb, NULL::uuid;
    RETURN;
  END IF;
  -- lease expired and the business transaction never committed (it completes the key in the SAME commit): take over
  UPDATE ledger.idempotency_keys ik SET owner_request_id = c.request_id, locked_until = now() + INTERVAL '60 seconds'
   WHERE ik.tenant_id = c.tenant_id AND ik.api_key_id = c.credential_id AND ik.idem_key = p_idem_key;
  RETURN QUERY SELECT 'TAKEOVER'::text, NULL::smallint, NULL::jsonb, r.result_id;
END;
$$;

CREATE FUNCTION ledger.idem_complete(p_idem_key varchar, p_status text, p_response_status smallint, p_response_body jsonb,
                                     p_result_id uuid DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  n integer;
BEGIN
  c := ledger.l5_ctx();
  IF p_status NOT IN ('COMPLETED','FAILED_FINAL') THEN
    RAISE EXCEPTION 'IDEMPOTENCY_STATUS_INVALID: %', p_status USING ERRCODE = 'L5400';
  END IF;
  IF p_response_body IS NOT NULL AND octet_length(p_response_body::text) > 65536 THEN
    RAISE EXCEPTION 'IDEMPOTENCY_RESPONSE_TOO_LARGE: stored responses are capped at 64KB JSON' USING ERRCODE = 'L5413';
  END IF;
  UPDATE ledger.idempotency_keys ik
     SET status = p_status, response_status = p_response_status, response_payload = p_response_body,
         result_id = p_result_id, locked_until = now()
   WHERE ik.tenant_id = c.tenant_id AND ik.api_key_id = c.credential_id AND ik.idem_key = p_idem_key
     AND ik.owner_request_id = c.request_id AND ik.status = 'IN_PROGRESS';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN
    RAISE EXCEPTION 'IDEMPOTENCY_NOT_OWNER: this request does not hold the lease on the key' USING ERRCODE = 'L5409';
  END IF;
END;
$$;

CREATE FUNCTION ledger.idem_release(p_idem_key varchar)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_ctx();
  DELETE FROM ledger.idempotency_keys ik
   WHERE ik.tenant_id = c.tenant_id AND ik.api_key_id = c.credential_id AND ik.idem_key = p_idem_key
     AND ik.owner_request_id = c.request_id AND ik.status = 'IN_PROGRESS';
END;
$$;

-- ---------------------------------------------------------------- ownership + ACLs
DO $$
DECLARE
  f text;
  r record;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.jcs(jsonb)', 'ledger.jcs_sha256(jsonb)', 'ledger._l5_ct_equal(bytea,bytea)',
    'ledger.l5_current_context()', 'ledger.l5_ctx()',
    'ledger.authenticate_api_key(text,bytea)', 'ledger.authenticate_console_session(bytea,bytea,bytea)',
    'ledger.begin_request(text,uuid,uuid,text,text,text)', 'ledger.require_human_approval(text,uuid)',
    'ledger.tg_l5_document_finalize_gate()', 'ledger.tg_l5_journal_post_gate()', 'ledger.tg_l5_approval_token_insert_gate()',
    'ledger.tg_l5_documents_revision()', 'ledger.tg_l5_doc_child_revision()',
    'ledger.idem_acquire(character varying,text,text,bytea)',
    'ledger.idem_complete(character varying,text,smallint,jsonb,uuid)', 'ledger.idem_release(character varying)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
  -- runtime helpers: every il_erp_* role that can reach a gated table or a Layer 5 function
  FOR r IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'il\_erp\_%' AND rolname NOT IN ('il_erp_guard') LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l5_current_context(), ledger.l5_ctx(),
                      ledger.require_human_approval(text,uuid), ledger.jcs(jsonb), ledger.jcs_sha256(jsonb) TO %I', r.rolname);
  END LOOP;
END
$$;
-- gateway-only entry points
GRANT EXECUTE ON FUNCTION
  ledger.authenticate_api_key(text,bytea),
  ledger.authenticate_console_session(bytea,bytea,bytea),
  ledger.begin_request(text,uuid,uuid,text,text,text),
  ledger.idem_acquire(character varying,text,text,bytea),
  ledger.idem_complete(character varying,text,smallint,jsonb,uuid),
  ledger.idem_release(character varying)
TO il_erp_gateway;
