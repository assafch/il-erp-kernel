-- ============================================================================
-- 0201 — Layer 6 lane C (part 2): #12 security_events + the IP-hash key ring + the guard writers.
--        06-iam spec §1.3 #12, §1.4 item 5 (L6-ADJ-15 telemetry re-route), §2.3 (ip_hash), torture #33 #34 #39.
--
--   security_ip_hash_keys (lane table, platform, guard-only, append-only)  HMAC-SHA256 keys for ip_hash, versioned.
--                          The newest key hashes; older keys are kept (spec §2.3: >= 24 months) so old hashes can still
--                          be correlated. Never readable by a runtime role.
--   #12 security_events    TENANT or PLATFORM scope, append-only, one global hash chain (prev_hash -> row_hash).
--                          Written ONLY by _sec_emit() (guard). Every writer takes one transaction-scoped advisory lock
--                          (the chain lock) BEFORE it reads the chain head, so event_seq order = commit order. The SIEM
--                          watermark (0203) relies on that: no event with a lower event_seq can commit later.
--                          Callers that must survive a rollback (gateway 404 probes, login failures) call the writer
--                          on their OWN connection as il_erp_security_writer (src/layer6/c-security/security-events.ts),
--                          so the event commits in a tiny transaction of its own and the chain lock is held for
--                          microseconds. No hot row is locked inside the business transaction (torture #33).
--                          details_jsonb is scrubbed by _sec_clean_details(): only allow-listed keys and scalar values
--                          survive; values that look like PII (email, 7+ digit runs, IBAN, IP address, sk_ / Bearer
--                          secrets) are replaced by '[REDACTED]'. The raw IP never reaches a row: only ip_hash.
--   Writers
--     sec_record_event(...)             generic guard writer (il_erp_security_writer, il_erp_guard)
--     sec_record_gateway_telemetry(...) Layer 5 RATE_LIMIT_HIT / CROSS_TENANT_PROBE -> security_events, never
--                                       audit_events (L6-ADJ-15). The gateway call is wired at integration.
--     sec_record_login_failure(...)     pre-tenant LOGIN_FAILED (PLATFORM scope, no tenant_id) (torture #33)
--   Read: SELECT only for il_erp_security_officer (RLS: own tenant). Tier / CPA roles have no grant at all (#39).
--
-- Lock rank: the chain lock is an advisory lock taken LAST by every caller (after any tenant row lock), so it never
-- inverts the 55-rank order; security_events rows themselves are never locked.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;
SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------- IP-hash key ring (platform, guard-only)
CREATE TABLE ledger.security_ip_hash_keys (
  key_version  SMALLINT     PRIMARY KEY CHECK (key_version > 0),
  key_bytes    BYTEA        NOT NULL CHECK (octet_length(key_bytes) = 32),
  created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
  retired_at   TIMESTAMPTZ,
  CHECK (retired_at IS NULL OR retired_at >= created_at)
);

-- ---------------------------------------------------------------- #12 security_events
CREATE TABLE ledger.security_events (
  event_seq            BIGINT       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id             UUID         NOT NULL UNIQUE DEFAULT ledger.gen_uuid_v7(),
  scope                TEXT         NOT NULL CHECK (scope IN ('TENANT','PLATFORM')),
  tenant_id            UUID         REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  global_identity_id   UUID,        -- seam: REFERENCES global_identities(id) (lane A, spec #2) at integration
  actor_user_id        UUID,
  break_glass_id       UUID         REFERENCES ledger.break_glass_access_logs(id) ON DELETE RESTRICT,
  event_type           VARCHAR(60)  NOT NULL CHECK (event_type ~ '^[A-Z][A-Z0-9_]{2,59}$'),
  severity             TEXT         NOT NULL CHECK (severity IN ('INFO','WARN','HIGH','CRITICAL')),
  occurrence_count     INTEGER      NOT NULL DEFAULT 1 CHECK (occurrence_count > 0),
  ip_hash              BYTEA        CHECK (ip_hash IS NULL OR octet_length(ip_hash) = 32),
  ip_hash_key_version  SMALLINT     REFERENCES ledger.security_ip_hash_keys(key_version) ON DELETE RESTRICT,
  country_code         CHAR(2)      CHECK (country_code IS NULL OR country_code ~ '^[A-Z]{2}$'),
  details_jsonb        JSONB        NOT NULL CHECK (jsonb_typeof(details_jsonb) = 'object'),
  prev_hash            BYTEA        NOT NULL CHECK (octet_length(prev_hash) = 32),
  row_hash             BYTEA        NOT NULL CHECK (octet_length(row_hash) = 32),
  retain_until         TIMESTAMPTZ  NOT NULL DEFAULT now() + INTERVAL '24 months',
  created_at           TIMESTAMPTZ  NOT NULL DEFAULT now(),
  CONSTRAINT ck_se_scope_tenant CHECK ((scope = 'TENANT') = (tenant_id IS NOT NULL)),
  CONSTRAINT ck_se_ip_hash_pair CHECK ((ip_hash IS NULL) = (ip_hash_key_version IS NULL)),
  CONSTRAINT ck_se_retain_24m CHECK (retain_until >= created_at + INTERVAL '24 months'),
  CONSTRAINT ck_se_actor_tenant CHECK (actor_user_id IS NULL OR tenant_id IS NOT NULL),
  FOREIGN KEY (tenant_id, actor_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_se_tenant_seq ON ledger.security_events (tenant_id, event_seq DESC) WHERE tenant_id IS NOT NULL;
CREATE INDEX idx_se_retain ON ledger.security_events (retain_until);

DO $$
DECLARE
  v_tbl text;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY['security_ip_hash_keys','security_events'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('CREATE TRIGGER trg_%I_no_truncate BEFORE TRUNCATE ON ledger.%I FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate()',
                   v_tbl, v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%I_no_truncate', v_tbl, v_tbl);
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', v_tbl);
  END LOOP;
END
$$;
CREATE POLICY p_platform_guard_only ON ledger.security_ip_hash_keys FOR ALL USING (false) WITH CHECK (false);
-- tenant rows are readable by the security officer of THAT tenant only; PLATFORM rows by nobody (guard functions)
CREATE POLICY p_tenant_iso ON ledger.security_events FOR ALL
  USING (tenant_id IS NOT NULL AND tenant_id = ledger.current_tenant_id())
  WITH CHECK (tenant_id IS NOT NULL AND tenant_id = ledger.current_tenant_id());

GRANT SELECT, INSERT ON ledger.security_ip_hash_keys TO il_erp_guard;
GRANT SELECT, INSERT, DELETE ON ledger.security_events TO il_erp_guard;
GRANT SELECT ON ledger.security_events TO il_erp_security_officer;
-- explicit: no tier / CPA / gateway / preview / break-glass role may read or write security events (torture #39)
REVOKE ALL ON ledger.security_events FROM il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post,
                                          il_erp_cpa_auditor, il_erp_gateway, il_erp_preview, il_erp_break_glass;

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- first key (synthetic, random per database). Rotation: ledger.sec_rotate_ip_hash_key().
INSERT INTO ledger.security_ip_hash_keys (key_version, key_bytes) VALUES (1, public.gen_random_bytes(32));

-- ---------------------------------------------------------------- append-only + purge window
-- INSERT: only il_erp_guard (inside _sec_emit). UPDATE: never. DELETE: only inside sec_purge_security_events(), which
-- sets ledger.sec_purge = 'on' for its own transaction, and only for rows past retain_until.
CREATE FUNCTION ledger.tg_sec_events_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'SEC_GUARDED_WRITE: security_events rows are written only by the guard writers (caller=%)', current_user
        USING ERRCODE = '42501';
    END IF;
    NEW.created_at := now();   -- server time; retain_until is then checked against it (ck_se_retain_24m)
    RETURN NEW;
  ELSIF TG_OP = 'DELETE' THEN
    IF current_user = 'il_erp_guard' AND current_setting('ledger.sec_purge', true) = 'on' AND OLD.retain_until < now() THEN
      RETURN OLD;
    END IF;
    RAISE EXCEPTION 'SEC_APPEND_ONLY: security_events rows are deleted only by sec_purge_security_events() after retain_until'
      USING ERRCODE = '42501';
  END IF;
  RAISE EXCEPTION 'SEC_APPEND_ONLY: security_events is append-only (% refused)', TG_OP USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER trg_se_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.security_events
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_events_guard();
ALTER TABLE ledger.security_events ENABLE ALWAYS TRIGGER trg_se_guard;
CREATE TRIGGER trg_ship_append_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.security_ip_hash_keys
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_append_only();
ALTER TABLE ledger.security_ip_hash_keys ENABLE ALWAYS TRIGGER trg_ship_append_only;

-- ---------------------------------------------------------------- IP hash (HMAC-SHA256 with a versioned key)
-- canonical form: IPv4 = the host address; IPv6 = the /64 network (privacy extensions rotate the low 64 bits)
CREATE FUNCTION ledger._sec_ip_hash(p_ip inet, OUT ip_hash bytea, OUT key_version smallint)
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_canon text;
  v_key   bytea;
BEGIN
  IF p_ip IS NULL THEN
    RETURN;
  END IF;
  v_canon := CASE WHEN family(p_ip) = 6 THEN host(network(set_masklen(p_ip, 64))) || '/64' ELSE host(p_ip) END;
  SELECT k.key_version, k.key_bytes INTO key_version, v_key
    FROM ledger.security_ip_hash_keys k WHERE k.retired_at IS NULL ORDER BY k.key_version DESC LIMIT 1;
  IF v_key IS NULL THEN
    RAISE EXCEPTION 'SEC_IP_HASH_KEY_MISSING: no active ip_hash key' USING ERRCODE = '55000';
  END IF;
  -- domain-separated input: 'il-erp-ip-v1' 0x00 <canonical ip> (bytea: a text value cannot hold a NUL byte)
  ip_hash := public.hmac(convert_to('il-erp-ip-v1', 'UTF8') || '\x00'::bytea || convert_to(v_canon, 'UTF8'), v_key, 'sha256');
END;
$$;

-- new key version: the newest key hashes from now on; older keys stay (24-month correlation window, spec §2.3)
CREATE FUNCTION ledger.sec_rotate_ip_hash_key()
RETURNS smallint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_next smallint;
BEGIN
  PERFORM pg_advisory_xact_lock(7262016200002);   -- one rotation at a time (key_version is the PK anyway)
  SELECT COALESCE(max(k.key_version), 0) + 1 INTO v_next FROM ledger.security_ip_hash_keys k;
  INSERT INTO ledger.security_ip_hash_keys (key_version, key_bytes) VALUES (v_next, public.gen_random_bytes(32));
  RETURN v_next;
END;
$$;

-- ---------------------------------------------------------------- details scrubber (allow-list + PII redaction)
CREATE FUNCTION ledger._sec_clean_details(p_details jsonb)
RETURNS jsonb
LANGUAGE plpgsql
IMMUTABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  allowed CONSTANT text[] := ARRAY[
    'route','method','http_status','operation','reason','code','count','window_seconds','limit','credential_kind',
    'key_class','channel','scope_kind','break_glass_id','incident_id','incident_no','stream','event_kind','from','to',
    'request_id','status','severity','category','dataset','result','attempts','target_kind','source','note_code'];
  k       text;
  v       jsonb;
  s       text;
  out     jsonb := '{}'::jsonb;
  dropped integer := 0;
  redacted integer := 0;
BEGIN
  IF p_details IS NULL OR jsonb_typeof(p_details) <> 'object' THEN
    RETURN '{}'::jsonb;
  END IF;
  FOR k, v IN SELECT x.key, x.value FROM jsonb_each(p_details) x LOOP
    IF NOT (k = ANY (allowed)) OR jsonb_typeof(v) IN ('object','array') THEN
      dropped := dropped + 1;
      CONTINUE;
    END IF;
    IF jsonb_typeof(v) = 'string' THEN
      s := v #>> '{}';
      -- UUIDs are identifiers, not PII: remove them before the digit-run test
      IF length(s) > 200
         OR s ~ '@'
         OR regexp_replace(s, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '', 'g') ~ '[0-9]{7,}'
         OR regexp_replace(s, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '', 'g') ~ '[0-9][0-9 -]{7,}[0-9]'
         OR s ~* '\mIL[0-9]{2}'
         OR s ~* '(^|[^a-z])(sk|pk|rk)_[a-z0-9_]{6,}'
         OR s ~* 'bearer\s'
         OR s ~ '(^|[^0-9])[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
         OR s ~* '(^|[^0-9a-f:])[0-9a-f]{1,4}(:[0-9a-f]{0,4}){3,}' THEN
        out := out || jsonb_build_object(k, '[REDACTED]');
        redacted := redacted + 1;
        CONTINUE;
      END IF;
    END IF;
    out := out || jsonb_build_object(k, v);
  END LOOP;
  IF dropped > 0 THEN out := out || jsonb_build_object('_dropped_fields', dropped); END IF;
  IF redacted > 0 THEN out := out || jsonb_build_object('_redacted_fields', redacted); END IF;
  RETURN out;
END;
$$;

-- ---------------------------------------------------------------- the one chained insert (guard-internal)
-- The chain lock serialises inserts so event_seq order = chain order = commit order (the SIEM watermark contract).
-- It is held until the inserting transaction ends, so ONLY short, independent transactions insert here:
--   * the il_erp_security_writer writers below (the TS layer runs each on its own connection), and
--   * sec_drain_security_events(), which moves staged in-request events from security_event_outbox.
-- A guard function that runs inside a request transaction never inserts here; it calls _sec_stage() (no lock).
CREATE FUNCTION ledger._sec_insert_event(
  p_scope              text,
  p_tenant_id          uuid,
  p_event_type         text,
  p_severity           text,
  p_details_clean      jsonb,
  p_ip_hash            bytea,
  p_ip_hash_key_version smallint,
  p_actor_user_id      uuid,
  p_global_identity_id uuid,
  p_break_glass_id     uuid,
  p_country_code       text,
  p_occurrence_count   integer)
RETURNS ledger.security_events
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_prev    bytea;
  v_id      uuid := ledger.gen_uuid_v7();
  v_retain  timestamptz := now() + INTERVAL '24 months';
  v_row     ledger.security_events;
BEGIN
  PERFORM pg_advisory_xact_lock(7262016200001);
  SELECT e.row_hash INTO v_prev FROM ledger.security_events e ORDER BY e.event_seq DESC LIMIT 1;
  v_prev := COALESCE(v_prev, '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea);
  INSERT INTO ledger.security_events (event_id, scope, tenant_id, global_identity_id, actor_user_id, break_glass_id,
         event_type, severity, occurrence_count, ip_hash, ip_hash_key_version, country_code, details_jsonb,
         prev_hash, row_hash, retain_until)
  VALUES (v_id, p_scope, p_tenant_id, p_global_identity_id, p_actor_user_id, p_break_glass_id, p_event_type, p_severity,
          COALESCE(p_occurrence_count, 1), p_ip_hash, p_ip_hash_key_version, upper(p_country_code), p_details_clean,
          v_prev,
          public.digest(v_prev || convert_to(ledger.jcs(jsonb_build_object(
            'event_id', v_id, 'scope', p_scope, 'tenant_id', p_tenant_id, 'global_identity_id', p_global_identity_id,
            'actor_user_id', p_actor_user_id, 'break_glass_id', p_break_glass_id, 'event_type', p_event_type,
            'severity', p_severity, 'occurrence_count', COALESCE(p_occurrence_count, 1),
            'ip_hash', encode(p_ip_hash, 'hex'), 'ip_hash_key_version', p_ip_hash_key_version,
            'country_code', upper(p_country_code), 'details', p_details_clean)), 'UTF8'), 'sha256'),
          v_retain)
  RETURNING * INTO v_row;
  RETURN v_row;
END;
$$;

-- writer convenience: clean the details, hash the IP, insert (short writer transactions only, see above)
CREATE FUNCTION ledger._sec_emit(
  p_scope              text,
  p_tenant_id          uuid,
  p_event_type         text,
  p_severity           text,
  p_details            jsonb,
  p_client_ip          inet     DEFAULT NULL,
  p_actor_user_id      uuid     DEFAULT NULL,
  p_global_identity_id uuid     DEFAULT NULL,
  p_break_glass_id     uuid     DEFAULT NULL,
  p_country_code       text     DEFAULT NULL,
  p_occurrence_count   integer  DEFAULT 1)
RETURNS ledger.security_events
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_hash bytea;
  v_ipv  smallint;
BEGIN
  SELECT h.ip_hash, h.key_version INTO v_hash, v_ipv FROM ledger._sec_ip_hash(p_client_ip) h;
  RETURN ledger._sec_insert_event(p_scope, p_tenant_id, p_event_type, p_severity, ledger._sec_clean_details(p_details),
                                  v_hash, v_ipv, p_actor_user_id, p_global_identity_id, p_break_glass_id, p_country_code,
                                  p_occurrence_count);
END;
$$;

-- the row hash recomputed from a stored row (used by the SIEM ack and by tests)
CREATE FUNCTION ledger._sec_event_hash(e ledger.security_events)
RETURNS bytea
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT public.digest(e.prev_hash || convert_to(ledger.jcs(jsonb_build_object(
           'event_id', e.event_id, 'scope', e.scope, 'tenant_id', e.tenant_id, 'global_identity_id', e.global_identity_id,
           'actor_user_id', e.actor_user_id, 'break_glass_id', e.break_glass_id, 'event_type', e.event_type,
           'severity', e.severity, 'occurrence_count', e.occurrence_count,
           'ip_hash', encode(e.ip_hash, 'hex'), 'ip_hash_key_version', e.ip_hash_key_version, 'country_code', e.country_code,
           'details', e.details_jsonb)), 'UTF8'), 'sha256')
$$;

-- ---------------------------------------------------------------- staged in-request events (outbox)
-- Guard functions that run inside a request transaction (break-glass session / reads / revokes, incident open and
-- transitions) stage their event here: a plain insert, no chain lock, so a long or idle request never blocks the
-- security writers (login failures, probes). The event commits or rolls back WITH the state change it describes.
-- sec_drain_security_events() (security writer / SIEM exporter, short transaction) chains staged rows into
-- security_events in staging order and records the link. Rows are never deleted; the drain link is set once.
SET LOCAL ROLE il_erp_owner;
CREATE TABLE ledger.security_event_outbox (
  staged_seq           BIGINT       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  scope                TEXT         NOT NULL CHECK (scope IN ('TENANT','PLATFORM')),
  tenant_id            UUID         REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  actor_user_id        UUID,
  break_glass_id       UUID         REFERENCES ledger.break_glass_access_logs(id) ON DELETE RESTRICT,
  event_type           VARCHAR(60)  NOT NULL CHECK (event_type ~ '^[A-Z][A-Z0-9_]{2,59}$'),
  severity             TEXT         NOT NULL CHECK (severity IN ('INFO','WARN','HIGH','CRITICAL')),
  ip_hash              BYTEA        CHECK (ip_hash IS NULL OR octet_length(ip_hash) = 32),
  ip_hash_key_version  SMALLINT     REFERENCES ledger.security_ip_hash_keys(key_version) ON DELETE RESTRICT,
  details_clean        JSONB        NOT NULL CHECK (jsonb_typeof(details_clean) = 'object'),
  staged_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
  drained_event_seq    BIGINT       UNIQUE REFERENCES ledger.security_events(event_seq) ON DELETE RESTRICT,
  drained_at           TIMESTAMPTZ,
  CONSTRAINT ck_seo_scope_tenant CHECK ((scope = 'TENANT') = (tenant_id IS NOT NULL)),
  CONSTRAINT ck_seo_ip_pair CHECK ((ip_hash IS NULL) = (ip_hash_key_version IS NULL)),
  CONSTRAINT ck_seo_drained_pair CHECK ((drained_event_seq IS NULL) = (drained_at IS NULL)),
  FOREIGN KEY (tenant_id, actor_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_seo_pending ON ledger.security_event_outbox (staged_seq) WHERE drained_event_seq IS NULL;
ALTER TABLE ledger.security_event_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.security_event_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY p_platform_guard_only ON ledger.security_event_outbox FOR ALL USING (false) WITH CHECK (false);
CREATE TRIGGER trg_security_event_outbox_no_truncate BEFORE TRUNCATE ON ledger.security_event_outbox
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.security_event_outbox ENABLE ALWAYS TRIGGER trg_security_event_outbox_no_truncate;
REVOKE ALL ON ledger.security_event_outbox FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ledger.security_event_outbox TO il_erp_guard;
RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.tg_sec_outbox_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'SEC_GUARDED_WRITE: security_event_outbox is written only by the sec_* guard functions (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    NEW.staged_at := now();
    NEW.drained_event_seq := NULL;
    NEW.drained_at := NULL;
    RETURN NEW;
  ELSIF TG_OP = 'UPDATE' THEN
    -- only the one-time drain link may be set; every staged column is frozen
    IF OLD.drained_event_seq IS NOT NULL OR NEW.drained_event_seq IS NULL
       OR (to_jsonb(NEW) - 'drained_event_seq' - 'drained_at') IS DISTINCT FROM (to_jsonb(OLD) - 'drained_event_seq' - 'drained_at') THEN
      RAISE EXCEPTION 'SEC_APPEND_ONLY: a staged event is only linked once to its security_events row' USING ERRCODE = '42501';
    END IF;
    NEW.drained_at := now();
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'SEC_APPEND_ONLY: security_event_outbox rows are never deleted' USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION ledger.tg_sec_outbox_guard() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_sec_outbox_guard() FROM PUBLIC;
CREATE TRIGGER trg_seo_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.security_event_outbox
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_outbox_guard();
ALTER TABLE ledger.security_event_outbox ENABLE ALWAYS TRIGGER trg_seo_guard;

-- in-request staging (no lock). Same arguments as _sec_emit (global_identity_id and country stay with the writers).
CREATE FUNCTION ledger._sec_stage(
  p_scope              text,
  p_tenant_id          uuid,
  p_event_type         text,
  p_severity           text,
  p_details            jsonb,
  p_client_ip          inet     DEFAULT NULL,
  p_actor_user_id      uuid     DEFAULT NULL,
  p_global_identity_id uuid     DEFAULT NULL,
  p_break_glass_id     uuid     DEFAULT NULL)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_hash bytea;
  v_ipv  smallint;
  v_seq  bigint;
BEGIN
  IF p_global_identity_id IS NOT NULL THEN
    RAISE EXCEPTION 'SEC_STAGE_GLOBAL_IDENTITY: pre-tenant identity events go through the security writer' USING ERRCODE = '22023';
  END IF;
  SELECT h.ip_hash, h.key_version INTO v_hash, v_ipv FROM ledger._sec_ip_hash(p_client_ip) h;
  INSERT INTO ledger.security_event_outbox (scope, tenant_id, actor_user_id, break_glass_id, event_type, severity, ip_hash,
                                            ip_hash_key_version, details_clean)
  VALUES (p_scope, p_tenant_id, p_actor_user_id, p_break_glass_id, p_event_type, p_severity, v_hash, v_ipv,
          ledger._sec_clean_details(p_details))
  RETURNING staged_seq INTO v_seq;
  RETURN v_seq;
END;
$$;

-- chain staged events into security_events (short transaction: security writer or SIEM exporter)
CREATE FUNCTION ledger.sec_drain_security_events(p_limit integer)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  o ledger.security_event_outbox;
  v ledger.security_events;
  n integer := 0;
BEGIN
  FOR o IN SELECT * FROM ledger.security_event_outbox x WHERE x.drained_event_seq IS NULL
            ORDER BY x.staged_seq LIMIT LEAST(GREATEST(COALESCE(p_limit, 500), 1), 5000)
            FOR UPDATE SKIP LOCKED LOOP
    v := ledger._sec_insert_event(o.scope, o.tenant_id, o.event_type, o.severity, o.details_clean, o.ip_hash,
                                  o.ip_hash_key_version, o.actor_user_id, NULL, o.break_glass_id, NULL, 1);
    UPDATE ledger.security_event_outbox x SET drained_event_seq = v.event_seq WHERE x.staged_seq = o.staged_seq;
    n := n + 1;
  END LOOP;
  RETURN jsonb_build_object('drained', n,
    'pending', (SELECT count(*) FROM ledger.security_event_outbox x WHERE x.drained_event_seq IS NULL));
END;
$$;

-- ---------------------------------------------------------------- public writers (il_erp_security_writer)
CREATE FUNCTION ledger.sec_record_event(
  p_scope              text,
  p_tenant_id          uuid,
  p_event_type         text,
  p_severity           text,
  p_details            jsonb,
  p_client_ip          inet,
  p_actor_user_id      uuid,
  p_global_identity_id uuid,
  p_country_code       text,
  p_occurrence_count   integer)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v ledger.security_events;
BEGIN
  IF p_event_type LIKE 'BREAK_GLASS%' OR p_event_type LIKE 'INCIDENT%' THEN
    -- those types are emitted only by the break-glass / incident guards themselves (no spoofed lifecycle events)
    RAISE EXCEPTION 'SEC_EVENT_TYPE_RESERVED: % is written only by its own guard', p_event_type USING ERRCODE = '42501';
  END IF;
  v := ledger._sec_emit(p_scope, p_tenant_id, p_event_type, p_severity, p_details, p_client_ip, p_actor_user_id,
                        p_global_identity_id, NULL, p_country_code, p_occurrence_count);
  RETURN jsonb_build_object('event_id', v.event_id::text, 'event_seq', v.event_seq);
END;
$$;

-- Layer 5 telemetry re-route (L6-ADJ-15): these two never go to the statutory audit_events
CREATE FUNCTION ledger.sec_record_gateway_telemetry(
  p_event_type     text,
  p_tenant_id      uuid,
  p_actor_user_id  uuid,
  p_details        jsonb,
  p_client_ip      inet)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v ledger.security_events;
BEGIN
  IF p_event_type NOT IN ('RATE_LIMIT_HIT','CROSS_TENANT_PROBE') THEN
    RAISE EXCEPTION 'SEC_TELEMETRY_TYPE: only RATE_LIMIT_HIT / CROSS_TENANT_PROBE are gateway telemetry (got %)', p_event_type
      USING ERRCODE = '22023';
  END IF;
  IF p_tenant_id IS NULL THEN
    RAISE EXCEPTION 'SEC_TELEMETRY_TENANT: gateway telemetry belongs to the authenticated caller''s tenant' USING ERRCODE = '22023';
  END IF;
  v := ledger._sec_emit('TENANT', p_tenant_id, p_event_type,
                        CASE WHEN p_event_type = 'CROSS_TENANT_PROBE' THEN 'HIGH' ELSE 'WARN' END,
                        p_details, p_client_ip, p_actor_user_id);
  RETURN jsonb_build_object('event_id', v.event_id::text, 'event_seq', v.event_seq);
END;
$$;

-- pre-tenant login failure (no tenant is known yet: PLATFORM scope) (torture #33)
CREATE FUNCTION ledger.sec_record_login_failure(p_global_identity_id uuid, p_reason text, p_client_ip inet)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v ledger.security_events;
BEGIN
  v := ledger._sec_emit('PLATFORM', NULL, 'LOGIN_FAILED', 'WARN', jsonb_build_object('reason', p_reason), p_client_ip,
                        NULL, p_global_identity_id);
  RETURN jsonb_build_object('event_id', v.event_id::text, 'event_seq', v.event_seq);
END;
$$;

-- ---------------------------------------------------------------- ownership + ACLs
DO $$
DECLARE
  f text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.tg_sec_events_guard()', 'ledger._sec_ip_hash(inet)', 'ledger.sec_rotate_ip_hash_key()',
    'ledger._sec_clean_details(jsonb)',
    'ledger._sec_insert_event(text,uuid,text,text,jsonb,bytea,smallint,uuid,uuid,uuid,text,integer)',
    'ledger._sec_emit(text,uuid,text,text,jsonb,inet,uuid,uuid,uuid,text,integer)',
    'ledger._sec_stage(text,uuid,text,text,jsonb,inet,uuid,uuid,uuid)',
    'ledger.sec_drain_security_events(integer)',
    'ledger._sec_event_hash(ledger.security_events)',
    'ledger.sec_record_event(text,uuid,text,text,jsonb,inet,uuid,uuid,text,integer)',
    'ledger.sec_record_gateway_telemetry(text,uuid,uuid,jsonb,inet)',
    'ledger.sec_record_login_failure(uuid,text,inet)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION
  ledger.sec_record_event(text,uuid,text,text,jsonb,inet,uuid,uuid,text,integer),
  ledger.sec_record_gateway_telemetry(text,uuid,uuid,jsonb,inet),
  ledger.sec_record_login_failure(uuid,text,inet),
  ledger.sec_drain_security_events(integer)
TO il_erp_security_writer;
GRANT EXECUTE ON FUNCTION ledger.sec_drain_security_events(integer) TO il_erp_siem_exporter;
-- key rotation is a platform operation
GRANT EXECUTE ON FUNCTION ledger.sec_rotate_ip_hash_key() TO il_erp_break_glass_admin;
