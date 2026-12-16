-- ============================================================================
-- 0200 — Layer 6 lane C (part 1): roles, break-glass tables (#8 #9 #10), request_context additions, begin_request
--        overload with client_ip. 06-iam spec §1.3 (#8-#10), §1.4 item 5 (request_context), §2.3 (break-glass).
--
--   roles (new, cluster-global, idempotent)
--     il_erp_security_writer   writes security_events through guard functions (own connection: survives a rollback)
--     il_erp_siem_exporter     reads security_events / moves siem_export_watermarks through guard functions
--     il_erp_break_glass       a break-glass session (NOINHERIT, NOBYPASSRLS, NO table grants: reads only through the
--                              sec_bg_* guard functions, which re-check expiry and revocation on every call)
--     il_erp_break_glass_admin platform-side break-glass open / notify / revoke (operators authenticate out of band)
--     All four are SET-able (never inherited) by il_erp_gateway, the same pattern as il_erp_preview (0095).
--
--   #8  break_glass_access_logs     platform, append-only. Two different operators, two WebAuthn challenge hashes,
--                                   TTL <= 60 minutes, server-forced granted_at (torture #38).
--   #9  break_glass_revocations     platform, append-only. Exactly one revoker: an operator or an active OWNER of the
--                                   target tenant (trigger).
--   #10 break_glass_notifications   platform, append-only. A status change is a new row. recipient_role (lane column)
--                                   names who was told: TENANT_OWNER / PRIVACY_OFFICER / PLATFORM_SOC.
--
--   request_context (Layer 5 #3; this lane owns the additions)
--     + client_ip INET, + break_glass_id UUID (FK #8), + client_ip_source TEXT
--     + ck_rc_break_glass_id      (credential_kind = 'BREAK_GLASS') = (break_glass_id IS NOT NULL)
--     + ck_rc_client_ip           channel = 'WORKER' OR client_ip IS NOT NULL OR client_ip_source = 'LEGACY_6ARG'
--       TRANSITIONAL RULE: the existing 6-argument begin_request() inserts no client_ip, and a CHECK cannot be deferred.
--       Its rows keep the column default client_ip_source = 'LEGACY_6ARG' and pass. Every new path (the 7-argument
--       overload, the break-glass session) writes 'GATEWAY' / 'BREAK_GLASS' and then MUST carry a client_ip.
--       When the gateway calls the 7-argument form everywhere, integration drops 'LEGACY_6ARG' from the CHECK
--       (spec §1.4: CHECK (channel = 'WORKER' OR client_ip IS NOT NULL)).
--   begin_request(text,uuid,uuid,text,text,text,inet)  NEW overload, no DEFAULTs (a default on $7 would make the
--     existing 6-argument calls ambiguous). A thin wrapper: it calls the unchanged 6-argument function and then stamps
--     client_ip on this transaction's row. The 6-argument signature is not touched.
--
-- Lock rank (00-skeleton §4): break_glass_* have no rank in the 55-rank table; they are platform rows locked only by
-- the sec_* functions, always BEFORE any tenant row and never together with ranks 1-55 (rank used: 0, "platform").
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- roles (cluster-global, idempotent)
DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['il_erp_security_writer','il_erp_siem_exporter','il_erp_break_glass','il_erp_break_glass_admin'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS', r);
    END IF;
    EXECUTE format('ALTER ROLE %I NOLOGIN NOINHERIT NOBYPASSRLS', r);
    EXECUTE format('GRANT %I TO il_erp_gateway WITH INHERIT FALSE, SET TRUE', r);
    EXECUTE format('GRANT USAGE ON SCHEMA ledger TO %I', r);
  END LOOP;
END
$$;

SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------- #8 break_glass_access_logs
CREATE TABLE ledger.break_glass_access_logs (
  id                                   UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  target_tenant_id                     UUID         REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  scope_kind                           TEXT         NOT NULL CHECK (scope_kind IN ('TENANT_READ_ONLY','TENANT_EMERGENCY_WRITE','PLATFORM_CLUSTER_MAINT')),
  -- seam: REFERENCES platform_operators(id) (lane A, spec #5) is added at integration
  operator_id                          UUID         NOT NULL,
  co_approver_id                       UUID         NOT NULL,
  operator_webauthn_challenge_sha256   BYTEA        NOT NULL CHECK (octet_length(operator_webauthn_challenge_sha256) = 32),
  co_approver_webauthn_challenge_sha256 BYTEA       NOT NULL CHECK (octet_length(co_approver_webauthn_challenge_sha256) = 32),
  pg_session_token_hash                BYTEA        NOT NULL UNIQUE CHECK (octet_length(pg_session_token_hash) = 32),
  incident_ticket_ref                  VARCHAR(60)  NOT NULL CHECK (btrim(incident_ticket_ref) <> ''),
  justification                        TEXT         NOT NULL CHECK (length(btrim(justification)) >= 15),
  granted_at                           TIMESTAMPTZ  NOT NULL DEFAULT now(),
  expires_at                           TIMESTAMPTZ  NOT NULL,
  CONSTRAINT ck_bgal_two_operators CHECK (operator_id <> co_approver_id),
  CONSTRAINT ck_bgal_two_challenges CHECK (operator_webauthn_challenge_sha256 <> co_approver_webauthn_challenge_sha256),
  CONSTRAINT ck_bgal_scope_tenant CHECK ((scope_kind = 'PLATFORM_CLUSTER_MAINT') = (target_tenant_id IS NULL)),
  CONSTRAINT ck_bgal_ttl CHECK (expires_at > granted_at AND expires_at <= granted_at + INTERVAL '60 minutes')
);
CREATE INDEX idx_bgal_tenant ON ledger.break_glass_access_logs (target_tenant_id, granted_at DESC);

-- ---------------------------------------------------------------- #9 break_glass_revocations
CREATE TABLE ledger.break_glass_revocations (
  break_glass_id                   UUID         PRIMARY KEY REFERENCES ledger.break_glass_access_logs(id) ON DELETE RESTRICT,
  revoked_by_operator_id           UUID,        -- seam: REFERENCES platform_operators(id) at integration
  revoked_by_tenant_owner_user_id  UUID         REFERENCES ledger.users(id) ON DELETE RESTRICT,  -- + trigger: an active OWNER of the target tenant
  revoke_reason                    TEXT         NOT NULL CHECK (length(btrim(revoke_reason)) >= 10),
  revoked_at                       TIMESTAMPTZ  NOT NULL DEFAULT now(),
  CONSTRAINT ck_bgr_one_revoker CHECK (num_nonnulls(revoked_by_operator_id, revoked_by_tenant_owner_user_id) = 1)
);

-- ---------------------------------------------------------------- #10 break_glass_notifications
CREATE TABLE ledger.break_glass_notifications (
  id                   UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  break_glass_id       UUID         NOT NULL REFERENCES ledger.break_glass_access_logs(id) ON DELETE RESTRICT,
  channel              TEXT         NOT NULL CHECK (channel IN ('EMAIL','SMS','WEBHOOK_SOC')),
  recipient_role       TEXT         NOT NULL CHECK (recipient_role IN ('TENANT_OWNER','PRIVACY_OFFICER','PLATFORM_SOC')),
  -- an opaque reference (user id, officer id, SOC queue). Never an address: the notifier resolves addresses itself.
  recipient_ref        VARCHAR(120) NOT NULL CHECK (btrim(recipient_ref) <> '' AND recipient_ref !~ '@' AND recipient_ref !~ '[0-9]{7,}'
                                                    OR recipient_ref ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                                                    OR recipient_ref ~ '^[A-Z_]+:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
  delivery_status      TEXT         NOT NULL CHECK (delivery_status IN ('DISPATCHED','DELIVERED','FAILED')),
  provider_message_id  VARCHAR(120),
  recorded_at          TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX idx_bgn_bg ON ledger.break_glass_notifications (break_glass_id, recipient_role, recorded_at DESC);

-- ---------------------------------------------------------------- RLS (platform rows: no runtime role reads them
-- directly; il_erp_guard has BYPASSRLS and serves every read through a sec_* function) + TRUNCATE block
DO $$
DECLARE
  v_tbl text;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY['break_glass_access_logs','break_glass_revocations','break_glass_notifications'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('CREATE POLICY p_platform_guard_only ON ledger.%I FOR ALL USING (false) WITH CHECK (false)', v_tbl);
    EXECUTE format('CREATE TRIGGER trg_%I_no_truncate BEFORE TRUNCATE ON ledger.%I FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate()',
                   v_tbl, v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%I_no_truncate', v_tbl, v_tbl);
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', v_tbl);
    EXECUTE format('GRANT SELECT, INSERT ON ledger.%I TO il_erp_guard', v_tbl);
  END LOOP;
END
$$;

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- append-only guard (INSERT only from guard functions)
CREATE FUNCTION ledger.tg_sec_append_only()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'SEC_GUARDED_WRITE: % rows are written only by the sec_* guard functions (caller=%)', TG_TABLE_NAME, current_user
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'SEC_APPEND_ONLY: % is append-only (% refused)', TG_TABLE_NAME, TG_OP USING ERRCODE = '42501';
END;
$$;

-- #8: server-forced granted_at (torture #38) — a client-supplied granted_at is overwritten, so a forged future
-- timestamp can never widen the 60-minute window
CREATE FUNCTION ledger.tg_sec_bgal_server_time()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  NEW.granted_at := now();
  RETURN NEW;
END;
$$;

CREATE FUNCTION ledger.tg_sec_bg_server_time_recorded()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_TABLE_NAME = 'break_glass_revocations' THEN
    NEW.revoked_at := now();
  ELSE
    NEW.recorded_at := now();
  END IF;
  RETURN NEW;
END;
$$;

-- #9: a tenant-owner revocation must come from an active OWNER of the target tenant; operators revoke any row
CREATE FUNCTION ledger.tg_sec_bgr_validate()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tenant uuid;
  v_scope  text;
BEGIN
  SELECT b.target_tenant_id, b.scope_kind INTO v_tenant, v_scope
    FROM ledger.break_glass_access_logs b WHERE b.id = NEW.break_glass_id;
  IF NEW.revoked_by_tenant_owner_user_id IS NOT NULL THEN
    IF v_tenant IS NULL OR NOT EXISTS (
         SELECT 1 FROM ledger.users u
          WHERE u.tenant_id = v_tenant AND u.id = NEW.revoked_by_tenant_owner_user_id
            AND u.role = 'OWNER' AND u.is_active AND NOT u.is_system) THEN
      RAISE EXCEPTION 'BREAK_GLASS_REVOKER_INVALID: only an active OWNER of the target tenant may revoke this break-glass grant'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_bgal_append_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.break_glass_access_logs
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_append_only();
CREATE TRIGGER trg_bgal_server_time BEFORE INSERT ON ledger.break_glass_access_logs
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_bgal_server_time();
CREATE TRIGGER trg_bgr_append_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.break_glass_revocations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_append_only();
CREATE TRIGGER trg_bgr_server_time BEFORE INSERT ON ledger.break_glass_revocations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_bg_server_time_recorded();
CREATE TRIGGER trg_bgr_validate BEFORE INSERT ON ledger.break_glass_revocations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_bgr_validate();
CREATE TRIGGER trg_bgn_append_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.break_glass_notifications
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_append_only();
CREATE TRIGGER trg_bgn_server_time BEFORE INSERT ON ledger.break_glass_notifications
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_bg_server_time_recorded();
ALTER TABLE ledger.break_glass_access_logs   ENABLE ALWAYS TRIGGER trg_bgal_append_only;
ALTER TABLE ledger.break_glass_access_logs   ENABLE ALWAYS TRIGGER trg_bgal_server_time;
ALTER TABLE ledger.break_glass_revocations   ENABLE ALWAYS TRIGGER trg_bgr_append_only;
ALTER TABLE ledger.break_glass_revocations   ENABLE ALWAYS TRIGGER trg_bgr_server_time;
ALTER TABLE ledger.break_glass_revocations   ENABLE ALWAYS TRIGGER trg_bgr_validate;
ALTER TABLE ledger.break_glass_notifications ENABLE ALWAYS TRIGGER trg_bgn_append_only;
ALTER TABLE ledger.break_glass_notifications ENABLE ALWAYS TRIGGER trg_bgn_server_time;

-- ---------------------------------------------------------------- request_context additions (owned by lane C)
ALTER TABLE ledger.request_context
  ADD COLUMN client_ip        INET,
  ADD COLUMN break_glass_id   UUID REFERENCES ledger.break_glass_access_logs(id) ON DELETE RESTRICT,
  ADD COLUMN client_ip_source TEXT NOT NULL DEFAULT 'LEGACY_6ARG'
    CHECK (client_ip_source IN ('LEGACY_6ARG','GATEWAY','BREAK_GLASS','WORKER'));
ALTER TABLE ledger.request_context
  ADD CONSTRAINT ck_rc_break_glass_id CHECK ((credential_kind = 'BREAK_GLASS') = (break_glass_id IS NOT NULL)),
  ADD CONSTRAINT ck_rc_client_ip CHECK (channel = 'WORKER' OR client_ip IS NOT NULL OR client_ip_source = 'LEGACY_6ARG'),
  ADD CONSTRAINT ck_rc_client_ip_source_kind CHECK ((client_ip_source = 'BREAK_GLASS') = (credential_kind = 'BREAK_GLASS'));
COMMENT ON COLUMN ledger.request_context.client_ip_source IS
  '0200 transitional marker: LEGACY_6ARG = row from the 6-argument begin_request() (no client_ip yet). Every other value '
  'requires client_ip unless channel = WORKER. Integration drops LEGACY_6ARG once the gateway passes client_ip everywhere.';

-- ---------------------------------------------------------------- begin_request: 7-argument overload (thin wrapper)
CREATE FUNCTION ledger.begin_request(
  p_credential_kind  text,
  p_credential_id    uuid,
  p_request_id       uuid,
  p_channel          text,
  p_agent_id         text,
  p_agent_session_id text,
  p_client_ip        inet)
RETURNS TABLE (tenant_id uuid, environment text, actor_user_id uuid, credential_kind text, key_class text, effective_tier text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF p_client_ip IS NULL AND p_channel IS DISTINCT FROM 'WORKER' THEN
    RAISE EXCEPTION 'CLIENT_IP_REQUIRED: the 7-argument begin_request() needs the edge-derived client IP' USING ERRCODE = 'L5401';
  END IF;
  -- every identity rule stays in the 6-argument function (one source of truth for the other lanes' changes)
  RETURN QUERY SELECT * FROM ledger.begin_request(p_credential_kind, p_credential_id, p_request_id, p_channel,
                                                  p_agent_id, p_agent_session_id);
  UPDATE ledger.request_context rc
     SET client_ip = p_client_ip, client_ip_source = 'GATEWAY'
   WHERE rc.xid = pg_current_xact_id();
END;
$$;
ALTER FUNCTION ledger.begin_request(text,uuid,uuid,text,text,text,inet) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.begin_request(text,uuid,uuid,text,text,text,inet) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.begin_request(text,uuid,uuid,text,text,text,inet) TO il_erp_guard, il_erp_gateway;

-- ---------------------------------------------------------------- ownership + ACLs of the trigger functions
DO $$
DECLARE
  f text;
BEGIN
  FOREACH f IN ARRAY ARRAY['ledger.tg_sec_append_only()', 'ledger.tg_sec_bgal_server_time()',
                           'ledger.tg_sec_bg_server_time_recorded()', 'ledger.tg_sec_bgr_validate()'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END
$$;
