-- ============================================================================
-- 0212 — Layer 6 lane D (part 3): IP allowlists and emergency bypass grants (06-iam spec §1.3 ג #30-#31, §2.3, L6-ADJ-13).
--
--   tenant_ip_allowlists (#30, new)        fail-closed CIDR allowlist per tenant / environment / channel (/ role).
--                                          + deactivation_approval_token_id (lane D addition: a deactivation carries its
--                                          own consumed MANAGE_IP_ALLOWLIST token; the creating token stays in
--                                          approval_token_id). Rows are never deleted.
--   ip_allowlist_bypass_grants (#31, new)  OWNER emergency exit: usable 24h after the request, for 2h; the server sets
--                                          the times. hw_mfa_factor_id has NO FK yet (user_mfa_factors is lane A's):
--                                          see ledger._l6d_hw_factor_ok() and INTEGRATION NEEDED.
--   ledger.l6d_ip_allowed(tenant, channel, user, client_ip)       enforcement predicate (client_ip is a parameter)
--   ledger.l6d_assert_client_ip(tenant, channel, user, client_ip) raises IP_BLOCKED (403); marks a used bypass grant
--   ledger._l6d_request_client_ip()        seam: request_context.client_ip once lane C adds it (read dynamically), else NULL
--   self-lockout guard (deferred)          at COMMIT, for every tenant whose allowlist or ipal_*_mode changed: each ENFORCE
--                                          channel keeps >= 1 active row, and the request actor's own client_ip still
--                                          passes on the request's channel (unknown client_ip under ENFORCE = refused).
--
-- Lock order: tenants (1) -> tenant_ip_allowlists (43) -> ip_allowlist_bypass_grants (43, right after the allowlist).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- #30 tenant_ip_allowlists
CREATE TABLE ledger.tenant_ip_allowlists (
  id                             uuid         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                      uuid         NOT NULL,
  environment                    text         NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  channel                        text         NOT NULL CHECK (channel IN ('CONSOLE','REST','MCP')),
  applies_to_role                text         CHECK (applies_to_role IS NULL
                                                     OR applies_to_role IN ('OWNER','BOOKKEEPER','CPA_AUDITOR','OPERATOR','READONLY')),
  cidr                           cidr         NOT NULL,
  label                          varchar(60)  NOT NULL CHECK (length(btrim(label)) >= 1),
  is_active                      boolean      NOT NULL DEFAULT true,
  expires_at                     timestamptz,
  deactivated_at                 timestamptz,
  deactivated_by                 uuid,
  deactivation_approval_token_id uuid,
  approval_token_id              uuid         NOT NULL,
  expected_action_type_gen       text         GENERATED ALWAYS AS ('MANAGE_IP_ALLOWLIST') STORED,
  created_by                     uuid         NOT NULL,
  created_at                     timestamptz  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, approval_token_id),
  UNIQUE (tenant_id, deactivation_approval_token_id),
  CHECK (is_active = (deactivated_at IS NULL)),
  CHECK (is_active OR (deactivated_by IS NOT NULL AND deactivation_approval_token_id IS NOT NULL)),
  CHECK ((family(cidr) = 4 AND masklen(cidr) >= 16) OR (family(cidr) = 6 AND masklen(cidr) >= 32)),
  CHECK (NOT (cidr <<= '10.0.0.0/8' OR cidr <<= '172.16.0.0/12' OR cidr <<= '192.168.0.0/16' OR cidr <<= '100.64.0.0/10'
              OR cidr <<= '127.0.0.0/8' OR cidr <<= '169.254.0.0/16' OR cidr <<= 'fc00::/7' OR cidr <<= 'fe80::/10'
              OR cidr <<= '::1/128')),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants (id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, deactivated_by) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens (tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, deactivation_approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens (tenant_id, id, action_type) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_ipal_active ON ledger.tenant_ip_allowlists (tenant_id, environment, channel, COALESCE(applies_to_role, '*'), cidr)
  WHERE is_active;
COMMENT ON TABLE ledger.tenant_ip_allowlists IS
  '0212 (L6 lane D, spec #30): fail-closed CIDR allowlist, enforced by ledger.l6d_assert_client_ip() against the request '
  'client_ip when tenants.ipal_<channel>_mode = ENFORCE. Every row and every deactivation carries a consumed '
  'MANAGE_IP_ALLOWLIST token. Never deleted.';

-- ---------------------------------------------------------------- #31 ip_allowlist_bypass_grants
CREATE TABLE ledger.ip_allowlist_bypass_grants (
  id               uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id        uuid        NOT NULL,
  user_id          uuid        NOT NULL,
  hw_mfa_factor_id uuid        NOT NULL,   -- FK to user_mfa_factors(tenant_id, id) at integration (lane A table)
  requested_at     timestamptz NOT NULL DEFAULT now(),
  usable_from      timestamptz NOT NULL,
  expires_at       timestamptz NOT NULL,
  used_at          timestamptz,
  cancelled_at     timestamptz,
  cancelled_by     uuid,
  UNIQUE (tenant_id, id),
  CHECK (usable_from >= requested_at + INTERVAL '24 hours' AND expires_at <= usable_from + INTERVAL '2 hours'
         AND expires_at > usable_from),
  CHECK ((cancelled_at IS NULL) = (cancelled_by IS NULL)),
  FOREIGN KEY (tenant_id, user_id) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cancelled_by) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX ix_ipal_bypass_user ON ledger.ip_allowlist_bypass_grants (tenant_id, user_id, usable_from);
COMMENT ON TABLE ledger.ip_allowlist_bypass_grants IS
  '0212 (L6 lane D, spec #31): OWNER emergency bypass of the CONSOLE allowlist. usable_from = request + 24h and '
  'expires_at = usable_from + 2h are set by the server (no date forgery). Needs a verified hardware WebAuthn factor.';

DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_ip_allowlists','ip_allowlist_bypass_grants'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE ledger.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL USING (tenant_id = ledger.current_tenant_id()) '
                   'WITH CHECK (tenant_id = ledger.current_tenant_id())', t);
    EXECUTE format('ALTER TABLE ledger.%I OWNER TO il_erp_owner', t);
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', t);
    EXECUTE format('CREATE TRIGGER trg_%s_no_truncate BEFORE TRUNCATE ON ledger.%I FOR EACH STATEMENT '
                   'EXECUTE FUNCTION ledger.tg_block_truncate()', t, t);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%s_no_truncate', t, t);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON ledger.%I TO il_erp_guard', t);
  END LOOP;
END $$;

-- ---------------------------------------------------------------- seams (lane A: user_mfa_factors, lane C: client_ip)
-- request_context.client_ip, read dynamically: NULL until lane C adds the column (then no change is needed here).
CREATE FUNCTION ledger._l6d_request_client_ip()
RETURNS inet
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  v text;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = 'ledger.request_context'::regclass
                    AND a.attname = 'client_ip' AND NOT a.attisdropped) THEN
    RETURN NULL;
  END IF;
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    RETURN NULL;
  END IF;
  EXECUTE 'SELECT ($1).client_ip::text' INTO v USING c;
  RETURN v::inet;
END;
$$;

-- a verified hardware (roaming, attested, FIDO-certified, not backup-eligible) WebAuthn factor of this user.
-- Fail-closed: false while lane A's user_mfa_factors does not exist.
CREATE FUNCTION ledger._l6d_hw_factor_ok(p_tenant_id uuid, p_user_id uuid, p_factor_id uuid)
RETURNS boolean
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  ok boolean;
BEGIN
  IF to_regclass('ledger.user_mfa_factors') IS NULL THEN
    RETURN false;
  END IF;
  EXECUTE $q$
    SELECT EXISTS (SELECT 1 FROM ledger.user_mfa_factors f
                    WHERE f.tenant_id = $1 AND f.user_id = $2 AND f.id = $3
                      AND f.factor_kind = 'WEBAUTHN_ROAMING_HW' AND f.attestation_verified
                      AND f.backup_eligible IS FALSE AND f.mds_status = 'FIDO_CERTIFIED' AND f.revoked_at IS NULL)$q$
    INTO ok USING p_tenant_id, p_user_id, p_factor_id;
  RETURN COALESCE(ok, false);
END;
$$;

-- ---------------------------------------------------------------- enforcement predicate
CREATE FUNCTION ledger._l6d_ipal_mode(t ledger.tenants, p_channel text)
RETURNS text
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, ledger
AS $$
  SELECT CASE p_channel WHEN 'CONSOLE' THEN t.ipal_console_mode WHEN 'REST' THEN t.ipal_rest_mode
                        WHEN 'MCP' THEN t.ipal_mcp_mode END
$$;

-- 'ALLOW' | 'BYPASS' (an OWNER's usable bypass grant on CONSOLE) | 'DENY'
CREATE FUNCTION ledger._l6d_ip_decision(p_tenant_id uuid, p_channel text, p_user_id uuid, p_client_ip inet)
RETURNS text
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  t      ledger.tenants;
  v_role text;
BEGIN
  SELECT * INTO t FROM ledger.tenants x WHERE x.id = p_tenant_id;
  IF t.id IS NULL OR p_channel NOT IN ('CONSOLE','REST','MCP') THEN
    RETURN 'DENY';
  END IF;
  IF ledger._l6d_ipal_mode(t, p_channel) = 'OFF' THEN
    RETURN 'ALLOW';
  END IF;
  SELECT u.role INTO v_role FROM ledger.users u WHERE u.tenant_id = p_tenant_id AND u.id = p_user_id AND u.is_active;
  IF v_role IS NULL THEN
    RETURN 'DENY';
  END IF;
  IF p_client_ip IS NOT NULL AND EXISTS (
       SELECT 1 FROM ledger.tenant_ip_allowlists a
        WHERE a.tenant_id = p_tenant_id AND a.environment = t.environment AND a.channel = p_channel AND a.is_active
          AND (a.expires_at IS NULL OR a.expires_at > now())
          AND (a.applies_to_role IS NULL OR a.applies_to_role = v_role)
          AND p_client_ip <<= a.cidr) THEN
    RETURN 'ALLOW';
  END IF;
  IF p_channel = 'CONSOLE' AND v_role = 'OWNER' AND EXISTS (
       SELECT 1 FROM ledger.ip_allowlist_bypass_grants g
        WHERE g.tenant_id = p_tenant_id AND g.user_id = p_user_id AND g.cancelled_at IS NULL
          AND g.usable_from <= now() AND g.expires_at > now()) THEN
    RETURN 'BYPASS';
  END IF;
  RETURN 'DENY';
END;
$$;

CREATE FUNCTION ledger.l6d_ip_allowed(p_tenant_id uuid, p_channel text, p_user_id uuid, p_client_ip inet)
RETURNS boolean
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT ledger._l6d_ip_decision(p_tenant_id, p_channel, p_user_id, p_client_ip) IN ('ALLOW','BYPASS')
$$;

CREATE FUNCTION ledger.l6d_assert_client_ip(p_tenant_id uuid, p_channel text, p_user_id uuid, p_client_ip inet)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v text := ledger._l6d_ip_decision(p_tenant_id, p_channel, p_user_id, p_client_ip);
BEGIN
  IF v = 'DENY' THEN
    RAISE EXCEPTION 'IP_BLOCKED: the client address is not on this tenant''s % allowlist', p_channel USING ERRCODE = 'L5403';
  END IF;
  IF v = 'BYPASS' THEN
    UPDATE ledger.ip_allowlist_bypass_grants g SET used_at = now()
     WHERE g.tenant_id = p_tenant_id AND g.user_id = p_user_id AND g.cancelled_at IS NULL AND g.used_at IS NULL
       AND g.usable_from <= now() AND g.expires_at > now();
  END IF;
END;
$$;

-- ---------------------------------------------------------------- self-lockout guard (all write paths, at COMMIT)
CREATE FUNCTION ledger._l6d_ipal_assert_no_lockout(p_tenant_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  t   ledger.tenants;
  c   ledger.request_context;
  ch  text;
  ip  inet;
BEGIN
  SELECT * INTO t FROM ledger.tenants x WHERE x.id = p_tenant_id;
  FOREACH ch IN ARRAY ARRAY['CONSOLE','REST','MCP'] LOOP
    IF ledger._l6d_ipal_mode(t, ch) = 'ENFORCE' AND NOT EXISTS (
         SELECT 1 FROM ledger.tenant_ip_allowlists a
          WHERE a.tenant_id = t.id AND a.environment = t.environment AND a.channel = ch AND a.is_active
            AND (a.expires_at IS NULL OR a.expires_at > now())) THEN
      RAISE EXCEPTION 'IPAL_LAST_ACTIVE_ROW: % is in ENFORCE mode and would have no active allowlist row', ch
        USING ERRCODE = 'L5409';
    END IF;
  END LOOP;
  c := ledger.l5_current_context();
  IF c.xid IS NULL OR c.tenant_id IS DISTINCT FROM t.id OR c.actor_user_id IS NULL THEN
    RETURN;   -- no gateway request (migration / platform job): only the structural rule above applies
  END IF;
  IF ledger._l6d_ipal_mode(t, c.channel) = 'ENFORCE' THEN
    ip := ledger._l6d_request_client_ip();
    IF ip IS NULL THEN
      RAISE EXCEPTION 'IPAL_CLIENT_IP_UNKNOWN: % is in ENFORCE mode and the request client address is unknown, so the change cannot be proven safe',
        c.channel USING ERRCODE = 'L5409';
    END IF;
    IF ledger._l6d_ip_decision(t.id, c.channel, c.actor_user_id, ip) <> 'ALLOW' THEN
      RAISE EXCEPTION 'IPAL_SELF_LOCKOUT: this change would lock the acting user out of % (client address %)', c.channel, ip
        USING ERRCODE = 'L5409';
    END IF;
  END IF;
END;
$$;

CREATE FUNCTION ledger.tg_l6d_ipal_no_lockout()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  -- separate statements: PL/pgSQL resolves NEW.<field> when the statement runs, and tenants has no tenant_id
  IF TG_TABLE_NAME = 'tenants' THEN
    PERFORM ledger._l6d_ipal_assert_no_lockout(NEW.id);
  ELSE
    PERFORM ledger._l6d_ipal_assert_no_lockout(NEW.tenant_id);
  END IF;
  RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_l6d_ipal_no_lockout
  AFTER INSERT OR UPDATE ON ledger.tenant_ip_allowlists
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_ipal_no_lockout();
ALTER TABLE ledger.tenant_ip_allowlists ENABLE ALWAYS TRIGGER trg_l6d_ipal_no_lockout;
CREATE CONSTRAINT TRIGGER trg_l6d_ipal_mode_no_lockout
  AFTER UPDATE OF ipal_console_mode, ipal_rest_mode, ipal_mcp_mode ON ledger.tenants
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW
  WHEN (OLD.ipal_console_mode IS DISTINCT FROM NEW.ipal_console_mode OR OLD.ipal_rest_mode IS DISTINCT FROM NEW.ipal_rest_mode
        OR OLD.ipal_mcp_mode IS DISTINCT FROM NEW.ipal_mcp_mode)
  EXECUTE FUNCTION ledger.tg_l6d_ipal_no_lockout();
ALTER TABLE ledger.tenants ENABLE ALWAYS TRIGGER trg_l6d_ipal_mode_no_lockout;

-- ---------------------------------------------------------------- row guards
CREATE FUNCTION ledger.tg_l6d_tenant_ip_allowlists_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'IPAL_NO_DELETE: allowlist rows are deactivated, never deleted' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    NEW.created_at := now();
    IF NOT NEW.is_active OR NEW.deactivated_at IS NOT NULL OR NEW.deactivated_by IS NOT NULL
       OR NEW.deactivation_approval_token_id IS NOT NULL THEN
      RAISE EXCEPTION 'IPAL_LIFECYCLE: a new allowlist row starts active' USING ERRCODE = '23514';
    END IF;
    IF NEW.expires_at IS NOT NULL AND NEW.expires_at <= now() THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: expires_at is in the past' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.tenant_id, NEW.environment, NEW.channel, NEW.cidr, NEW.label, NEW.approval_token_id, NEW.created_by, NEW.created_at)
       IS DISTINCT FROM (OLD.tenant_id, OLD.environment, OLD.channel, OLD.cidr, OLD.label, OLD.approval_token_id, OLD.created_by, OLD.created_at)
     OR NEW.applies_to_role IS DISTINCT FROM OLD.applies_to_role OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
    RAISE EXCEPTION 'IPAL_IMMUTABLE: an allowlist row is never edited (deactivate it and add a new one)' USING ERRCODE = '42501';
  END IF;
  IF NOT OLD.is_active THEN
    RAISE EXCEPTION 'IPAL_LIFECYCLE: a deactivated row stays deactivated' USING ERRCODE = '42501';
  END IF;
  IF NOT NEW.is_active THEN
    NEW.deactivated_at := now();
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6d_tenant_ip_allowlists_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.tenant_ip_allowlists
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_tenant_ip_allowlists_guard();
ALTER TABLE ledger.tenant_ip_allowlists ENABLE ALWAYS TRIGGER trg_l6d_tenant_ip_allowlists_guard;

CREATE FUNCTION ledger.tg_l6d_ipal_bypass_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'IPAL_BYPASS_NO_DELETE: bypass grants are cancelled, never deleted' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    -- server time only: a client-supplied requested_at / usable_from / expires_at is overwritten
    NEW.requested_at := now();
    NEW.usable_from  := now() + INTERVAL '24 hours';
    NEW.expires_at   := NEW.usable_from + INTERVAL '2 hours';
    NEW.used_at := NULL;
    NEW.cancelled_at := NULL;
    NEW.cancelled_by := NULL;
    IF NOT EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = NEW.tenant_id AND u.id = NEW.user_id
                      AND u.is_active AND u.role = 'OWNER') THEN
      RAISE EXCEPTION 'IPAL_BYPASS_OWNER_ONLY: only an active OWNER can hold a bypass grant' USING ERRCODE = 'L5403';
    END IF;
    IF NOT ledger._l6d_hw_factor_ok(NEW.tenant_id, NEW.user_id, NEW.hw_mfa_factor_id) THEN
      RAISE EXCEPTION 'IPAL_BYPASS_HW_FACTOR_REQUIRED: a verified hardware WebAuthn key (attested, FIDO certified, not backup-eligible) of this OWNER is required'
        USING ERRCODE = 'L5403';
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.tenant_id, NEW.user_id, NEW.hw_mfa_factor_id, NEW.requested_at, NEW.usable_from, NEW.expires_at)
       IS DISTINCT FROM (OLD.tenant_id, OLD.user_id, OLD.hw_mfa_factor_id, OLD.requested_at, OLD.usable_from, OLD.expires_at)
     OR (OLD.used_at IS NOT NULL AND NEW.used_at IS DISTINCT FROM OLD.used_at)
     OR (OLD.cancelled_at IS NOT NULL AND (NEW.cancelled_at, NEW.cancelled_by) IS DISTINCT FROM (OLD.cancelled_at, OLD.cancelled_by)) THEN
    RAISE EXCEPTION 'IPAL_BYPASS_IMMUTABLE: only used_at and the cancellation are set, once' USING ERRCODE = '42501';
  END IF;
  IF OLD.cancelled_at IS NULL AND NEW.cancelled_at IS NOT NULL THEN
    NEW.cancelled_at := now();
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6d_ipal_bypass_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.ip_allowlist_bypass_grants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_ipal_bypass_guard();
ALTER TABLE ledger.ip_allowlist_bypass_grants ENABLE ALWAYS TRIGGER trg_l6d_ipal_bypass_guard;

-- ---------------------------------------------------------------- ownership and grants
DO $$
DECLARE
  f regprocedure;
  r text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._l6d_request_client_ip()'::regprocedure,
      'ledger._l6d_hw_factor_ok(uuid,uuid,uuid)'::regprocedure,
      'ledger._l6d_ipal_mode(ledger.tenants,text)'::regprocedure,
      'ledger._l6d_ip_decision(uuid,text,uuid,inet)'::regprocedure,
      'ledger.l6d_ip_allowed(uuid,text,uuid,inet)'::regprocedure,
      'ledger.l6d_assert_client_ip(uuid,text,uuid,inet)'::regprocedure,
      'ledger._l6d_ipal_assert_no_lockout(uuid)'::regprocedure,
      'ledger.tg_l6d_ipal_no_lockout()'::regprocedure,
      'ledger.tg_l6d_tenant_ip_allowlists_guard()'::regprocedure,
      'ledger.tg_l6d_ipal_bypass_guard()'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
  -- the enforcement entry points: called by begin_request (lane C wiring) under the gateway login
  FOREACH r IN ARRAY ARRAY['il_erp_gateway'] LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_ip_allowed(uuid,text,uuid,inet) TO %I', r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_assert_client_ip(uuid,text,uuid,inet) TO %I', r);
  END LOOP;
END $$;
