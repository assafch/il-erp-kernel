-- ============================================================================
-- 0180 — Layer 6 lane A (identity) part 1: global identity tables + the lane-A columns on users and tenants.
--   06-iam-cybersecurity-privacy-spec.md §1.2 (L6-ADJ-03..07), §1.3 tables #1 #2 #5, §1.4 (users / tenants bullets).
--
--   oidc_issuers (#1)        global, guard-only. Allowed IdPs. Anti-SSRF: https only, no IP literal, no localhost /
--                            link-local / metadata / .internal / .local host (torture #11).
--   global_identities (#2)   global, guard-only. The ONE authority for (oidc_issuer, oidc_subject). Email is data, never
--                            a key: two identities may share an email.
--   platform_operators (#5)  platform, guard-only. Vendor operators with a verified hardware WebAuthn key (used by the
--                            break-glass lane). offboarded_at is one-way.
--   users                    + global_identity_id (FK #2), offboarded_at; CHECK (offboarded_at IS NULL OR NOT is_active)
--                            (torture #8); uq_users_tenant_gi (torture #12). Trigger: both columns are written only
--                            by il_erp_guard (lane-A functions); offboarded_at is one-way and needs a user_offboardings row.
--   tenants                  + owner_bootstrapped_at (one-way), money_freeze_until (never shortened while active),
--                            mfa_rollout_grace_until (at most 90 days ahead).
--
-- Not added here (other lanes): users.tenant_role_id / is_system / revision / last_access_review_at (lane B),
-- tenants.iam_revision (B), network / kms / ipal columns (D). users.oidc_issuer / oidc_subject never existed in this
-- kernel, so there is nothing to retire.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- shared lane-A trigger: server-side created_at (#38)
CREATE FUNCTION ledger.l6a_tg_force_created_at()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  -- L6-ADJ-18 / torture #38: a client can never back-date or post-date created_at (and so never stretch a TTL CHECK)
  NEW.created_at := now();
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.l6a_tg_force_created_at() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_tg_force_created_at() FROM PUBLIC;

-- ---------------------------------------------------------------- anti-SSRF host predicate
-- true when the host part of an https URL is a public DNS name (not an IP literal, not loopback / link-local /
-- metadata / internal names). Used by the oidc_issuers CHECKs.
CREATE FUNCTION ledger.l6a_is_public_https_url(p_url text)
RETURNS boolean
LANGUAGE sql
SECURITY DEFINER
IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog
AS $$
  SELECT p_url ~ '^https://[a-z0-9.-]+(/[A-Za-z0-9._~/-]*)?$'
     AND substring(p_url FROM '^https://([a-z0-9.-]+)') ~ '^[a-z0-9-]+(\.[a-z0-9-]+)+$'
     AND substring(p_url FROM '^https://([a-z0-9.-]+)') !~ '^[0-9.]+$'
     AND substring(p_url FROM '^https://([a-z0-9.-]+)') !~ '(^|\.)(localhost|local|internal|localdomain|home|lan|arpa)$'
     AND substring(p_url FROM '^https://([a-z0-9.-]+)') !~ '^(metadata|instance-data)(\.|$)'
$$;
ALTER FUNCTION ledger.l6a_is_public_https_url(text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_is_public_https_url(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.l6a_is_public_https_url(text) TO il_erp_owner, il_erp_guard;

-- ---------------------------------------------------------------- #1 oidc_issuers (global)
CREATE TABLE ledger.oidc_issuers (
  issuer                text        PRIMARY KEY
                                    CHECK (issuer ~ '^https://[a-z0-9.-]+(/[A-Za-z0-9._~/-]*)?$')
                                    CHECK (ledger.l6a_is_public_https_url(issuer)),
  jwks_uri              text        NOT NULL CHECK (jwks_uri ~ '^https://') CHECK (ledger.l6a_is_public_https_url(jwks_uri)),
  allowed_for_tenant_id uuid        REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  pinned_jwks_sha256    bytea       CHECK (pinned_jwks_sha256 IS NULL OR octet_length(pinned_jwks_sha256) = 32),
  is_active             boolean     NOT NULL DEFAULT true,
  created_at            timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE ledger.oidc_issuers IS
  'L6 #1 (lane A): allowed OIDC issuers. Discovery / JWKS fetches go through the Layer 5 socket-pinned anti-SSRF path. Guard-only.';

-- ---------------------------------------------------------------- #2 global_identities (global, guard only)
CREATE TABLE ledger.global_identities (
  id                 uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  oidc_issuer        text        NOT NULL REFERENCES ledger.oidc_issuers(issuer) ON DELETE RESTRICT,
  oidc_subject       text        NOT NULL CHECK (length(oidc_subject) BETWEEN 1 AND 255),
  primary_email_norm text        NOT NULL CHECK (primary_email_norm = lower(btrim(primary_email_norm))
                                                 AND primary_email_norm ~ '^[^@\s]+@[^@\s]+$'),
  email_verified     boolean     NOT NULL DEFAULT false,
  is_suspended       boolean     NOT NULL DEFAULT false,
  suspended_reason   text,
  created_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (oidc_issuer, oidc_subject),
  CHECK (NOT is_suspended OR length(btrim(suspended_reason)) > 0)
);
COMMENT ON TABLE ledger.global_identities IS
  'L6 #2 (lane A): the single authority for (oidc_issuer, oidc_subject). Users bind to it by users.global_identity_id. '
  'Never matched by email. No cross-tenant lock lives here (identity_auth_locks is per tenant + environment).';

-- ---------------------------------------------------------------- #5 platform_operators (platform)
CREATE TABLE ledger.platform_operators (
  id                        uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  global_identity_id        uuid        NOT NULL UNIQUE REFERENCES ledger.global_identities(id) ON DELETE RESTRICT,
  operator_code             varchar(40) NOT NULL UNIQUE,
  full_name                 varchar(80) NOT NULL,
  operator_role             text        NOT NULL CHECK (operator_role IN ('PLATFORM_SRE','PLATFORM_SECOPS','PLATFORM_DPO')),
  hw_webauthn_credential_id bytea       NOT NULL,
  hw_public_key_cose        bytea       NOT NULL,
  hw_aaguid                 uuid        NOT NULL,
  hw_attestation_verified   boolean     NOT NULL DEFAULT true CHECK (hw_attestation_verified = true),
  is_active                 boolean     NOT NULL DEFAULT true,
  offboarded_at             timestamptz,
  created_at                timestamptz NOT NULL DEFAULT now(),
  CHECK (offboarded_at IS NULL OR is_active = false)
);
COMMENT ON TABLE ledger.platform_operators IS
  'L6 #5 (lane A): vendor operators (hardware WebAuthn, attestation verified). Break-glass (lane C) references it.';

DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['oidc_issuers','global_identities','platform_operators'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I OWNER TO il_erp_owner', t);
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', t);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON ledger.%I TO il_erp_guard', t);
    EXECUTE format('CREATE TRIGGER trg_%s_no_truncate BEFORE TRUNCATE ON ledger.%I FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate()', t, t);
    EXECUTE format('CREATE TRIGGER trg_%s_created_at BEFORE INSERT ON ledger.%I FOR EACH ROW EXECUTE FUNCTION ledger.l6a_tg_force_created_at()', t, t);
  END LOOP;
END $$;

-- identity rows: the (issuer, subject) key is immutable; nothing is deleted; platform operator offboarding is one-way
CREATE FUNCTION ledger.l6a_tg_global_identity_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'L6A_IDENTITY_NO_DELETE: % rows are never deleted', TG_TABLE_NAME USING ERRCODE = '42501';
  END IF;
  IF TG_TABLE_NAME = 'global_identities' THEN
    IF TG_OP = 'INSERT' THEN
      IF NOT EXISTS (SELECT 1 FROM ledger.oidc_issuers i WHERE i.issuer = NEW.oidc_issuer AND i.is_active) THEN
        RAISE EXCEPTION 'L6A_OIDC_ISSUER_NOT_ALLOWED: % is not an active entry of oidc_issuers', NEW.oidc_issuer
          USING ERRCODE = '23514';
      END IF;
    ELSIF (NEW.id, NEW.oidc_issuer, NEW.oidc_subject, NEW.created_at)
          IS DISTINCT FROM (OLD.id, OLD.oidc_issuer, OLD.oidc_subject, OLD.created_at) THEN
      RAISE EXCEPTION 'L6A_IDENTITY_IMMUTABLE: (oidc_issuer, oidc_subject) of a global identity never changes'
        USING ERRCODE = '42501';
    END IF;
  ELSIF TG_TABLE_NAME = 'platform_operators' AND TG_OP = 'UPDATE' THEN
    IF OLD.offboarded_at IS NOT NULL AND (NEW.offboarded_at IS DISTINCT FROM OLD.offboarded_at OR NEW.is_active) THEN
      RAISE EXCEPTION 'L6A_OPERATOR_OFFBOARD_ONE_WAY: an offboarded platform operator stays offboarded' USING ERRCODE = '42501';
    END IF;
    IF (NEW.id, NEW.global_identity_id, NEW.hw_webauthn_credential_id, NEW.hw_public_key_cose, NEW.hw_aaguid)
       IS DISTINCT FROM (OLD.id, OLD.global_identity_id, OLD.hw_webauthn_credential_id, OLD.hw_public_key_cose, OLD.hw_aaguid) THEN
      RAISE EXCEPTION 'L6A_OPERATOR_KEY_IMMUTABLE: register a new operator row for a new hardware key' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
ALTER FUNCTION ledger.l6a_tg_global_identity_guard() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_tg_global_identity_guard() FROM PUBLIC;
CREATE TRIGGER trg_global_identities_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.global_identities
  FOR EACH ROW EXECUTE FUNCTION ledger.l6a_tg_global_identity_guard();
CREATE TRIGGER trg_platform_operators_guard BEFORE UPDATE OR DELETE ON ledger.platform_operators
  FOR EACH ROW EXECUTE FUNCTION ledger.l6a_tg_global_identity_guard();
CREATE TRIGGER trg_oidc_issuers_guard BEFORE DELETE ON ledger.oidc_issuers
  FOR EACH ROW EXECUTE FUNCTION ledger.l6a_tg_global_identity_guard();

-- ---------------------------------------------------------------- users: global_identity_id + offboarded_at
ALTER TABLE ledger.users
  ADD COLUMN global_identity_id uuid REFERENCES ledger.global_identities(id) ON DELETE RESTRICT,
  ADD COLUMN offboarded_at      timestamptz;
ALTER TABLE ledger.users
  ADD CONSTRAINT chk_users_offboarded_inactive CHECK (offboarded_at IS NULL OR is_active = false);
CREATE UNIQUE INDEX uq_users_tenant_gi ON ledger.users (tenant_id, global_identity_id)
  WHERE global_identity_id IS NOT NULL AND offboarded_at IS NULL;
COMMENT ON COLUMN ledger.users.global_identity_id IS
  'L6 lane A: the OIDC identity (#2) bound to this user row. Written only by lane-A guard functions.';
COMMENT ON COLUMN ledger.users.offboarded_at IS
  'L6 lane A: set once by ledger.offboard_user() (needs a user_offboardings row). One-way: an offboarded user never returns.';

CREATE FUNCTION ledger.l6a_tg_users_identity_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.offboarded_at IS NOT NULL THEN
      RAISE EXCEPTION 'L6A_OFFBOARD_VIA_FUNCTION: a user row is never created offboarded' USING ERRCODE = '42501';
    END IF;
    IF NEW.global_identity_id IS NOT NULL AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'L6A_IDENTITY_BIND_VIA_FUNCTION: users.global_identity_id is set only by the onboarding functions (caller %)',
        current_user USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.global_identity_id IS DISTINCT FROM OLD.global_identity_id THEN
    IF OLD.global_identity_id IS NOT NULL OR current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'L6A_IDENTITY_BIND_IMMUTABLE: a user row is bound once, by the onboarding functions, and never re-bound'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  IF NEW.offboarded_at IS DISTINCT FROM OLD.offboarded_at THEN
    IF OLD.offboarded_at IS NOT NULL THEN
      RAISE EXCEPTION 'L6A_OFFBOARD_ONE_WAY: an offboarded user cannot be revived' USING ERRCODE = '42501';
    END IF;
    IF current_user <> 'il_erp_guard'
       OR NOT EXISTS (SELECT 1 FROM ledger.user_offboardings o WHERE o.tenant_id = NEW.tenant_id AND o.user_id = NEW.id) THEN
      RAISE EXCEPTION 'L6A_OFFBOARD_VIA_FUNCTION: users.offboarded_at is set only by ledger.offboard_user()' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.l6a_tg_users_identity_guard() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_tg_users_identity_guard() FROM PUBLIC;
-- (created in 0181 after user_offboardings exists: the function body references it)

-- ---------------------------------------------------------------- tenants: three lane-A columns
ALTER TABLE ledger.tenants
  ADD COLUMN owner_bootstrapped_at   timestamptz,
  ADD COLUMN money_freeze_until      timestamptz,
  ADD COLUMN mfa_rollout_grace_until timestamptz;
COMMENT ON COLUMN ledger.tenants.owner_bootstrapped_at IS
  'L6 lane A: set once by ledger.l6a_bootstrap_tenant_owner(). One-way.';
COMMENT ON COLUMN ledger.tenants.money_freeze_until IS
  'L6 lane A: while > now(), dispatch_payment_run(), approve_supplier_bank_change() and start_treasury_transfer() refuse '
  '(L6A_MONEY_FROZEN). Set to now()+72h by the DUAL -> SOLO_OWNER kill-switch. Never shortened while in force.';
COMMENT ON COLUMN ledger.tenants.mfa_rollout_grace_until IS
  'L6 lane A: end of the announced MFA rollout window (at most 90 days ahead when set).';

CREATE FUNCTION ledger.l6a_tg_tenants_identity_columns()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF OLD.owner_bootstrapped_at IS NOT NULL AND NEW.owner_bootstrapped_at IS DISTINCT FROM OLD.owner_bootstrapped_at THEN
    RAISE EXCEPTION 'L6A_BOOTSTRAP_ONE_WAY: tenants.owner_bootstrapped_at is set once' USING ERRCODE = '42501';
  END IF;
  IF OLD.money_freeze_until IS NOT NULL AND OLD.money_freeze_until > now()
     AND (NEW.money_freeze_until IS NULL OR NEW.money_freeze_until < OLD.money_freeze_until) THEN
    RAISE EXCEPTION 'L6A_MONEY_FREEZE_NOT_SHORTENED: an active money freeze (until %) cannot be lifted or shortened',
      OLD.money_freeze_until USING ERRCODE = '42501';
  END IF;
  IF NEW.mfa_rollout_grace_until IS DISTINCT FROM OLD.mfa_rollout_grace_until
     AND NEW.mfa_rollout_grace_until IS NOT NULL AND NEW.mfa_rollout_grace_until > now() + INTERVAL '90 days' THEN
    RAISE EXCEPTION 'L6A_MFA_GRACE_TOO_LONG: the MFA rollout grace window ends at most 90 days ahead' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.l6a_tg_tenants_identity_columns() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_tg_tenants_identity_columns() FROM PUBLIC;
CREATE TRIGGER trg_l6a_tenants_identity_columns
  BEFORE UPDATE OF owner_bootstrapped_at, money_freeze_until, mfa_rollout_grace_until ON ledger.tenants
  FOR EACH ROW EXECUTE FUNCTION ledger.l6a_tg_tenants_identity_columns();
