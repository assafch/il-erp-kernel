-- ============================================================================
-- 0210 — Layer 6 lane D (part 1): per-tenant envelope-encryption key metadata (06-iam spec §1.3 ג #28-#29, §2.1).
--
--   tenants (owned columns)              + network_policy_revision, kms_revision (approval-target revisions)
--                                        + ipal_console_mode, ipal_rest_mode, ipal_mcp_mode ('OFF' | 'ENFORCE')
--   kernel_vendor_identity               + allowed_kms_account_ids text[] NOT NULL DEFAULT '{}' (AWS account pinning)
--                                        + l6d_set_allowed_kms_account_ids() (il_erp_vendor_admin)
--   tenant_kms_keys (#28, new)           key METADATA only. Key material never lives in the database: kms_key_ref names
--                                        the CMK in the provider, wrapped_dek is the provider-wrapped data key.
--   kms_key_events (#29, new)            append-only, token-bound log of the key lifecycle (one event per token)
--   tg_l6d_tenants_seed_kms (new)        every tenant gets SECRETS_VAULT / OAUTH_SECRETS / AP_ATTACHMENTS v1 at creation
--                                        (LOCAL_HSM_PKCS11 stub refs), so the composite KMS FKs of 0211 always resolve.
--                                        Existing tenants are backfilled here.
--
-- Lock order (00-skeleton-design rank 43): tenants (1) -> ... -> tenant_kms_keys -> kms_key_events. Writers lock the
-- tenant row FOR NO KEY UPDATE first (it carries kms_revision), then the key rows.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- tenants: lane D columns
ALTER TABLE ledger.tenants
  ADD COLUMN network_policy_revision bigint NOT NULL DEFAULT 0 CHECK (network_policy_revision >= 0),
  ADD COLUMN kms_revision            bigint NOT NULL DEFAULT 0 CHECK (kms_revision >= 0),
  ADD COLUMN ipal_console_mode text NOT NULL DEFAULT 'OFF' CHECK (ipal_console_mode IN ('OFF','ENFORCE')),
  ADD COLUMN ipal_rest_mode    text NOT NULL DEFAULT 'OFF' CHECK (ipal_rest_mode IN ('OFF','ENFORCE')),
  ADD COLUMN ipal_mcp_mode     text NOT NULL DEFAULT 'OFF' CHECK (ipal_mcp_mode IN ('OFF','ENFORCE'));
COMMENT ON COLUMN ledger.tenants.kms_revision IS
  '0210 (L6 lane D): bumped by every approved KMS lifecycle commit; the ROTATE_KMS_KEY approval target revision.';
COMMENT ON COLUMN ledger.tenants.network_policy_revision IS
  '0210 (L6 lane D): bumped by every approved IP allowlist / mode change; the MANAGE_IP_ALLOWLIST approval target revision.';

-- ---------------------------------------------------------------- kernel_vendor_identity: AWS account pinning
CREATE FUNCTION ledger._l6d_valid_aws_account_ids(p_ids text[])
RETURNS boolean
LANGUAGE sql
IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog
AS $$
  SELECT p_ids IS NOT NULL
     AND array_position(p_ids, NULL) IS NULL
     AND NOT EXISTS (SELECT 1 FROM unnest(p_ids) x WHERE x !~ '^[0-9]{12}$')
$$;

ALTER TABLE ledger.kernel_vendor_identity
  ADD COLUMN allowed_kms_account_ids text[] NOT NULL DEFAULT '{}'::text[]
    CONSTRAINT kernel_vendor_identity_kms_accounts_check CHECK (ledger._l6d_valid_aws_account_ids(allowed_kms_account_ids));
COMMENT ON COLUMN ledger.kernel_vendor_identity.allowed_kms_account_ids IS
  '0210 (L6 lane D): the only AWS account ids whose il-central-1 CMKs tenant_kms_keys may reference (AWS_KMS_IL).';

-- ---------------------------------------------------------------- #28 tenant_kms_keys
CREATE TABLE ledger.tenant_kms_keys (
  id                      uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               uuid        NOT NULL,
  environment             text        NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  key_purpose             text        NOT NULL CHECK (key_purpose IN ('SECRETS_VAULT','OAUTH_SECRETS','MFA_SECRETS',
                                                                      'CRM_CONSENT_HMAC','AP_ATTACHMENTS','BACKUP_ENCRYPT')),
  retention_tax_year      smallint    CHECK (retention_tax_year IS NULL OR retention_tax_year BETWEEN 2020 AND 2100),
  key_version             integer     NOT NULL CHECK (key_version > 0),
  kms_provider            text        NOT NULL DEFAULT 'AWS_KMS_IL'
                                      CHECK (kms_provider IN ('AWS_KMS_IL','GCP_KMS_IL','AZURE_KEYVAULT_IL','HASHICORP_VAULT',
                                                              'LOCAL_HSM_PKCS11')),
  kms_key_ref             text        NOT NULL,
  wrapped_dek             bytea       CHECK (wrapped_dek IS NULL OR octet_length(wrapped_dek) BETWEEN 16 AND 4096),
  secondary_wrap_provider text        CHECK (secondary_wrap_provider IS NULL
                                             OR secondary_wrap_provider IN ('GCP_KMS_ME_WEST1','AWS_KMS_IL','AZURE_KEYVAULT_IL',
                                                                            'OFFLINE_HSM_IL')),
  secondary_key_ref       text,
  secondary_wrapped_dek   bytea       CHECK (secondary_wrapped_dek IS NULL OR octet_length(secondary_wrapped_dek) BETWEEN 16 AND 4096),
  status                  text        NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','ROTATING','RETIRED','SHREDDED')),
  protects_until          date,
  activated_at            timestamptz NOT NULL DEFAULT now(),
  retired_at              timestamptz,
  shredded_at             timestamptz,
  rotated_by              uuid,
  created_at              timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CONSTRAINT uq_tenant_kms_keys_version UNIQUE (tenant_id, environment, key_purpose, key_version),
  CHECK ((status = 'SHREDDED') = (wrapped_dek IS NULL AND shredded_at IS NOT NULL)),
  CHECK (status <> 'SHREDDED' OR key_purpose NOT IN ('BACKUP_ENCRYPT','MFA_SECRETS','CRM_CONSENT_HMAC')),
  CHECK (key_purpose <> 'AP_ATTACHMENTS' OR retention_tax_year IS NOT NULL),
  CHECK (key_purpose <> 'BACKUP_ENCRYPT' OR (secondary_wrap_provider IS NOT NULL AND secondary_wrap_provider <> kms_provider
                                             AND secondary_key_ref IS NOT NULL AND secondary_wrapped_dek IS NOT NULL)),
  CHECK ((secondary_wrap_provider IS NULL) = (secondary_key_ref IS NULL)),
  CHECK (status IN ('ACTIVE','ROTATING') OR retired_at IS NOT NULL),
  CHECK (status <> 'ACTIVE' OR (retired_at IS NULL AND shredded_at IS NULL)),
  -- provider-specific key reference shape (aliases, multi-region mrk-* keys and non-Israeli regions are refused)
  CHECK (CASE kms_provider
           WHEN 'AWS_KMS_IL'        THEN kms_key_ref ~ '^arn:aws:kms:il-central-1:[0-9]{12}:key/[0-9a-f-]{36}$'
           WHEN 'GCP_KMS_IL'        THEN kms_key_ref ~ '^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/me-west1/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/[A-Za-z0-9_-]{1,63}$'
           WHEN 'AZURE_KEYVAULT_IL' THEN kms_key_ref ~ '^https://[a-z0-9-]{3,24}\.vault\.azure\.net/keys/[A-Za-z0-9-]{1,127}(/[0-9a-f]{32})?$'
           WHEN 'HASHICORP_VAULT'   THEN kms_key_ref ~ '^vault://[a-z0-9.-]+(:[0-9]{2,5})?/transit/keys/[A-Za-z0-9_.-]{1,128}$'
           WHEN 'LOCAL_HSM_PKCS11'  THEN kms_key_ref ~ '^pkcs11:[A-Za-z0-9;=_.%/-]{1,240}$'
         END),
  CHECK (secondary_key_ref IS NULL OR CASE secondary_wrap_provider
           WHEN 'GCP_KMS_ME_WEST1'  THEN secondary_key_ref ~ '^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/me-west1/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/[A-Za-z0-9_-]{1,63}$'
           WHEN 'AWS_KMS_IL'        THEN secondary_key_ref ~ '^arn:aws:kms:il-central-1:[0-9]{12}:key/[0-9a-f-]{36}$'
           WHEN 'AZURE_KEYVAULT_IL' THEN secondary_key_ref ~ '^https://[a-z0-9-]{3,24}\.vault\.azure\.net/keys/[A-Za-z0-9-]{1,127}(/[0-9a-f]{32})?$'
           WHEN 'OFFLINE_HSM_IL'    THEN secondary_key_ref ~ '^pkcs11:[A-Za-z0-9;=_.%/-]{1,240}$'
         END),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants (id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, rotated_by) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_kms_active ON ledger.tenant_kms_keys (tenant_id, environment, key_purpose, COALESCE(retention_tax_year, 0))
  WHERE status = 'ACTIVE';
CREATE UNIQUE INDEX uq_kms_rotating ON ledger.tenant_kms_keys (tenant_id, environment, key_purpose, COALESCE(retention_tax_year, 0))
  WHERE status = 'ROTATING';
COMMENT ON TABLE ledger.tenant_kms_keys IS
  '0210 (L6 lane D, spec #28): envelope-encryption key metadata per tenant / environment / purpose / version. No key '
  'material: kms_key_ref names the provider CMK, wrapped_dek is the provider-wrapped DEK. Old versions (ROTATING, RETIRED) '
  'stay usable for decryption; only SHREDDED drops the wrapped DEK. Written only by guard functions.';

-- ---------------------------------------------------------------- #29 kms_key_events
CREATE TABLE ledger.kms_key_events (
  id                       uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                uuid        NOT NULL,
  kms_key_id               uuid        NOT NULL,
  event_kind               text        NOT NULL CHECK (event_kind IN ('INITIAL_PROVISION','ROTATED_IN','MARKED_ROTATING',
                                                                      'RETIRED','SHREDDED')),
  approval_token_id        uuid,
  expected_action_type_gen text        GENERATED ALWAYS AS ('ROTATE_KMS_KEY') STORED,
  actor_user_id            uuid        NOT NULL,
  -- lane D addition: the transaction that wrote the event (the deferred "every change has an event" check uses it)
  created_in_xid           xid8        NOT NULL DEFAULT pg_current_xact_id(),
  created_at               timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (event_kind = 'INITIAL_PROVISION' OR approval_token_id IS NOT NULL),
  FOREIGN KEY (tenant_id, kms_key_id) REFERENCES ledger.tenant_kms_keys (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, actor_user_id) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens (tenant_id, id, action_type) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_kke_token ON ledger.kms_key_events (tenant_id, approval_token_id) WHERE approval_token_id IS NOT NULL;
CREATE INDEX ix_kke_key ON ledger.kms_key_events (tenant_id, kms_key_id, created_at);
COMMENT ON TABLE ledger.kms_key_events IS
  '0210 (L6 lane D, spec #29): append-only KMS lifecycle log. Every event except INITIAL_PROVISION carries its own '
  'consumed ROTATE_KMS_KEY token (uq_kke_token: one event per token).';

-- ---------------------------------------------------------------- RLS, grants, truncate blocks
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_kms_keys','kms_key_events'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE ledger.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL USING (tenant_id = ledger.current_tenant_id()) '
                   'WITH CHECK (tenant_id = ledger.current_tenant_id())', t);
    EXECUTE format('ALTER TABLE ledger.%I OWNER TO il_erp_owner', t);
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', t);
    EXECUTE format('CREATE TRIGGER trg_%s_no_truncate BEFORE TRUNCATE ON ledger.%I FOR EACH STATEMENT '
                   'EXECUTE FUNCTION ledger.tg_block_truncate()', t, t);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%s_no_truncate', t, t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE ON ledger.tenant_kms_keys TO il_erp_guard;
GRANT SELECT, INSERT ON ledger.kms_key_events TO il_erp_guard;

-- ---------------------------------------------------------------- tenant_kms_keys guard (BEFORE INSERT / UPDATE / DELETE)
-- Enforces: server timestamps, AWS account pinning, monotonic ACTIVE -> ROTATING -> RETIRED -> SHREDDED, immutable
-- identity columns, set-once wrapped DEKs, and the crypto-shredding boundaries (only SECRETS_VAULT and AP_ATTACHMENTS;
-- AP_ATTACHMENTS only after its 7-year retention window, past protects_until and with no legal hold on its files).
CREATE FUNCTION ledger.tg_l6d_tenant_kms_keys_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_rank_old int;
  v_rank_new int;
  v_acct     text;
  v_allowed  text[];
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'KMS_KEY_IMMUTABLE: tenant_kms_keys rows are never deleted (shred instead)' USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.created_at   := now();
    NEW.activated_at := now();
    IF NEW.status <> 'ACTIVE' OR NEW.retired_at IS NOT NULL OR NEW.shredded_at IS NOT NULL THEN
      RAISE EXCEPTION 'KMS_KEY_LIFECYCLE: a new key version starts ACTIVE' USING ERRCODE = '23514';
    END IF;
  ELSE
    IF NEW.tenant_id <> OLD.tenant_id OR NEW.environment <> OLD.environment OR NEW.key_purpose <> OLD.key_purpose
       OR NEW.key_version <> OLD.key_version OR NEW.kms_provider <> OLD.kms_provider OR NEW.kms_key_ref <> OLD.kms_key_ref
       OR NEW.retention_tax_year IS DISTINCT FROM OLD.retention_tax_year
       OR NEW.secondary_wrap_provider IS DISTINCT FROM OLD.secondary_wrap_provider
       OR NEW.secondary_key_ref IS DISTINCT FROM OLD.secondary_key_ref
       OR NEW.created_at <> OLD.created_at OR NEW.activated_at <> OLD.activated_at THEN
      RAISE EXCEPTION 'KMS_KEY_IMMUTABLE: key identity, provider, reference and timestamps never change' USING ERRCODE = '42501';
    END IF;
    IF NEW.protects_until IS DISTINCT FROM OLD.protects_until
       AND (NEW.protects_until IS NULL OR (OLD.protects_until IS NOT NULL AND NEW.protects_until < OLD.protects_until)) THEN
      RAISE EXCEPTION 'KMS_KEY_IMMUTABLE: protects_until can only be extended' USING ERRCODE = '42501';
    END IF;
    v_rank_old := array_position(ARRAY['ACTIVE','ROTATING','RETIRED','SHREDDED'], OLD.status);
    v_rank_new := array_position(ARRAY['ACTIVE','ROTATING','RETIRED','SHREDDED'], NEW.status);
    IF v_rank_new < v_rank_old OR v_rank_new > v_rank_old + 1 THEN
      RAISE EXCEPTION 'KMS_KEY_LIFECYCLE: % -> % is not allowed (ACTIVE -> ROTATING -> RETIRED -> SHREDDED, one step at a time)',
        OLD.status, NEW.status USING ERRCODE = '23514';
    END IF;
    IF OLD.status = 'ROTATING' AND NEW.status = 'RETIRED' THEN
      NEW.retired_at := now();
    ELSE
      NEW.retired_at := OLD.retired_at;
    END IF;
    IF NEW.status = 'SHREDDED' AND OLD.status = 'RETIRED' THEN
      IF NEW.key_purpose NOT IN ('SECRETS_VAULT','AP_ATTACHMENTS') THEN
        RAISE EXCEPTION 'KMS_SHRED_FORBIDDEN: % keys are never crypto-shredded (only SECRETS_VAULT and AP_ATTACHMENTS)',
          NEW.key_purpose USING ERRCODE = '23514';
      END IF;
      IF NEW.key_purpose = 'AP_ATTACHMENTS' THEN
        IF CURRENT_DATE <= make_date(NEW.retention_tax_year + 7, 12, 31) THEN
          RAISE EXCEPTION 'KMS_SHRED_FORBIDDEN: AP_ATTACHMENTS key for tax year % is inside its 7-year retention window',
            NEW.retention_tax_year USING ERRCODE = '23514';
        END IF;
        IF NEW.protects_until IS NOT NULL AND CURRENT_DATE <= NEW.protects_until THEN
          RAISE EXCEPTION 'KMS_SHRED_FORBIDDEN: key protects data until %', NEW.protects_until USING ERRCODE = '23514';
        END IF;
        IF EXISTS (SELECT 1 FROM ledger.ap_inbox_files f
                    WHERE f.tenant_id = NEW.tenant_id AND f.environment = NEW.environment AND f.legal_hold
                      AND (to_jsonb(f) ->> 'kms_key_version')::int = NEW.key_version) THEN
          RAISE EXCEPTION 'KMS_SHRED_FORBIDDEN: a file encrypted under this key is under legal hold' USING ERRCODE = '23514';
        END IF;
      END IF;
      NEW.shredded_at := now();
      NEW.wrapped_dek := NULL;
      NEW.secondary_wrapped_dek := NULL;
    ELSE
      NEW.shredded_at := OLD.shredded_at;
      -- wrapped DEKs are set once (lazy provisioning) and dropped only by a shred
      IF OLD.wrapped_dek IS NOT NULL AND NEW.wrapped_dek IS DISTINCT FROM OLD.wrapped_dek THEN
        RAISE EXCEPTION 'KMS_KEY_IMMUTABLE: wrapped_dek is set once' USING ERRCODE = '42501';
      END IF;
      IF OLD.secondary_wrapped_dek IS NOT NULL AND NEW.secondary_wrapped_dek IS DISTINCT FROM OLD.secondary_wrapped_dek THEN
        RAISE EXCEPTION 'KMS_KEY_IMMUTABLE: secondary_wrapped_dek is set once' USING ERRCODE = '42501';
      END IF;
      IF NEW.status IN ('RETIRED') AND OLD.wrapped_dek IS NULL AND NEW.wrapped_dek IS NOT NULL THEN
        RAISE EXCEPTION 'KMS_KEY_LIFECYCLE: a RETIRED key gets no new data key' USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  -- AWS account pinning (kernel_vendor_identity.allowed_kms_account_ids)
  IF NEW.kms_provider = 'AWS_KMS_IL' OR NEW.secondary_wrap_provider = 'AWS_KMS_IL' THEN
    SELECT k.allowed_kms_account_ids INTO v_allowed FROM ledger.kernel_vendor_identity k WHERE k.id;
    FOREACH v_acct IN ARRAY ARRAY[
        CASE WHEN NEW.kms_provider = 'AWS_KMS_IL' THEN split_part(NEW.kms_key_ref, ':', 5) END,
        CASE WHEN NEW.secondary_wrap_provider = 'AWS_KMS_IL' THEN split_part(NEW.secondary_key_ref, ':', 5) END] LOOP
      IF v_acct IS NOT NULL AND NOT (v_acct = ANY (COALESCE(v_allowed, '{}'::text[]))) THEN
        RAISE EXCEPTION 'KMS_ACCOUNT_NOT_ALLOWED: AWS account % is not in kernel_vendor_identity.allowed_kms_account_ids', v_acct
          USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6d_tenant_kms_keys_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.tenant_kms_keys
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_tenant_kms_keys_guard();
ALTER TABLE ledger.tenant_kms_keys ENABLE ALWAYS TRIGGER trg_l6d_tenant_kms_keys_guard;

-- ---------------------------------------------------------------- every change after v1 needs a #29 event (deferred)
-- A key INSERT with key_version > 1, and every status change, must be covered by a kms_key_events row written in the
-- same transaction: on the key itself, or (for the ACTIVE -> ROTATING predecessor of a rotation) the ROTATED_IN event
-- of its successor. Seeded v1 keys need none (there is no actor yet at tenant creation).
CREATE FUNCTION ledger.tg_l6d_tenant_kms_keys_event_required()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  k ledger.tenant_kms_keys;
BEGIN
  SELECT * INTO k FROM ledger.tenant_kms_keys x WHERE x.id = NEW.id;   -- the row as of commit time
  IF TG_OP = 'INSERT' AND NEW.key_version = 1 THEN
    RETURN NULL;
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.status = NEW.status THEN
    RETURN NULL;
  END IF;
  IF NOT EXISTS (
      SELECT 1 FROM ledger.kms_key_events e
       WHERE e.tenant_id = NEW.tenant_id AND e.created_in_xid = pg_current_xact_id()
         AND (e.kms_key_id = NEW.id
              OR (e.event_kind = 'ROTATED_IN' AND k.status = 'ROTATING'
                  AND EXISTS (SELECT 1 FROM ledger.tenant_kms_keys s
                               WHERE s.tenant_id = e.tenant_id AND s.id = e.kms_key_id AND s.environment = k.environment
                                 AND s.key_purpose = k.key_purpose AND s.key_version > k.key_version)))) THEN
    RAISE EXCEPTION 'KMS_EVENT_REQUIRED: key % v% changed without a ROTATE_KMS_KEY event in kms_key_events', k.key_purpose,
      k.key_version USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_l6d_tenant_kms_keys_event_required
  AFTER INSERT OR UPDATE ON ledger.tenant_kms_keys
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_tenant_kms_keys_event_required();
ALTER TABLE ledger.tenant_kms_keys ENABLE ALWAYS TRIGGER trg_l6d_tenant_kms_keys_event_required;

-- ---------------------------------------------------------------- kms_key_events: append-only, server timestamps
CREATE FUNCTION ledger.tg_l6d_kms_key_events_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'KMS_EVENTS_APPEND_ONLY: kms_key_events rows are never changed or deleted' USING ERRCODE = '42501';
  END IF;
  NEW.created_at := now();
  NEW.created_in_xid := pg_current_xact_id();
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6d_kms_key_events_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.kms_key_events
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_kms_key_events_guard();
ALTER TABLE ledger.kms_key_events ENABLE ALWAYS TRIGGER trg_l6d_kms_key_events_guard;

-- ---------------------------------------------------------------- tenant bootstrap seed (v1 keys)
-- The three purposes that existing tables reference through the composite KMS FK. LOCAL_HSM_PKCS11 refs are the local
-- stub; a real deployment rotates each purpose to its cloud CMK through an approved ROTATE_KMS_KEY commit.
CREATE FUNCTION ledger._l6d_seed_kms_keys(p_tenant_id uuid, p_environment text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  INSERT INTO ledger.tenant_kms_keys (tenant_id, environment, key_purpose, retention_tax_year, key_version, kms_provider, kms_key_ref)
  SELECT p_tenant_id, p_environment, p.purpose,
         CASE WHEN p.purpose = 'AP_ATTACHMENTS' THEN EXTRACT(YEAR FROM now())::smallint END,
         1, 'LOCAL_HSM_PKCS11',
         format('pkcs11:token=il-erp-local;object=%s-%s-v1', p_tenant_id, lower(p.purpose))
    FROM unnest(ARRAY['SECRETS_VAULT','OAUTH_SECRETS','AP_ATTACHMENTS']) AS p(purpose)
   WHERE NOT EXISTS (SELECT 1 FROM ledger.tenant_kms_keys k
                      WHERE k.tenant_id = p_tenant_id AND k.environment = p_environment
                        AND k.key_purpose = p.purpose AND k.key_version = 1);
END;
$$;

CREATE FUNCTION ledger.tg_l6d_tenants_seed_kms()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  PERFORM ledger._l6d_seed_kms_keys(NEW.id, NEW.environment);
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6d_tenants_seed_kms
  AFTER INSERT ON ledger.tenants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_tenants_seed_kms();
ALTER TABLE ledger.tenants ENABLE ALWAYS TRIGGER trg_l6d_tenants_seed_kms;

-- ---------------------------------------------------------------- vendor setter for the AWS account allowlist
CREATE FUNCTION ledger.l6d_set_allowed_kms_account_ids(p_account_ids text[])
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NOT ledger._l6d_valid_aws_account_ids(p_account_ids) THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: AWS account ids are 12 digits' USING ERRCODE = '23514';
  END IF;
  UPDATE ledger.kernel_vendor_identity k SET allowed_kms_account_ids = ARRAY(SELECT DISTINCT x FROM unnest(p_account_ids) x ORDER BY 1),
         updated_at = now()
   WHERE k.id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'KERNEL_VENDOR_IDENTITY_MISSING: set the vendor identity first (set_kernel_vendor_identity)' USING ERRCODE = 'P0002';
  END IF;
  RETURN jsonb_build_object('allowed_kms_account_ids', to_jsonb(p_account_ids));
END;
$$;

-- ---------------------------------------------------------------- ownership and grants
DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._l6d_valid_aws_account_ids(text[])'::regprocedure,
      'ledger.tg_l6d_tenant_kms_keys_guard()'::regprocedure,
      'ledger.tg_l6d_tenant_kms_keys_event_required()'::regprocedure,
      'ledger.tg_l6d_kms_key_events_guard()'::regprocedure,
      'ledger._l6d_seed_kms_keys(uuid,text)'::regprocedure,
      'ledger.tg_l6d_tenants_seed_kms()'::regprocedure,
      'ledger.l6d_set_allowed_kms_account_ids(text[])'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
-- the CHECK on kernel_vendor_identity calls the validator under every role that writes that table
GRANT EXECUTE ON FUNCTION ledger._l6d_valid_aws_account_ids(text[]) TO il_erp_owner, il_erp_vendor_admin;
GRANT EXECUTE ON FUNCTION ledger.l6d_set_allowed_kms_account_ids(text[]) TO il_erp_vendor_admin;

-- ---------------------------------------------------------------- backfill: v1 keys for every existing tenant
SELECT ledger._l6d_seed_kms_keys(t.id, t.environment) FROM ledger.tenants t;
