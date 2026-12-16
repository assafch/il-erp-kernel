-- ============================================================================
-- 0211 — Layer 6 lane D (part 2): the composite KMS FK (tenant_id, environment, kms_key_purpose_gen, kms_key_version)
--        -> tenant_kms_keys on the five tables that hold ciphertext (06-iam spec §1.4).
--
--   ap_inbox_files                 + scan_status (spec default QUARANTINED; EXISTING rows keep 'CLEAN_CDR_READY' — they
--                                    predate the scan pipeline and were accepted under the Ring 2 rules), evidence_retain_until,
--                                    kms_key_version (backfill 1, then the ACTIVE version), kms_key_purpose_gen ('AP_ATTACHMENTS'), FK
--   shaam_oauth_tokens             FK (OAUTH_SECRETS; environment is the generated PRODUCTION->LIVE column)
--   open_banking_credentials       FK (OAUTH_SECRETS)
--   webhook_endpoint_secrets       FK (SECRETS_VAULT)
--   open_format_transmission_files + environment (filled from tenants by trigger), kms_key_purpose_gen ('SECRETS_VAULT'),
--                                    kms_key_version (NULL while resumable_upload_uri_enc IS NULL), FKs. Legacy rows keep
--                                    environment NULL (their guard refuses UPDATEs of terminal rows, so no UPDATE backfill).
--   tg_l6d_kms_key_usable (new)    new ciphertext may reference only an ACTIVE or ROTATING key version; RETIRED keys only
--                                    decrypt, SHREDDED keys nothing.
--
-- Data safety: every FK is added NOT VALID and VALIDATEd in this migration, after 0210 seeded v1 keys for every tenant.
-- New NOT NULL columns use a constant DEFAULT, so existing rows are filled without an UPDATE and without firing triggers.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- ap_inbox_files
ALTER TABLE ledger.ap_inbox_files
  ADD COLUMN scan_status text NOT NULL DEFAULT 'CLEAN_CDR_READY'
    CONSTRAINT ap_inbox_files_scan_status_check
    CHECK (scan_status IN ('QUARANTINED','SCANNING','CLEAN_CDR_READY','MALWARE_BLOCKED','SCAN_FAILED')),
  ADD COLUMN evidence_retain_until date,
  ADD COLUMN kms_key_version integer NOT NULL DEFAULT 1 CONSTRAINT ap_inbox_files_kms_key_version_check CHECK (kms_key_version > 0),
  ADD COLUMN kms_key_purpose_gen text GENERATED ALWAYS AS ('AP_ATTACHMENTS') STORED;
-- existing rows were filled with 'CLEAN_CDR_READY' by the ADD COLUMN above; every new file starts in quarantine
ALTER TABLE ledger.ap_inbox_files ALTER COLUMN scan_status SET DEFAULT 'QUARANTINED';
COMMENT ON COLUMN ledger.ap_inbox_files.scan_status IS
  '0211 (L6 lane D): attachment_scan_jobs outcome. New files start QUARANTINED; only CLEAN_CDR_READY files are ever served '
  '(ledger.l6d_attachment_servable). Rows that existed before 0211 were set to CLEAN_CDR_READY.';
ALTER TABLE ledger.ap_inbox_files
  ADD CONSTRAINT ap_inbox_files_kms_key_fkey
  FOREIGN KEY (tenant_id, environment, kms_key_purpose_gen, kms_key_version)
  REFERENCES ledger.tenant_kms_keys (tenant_id, environment, key_purpose, key_version) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.ap_inbox_files VALIDATE CONSTRAINT ap_inbox_files_kms_key_fkey;
-- existing rows were backfilled with version 1 by the DEFAULT above. New rows get the CURRENT ACTIVE AP_ATTACHMENTS
-- version from the trigger below, so uploads keep working after v1 is rotated and retired.
ALTER TABLE ledger.ap_inbox_files ALTER COLUMN kms_key_version DROP DEFAULT;

CREATE FUNCTION ledger.tg_l6d_ap_inbox_files_kms_fill()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NEW.kms_key_version IS NULL THEN
    -- the ACTIVE key of the current tax year first, else the newest ACTIVE AP_ATTACHMENTS key
    SELECT k.key_version INTO NEW.kms_key_version FROM ledger.tenant_kms_keys k
     WHERE k.tenant_id = NEW.tenant_id AND k.environment = NEW.environment AND k.key_purpose = 'AP_ATTACHMENTS'
       AND k.status = 'ACTIVE'
     ORDER BY (k.retention_tax_year = extract(year FROM now())::smallint) DESC, k.key_version DESC
     LIMIT 1;
  END IF;
  RETURN NEW;
END;
$$;
-- name sorts before trg_l6d_kms_key_usable, so the usable check sees the filled version
CREATE TRIGGER trg_l6d_ap_inbox_files_kms_fill
  BEFORE INSERT ON ledger.ap_inbox_files
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_ap_inbox_files_kms_fill();
ALTER TABLE ledger.ap_inbox_files ENABLE ALWAYS TRIGGER trg_l6d_ap_inbox_files_kms_fill;

-- ---------------------------------------------------------------- shaam_oauth_tokens / open_banking_credentials / webhook_endpoint_secrets
ALTER TABLE ledger.shaam_oauth_tokens
  ADD CONSTRAINT shaam_oauth_tokens_kms_key_fkey
  FOREIGN KEY (tenant_id, environment, kms_key_purpose_gen, kms_key_version)
  REFERENCES ledger.tenant_kms_keys (tenant_id, environment, key_purpose, key_version) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.shaam_oauth_tokens VALIDATE CONSTRAINT shaam_oauth_tokens_kms_key_fkey;

ALTER TABLE ledger.open_banking_credentials
  ADD CONSTRAINT open_banking_credentials_kms_key_fkey
  FOREIGN KEY (tenant_id, environment, kms_key_purpose_gen, kms_key_version)
  REFERENCES ledger.tenant_kms_keys (tenant_id, environment, key_purpose, key_version) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.open_banking_credentials VALIDATE CONSTRAINT open_banking_credentials_kms_key_fkey;

ALTER TABLE ledger.webhook_endpoint_secrets
  ADD CONSTRAINT webhook_endpoint_secrets_kms_key_fkey
  FOREIGN KEY (tenant_id, environment, kms_key_purpose_gen, kms_key_version)
  REFERENCES ledger.tenant_kms_keys (tenant_id, environment, key_purpose, key_version) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.webhook_endpoint_secrets VALIDATE CONSTRAINT webhook_endpoint_secrets_kms_key_fkey;

-- ---------------------------------------------------------------- open_format_transmission_files
ALTER TABLE ledger.open_format_transmission_files
  ADD COLUMN environment text CONSTRAINT open_format_transmission_files_environment_check CHECK (environment IN ('LIVE','SANDBOX')),
  ADD COLUMN kms_key_purpose_gen text GENERATED ALWAYS AS ('SECRETS_VAULT') STORED,
  ADD COLUMN kms_key_version integer CONSTRAINT open_format_transmission_files_kms_key_version_check CHECK (kms_key_version > 0);
-- the encrypted upload URI needs a key version; legacy rows (environment NULL) predate the column
ALTER TABLE ledger.open_format_transmission_files
  ADD CONSTRAINT open_format_transmission_files_kms_required
  CHECK (environment IS NULL OR resumable_upload_uri_enc IS NULL OR kms_key_version IS NOT NULL) NOT VALID;
ALTER TABLE ledger.open_format_transmission_files VALIDATE CONSTRAINT open_format_transmission_files_kms_required;
ALTER TABLE ledger.open_format_transmission_files
  ADD CONSTRAINT open_format_transmission_files_tenant_env_fkey
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants (id, environment) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.open_format_transmission_files VALIDATE CONSTRAINT open_format_transmission_files_tenant_env_fkey;
ALTER TABLE ledger.open_format_transmission_files
  ADD CONSTRAINT open_format_transmission_files_kms_key_fkey
  FOREIGN KEY (tenant_id, environment, kms_key_purpose_gen, kms_key_version)
  REFERENCES ledger.tenant_kms_keys (tenant_id, environment, key_purpose, key_version) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.open_format_transmission_files VALIDATE CONSTRAINT open_format_transmission_files_kms_key_fkey;

-- environment from the tenant; the ACTIVE SECRETS_VAULT version when an encrypted upload URI arrives without one.
-- Named trg_l6d_* so it runs before trg_open_format_file_guard (alphabetical); the guard still refuses non-guard writers.
CREATE FUNCTION ledger.tg_l6d_open_format_file_kms()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' OR NEW.environment IS NULL THEN
    SELECT t.environment INTO NEW.environment FROM ledger.tenants t WHERE t.id = NEW.tenant_id;
  END IF;
  IF NEW.resumable_upload_uri_enc IS NOT NULL AND NEW.kms_key_version IS NULL THEN
    SELECT k.key_version INTO NEW.kms_key_version FROM ledger.tenant_kms_keys k
     WHERE k.tenant_id = NEW.tenant_id AND k.environment = NEW.environment AND k.key_purpose = 'SECRETS_VAULT' AND k.status = 'ACTIVE';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6d_open_format_file_kms
  BEFORE INSERT OR UPDATE ON ledger.open_format_transmission_files
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_open_format_file_kms();
ALTER TABLE ledger.open_format_transmission_files ENABLE ALWAYS TRIGGER trg_l6d_open_format_file_kms;

-- ---------------------------------------------------------------- new ciphertext only under a usable key version
CREATE FUNCTION ledger.tg_l6d_kms_key_usable()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_env  text := to_jsonb(NEW) ->> 'environment';
  -- kms_key_purpose_gen is a STORED generated column: it is still NULL in a BEFORE trigger, so map the table instead
  v_kp   text := CASE TG_TABLE_NAME
                   WHEN 'ap_inbox_files'                 THEN 'AP_ATTACHMENTS'
                   WHEN 'shaam_oauth_tokens'             THEN 'OAUTH_SECRETS'
                   WHEN 'open_banking_credentials'       THEN 'OAUTH_SECRETS'
                   WHEN 'webhook_endpoint_secrets'       THEN 'SECRETS_VAULT'
                   WHEN 'open_format_transmission_files' THEN 'SECRETS_VAULT'
                 END;
  v_ver  int  := (to_jsonb(NEW) ->> 'kms_key_version')::int;
  v_st   text;
BEGIN
  IF TG_OP = 'UPDATE' AND (to_jsonb(OLD) ->> 'kms_key_version') IS NOT DISTINCT FROM (to_jsonb(NEW) ->> 'kms_key_version') THEN
    RETURN NEW;
  END IF;
  IF v_kp IS NULL THEN
    RAISE EXCEPTION 'KMS_TRIGGER_UNMAPPED: % has no KMS key purpose', TG_TABLE_NAME;
  END IF;
  IF v_env IS NULL OR v_ver IS NULL THEN
    RETURN NEW;   -- the FK (MATCH SIMPLE) does not apply either
  END IF;
  SELECT k.status INTO v_st FROM ledger.tenant_kms_keys k
   WHERE k.tenant_id = NEW.tenant_id AND k.environment = v_env AND k.key_purpose = v_kp AND k.key_version = v_ver;
  IF v_st IS NOT NULL AND v_st NOT IN ('ACTIVE','ROTATING') THEN
    RAISE EXCEPTION 'KMS_KEY_NOT_USABLE: % v% is % (it may only decrypt existing data)', v_kp, v_ver, v_st USING ERRCODE = '23514';
  END IF;
  RETURN NEW;   -- a missing key is reported by the FK
END;
$$;
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['ap_inbox_files','shaam_oauth_tokens','open_banking_credentials','webhook_endpoint_secrets',
                           'open_format_transmission_files'] LOOP
    EXECUTE format('CREATE TRIGGER trg_l6d_kms_key_usable BEFORE INSERT OR UPDATE OF kms_key_version ON ledger.%I '
                   'FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_kms_key_usable()', t);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_l6d_kms_key_usable', t);
  END LOOP;
END $$;

DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY['ledger.tg_l6d_open_format_file_kms()'::regprocedure, 'ledger.tg_l6d_kms_key_usable()'::regprocedure,
                           'ledger.tg_l6d_ap_inbox_files_kms_fill()'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
