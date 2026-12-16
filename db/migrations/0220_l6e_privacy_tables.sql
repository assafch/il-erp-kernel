-- ============================================================================
-- 0220 — Layer 6 lane E (privacy: Amendment 13 + Information Security Regulations 2017, REG-21), part 1: tables.
--        spec research/05-schema/06-iam-cybersecurity-privacy-spec.md §1.3 #11 #33 #34 #35, §5.1 #38-#43, §1.4.
--
-- New tables (all FORCE RLS, BEFORE TRUNCATE blocked, no PUBLIC grants, written only by il_erp_guard functions):
--   #11 privacy_officers              dual scope: tenant_id NULL = the platform DPO (readable by every tenant)
--   #33 pii_access_logs               append-only, per-tenant HMAC hash chain (chain_seq), >= 24 months retention
--   #34 pii_access_log_subjects       data subjects of each log row (spec says CASCADE; lane rule wins: RESTRICT,
--                                     the retention purge deletes subject rows first)
--   #35 privacy_dsar_requests         sections 13-14 requests (inspection / rectification / erasure-or-restriction)
--   #38 ppa_database_notices          section 8A notices (> 100,000 sensitive, > 10,000 direct marketing), 30-day due date
--   #39 privacy_database_definitions  reg. 2 database definitions document (versioned, annual review)
--   #40 privacy_minimization_reviews  reg. 2(c) annual data-minimisation review
--   #41 dpa_subprocessors             reg. 15 processors under a DPA
--   #42 security_audit_cycles         reg. 16 audit / risk assessment / penetration test cycles (24m / 18m CHECK)
--   #43 privacy_collection_notices    section 11 collection notices (versioned per channel)
--   Lane-E support tables (not numbered in the spec):
--   pii_access_log_anchors            external WORM head anchors of the #33 chain (the watchdog compares against them)
--   privacy_anonymization_log         which subject was anonymised by which DSAR (the counting rule excludes them)
--   privacy_download_grants           single-use pre-signed download grants, TTL <= 120 s (zero public URLs, reg. 14)
--
-- Additive columns on existing tables (owned by lane E in docs/layer6-lane-rules.md):
--   customers.processing_restricted_at, suppliers.processing_restricted_at
--   open_banking_connections.consent_holder_user_id (FK -> users), consent_reauth_required
--
-- DEVIATIONS (all reported):
--   * pii_access_logs.break_glass_id has no FK: break_glass_access_logs is lane C's table (seam for integration).
--   * pii_access_logs adds chain_seq (linear chain like security_audit_log), dlp_anomaly_flag, subjects_sha256, request_id.
--   * pii_access_logs.source_ip_hash: API_KEY requests carry no client IP yet (request_context.client_ip is lane C's).
--     Until it exists, an API_KEY row stores the sentinel 'IP_NOT_CAPTURED' with ip_hash_key_version NULL
--     (allowed only for API_KEY). Integration tightens the CHECK once client_ip is wired.
--   * dpa_subprocessors.dpa_file_attachment_id, security_audit_cycles.report_attachment_id: no FK
--     (attachment_scan_jobs is lane D's table).
--   * dpo_id columns reference privacy_officers(id) (simple FK, as the spec writes it, so a platform DPO can be used);
--     a trigger refuses a DPO of another tenant.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- roles (cluster-global, idempotent)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_retention_worker') THEN
    CREATE ROLE il_erp_retention_worker NOLOGIN NOINHERIT NOBYPASSRLS;
  END IF;
END
$$;
GRANT USAGE ON SCHEMA ledger TO il_erp_retention_worker;

SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------- additive columns (lane E)
ALTER TABLE ledger.customers ADD COLUMN processing_restricted_at TIMESTAMPTZ;
ALTER TABLE ledger.suppliers ADD COLUMN processing_restricted_at TIMESTAMPTZ;
ALTER TABLE ledger.open_banking_connections
  ADD COLUMN consent_holder_user_id  UUID,
  ADD COLUMN consent_reauth_required BOOLEAN NOT NULL DEFAULT false,
  ADD CONSTRAINT fk_obc_consent_holder FOREIGN KEY (tenant_id, consent_holder_user_id)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT;

-- ---------------------------------------------------------------- #11 privacy_officers (dual scope)
CREATE TABLE ledger.privacy_officers (
  id             UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID        REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  linked_user_id UUID,
  full_name      VARCHAR(80) NOT NULL CHECK (length(btrim(full_name)) >= 2),
  email          TEXT        NOT NULL CHECK (email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  phone          VARCHAR(30),
  is_external    BOOLEAN     NOT NULL,
  appointed_at   DATE        NOT NULL,
  ended_at       DATE,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, linked_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (NOT is_external OR linked_user_id IS NULL),
  CHECK (ended_at IS NULL OR ended_at >= appointed_at),
  -- MATCH SIMPLE would skip the FK for a platform row: a platform DPO is never a tenant user
  CHECK (tenant_id IS NOT NULL OR linked_user_id IS NULL)
);
CREATE INDEX idx_privacy_officers_tenant ON ledger.privacy_officers (tenant_id) WHERE ended_at IS NULL;

-- ---------------------------------------------------------------- #33 pii_access_logs
CREATE TABLE ledger.pii_access_logs (
  id                  UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id           UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  chain_seq           BIGINT      NOT NULL CHECK (chain_seq > 0),
  actor_user_id       UUID,
  break_glass_id      UUID,
  credential_kind     TEXT        NOT NULL CHECK (credential_kind IN ('API_KEY','CONSOLE_SESSION','WORKER','BREAK_GLASS')),
  api_key_id          UUID,
  console_session_id  UUID,
  request_id          UUID,
  action_kind         TEXT        NOT NULL CHECK (action_kind IN ('READ','EXPORT','DOWNLOAD','CREATE','UPDATE','DELETE','LOGIN')),
  outcome             TEXT        NOT NULL CHECK (outcome IN ('ALLOW','DENY')),
  dataset_kind        TEXT        NOT NULL CHECK (dataset_kind IN ('PAYROLL','SUPPLIER_BANK','CUSTOMER_ID_VAT','CUSTOMER_CONTACT',
                                    'BANK_FEED','CHECKS','FORM_856','OPEN_FORMAT_131','AP_INBOX_DOWNLOAD','USER_DIRECTORY',
                                    'SECURITY_TELEMETRY','ESIGN_CONSENT')),
  endpoint_or_screen  VARCHAR(80) NOT NULL CHECK (length(btrim(endpoint_or_screen)) >= 1),
  target_resource_id  UUID,
  row_count           INTEGER     NOT NULL CHECK (row_count >= 0),
  query_filter_jsonb  JSONB,
  query_filter_sha256 BYTEA       CHECK (query_filter_sha256 IS NULL OR octet_length(query_filter_sha256) = 32),
  query_purpose       VARCHAR(80),
  source_ip_hash      TEXT        NOT NULL CHECK (length(btrim(source_ip_hash)) >= 1),
  ip_hash_key_version SMALLINT,
  subjects_sha256     BYTEA       NOT NULL CHECK (octet_length(subjects_sha256) = 32),
  dlp_anomaly_flag    BOOLEAN     NOT NULL DEFAULT false,
  prev_hash           BYTEA       NOT NULL CHECK (octet_length(prev_hash) = 32),
  row_hash            BYTEA       NOT NULL CHECK (octet_length(row_hash) = 32),
  retain_until        TIMESTAMPTZ NOT NULL DEFAULT now() + INTERVAL '24 months',
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, chain_seq),
  CHECK (retain_until >= created_at + INTERVAL '24 months'),
  CHECK ((credential_kind = 'WORKER' AND source_ip_hash = 'WORKER_INTERNAL' AND ip_hash_key_version IS NULL)
      OR (credential_kind = 'API_KEY' AND source_ip_hash = 'IP_NOT_CAPTURED' AND ip_hash_key_version IS NULL)
      OR (source_ip_hash ~ '^[0-9a-f]{64}$' AND ip_hash_key_version IS NOT NULL)),
  CHECK ((credential_kind = 'API_KEY') = (api_key_id IS NOT NULL)),
  CHECK ((credential_kind = 'CONSOLE_SESSION') = (console_session_id IS NOT NULL)),
  CHECK ((credential_kind = 'BREAK_GLASS') = (break_glass_id IS NOT NULL)),
  CHECK (credential_kind = 'BREAK_GLASS' OR actor_user_id IS NOT NULL),
  CHECK ((query_filter_jsonb IS NULL) = (query_filter_sha256 IS NULL)),
  FOREIGN KEY (tenant_id, actor_user_id)      REFERENCES ledger.users(tenant_id, id)            ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, api_key_id)         REFERENCES ledger.api_keys(tenant_id, id)         ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, console_session_id) REFERENCES ledger.console_sessions(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_pii_logs_tenant_time ON ledger.pii_access_logs (tenant_id, created_at DESC);
CREATE INDEX idx_pii_logs_dlp ON ledger.pii_access_logs (tenant_id, actor_user_id, endpoint_or_screen, created_at)
  WHERE outcome = 'ALLOW';
CREATE INDEX idx_pii_logs_retain ON ledger.pii_access_logs (tenant_id, retain_until);

-- ---------------------------------------------------------------- #34 pii_access_log_subjects
CREATE TABLE ledger.pii_access_log_subjects (
  tenant_id    UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  log_id       UUID NOT NULL,
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('CUSTOMER','SUPPLIER','EMPLOYEE','USER')),
  subject_id   UUID NOT NULL,
  PRIMARY KEY (tenant_id, log_id, subject_kind, subject_id),
  FOREIGN KEY (tenant_id, log_id) REFERENCES ledger.pii_access_logs(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_pii_log_subjects_subject ON ledger.pii_access_log_subjects (tenant_id, subject_kind, subject_id);

-- ---------------------------------------------------------------- pii_access_log_anchors (support)
CREATE TABLE ledger.pii_access_log_anchors (
  id                UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  anchor_seq        BIGINT      NOT NULL CHECK (anchor_seq > 0),
  head_chain_seq    BIGINT      NOT NULL CHECK (head_chain_seq >= 0),
  head_row_hash     BYTEA       NOT NULL CHECK (octet_length(head_row_hash) = 32),
  external_worm_ref TEXT        NOT NULL CHECK (length(btrim(external_worm_ref)) >= 3),
  anchored_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, anchor_seq)
);

-- ---------------------------------------------------------------- #35 privacy_dsar_requests
CREATE TABLE ledger.privacy_dsar_requests (
  id                       UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  request_no               VARCHAR(20) NOT NULL,
  request_kind             TEXT        NOT NULL CHECK (request_kind IN ('INSPECTION_13','RECTIFICATION_14','ERASURE_OR_RESTRICTION')),
  subject_kind             TEXT        NOT NULL CHECK (subject_kind IN ('CUSTOMER','SUPPLIER','EMPLOYEE','USER')),
  subject_id               UUID        NOT NULL,
  received_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  statutory_due_at         TIMESTAMPTZ NOT NULL,
  status                   TEXT        NOT NULL DEFAULT 'OPEN'
                                       CHECK (status IN ('OPEN','IN_REVIEW','FULFILLED','RESTRICTED_BY_TAX_RETENTION','REJECTED')),
  retention_override_until DATE,
  response_bundle_sha256   BYTEA       CHECK (response_bundle_sha256 IS NULL OR octet_length(response_bundle_sha256) = 32),
  handled_by               UUID        NOT NULL,
  dpo_id                   UUID        REFERENCES ledger.privacy_officers(id) ON DELETE RESTRICT,
  closed_at                TIMESTAMPTZ,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, request_no),
  FOREIGN KEY (tenant_id, handled_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (statutory_due_at > received_at),
  -- PRIV-03: a closed request carries its DPO and its close time
  CHECK ((status IN ('OPEN','IN_REVIEW')) = (closed_at IS NULL)),
  CHECK (status IN ('OPEN','IN_REVIEW') OR dpo_id IS NOT NULL),
  CHECK (status <> 'RESTRICTED_BY_TAX_RETENTION'
         OR (request_kind = 'ERASURE_OR_RESTRICTION' AND retention_override_until IS NOT NULL)),
  CHECK (status <> 'FULFILLED' OR request_kind <> 'INSPECTION_13' OR response_bundle_sha256 IS NOT NULL)
);
CREATE INDEX idx_dsar_open ON ledger.privacy_dsar_requests (tenant_id, statutory_due_at) WHERE status IN ('OPEN','IN_REVIEW');

-- ---------------------------------------------------------------- privacy_anonymization_log (support)
CREATE TABLE ledger.privacy_anonymization_log (
  id                UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  subject_kind      TEXT        NOT NULL CHECK (subject_kind IN ('CUSTOMER','SUPPLIER','EMPLOYEE','USER')),
  subject_id        UUID        NOT NULL,
  dsar_request_id   UUID        NOT NULL,
  cleared_fields    TEXT[]      NOT NULL,
  retention_blocked BOOLEAN     NOT NULL,
  anonymized_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, dsar_request_id),
  FOREIGN KEY (tenant_id, dsar_request_id) REFERENCES ledger.privacy_dsar_requests(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_anon_subject ON ledger.privacy_anonymization_log (tenant_id, subject_kind, subject_id);

-- ---------------------------------------------------------------- #39 privacy_database_definitions
CREATE TABLE ledger.privacy_database_definitions (
  id                           UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  version_no                   INTEGER     NOT NULL CHECK (version_no > 0),
  security_level               TEXT        NOT NULL CHECK (security_level IN ('BASIC','MEDIUM','HIGH')),
  purposes_he                  TEXT        NOT NULL CHECK (length(btrim(purposes_he)) >= 2),
  data_categories              TEXT[]      NOT NULL CHECK (cardinality(data_categories) >= 1),
  sensitive_categories         TEXT[]      NOT NULL DEFAULT '{}',
  legal_bases_he               TEXT        NOT NULL CHECK (length(btrim(legal_bases_he)) >= 2),
  subprocessors_snapshot_jsonb JSONB       NOT NULL CHECK (jsonb_typeof(subprocessors_snapshot_jsonb) = 'array'),
  retention_policy_jsonb       JSONB       NOT NULL CHECK (jsonb_typeof(retention_policy_jsonb) = 'object'),
  risk_summary_he              TEXT        NOT NULL CHECK (length(btrim(risk_summary_he)) >= 2),
  approved_by                  UUID        NOT NULL,
  dpo_id                       UUID        REFERENCES ledger.privacy_officers(id) ON DELETE RESTRICT,
  effective_from               DATE        NOT NULL,
  next_annual_review_due_at    DATE        NOT NULL,
  pdf_storage_uri              TEXT        NOT NULL,
  created_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, version_no),
  FOREIGN KEY (tenant_id, approved_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  -- reg. 2: reviewed at least once a year
  CHECK (next_annual_review_due_at > effective_from AND next_annual_review_due_at <= (effective_from + INTERVAL '1 year')::date),
  -- zero public URLs: a private object-store URI only
  CHECK (pdf_storage_uri ~ '^(s3|gs|vault)://[a-z0-9][a-z0-9._-]{1,62}/.+')
);

-- ---------------------------------------------------------------- #38 ppa_database_notices
CREATE TABLE ledger.ppa_database_notices (
  id                       UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  notice_kind              TEXT        NOT NULL CHECK (notice_kind IN ('AMENDMENT_13_SENSITIVE_OVER_100K','DIRECT_MARKETING_OVER_10K',
                                         'DATA_BROKER_REGISTRATION','PUBLIC_BODY_REGISTRATION')),
  threshold_crossed_at     TIMESTAMPTZ NOT NULL,
  triggered_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  subject_count            BIGINT      NOT NULL CHECK (subject_count >= 0),
  statutory_due_date       DATE        NOT NULL,
  counting_snapshot_jsonb  JSONB       NOT NULL,
  controller_details_jsonb JSONB       NOT NULL,
  dpo_id                   UUID        REFERENCES ledger.privacy_officers(id) ON DELETE RESTRICT,
  db_definition_doc_id     UUID,
  submitted_at             TIMESTAMPTZ,
  ppa_receipt_ref          VARCHAR(60),
  status                   TEXT        NOT NULL DEFAULT 'PENDING_SUBMISSION'
                                       CHECK (status IN ('PENDING_SUBMISSION','SUBMITTED','ACKNOWLEDGED')),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, db_definition_doc_id) REFERENCES ledger.privacy_database_definitions(tenant_id, id) ON DELETE RESTRICT,
  CHECK (threshold_crossed_at <= triggered_at),
  CHECK (counting_snapshot_jsonb ? 'threshold_crossed_at'),
  CHECK (notice_kind <> 'AMENDMENT_13_SENSITIVE_OVER_100K' OR subject_count > 100000),
  CHECK (notice_kind <> 'DIRECT_MARKETING_OVER_10K' OR subject_count > 10000),
  CHECK (notice_kind <> 'DATA_BROKER_REGISTRATION' OR subject_count > 0),
  CHECK (status = 'PENDING_SUBMISSION' OR (submitted_at IS NOT NULL AND ppa_receipt_ref IS NOT NULL))
);

-- ---------------------------------------------------------------- #40 privacy_minimization_reviews
CREATE TABLE ledger.privacy_minimization_reviews (
  id                   UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  review_year          SMALLINT    NOT NULL CHECK (review_year BETWEEN 2020 AND 2100),
  excess_records_found INTEGER     NOT NULL CHECK (excess_records_found >= 0),
  findings_jsonb       JSONB       NOT NULL CHECK (jsonb_typeof(findings_jsonb) = 'object'),
  remediation_status   TEXT        NOT NULL DEFAULT 'OPEN' CHECK (remediation_status IN ('OPEN','REMEDIATED','SIGNED_OFF')),
  dpo_id               UUID        REFERENCES ledger.privacy_officers(id) ON DELETE RESTRICT,
  reviewed_by          UUID,
  signed_off_at        TIMESTAMPTZ,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, review_year),
  FOREIGN KEY (tenant_id, reviewed_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((remediation_status = 'SIGNED_OFF') = (signed_off_at IS NOT NULL)),
  CHECK (remediation_status <> 'SIGNED_OFF' OR (dpo_id IS NOT NULL AND reviewed_by IS NOT NULL))
);

-- ---------------------------------------------------------------- #41 dpa_subprocessors
CREATE TABLE ledger.dpa_subprocessors (
  id                                   UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                            UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  vendor_name                          VARCHAR(80)  NOT NULL CHECK (length(btrim(vendor_name)) >= 2),
  service_purpose_he                   VARCHAR(120) NOT NULL CHECK (length(btrim(service_purpose_he)) >= 2),
  hosting_country_code                 CHAR(2)      NOT NULL CHECK (hosting_country_code ~ '^[A-Z]{2}$'),
  dpa_signed_at                        DATE         NOT NULL,
  dpa_valid_until                      DATE,
  dpa_file_attachment_id               UUID         NOT NULL,
  annual_compliance_report_received_at DATE,
  is_active                            BOOLEAN      NOT NULL DEFAULT true,
  created_at                           TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (dpa_valid_until IS NULL OR dpa_valid_until > dpa_signed_at),
  CHECK (annual_compliance_report_received_at IS NULL OR annual_compliance_report_received_at >= dpa_signed_at)
);
CREATE UNIQUE INDEX uq_dpa_subprocessor_active ON ledger.dpa_subprocessors (tenant_id, lower(vendor_name), service_purpose_he)
  WHERE is_active;

-- ---------------------------------------------------------------- #42 security_audit_cycles
CREATE TABLE ledger.security_audit_cycles (
  id                        UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  cycle_kind                TEXT        NOT NULL CHECK (cycle_kind IN ('PERIODIC_AUDIT_24M','RISK_ASSESSMENT_18M','PENETRATION_TEST_18M')),
  auditor_firm_name         VARCHAR(80) NOT NULL CHECK (length(btrim(auditor_firm_name)) >= 2),
  completed_at              DATE        NOT NULL,
  next_due_at               DATE        NOT NULL,
  report_attachment_id      UUID        NOT NULL,
  open_critical_findings    INTEGER     NOT NULL DEFAULT 0 CHECK (open_critical_findings >= 0),
  remediation_signed_off_at TIMESTAMPTZ,
  created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (next_due_at > completed_at),
  CHECK ((cycle_kind = 'PERIODIC_AUDIT_24M' AND next_due_at <= (completed_at + INTERVAL '24 months')::date)
      OR (cycle_kind <> 'PERIODIC_AUDIT_24M' AND next_due_at <= (completed_at + INTERVAL '18 months')::date)),
  CHECK (remediation_signed_off_at IS NULL OR open_critical_findings = 0)
);

-- ---------------------------------------------------------------- #43 privacy_collection_notices
CREATE TABLE ledger.privacy_collection_notices (
  id                           UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  channel_code                 VARCHAR(40) NOT NULL CHECK (channel_code ~ '^[A-Z][A-Z0-9_]{1,39}$'),
  version_no                   INTEGER     NOT NULL CHECK (version_no > 0),
  is_mandatory_or_voluntary_he TEXT        NOT NULL CHECK (length(btrim(is_mandatory_or_voluntary_he)) >= 2),
  purpose_and_recipients_he    TEXT        NOT NULL CHECK (length(btrim(purpose_and_recipients_he)) >= 2),
  rights_notice_he             TEXT        NOT NULL CHECK (length(btrim(rights_notice_he)) >= 2),
  effective_from               TIMESTAMPTZ NOT NULL,
  created_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, channel_code, version_no)
);

-- ---------------------------------------------------------------- privacy_download_grants (support, zero public URLs)
CREATE TABLE ledger.privacy_download_grants (
  id                 UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  source_kind        TEXT        NOT NULL CHECK (source_kind IN ('AP_INBOX_FILE')),
  ap_inbox_file_id   UUID,
  token_sha256       BYTEA       NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
  issued_to_user_id  UUID        NOT NULL,
  pii_access_log_id  UUID        NOT NULL,
  issued_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at         TIMESTAMPTZ NOT NULL,
  redeemed_at        TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  CHECK ((source_kind = 'AP_INBOX_FILE') = (ap_inbox_file_id IS NOT NULL)),
  CHECK (expires_at > issued_at AND expires_at <= issued_at + INTERVAL '120 seconds'),
  CHECK (redeemed_at IS NULL OR (redeemed_at >= issued_at AND redeemed_at <= expires_at)),
  FOREIGN KEY (tenant_id, ap_inbox_file_id)  REFERENCES ledger.ap_inbox_files(tenant_id, id)  ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, issued_to_user_id) REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, pii_access_log_id) REFERENCES ledger.pii_access_logs(tenant_id, id) ON DELETE RESTRICT
);

RESET ROLE;

-- ---------------------------------------------------------------- RLS (FORCE) + BEFORE TRUNCATE on every new table
DO $$
DECLARE v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'pii_access_logs','pii_access_log_subjects','pii_access_log_anchors','privacy_dsar_requests','privacy_anonymization_log',
    'privacy_database_definitions','ppa_database_notices','privacy_minimization_reviews','dpa_subprocessors',
    'security_audit_cycles','privacy_collection_notices','privacy_download_grants'
  ] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
                      USING (tenant_id = ledger.current_tenant_id()) WITH CHECK (tenant_id = ledger.current_tenant_id())', v_tbl);
    EXECUTE format('CREATE TRIGGER trg_%I_no_truncate BEFORE TRUNCATE ON ledger.%I
                      FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate()', v_tbl, v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%I_no_truncate', v_tbl, v_tbl);
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', v_tbl);
  END LOOP;
END
$$;

-- privacy_officers: dual scope. A tenant sees its own officers and the platform DPO (tenant_id NULL).
-- Platform rows are written only by ledger.privacy_register_platform_officer() with app.l6e_platform_write = 'on'.
ALTER TABLE ledger.privacy_officers ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.privacy_officers FORCE ROW LEVEL SECURITY;
CREATE POLICY p_dual_read ON ledger.privacy_officers FOR SELECT
  USING (tenant_id IS NULL OR tenant_id = ledger.current_tenant_id());
CREATE POLICY p_tenant_write ON ledger.privacy_officers FOR INSERT
  WITH CHECK (tenant_id = ledger.current_tenant_id()
              OR (tenant_id IS NULL AND current_setting('app.l6e_platform_write', true) = 'on'));
CREATE POLICY p_tenant_update ON ledger.privacy_officers FOR UPDATE
  USING (tenant_id = ledger.current_tenant_id()
         OR (tenant_id IS NULL AND current_setting('app.l6e_platform_write', true) = 'on'))
  WITH CHECK (tenant_id = ledger.current_tenant_id()
              OR (tenant_id IS NULL AND current_setting('app.l6e_platform_write', true) = 'on'));
CREATE TRIGGER trg_privacy_officers_no_truncate BEFORE TRUNCATE ON ledger.privacy_officers
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.privacy_officers ENABLE ALWAYS TRIGGER trg_privacy_officers_no_truncate;
REVOKE ALL ON ledger.privacy_officers FROM PUBLIC;
