-- ============================================================================
-- il-erp-kernel | Layer 5 infrastructure lane (L5-ADJ-16/17, REG-22)
-- Migration 0111: tenant infrastructure tables
--   #15 backup_verification_tenant_results  (append-only; il_erp_backup_verifier)
--   #16 tenant_statutory_notices            (append-only ledger for screen 7)
--   #19 tenant_accessibility_settings       (one row per tenant, IS 5568)
--   #10 webhook_endpoints                   (URL CHECK: https, port 443, no userinfo)
--   #11 webhook_endpoint_secrets            (il_erp_webhook_worker only)
--   #12 webhook_deliveries                  (transactional outbox, PROCESSING lease)
-- Every table: tenant_id NOT NULL, UNIQUE (tenant_id, id) (#19: tenant_id is the
-- PK), composite tenant FKs ON DELETE RESTRICT. RLS/TRUNCATE/guards: 0112.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- The closed webhook event catalogue (spec #10). One definition, used by the
-- #10 / #12 CHECKs and by enqueue_webhook_event().
CREATE FUNCTION ledger.webhook_event_types()
RETURNS TEXT[]
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, ledger
AS $$
  SELECT ARRAY[
    'document.draft_created','document.updated','document.draft_deleted','document.finalized',
    'document.pending_shaam','document.allocation_refused','document_line.added','document_line.updated',
    'document_line.deleted','order.balance_closed','ap_dispute.opened','ap_dispute.resolved',
    'import.grn_received','inventory.stock_changed','shaam.token_expiring','open_banking.consent_expiring',
    'open_banking.overlap_detected','payment_run.pending_approval','payment_run.bank_rejected',
    'masav_debit_run.settled','supplier.bank_change_requested','export.ready',
    'export.transmission_status_changed','period.closed','crm.collection_case.opened',
    'crm.dunning_notice.requested','crm.dunning_notice.cancelled','crm.ptp.broken','crm.dispute.opened',
    'crm.credit_hold.changed']::text[];
$$;

-- ----------------------------------------------------------------------------
-- #15 backup_verification_tenant_results — per-tenant restore proof of a #4 run
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.backup_verification_tenant_results (
  id                     UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  backup_run_id          UUID         NOT NULL REFERENCES ledger.backup_verification_runs(id) ON DELETE RESTRICT,
  row_counts_jsonb       JSONB        NOT NULL CHECK (jsonb_typeof(row_counts_jsonb) = 'object' AND row_counts_jsonb <> '{}'::jsonb),
  audit_chain_head_hash  BYTEA        NOT NULL CHECK (octet_length(audit_chain_head_hash) = 32),
  sampled_doc_id         UUID,
  sampled_doc_sha256     BYTEA        CHECK (sampled_doc_sha256 IS NULL OR octet_length(sampled_doc_sha256) = 32),
  verified_ok            BOOLEAN      NOT NULL,
  verified_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, backup_run_id),
  CHECK ((sampled_doc_id IS NULL) = (sampled_doc_sha256 IS NULL)),
  FOREIGN KEY (tenant_id, sampled_doc_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_bvtr_run ON ledger.backup_verification_tenant_results (backup_run_id);

-- ----------------------------------------------------------------------------
-- #16 tenant_statutory_notices — registered-mail notices to the assessing officer
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.tenant_statutory_notices (
  id                     UUID          PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID          NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  notice_kind            TEXT          NOT NULL CHECK (notice_kind IN
                           ('S25_A_PRIMARY','S25_F2_SECONDARY','S25_F2_PHYSICAL_ANCHOR','S18B_B_ESIGN','S3_DELIVERY_EXEMPTION')),
  sent_date              DATE          NOT NULL,
  registered_mail_ref    VARCHAR(60)   NOT NULL CHECK (btrim(registered_mail_ref) <> ''),
  location_desc          VARCHAR(140)  NOT NULL CHECK (btrim(location_desc) <> ''),
  cloud_attestation_ref  VARCHAR(100),
  valid_until            DATE,
  recorded_by            UUID          NOT NULL,
  created_at             TIMESTAMPTZ   NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (valid_until IS NULL OR valid_until >= sent_date),
  FOREIGN KEY (tenant_id, recorded_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_tsn_kind ON ledger.tenant_statutory_notices (tenant_id, notice_kind, sent_date DESC);

-- ----------------------------------------------------------------------------
-- #19 tenant_accessibility_settings — accessibility statement + coordinator (REG-22)
--     tenant_id is the PK (one row per tenant), so UNIQUE (tenant_id) is the key.
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.tenant_accessibility_settings (
  tenant_id              UUID          PRIMARY KEY REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  coordinator_name       VARCHAR(80)   NOT NULL CHECK (btrim(coordinator_name) <> ''),
  coordinator_phone      VARCHAR(30)   NOT NULL CHECK (coordinator_phone ~ '^\+?[0-9][0-9 -]{5,28}$'),
  coordinator_email      TEXT          NOT NULL CHECK (length(coordinator_email) <= 254
                                                     AND coordinator_email ~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'),
  statement_updated_at   DATE          NOT NULL,
  tested_assistive_tech  TEXT[]        NOT NULL DEFAULT ARRAY['NVDA','JAWS','VoiceOver','TalkBack']
                                       CHECK (cardinality(tested_assistive_tech) > 0),
  statement_body_he      TEXT          NOT NULL CHECK (btrim(statement_body_he) <> ''),
  logo_alt_text_he       VARCHAR(120)  NOT NULL CHECK (btrim(logo_alt_text_he) <> ''),
  updated_by             UUID          NOT NULL,
  updated_at             TIMESTAMPTZ   NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, updated_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- ----------------------------------------------------------------------------
-- #10 webhook_endpoints — Console-only registration, no secrets in this table
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.webhook_endpoints (
  id                     UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  environment            TEXT         NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  -- spec #10 verbatim: https only, no port (=> 443), no userinfo
  endpoint_url           TEXT         NOT NULL CONSTRAINT ck_webhook_url_https_443_no_userinfo CHECK (
                                        endpoint_url ~ '^https://[a-zA-Z0-9.-]+(/.*)?$'
                                        AND endpoint_url !~ ':[0-9]+'
                                        AND endpoint_url !~ '@'),
  subscribed_events      TEXT[]       NOT NULL CHECK (subscribed_events <@ ledger.webhook_event_types()
                                                      AND cardinality(subscribed_events) > 0),
  challenge_verified_at  TIMESTAMPTZ,
  is_active              BOOLEAN      NOT NULL DEFAULT false,
  approval_token_id      UUID         NOT NULL,
  created_by             UUID         NOT NULL,
  created_at             TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, environment),
  -- spec §2.1 "public host names only": a dotted DNS name, never an IPv4 literal
  -- or a local-only suffix (IPv6 literals already fail the bracket-free regex).
  CONSTRAINT ck_webhook_url_public_hostname CHECK (
        lower(substring(endpoint_url FROM '^https://([a-zA-Z0-9.-]+)')) ~ '^[a-z0-9-]+(\.[a-z0-9-]+)+$'
    AND lower(substring(endpoint_url FROM '^https://([a-zA-Z0-9.-]+)')) !~ '^[0-9.]+$'
    AND lower(substring(endpoint_url FROM '^https://([a-zA-Z0-9.-]+)')) !~ '\.(localhost|local|internal|localdomain|home\.arpa)$'),
  CHECK (NOT is_active OR challenge_verified_at IS NOT NULL),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT
);

-- ----------------------------------------------------------------------------
-- #11 webhook_endpoint_secrets — HMAC secrets (encrypted at rest), two-secret rotation
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.webhook_endpoint_secrets (
  id                     UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  environment            TEXT         NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  endpoint_id            UUID         NOT NULL,
  kms_key_purpose_gen    TEXT         GENERATED ALWAYS AS ('SECRETS_VAULT') STORED,
  kms_key_version        INTEGER      NOT NULL DEFAULT 1 CHECK (kms_key_version > 0),
  primary_secret_enc     BYTEA        NOT NULL CHECK (octet_length(primary_secret_enc) BETWEEN 32 AND 1024),
  secondary_secret_enc   BYTEA        CHECK (secondary_secret_enc IS NULL OR octet_length(secondary_secret_enc) BETWEEN 32 AND 1024),
  secondary_grace_until  TIMESTAMPTZ,
  rotated_at             TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, endpoint_id),
  CHECK ((secondary_secret_enc IS NULL) = (secondary_grace_until IS NULL)),
  FOREIGN KEY (tenant_id, endpoint_id, environment)
    REFERENCES ledger.webhook_endpoints(tenant_id, id, environment) ON DELETE RESTRICT
);

-- ----------------------------------------------------------------------------
-- #12 webhook_deliveries — transactional outbox (thin DTO, PROCESSING lease, 30d purge)
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.webhook_deliveries (
  id                UUID          PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID          NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  environment       TEXT          NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  endpoint_id       UUID          NOT NULL,
  event_id          UUID          NOT NULL,
  event_type        VARCHAR(60)   NOT NULL CHECK (event_type = ANY (ledger.webhook_event_types())),
  -- Thin DTO only: exactly { event_id, type, resource_id, status, occurred_at }
  payload_jsonb     JSONB         NOT NULL CONSTRAINT ck_webhook_thin_dto CHECK (
                                    jsonb_typeof(payload_jsonb) = 'object'
                                    AND payload_jsonb ?& ARRAY['event_id','type','resource_id','status','occurred_at']
                                    AND (payload_jsonb - ARRAY['event_id','type','resource_id','status','occurred_at']) = '{}'::jsonb
                                    AND payload_jsonb->>'event_id' = event_id::text
                                    AND payload_jsonb->>'type' = event_type
                                    AND (payload_jsonb->>'status') ~ '^[A-Z][A-Z0-9_]{0,39}$'),
  status            TEXT          NOT NULL DEFAULT 'PENDING'
                                  CHECK (status IN ('PENDING','PROCESSING','DELIVERED','RETRYING','DEAD_LETTER')),
  attempt_count     SMALLINT      NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_attempts      SMALLINT      NOT NULL DEFAULT 8 CHECK (max_attempts BETWEEN 1 AND 20),
  locked_until      TIMESTAMPTZ,
  next_attempt_at   TIMESTAMPTZ   NOT NULL DEFAULT now(),
  last_http_status  SMALLINT      CHECK (last_http_status IS NULL OR last_http_status BETWEEN 100 AND 599),
  last_error        VARCHAR(200),
  delivered_at      TIMESTAMPTZ,
  retain_until      TIMESTAMPTZ   NOT NULL DEFAULT now() + INTERVAL '30 days',
  created_at        TIMESTAMPTZ   NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, endpoint_id, event_id),
  CHECK ((status = 'DELIVERED') = (delivered_at IS NOT NULL)),
  CHECK ((status = 'PROCESSING') = (locked_until IS NOT NULL)),
  CHECK (attempt_count <= max_attempts),
  CHECK (retain_until <= created_at + INTERVAL '30 days'),
  FOREIGN KEY (tenant_id, endpoint_id, environment)
    REFERENCES ledger.webhook_endpoints(tenant_id, id, environment) ON DELETE RESTRICT
);
CREATE INDEX idx_wh_deliv_poll  ON ledger.webhook_deliveries (next_attempt_at) WHERE status IN ('PENDING','RETRYING');
CREATE INDEX idx_wh_deliv_lease ON ledger.webhook_deliveries (locked_until)    WHERE status = 'PROCESSING';
CREATE INDEX idx_wh_deliv_purge ON ledger.webhook_deliveries (retain_until);

RESET ROLE;
