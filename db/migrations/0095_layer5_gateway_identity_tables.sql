-- ============================================================================
-- 0095 — Layer 5 slice 1 (API/MCP gateway): roles, identity tables, additive columns
--        spec research/05-schema/05-api-mcp-audit-console-spec.md §1.1-§1.3
--
-- New roles    : il_erp_preview (NOLOGIN NOBYPASSRLS NOINHERIT; runs ledger.preview_* only).
--                il_erp_gateway already exists (0001); it gets USAGE on ledger and SET-only membership of il_erp_preview.
-- New tables   : #3 request_context (UNLOGGED, keyed by pg_current_xact_id(), guard-only)
--                #6 console_sessions, #7 cpa_engagements, #8 approval_previews,
--                #9 resource_metadata, #17 tenant_approval_policies
-- Additive cols: users.access_valid_until
--                api_keys.key_class / allowed_channels (+ AGENT firewall CHECK, tier TIER2_ISSUE)
--                approval_tokens.preview_id / target_revision / requested_by / approved_via_console_session_id /
--                  approval_mode / mfa_challenge_sha256 / consumed_in_xid / consumed_by
--                idempotency_keys v2 lease columns (+ status FAILED_FINAL)
--                documents.revision
--                ap_inbox_invoices.proposed_document_id / extracted_lines_jsonb / match_result_jsonb
--
-- DEVIATIONS from the spec text (slice scope, keeps Rings 1-4 and their 320 tests intact):
--   * approval_tokens L5 columns are NULLABLE: Ring 1-4 harnesses INSERT tokens directly. The 15-minute TTL CHECK
--     applies to every token minted through ledger.mint_approval_token() (preview_id IS NOT NULL).
--     SOLO_OWNER_STEPUP stays in action_type (Ring 3 consumes it).
--   * idempotency_keys keeps its PK (tenant_id, api_key_id, idem_key); v2 adds lease columns, not a new table.
--   * users.access_valid_until has no CPA CHECK (existing fixtures seed CPA users without it); begin_request() enforces it.
--   * kernel_edition_releases, webhook tables, PDF/PAdES, open-format transmission changes: not in this slice.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- roles (cluster-global, idempotent)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_gateway') THEN
    CREATE ROLE il_erp_gateway LOGIN NOINHERIT PASSWORD 'il_erp_gateway_dev';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_preview') THEN
    CREATE ROLE il_erp_preview NOLOGIN NOBYPASSRLS NOINHERIT;
  END IF;
END
$$;
ALTER ROLE il_erp_gateway NOINHERIT;
ALTER ROLE il_erp_preview NOLOGIN NOBYPASSRLS NOINHERIT;
GRANT il_erp_preview TO il_erp_gateway WITH INHERIT FALSE, SET TRUE;
GRANT USAGE ON SCHEMA ledger TO il_erp_gateway, il_erp_preview;
GRANT USAGE ON SCHEMA public TO il_erp_preview;

-- ---------------------------------------------------------------- #3 request_context
CREATE UNLOGGED TABLE ledger.request_context (
  xid              xid8        PRIMARY KEY,
  tenant_id        UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  environment      TEXT        NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  actor_user_id    UUID,
  credential_kind  TEXT        NOT NULL CHECK (credential_kind IN ('API_KEY','CONSOLE_SESSION','WORKER','BREAK_GLASS')),
  credential_id    UUID,
  key_class        TEXT        CHECK (key_class IS NULL OR key_class IN ('HUMAN_UI','AGENT','INTEGRATION')),
  effective_tier   TEXT        NOT NULL CHECK (effective_tier IN ('TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR')),
  channel          TEXT        NOT NULL CHECK (channel IN ('REST','MCP','CONSOLE','WORKER')),
  request_id       UUID        NOT NULL,
  actor_agent_id   VARCHAR(64),
  agent_session_id VARCHAR(64),
  backend_pid      INTEGER     NOT NULL DEFAULT pg_backend_pid(),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((credential_kind IN ('API_KEY','CONSOLE_SESSION')) = (credential_id IS NOT NULL)),
  CHECK (credential_kind = 'BREAK_GLASS' OR actor_user_id IS NOT NULL),
  CHECK ((credential_kind = 'API_KEY') = (key_class IS NOT NULL)),
  CHECK (key_class IS DISTINCT FROM 'AGENT' OR channel = 'MCP'),
  FOREIGN KEY (tenant_id, actor_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_request_context_created ON ledger.request_context (created_at);

-- ---------------------------------------------------------------- #6 console_sessions
CREATE TABLE ledger.console_sessions (
  id                 UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID        NOT NULL,
  environment        TEXT        NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  user_id            UUID        NOT NULL,
  session_token_hash BYTEA       NOT NULL UNIQUE CHECK (octet_length(session_token_hash) = 32),
  mfa_method         TEXT        NOT NULL CHECK (mfa_method IN ('WEBAUTHN','TOTP')),
  mfa_verified_at    TIMESTAMPTZ NOT NULL,
  stepup_method      TEXT        CHECK (stepup_method IS NULL OR stepup_method IN ('WEBAUTHN','TOTP')),
  stepup_verified_at TIMESTAMPTZ,
  ip_hash            BYTEA       NOT NULL CHECK (octet_length(ip_hash) = 32),
  user_agent_hash    BYTEA       NOT NULL CHECK (octet_length(user_agent_hash) = 32),
  last_seen_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at         TIMESTAMPTZ NOT NULL,
  revoked_at         TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, user_id)     REFERENCES ledger.users(tenant_id, id)      ON DELETE RESTRICT,
  CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '8 hours'),
  CHECK (stepup_verified_at IS NULL OR stepup_verified_at >= mfa_verified_at),
  CHECK ((stepup_method IS NULL) = (stepup_verified_at IS NULL))
);

-- ---------------------------------------------------------------- #7 cpa_engagements
CREATE TABLE ledger.cpa_engagements (
  id             UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  user_id        UUID        NOT NULL,
  engagement_ref VARCHAR(40) NOT NULL,
  starts_at      TIMESTAMPTZ NOT NULL,
  ends_at        TIMESTAMPTZ NOT NULL,
  allowed_scopes TEXT[]      NOT NULL CHECK (allowed_scopes <@ ARRAY['REPORTS','EXPORTS','PERIOD_13_DRAFTS']::text[]
                                             AND cardinality(allowed_scopes) > 0),
  granted_by     UUID        NOT NULL,
  revoked_at     TIMESTAMPTZ,
  revoked_by     UUID,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id)    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, granted_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, revoked_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (ends_at > starts_at),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);

-- ---------------------------------------------------------------- #8 approval_previews
CREATE TABLE ledger.approval_previews (
  id                            UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                     UUID        NOT NULL,
  environment                   TEXT        NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  action_type                   TEXT        NOT NULL,
  target_id                     UUID        NOT NULL,
  target_revision               BIGINT      NOT NULL CHECK (target_revision >= 0),
  payload_canonical             JSONB       NOT NULL,
  payload_sha256                BYTEA       NOT NULL CHECK (octet_length(payload_sha256) = 32),
  requested_by                  UUID        NOT NULL,
  requested_via_credential_kind TEXT        NOT NULL CHECK (requested_via_credential_kind IN ('API_KEY','CONSOLE_SESSION')),
  requested_via_credential_id   UUID        NOT NULL,
  request_id                    UUID        NOT NULL,
  status                        TEXT        NOT NULL DEFAULT 'PENDING'
                                            CHECK (status IN ('PENDING','APPROVED','REJECTED','EXPIRED','SUPERSEDED')),
  expires_at                    TIMESTAMPTZ NOT NULL,
  created_at                    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, environment)  REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, requested_by) REFERENCES ledger.users(tenant_id, id)      ON DELETE RESTRICT,
  CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '24 hours')
);
CREATE INDEX idx_approval_previews_target ON ledger.approval_previews (tenant_id, target_id) WHERE status = 'PENDING';

-- ---------------------------------------------------------------- #9 resource_metadata
CREATE TABLE ledger.resource_metadata (
  id             UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  resource_type  VARCHAR(40) NOT NULL,
  resource_id    UUID        NOT NULL,
  metadata_jsonb JSONB       NOT NULL CHECK (octet_length(metadata_jsonb::text) <= 16384),
  updated_by     UUID        NOT NULL,
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, resource_type, resource_id),
  FOREIGN KEY (tenant_id, updated_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- ---------------------------------------------------------------- #17 tenant_approval_policies
CREATE TABLE ledger.tenant_approval_policies (
  id                       UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  action_type              TEXT        NOT NULL,
  human_ui_policy          TEXT        NOT NULL CHECK (human_ui_policy IN
                             ('REQUIRED_WEBAUTHN_HW','REQUIRED_WEBAUTHN_ANY','SESSION_ONLY_SOLO_OWNER','SESSION_ONLY_OWNER')),
  max_auto_agorot          BIGINT      CHECK (max_auto_agorot IS NULL OR max_auto_agorot >= 0),
  require_stepup_for_agent BOOLEAN     NOT NULL DEFAULT true CHECK (require_stepup_for_agent = true),
  updated_by               UUID        NOT NULL,
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, action_type),
  FOREIGN KEY (tenant_id, updated_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (action_type NOT IN ('APPROVE_SUPPLIER_BANK_CHANGE','DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN',
                             'MANAGE_IAM','OFFBOARD_USER','ROTATE_KMS_KEY','MANAGE_IP_ALLOWLIST','TRANSMIT_OPEN_FORMAT','CLOSE_YEAR')
         OR human_ui_policy IN ('REQUIRED_WEBAUTHN_HW','REQUIRED_WEBAUTHN_ANY'))
);

-- ---------------------------------------------------------------- RLS + truncate block on every new tenant table
DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY['request_context','console_sessions','cpa_engagements','approval_previews',
                               'resource_metadata','tenant_approval_policies'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
                      USING (tenant_id = ledger.current_tenant_id())
                      WITH CHECK (tenant_id = ledger.current_tenant_id())', v_tbl);
    EXECUTE format('CREATE TRIGGER trg_%s_no_truncate BEFORE TRUNCATE ON ledger.%I
                      FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate()', v_tbl, v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%s_no_truncate', v_tbl, v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I OWNER TO il_erp_owner', v_tbl);
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', v_tbl);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.%I TO il_erp_guard', v_tbl);
  END LOOP;
END
$$;

-- request_context and console_sessions: guard only (no tier / CPA / gateway / preview grant at all)
REVOKE ALL ON ledger.request_context  FROM il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post,
                                           il_erp_cpa_auditor, il_erp_gateway, il_erp_preview;
REVOKE ALL ON ledger.console_sessions FROM il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post,
                                           il_erp_cpa_auditor, il_erp_gateway, il_erp_preview;
-- reviewable / readable through RLS by the tenant's runtime roles; writes only through guard functions
GRANT SELECT ON ledger.approval_previews, ledger.resource_metadata, ledger.tenant_approval_policies, ledger.cpa_engagements
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ---------------------------------------------------------------- additive: users
ALTER TABLE ledger.users ADD COLUMN access_valid_until TIMESTAMPTZ;

-- ---------------------------------------------------------------- additive: api_keys (AGENT firewall, §1.1.3 / §1.3)
ALTER TABLE ledger.api_keys
  ADD COLUMN key_class        TEXT   NOT NULL DEFAULT 'INTEGRATION'
                                     CHECK (key_class IN ('HUMAN_UI','AGENT','INTEGRATION')),
  ADD COLUMN allowed_channels TEXT[] NOT NULL DEFAULT ARRAY['REST','MCP']::text[]
                                     CHECK (allowed_channels <@ ARRAY['REST','MCP']::text[] AND cardinality(allowed_channels) > 0);
ALTER TABLE ledger.api_keys DROP CONSTRAINT api_keys_tier_check;
ALTER TABLE ledger.api_keys ADD CONSTRAINT api_keys_tier_check
  CHECK (tier IN ('TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'));
ALTER TABLE ledger.api_keys ADD CONSTRAINT chk_api_keys_agent_firewall
  CHECK (key_class <> 'AGENT' OR (allowed_channels = ARRAY['MCP']::text[]
                                  AND expires_at IS NOT NULL
                                  AND ((environment = 'LIVE'    AND key_prefix ~ '^sk_agent_live_')
                                    OR (environment = 'SANDBOX' AND key_prefix ~ '^sk_agent_test_'))));
ALTER TABLE ledger.api_keys ADD CONSTRAINT chk_api_keys_agent_prefix_reserved
  CHECK (key_class = 'AGENT' OR key_prefix !~ '^sk_agent_');

-- ---------------------------------------------------------------- additive: approval_tokens (§1.3)
ALTER TABLE ledger.approval_tokens
  ADD COLUMN preview_id                     UUID,
  ADD COLUMN target_revision                BIGINT CHECK (target_revision IS NULL OR target_revision >= 0),
  ADD COLUMN requested_by                   UUID,
  ADD COLUMN approved_via_console_session_id UUID,
  ADD COLUMN approval_mode                  TEXT CHECK (approval_mode IS NULL OR approval_mode IN ('DUAL','SOLO_OWNER_STEPUP')),
  ADD COLUMN mfa_challenge_sha256           BYTEA CHECK (mfa_challenge_sha256 IS NULL OR octet_length(mfa_challenge_sha256) = 32),
  ADD COLUMN consumed_in_xid                xid8,
  ADD COLUMN consumed_by                    UUID;
ALTER TABLE ledger.approval_tokens
  ADD CONSTRAINT uq_approval_tokens_preview UNIQUE (tenant_id, preview_id),
  ADD CONSTRAINT fk_approval_tokens_preview FOREIGN KEY (tenant_id, preview_id)
      REFERENCES ledger.approval_previews(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_approval_tokens_requested_by FOREIGN KEY (tenant_id, requested_by)
      REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_approval_tokens_consumed_by FOREIGN KEY (tenant_id, consumed_by)
      REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_approval_tokens_console_session FOREIGN KEY (tenant_id, approved_via_console_session_id)
      REFERENCES ledger.console_sessions(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT chk_approval_tokens_l5_minted CHECK (
      preview_id IS NULL
      OR (target_revision IS NOT NULL AND requested_by IS NOT NULL AND approved_via_console_session_id IS NOT NULL
          AND approval_mode IS NOT NULL AND mfa_challenge_sha256 IS NOT NULL
          AND expires_at > created_at AND expires_at <= created_at + INTERVAL '15 minutes')),
  ADD CONSTRAINT chk_approval_tokens_consumed_xid CHECK (consumed_in_xid IS NULL OR consumed_at IS NOT NULL);

-- ---------------------------------------------------------------- additive: idempotency_keys v2 (§1.1.5)
ALTER TABLE ledger.idempotency_keys
  ADD COLUMN http_method      TEXT CHECK (http_method IS NULL OR http_method IN ('POST','PATCH','PUT','DELETE','MCP')),
  ADD COLUMN canonical_path   TEXT CHECK (canonical_path IS NULL OR length(canonical_path) <= 512),
  ADD COLUMN credential_kind  TEXT CHECK (credential_kind IS NULL OR credential_kind IN ('API_KEY','CONSOLE_SESSION')),
  ADD COLUMN response_status  SMALLINT CHECK (response_status IS NULL OR response_status BETWEEN 100 AND 599),
  ADD COLUMN locked_until     TIMESTAMPTZ,
  ADD COLUMN owner_request_id UUID;
ALTER TABLE ledger.idempotency_keys DROP CONSTRAINT idempotency_keys_status_check;
ALTER TABLE ledger.idempotency_keys ADD CONSTRAINT idempotency_keys_status_check
  CHECK (status IN ('IN_PROGRESS','COMPLETED','FAILED_FINAL'));
ALTER TABLE ledger.idempotency_keys ADD CONSTRAINT chk_idempotency_v2_lease
  CHECK (owner_request_id IS NULL
         OR (locked_until IS NOT NULL AND http_method IS NOT NULL AND canonical_path IS NOT NULL AND credential_kind IS NOT NULL));
ALTER TABLE ledger.idempotency_keys ADD CONSTRAINT chk_idempotency_v2_response_size
  CHECK (response_payload IS NULL OR octet_length(response_payload::text) <= 65536);

-- ---------------------------------------------------------------- additive: documents.revision (§1.3 Ring 2)
ALTER TABLE ledger.documents ADD COLUMN revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0);

-- ---------------------------------------------------------------- additive: ap_inbox_invoices (pilot)
ALTER TABLE ledger.ap_inbox_invoices
  ADD COLUMN proposed_document_id  UUID,
  ADD COLUMN extracted_lines_jsonb JSONB CHECK (extracted_lines_jsonb IS NULL OR jsonb_typeof(extracted_lines_jsonb) = 'array'),
  ADD COLUMN match_result_jsonb    JSONB;
ALTER TABLE ledger.ap_inbox_invoices
  ADD CONSTRAINT fk_ap_inbox_proposed_document FOREIGN KEY (tenant_id, proposed_document_id)
      REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT;
