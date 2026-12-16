-- ============================================================================
-- il-erp-kernel | Ring 3: Open Banking & Treasury
-- Migration 0013: Ring 3 tenant tables (#4-#41, #43; #42 psp_card_tokens exists
--                 since 0011) + composite FKs for the 0012 additive columns.
-- Every tenant table: tenant_id NOT NULL, UNIQUE (tenant_id, id), composite
-- tenant FKs ON DELETE RESTRICT, money as BIGINT agorot/minor units.
-- RLS / grants / triggers / functions: 0014.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ============================================================================
-- ב. Banks (multi-currency), cashboxes, acquirers, corporate cards
-- ============================================================================

-- #4 bank_accounts (R3-ADJ-09/22)
CREATE TABLE ledger.bank_accounts (
  id                            UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                     UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  bank_account_code             VARCHAR(20)  NOT NULL,
  account_label                 VARCHAR(60)  NOT NULL,
  institution_kind              TEXT         NOT NULL CHECK (institution_kind IN ('ISRAELI_BANK','FOREIGN_BANK','FX_BROKER_FINTECH')),
  bank_code                     SMALLINT,
  branch_no                     SMALLINT,
  account_no_norm               VARCHAR(20)  NOT NULL,
  iban                          VARCHAR(34),
  bic_swift                     VARCHAR(11),
  currency_code                 CHAR(3)      NOT NULL REFERENCES ledger.currencies(code),
  gl_account_id                 UUID         NOT NULL,
  gl_kind                       TEXT         NOT NULL DEFAULT 'BANK' CHECK (gl_kind = 'BANK'),
  credit_facility_limit_agorot  BIGINT       NOT NULL DEFAULT 0 CHECK (credit_facility_limit_agorot >= 0),
  is_active                     BOOLEAN      NOT NULL DEFAULT true,
  created_at                    TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, currency_code),
  UNIQUE (tenant_id, bank_account_code),
  UNIQUE (tenant_id, gl_account_id),
  CHECK (LTRIM(account_no_norm, '0') <> ''
         AND (institution_kind <> 'ISRAELI_BANK'
              OR (bank_code IS NOT NULL AND branch_no IS NOT NULL AND account_no_norm ~ '^[0-9]{1,15}$'))),
  -- §5.1 ext. 3 / torture #42: BOI check digit on Israeli accounts
  CONSTRAINT ck_bank_accounts_il_check_digit CHECK (institution_kind <> 'ISRAELI_BANK'
         OR ledger.is_valid_il_bank_account(bank_code, branch_no, account_no_norm)),
  FOREIGN KEY (tenant_id, gl_account_id, gl_kind) REFERENCES ledger.gl_accounts(tenant_id, id, subledger_kind) ON DELETE RESTRICT,
  FOREIGN KEY (bank_code, branch_no) REFERENCES ledger.il_bank_directory(bank_code, branch_no) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_bank_acct_physical_ccy ON ledger.bank_accounts
  (tenant_id, institution_kind, bank_code, branch_no, LTRIM(account_no_norm, '0'), currency_code) NULLS NOT DISTINCT;

-- #5 cashboxes
CREATE TABLE ledger.cashboxes (
  id                  UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id           UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  cashbox_code        VARCHAR(20)  NOT NULL,
  cashbox_name        VARCHAR(50)  NOT NULL,
  branch_id           UUID,
  currency_code       CHAR(3)      NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code),
  cash_gl_account_id  UUID         NOT NULL,
  gl_kind             TEXT         NOT NULL DEFAULT 'CASH_BOX' CHECK (gl_kind = 'CASH_BOX'),
  is_default          BOOLEAN      NOT NULL DEFAULT false,
  is_active           BOOLEAN      NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, cashbox_code),
  UNIQUE (tenant_id, cash_gl_account_id),
  FOREIGN KEY (tenant_id, cash_gl_account_id, gl_kind) REFERENCES ledger.gl_accounts(tenant_id, id, subledger_kind) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, branch_id) REFERENCES ledger.branches(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_cashbox_default ON ledger.cashboxes (tenant_id, branch_id, currency_code) NULLS NOT DISTINCT
  WHERE is_default = true AND is_active = true;

-- #6 cashbox_counts (R3-ADJ-22: expected computed by the server only)
CREATE TABLE ledger.cashbox_counts (
  id                       UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  cashbox_id               UUID         NOT NULL,
  count_date               DATE         NOT NULL,
  currency_code            CHAR(3)      NOT NULL REFERENCES ledger.currencies(code),
  expected_minor           BIGINT       NOT NULL DEFAULT 0,
  counted_minor            BIGINT       NOT NULL CHECK (counted_minor >= 0),
  expected_balance_agorot  BIGINT       NOT NULL DEFAULT 0,
  counted_balance_agorot   BIGINT       NOT NULL CHECK (counted_balance_agorot >= 0),
  variance_agorot          BIGINT       GENERATED ALWAYS AS (counted_balance_agorot - expected_balance_agorot) STORED,
  denominations_breakdown  JSONB,
  status                   TEXT         NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','APPROVED')),
  variance_je_id           UUID,
  counted_by               UUID         NOT NULL,
  verified_by              UUID,
  approved_at              TIMESTAMPTZ,
  created_at               TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, cashbox_id, count_date),
  CHECK (status <> 'APPROVED' OR (verified_by IS NOT NULL AND approved_at IS NOT NULL
         AND (variance_agorot = 0 OR variance_je_id IS NOT NULL))),
  FOREIGN KEY (tenant_id, cashbox_id) REFERENCES ledger.cashboxes(tenant_id, id) ON DELETE RESTRICT
);

-- #7 card_acquirers (R3-ADJ-09/18: no competing clearing GL; gl_posting_rules is the source)
CREATE TABLE ledger.card_acquirers (
  id                          UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  acquirer_code               VARCHAR(20)  NOT NULL,
  acquirer_name               VARCHAR(50)  NOT NULL,
  shva_acquirer_code          CHAR(1)      CHECK (shva_acquirer_code IS NULL OR shva_acquirer_code IN ('1','2','3','4','6')),
  merchant_no                 VARCHAR(20),
  currency_code               CHAR(3)      NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code),
  fee_supplier_id             UUID,
  settlement_bank_account_id  UUID,
  clearing_schedule_kind      TEXT         NOT NULL DEFAULT 'FIXED_MONTH_DAYS'
                              CHECK (clearing_schedule_kind IN ('T_PLUS_N','FIXED_MONTH_DAYS','INSTALLMENT_MONTHLY','IMMEDIATE_ADVANCE')),
  clearing_days_spec          JSONB        NOT NULL DEFAULT '{}'::jsonb,
  indicative_fee_bps          INTEGER      CHECK (indicative_fee_bps IS NULL OR indicative_fee_bps BETWEEN 0 AND 10000),
  is_active                   BOOLEAN      NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, acquirer_code),
  FOREIGN KEY (tenant_id, fee_supplier_id) REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, settlement_bank_account_id) REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT
);

-- #8 corporate_cards
CREATE TABLE ledger.corporate_cards (
  id                          UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  card_code                   VARCHAR(20)  NOT NULL,
  card_label                  VARCHAR(50)  NOT NULL,
  issuer_name                 VARCHAR(40)  NOT NULL,
  last4                       CHAR(4)      NOT NULL CHECK (last4 ~ '^[0-9]{4}$'),
  billing_day_of_month        SMALLINT     NOT NULL CHECK (billing_day_of_month BETWEEN 1 AND 31),
  currency_code               CHAR(3)      NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code),
  liability_gl_account_id     UUID         NOT NULL,
  gl_kind                     TEXT         NOT NULL DEFAULT 'CREDIT_CARD' CHECK (gl_kind = 'CREDIT_CARD'),
  settlement_bank_account_id  UUID         NOT NULL,
  holder_user_id              UUID,
  is_active                   BOOLEAN      NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, card_code),
  UNIQUE (tenant_id, liability_gl_account_id),
  FOREIGN KEY (tenant_id, liability_gl_account_id, gl_kind) REFERENCES ledger.gl_accounts(tenant_id, id, subledger_kind) ON DELETE RESTRICT,
  -- currency of the card must match its settlement bank account (composite FK instead of a trigger)
  FOREIGN KEY (tenant_id, settlement_bank_account_id, currency_code) REFERENCES ledger.bank_accounts(tenant_id, id, currency_code) ON DELETE RESTRICT
);

-- ============================================================================
-- ג. Open Banking, isolated secrets, feed, aliases, claims, card cycles, acquirers
-- ============================================================================

-- #9 open_banking_connections (+ §5.1 ext. 1 Berlin Group / PISP metadata)
CREATE TABLE ledger.open_banking_connections (
  id                         UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID         NOT NULL,
  environment                TEXT         NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  provider_kind              TEXT         NOT NULL CHECK (provider_kind IN ('FINANCY_PSD2','OPEN_BANKING_DIRECT')),
  provider_connection_id     VARCHAR(100) NOT NULL,
  institution_code           VARCHAR(40)  NOT NULL,
  declared_business_vat_id   CHAR(9)      CHECK (declared_business_vat_id IS NULL OR ledger.is_valid_il_id(declared_business_vat_id)),
  allow_business             BOOLEAN      NOT NULL DEFAULT false,
  connection_status          TEXT         NOT NULL CHECK (connection_status IN ('ACTIVE','FETCHING','CONSENT_INVALID','FETCHING_ERROR','DISCONNECTED')),
  consent_valid_until        TIMESTAMPTZ,
  provider_data_date         DATE,
  last_poll_at               TIMESTAMPTZ,
  last_successful_sync_at    TIMESTAMPTZ,
  last_error_code            VARCHAR(60),
  last_error_msg             TEXT,
  stale_after_hours          SMALLINT     NOT NULL DEFAULT 36,
  protocol_standard          TEXT         NOT NULL DEFAULT 'BERLIN_GROUP_NEXTGENPSD2'
                             CHECK (protocol_standard IN ('BERLIN_GROUP_NEXTGENPSD2','FINANCY_WRAPPER')),
  isa_license_no             VARCHAR(40),
  mtls_qwac_cert_ref         VARCHAR(120),
  mtls_qseal_cert_ref        VARCHAR(120),
  service_scope              TEXT         NOT NULL DEFAULT 'AISP' CHECK (service_scope IN ('AISP','PISP','AISP_PISP')),
  consent_alert_30d_sent_at  TIMESTAMPTZ,
  consent_alert_14d_sent_at  TIMESTAMPTZ,
  consent_alert_7d_sent_at   TIMESTAMPTZ,
  updated_at                 TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, environment),
  UNIQUE (tenant_id, provider_kind, provider_connection_id),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT
);

-- #10 open_banking_credentials (R3-ADJ-15: REVOKE ALL from tiers/CPA in 0014)
CREATE TABLE ledger.open_banking_credentials (
  tenant_id            UUID         NOT NULL,
  connection_id        UUID         NOT NULL,
  environment          TEXT         NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  kms_key_purpose_gen  TEXT         GENERATED ALWAYS AS ('OAUTH_SECRETS') STORED,
  kms_key_version      INTEGER      NOT NULL DEFAULT 1 CHECK (kms_key_version >= 1),
  credentials_enc      BYTEA        NOT NULL CHECK (octet_length(credentials_enc) >= 28),
  aad_sha256           BYTEA        NOT NULL CHECK (octet_length(aad_sha256) = 32),
  updated_at           TIMESTAMPTZ  NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, connection_id),
  -- environment of the secret must equal its connection's and the tenant's
  FOREIGN KEY (tenant_id, connection_id, environment) REFERENCES ledger.open_banking_connections(tenant_id, id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT
);

-- #11 open_banking_external_accounts (R3-ADJ-16 fail-closed private-account firewall)
CREATE TABLE ledger.open_banking_external_accounts (
  id                          UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  connection_id               UUID         NOT NULL,
  provider_account_id         VARCHAR(120) NOT NULL,
  provider_account_kind       TEXT         NOT NULL CHECK (provider_account_kind IN ('CHECKING','FX_CHECKING','CREDIT_CARD','LOAN','CREDIT_LINE')),
  masked_account_no           VARCHAR(30)  NOT NULL,
  currency_code               CHAR(3)      NOT NULL REFERENCES ledger.currencies(code),
  account_holder_vat_id       CHAR(9)      CHECK (account_holder_vat_id IS NULL OR ledger.is_valid_il_id(account_holder_vat_id)),
  allow_business_flag         BOOLEAN      NOT NULL DEFAULT false,
  binding_status              TEXT         NOT NULL DEFAULT 'UNLINKED_HOLD'
                              CHECK (binding_status IN ('UNLINKED_HOLD','LINKED_BANK','LINKED_CORPORATE_CARD','EXCLUDED_PRIVATE')),
  bank_account_id             UUID,
  corporate_card_id           UUID,
  override_approval_token_id  UUID,
  approved_by                 UUID,
  approved_at                 TIMESTAMPTZ,
  revision                    BIGINT       NOT NULL DEFAULT 0,
  updated_at                  TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, connection_id, provider_account_id),
  CHECK ((binding_status = 'LINKED_BANK') = (bank_account_id IS NOT NULL)),
  CHECK ((binding_status = 'LINKED_CORPORATE_CARD') = (corporate_card_id IS NOT NULL)),
  CHECK (binding_status NOT IN ('LINKED_BANK','LINKED_CORPORATE_CARD') OR (approved_by IS NOT NULL AND approved_at IS NOT NULL)),
  FOREIGN KEY (tenant_id, connection_id) REFERENCES ledger.open_banking_connections(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, bank_account_id) REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, corporate_card_id) REFERENCES ledger.corporate_cards(tenant_id, id) ON DELETE RESTRICT
);

-- #16 card_billing_cycles (created before the feed for the composite FK)
CREATE TABLE ledger.card_billing_cycles (
  id                      UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  corporate_card_id       UUID         NOT NULL,
  cycle_year              SMALLINT     NOT NULL CHECK (cycle_year BETWEEN 2000 AND 2100),
  cycle_month             SMALLINT     NOT NULL CHECK (cycle_month BETWEEN 1 AND 12),
  billing_date            DATE         NOT NULL,
  statement_total_agorot  BIGINT       NOT NULL,
  card_fee_agorot         BIGINT       NOT NULL DEFAULT 0 CHECK (card_fee_agorot >= 0),
  markup_fees_agorot      BIGINT       NOT NULL DEFAULT 0 CHECK (markup_fees_agorot >= 0),
  refunds_agorot          BIGINT       NOT NULL DEFAULT 0 CHECK (refunds_agorot >= 0),
  status                  TEXT         NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','CLOSED_MATCHED','VARIANCE_REVIEW')),
  settlement_je_id        UUID,
  closed_by               UUID,
  closed_at               TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, corporate_card_id),
  UNIQUE (tenant_id, corporate_card_id, cycle_year, cycle_month),
  CHECK (status = 'OPEN' OR (closed_by IS NOT NULL AND closed_at IS NOT NULL)),
  FOREIGN KEY (tenant_id, corporate_card_id) REFERENCES ledger.corporate_cards(tenant_id, id) ON DELETE RESTRICT
);

-- #12 bank_feed_batches (+ §5.1 ext. 4 WORM retention for acquirer files)
CREATE TABLE ledger.bank_feed_batches (
  id                         UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  source_kind                TEXT         NOT NULL CHECK (source_kind IN ('FINANCY_PSD2','BANK_CSV','MT940','CARD_CSV','ACQUIRER_FILE','MANUAL_STATEMENT')),
  bank_account_id            UUID,
  corporate_card_id          UUID,
  card_acquirer_id           UUID,
  connection_id              UUID,
  account_key                UUID         GENERATED ALWAYS AS (COALESCE(bank_account_id, corporate_card_id, card_acquirer_id)) STORED,
  prev_batch_id              UUID,
  period_from                DATE         NOT NULL,
  period_to                  DATE         NOT NULL,
  opening_balance_minor      BIGINT,
  closing_balance_minor      BIGINT,
  balance_continuity_status  TEXT         NOT NULL DEFAULT 'NOT_APPLICABLE'
                             CHECK (balance_continuity_status IN ('VERIFIED','MISMATCH','NOT_APPLICABLE')),
  file_sha256                BYTEA        CHECK (file_sha256 IS NULL OR octet_length(file_sha256) = 32),
  raw_storage_uri            TEXT,
  worm_storage_uri           TEXT,
  retain_until               DATE,
  legal_hold                 BOOLEAN      NOT NULL DEFAULT false,
  row_count                  INTEGER      NOT NULL DEFAULT 0 CHECK (row_count >= 0),
  imported_by                UUID,
  imported_at                TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CONSTRAINT ck_feed_batch_exclusive_arc CHECK (num_nonnulls(bank_account_id, corporate_card_id, card_acquirer_id) = 1),
  CHECK (source_kind NOT IN ('BANK_CSV','MT940','MANUAL_STATEMENT') OR bank_account_id IS NOT NULL),
  CHECK (source_kind <> 'CARD_CSV' OR corporate_card_id IS NOT NULL),
  CHECK (source_kind <> 'ACQUIRER_FILE' OR card_acquirer_id IS NOT NULL),
  CHECK (source_kind <> 'FINANCY_PSD2' OR (connection_id IS NOT NULL AND card_acquirer_id IS NULL)),
  CHECK (period_to >= period_from),
  -- Section 25(c1): acquirer files retained WORM >= 7 years after the fiscal year end
  CONSTRAINT ck_feed_batch_worm_25c1 CHECK (source_kind <> 'ACQUIRER_FILE' OR (
         file_sha256 IS NOT NULL AND worm_storage_uri IS NOT NULL AND retain_until IS NOT NULL
         AND retain_until >= (make_date(EXTRACT(YEAR FROM period_to)::int, 12, 31) + INTERVAL '7 years')::date)),
  FOREIGN KEY (tenant_id, bank_account_id)   REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, corporate_card_id) REFERENCES ledger.corporate_cards(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, card_acquirer_id)  REFERENCES ledger.card_acquirers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, connection_id)     REFERENCES ledger.open_banking_connections(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, prev_batch_id)     REFERENCES ledger.bank_feed_batches(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_feed_batch_sha256 ON ledger.bank_feed_batches (tenant_id, file_sha256) WHERE file_sha256 IS NOT NULL;

-- #19 recon_rules (R3-ADJ-19 maker-checker rule book)
CREATE TABLE ledger.recon_rules (
  id                           UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  rule_name                    VARCHAR(80)  NOT NULL,
  priority                     SMALLINT     NOT NULL DEFAULT 100,
  feed_scope                   TEXT         NOT NULL CHECK (feed_scope IN ('BANK_CHECKING','CORPORATE_CARD')),
  bank_account_id              UUID,
  corporate_card_id            UUID,
  match_direction              TEXT         CHECK (match_direction IS NULL OR match_direction IN ('INFLOW','OUTFLOW')),
  match_field                  TEXT         NOT NULL CHECK (match_field IN ('DESCRIPTION_NORM','COUNTERPARTY_RAW','BANK_OP_CODE','COMBINED')),
  match_operator               TEXT         NOT NULL CHECK (match_operator IN ('EXACT','CONTAINS','REGEX')),
  match_pattern                TEXT         NOT NULL CHECK (length(btrim(match_pattern)) BETWEEN 3 AND 200),
  min_amount_agorot            BIGINT       CHECK (min_amount_agorot IS NULL OR min_amount_agorot > 0),
  max_amount_agorot            BIGINT       CHECK (max_amount_agorot IS NULL OR (max_amount_agorot > 0
                                            AND (min_amount_agorot IS NULL OR max_amount_agorot >= min_amount_agorot))),
  target_action                TEXT         NOT NULL CHECK (target_action IN ('IDENTIFY_CUSTOMER','IDENTIFY_SUPPLIER','IDENTIFY_INTERNAL_TRANSFER',
                                            'IDENTIFY_CARD_BILLING','IDENTIFY_ACQUIRER_SETTLEMENT','IDENTIFY_BANK_FEE',
                                            'IDENTIFY_FOREIGN_SERVICE_REG6D','IDENTIFY_AUTHORITY','IDENTIFY_LOAN')),
  target_gl_account_id         UUID,
  target_supplier_id           UUID,
  target_customer_id           UUID,
  target_cashflow_category_id  UUID,
  requires_tax_invoice         BOOLEAN      NOT NULL DEFAULT false,
  evidence_ref                 TEXT         NOT NULL CHECK (length(btrim(evidence_ref)) > 0),
  status                       TEXT         NOT NULL DEFAULT 'PENDING_APPROVAL' CHECK (status IN ('PENDING_APPROVAL','ACTIVE','DISABLED')),
  created_by                   UUID         NOT NULL,
  approved_by                  UUID,
  approval_token_id            UUID,
  approved_at                  TIMESTAMPTZ,
  revision                     BIGINT       NOT NULL DEFAULT 0,
  is_active                    BOOLEAN      GENERATED ALWAYS AS (status = 'ACTIVE') STORED,
  UNIQUE (tenant_id, id),
  CHECK (status <> 'ACTIVE' OR (approved_by IS NOT NULL AND approval_token_id IS NOT NULL AND approved_at IS NOT NULL)),
  CHECK ((feed_scope = 'BANK_CHECKING' AND corporate_card_id IS NULL) OR (feed_scope = 'CORPORATE_CARD' AND bank_account_id IS NULL)),
  CONSTRAINT ck_recon_rule_bank_fee CHECK (target_action <> 'IDENTIFY_BANK_FEE' OR (match_direction = 'OUTFLOW'
         AND max_amount_agorot IS NOT NULL AND bank_account_id IS NOT NULL AND match_operator <> 'REGEX')),
  CONSTRAINT ck_recon_rule_target CHECK (
         (target_action <> 'IDENTIFY_CUSTOMER' OR (target_customer_id IS NOT NULL AND target_supplier_id IS NULL))
     AND (target_action NOT IN ('IDENTIFY_SUPPLIER','IDENTIFY_FOREIGN_SERVICE_REG6D') OR (target_supplier_id IS NOT NULL AND target_customer_id IS NULL))
     AND (target_action NOT IN ('IDENTIFY_BANK_FEE','IDENTIFY_AUTHORITY','IDENTIFY_LOAN') OR target_gl_account_id IS NOT NULL)
     AND (target_action IN ('IDENTIFY_CUSTOMER') OR target_customer_id IS NULL)
     AND (target_action IN ('IDENTIFY_SUPPLIER','IDENTIFY_FOREIGN_SERVICE_REG6D') OR target_supplier_id IS NULL)),
  FOREIGN KEY (tenant_id, bank_account_id)      REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, corporate_card_id)    REFERENCES ledger.corporate_cards(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, target_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, target_supplier_id)   REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, target_customer_id)   REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT
);

-- #30 cashflow_categories (Tazrim tree; cycle/direction guard in 0014)
CREATE TABLE ledger.cashflow_categories (
  id             UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  category_code  VARCHAR(32)  NOT NULL,
  category_name  VARCHAR(60)  NOT NULL,
  parent_id      UUID,
  direction      TEXT         NOT NULL CHECK (direction IN ('INFLOW','OUTFLOW','INTERNAL_TRANSFER')),
  entity_ref     VARCHAR(64),
  sort_order     SMALLINT     NOT NULL DEFAULT 100,
  is_active      BOOLEAN      NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, category_code),
  CHECK (parent_id <> id),
  FOREIGN KEY (tenant_id, parent_id) REFERENCES ledger.cashflow_categories(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_cf_cat_entity_ref ON ledger.cashflow_categories (tenant_id, entity_ref) WHERE entity_ref IS NOT NULL;
ALTER TABLE ledger.recon_rules
  ADD FOREIGN KEY (tenant_id, target_cashflow_category_id) REFERENCES ledger.cashflow_categories(tenant_id, id) ON DELETE RESTRICT;

-- #13 bank_feed_transactions (R3-ADJ-05/06/16/18/22)
CREATE TABLE ledger.bank_feed_transactions (
  id                          UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  feed_scope                  TEXT         NOT NULL CHECK (feed_scope IN ('BANK_CHECKING','CORPORATE_CARD')),
  bank_account_id             UUID,
  corporate_card_id           UUID,
  account_key                 UUID         GENERATED ALWAYS AS (COALESCE(bank_account_id, corporate_card_id)) STORED,
  batch_id                    UUID         NOT NULL,
  external_account_id         UUID,
  provider_tx_id              VARCHAR(120),
  normalized_ref              VARCHAR(64)  NOT NULL DEFAULT '',
  dedup_fingerprint           BYTEA        NOT NULL CHECK (octet_length(dedup_fingerprint) = 32),
  overlap_status              TEXT         NOT NULL DEFAULT 'UNIQUE_OK'
                              CHECK (overlap_status IN ('UNIQUE_OK','SUSPECTED_OVERLAP','CONFIRMED_DUPLICATE','CONFIRMED_DISTINCT')),
  duplicate_of_tx_id          UUID,
  superseded_by_tx_id         UUID,
  overlap_decided_by          UUID,
  overlap_decided_at          TIMESTAMPTZ,
  quarantined                 BOOLEAN      NOT NULL DEFAULT false,
  tx_status                   TEXT         NOT NULL CHECK (tx_status IN ('PENDING','BOOKED','DROPPED')),
  tx_date                     DATE,
  booking_date                DATE,
  value_date                  DATE,
  billing_cycle_date          DATE,
  direction                   TEXT         NOT NULL CHECK (direction IN ('INFLOW','OUTFLOW')),
  currency_code               CHAR(3)      NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code),
  amount_minor                BIGINT       NOT NULL CHECK (amount_minor > 0),
  signed_amount_minor         BIGINT       GENERATED ALWAYS AS (CASE WHEN direction = 'INFLOW' THEN amount_minor ELSE -amount_minor END) STORED,
  base_agorot                 BIGINT       CHECK (base_agorot IS NULL OR base_agorot > 0),
  signed_base_agorot          BIGINT       GENERATED ALWAYS AS (CASE WHEN base_agorot IS NULL THEN NULL
                                                                     WHEN direction = 'INFLOW' THEN base_agorot ELSE -base_agorot END) STORED,
  fx_rate_date                DATE,
  fx_rate_micros              BIGINT       CHECK (fx_rate_micros IS NULL OR fx_rate_micros > 0),
  fx_rate_unit                INTEGER      CHECK (fx_rate_unit IS NULL OR fx_rate_unit > 0),
  fx_rate_source              TEXT,
  original_currency_code      CHAR(3)      REFERENCES ledger.currencies(code),
  original_amount_minor       BIGINT,
  provider_markup_fee_agorot  BIGINT       CHECK (provider_markup_fee_agorot IS NULL OR provider_markup_fee_agorot >= 0),
  running_balance_minor       BIGINT,
  installment_no              SMALLINT,
  installment_total           SMALLINT,
  entry_reference             VARCHAR(64),
  bank_op_code                VARCHAR(20),
  counterparty_raw            VARCHAR(120),
  description_raw             VARCHAR(250) NOT NULL,
  description_norm            VARCHAR(250) NOT NULL,
  triage_status               TEXT         NOT NULL DEFAULT 'OPEN'
                              CHECK (triage_status IN ('OPEN','RULE_IDENTIFIED','PARTIALLY_RECONCILED','RECONCILED','IGNORED_DUPLICATE')),
  missing_tax_invoice         BOOLEAN      NOT NULL DEFAULT false,
  needs_reg6d_self_invoice    BOOLEAN      NOT NULL DEFAULT false,
  matched_rule_id             UUID,
  identified_party_kind       TEXT         CHECK (identified_party_kind IS NULL OR identified_party_kind IN
                                           ('CUSTOMER','SUPPLIER','INTERNAL_TRANSFER','AUTHORITY','BANK_FEE','CARD_BILLING','ACQUIRER_SETTLEMENT','LOAN')),
  identified_customer_id      UUID,
  identified_supplier_id      UUID,
  card_billing_cycle_id       UUID,
  cashflow_category_id        UUID,
  raw_payload                 JSONB        NOT NULL DEFAULT '{}'::jsonb,
  created_at                  TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, account_key),
  CHECK ((feed_scope = 'BANK_CHECKING' AND bank_account_id IS NOT NULL AND corporate_card_id IS NULL)
      OR (feed_scope = 'CORPORATE_CARD' AND corporate_card_id IS NOT NULL AND bank_account_id IS NULL)),
  CHECK (tx_status <> 'BOOKED' OR (booking_date IS NOT NULL AND value_date IS NOT NULL)),
  -- 3VL fix (R3-ADJ-22): ILS rows must carry base_agorot = amount_minor
  CHECK (currency_code <> 'ILS' OR (base_agorot IS NOT NULL AND base_agorot = amount_minor)),
  CHECK (feed_scope <> 'CORPORATE_CARD' OR tx_status <> 'BOOKED' OR billing_cycle_date IS NOT NULL),
  CONSTRAINT ck_feed_installments CHECK ((installment_no IS NULL AND installment_total IS NULL)
      OR (installment_no IS NOT NULL AND installment_total IS NOT NULL AND installment_no >= 1 AND installment_total >= installment_no)),
  CHECK ((original_currency_code IS NULL) = (original_amount_minor IS NULL)
     AND (original_amount_minor IS NULL OR original_amount_minor > 0)),
  CHECK ((overlap_status = 'CONFIRMED_DUPLICATE') = (duplicate_of_tx_id IS NOT NULL)),
  CHECK (overlap_status NOT IN ('CONFIRMED_DUPLICATE','CONFIRMED_DISTINCT') OR (overlap_decided_by IS NOT NULL AND overlap_decided_at IS NOT NULL)),
  CHECK (duplicate_of_tx_id IS DISTINCT FROM id),
  CHECK (card_billing_cycle_id IS NULL OR corporate_card_id IS NOT NULL),
  FOREIGN KEY (tenant_id, bank_account_id)        REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, corporate_card_id)      REFERENCES ledger.corporate_cards(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, batch_id)               REFERENCES ledger.bank_feed_batches(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, external_account_id)    REFERENCES ledger.open_banking_external_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, duplicate_of_tx_id)     REFERENCES ledger.bank_feed_transactions(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, superseded_by_tx_id)    REFERENCES ledger.bank_feed_transactions(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, matched_rule_id)        REFERENCES ledger.recon_rules(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, identified_customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, identified_supplier_id) REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, card_billing_cycle_id, corporate_card_id)
    REFERENCES ledger.card_billing_cycles(tenant_id, id, corporate_card_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cashflow_category_id)   REFERENCES ledger.cashflow_categories(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_feed_provider_tx_acct ON ledger.bank_feed_transactions (tenant_id, account_key, provider_tx_id)
  WHERE provider_tx_id IS NOT NULL AND tx_status <> 'DROPPED';
CREATE INDEX ix_feed_fingerprint ON ledger.bank_feed_transactions (tenant_id, account_key, dedup_fingerprint);

-- #14 bank_feed_provider_aliases
CREATE TABLE ledger.bank_feed_provider_aliases (
  tenant_id             UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  account_key           UUID         NOT NULL,
  alias_provider_tx_id  VARCHAR(120) NOT NULL,
  canonical_feed_tx_id  UUID         NOT NULL,
  recorded_at           TIMESTAMPTZ  NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, account_key, alias_provider_tx_id),
  FOREIGN KEY (tenant_id, canonical_feed_tx_id, account_key)
    REFERENCES ledger.bank_feed_transactions(tenant_id, id, account_key) ON DELETE RESTRICT
);

-- #17 acquirer_settlement_batches (R3-ADJ-18)
CREATE TABLE ledger.acquirer_settlement_batches (
  id                            UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                     UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  card_acquirer_id              UUID         NOT NULL,
  settlement_date               DATE         NOT NULL,
  batch_ref                     VARCHAR(40)  NOT NULL,
  gross_sales_agorot            BIGINT       NOT NULL CHECK (gross_sales_agorot >= 0),
  chargebacks_agorot            BIGINT       NOT NULL DEFAULT 0 CHECK (chargebacks_agorot >= 0),
  acquirer_fee_deducted_agorot  BIGINT       NOT NULL DEFAULT 0 CHECK (acquirer_fee_deducted_agorot >= 0),
  net_deposit_agorot            BIGINT       NOT NULL CHECK (net_deposit_agorot <> 0),
  fee_invoice_document_id       UUID,
  source_feed_batch_id          UUID,
  settlement_je_id              UUID,
  status                        TEXT         NOT NULL DEFAULT 'EXPECTED' CHECK (status IN ('EXPECTED','BANK_RECEIVED','RECONCILED')),
  created_at                    TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, card_acquirer_id, settlement_date, batch_ref),
  CONSTRAINT ck_acq_batch_math CHECK (gross_sales_agorot - chargebacks_agorot - acquirer_fee_deducted_agorot = net_deposit_agorot),
  FOREIGN KEY (tenant_id, card_acquirer_id)        REFERENCES ledger.card_acquirers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, fee_invoice_document_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_feed_batch_id)    REFERENCES ledger.bank_feed_batches(tenant_id, id) ON DELETE RESTRICT
);

-- ============================================================================
-- ד. External recon, transfers, checks, Anti-BEC, payment runs, Masav
-- ============================================================================

-- #18 external_recon_bank_lines (R3-ADJ-05/06)
CREATE TABLE ledger.external_recon_bank_lines (
  id                         UUID    PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID    NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  reconciliation_id          UUID    NOT NULL,
  bank_feed_tx_id            UUID    NOT NULL,
  allocated_signed_agorot    BIGINT,
  allocated_fx_signed_minor  BIGINT,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, reconciliation_id, bank_feed_tx_id),
  CHECK (allocated_signed_agorot IS NOT NULL OR allocated_fx_signed_minor IS NOT NULL),
  CHECK (allocated_signed_agorot IS NULL OR allocated_signed_agorot <> 0),
  CHECK (allocated_fx_signed_minor IS NULL OR allocated_fx_signed_minor <> 0),
  CHECK (allocated_fx_signed_minor IS NULL OR allocated_signed_agorot IS NULL
         OR SIGN(allocated_fx_signed_minor) = SIGN(allocated_signed_agorot)),
  FOREIGN KEY (tenant_id, reconciliation_id) REFERENCES ledger.reconciliations(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, bank_feed_tx_id)   REFERENCES ledger.bank_feed_transactions(tenant_id, id) ON DELETE RESTRICT
);

-- #20 treasury_transfers (R3-ADJ-11: no FX_BROKER_SUPPLIER_PAY)
CREATE TABLE ledger.treasury_transfers (
  id                      UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  transfer_kind           TEXT         NOT NULL CHECK (transfer_kind IN ('SAME_CURRENCY_INTERNAL','FX_CONVERSION','CASHBOX_TO_BANK','BANK_TO_CASHBOX')),
  transfer_date           DATE         NOT NULL,
  source_bank_account_id  UUID,
  source_cashbox_id       UUID,
  dest_bank_account_id    UUID,
  dest_cashbox_id         UUID,
  source_currency_code    CHAR(3)      NOT NULL REFERENCES ledger.currencies(code),
  source_amount_minor     BIGINT       NOT NULL CHECK (source_amount_minor > 0),
  source_base_agorot      BIGINT       NOT NULL CHECK (source_base_agorot > 0),
  dest_currency_code      CHAR(3)      NOT NULL REFERENCES ledger.currencies(code),
  dest_amount_minor       BIGINT       NOT NULL CHECK (dest_amount_minor > 0),
  dest_base_agorot        BIGINT       NOT NULL CHECK (dest_base_agorot > 0),
  transfer_fee_agorot     BIGINT       NOT NULL DEFAULT 0 CHECK (transfer_fee_agorot >= 0),
  fx_diff_agorot          BIGINT       GENERATED ALWAYS AS (dest_base_agorot + transfer_fee_agorot - source_base_agorot) STORED,
  leg1_je_id              UUID,
  leg1_reversal_je_id     UUID,
  leg2_je_id              UUID,
  approval_token_id       UUID,
  status                  TEXT         NOT NULL DEFAULT 'INITIATED' CHECK (status IN ('INITIATED','IN_TRANSIT','SETTLED','CANCELLED')),
  revision                BIGINT       NOT NULL DEFAULT 0,
  created_by              UUID         NOT NULL,
  created_at              TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CONSTRAINT ck_tt_kind_shape CHECK (
       (transfer_kind = 'SAME_CURRENCY_INTERNAL' AND source_bank_account_id IS NOT NULL AND dest_bank_account_id IS NOT NULL
          AND source_cashbox_id IS NULL AND dest_cashbox_id IS NULL
          AND source_currency_code = dest_currency_code AND source_amount_minor = dest_amount_minor)
    OR (transfer_kind = 'FX_CONVERSION' AND source_bank_account_id IS NOT NULL AND dest_bank_account_id IS NOT NULL
          AND source_cashbox_id IS NULL AND dest_cashbox_id IS NULL AND source_currency_code <> dest_currency_code)
    OR (transfer_kind = 'CASHBOX_TO_BANK' AND source_cashbox_id IS NOT NULL AND dest_bank_account_id IS NOT NULL
          AND source_bank_account_id IS NULL AND dest_cashbox_id IS NULL
          AND source_currency_code = dest_currency_code AND source_amount_minor = dest_amount_minor)
    OR (transfer_kind = 'BANK_TO_CASHBOX' AND source_bank_account_id IS NOT NULL AND dest_cashbox_id IS NOT NULL
          AND source_cashbox_id IS NULL AND dest_bank_account_id IS NULL
          AND source_currency_code = dest_currency_code AND source_amount_minor = dest_amount_minor)),
  CHECK (source_bank_account_id IS DISTINCT FROM dest_bank_account_id OR source_bank_account_id IS NULL),
  CHECK (source_cashbox_id IS DISTINCT FROM dest_cashbox_id OR source_cashbox_id IS NULL),
  CHECK (source_currency_code <> 'ILS' OR source_base_agorot = source_amount_minor),
  CHECK (dest_currency_code <> 'ILS' OR dest_base_agorot = dest_amount_minor),
  CONSTRAINT ck_tt_cancel_reversal CHECK (status <> 'CANCELLED' OR leg1_je_id IS NULL OR leg1_reversal_je_id IS NOT NULL),
  CHECK (status NOT IN ('IN_TRANSIT','SETTLED') OR leg1_je_id IS NOT NULL),
  CHECK (status <> 'SETTLED' OR leg2_je_id IS NOT NULL),
  FOREIGN KEY (tenant_id, source_bank_account_id, source_currency_code) REFERENCES ledger.bank_accounts(tenant_id, id, currency_code) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, dest_bank_account_id, dest_currency_code)     REFERENCES ledger.bank_accounts(tenant_id, id, currency_code) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_cashbox_id) REFERENCES ledger.cashboxes(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, dest_cashbox_id)   REFERENCES ledger.cashboxes(tenant_id, id) ON DELETE RESTRICT
);

-- #21 check_maturity_postings (R3-ADJ-09)
CREATE TABLE ledger.check_maturity_postings (
  id               UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id        UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  check_id         UUID         NOT NULL,
  bank_account_id  UUID         NOT NULL,
  maturity_je_id   UUID         NOT NULL,
  reversal_je_id   UUID,
  created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, check_id)        REFERENCES ledger.checks(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, bank_account_id) REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_cmp_live ON ledger.check_maturity_postings (tenant_id, check_id) WHERE reversal_je_id IS NULL;

-- #22 supplier_bank_change_requests (Anti-BEC maker-checker, R3-ADJ-02/03)
CREATE TABLE ledger.supplier_bank_change_requests (
  id                         UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  supplier_id                UUID         NOT NULL,
  old_bank_snapshot          JSONB        NOT NULL,
  new_bank_code              VARCHAR(10),
  new_bank_branch            VARCHAR(10),
  new_bank_account           VARCHAR(15),
  new_iban                   VARCHAR(34),
  new_bic_swift              VARCHAR(11),
  verification_evidence_ref  TEXT         NOT NULL CHECK (length(btrim(verification_evidence_ref)) > 0),
  status                     TEXT         NOT NULL DEFAULT 'PENDING_APPROVAL'
                             CHECK (status IN ('PENDING_APPROVAL','APPROVED','REJECTED','CANCELLED')),
  requested_by               UUID         NOT NULL,
  requested_at               TIMESTAMPTZ  NOT NULL DEFAULT now(),
  approved_by                UUID,
  approval_token_id          UUID,
  decided_at                 TIMESTAMPTZ,
  decision_note              TEXT,
  needs_reverification_at    TIMESTAMPTZ,
  reverified_by              UUID,
  reverified_token_id        UUID,
  revision                   BIGINT       NOT NULL DEFAULT 0,
  UNIQUE (tenant_id, id),
  CONSTRAINT ck_sbcr_decided CHECK (
       (status = 'PENDING_APPROVAL' AND approved_by IS NULL AND decided_at IS NULL)
    OR (status = 'APPROVED' AND approved_by IS NOT NULL AND approval_token_id IS NOT NULL AND decided_at IS NOT NULL)
    OR (status IN ('REJECTED','CANCELLED') AND decided_at IS NOT NULL)),
  CHECK (num_nonnulls(new_bank_account, new_iban) >= 1),
  -- §5.1 ext. 3 / torture #42: BOI check digit when an Israeli account is requested
  CONSTRAINT ck_sbcr_il_check_digit CHECK (new_bank_code IS NULL OR new_bank_code !~ '^[0-9]{1,2}$'
    OR (new_bank_branch ~ '^[0-9]{1,3}$' AND new_bank_account IS NOT NULL
        AND ledger.is_valid_il_bank_account(new_bank_code::smallint, new_bank_branch::smallint, new_bank_account))),
  FOREIGN KEY (tenant_id, supplier_id) REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_sup_bank_req_pending ON ledger.supplier_bank_change_requests (tenant_id, supplier_id)
  WHERE status = 'PENDING_APPROVAL';

-- #23 payment_runs (R3-ADJ-01/03/07/22; §5.1 ext. 2 OPEN_BANKING_PISP rail)
CREATE TABLE ledger.payment_runs (
  id                          UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  run_no                      BIGINT       CHECK (run_no IS NULL OR run_no > 0),
  rail                        TEXT         NOT NULL CHECK (rail IN ('MASAV_IL','SWIFT_FX','DOMESTIC_WIRE','OUTGOING_CHECK','FX_BROKER','OPEN_BANKING_PISP')),
  source_bank_account_id      UUID         NOT NULL,
  payment_date                DATE         NOT NULL,
  currency_code               CHAR(3)      NOT NULL REFERENCES ledger.currencies(code),
  total_gross_agorot          BIGINT       NOT NULL DEFAULT 0 CHECK (total_gross_agorot >= 0),
  total_wht_agorot            BIGINT       NOT NULL DEFAULT 0 CHECK (total_wht_agorot >= 0),
  total_net_payable_agorot    BIGINT       NOT NULL DEFAULT 0 CHECK (total_net_payable_agorot >= 0),
  status                      TEXT         NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','PENDING_APPROVAL','APPROVED','DISPATCHED',
                                           'SETTLED','PARTIALLY_REJECTED','FULLY_REJECTED','CANCELLED')),
  approval_mode               TEXT         NOT NULL DEFAULT 'DUAL' CHECK (approval_mode IN ('DUAL','SOLO_OWNER_STEPUP')),
  approved_payload_sha256     BYTEA        CHECK (approved_payload_sha256 IS NULL OR octet_length(approved_payload_sha256) = 32),
  created_by                  UUID         NOT NULL,
  approved_by                 UUID,
  approval_token_id           UUID,
  dispatch_approval_token_id  UUID,
  approved_at                 TIMESTAMPTZ,
  dispatched_at               TIMESTAMPTZ,
  disbursement_je_id          UUID,
  settlement_je_id            UUID,
  revision                    BIGINT       NOT NULL DEFAULT 0,
  created_at                  TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (total_gross_agorot - total_wht_agorot = total_net_payable_agorot),
  CONSTRAINT ck_payment_runs_approved CHECK (status IN ('DRAFT','PENDING_APPROVAL','CANCELLED')
    OR (approved_by IS NOT NULL AND approved_at IS NOT NULL AND approval_token_id IS NOT NULL
        AND approved_payload_sha256 IS NOT NULL AND run_no IS NOT NULL)),
  CONSTRAINT ck_payment_runs_dual CHECK (approved_by IS NULL OR approval_mode = 'SOLO_OWNER_STEPUP' OR approved_by <> created_by),
  CHECK (status NOT IN ('DISPATCHED','SETTLED','PARTIALLY_REJECTED','FULLY_REJECTED') OR dispatched_at IS NOT NULL),
  CHECK (rail <> 'MASAV_IL' OR currency_code = 'ILS'),
  FOREIGN KEY (tenant_id, source_bank_account_id, currency_code) REFERENCES ledger.bank_accounts(tenant_id, id, currency_code) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_payment_runs_no ON ledger.payment_runs (tenant_id, run_no) WHERE run_no IS NOT NULL;

-- #24 payment_run_items (R3-ADJ-01/07/08/17)
CREATE TABLE ledger.payment_run_items (
  id                            UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                     UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  payment_run_id                UUID         NOT NULL,
  item_seq                      INTEGER      NOT NULL CHECK (item_seq > 0),
  masav_seq                     INTEGER      CHECK (masav_seq IS NULL OR masav_seq > 0),
  supplier_id                   UUID         NOT NULL,
  wht_system1000_section_no     SMALLINT     NOT NULL CHECK (wht_system1000_section_no BETWEEN 1 AND 6),
  wht_deduction_type_code       CHAR(2)      NOT NULL CHECK (wht_deduction_type_code ~ '^[0-9]{2}$'),
  wht_withheld_by               TEXT         NOT NULL DEFAULT 'PAYER'
                                CHECK (wht_withheld_by IN ('PAYER','BANK_SEC170','EXEMPT_IMPORT_GOODS','NONE_EXEMPT_APPROVED')),
  wht_base_mode                 TEXT         NOT NULL DEFAULT 'INC_VAT' CHECK (wht_base_mode IN ('INC_VAT','EX_VAT')),
  wht_basis                     TEXT         NOT NULL DEFAULT 'GROSS' CHECK (wht_basis IN ('GROSS','GROSS_UP')),
  wht_rate_pct_applied          SMALLINT     NOT NULL CHECK (wht_rate_pct_applied BETWEEN 0 AND 100),
  wht_cert_id_snapshot          UUID,
  wht_override_token_id         UUID,
  foreign_exemption_ref         VARCHAR(60),
  net_ex_vat_agorot             BIGINT       NOT NULL CHECK (net_ex_vat_agorot >= 0),
  vat_agorot                    BIGINT       NOT NULL DEFAULT 0 CHECK (vat_agorot >= 0),
  expense_reimbursement_agorot  BIGINT       NOT NULL DEFAULT 0 CHECK (expense_reimbursement_agorot >= 0),
  gross_agorot                  BIGINT       NOT NULL CHECK (gross_agorot > 0),
  wht_agorot                    BIGINT       NOT NULL DEFAULT 0 CHECK (wht_agorot >= 0),
  wht_gross_up_expense_agorot   BIGINT       NOT NULL DEFAULT 0 CHECK (wht_gross_up_expense_agorot >= 0),
  bank_withheld_tax_agorot      BIGINT       NOT NULL DEFAULT 0 CHECK (bank_withheld_tax_agorot >= 0),
  surtax_all_sources_agorot     BIGINT       NOT NULL DEFAULT 0 CHECK (surtax_all_sources_agorot >= 0),
  surtax_capital_agorot         BIGINT       NOT NULL DEFAULT 0 CHECK (surtax_capital_agorot >= 0),
  vat_reg6a_agorot              BIGINT       NOT NULL DEFAULT 0 CHECK (vat_reg6a_agorot >= 0),
  net_payable_agorot            BIGINT       NOT NULL CHECK (net_payable_agorot > 0),
  fx_currency_code              CHAR(3)      REFERENCES ledger.currencies(code),
  fx_gross_minor                BIGINT       CHECK (fx_gross_minor IS NULL OR fx_gross_minor > 0),
  fx_wht_minor                  BIGINT       CHECK (fx_wht_minor IS NULL OR fx_wht_minor >= 0),
  fx_net_minor                  BIGINT       CHECK (fx_net_minor IS NULL OR fx_net_minor > 0),
  fx_rate_micros                BIGINT       CHECK (fx_rate_micros IS NULL OR fx_rate_micros > 0),
  snapshot_bank_code            VARCHAR(10),
  snapshot_bank_branch          VARCHAR(10),
  snapshot_bank_account         VARCHAR(15),
  snapshot_iban                 VARCHAR(34),
  snapshot_bic_swift            VARCHAR(11),
  payee_reference_20            VARCHAR(20),
  outgoing_check_id             UUID,
  internal_recon_id             UUID,
  item_settlement_je_id         UUID,
  item_status                   TEXT         NOT NULL DEFAULT 'INCLUDED' CHECK (item_status IN ('INCLUDED','DISPATCHED','SETTLED','BANK_REJECTED')),
  rejection_reason              TEXT,
  rejection_reversal_je_id      UUID,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, supplier_id),
  UNIQUE (tenant_id, payment_run_id, item_seq),
  CONSTRAINT ck_pri_gross_split CHECK (net_ex_vat_agorot + vat_agorot + expense_reimbursement_agorot = gross_agorot),
  CONSTRAINT ck_pri_wht_basis CHECK (
       (wht_basis = 'GROSS' AND gross_agorot - wht_agorot = net_payable_agorot AND wht_gross_up_expense_agorot = 0)
    OR (wht_basis = 'GROSS_UP' AND net_payable_agorot = gross_agorot AND wht_gross_up_expense_agorot = wht_agorot)),
  CONSTRAINT ck_pri_sec170 CHECK ((wht_deduction_type_code = '08') = (wht_withheld_by = 'BANK_SEC170')),
  CHECK (wht_withheld_by NOT IN ('BANK_SEC170','EXEMPT_IMPORT_GOODS') OR wht_agorot = 0),
  CHECK (wht_withheld_by <> 'NONE_EXEMPT_APPROVED' OR (foreign_exemption_ref IS NOT NULL AND wht_override_token_id IS NOT NULL)),
  CHECK (fx_currency_code IS NULL OR (fx_rate_micros IS NOT NULL AND fx_gross_minor IS NOT NULL AND fx_net_minor IS NOT NULL)),
  CHECK (item_status <> 'BANK_REJECTED' OR rejection_reason IS NOT NULL),
  FOREIGN KEY (tenant_id, payment_run_id)    REFERENCES ledger.payment_runs(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_id)       REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, wht_cert_id_snapshot) REFERENCES ledger.supplier_withholding_certs(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, outgoing_check_id) REFERENCES ledger.checks(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, internal_recon_id) REFERENCES ledger.reconciliations(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_pri_masav_seq ON ledger.payment_run_items (tenant_id, payment_run_id, masav_seq) WHERE masav_seq IS NOT NULL;

-- #25 payment_run_item_allocations (R3-ADJ-01/04, WP-1 PAIN-67)
CREATE TABLE ledger.payment_run_item_allocations (
  id                      UUID     PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID     NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  payment_run_item_id     UUID     NOT NULL,
  supplier_id             UUID     NOT NULL,
  allocation_target_kind  TEXT     NOT NULL DEFAULT 'SUPPLIER_DOC_700'
                          CHECK (allocation_target_kind IN ('SUPPLIER_DOC_700','IMPORT_VAT_DECL','PO_PREPAYMENT')),
  doc_type                CHAR(3)  CHECK (doc_type IS NULL OR doc_type IN ('700','500')),
  supplier_document_id    UUID,
  customs_declaration_id  UUID,    -- C7: customs_declarations not built yet -> plain UUID, no FK
  import_case_id          UUID,    -- C7: import_cases not built yet -> plain UUID, no FK
  allocated_gross_agorot  BIGINT   NOT NULL CHECK (allocated_gross_agorot > 0),
  allocated_fx_minor      BIGINT   CHECK (allocated_fx_minor IS NULL OR allocated_fx_minor > 0),
  UNIQUE (tenant_id, id),
  CONSTRAINT ck_pria_target CHECK (
       (allocation_target_kind = 'SUPPLIER_DOC_700' AND doc_type = '700' AND supplier_document_id IS NOT NULL AND customs_declaration_id IS NULL)
    OR (allocation_target_kind = 'IMPORT_VAT_DECL' AND doc_type IS NULL AND supplier_document_id IS NULL AND customs_declaration_id IS NOT NULL)
    OR (allocation_target_kind = 'PO_PREPAYMENT' AND doc_type = '500' AND supplier_document_id IS NOT NULL AND customs_declaration_id IS NULL)),
  FOREIGN KEY (tenant_id, payment_run_item_id, supplier_id)
    REFERENCES ledger.payment_run_items(tenant_id, id, supplier_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_document_id, doc_type, supplier_id)
    REFERENCES ledger.documents(tenant_id, id, doc_type, supplier_id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_pria_doc  ON ledger.payment_run_item_allocations (tenant_id, payment_run_item_id, supplier_document_id)
  WHERE supplier_document_id IS NOT NULL;
CREATE UNIQUE INDEX uq_pria_decl ON ledger.payment_run_item_allocations (tenant_id, payment_run_item_id, customs_declaration_id)
  WHERE customs_declaration_id IS NOT NULL;
CREATE INDEX ix_pria_doc ON ledger.payment_run_item_allocations (tenant_id, supplier_document_id);

-- #26 masav_batches (R3-ADJ-17)
CREATE TABLE ledger.masav_batches (
  id                      UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  payment_run_id          UUID         NOT NULL,
  batch_status            TEXT         NOT NULL DEFAULT 'ACTIVE' CHECK (batch_status IN ('ACTIVE','VOIDED_BEFORE_UPLOAD')),
  file_format             TEXT         NOT NULL CHECK (file_format IN ('MASAV_128_IL','SWIFT_PAIN001','BANK_WIRE_CSV')),
  encoding                TEXT         NOT NULL DEFAULT 'CP862_VISUAL' CHECK (encoding IN ('CP862_VISUAL','ASCII','UTF8')),
  masav_institution_code  CHAR(8),
  masav_sender_code       CHAR(5),
  masav_serial_no         SMALLINT     CHECK (masav_serial_no IS NULL OR masav_serial_no BETWEEN 1 AND 999),
  masav_value_date        DATE         NOT NULL,
  record_count            INTEGER      NOT NULL CHECK (record_count > 0),
  control_sum_agorot      BIGINT       NOT NULL CHECK (control_sum_agorot > 0),
  file_sha256             BYTEA        NOT NULL CHECK (octet_length(file_sha256) = 32),
  storage_uri             TEXT         NOT NULL,
  generated_by            UUID         NOT NULL,
  generated_at            TIMESTAMPTZ  NOT NULL DEFAULT now(),
  bank_ack_ref            VARCHAR(64),
  bank_ack_at             TIMESTAMPTZ,
  void_approval_token_id  UUID,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, file_sha256),
  CHECK (file_format <> 'MASAV_128_IL' OR (encoding IN ('CP862_VISUAL','ASCII') AND masav_institution_code ~ '^[0-9]{8}$'
         AND masav_sender_code ~ '^[0-9]{5}$' AND masav_serial_no IS NOT NULL)),
  CHECK (batch_status = 'ACTIVE' OR (void_approval_token_id IS NOT NULL AND bank_ack_ref IS NULL)),
  FOREIGN KEY (tenant_id, payment_run_id) REFERENCES ledger.payment_runs(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_masav_run_active ON ledger.masav_batches (tenant_id, payment_run_id) WHERE batch_status = 'ACTIVE';
CREATE UNIQUE INDEX uq_masav_serial ON ledger.masav_batches (tenant_id, masav_institution_code, masav_value_date, masav_serial_no)
  WHERE file_format = 'MASAV_128_IL' AND batch_status = 'ACTIVE';

-- ============================================================================
-- ה. FX revaluation, tax advances, statutory payments, VAT filings, cash flow
-- ============================================================================

-- #27 fx_revaluation_runs (R3-ADJ-13)
CREATE TABLE ledger.fx_revaluation_runs (
  id                                 UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                          UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  fiscal_period_id                   UUID         NOT NULL,
  as_of_date                         DATE         NOT NULL,
  fx_rate_source                     TEXT         NOT NULL DEFAULT 'BOI_OFFICIAL' CHECK (fx_rate_source IN ('BOI_OFFICIAL','MANUAL_OVERRIDE')),
  status                             TEXT         NOT NULL DEFAULT 'PREVIEW'
                                     CHECK (status IN ('PREVIEW','POSTED','AUTO_REVERSED_NEXT_PERIOD','VOIDED_SAME_PERIOD')),
  total_unrealized_gain_loss_agorot  BIGINT       NOT NULL DEFAULT 0,
  reval_je_id                        UUID,
  auto_reverse_on_date               DATE,
  auto_reverse_je_id                 UUID,
  void_storno_je_id                  UUID,
  void_auto_reverse_storno_je_id     UUID,
  account_breakdown                  JSONB        NOT NULL,
  approval_token_id                  UUID,
  void_approval_token_id             UUID,
  posted_by                          UUID,
  posted_at                          TIMESTAMPTZ,
  revision                           BIGINT       NOT NULL DEFAULT 0,
  created_at                         TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (status NOT IN ('POSTED','AUTO_REVERSED_NEXT_PERIOD') OR (reval_je_id IS NOT NULL AND auto_reverse_on_date IS NOT NULL
         AND auto_reverse_je_id IS NOT NULL AND posted_by IS NOT NULL AND posted_at IS NOT NULL)),
  CHECK (status <> 'VOIDED_SAME_PERIOD' OR (void_storno_je_id IS NOT NULL AND void_auto_reverse_storno_je_id IS NOT NULL)),
  CONSTRAINT ck_fx_reval_manual_token CHECK (fx_rate_source <> 'MANUAL_OVERRIDE' OR approval_token_id IS NOT NULL),
  CHECK (auto_reverse_on_date IS NULL OR auto_reverse_on_date > as_of_date),
  FOREIGN KEY (tenant_id, fiscal_period_id) REFERENCES ledger.fiscal_periods(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_fx_reval_period ON ledger.fx_revaluation_runs (tenant_id, fiscal_period_id)
  WHERE status IN ('POSTED','AUTO_REVERSED_NEXT_PERIOD');

-- #28 tenant_tax_advance_rates (R3-ADJ-12)
CREATE TABLE ledger.tenant_tax_advance_rates (
  id                   UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  effective_from       DATE         NOT NULL,
  effective_to         DATE,
  advance_mode         TEXT         NOT NULL CHECK (advance_mode IN ('PERCENT_OF_TURNOVER','FIXED_AMOUNT')),
  rate_bps             INTEGER      CHECK (rate_bps IS NULL OR rate_bps BETWEEN 0 AND 10000),
  fixed_amount_agorot  BIGINT       CHECK (fixed_amount_agorot IS NULL OR fixed_amount_agorot >= 0),
  ita_notice_ref       VARCHAR(40)  NOT NULL,
  created_by           UUID         NOT NULL,
  created_at           TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  CHECK ((advance_mode = 'PERCENT_OF_TURNOVER' AND rate_bps IS NOT NULL AND fixed_amount_agorot IS NULL)
      OR (advance_mode = 'FIXED_AMOUNT' AND fixed_amount_agorot IS NOT NULL AND rate_bps IS NULL)),
  EXCLUDE USING gist (tenant_id WITH =, daterange(effective_from, effective_to, '[]') WITH &&)
);

-- #29 statutory_tax_payments (R3-ADJ-12, REG-13)
CREATE TABLE ledger.statutory_tax_payments (
  id                               UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                        UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  tax_kind                         TEXT         NOT NULL CHECK (tax_kind IN ('VAT_PERIODIC','INCOME_TAX_ADVANCE','WHT_102_SUPPLIER','WHT_102_PAYROLL','SOCIAL_SECURITY')),
  report_period_code               CHAR(6)      NOT NULL CHECK (report_period_code ~ '^[0-9]{4}(0[1-9]|1[0-2])$'),
  fiscal_period_id                 UUID         NOT NULL,
  due_day_rule                     SMALLINT     NOT NULL DEFAULT 15 CHECK (due_day_rule IN (15, 16, 19, 23)),
  due_date                         DATE         NOT NULL,
  calculated_turnover_base_agorot  BIGINT,
  rate_bps_applied                 INTEGER      CHECK (rate_bps_applied IS NULL OR rate_bps_applied BETWEEN 0 AND 10000),
  wht_receivable_offset_agorot     BIGINT       NOT NULL DEFAULT 0 CHECK (wht_receivable_offset_agorot >= 0),
  vat_fact_count                   INTEGER      CHECK (vat_fact_count IS NULL OR vat_fact_count >= 0),
  vat_rounding_diff_agorot         BIGINT       NOT NULL DEFAULT 0
                                   CHECK (ABS(vat_rounding_diff_agorot) <= GREATEST(50, 50 * COALESCE(vat_fact_count, 1))),
  amount_due_agorot                BIGINT       NOT NULL,
  accrual_je_id                    UUID,
  payment_je_id                    UUID,
  shaam_voucher_ref                VARCHAR(40),
  approval_token_id                UUID,
  status                           TEXT         NOT NULL DEFAULT 'CALCULATED'
                                   CHECK (status IN ('CALCULATED','ACCRUED','PAID_RECONCILED','CARRIED_FORWARD')),
  revision                         BIGINT       NOT NULL DEFAULT 0,
  created_by                       UUID         NOT NULL,
  created_at                       TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, tax_kind, report_period_code),
  CHECK (tax_kind <> 'INCOME_TAX_ADVANCE' OR amount_due_agorot >= 0),
  FOREIGN KEY (tenant_id, fiscal_period_id) REFERENCES ledger.fiscal_periods(tenant_id, id) ON DELETE RESTRICT
);

-- #15 bank_feed_tx_claims (R3-ADJ-11 unified ownership ledger; after all owner tables)
CREATE TABLE ledger.bank_feed_tx_claims (
  id                          UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  bank_feed_tx_id             UUID         NOT NULL,
  claim_kind                  TEXT         NOT NULL CHECK (claim_kind IN ('PAYMENT_RUN_SETTLEMENT','PAYMENT_ITEM_SETTLEMENT','PAYMENT_ITEM_RETURN',
                                           'CARD_CYCLE','ACQUIRER_BATCH','TREASURY_SRC','TREASURY_DST','STATUTORY_PAYMENT',
                                           'CHECK_MATURITY','CHECK_BOUNCE','BANK_FEE','MANUAL_GL')),
  payment_run_id              UUID,
  payment_run_item_id         UUID,
  card_billing_cycle_id       UUID,
  acquirer_batch_id           UUID,
  treasury_transfer_id        UUID,
  statutory_payment_id        UUID,
  check_id                    UUID,
  journal_entry_id            UUID,
  claimed_signed_minor        BIGINT       NOT NULL CHECK (claimed_signed_minor <> 0),
  claimed_signed_base_agorot  BIGINT       NOT NULL CHECK (claimed_signed_base_agorot <> 0
                                           AND SIGN(claimed_signed_base_agorot) = SIGN(claimed_signed_minor)),
  status                      TEXT         NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','RELEASED')),
  release_je_id               UUID,
  created_at                  TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CONSTRAINT ck_claim_single_owner CHECK (num_nonnulls(payment_run_id, payment_run_item_id, card_billing_cycle_id, acquirer_batch_id,
                                          treasury_transfer_id, statutory_payment_id, check_id, journal_entry_id) = 1),
  CONSTRAINT ck_claim_kind_owner CHECK (
       (claim_kind = 'PAYMENT_RUN_SETTLEMENT' AND payment_run_id IS NOT NULL)
    OR (claim_kind IN ('PAYMENT_ITEM_SETTLEMENT','PAYMENT_ITEM_RETURN') AND payment_run_item_id IS NOT NULL)
    OR (claim_kind = 'CARD_CYCLE' AND card_billing_cycle_id IS NOT NULL)
    OR (claim_kind = 'ACQUIRER_BATCH' AND acquirer_batch_id IS NOT NULL)
    OR (claim_kind IN ('TREASURY_SRC','TREASURY_DST') AND treasury_transfer_id IS NOT NULL)
    OR (claim_kind = 'STATUTORY_PAYMENT' AND statutory_payment_id IS NOT NULL)
    OR (claim_kind IN ('CHECK_MATURITY','CHECK_BOUNCE') AND check_id IS NOT NULL)
    OR (claim_kind IN ('BANK_FEE','MANUAL_GL') AND journal_entry_id IS NOT NULL)),
  CHECK (status = 'ACTIVE' OR release_je_id IS NOT NULL OR claim_kind = 'MANUAL_GL'),
  FOREIGN KEY (tenant_id, bank_feed_tx_id)       REFERENCES ledger.bank_feed_transactions(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, payment_run_id)        REFERENCES ledger.payment_runs(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, payment_run_item_id)   REFERENCES ledger.payment_run_items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, card_billing_cycle_id) REFERENCES ledger.card_billing_cycles(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, acquirer_batch_id)     REFERENCES ledger.acquirer_settlement_batches(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, treasury_transfer_id)  REFERENCES ledger.treasury_transfers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, statutory_payment_id)  REFERENCES ledger.statutory_tax_payments(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, check_id)              REFERENCES ledger.checks(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, journal_entry_id)      REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_claim_owner ON ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind,
  payment_run_id, payment_run_item_id, card_billing_cycle_id, acquirer_batch_id, treasury_transfer_id,
  statutory_payment_id, check_id, journal_entry_id) NULLS NOT DISTINCT WHERE status = 'ACTIVE';

-- #31 cashflow_forecast_items (R3-ADJ-14)
CREATE TABLE ledger.cashflow_forecast_items (
  id                          UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  category_id                 UUID         NOT NULL,
  bank_account_id             UUID,
  item_kind                   TEXT         NOT NULL CHECK (item_kind IN ('RECURRING_SERIES','ONE_OFF_COMMITMENT','LOAN_INSTALLMENT','TAX_OBLIGATION')),
  description                 VARCHAR(100) NOT NULL,
  expected_date               DATE         NOT NULL,
  currency_code               CHAR(3)      NOT NULL REFERENCES ledger.currencies(code),
  amount_minor                BIGINT       NOT NULL CHECK (amount_minor > 0),
  certainty                   TEXT         NOT NULL DEFAULT 'COMMITTED' CHECK (certainty IN ('COMMITTED','ESTIMATED')),
  recurrence_group_id         UUID,
  superseded_by_document_id   UUID,
  superseded_by_statutory_id  UUID,
  materialized_feed_tx_id     UUID,
  status                      TEXT         NOT NULL DEFAULT 'PLANNED' CHECK (status IN ('PLANNED','MATERIALIZED','SUPERSEDED','CANCELLED')),
  created_by                  UUID         NOT NULL,
  created_at                  TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK ((status = 'MATERIALIZED') = (materialized_feed_tx_id IS NOT NULL)),
  CHECK ((status = 'SUPERSEDED') = (num_nonnulls(superseded_by_document_id, superseded_by_statutory_id) = 1)),
  FOREIGN KEY (tenant_id, category_id)                REFERENCES ledger.cashflow_categories(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, bank_account_id)            REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, superseded_by_document_id)  REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, superseded_by_statutory_id) REFERENCES ledger.statutory_tax_payments(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, materialized_feed_tx_id)    REFERENCES ledger.bank_feed_transactions(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_cfi_mat_tx ON ledger.cashflow_forecast_items (tenant_id, materialized_feed_tx_id)
  WHERE materialized_feed_tx_id IS NOT NULL;

-- #32 vat_filings (PCN874 original + amendments)
CREATE TABLE ledger.vat_filings (
  id                           UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  report_period_code           CHAR(6)      NOT NULL CHECK (report_period_code ~ '^[0-9]{4}(0[1-9]|1[0-2])$'),
  filing_seq                   SMALLINT     NOT NULL DEFAULT 1 CHECK (filing_seq > 0),
  filing_kind                  TEXT         NOT NULL CHECK (filing_kind IN ('ORIGINAL','AMENDMENT')),
  fiscal_period_id             UUID         NOT NULL,
  statutory_export_id          UUID         NOT NULL,
  statutory_tax_payment_id     UUID,
  settlement_je_id             UUID,
  net_vat_payable_agorot       BIGINT       NOT NULL,
  carry_forward_credit_agorot  BIGINT       NOT NULL DEFAULT 0 CHECK (carry_forward_credit_agorot >= 0),
  portal_receipt_ref           VARCHAR(60),
  filed_at                     TIMESTAMPTZ,
  filed_by                     UUID,
  status                       TEXT         NOT NULL DEFAULT 'GENERATED' CHECK (status IN ('GENERATED','FILED','SUPERSEDED_BY_AMENDMENT')),
  created_at                   TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, report_period_code, filing_seq),
  CHECK ((filing_seq = 1 AND filing_kind = 'ORIGINAL') OR (filing_seq > 1 AND filing_kind = 'AMENDMENT')),
  CHECK (status <> 'FILED' OR (portal_receipt_ref IS NOT NULL AND filed_at IS NOT NULL AND filed_by IS NOT NULL)),
  FOREIGN KEY (tenant_id, fiscal_period_id)         REFERENCES ledger.fiscal_periods(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, statutory_export_id)      REFERENCES ledger.statutory_exports(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, statutory_tax_payment_id) REFERENCES ledger.statutory_tax_payments(tenant_id, id) ON DELETE RESTRICT
);

-- ============================================================================
-- ו. v1.3 WP-1: recon suggestions, customer Masav debits, What-If scenarios
-- ============================================================================

-- #33 recon_suggestions
CREATE TABLE ledger.recon_suggestions (
  id                       UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  feed_tx_id               UUID         NOT NULL,
  suggestion_kind          TEXT         NOT NULL CHECK (suggestion_kind IN ('MATCH_OPEN_GL','CREATE_BANK_FEE','MATCH_PAYMENT_RUN',
                                        'MATCH_CARD_CYCLE','MATCH_ACQUIRER_BATCH','MATCH_LOAN_LINE','INTERNAL_TRANSFER')),
  suggested_rule_id        UUID,
  suggested_target_id      UUID,
  suggested_gl_account_id  UUID,
  confidence_bps           SMALLINT     NOT NULL CHECK (confidence_bps BETWEEN 0 AND 10000),
  rationale_jsonb          JSONB        NOT NULL,
  status                   TEXT         NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','ACCEPTED','DISMISSED','SUPERSEDED')),
  decided_by               UUID,
  decided_at               TIMESTAMPTZ,
  created_at               TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (status = 'PENDING' OR (decided_by IS NOT NULL AND decided_at IS NOT NULL) OR status = 'SUPERSEDED'),
  FOREIGN KEY (tenant_id, feed_tx_id)              REFERENCES ledger.bank_feed_transactions(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, suggested_rule_id)       REFERENCES ledger.recon_rules(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, suggested_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_rsug_pending ON ledger.recon_suggestions (tenant_id, feed_tx_id) WHERE status = 'PENDING';

-- #34 customer_masav_mandates
CREATE TABLE ledger.customer_masav_mandates (
  id                       UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_id              UUID         NOT NULL,
  mandate_ref              VARCHAR(30)  NOT NULL,
  bank_code                VARCHAR(10)  NOT NULL,
  bank_branch              VARCHAR(10)  NOT NULL,
  bank_account             VARCHAR(15)  NOT NULL,
  account_holder_id        CHAR(9)      CHECK (account_holder_id IS NULL OR ledger.is_valid_il_id(account_holder_id)),
  max_single_debit_agorot  BIGINT       CHECK (max_single_debit_agorot IS NULL OR max_single_debit_agorot > 0),
  valid_from               DATE         NOT NULL,
  valid_to                 DATE,
  signed_evidence_uri      TEXT,
  status                   TEXT         NOT NULL DEFAULT 'PENDING_BANK' CHECK (status IN ('PENDING_BANK','ACTIVE','SUSPENDED','REVOKED')),
  approved_by              UUID,
  approved_at              TIMESTAMPTZ,
  revoked_at               TIMESTAMPTZ,
  created_by               UUID         NOT NULL,
  created_at               TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, mandate_ref),
  UNIQUE (tenant_id, id, customer_id),
  CHECK (valid_to IS NULL OR valid_to >= valid_from),
  -- §5.1 ext. 3 / torture #42: BOI check digit + bank directory
  CONSTRAINT ck_cmm_il_check_digit CHECK (bank_code ~ '^[0-9]{1,2}$' AND bank_branch ~ '^[0-9]{1,3}$'
    AND ledger.is_valid_il_bank_account(bank_code::smallint, bank_branch::smallint, bank_account)),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT
);

-- #35 masav_debit_runs
CREATE TABLE ledger.masav_debit_runs (
  id                       UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  run_no                   BIGINT       NOT NULL CHECK (run_no > 0),
  bank_account_id          UUID         NOT NULL,
  debit_value_date         DATE         NOT NULL,
  masav_institution_code   CHAR(8)      NOT NULL CHECK (masav_institution_code ~ '^[0-9]{8}$'),
  masav_sender_code        CHAR(5)      NOT NULL CHECK (masav_sender_code ~ '^[0-9]{5}$'),
  masav_serial_no          SMALLINT     NOT NULL CHECK (masav_serial_no BETWEEN 1 AND 999),
  total_debit_agorot       BIGINT       NOT NULL DEFAULT 0 CHECK (total_debit_agorot >= 0),
  item_count               INTEGER      NOT NULL DEFAULT 0 CHECK (item_count >= 0),
  file_sha256              BYTEA        CHECK (file_sha256 IS NULL OR octet_length(file_sha256) = 32),
  storage_uri              TEXT,
  status                   TEXT         NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','SUBMITTED','APPROVED','DISPATCHED','SETTLED','CANCELLED')),
  approved_payload_sha256  BYTEA        CHECK (approved_payload_sha256 IS NULL OR octet_length(approved_payload_sha256) = 32),
  approval_token_id        UUID,
  created_by               UUID         NOT NULL,
  approved_by              UUID,
  approved_at              TIMESTAMPTZ,
  dispatched_at            TIMESTAMPTZ,
  revision                 BIGINT       NOT NULL DEFAULT 0,
  created_at               TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, run_no),
  CHECK (status NOT IN ('APPROVED','DISPATCHED','SETTLED') OR (approved_by IS NOT NULL AND approved_at IS NOT NULL
         AND approval_token_id IS NOT NULL AND approved_payload_sha256 IS NOT NULL)),
  FOREIGN KEY (tenant_id, bank_account_id) REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_mdr_serial ON ledger.masav_debit_runs (tenant_id, masav_institution_code, debit_value_date, masav_serial_no)
  WHERE status NOT IN ('DRAFT','CANCELLED');

-- #36 masav_debit_run_items
CREATE TABLE ledger.masav_debit_run_items (
  id                        UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  masav_debit_run_id        UUID         NOT NULL,
  item_seq                  SMALLINT     NOT NULL CHECK (item_seq > 0),
  customer_id               UUID         NOT NULL,
  mandate_id                UUID         NOT NULL,
  debit_agorot              BIGINT       NOT NULL CHECK (debit_agorot > 0),
  snapshot_bank_code        VARCHAR(10)  NOT NULL,
  snapshot_bank_branch      VARCHAR(10)  NOT NULL,
  snapshot_bank_account     VARCHAR(15)  NOT NULL,
  payee_reference_20        VARCHAR(20),
  receipt_document_id       UUID,
  internal_recon_id         UUID,
  item_status               TEXT         NOT NULL DEFAULT 'INCLUDED' CHECK (item_status IN ('INCLUDED','DISPATCHED','SETTLED','BANK_REJECTED')),
  rejection_reason          VARCHAR(100),
  rejection_reversal_je_id  UUID,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, masav_debit_run_id, item_seq),
  FOREIGN KEY (tenant_id, masav_debit_run_id)       REFERENCES ledger.masav_debit_runs(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, mandate_id, customer_id)  REFERENCES ledger.customer_masav_mandates(tenant_id, id, customer_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, receipt_document_id)      REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, internal_recon_id)        REFERENCES ledger.reconciliations(tenant_id, id) ON DELETE RESTRICT
);

-- #37 cashflow_scenarios
CREATE TABLE ledger.cashflow_scenarios (
  id               UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id        UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  scenario_name    VARCHAR(60)  NOT NULL,
  description      VARCHAR(140),
  base_as_of_date  DATE         NOT NULL,
  is_baseline      BOOLEAN      NOT NULL DEFAULT false,
  created_by       UUID         NOT NULL,
  created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, scenario_name)
);

-- #38 cashflow_scenario_adjustments
CREATE TABLE ledger.cashflow_scenario_adjustments (
  id                       UUID          PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID          NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  scenario_id              UUID          NOT NULL,
  adjustment_kind          TEXT          NOT NULL CHECK (adjustment_kind IN ('SHIFT_DAYS','SCALE_PCT','ADD_HYPOTHETICAL_FLOW','EXCLUDE_ITEM')),
  target_forecast_item_id  UUID,
  target_document_id       UUID,
  category_id              UUID,
  currency_code            CHAR(3)       REFERENCES ledger.currencies(code),
  shift_days               SMALLINT,
  scale_bps                INTEGER       CHECK (scale_bps IS NULL OR scale_bps >= 0),
  amount_minor             BIGINT,
  expected_date            DATE,
  notes                    VARCHAR(100),
  UNIQUE (tenant_id, id),
  CHECK (adjustment_kind <> 'SHIFT_DAYS' OR (shift_days IS NOT NULL AND num_nonnulls(target_forecast_item_id, target_document_id) = 1)),
  CHECK (adjustment_kind <> 'SCALE_PCT' OR (scale_bps IS NOT NULL AND num_nonnulls(target_forecast_item_id, target_document_id) = 1)),
  CHECK (adjustment_kind <> 'EXCLUDE_ITEM' OR num_nonnulls(target_forecast_item_id, target_document_id) = 1),
  CHECK (adjustment_kind <> 'ADD_HYPOTHETICAL_FLOW' OR (category_id IS NOT NULL AND currency_code IS NOT NULL
         AND amount_minor IS NOT NULL AND amount_minor <> 0 AND expected_date IS NOT NULL)),
  FOREIGN KEY (tenant_id, scenario_id)             REFERENCES ledger.cashflow_scenarios(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, target_forecast_item_id) REFERENCES ledger.cashflow_forecast_items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, target_document_id)      REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, category_id)             REFERENCES ledger.cashflow_categories(tenant_id, id) ON DELETE RESTRICT
);

-- ============================================================================
-- §5.1 v1.4 REG-23: Masav returns, PISP, SHVA EMV terminals
-- ============================================================================

-- #39 masav_return_files
CREATE TABLE ledger.masav_return_files (
  id                      UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  return_kind             TEXT         NOT NULL CHECK (return_kind IN ('CREDIT_RETURN','DEBIT_RETURN')),
  file_sha256             BYTEA        NOT NULL CHECK (octet_length(file_sha256) = 32),
  storage_uri             TEXT         NOT NULL,
  masav_institution_code  CHAR(8)      NOT NULL CHECK (masav_institution_code ~ '^[0-9]{8}$'),
  return_date             DATE         NOT NULL,
  record_count            INTEGER      NOT NULL CHECK (record_count >= 0),
  status                  TEXT         NOT NULL DEFAULT 'RECEIVED' CHECK (status IN ('RECEIVED','PROCESSED','PARTIAL_UNMATCHED','FAILED')),
  imported_by             UUID         NOT NULL,
  processed_at            TIMESTAMPTZ,
  created_at              TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, file_sha256)
);

-- #40 masav_return_items
CREATE TABLE ledger.masav_return_items (
  id                       UUID                        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID                        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  return_file_id           UUID                        NOT NULL,
  line_no                  INTEGER                     NOT NULL CHECK (line_no > 0),
  masav_institution_code   CHAR(8)                     NOT NULL CHECK (masav_institution_code ~ '^[0-9]{8}$'),
  value_date               DATE                        NOT NULL,
  bank_code                SMALLINT                    NOT NULL,
  branch_no                SMALLINT                    NOT NULL,
  account_no_norm          VARCHAR(15)                 NOT NULL,
  payee_reference_20       VARCHAR(20),
  masav_seq                INTEGER,
  amount_agorot            BIGINT                      NOT NULL CHECK (amount_agorot > 0),
  masav_return_code        ledger.masav_return_code_t  NOT NULL,
  return_reason_he         VARCHAR(120)                NOT NULL,
  payment_run_item_id      UUID,
  masav_debit_run_item_id  UUID,
  match_status             TEXT                        NOT NULL DEFAULT 'UNMATCHED' CHECK (match_status IN ('MATCHED','UNMATCHED','REVERSED')),
  processed_at             TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, return_file_id, line_no),
  CHECK (num_nonnulls(payment_run_item_id, masav_debit_run_item_id) <= 1),
  CHECK (match_status = 'UNMATCHED' OR num_nonnulls(payment_run_item_id, masav_debit_run_item_id) = 1),
  FOREIGN KEY (tenant_id, return_file_id)          REFERENCES ledger.masav_return_files(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, payment_run_item_id)     REFERENCES ledger.payment_run_items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, masav_debit_run_item_id) REFERENCES ledger.masav_debit_run_items(tenant_id, id) ON DELETE RESTRICT
);

-- #41 open_banking_pisp_initiations (Berlin Group NextGenPSD2 PISP)
CREATE TABLE ledger.open_banking_pisp_initiations (
  id                        UUID          PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID          NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  connection_id             UUID          NOT NULL,
  payment_run_id            UUID          NOT NULL,
  consent_id                VARCHAR(120)  NOT NULL,
  x_request_id              UUID          NOT NULL,
  idempotency_key           VARCHAR(128)  NOT NULL,
  psu_ip_address            INET          NOT NULL,
  berlin_payment_id         VARCHAR(120)  NOT NULL,
  payment_product           VARCHAR(40)   NOT NULL DEFAULT 'domestic-il-credit-transfers',
  sca_approach              TEXT          NOT NULL CHECK (sca_approach IN ('REDIRECT','DECOUPLED')),
  sca_redirect_url          TEXT          CHECK (sca_redirect_url IS NULL OR sca_redirect_url ~ '^https://'),
  decoupled_psu_message_he  VARCHAR(200),
  lifecycle_status          TEXT          NOT NULL DEFAULT 'RECEIVED'
                            CHECK (lifecycle_status IN ('RECEIVED','SCA_REQUIRED','AUTHORIZED','EXECUTED','REJECTED','EXPIRED')),
  sca_status                TEXT          NOT NULL CHECK (sca_status IN ('RECEIVED','PSU_IDENTIFIED','PSU_AUTHENTICATED',
                                          'SCA_METHOD_SELECTED','STARTED','FINALISED','FAILED','EXEMPTED')),
  transaction_status        TEXT          NOT NULL CHECK (transaction_status IN ('RCVD','PDNG','PATC','ACCP','ACSC','ACSP','ACTC','ACWC','RJCT','CANC')),
  mtls_qwac_thumbprint      CHAR(64)      NOT NULL CHECK (mtls_qwac_thumbprint ~ '^[0-9a-fA-F]{64}$'),
  qseal_signature_ref       TEXT          NOT NULL,
  expires_at                TIMESTAMPTZ   NOT NULL,
  initiated_by              UUID          NOT NULL,
  initiated_at              TIMESTAMPTZ   NOT NULL DEFAULT now(),
  updated_at                TIMESTAMPTZ   NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, x_request_id),
  UNIQUE (tenant_id, idempotency_key),
  UNIQUE (tenant_id, connection_id, berlin_payment_id),
  CHECK (sca_approach <> 'REDIRECT' OR lifecycle_status <> 'SCA_REQUIRED' OR sca_redirect_url IS NOT NULL),
  CHECK (expires_at > initiated_at),
  FOREIGN KEY (tenant_id, connection_id)  REFERENCES ledger.open_banking_connections(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, payment_run_id) REFERENCES ledger.payment_runs(tenant_id, id) ON DELETE RESTRICT
);

-- #43 shva_emv_terminals (magnetic stripe permanently blocked)
CREATE TABLE ledger.shva_emv_terminals (
  id                 UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  card_acquirer_id   UUID         NOT NULL,
  terminal_no        VARCHAR(20)  NOT NULL,
  shva_merchant_no   VARCHAR(20)  NOT NULL,
  emv_cert_ref       VARCHAR(80)  NOT NULL,
  magstripe_blocked  BOOLEAN      NOT NULL DEFAULT true CHECK (magstripe_blocked = true),
  branch_id          UUID,
  is_active          BOOLEAN      NOT NULL DEFAULT true,
  created_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, terminal_no),
  FOREIGN KEY (tenant_id, card_acquirer_id) REFERENCES ledger.card_acquirers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, branch_id)        REFERENCES ledger.branches(tenant_id, id) ON DELETE RESTRICT
);

-- ============================================================================
-- FKs for the 0012 additive columns on Ring 1/2 tables
-- ============================================================================
ALTER TABLE ledger.documents
  ADD CONSTRAINT fk_docs_deposited_bank_account
    FOREIGN KEY (tenant_id, deposited_bank_account_id) REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_docs_cashbox
    FOREIGN KEY (tenant_id, cashbox_id) REFERENCES ledger.cashboxes(tenant_id, id) ON DELETE RESTRICT;
ALTER TABLE ledger.check_lifecycle_events
  ADD CONSTRAINT fk_cle_bank_account
    FOREIGN KEY (tenant_id, bank_account_id) REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT;
ALTER TABLE ledger.document_payments
  ADD CONSTRAINT fk_docpay_card_acquirer
    FOREIGN KEY (tenant_id, card_acquirer_id) REFERENCES ledger.card_acquirers(tenant_id, id) ON DELETE RESTRICT;
ALTER TABLE ledger.gl_posting_rules
  ADD COLUMN IF NOT EXISTS bank_account_id UUID,
  ADD COLUMN IF NOT EXISTS cashbox_id UUID,
  ADD COLUMN IF NOT EXISTS card_acquirer_id UUID;
ALTER TABLE ledger.gl_posting_rules
  ADD CONSTRAINT fk_gpr_bank_account  FOREIGN KEY (tenant_id, bank_account_id)  REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_gpr_cashbox       FOREIGN KEY (tenant_id, cashbox_id)       REFERENCES ledger.cashboxes(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_gpr_card_acquirer FOREIGN KEY (tenant_id, card_acquirer_id) REFERENCES ledger.card_acquirers(tenant_id, id) ON DELETE RESTRICT;
-- R3-ADJ-09: the treasury key columns join the posting-rule identity
DROP INDEX IF EXISTS ledger.uq_gl_posting_rules;
CREATE UNIQUE INDEX uq_gl_posting_rules ON ledger.gl_posting_rules
  (tenant_id, doc_type, counterparty_tax_class, item_family_code, line_role, bank_account_id, cashbox_id, card_acquirer_id, effective_from)
  NULLS NOT DISTINCT WHERE is_active = true;
ALTER TABLE ledger.gl_posting_rules
  DROP CONSTRAINT IF EXISTS gl_posting_rules_tenant_id_doc_type_counterparty_tax_class_excl;
ALTER TABLE ledger.gl_posting_rules
  ADD CONSTRAINT gl_posting_rules_no_overlap_excl EXCLUDE USING gist (
    tenant_id WITH =, doc_type WITH =, counterparty_tax_class WITH =,
    COALESCE(item_family_code, '__DEFAULT__'::varchar) WITH =, line_role WITH =,
    COALESCE(bank_account_id,  '00000000-0000-0000-0000-000000000000'::uuid) WITH =,
    COALESCE(cashbox_id,       '00000000-0000-0000-0000-000000000000'::uuid) WITH =,
    COALESCE(card_acquirer_id, '00000000-0000-0000-0000-000000000000'::uuid) WITH =,
    daterange(effective_from, effective_to, '[]') WITH &&) WHERE (is_active = true);
-- §5.1 ext. 3 / torture #42: BOI check digit on supplier bank details (directory existence: trigger in 0014)
ALTER TABLE ledger.suppliers
  ADD CONSTRAINT ck_suppliers_il_check_digit CHECK (bank_code IS NULL OR bank_code !~ '^[0-9]{1,2}$'
    OR (bank_branch ~ '^[0-9]{1,3}$' AND bank_account IS NOT NULL
        AND ledger.is_valid_il_bank_account(bank_code::smallint, bank_branch::smallint, bank_account)));
ALTER TABLE ledger.withholding_tax_ledger
  ADD CONSTRAINT fk_wht_payment_run_item
    FOREIGN KEY (tenant_id, source_payment_run_item_id, supplier_id)
    REFERENCES ledger.payment_run_items(tenant_id, id, supplier_id) ON DELETE RESTRICT;

-- ============================================================================
-- Generic composite FKs + replay-safe UNIQUE indexes for every Ring 3
-- *_je_id (-> journal_entries), *_token_id (-> approval_tokens) and actor
-- (-> users) column (spec §2 PG16 rules: UNIQUE ... WHERE <col> IS NOT NULL).
-- ============================================================================
DO $$
DECLARE
  v_rec RECORD;
  v_r3_tables CONSTANT TEXT[] := ARRAY[
    'bank_accounts','cashboxes','cashbox_counts','card_acquirers','corporate_cards',
    'open_banking_connections','open_banking_external_accounts','card_billing_cycles','bank_feed_batches',
    'recon_rules','cashflow_categories','bank_feed_transactions','acquirer_settlement_batches',
    'external_recon_bank_lines','treasury_transfers','check_maturity_postings','supplier_bank_change_requests',
    'payment_runs','payment_run_items','payment_run_item_allocations','masav_batches','fx_revaluation_runs',
    'tenant_tax_advance_rates','statutory_tax_payments','bank_feed_tx_claims','cashflow_forecast_items',
    'vat_filings','recon_suggestions','customer_masav_mandates','masav_debit_runs','masav_debit_run_items',
    'cashflow_scenarios','cashflow_scenario_adjustments','masav_return_files','masav_return_items',
    'open_banking_pisp_initiations','shva_emv_terminals'];
BEGIN
  FOR v_rec IN
    SELECT c.table_name, c.column_name
      FROM information_schema.columns c
     WHERE c.table_schema = 'ledger' AND c.table_name = ANY (v_r3_tables)
       AND (c.column_name LIKE '%\_je\_id' OR c.column_name LIKE '%token\_id')
     ORDER BY 1, 2
  LOOP
    IF v_rec.column_name LIKE '%\_je\_id' THEN
      EXECUTE format('ALTER TABLE ledger.%I ADD CONSTRAINT %I FOREIGN KEY (tenant_id, %I)
                        REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT',
                     v_rec.table_name, left('fk_' || v_rec.table_name || '_' || v_rec.column_name, 63), v_rec.column_name);
    ELSE
      EXECUTE format('ALTER TABLE ledger.%I ADD CONSTRAINT %I FOREIGN KEY (tenant_id, %I)
                        REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT',
                     v_rec.table_name, left('fk_' || v_rec.table_name || '_' || v_rec.column_name, 63), v_rec.column_name);
    END IF;
    -- Replay safety: every approval token authorises exactly one row (R3-ADJ-22 / torture #39).
    -- JE columns are UNIQUE only where one JE can never legitimately serve several rows; shared JEs
    -- (one maturity JE for a batch of checks, one bank debit settling two card cycles, one release JE
    -- for several claims, one settlement JE for several run items) get a plain lookup index.
    IF v_rec.column_name LIKE '%token\_id'
       OR (v_rec.table_name, v_rec.column_name) IN (
            ('payment_runs','disbursement_je_id'), ('payment_runs','settlement_je_id'),
            ('treasury_transfers','leg1_je_id'), ('treasury_transfers','leg1_reversal_je_id'), ('treasury_transfers','leg2_je_id'),
            ('fx_revaluation_runs','reval_je_id'), ('fx_revaluation_runs','auto_reverse_je_id'),
            ('fx_revaluation_runs','void_storno_je_id'), ('fx_revaluation_runs','void_auto_reverse_storno_je_id'),
            ('cashbox_counts','variance_je_id'), ('statutory_tax_payments','accrual_je_id'),
            ('payment_run_items','rejection_reversal_je_id'), ('masav_debit_run_items','rejection_reversal_je_id'))
    THEN
      EXECUTE format('CREATE UNIQUE INDEX %I ON ledger.%I (tenant_id, %I) WHERE %I IS NOT NULL',
                     left('uq_' || v_rec.table_name || '_' || v_rec.column_name, 63),
                     v_rec.table_name, v_rec.column_name, v_rec.column_name);
    ELSE
      EXECUTE format('CREATE INDEX %I ON ledger.%I (tenant_id, %I) WHERE %I IS NOT NULL',
                     left('ix_' || v_rec.table_name || '_' || v_rec.column_name, 63),
                     v_rec.table_name, v_rec.column_name, v_rec.column_name);
    END IF;
  END LOOP;

  FOR v_rec IN
    SELECT c.table_name, c.column_name
      FROM information_schema.columns c
     WHERE c.table_schema = 'ledger' AND c.table_name = ANY (v_r3_tables)
       AND c.column_name IN ('created_by','requested_by','approved_by','counted_by','verified_by','imported_by',
                             'decided_by','closed_by','posted_by','generated_by','initiated_by','overlap_decided_by',
                             'reverified_by','filed_by','holder_user_id')
     ORDER BY 1, 2
  LOOP
    EXECUTE format('ALTER TABLE ledger.%I ADD CONSTRAINT %I FOREIGN KEY (tenant_id, %I)
                      REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT',
                   v_rec.table_name, left('fk_' || v_rec.table_name || '_' || v_rec.column_name, 63), v_rec.column_name);
  END LOOP;
END
$$;

RESET ROLE;
