-- ============================================================================
-- il-erp-kernel | Ring 2: Documents, SHAAM v2, e-Sign, Checks, 856 & AP Inbox
-- Migration 0007: All 26 Multi-Tenant Tables (#4..#29) + Ring 1 Bridge FKs
-- Every table owned by `il_erp_owner`, UNIQUE (tenant_id, id), Composite FKs,
-- PG16 `UNIQUE NULLS NOT DISTINCT`, ZERO circular FKs!
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ============================================================================
-- PART B: 7 COUNTERPARTY, CONSENT, WHT CERT & GL POSTING MATRIX TABLES (#4..#10)
-- ============================================================================

-- #4 payment_terms
CREATE TABLE ledger.payment_terms (
  id          UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id   UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  term_code   VARCHAR(20) NOT NULL,
  term_name   TEXT        NOT NULL,
  basis       TEXT        NOT NULL CHECK (basis IN ('IMMEDIATE','NET_DAYS','EOM_PLUS_DAYS')),
  days_offset SMALLINT    NOT NULL DEFAULT 0 CHECK (days_offset BETWEEN 0 AND 365),
  is_active   BOOLEAN     NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, term_code)
);

-- #5 customers
CREATE TABLE ledger.customers (
  id                      UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_no             VARCHAR(20) NOT NULL,
  gl_account_id           UUID        NOT NULL,
  billing_customer_id     UUID,
  customer_kind           TEXT        NOT NULL CHECK (customer_kind IN (
    'B2B_DEALER','B2C_PRIVATE','TOURIST','EILAT_EXEMPT','FOREIGN_EXPORT','PA_CUSTOMER','GOVERNMENT'
  )),
  is_walkin_b2c_pool      BOOLEAN     NOT NULL DEFAULT false,
  tax_classification      TEXT        NOT NULL CHECK (tax_classification IN (
    'IL_STANDARD','IL_EILAT_0','EXPORT_0','PA_I'
  )),
  legal_name              VARCHAR(50) NOT NULL,
  vat_id                  CHAR(9)     CHECK (vat_id IS NULL OR ledger.is_valid_il_id(vat_id)),
  passport_no_for_tourist VARCHAR(30),
  payment_term_id         UUID,
  credit_limit_agorot     BIGINT      CHECK (credit_limit_agorot IS NULL OR credit_limit_agorot >= 0),
  credit_hold             BOOLEAN     NOT NULL DEFAULT false,
  phone                   VARCHAR(15),
  email                   TEXT,
  is_active               BOOLEAN     NOT NULL DEFAULT true,
  CHECK (billing_customer_id IS NULL OR billing_customer_id <> id),
  CHECK (customer_kind <> 'B2B_DEALER' OR vat_id IS NOT NULL),
  CHECK (NOT is_walkin_b2c_pool OR customer_kind = 'B2C_PRIVATE'),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, customer_no),
  UNIQUE (tenant_id, gl_account_id),
  FOREIGN KEY (tenant_id, gl_account_id)       REFERENCES ledger.gl_accounts(tenant_id, id)   ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, billing_customer_id) REFERENCES ledger.customers(tenant_id, id)     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, payment_term_id)     REFERENCES ledger.payment_terms(tenant_id, id) ON DELETE RESTRICT
);

-- #6 customer_addresses
CREATE TABLE ledger.customer_addresses (
  id           UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id    UUID        NOT NULL,
  customer_id  UUID        NOT NULL,
  address_kind TEXT        NOT NULL CHECK (address_kind IN ('BILLING','SHIPPING')),
  dest_code    VARCHAR(20),
  gln_code     VARCHAR(20),
  street       VARCHAR(50),
  house_no     VARCHAR(10),
  city         VARCHAR(30),
  zip          VARCHAR(8),
  country      VARCHAR(30),
  country_code CHAR(2)     NOT NULL DEFAULT 'IL',
  is_default   BOOLEAN     NOT NULL DEFAULT false,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, customer_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_cust_addr_dest
  ON ledger.customer_addresses (tenant_id, customer_id, dest_code)
  WHERE dest_code IS NOT NULL;

CREATE UNIQUE INDEX uq_cust_addr_gln
  ON ledger.customer_addresses (tenant_id, customer_id, gln_code)
  WHERE gln_code IS NOT NULL;

-- #7 customer_esign_consents (Pure Append-Only — s.18b(c))
CREATE TABLE ledger.customer_esign_consents (
  id              UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id       UUID        NOT NULL,
  customer_id     UUID        NOT NULL,
  event_kind      TEXT        NOT NULL CHECK (event_kind IN ('GRANTED','REVOKED')),
  consent_method  TEXT        NOT NULL CHECK (consent_method IN (
    'EMAIL_OPT_IN','PORTAL_CLICK','SIGNED_CONTRACT','WRITTEN','REVOCATION_REQUEST'
  )),
  consented_email TEXT        NOT NULL,
  evidence_ref    TEXT        NOT NULL,
  effective_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  recorded_by     UUID        NOT NULL,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, customer_id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, recorded_by) REFERENCES ledger.users(tenant_id, id)     ON DELETE RESTRICT
);

CREATE INDEX idx_esign_consents_cust_eff
  ON ledger.customer_esign_consents (tenant_id, customer_id, effective_at DESC, id DESC);

-- #8 suppliers
CREATE TABLE ledger.suppliers (
  id                         UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  supplier_no                VARCHAR(20) NOT NULL,
  form856_supplier_num       VARCHAR(14) NOT NULL CHECK (form856_supplier_num ~ '^[0-9]{1,14}$'),
  gl_account_id              UUID        NOT NULL,
  supplier_kind              TEXT        NOT NULL CHECK (supplier_kind IN ('LOCAL','FOREIGN','CUSTOMS_BROKER','AUTHORITY','PA')),
  tax_classification         TEXT        NOT NULL CHECK (tax_classification IN (
    'IL_STANDARD','IL_EILAT_0','FOREIGN_IMPORT','PA_P','AUTHORITY_EXEMPT'
  )),
  residency_code_856         CHAR(1)     NOT NULL DEFAULT '0' CHECK (residency_code_856 IN ('0','2','3','5')),
  entity_type_856            CHAR(1)     NOT NULL CHECK (entity_type_856 IN ('0','1','2','3')),
  legal_name                 VARCHAR(50) NOT NULL,
  latin_name_856             VARCHAR(22) CHECK (latin_name_856 IS NULL OR latin_name_856 ~ '^[A-Z ]{1,22}$'),
  vat_id                     CHAR(9)     CHECK (vat_id IS NULL OR ledger.is_valid_il_id(vat_id)),
  income_tax_file_no         CHAR(9)     CHECK (income_tax_file_no IS NULL OR income_tax_file_no ~ '^[0-9]{9}$'),
  foreign_tax_id             VARCHAR(30),
  occupation_856             VARCHAR(14),
  default_deduction_type_856 CHAR(2)     NOT NULL DEFAULT '06',
  default_system1000_section SMALLINT    NOT NULL DEFAULT 1 CHECK (default_system1000_section BETWEEN 1 AND 6),
  assessing_office_name_code VARCHAR(12),
  street                     VARCHAR(50),
  house_no                   VARCHAR(10),
  city                       VARCHAR(30),
  zip                        VARCHAR(8),
  country                    VARCHAR(30),
  country_code               CHAR(2)     NOT NULL DEFAULT 'IL',
  payment_term_id            UUID,
  bank_code                  VARCHAR(10),
  bank_branch                VARCHAR(10),
  bank_account               VARCHAR(15),
  iban                       VARCHAR(34),
  bic_swift                  VARCHAR(11),
  is_active                  BOOLEAN     NOT NULL DEFAULT true,
  CHECK (supplier_kind NOT IN ('LOCAL','CUSTOMS_BROKER') OR vat_id IS NOT NULL),
  CHECK (residency_code_856 NOT IN ('3','5') OR latin_name_856 IS NOT NULL),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, supplier_no),
  UNIQUE (tenant_id, gl_account_id),
  UNIQUE (tenant_id, form856_supplier_num),
  FOREIGN KEY (tenant_id, gl_account_id)   REFERENCES ledger.gl_accounts(tenant_id, id)   ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, payment_term_id) REFERENCES ledger.payment_terms(tenant_id, id) ON DELETE RESTRICT
);

-- #9 supplier_withholding_certs (System 1000 — 6 separate sections + separate bookkeeping dates)
CREATE TABLE ledger.supplier_withholding_certs (
  id                         UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID        NOT NULL,
  supplier_id                UUID        NOT NULL,
  system1000_section_no      SMALLINT    NOT NULL CHECK (system1000_section_no BETWEEN 1 AND 6),
  cert_status                TEXT        NOT NULL CHECK (cert_status IN ('EXEMPT_99','REDUCED_RATE','NO_CERT_00','EXPIRED')),
  withholding_rate_pct       SMALLINT    NOT NULL CHECK (withholding_rate_pct BETWEEN 0 AND 100),
  wht_valid_from             DATE        NOT NULL,
  wht_valid_to               DATE        NOT NULL,
  wht_issued_at              DATE,
  has_valid_bookkeeping_cert BOOLEAN     NOT NULL,
  bookkeeping_valid_from     DATE,
  bookkeeping_valid_to       DATE,
  bookkeeping_issued_at      DATE,
  assessing_office_name_code VARCHAR(12),
  system1000_file_sha256     BYTEA       CHECK (system1000_file_sha256 IS NULL OR octet_length(system1000_file_sha256) = 32),
  verified_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (wht_valid_to >= wht_valid_from),
  CHECK (bookkeeping_valid_to IS NULL OR bookkeeping_valid_from IS NULL OR bookkeeping_valid_to >= bookkeeping_valid_from),
  CHECK (
    (cert_status = 'EXEMPT_99' AND withholding_rate_pct = 0) OR
    (cert_status = 'REDUCED_RATE' AND withholding_rate_pct BETWEEN 1 AND 98) OR
    (cert_status IN ('NO_CERT_00','EXPIRED') AND (
      (has_valid_bookkeeping_cert = true  AND withholding_rate_pct >= 20) OR
      (has_valid_bookkeeping_cert = false AND withholding_rate_pct >= 25)
    ))
  ),
  UNIQUE (tenant_id, id),
  EXCLUDE USING gist (
    tenant_id WITH =,
    supplier_id WITH =,
    system1000_section_no WITH =,
    daterange(wht_valid_from, wht_valid_to, '[]') WITH &&
  ),
  FOREIGN KEY (tenant_id, supplier_id) REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT
);

-- #10 gl_posting_rules (Dated Fail-Closed GL Routing Matrix)
CREATE TABLE ledger.gl_posting_rules (
  id                     UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  doc_type               CHAR(3)     NOT NULL,
  counterparty_tax_class TEXT        NOT NULL CHECK (counterparty_tax_class IN (
    'IL_STANDARD','IL_EILAT_0','EXPORT_0','PA_I','FOREIGN_IMPORT','PA_P','AUTHORITY_EXEMPT','INTERNAL'
  )),
  item_family_code       VARCHAR(32),
  line_role              TEXT        NOT NULL CHECK (line_role IN (
    'REVENUE','SALES_DISCOUNT','PURCHASE_DISCOUNT','ROUNDING','EXPENSE','PURCHASE',
    'COGS','INVENTORY','GRNI_CLEARING','AR','AP','CASH','CHECK_BOX','BANK_CUSTODY',
    'CARD_CLEARING','BANK','WITHHOLDING_PAYABLE','WITHHOLDING_RECEIVABLE'
  )),
  target_gl_account_id   UUID        NOT NULL,
  default_vat_rule_id    UUID,
  effective_from         DATE        NOT NULL,
  effective_to           DATE,
  is_active              BOOLEAN     NOT NULL DEFAULT true,
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  UNIQUE (tenant_id, id),
  EXCLUDE USING gist (
    tenant_id WITH =,
    doc_type WITH =,
    counterparty_tax_class WITH =,
    COALESCE(item_family_code, '__DEFAULT__') WITH =,
    line_role WITH =,
    daterange(effective_from, effective_to, '[]') WITH &&
  ) WHERE (is_active = true),
  FOREIGN KEY (tenant_id, target_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, default_vat_rule_id)  REFERENCES ledger.vat_rules(tenant_id, id)   ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_gl_posting_rules
  ON ledger.gl_posting_rules (tenant_id, doc_type, counterparty_tax_class, item_family_code, line_role, effective_from)
  NULLS NOT DISTINCT
  WHERE is_active = true;


-- ============================================================================
-- PART C: 7 DOCUMENT ENGINE, NUMBERING, N:M LINKS, PAYMENTS & CHECKS (#11..#17)
-- ============================================================================

-- #11 document_series (Gap-Free Numbering per Series — SELECT ... FOR UPDATE)
CREATE TABLE ledger.document_series (
  id             UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  doc_type       CHAR(3)     NOT NULL,
  series_code    VARCHAR(10) NOT NULL,
  series_purpose TEXT        NOT NULL DEFAULT 'STANDARD' CHECK (series_purpose IN (
    'STANDARD','NON_SALE_DELIVERY','B2C_POS','CONSOLIDATED','MANUAL_BOOK_MIRROR'
  )),
  fiscal_year_id UUID,
  branch_id      UUID,
  prefix         VARCHAR(5)  NOT NULL DEFAULT '' CHECK (prefix ~ '^[A-Za-z0-9]{0,5}$'),
  padding_width  SMALLINT    NOT NULL DEFAULT 6 CHECK (padding_width BETWEEN 4 AND 12),
  last_number    BIGINT      NOT NULL DEFAULT 0 CHECK (last_number >= 0),
  is_default     BOOLEAN     NOT NULL DEFAULT false,
  is_active      BOOLEAN     NOT NULL DEFAULT true,
  CHECK (fiscal_year_id IS NULL OR length(prefix) >= 2),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, doc_type),
  FOREIGN KEY (tenant_id, fiscal_year_id) REFERENCES ledger.fiscal_years(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, branch_id)      REFERENCES ledger.branches(tenant_id, id)     ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_doc_series_code
  ON ledger.document_series (tenant_id, series_code, fiscal_year_id)
  NULLS NOT DISTINCT;

CREATE UNIQUE INDEX uq_doc_series_default
  ON ledger.document_series (tenant_id, doc_type, series_purpose, fiscal_year_id, branch_id)
  NULLS NOT DISTINCT
  WHERE is_default = true AND is_active = true;

-- #12 documents (Unified C100 — ALL 28 Appendix 1 types + 332 Proforma)
CREATE TABLE ledger.documents (
  id                              UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  doc_type                        CHAR(3)     NOT NULL CHECK (doc_type IN (
    '100','200','205','210','300','305','310','320','330','332','340','345',
    '400','405','410','420','500','600','610','700','710',
    '800','810','820','830','840','900','910'
  )),
  series_id                       UUID,
  branch_id                       UUID,
  status                          TEXT        NOT NULL DEFAULT 'DRAFT' CHECK (status IN (
    'DRAFT','PENDING_SHAAM','FINALIZED','CANCELLED_BEFORE_ISSUE','VOIDED_ORDER'
  )),
  doc_no                          VARCHAR(20),
  doc_no_numeric                  BIGINT,
  supplier_doc_no                 VARCHAR(20),
  supplier_doc_no_norm            TEXT GENERATED ALWAYS AS (
    LTRIM(UPPER(REGEXP_REPLACE(COALESCE(supplier_doc_no, ''), '[^A-Za-z0-9]', '', 'g')), '0')
  ) STORED,
  supplier_doc_year               SMALLINT GENERATED ALWAYS AS (
    EXTRACT(YEAR FROM doc_date)::smallint
  ) STORED,
  supplier_allocation_number_full VARCHAR(30),
  manual_book_id                  VARCHAR(20),
  manual_book_serial              VARCHAR(20),
  customer_id                     UUID,
  supplier_id                     UUID,
  shipping_address_id             UUID,
  payment_term_id                 UUID,
  incoterms                       VARCHAR(10),
  -- Counterparty & shipping destination snapshot (frozen at finalization for C100)
  snapshot_name                   VARCHAR(50),
  snapshot_vat_id                 CHAR(9),
  snapshot_account_key            VARCHAR(15),
  snapshot_dest_code              VARCHAR(20),
  snapshot_gln_code               VARCHAR(20),
  snapshot_street                 VARCHAR(50),
  snapshot_house_no               VARCHAR(10),
  snapshot_city                   VARCHAR(30),
  snapshot_zip                    VARCHAR(8),
  snapshot_country                VARCHAR(30),
  snapshot_country_code           CHAR(2),
  snapshot_phone                  VARCHAR(15),
  snapshot_email                  TEXT,
  -- Dates & fiscal bridge to Ring 1
  doc_date                        DATE        NOT NULL,
  posting_date                    DATE        NOT NULL,
  value_date                      DATE        NOT NULL,
  due_date                        DATE,
  received_date                   DATE,
  vat_period_id                   UUID,
  tax_point_date                  DATE,
  issue_timestamp                 TIMESTAMPTZ,
  dispatch_timestamp              TIMESTAMPTZ,
  delivery_paper_printed_at       TIMESTAMPTZ,
  delivery_exemption_ref_snapshot TEXT,
  pending_deadline_at             TIMESTAMPTZ,
  -- Currency & monetary totals (BIGINT agorot / minor ONLY!)
  currency_code                   CHAR(3)     NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  fx_rate_micros                  BIGINT      CHECK (fx_rate_micros IS NULL OR fx_rate_micros > 0),
  fx_rate_unit                    INTEGER     NOT NULL DEFAULT 1 CHECK (fx_rate_unit IN (1,100,1000)),
  fx_total_minor                  BIGINT,
  amount_before_discount_agorot   BIGINT      NOT NULL DEFAULT 0,
  doc_discount_agorot             BIGINT      NOT NULL DEFAULT 0 CHECK (doc_discount_agorot >= 0),
  rounding_adjustment_agorot      BIGINT      NOT NULL DEFAULT 0,
  amount_after_discount_agorot    BIGINT      NOT NULL DEFAULT 0,
  vat_amount_agorot               BIGINT      NOT NULL DEFAULT 0,
  total_inc_vat_agorot            BIGINT      NOT NULL DEFAULT 0,
  withholding_tax_agorot          BIGINT      NOT NULL DEFAULT 0 CHECK (withholding_tax_agorot >= 0),
  customs_declaration_no          VARCHAR(14),
  is_cancelled_1228               BOOLEAN     NOT NULL DEFAULT false,
  is_reverse_charge               BOOLEAN     NOT NULL DEFAULT false,
  reverse_charge_consent_ref      TEXT,
  force_shaam_allocation          BOOLEAN     NOT NULL DEFAULT false,
  mandatory_print_legend_code     TEXT        CHECK (mandatory_print_legend_code IS NULL OR mandatory_print_legend_code IN (
    'CONTINUE_NO_INPUT_VAT','REVERSE_CHARGE','PROFORMA_332','OUTAGE_40B'
  )),
  legacy_recon_field              VARCHAR(10),
  import_batch_id                 UUID,
  legacy_doc_no                   VARCHAR(20),
  notes                           VARCHAR(100),
  source_system                   TEXT,
  external_ref                    VARCHAR(64),
  created_by                      UUID        NOT NULL,
  created_via_api_key_id          UUID,
  finalized_by                    UUID,
  finalized_via_api_key_id        UUID,
  approval_token_id               UUID,
  credit_override_token_id        UUID,
  created_at                      TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- Core statutory mathematical & state invariants (R2-ADJ-01, R2-ADJ-14, R2-ADJ-18)
  CHECK (amount_before_discount_agorot - doc_discount_agorot = amount_after_discount_agorot),
  CHECK (amount_after_discount_agorot + vat_amount_agorot = total_inc_vat_agorot),
  CHECK (is_cancelled_1228 = (status = 'CANCELLED_BEFORE_ISSUE')),
  CHECK (
    (status = 'DRAFT' AND doc_no IS NULL AND issue_timestamp IS NULL) OR
    (status IN ('PENDING_SHAAM','FINALIZED','CANCELLED_BEFORE_ISSUE') AND doc_no IS NOT NULL AND issue_timestamp IS NOT NULL) OR
    (status = 'VOIDED_ORDER' AND doc_type IN ('100','500') AND doc_no IS NOT NULL AND issue_timestamp IS NOT NULL)
  ),
  CHECK (doc_type NOT IN ('200','205') OR status = 'DRAFT' OR dispatch_timestamp IS NOT NULL),
  CHECK (doc_type NOT IN ('700','710') OR import_batch_id IS NOT NULL OR (supplier_id IS NOT NULL AND supplier_doc_no IS NOT NULL)),
  CHECK (doc_type <> '320' OR withholding_tax_agorot = 0),
  CHECK (
    doc_type NOT BETWEEN '100' AND '710' OR status = 'DRAFT' OR
    (snapshot_name IS NOT NULL AND snapshot_account_key IS NOT NULL AND finalized_by IS NOT NULL)
  ),
  CHECK (currency_code = 'ILS' OR (fx_rate_micros IS NOT NULL AND fx_total_minor IS NOT NULL)),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, customer_id),
  FOREIGN KEY (tenant_id, series_id, doc_type)            REFERENCES ledger.document_series(tenant_id, id, doc_type)    ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, branch_id)                      REFERENCES ledger.branches(tenant_id, id)                     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customer_id)                    REFERENCES ledger.customers(tenant_id, id)                    ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_id)                    REFERENCES ledger.suppliers(tenant_id, id)                    ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customer_id, shipping_address_id) REFERENCES ledger.customer_addresses(tenant_id, customer_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, payment_term_id)                REFERENCES ledger.payment_terms(tenant_id, id)                ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, vat_period_id)                  REFERENCES ledger.fiscal_periods(tenant_id, id)               ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_batch_id)                REFERENCES ledger.import_batches(tenant_id, id)               ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)                     REFERENCES ledger.users(tenant_id, id)                        ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_via_api_key_id)         REFERENCES ledger.api_keys(tenant_id, id)                     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, finalized_by)                   REFERENCES ledger.users(tenant_id, id)                        ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, finalized_via_api_key_id)       REFERENCES ledger.api_keys(tenant_id, id)                     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id)              REFERENCES ledger.approval_tokens(tenant_id, id)              ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, credit_override_token_id)       REFERENCES ledger.approval_tokens(tenant_id, id)              ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_docs_no
  ON ledger.documents (tenant_id, doc_type, doc_no)
  WHERE doc_no IS NOT NULL;

CREATE UNIQUE INDEX uq_docs_supplier_norm
  ON ledger.documents (tenant_id, supplier_id, doc_type, supplier_doc_no_norm, supplier_doc_year)
  WHERE doc_type IN ('700','710') AND status = 'FINALIZED' AND supplier_id IS NOT NULL AND supplier_doc_no IS NOT NULL;

CREATE UNIQUE INDEX uq_docs_supplier_alloc
  ON ledger.documents (tenant_id, supplier_id, supplier_allocation_number_full)
  WHERE doc_type = '700' AND status = 'FINALIZED' AND supplier_allocation_number_full IS NOT NULL;

CREATE UNIQUE INDEX uq_docs_ext_ref
  ON ledger.documents (tenant_id, doc_type, source_system, external_ref)
  WHERE external_ref IS NOT NULL AND status <> 'CANCELLED_BEFORE_ISSUE';

CREATE INDEX idx_docs_tenant_date_status
  ON ledger.documents (tenant_id, doc_date, status);

CREATE INDEX idx_docs_tenant_customer
  ON ledger.documents (tenant_id, customer_id, status) WHERE customer_id IS NOT NULL;

CREATE INDEX idx_docs_tenant_vat_period_pending
  ON ledger.documents (tenant_id, vat_period_id) WHERE status = 'PENDING_SHAAM';

-- #13 document_lines (D110)
CREATE TABLE ledger.document_lines (
  id                             UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                      UUID        NOT NULL,
  document_id                    UUID        NOT NULL,
  line_no                        INTEGER     NOT NULL CHECK (line_no BETWEEN 1 AND 9999),
  transaction_type               CHAR(1)     NOT NULL DEFAULT '2' CHECK (transaction_type IN ('1','2','3')),
  item_id                        UUID,
  sku_snapshot                   VARCHAR(20),
  item_family_code               VARCHAR(32),
  description                    VARCHAR(30) NOT NULL,
  extended_description           VARCHAR(120),
  manufacturer_name              VARCHAR(50),
  serial_number                  VARCHAR(30),
  shaam_category_code            CHAR(6),
  trans_uom_desc                 VARCHAR(20) NOT NULL DEFAULT 'יחידה',
  uom_conversion_id              UUID,
  uom_factor_micros              BIGINT      NOT NULL DEFAULT 1000000 CHECK (uom_factor_micros > 0),
  quantity_scaled4               BIGINT      NOT NULL,
  base_qty_scaled4               BIGINT GENERATED ALWAYS AS (
    ROUND(quantity_scaled4::numeric * uom_factor_micros / 1000000)::bigint
  ) STORED,
  unit_price_ex_vat_micros       BIGINT      NOT NULL,
  line_discount_agorot           BIGINT      NOT NULL DEFAULT 0 CHECK (line_discount_agorot >= 0),
  line_total_ex_vat_agorot       BIGINT      NOT NULL,
  unit_price_fx_micros           BIGINT,
  line_discount_fx_minor         BIGINT      NOT NULL DEFAULT 0 CHECK (line_discount_fx_minor >= 0),
  line_total_fx_minor            BIGINT,
  line_doc_discount_alloc_agorot BIGINT      NOT NULL DEFAULT 0,
  vat_rule_id                    UUID        NOT NULL,
  vat_rate_bps_snapshot          INTEGER     NOT NULL CHECK (vat_rate_bps_snapshot BETWEEN 0 AND 9999),
  line_vat_agorot                BIGINT      NOT NULL,
  input_category_override        TEXT        CHECK (input_category_override IS NULL OR input_category_override IN ('OTHER','EQUIPMENT')),
  gl_account_override_id         UUID,
  gl_account_override_token_id   UUID,
  import_case_id                 UUID,
  lot_id                         UUID,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, document_id, line_no),
  UNIQUE (tenant_id, document_id, id),
  FOREIGN KEY (tenant_id, document_id)                  REFERENCES ledger.documents(tenant_id, id)       ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, vat_rule_id)                  REFERENCES ledger.vat_rules(tenant_id, id)       ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, gl_account_override_id)       REFERENCES ledger.gl_accounts(tenant_id, id)     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, gl_account_override_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_dl_tenant_doc ON ledger.document_lines (tenant_id, document_id);

-- #14 document_line_links (N:M Document Chaining with Separated Doc & Line FKs — R2-ADJ-14)
CREATE TABLE ledger.document_line_links (
  id                         UUID   PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID   NOT NULL,
  source_doc_id              UUID   NOT NULL,
  source_line_id             UUID,
  target_doc_id              UUID   NOT NULL,
  target_line_id             UUID,
  link_kind                  TEXT   NOT NULL CHECK (link_kind IN (
    'FULFILLMENT','CONSOLIDATION','CREDIT_AGAINST','RETURN_AGAINST',
    'PROFORMA_CONVERT','REVERSE_CHARGE_REISSUE','RESERVATION_FULFILLMENT',
    'PAYMENT_AGAINST','CORRECTION'
  )),
  is_primary_base_doc        BOOLEAN NOT NULL DEFAULT false,
  linked_qty_scaled4         BIGINT,
  linked_amount_agorot       BIGINT,
  override_approval_token_id UUID,
  CHECK (source_doc_id <> target_doc_id),
  CHECK (linked_qty_scaled4 IS NOT NULL OR linked_amount_agorot IS NOT NULL),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, source_doc_id)                 REFERENCES ledger.documents(tenant_id, id)                  ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, target_doc_id)                 REFERENCES ledger.documents(tenant_id, id)                  ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_doc_id, source_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, target_doc_id, target_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, override_approval_token_id)    REFERENCES ledger.approval_tokens(tenant_id, id)            ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_dll_primary_base
  ON ledger.document_line_links (tenant_id, target_line_id)
  WHERE target_line_id IS NOT NULL AND is_primary_base_doc = true;

CREATE UNIQUE INDEX uq_dll_tuple
  ON ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id, link_kind)
  NULLS NOT DISTINCT;

CREATE INDEX idx_dll_tenant_source ON ledger.document_line_links (tenant_id, source_doc_id, source_line_id);
CREATE INDEX idx_dll_tenant_target ON ledger.document_line_links (tenant_id, target_doc_id, target_line_id);

-- #16 checks (Created before document_payments so document_payments.check_id references checks cleanly!)
CREATE TABLE ledger.checks (
  id                     UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  direction              TEXT        NOT NULL CHECK (direction IN ('INCOMING','OUTGOING')),
  is_foreign             BOOLEAN     NOT NULL DEFAULT false,
  bank_code              INTEGER     CHECK (bank_code IS NULL OR bank_code > 0),
  bank_branch            INTEGER     CHECK (bank_branch IS NULL OR bank_branch >= 0),
  bank_account_norm      VARCHAR(15) CHECK (bank_account_norm IS NULL OR bank_account_norm ~ '^[0-9]{1,15}$'),
  check_no_norm          VARCHAR(10) NOT NULL CHECK (check_no_norm ~ '^[0-9]{1,10}$'),
  issuer_name            VARCHAR(50) NOT NULL,
  drawer_is_counterparty BOOLEAN     NOT NULL DEFAULT true,
  payee_name_specified   BOOLEAN     NOT NULL DEFAULT true CHECK (payee_name_specified = true),
  is_non_negotiable      BOOLEAN     NOT NULL,
  endorsement_count      SMALLINT    NOT NULL DEFAULT 0 CHECK (endorsement_count >= 0),
  endorser_name          VARCHAR(50),
  endorser_id            CHAR(9),
  currency_code          CHAR(3)     NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  amount_minor           BIGINT      NOT NULL CHECK (amount_minor > 0),
  base_agorot            BIGINT      NOT NULL CHECK (base_agorot > 0),
  due_date               DATE        NOT NULL,
  status                 TEXT        NOT NULL DEFAULT 'IN_DRAWER' CHECK (status IN (
    'IN_DRAWER','ISSUED','DEPOSITED_CUSTODY','CLEARED','BOUNCED','REPLACED','CANCELLED'
  )),
  customer_id            UUID,
  supplier_id            UUID,
  replaced_by_check_id   UUID,
  cleared_at             DATE,
  CHECK (
    (direction = 'INCOMING' AND customer_id IS NOT NULL AND supplier_id IS NULL) OR
    (direction = 'OUTGOING' AND supplier_id IS NOT NULL AND customer_id IS NULL)
  ),
  CHECK (replaced_by_check_id IS NULL OR replaced_by_check_id <> id),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id)          REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_id)          REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, replaced_by_check_id) REFERENCES ledger.checks(tenant_id, id)    ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_checks_active_id
  ON ledger.checks (tenant_id, direction, bank_code, bank_branch, LTRIM(bank_account_norm, '0'), LTRIM(check_no_norm, '0'))
  WHERE status <> 'CANCELLED' AND is_foreign = false;

-- #15 document_payments (D120)
CREATE TABLE ledger.document_payments (
  id                      UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID        NOT NULL,
  document_id             UUID        NOT NULL,
  payment_line_no         INTEGER     NOT NULL CHECK (payment_line_no BETWEEN 1 AND 9999),
  payment_method          CHAR(1)     NOT NULL CHECK (payment_method IN ('1','2','3','4','5','6','7','8','9')),
  bank_code               INTEGER     CHECK (bank_code IS NULL OR bank_code >= 0),
  bank_branch             INTEGER     CHECK (bank_branch IS NULL OR bank_branch >= 0),
  bank_account_norm       VARCHAR(15) CHECK (bank_account_norm IS NULL OR bank_account_norm ~ '^[0-9]{1,15}$'),
  check_no_norm           VARCHAR(10) CHECK (check_no_norm IS NULL OR check_no_norm ~ '^[0-9]{1,10}$'),
  is_non_negotiable_check BOOLEAN,
  payee_name_specified    BOOLEAN,
  check_image_sha256      BYTEA       CHECK (check_image_sha256 IS NULL OR octet_length(check_image_sha256) = 32),
  due_date                DATE,
  amount_agorot           BIGINT      NOT NULL CHECK (amount_agorot <> 0),
  acquirer_code           CHAR(1)     CHECK (acquirer_code IS NULL OR acquirer_code IN ('1','2','3','4','6')),
  card_brand_name         VARCHAR(20),
  card_last4              CHAR(4)     CHECK (card_last4 IS NULL OR card_last4 ~ '^[0-9]{4}$'),
  credit_tx_type          CHAR(1)     CHECK (credit_tx_type IS NULL OR credit_tx_type IN ('1','2','3','4','5')),
  installments_count      SMALLINT    CHECK (installments_count IS NULL OR installments_count >= 1),
  shva_auth_code          VARCHAR(20),
  psp_tx_ref              VARCHAR(80),
  check_id                UUID,
  CHECK (
    payment_method <> '3' OR (
      credit_tx_type IS NULL OR credit_tx_type <> '2' OR COALESCE(installments_count, 2) >= 2
    )
  ),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, document_id, payment_line_no),
  FOREIGN KEY (tenant_id, document_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, check_id)    REFERENCES ledger.checks(tenant_id, id)    ON DELETE RESTRICT
);

CREATE INDEX idx_dp_tenant_doc ON ledger.document_payments (tenant_id, document_id);
CREATE INDEX idx_dp_tenant_check ON ledger.document_payments (tenant_id, check_id) WHERE check_id IS NOT NULL;

-- #17 check_lifecycle_events (Append-Only Check Audit History — R2-ADJ-11)
CREATE TABLE ledger.check_lifecycle_events (
  id               UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id        UUID        NOT NULL,
  check_id         UUID        NOT NULL,
  event_seq        INTEGER     NOT NULL CHECK (event_seq > 0),
  event_kind       TEXT        NOT NULL CHECK (event_kind IN (
    'RECEIVED','ISSUED','DEPOSITED','CLEARED','BOUNCED',
    'REDEPOSITED','DEPOSIT_CANCELLED','REPLACED','CANCELLED'
  )),
  document_id      UUID,
  journal_entry_id UUID,
  event_date       DATE        NOT NULL,
  reason           TEXT,
  recorded_by      UUID        NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, check_id, event_seq),
  FOREIGN KEY (tenant_id, check_id)         REFERENCES ledger.checks(tenant_id, id)          ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, document_id)      REFERENCES ledger.documents(tenant_id, id)       ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, journal_entry_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, recorded_by)      REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT
);


-- ============================================================================
-- PART D: 12 CASH LAW, SHAAM v2, e-SIGN, AP INBOX, 102/856 & LINE DIMS (#18..#29)
-- ============================================================================

-- #18 cash_law_deal_ledger (Cumulative Cash per Deal — Blocks Split Receipts!)
CREATE TABLE ledger.cash_law_deal_ledger (
  id                         UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  deal_key                   TEXT        NOT NULL,
  deal_party_kind            TEXT        NOT NULL CHECK (deal_party_kind IN ('DEALER_ANY','TOURIST')),
  deal_total_inc_vat_agorot  BIGINT      NOT NULL CHECK (deal_total_inc_vat_agorot > 0),
  cumulative_cash_agorot     BIGINT      NOT NULL DEFAULT 0 CHECK (cumulative_cash_agorot >= 0),
  last_receipt_doc_id        UUID        NOT NULL,
  override_approval_token_id UUID,
  updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, deal_key),
  FOREIGN KEY (tenant_id, last_receipt_doc_id)        REFERENCES ledger.documents(tenant_id, id)       ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, override_approval_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT
);

-- #19 shaam_oauth_tokens (Isolated exclusively to il_erp_shaam_worker & il_erp_guard!)
CREATE TABLE ledger.shaam_oauth_tokens (
  id                       UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID        NOT NULL,
  shaam_env                TEXT        NOT NULL CHECK (shaam_env IN ('SANDBOX','PRODUCTION')),
  environment              TEXT GENERATED ALWAYS AS (
    CASE WHEN shaam_env = 'PRODUCTION' THEN 'LIVE' ELSE 'SANDBOX' END
  ) STORED,
  scope                    TEXT        NOT NULL,
  kms_key_purpose_gen      TEXT GENERATED ALWAYS AS ('OAUTH_SECRETS') STORED,
  kms_key_version          INTEGER     NOT NULL DEFAULT 1,
  token_version            INTEGER     NOT NULL DEFAULT 1,
  access_token_enc         BYTEA       NOT NULL,
  access_token_expires_at  TIMESTAMPTZ NOT NULL,
  refresh_token_enc        BYTEA       NOT NULL,
  refresh_token_issued_at  TIMESTAMPTZ NOT NULL,
  refresh_token_expires_at TIMESTAMPTZ NOT NULL,
  consented_on             TIMESTAMPTZ,
  refresh_count            INTEGER     NOT NULL DEFAULT 0,
  alert_day75_sent_at      TIMESTAMPTZ,
  alert_day83_sent_at      TIMESTAMPTZ,
  alert_day88_sent_at      TIMESTAMPTZ,
  status                   TEXT        NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','EXPIRING','NEEDS_REAUTH','REVOKED')),
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, shaam_env, scope),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT
);

-- #20 shaam_allocations (Outbox + Append-Only Attempt Log — R2-ADJ-05)
CREATE TABLE ledger.shaam_allocations (
  id                         UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID        NOT NULL,
  shaam_invoice_id           VARCHAR(50) NOT NULL,
  attempt_no                 INTEGER     NOT NULL CHECK (attempt_no > 0),
  document_id                UUID        NOT NULL,
  request_kind               TEXT        NOT NULL CHECK (request_kind IN (
    'APPROVAL','REVERSE_CHARGE_A3','FROM_PROFORMA_A4','EMERGENCY_REPORT',
    'DECISION_CANCEL','DECISION_CONTINUE','DECISION_OBJECTION'
  )),
  transport_outcome          TEXT        NOT NULL DEFAULT 'NOT_SENT' CHECK (transport_outcome IN (
    'NOT_SENT','SENT_NO_RESPONSE','RESPONDED'
  )),
  status                     TEXT        NOT NULL CHECK (status IN (
    'QUEUED','IN_FLIGHT','APPROVED','REFUSED_460','REFUSED_461','DECIDED_462',
    'DECISION_CANCEL','DECISION_CONTINUE','DECISION_FURTHER_OBJECTION',
    'EMERGENCY_USED','OUTAGE_40B','ERROR_RETRYABLE'
  )),
  locked_until               TIMESTAMPTZ,
  payload_sha256             BYTEA       NOT NULL CHECK (octet_length(payload_sha256) = 32),
  allocation_number_full     VARCHAR(30),
  allocation_number_9        CHAR(9)     CHECK (allocation_number_9 IS NULL OR allocation_number_9 ~ '^[0-9]{9}$'),
  shaam_http_status          SMALLINT,
  shaam_error_code           VARCHAR(10),
  shaam_error_id             TEXT,
  shaam_error_msg            TEXT,
  actor_user_id              UUID        NOT NULL,
  decision_taken_by          UUID,
  decision_approval_token_id UUID,
  decision_taken_at          TIMESTAMPTZ,
  request_payload            JSONB       NOT NULL,
  response_payload           JSONB,
  created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, shaam_invoice_id, attempt_no),
  FOREIGN KEY (tenant_id, document_id)                REFERENCES ledger.documents(tenant_id, id)       ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, actor_user_id)              REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, decision_taken_by)          REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, decision_approval_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT
);

-- Separate partial uniques so DECISION_CONTINUE/EMERGENCY_USED NEVER block a late APPROVED (R2-ADJ-05, Test #13!)
CREATE UNIQUE INDEX uq_shaam_approved
  ON ledger.shaam_allocations (tenant_id, document_id)
  WHERE status = 'APPROVED';

CREATE UNIQUE INDEX uq_shaam_fallback
  ON ledger.shaam_allocations (tenant_id, document_id)
  WHERE status IN ('EMERGENCY_USED','DECISION_CONTINUE','OUTAGE_40B');

-- #21 shaam_emergency_numbers (Environment-Isolated Emergency Pool — FOR UPDATE SKIP LOCKED)
CREATE TABLE ledger.shaam_emergency_numbers (
  id                      UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID        NOT NULL,
  shaam_env               TEXT        NOT NULL CHECK (shaam_env IN ('SANDBOX','PRODUCTION')),
  environment             TEXT GENERATED ALWAYS AS (
    CASE WHEN shaam_env = 'PRODUCTION' THEN 'LIVE' ELSE 'SANDBOX' END
  ) STORED,
  emergency_number_full   VARCHAR(30) NOT NULL,
  emergency_number_9      CHAR(9)     NOT NULL CHECK (emergency_number_9 ~ '^[0-9]{9}$'),
  fetched_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at              TIMESTAMPTZ,
  status                  TEXT        NOT NULL DEFAULT 'AVAILABLE' CHECK (status IN (
    'AVAILABLE','RESERVED','REPORTED','REPORT_REFUSED_460','EXPIRED'
  )),
  document_id             UUID,
  reserved_at             TIMESTAMPTZ,
  reported_at             TIMESTAMPTZ,
  report_attempts         SMALLINT    NOT NULL DEFAULT 0,
  last_report_error       TEXT,
  report_response_payload JSONB,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, shaam_env, emergency_number_full),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, document_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_shaam_emerg_doc
  ON ledger.shaam_emergency_numbers (tenant_id, document_id)
  WHERE document_id IS NOT NULL;

-- #22 shaam_outage_declarations (Section 40b Official Outage Log)
CREATE TABLE ledger.shaam_outage_declarations (
  id                   UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  declared_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at          TIMESTAMPTZ,
  ita_announcement_ref TEXT        NOT NULL,
  error_id_sample      TEXT,
  declared_by          UUID        NOT NULL,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, declared_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- #23 tenant_signing_profiles (Per-Tenant Dedicated Signing Key & Cert — DECISIONS #2, Test #5!)
CREATE TABLE ledger.tenant_signing_profiles (
  id                  UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id           UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  signature_level     TEXT        NOT NULL CHECK (signature_level IN ('CERTIFIED_PADES','SECURE_PADES')),
  provider_name       TEXT        NOT NULL CHECK (provider_name IN ('COMSIGN','PERSONALID','TENANT_AWS_KMS','TENANT_GCP_KMS')),
  kms_key_arn_or_ref  TEXT        NOT NULL,
  cert_serial_number  TEXT        NOT NULL,
  cert_subject_vat_id CHAR(9)     NOT NULL CHECK (ledger.is_valid_il_id(cert_subject_vat_id)),
  cert_issuer_dn      TEXT        NOT NULL,
  valid_from          TIMESTAMPTZ NOT NULL,
  valid_to            TIMESTAMPTZ NOT NULL,
  is_active           BOOLEAN     NOT NULL DEFAULT true,
  CHECK (valid_to > valid_from),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, signature_level),
  -- Global cross-tenant uniqueness: NO key/certificate sharing across tenants!
  UNIQUE (kms_key_arn_or_ref),
  UNIQUE (cert_issuer_dn, cert_serial_number)
);

-- #24 document_signatures (2-Phase Claim + One-Shot "Original" Lock + s.18b(d) Allowlist)
CREATE TABLE ledger.document_signatures (
  id                       UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID        NOT NULL,
  document_id              UUID        NOT NULL,
  customer_id              UUID,
  signing_status           TEXT        NOT NULL CHECK (signing_status IN ('CLAIMING','CLAIM_FAILED','SIGNED','PAPER_ISSUED')),
  signing_profile_id       UUID,
  signature_level_snapshot TEXT        CHECK (signature_level_snapshot IS NULL OR signature_level_snapshot IN ('CERTIFIED_PADES','SECURE_PADES')),
  delivery_mode            TEXT        NOT NULL CHECK (delivery_mode IN ('DIGITAL_CERTIFIED','DIGITAL_SECURE','PAPER_ORIGINAL_ONLY')),
  pdf_original_sha256      BYTEA       CHECK (pdf_original_sha256 IS NULL OR octet_length(pdf_original_sha256) = 32),
  pdf_storage_uri          TEXT,
  tsa_timestamp_token      BYTEA,
  customer_consent_id      UUID,
  delivered_to_email       TEXT,
  original_issued_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  original_issued_by       UUID        NOT NULL,
  CHECK (
    (delivery_mode = 'PAPER_ORIGINAL_ONLY' AND signing_status = 'PAPER_ISSUED') OR
    (delivery_mode = 'DIGITAL_CERTIFIED'   AND signature_level_snapshot = 'CERTIFIED_PADES' AND signing_profile_id IS NOT NULL) OR
    (delivery_mode = 'DIGITAL_SECURE'      AND signature_level_snapshot = 'SECURE_PADES'    AND signing_profile_id IS NOT NULL)
  ),
  CHECK (customer_consent_id IS NULL OR customer_id IS NOT NULL),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, document_id), -- ONE "Original" per document FOREVER (Test #7!)
  FOREIGN KEY (tenant_id, document_id)                       REFERENCES ledger.documents(tenant_id, id)                               ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, document_id, customer_id)          REFERENCES ledger.documents(tenant_id, id, customer_id)                  ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, signing_profile_id, signature_level_snapshot)
                                                             REFERENCES ledger.tenant_signing_profiles(tenant_id, id, signature_level) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customer_consent_id, customer_id)  REFERENCES ledger.customer_esign_consents(tenant_id, id, customer_id)     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, original_issued_by)                REFERENCES ledger.users(tenant_id, id)                                    ON DELETE RESTRICT
);

-- #25 ap_inbox_files (Physical File Artifact — 3-Bucket CDR Ready)
CREATE TABLE ledger.ap_inbox_files (
  id                UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID        NOT NULL,
  environment       TEXT        NOT NULL DEFAULT 'LIVE' CHECK (environment IN ('LIVE','SANDBOX')),
  source_channel    TEXT        NOT NULL CHECK (source_channel IN ('EMAIL','WHATSAPP','MANUAL_UPLOAD')),
  file_sha256       BYTEA       NOT NULL CHECK (octet_length(file_sha256) = 32),
  quarantine_uri    TEXT        NOT NULL,
  original_worm_uri TEXT,
  clean_uri         TEXT,
  storage_uri       TEXT GENERATED ALWAYS AS (COALESCE(original_worm_uri, quarantine_uri)) STORED,
  is_scanned_paper  BOOLEAN     NOT NULL DEFAULT false,
  uploaded_by       UUID,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, file_sha256),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, uploaded_by) REFERENCES ledger.users(tenant_id, id)     ON DELETE RESTRICT
);

-- #26 ap_inbox_invoices (Logical Supplier Invoice — Supports SHAAM_MULTI_PULL w/o PDF & 1:N Multi-Invoice PDF!)
CREATE TABLE ledger.ap_inbox_invoices (
  id                              UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  file_id                         UUID,
  source_channel                  TEXT        NOT NULL CHECK (source_channel IN ('EMAIL','WHATSAPP','MANUAL_UPLOAD','SHAAM_MULTI_PULL')),
  recipient_vat_id_extracted      CHAR(9),
  supplier_id                     UUID,
  supplier_vat_id_extracted       CHAR(9),
  supplier_doc_no_extracted       VARCHAR(20),
  doc_date_extracted              DATE,
  net_agorot_extracted            BIGINT,
  vat_agorot_extracted            BIGINT,
  total_agorot_extracted          BIGINT,
  shaam_confirmation_number_full  VARCHAR(30),
  shaam_verify_status             TEXT        NOT NULL DEFAULT 'UNCHECKED' CHECK (shaam_verify_status IN (
    'UNCHECKED','UNDER_THRESHOLD','VERIFIED_MATCH','MISMATCH','NOT_FOUND','API_ERROR'
  )),
  shaam_verified_at               TIMESTAMPTZ,
  shaam_verify_payload            JSONB,
  booked_document_id              UUID,
  status                          TEXT        NOT NULL DEFAULT 'INBOX' CHECK (status IN (
    'INBOX','NEEDS_REVIEW','READY_TO_BOOK','BOOKED','REJECTED_PERSONAL','DUPLICATE'
  )),
  reviewed_by                     UUID,
  created_at                      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, file_id)            REFERENCES ledger.ap_inbox_files(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_id)        REFERENCES ledger.suppliers(tenant_id, id)      ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, booked_document_id) REFERENCES ledger.documents(tenant_id, id)      ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reviewed_by)        REFERENCES ledger.users(tenant_id, id)          ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_ap_shaam_conf
  ON ledger.ap_inbox_invoices (tenant_id, shaam_confirmation_number_full)
  WHERE shaam_confirmation_number_full IS NOT NULL;

-- #27 form102_filings (Separated SUPPLIER_WHT vs PAYROLL Monthly Lock!)
CREATE TABLE ledger.form102_filings (
  id                      UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  filing_kind             TEXT        NOT NULL DEFAULT 'SUPPLIER_WHT' CHECK (filing_kind IN ('SUPPLIER_WHT','PAYROLL')),
  tax_year                SMALLINT    NOT NULL CHECK (tax_year BETWEEN 2000 AND 2100),
  tax_month               SMALLINT    NOT NULL CHECK (tax_month BETWEEN 1 AND 12),
  status                  TEXT        NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','LOCKED')),
  filed_gross_non_div_nis BIGINT,
  filed_tax_non_div_nis   BIGINT,
  filed_gross_div_nis     BIGINT,
  filed_tax_div_nis       BIGINT,
  filed_vat_reg6a_nis     BIGINT,
  filed_payroll_gross_nis BIGINT,
  filed_payroll_tax_nis   BIGINT,
  shaam_receipt_id        TEXT,
  lock_approval_token_id  UUID,
  locked_by               UUID,
  locked_at               TIMESTAMPTZ,
  revision                BIGINT      NOT NULL DEFAULT 0,
  CHECK ((status = 'OPEN' AND locked_by IS NULL AND locked_at IS NULL) OR (status = 'LOCKED' AND locked_by IS NOT NULL AND locked_at IS NOT NULL)),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, filing_kind, tax_year, tax_month),
  FOREIGN KEY (tenant_id, lock_approval_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, locked_by)              REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT
);

-- #28 withholding_tax_ledger (Cash-Basis Append-Only WHT Ledger — Form 856 2026 + 857 + 102)
CREATE TABLE ledger.withholding_tax_ledger (
  id                           UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    UUID        NOT NULL,
  supplier_id                  UUID        NOT NULL,
  payment_date                 DATE        NOT NULL,
  tax_year                     SMALLINT GENERATED ALWAYS AS (EXTRACT(YEAR  FROM payment_date)::smallint) STORED,
  tax_month                    SMALLINT GENERATED ALWAYS AS (EXTRACT(MONTH FROM payment_date)::smallint) STORED,
  deduction_type_code          CHAR(2)     NOT NULL CHECK (deduction_type_code IN (
    '01','02','03','05','06','07','08','11','12','13','14','15','16',
    '18','19','20','21','22','23','24','25','26','27','28','30','31','32'
  )),
  system1000_section_no        SMALLINT    NOT NULL CHECK (system1000_section_no BETWEEN 1 AND 6),
  is_dividend                  BOOLEAN GENERATED ALWAYS AS (
    deduction_type_code IN ('18','23','24','25','26','27','28','30','31','32')
  ) STORED,
  net_payment_ex_vat_agorot    BIGINT      NOT NULL,
  vat_paid_to_supplier_agorot  BIGINT      NOT NULL DEFAULT 0,
  expense_reimbursement_agorot BIGINT      NOT NULL DEFAULT 0,
  gross_payment_inc_vat_agorot BIGINT      NOT NULL,
  tax_withheld_agorot          BIGINT      NOT NULL,
  bank_withheld_tax_agorot     BIGINT      NOT NULL DEFAULT 0,
  surtax_all_sources_agorot    BIGINT      NOT NULL DEFAULT 0,
  surtax_capital_agorot        BIGINT      NOT NULL DEFAULT 0,
  vat_reg6a_agorot             BIGINT      NOT NULL DEFAULT 0,
  withholding_rate_pct_applied SMALLINT    NOT NULL CHECK (withholding_rate_pct_applied BETWEEN 0 AND 100),
  cert_id_snapshot             UUID,
  override_approval_token_id   UUID,
  cross_year_reversal_token_id UUID,
  journal_entry_id             UUID        NOT NULL,
  source_payment_line_id       UUID,
  check_id                     UUID,
  reverses_ledger_id           UUID,
  created_by                   UUID        NOT NULL,
  created_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (ABS(tax_withheld_agorot) >= ABS(surtax_all_sources_agorot) + ABS(surtax_capital_agorot)),
  CHECK (reverses_ledger_id IS NULL OR reverses_ledger_id <> id),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, supplier_id)                  REFERENCES ledger.suppliers(tenant_id, id)                  ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cert_id_snapshot)             REFERENCES ledger.supplier_withholding_certs(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, override_approval_token_id)   REFERENCES ledger.approval_tokens(tenant_id, id)            ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cross_year_reversal_token_id) REFERENCES ledger.approval_tokens(tenant_id, id)            ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, journal_entry_id)             REFERENCES ledger.journal_entries(tenant_id, id)            ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_payment_line_id)       REFERENCES ledger.document_payments(tenant_id, id)          ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, check_id)                     REFERENCES ledger.checks(tenant_id, id)                     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reverses_ledger_id)           REFERENCES ledger.withholding_tax_ledger(tenant_id, id)     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)                   REFERENCES ledger.users(tenant_id, id)                      ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_wht_reverses
  ON ledger.withholding_tax_ledger (tenant_id, reverses_ledger_id)
  WHERE reverses_ledger_id IS NOT NULL;

CREATE UNIQUE INDEX uq_wht_source_pay
  ON ledger.withholding_tax_ledger (tenant_id, source_payment_line_id)
  WHERE source_payment_line_id IS NOT NULL AND reverses_ledger_id IS NULL;

CREATE INDEX idx_wht_tenant_year_month
  ON ledger.withholding_tax_ledger (tenant_id, tax_year, tax_month);

-- #29 document_line_dimensions (Bridges 1:1 to Ring 1 journal_line_dimensions!)
CREATE TABLE ledger.document_line_dimensions (
  tenant_id          UUID NOT NULL,
  document_line_id   UUID NOT NULL,
  dimension_id       UUID NOT NULL,
  dimension_value_id UUID NOT NULL,
  PRIMARY KEY (tenant_id, document_line_id, dimension_id),
  FOREIGN KEY (tenant_id, document_line_id)                 REFERENCES ledger.document_lines(tenant_id, id)               ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, dimension_id)                     REFERENCES ledger.dimensions(tenant_id, id)                   ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, dimension_id, dimension_value_id) REFERENCES ledger.dimension_values(tenant_id, dimension_id, id) ON DELETE RESTRICT
);

-- ============================================================================
-- PART E: UNIDIRECTIONAL RING 1 -> RING 2 COMPOSITE FKs (ZERO CIRCULAR FKs!)
-- ============================================================================
ALTER TABLE ledger.journal_entries
  ADD CONSTRAINT fk_je_source_doc
  FOREIGN KEY (tenant_id, source_doc_id)
  REFERENCES ledger.documents(tenant_id, id)
  ON DELETE RESTRICT;

ALTER TABLE ledger.journal_lines
  ADD CONSTRAINT fk_jl_source_doc_line
  FOREIGN KEY (tenant_id, source_doc_line_id)
  REFERENCES ledger.document_lines(tenant_id, id)
  ON DELETE RESTRICT;

CREATE UNIQUE INDEX uq_je_primary_source_doc
  ON ledger.journal_entries (tenant_id, source_doc_id)
  WHERE source_doc_id IS NOT NULL
    AND entry_mode NOT IN ('STORNO','RECEIPT_REVERSAL','BANK_DEPOSIT_REVERSAL');

RESET ROLE;
