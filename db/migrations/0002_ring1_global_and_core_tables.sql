-- ============================================================================
-- il-erp-kernel | Ring 1: Ledger Core
-- Migration 0002: Global Reference Tables (3) + Multi-Tenant Core Tables (24)
-- Total physical tables: 27 (covers rows #1-#24 including paired #22a/b, #23a/b, #24a/b)
-- Every table owned by `il_erp_owner`. Every tenant FK is a Composite FK (tenant_id, col).
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ============================================================================
-- PART A: 3 GLOBAL REFERENCE TABLES (No tenant_id, No RLS, Migration-only writes)
-- ============================================================================

-- #1 currencies
CREATE TABLE ledger.currencies (
  code        CHAR(3)  PRIMARY KEY CHECK (code ~ '^[A-Z]{3}$'),
  minor_units SMALLINT NOT NULL CHECK (minor_units BETWEEN 0 AND 4),
  symbol      TEXT     NOT NULL,
  name        TEXT     NOT NULL
);

INSERT INTO ledger.currencies (code, minor_units, symbol, name) VALUES
  ('ILS', 2, '₪',   'Israeli New Shekel'),
  ('USD', 2, '$',   'US Dollar'),
  ('EUR', 2, '€',   'Euro'),
  ('GBP', 2, '£',   'British Pound Sterling'),
  ('JPY', 0, '¥',   'Japanese Yen'),
  ('CHF', 2, 'CHF', 'Swiss Franc'),
  ('CAD', 2, 'C$',  'Canadian Dollar'),
  ('AUD', 2, 'A$',  'Australian Dollar'),
  ('PLN', 2, 'zł',  'Polish Zloty'),
  ('CNY', 2, '¥',   'Chinese Yuan'),
  ('TRY', 2, '₺',   'Turkish Lira'),
  ('SEK', 2, 'kr',  'Swedish Krona'),
  ('DKK', 2, 'kr',  'Danish Krone'),
  ('NOK', 2, 'kr',  'Norwegian Krone'),
  ('CZK', 2, 'Kč',  'Czech Koruna'),
  ('HUF', 2, 'Ft',  'Hungarian Forint'),
  ('BHD', 3, 'BD',  'Bahraini Dinar')
ON CONFLICT (code) DO NOTHING;

-- #2 form_6111_codes
CREATE TABLE ledger.form_6111_codes (
  code                CHAR(4)  PRIMARY KEY CHECK (code ~ '^[0-9]{4}$'),
  statement_section   TEXT     NOT NULL CHECK (statement_section IN (
    'BALANCE_SHEET_ASSET',
    'BALANCE_SHEET_LIAB_EQUITY',
    'PNL_REVENUE',
    'PNL_COGS',
    'PNL_EXPENSE',
    'PNL_FINANCE',
    'TAX_ADJUSTMENT'
  )),
  description_he      TEXT     NOT NULL,
  effective_from_year SMALLINT NOT NULL CHECK (effective_from_year BETWEEN 2000 AND 2100)
);

-- Seed core Israeli Form 6111 standard taxonomy codes (Income Tax Annex 6111)
INSERT INTO ledger.form_6111_codes (code, statement_section, description_he, effective_from_year) VALUES
  -- P&L Revenue (1000-1099)
  ('1010', 'PNL_REVENUE', 'הכנסות ממכירות בארץ', 2010),
  ('1020', 'PNL_REVENUE', 'הכנסות ממכירות יצוא', 2010),
  ('1030', 'PNL_REVENUE', 'הכנסות ממתן שירותים', 2010),
  ('1090', 'PNL_REVENUE', 'החזרות והנחות מלקוחות', 2010),
  ('1095', 'PNL_REVENUE', 'הכנסות אחרות', 2010),
  -- P&L COGS (1300-1399)
  ('1305', 'PNL_COGS', 'מלאי פתיחה', 2010),
  ('1310', 'PNL_COGS', 'קניות סחורה בארץ', 2010),
  ('1320', 'PNL_COGS', 'קניות סחורה מחו"ל ויבוא', 2010),
  ('1330', 'PNL_COGS', 'עלויות הובלה, מכס והעמסה', 2010),
  ('1390', 'PNL_COGS', 'מלאי סגירה', 2010),
  -- P&L Operating Expenses (3000-3599)
  ('3010', 'PNL_EXPENSE', 'משכורות ושכר עבודה', 2010),
  ('3020', 'PNL_EXPENSE', 'הוצאות נלוות לשכר', 2010),
  ('3110', 'PNL_EXPENSE', 'שכירות ואחזקת מבנה', 2010),
  ('3120', 'PNL_EXPENSE', 'חשמל, מים וארנונה', 2010),
  ('3210', 'PNL_EXPENSE', 'שיווק, פרסום ומכירות', 2010),
  ('3220', 'PNL_EXPENSE', 'הובלה ומשלוחים ללקוחות', 2010),
  ('3310', 'PNL_EXPENSE', 'שירותים מקצועיים (רו"ח, עו"ד)', 2010),
  ('3410', 'PNL_EXPENSE', 'אחזקת רכב ודלק', 2010),
  ('3420', 'PNL_EXPENSE', 'טלפון, תקשורת ומחשוב', 2010),
  ('3450', 'PNL_EXPENSE', 'פחת רכוש קבוע', 2010),
  ('3510', 'PNL_EXPENSE', 'הוצאות הנהלה וכלליות אחרות', 2010),
  ('3520', 'PNL_EXPENSE', 'כיבודים, מתנות ונסיעות', 2010),
  ('3590', 'PNL_EXPENSE', 'חובות אבודים ומסופקים', 2010),
  -- P&L Finance (3600-3699)
  ('3610', 'PNL_FINANCE', 'הוצאות ריבית ועמלות בנקים', 2010),
  ('3620', 'PNL_FINANCE', 'הכנסות מימון וריבית', 2010),
  ('3630', 'PNL_FINANCE', 'הפרשי שער והצמדה', 2010),
  ('3640', 'PNL_FINANCE', 'הפרשי התאמה ועיגול', 2010),
  -- Balance Sheet Assets (7100-7899)
  ('7110', 'BALANCE_SHEET_ASSET', 'מזומנים ושווי מזומנים בבנקים', 2010),
  ('7120', 'BALANCE_SHEET_ASSET', 'קופת מזומן ושיקים לגבייה', 2010),
  ('7210', 'BALANCE_SHEET_ASSET', 'לקוחות', 2010),
  ('7220', 'BALANCE_SHEET_ASSET', 'שיקים לקבל', 2010),
  ('7310', 'BALANCE_SHEET_ASSET', 'חייבים ויתרות חובה (כולל מוסדות)', 2010),
  ('7320', 'BALANCE_SHEET_ASSET', 'מקדמות לספקים והוצאות מראש', 2010),
  ('7410', 'BALANCE_SHEET_ASSET', 'מלאי', 2010),
  ('7420', 'BALANCE_SHEET_ASSET', 'מע"מ ומוסדות מס בחובה (להחזר)', 2010),
  ('7710', 'BALANCE_SHEET_ASSET', 'רכוש קבוע - עלות', 2010),
  ('7720', 'BALANCE_SHEET_ASSET', 'רכוש קבוע - פחת נצבר', 2010),
  ('7810', 'BALANCE_SHEET_ASSET', 'השקעות ונכסים לא שוטפים אחרים', 2010),
  -- Balance Sheet Liabilities & Equity (8100-9999)
  ('8110', 'BALANCE_SHEET_LIAB_EQUITY', 'אשראי לזמן קצר מבנקים (כולל משיכת יתר)', 2010),
  ('8120', 'BALANCE_SHEET_LIAB_EQUITY', 'חלויות שוטפות של הלוואות', 2010),
  ('8210', 'BALANCE_SHEET_LIAB_EQUITY', 'ספקים ונותני שירותים', 2010),
  ('8220', 'BALANCE_SHEET_LIAB_EQUITY', 'שיקים לפירעון', 2010),
  ('8310', 'BALANCE_SHEET_LIAB_EQUITY', 'זכאים ויתרות זכות (כולל עובדים)', 2010),
  ('8420', 'BALANCE_SHEET_LIAB_EQUITY', 'מע"מ ומוסדות מס בזכות (לתשלום)', 2010),
  ('8510', 'BALANCE_SHEET_LIAB_EQUITY', 'הלוואות לזמן ארוך', 2010),
  ('8610', 'BALANCE_SHEET_LIAB_EQUITY', 'התחייבויות בגין סיום יחסי עובד-מעביד', 2010),
  ('9110', 'BALANCE_SHEET_LIAB_EQUITY', 'הון מניות', 2010),
  ('9210', 'BALANCE_SHEET_LIAB_EQUITY', 'עודפים (יתרת רווח/הפסד נצבר)', 2010),
  ('9900', 'BALANCE_SHEET_LIAB_EQUITY', 'יתרות ביניים / מעבר', 2010),
  -- Tax Adjustments (0100-0499)
  ('0110', 'TAX_ADJUSTMENT', 'הוצאות עודפות / בלתי מוכרות', 2010),
  ('0120', 'TAX_ADJUSTMENT', 'התאמת פחת לצורכי מס', 2010)
ON CONFLICT (code) DO NOTHING;

-- #3 software_release_metadata (1-row physical table in Ring 1; replaced by View in Layer 5)
CREATE TABLE ledger.software_release_metadata (
  id                    BOOLEAN     PRIMARY KEY DEFAULT true CHECK (id),
  registration_cert_no  CHAR(8)     NOT NULL DEFAULT '00000000' CHECK (registration_cert_no ~ '^[0-9]{8}$'),
  software_name         VARCHAR(20) NOT NULL,
  registered_edition    VARCHAR(20) NOT NULL,
  build_id              TEXT        NOT NULL,
  vendor_vat_id         CHAR(9)     NOT NULL CHECK (ledger.is_valid_il_id(vendor_vat_id)),
  vendor_name           VARCHAR(20) NOT NULL,
  edition_approval_ref  TEXT,
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO ledger.software_release_metadata (
  id, registration_cert_no, software_name, registered_edition, build_id, vendor_vat_id, vendor_name
) VALUES (
  true, '00000000', 'IL-ERP-KERNEL', '0.1.0-ring1', 'ring1-v1.2', '510000011', 'IL-ERP-KERNEL OSS'
) ON CONFLICT (id) DO NOTHING;


-- ============================================================================
-- PART B: 24 MULTI-TENANT TABLES (UNIQUE (tenant_id, id) + Composite FKs)
-- ============================================================================

-- #4 tenants
CREATE TABLE ledger.tenants (
  id                   UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  environment          TEXT        NOT NULL DEFAULT 'LIVE' CHECK (environment IN ('LIVE','SANDBOX')),
  vat_id               CHAR(9)     NOT NULL CHECK (ledger.is_valid_il_id(vat_id)),
  company_reg_id       CHAR(9)     NOT NULL CHECK (company_reg_id ~ '^[0-9]{9}$'),
  legal_name           VARCHAR(50) NOT NULL,
  deductions_file_no   CHAR(9)     CHECK (deductions_file_no IS NULL OR deductions_file_no ~ '^9[0-9]{8}$'),
  base_currency        CHAR(3)     NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) CHECK (base_currency = 'ILS'),
  accounting_method    TEXT        NOT NULL DEFAULT 'DOUBLE_ENTRY' CHECK (accounting_method = 'DOUBLE_ENTRY'),
  vat_basis            TEXT        NOT NULL DEFAULT 'ACCRUAL' CHECK (vat_basis = 'ACCRUAL'),
  vat_filing_frequency TEXT        NOT NULL DEFAULT 'MONTHLY' CHECK (vat_filing_frequency IN ('MONTHLY','BIMONTHLY')),
  pcn874_report_type   CHAR(1)     NOT NULL DEFAULT '1' CHECK (pcn874_report_type IN ('1','6')),
  requires_6111        BOOLEAN     NOT NULL DEFAULT true,
  street               VARCHAR(50),
  house_no             VARCHAR(10),
  city                 VARCHAR(30),
  zip                  VARCHAR(8),
  migration_sealed_at  TIMESTAMPTZ,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (id, environment)
);

-- V1 Single-Live-Tenant Physical Lock (DECISIONS #6, ADJ-02)
CREATE UNIQUE INDEX uq_v1_single_live_tenant
  ON ledger.tenants ((true))
  WHERE environment = 'LIVE';

CREATE UNIQUE INDEX uq_tenants_live_vat_id
  ON ledger.tenants (vat_id)
  WHERE environment = 'LIVE';

-- #5 users
CREATE TABLE ledger.users (
  id         UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id  UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  username   VARCHAR(9)  NOT NULL CHECK (username ~ '^[A-Za-z0-9_.\-א-ת]{1,9}$'),
  full_name  TEXT        NOT NULL,
  email      TEXT        NOT NULL,
  role       TEXT        NOT NULL CHECK (role IN ('OWNER','BOOKKEEPER','CPA_AUDITOR','OPERATOR','READONLY','SYSTEM_WORKER')),
  is_system  BOOLEAN     NOT NULL DEFAULT false,
  is_active  BOOLEAN     NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((role = 'SYSTEM_WORKER') = is_system),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, username),
  UNIQUE (tenant_id, email)
);

-- #6 api_keys
CREATE TABLE ledger.api_keys (
  id            UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id     UUID        NOT NULL,
  environment   TEXT        NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  actor_user_id UUID        NOT NULL,
  tier          TEXT        NOT NULL CHECK (tier IN ('TIER1_READ','TIER2_DRAFT','TIER3_POST','CPA_AUDITOR')),
  key_prefix    VARCHAR(20) NOT NULL,
  key_hash      BYTEA       NOT NULL CHECK (octet_length(key_hash) = 32),
  expires_at    TIMESTAMPTZ,
  revoked_at    TIMESTAMPTZ,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (tier <> 'CPA_AUDITOR' OR expires_at IS NOT NULL),
  UNIQUE (tenant_id, id),
  UNIQUE (key_prefix),
  UNIQUE (key_hash),
  FOREIGN KEY (tenant_id, environment)   REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, actor_user_id) REFERENCES ledger.users(tenant_id, id)     ON DELETE RESTRICT
);

-- #7 approval_tokens
CREATE TABLE ledger.approval_tokens (
  id             UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  action_type    TEXT        NOT NULL CHECK (action_type IN ('POST_ENTRY','REOPEN_PERIOD','CLOSE_YEAR','CANCEL_RECON')),
  target_id      UUID        NOT NULL,
  payload_sha256 BYTEA       NOT NULL CHECK (octet_length(payload_sha256) = 32),
  approved_by    UUID        NOT NULL,
  expires_at     TIMESTAMPTZ NOT NULL,
  consumed_at    TIMESTAMPTZ,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, approved_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- #8 branches
CREATE TABLE ledger.branches (
  id          UUID       PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id   UUID       NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  branch_code VARCHAR(7) NOT NULL CHECK (branch_code ~ '^[A-Za-z0-9_-]{1,7}$'),
  branch_name TEXT       NOT NULL,
  is_default  BOOLEAN    NOT NULL DEFAULT false,
  is_active   BOOLEAN    NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, branch_code)
);

CREATE UNIQUE INDEX uq_branches_default_per_tenant
  ON ledger.branches (tenant_id)
  WHERE is_default = true;

-- #9 fiscal_years (No closing_entry_id — zero circular FKs!)
CREATE TABLE ledger.fiscal_years (
  id         UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id  UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  tax_year   SMALLINT    NOT NULL CHECK (tax_year BETWEEN 2000 AND 2100),
  start_date DATE        NOT NULL,
  end_date   DATE        NOT NULL,
  status     TEXT        NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','CLOSING','CLOSED')),
  closed_by  UUID,
  closed_at  TIMESTAMPTZ,
  CHECK (end_date >= start_date),
  CHECK ((status = 'CLOSED' AND closed_by IS NOT NULL AND closed_at IS NOT NULL)
      OR (status <> 'CLOSED')),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, tax_year),
  EXCLUDE USING gist (tenant_id WITH =, daterange(start_date, end_date, '[]') WITH &&),
  FOREIGN KEY (tenant_id, closed_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- #10 fiscal_periods
CREATE TABLE ledger.fiscal_periods (
  id                UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID        NOT NULL,
  fiscal_year_id    UUID        NOT NULL,
  period_kind       TEXT        NOT NULL CHECK (period_kind IN ('OPENING','REGULAR','ADJUSTMENT','CLOSING')),
  period_seq        SMALLINT    NOT NULL CHECK (period_seq BETWEEN 0 AND 14),
  period_code       VARCHAR(10) NOT NULL,
  vat_report_period CHAR(6)     CHECK (vat_report_period IS NULL OR vat_report_period ~ '^(20[0-9]{2})(0[1-9]|1[0-2])$'),
  start_date        DATE        NOT NULL,
  end_date          DATE        NOT NULL,
  gl_status         TEXT        NOT NULL DEFAULT 'CLOSED' CHECK (gl_status IN ('OPEN','SOFT_CLOSED','CLOSED')),
  vat_status        TEXT        NOT NULL DEFAULT 'OPEN' CHECK (vat_status IN ('OPEN','LOCKED')),
  vat_locked_at     TIMESTAMPTZ,
  vat_locked_by     UUID,
  CHECK (end_date >= start_date),
  CHECK (
    (period_seq = 0              AND period_kind = 'OPENING') OR
    (period_seq BETWEEN 1 AND 12 AND period_kind = 'REGULAR') OR
    (period_seq = 13             AND period_kind = 'ADJUSTMENT') OR
    (period_seq = 14             AND period_kind = 'CLOSING')
  ),
  CHECK ((vat_status = 'OPEN'   AND vat_locked_at IS NULL     AND vat_locked_by IS NULL)
      OR (vat_status = 'LOCKED' AND vat_locked_at IS NOT NULL AND vat_locked_by IS NOT NULL)),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, fiscal_year_id, id),
  UNIQUE (tenant_id, fiscal_year_id, period_seq),
  UNIQUE (tenant_id, period_code),
  EXCLUDE USING gist (tenant_id WITH =, daterange(start_date, end_date, '[]') WITH &&)
    WHERE (period_kind = 'REGULAR'),
  FOREIGN KEY (tenant_id, fiscal_year_id) REFERENCES ledger.fiscal_years(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, vat_locked_by)  REFERENCES ledger.users(tenant_id, id)        ON DELETE RESTRICT
);

-- #11 fx_rates
CREATE TABLE ledger.fx_rates (
  id            UUID    PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id     UUID    NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  from_currency CHAR(3) NOT NULL REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  to_currency   CHAR(3) NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  rate_date     DATE    NOT NULL,
  rate_unit     INTEGER NOT NULL DEFAULT 1 CHECK (rate_unit IN (1, 100, 1000)),
  rate_micros   BIGINT  NOT NULL CHECK (rate_micros > 0),
  source        TEXT    NOT NULL CHECK (source IN ('BOI_OFFICIAL','MANUAL_OVERRIDE')),
  CHECK (from_currency <> to_currency),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, from_currency, to_currency, rate_date, source)
);

-- #12 vat_rules
CREATE TABLE ledger.vat_rules (
  id                     UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  rule_code              VARCHAR(32) NOT NULL,
  description            TEXT        NOT NULL,
  direction              TEXT        NOT NULL CHECK (direction IN ('OUTPUT','INPUT')),
  effective_from         DATE        NOT NULL,
  effective_to           DATE,
  statutory_rate_bps     INTEGER     NOT NULL CHECK (statutory_rate_bps BETWEEN 0 AND 10000),
  deductible_num         SMALLINT    NOT NULL DEFAULT 1,
  deductible_den         SMALLINT    NOT NULL DEFAULT 1,
  report_in_pcn874       BOOLEAN     NOT NULL DEFAULT true,
  pcn874_tx_type         CHAR(1)     CHECK (pcn874_tx_type IS NULL OR pcn874_tx_type IN ('S','L','M','Y','I','T','K','R','P','H','C')),
  default_input_category TEXT        CHECK (default_input_category IS NULL OR default_input_category IN ('OTHER','EQUIPMENT')),
  CHECK (
    (report_in_pcn874 = true  AND pcn874_tx_type IS NOT NULL) OR
    (report_in_pcn874 = false AND pcn874_tx_type IS NULL AND statutory_rate_bps = 0)
  ),
  CHECK (deductible_den > 0 AND deductible_num BETWEEN 0 AND deductible_den),
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  UNIQUE (tenant_id, id),
  EXCLUDE USING gist (tenant_id WITH =, rule_code WITH =, daterange(effective_from, effective_to, '[]') WITH &&)
);

-- #13 dimensions
CREATE TABLE ledger.dimensions (
  id                   UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  dim_code             VARCHAR(32) NOT NULL,
  dim_name             TEXT        NOT NULL,
  required_for_classes TEXT[]      NOT NULL DEFAULT '{}',
  is_active            BOOLEAN     NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, dim_code)
);

-- #14 dimension_values
CREATE TABLE ledger.dimension_values (
  id           UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id    UUID        NOT NULL,
  dimension_id UUID        NOT NULL,
  value_code   VARCHAR(32) NOT NULL,
  value_name   TEXT        NOT NULL,
  is_active    BOOLEAN     NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, dimension_id, value_code),
  UNIQUE (tenant_id, dimension_id, id),
  FOREIGN KEY (tenant_id, dimension_id) REFERENCES ledger.dimensions(tenant_id, id) ON DELETE RESTRICT
);

-- #15 gl_accounts
CREATE TABLE ledger.gl_accounts (
  id                     UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  account_no             VARCHAR(15) NOT NULL CHECK (account_no ~ '^[A-Za-z0-9_.\-/א-ת]{1,15}$'),
  account_name           VARCHAR(50) NOT NULL,
  account_class          TEXT        NOT NULL CHECK (account_class IN ('ASSET','LIABILITY','EQUITY','REVENUE','COGS','EXPENSE')),
  normal_side            TEXT        NOT NULL CHECK (normal_side IN ('DEBIT','CREDIT')),
  subledger_kind         TEXT        NOT NULL DEFAULT 'GENERAL' CHECK (subledger_kind IN (
    'GENERAL','CUSTOMER','SUPPLIER','BANK','CREDIT_CARD','CASH_BOX','FIXED_ASSET','EMPLOYEE'
  )),
  system_role            TEXT        CHECK (system_role IS NULL OR system_role IN (
    'RETAINED_EARNINGS',
    'VAT_OUTPUT',
    'VAT_INPUT_OTHER',
    'VAT_INPUT_EQUIPMENT',
    'VAT_CLEARING',
    'FX_DIFF',
    'RECON_ADJ',
    'AR_CONTROL',
    'AP_CONTROL',
    'CUSTOMER_DISCOUNT_EXPENSE',
    'SUPPLIER_DISCOUNT_INCOME',
    'PURCHASE_TAX_PAYABLE',
    'CUSTOMER_INTEREST_INCOME'
  )),
  trial_balance_code     VARCHAR(15) NOT NULL,
  trial_balance_desc     VARCHAR(30) NOT NULL,
  form_6111_code         CHAR(4)     REFERENCES ledger.form_6111_codes(code) ON DELETE RESTRICT,
  form_6111_code_credit  CHAR(4)     REFERENCES ledger.form_6111_codes(code) ON DELETE RESTRICT,
  form_6111_code_debit   CHAR(4)     REFERENCES ledger.form_6111_codes(code) ON DELETE RESTRICT,
  parent_account_id      UUID,
  branch_id              UUID,
  default_currency       CHAR(3)     NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  is_single_fx_currency  BOOLEAN     NOT NULL DEFAULT false,
  is_foreign             BOOLEAN     NOT NULL DEFAULT false,
  counterparty_vat_id    CHAR(9)     CHECK (counterparty_vat_id IS NULL OR ledger.is_valid_il_id(counterparty_vat_id)),
  street                 VARCHAR(50),
  house_no               VARCHAR(10),
  city                   VARCHAR(30),
  zip                    VARCHAR(8),
  country                VARCHAR(30),
  country_code           CHAR(2),
  allow_manual_posting   BOOLEAN     NOT NULL DEFAULT true,
  require_reconciliation BOOLEAN     NOT NULL DEFAULT false,
  is_active              BOOLEAN     NOT NULL DEFAULT true,
  CHECK (parent_account_id IS NULL OR parent_account_id <> id),
  CHECK (subledger_kind <> 'SUPPLIER' OR is_foreign OR counterparty_vat_id IS NOT NULL),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, account_no),
  FOREIGN KEY (tenant_id, parent_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, branch_id)         REFERENCES ledger.branches(tenant_id, id)    ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_gl_accounts_system_role
  ON ledger.gl_accounts (tenant_id, system_role)
  WHERE system_role IS NOT NULL;

-- #16 import_batches
CREATE TABLE ledger.import_batches (
  id              UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id       UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  source_system   TEXT        NOT NULL,
  file_name       TEXT        NOT NULL,
  file_sha256     BYTEA       NOT NULL CHECK (octet_length(file_sha256) = 32),
  source_encoding TEXT        NOT NULL CHECK (source_encoding IN ('CP862_VISUAL','ISO_8859_8_LOGICAL','UTF8')),
  imported_by     UUID        NOT NULL,
  imported_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, file_sha256),
  FOREIGN KEY (tenant_id, imported_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- #17 sequence_counters (gap-free transactional numbering per tenant & scope)
CREATE TABLE ledger.sequence_counters (
  tenant_id  UUID   NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  scope_key  TEXT   NOT NULL CHECK (scope_key IN ('JE','RECON_INTERNAL')),
  last_value BIGINT NOT NULL DEFAULT 0 CHECK (last_value BETWEEN 0 AND 9999999999),
  PRIMARY KEY (tenant_id, scope_key)
);

-- #18 journal_entries
CREATE TABLE ledger.journal_entries (
  id                     UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID        NOT NULL,
  fiscal_year_id         UUID        NOT NULL,
  fiscal_period_id       UUID        NOT NULL,
  branch_id              UUID,
  entry_no               BIGINT      CHECK (entry_no IS NULL OR entry_no BETWEEN 1 AND 9999999999),
  batch_no               INTEGER     CHECK (batch_no IS NULL OR batch_no BETWEEN 0 AND 99999999),
  status                 TEXT        NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','POSTED')),
  sign_mode              TEXT        NOT NULL DEFAULT 'POSITIVE' CHECK (sign_mode IN ('POSITIVE','NEGATIVE')),
  entry_mode             TEXT        NOT NULL CHECK (entry_mode IN (
    'GENERAL','SALES_INVOICE','SALES_CREDIT','RECEIPT','RECEIPT_REVERSAL',
    'CASH_DISBURSEMENT','CASH_DISBURSEMENT_REVERSAL','BANK_DEPOSIT','BANK_DEPOSIT_REVERSAL',
    'SUPPLIER_INVOICE','SUPPLIER_CREDIT','SELF_INVOICE','BANK_FEE_INTEREST',
    'PAYROLL','DEPRECIATION','ACCRUAL','FX_DIFF','FX_REVAL','RECON_ADJ',
    'PARTY_TRANSFER','VAT_SETTLEMENT','ADJUSTING','YEAR_END_CLOSE','OPENING_BALANCE','STORNO'
  )),
  entry_type_label       VARCHAR(15) NOT NULL,
  posting_date           DATE        NOT NULL,
  doc_date               DATE        NOT NULL,
  value_date             DATE        NOT NULL,
  system_created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  legacy_created_on      DATE,
  ref_1                  VARCHAR(20),
  ref_1_doc_type         CHAR(3),
  ref_2                  VARCHAR(20),
  ref_2_doc_type         CHAR(3),
  description            VARCHAR(50),
  source_system          TEXT,
  external_ref           VARCHAR(64),
  source_doc_id          UUID,
  import_batch_id        UUID,
  legacy_entry_no        BIGINT,
  reverses_entry_id      UUID,
  created_by             UUID        NOT NULL,
  created_via_api_key_id UUID,
  posted_by              UUID,
  posted_via_api_key_id  UUID,
  approval_token_id      UUID,
  posted_at              TIMESTAMPTZ,
  CHECK (
    (status = 'DRAFT'  AND entry_no IS NULL     AND posted_by IS NULL     AND posted_at IS NULL) OR
    (status = 'POSTED' AND entry_no IS NOT NULL AND posted_by IS NOT NULL AND posted_at IS NOT NULL)
  ),
  CHECK (
    (entry_mode = 'STORNO'  AND reverses_entry_id IS NOT NULL AND sign_mode = 'NEGATIVE') OR
    (entry_mode <> 'STORNO' AND reverses_entry_id IS NULL)
  ),
  CHECK (reverses_entry_id IS NULL OR reverses_entry_id <> id),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, fiscal_year_id, fiscal_period_id)
    REFERENCES ledger.fiscal_periods(tenant_id, fiscal_year_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, branch_id)              REFERENCES ledger.branches(tenant_id, id)        ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_batch_id)        REFERENCES ledger.import_batches(tenant_id, id)  ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reverses_entry_id)      REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)             REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_via_api_key_id) REFERENCES ledger.api_keys(tenant_id, id)        ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, posted_by)              REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, posted_via_api_key_id)  REFERENCES ledger.api_keys(tenant_id, id)        ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id)      REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_je_entry_no
  ON ledger.journal_entries (tenant_id, entry_no)
  WHERE status = 'POSTED';

CREATE UNIQUE INDEX uq_je_reverses_entry_posted
  ON ledger.journal_entries (tenant_id, reverses_entry_id)
  WHERE status = 'POSTED' AND reverses_entry_id IS NOT NULL;

CREATE UNIQUE INDEX uq_je_external_ref
  ON ledger.journal_entries (tenant_id, source_system, external_ref)
  WHERE external_ref IS NOT NULL;

CREATE INDEX idx_je_tenant_status_posting_date
  ON ledger.journal_entries (tenant_id, status, posting_date);

CREATE INDEX idx_je_tenant_fy_fp
  ON ledger.journal_entries (tenant_id, fiscal_year_id, fiscal_period_id);

-- #19 journal_lines
CREATE TABLE ledger.journal_lines (
  id                 UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID        NOT NULL,
  journal_entry_id   UUID        NOT NULL,
  line_no            INTEGER     NOT NULL CHECK (line_no BETWEEN 1 AND 99999),
  account_id         UUID        NOT NULL,
  counter_account_id UUID,
  side               TEXT        NOT NULL CHECK (side IN ('DEBIT','CREDIT')),
  base_amount_agorot BIGINT      NOT NULL CHECK (base_amount_agorot <> 0),
  fx_currency_code   CHAR(3)     REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  fx_amount_minor    BIGINT,
  fx_rate_micros     BIGINT      CHECK (fx_rate_micros IS NULL OR fx_rate_micros > 0),
  quantity_scaled    BIGINT      NOT NULL DEFAULT 0 CHECK (quantity_scaled BETWEEN -99999999999 AND 99999999999),
  line_value_date    DATE,
  line_ref_1         VARCHAR(20),
  line_ref_2         VARCHAR(20),
  line_memo          VARCHAR(50),
  legacy_recon1      VARCHAR(10),
  legacy_recon2      VARCHAR(10),
  source_doc_line_id UUID,
  CHECK (
    (fx_currency_code IS NULL     AND fx_amount_minor IS NULL     AND fx_rate_micros IS NULL) OR
    (fx_currency_code IS NOT NULL AND fx_amount_minor IS NOT NULL AND (fx_amount_minor = 0 OR fx_rate_micros IS NOT NULL))
  ),
  CHECK (fx_amount_minor IS NULL OR fx_amount_minor = 0 OR SIGN(fx_amount_minor) = SIGN(base_amount_agorot)),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, journal_entry_id, line_no),
  FOREIGN KEY (tenant_id, journal_entry_id)   REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, account_id)         REFERENCES ledger.gl_accounts(tenant_id, id)     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, counter_account_id) REFERENCES ledger.gl_accounts(tenant_id, id)     ON DELETE RESTRICT
);

CREATE INDEX idx_jl_tenant_account_je
  ON ledger.journal_lines (tenant_id, account_id, journal_entry_id);

CREATE INDEX idx_jl_tenant_je
  ON ledger.journal_lines (tenant_id, journal_entry_id);

-- #20 journal_line_dimensions
CREATE TABLE ledger.journal_line_dimensions (
  tenant_id          UUID NOT NULL,
  journal_line_id    UUID NOT NULL,
  dimension_id       UUID NOT NULL,
  dimension_value_id UUID NOT NULL,
  PRIMARY KEY (tenant_id, journal_line_id, dimension_id),
  FOREIGN KEY (tenant_id, journal_line_id)                  REFERENCES ledger.journal_lines(tenant_id, id)                  ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, dimension_id)                     REFERENCES ledger.dimensions(tenant_id, id)                     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, dimension_id, dimension_value_id) REFERENCES ledger.dimension_values(tenant_id, dimension_id, id) ON DELETE RESTRICT
);

-- #21 journal_vat_facts (Dedicated PCN874 Fact Table — ADJ-04)
CREATE TABLE ledger.journal_vat_facts (
  id                        UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID        NOT NULL,
  journal_entry_id          UUID        NOT NULL,
  vat_line_id               UUID,
  vat_period_id             UUID        NOT NULL,
  vat_rule_id               UUID        NOT NULL,
  pcn874_tx_type            CHAR(1)     NOT NULL CHECK (pcn874_tx_type IN ('S','L','M','Y','I','T','K','R','P','H','C')),
  input_category            TEXT        CHECK (input_category IS NULL OR input_category IN ('OTHER','EQUIPMENT')),
  counterparty_vat_id       CHAR(9)     NOT NULL CHECK (counterparty_vat_id ~ '^[0-9]{9}$'),
  doc_date                  DATE        NOT NULL,
  tax_point_date            DATE        NOT NULL,
  ref_group                 CHAR(4)     NOT NULL DEFAULT '0000' CHECK (ref_group ~ '^[A-Z0-9 ]{4}$'),
  doc_ref                   VARCHAR(20) NOT NULL,
  doc_count                 INTEGER     NOT NULL DEFAULT 1 CHECK (doc_count > 0),
  base_agorot               BIGINT      NOT NULL,
  vat_total_agorot          BIGINT      NOT NULL,
  vat_deductible_agorot     BIGINT      NOT NULL,
  vat_non_deductible_agorot BIGINT      NOT NULL,
  rate_bps_snapshot         INTEGER     NOT NULL CHECK (rate_bps_snapshot BETWEEN 0 AND 10000),
  deductible_num_snapshot   SMALLINT    NOT NULL,
  deductible_den_snapshot   SMALLINT    NOT NULL,
  allocation_number         VARCHAR(30),
  customs_declaration_no    VARCHAR(14),
  pair_fact_id              UUID,
  storno_reason             TEXT        CHECK (storno_reason IS NULL OR storno_reason IN ('CORRECTION','ALLOCATION_REJECTED')),
  CHECK (deductible_den_snapshot > 0 AND deductible_num_snapshot BETWEEN 0 AND deductible_den_snapshot),
  CHECK (vat_deductible_agorot + vat_non_deductible_agorot = vat_total_agorot),
  CHECK (ABS(vat_deductible_agorot) <= ABS(vat_total_agorot)),
  CHECK (pcn874_tx_type NOT IN ('T','K','R','P','H','C') OR input_category IS NOT NULL),
  CHECK (pcn874_tx_type <> 'R' OR customs_declaration_no IS NOT NULL),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, journal_entry_id) REFERENCES ledger.journal_entries(tenant_id, id)   ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, vat_line_id)      REFERENCES ledger.journal_lines(tenant_id, id)     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, vat_period_id)    REFERENCES ledger.fiscal_periods(tenant_id, id)    ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, vat_rule_id)      REFERENCES ledger.vat_rules(tenant_id, id)         ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, pair_fact_id)     REFERENCES ledger.journal_vat_facts(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_jvf_tenant_period_tx_type
  ON ledger.journal_vat_facts (tenant_id, vat_period_id, pcn874_tx_type);

CREATE INDEX idx_jvf_tenant_je
  ON ledger.journal_vat_facts (tenant_id, journal_entry_id);

-- #22a reconciliations (Ring 1: INTERNAL only; EXTERNAL joins in Ring 3)
CREATE TABLE ledger.reconciliations (
  id                       UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID        NOT NULL,
  recon_scope              TEXT        NOT NULL DEFAULT 'INTERNAL' CHECK (recon_scope = 'INTERNAL'),
  recon_no                 BIGINT      NOT NULL CHECK (recon_no BETWEEN 1 AND 9999999999),
  account_id               UUID        NOT NULL,
  recon_date               DATE        NOT NULL,
  contra_entry_id          UUID,
  contra_reversal_entry_id UUID,
  status                   TEXT        NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','CANCELLED')),
  created_by               UUID        NOT NULL,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  cancelled_by             UUID,
  cancelled_at             TIMESTAMPTZ,
  CHECK (
    (status = 'ACTIVE'    AND cancelled_by IS NULL     AND cancelled_at IS NULL     AND contra_reversal_entry_id IS NULL) OR
    (status = 'CANCELLED' AND cancelled_by IS NOT NULL AND cancelled_at IS NOT NULL AND (contra_entry_id IS NULL OR contra_reversal_entry_id IS NOT NULL))
  ),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, recon_scope, recon_no),
  FOREIGN KEY (tenant_id, account_id)               REFERENCES ledger.gl_accounts(tenant_id, id)     ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, contra_entry_id)          REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, contra_reversal_entry_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)               REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cancelled_by)             REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT
);

-- #22b reconciliation_lines
CREATE TABLE ledger.reconciliation_lines (
  id                        UUID   PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID   NOT NULL,
  reconciliation_id         UUID   NOT NULL,
  journal_line_id           UUID   NOT NULL,
  allocated_signed_agorot   BIGINT NOT NULL CHECK (allocated_signed_agorot <> 0),
  allocated_fx_signed_minor BIGINT,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, reconciliation_id, journal_line_id),
  FOREIGN KEY (tenant_id, reconciliation_id) REFERENCES ledger.reconciliations(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, journal_line_id)   REFERENCES ledger.journal_lines(tenant_id, id)   ON DELETE RESTRICT
);

CREATE INDEX idx_rl_tenant_jl
  ON ledger.reconciliation_lines (tenant_id, journal_line_id);

-- #23a statutory_exports
CREATE TABLE ledger.statutory_exports (
  id                    UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id             UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  export_type           TEXT        NOT NULL CHECK (export_type IN ('OPEN_FORMAT_131','PCN874','FORM_6111')),
  primary_id_15         CHAR(15)    UNIQUE CHECK (primary_id_15 IS NULL OR primary_id_15 ~ '^[0-9]{15}$'),
  export_dir_timestamp  CHAR(8)     CHECK (export_dir_timestamp IS NULL OR export_dir_timestamp ~ '^[0-9]{8}$'),
  export_path           VARCHAR(50),
  period_from           DATE        NOT NULL,
  period_to             DATE        NOT NULL,
  registered_edition    VARCHAR(20) NOT NULL,
  build_id              TEXT        NOT NULL,
  record_counts         JSONB       NOT NULL,
  summary_totals        JSONB       NOT NULL,
  file_sha256_map       JSONB       NOT NULL,
  audit_chain_head_hash BYTEA       NOT NULL CHECK (octet_length(audit_chain_head_hash) = 32),
  transmission_status   TEXT        NOT NULL DEFAULT 'GENERATED' CHECK (transmission_status IN ('GENERATED','TRANSMITTED','ACCEPTED','REJECTED')),
  shaam_receipt_id      TEXT,
  exported_by           UUID        NOT NULL,
  exported_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (period_to >= period_from),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, exported_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- #23b idempotency_keys
CREATE TABLE ledger.idempotency_keys (
  tenant_id        UUID         NOT NULL,
  api_key_id       UUID         NOT NULL,
  idem_key         VARCHAR(128) NOT NULL,
  request_hash     BYTEA        NOT NULL CHECK (octet_length(request_hash) = 32),
  status           TEXT         NOT NULL CHECK (status IN ('IN_PROGRESS','COMPLETED')),
  result_id        UUID,
  response_payload JSONB,
  created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
  expires_at       TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, api_key_id, idem_key),
  FOREIGN KEY (tenant_id, api_key_id) REFERENCES ledger.api_keys(tenant_id, id) ON DELETE RESTRICT
);

-- #24a audit_chain_heads (Linearized Hash Chain per Tenant — ADJ-13)
CREATE TABLE ledger.audit_chain_heads (
  tenant_id UUID   PRIMARY KEY REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  last_seq  BIGINT NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
  last_hash BYTEA  NOT NULL DEFAULT decode('0000000000000000000000000000000000000000000000000000000000000000','hex')
                   CHECK (octet_length(last_hash) = 32)
);

-- #24b audit_events (Append-Only Hash-Chained Audit Log)
CREATE TABLE ledger.audit_events (
  id             UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  event_seq      BIGINT      NOT NULL CHECK (event_seq >= 1),
  prev_hash      BYTEA       NOT NULL CHECK (octet_length(prev_hash) = 32),
  event_hash     BYTEA       NOT NULL CHECK (octet_length(event_hash) = 32),
  event_type     TEXT        NOT NULL,
  entity_table   TEXT        NOT NULL,
  entity_id      UUID        NOT NULL,
  actor_user_id  UUID,
  break_glass_id UUID,
  api_key_id     UUID,
  payload        JSONB       NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (num_nonnulls(actor_user_id, break_glass_id) = 1),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, event_seq),
  UNIQUE (tenant_id, prev_hash),
  FOREIGN KEY (tenant_id, actor_user_id) REFERENCES ledger.users(tenant_id, id)    ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, api_key_id)    REFERENCES ledger.api_keys(tenant_id, id) ON DELETE RESTRICT
);

RESET ROLE;
