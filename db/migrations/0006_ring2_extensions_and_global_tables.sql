-- ============================================================================
-- il-erp-kernel | Ring 2: Documents, SHAAM v2, e-Sign, Checks, 856 & AP Inbox
-- Migration 0006: Ring 2 Roles, Additive Ring 1 Extensions, & 3 Global Tables
-- Target: PostgreSQL 16+ (Zero floats, zero circular FKs, strict role separation)
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. Additional Runtime Roles (R2-ADJ-02, R2-ADJ-09)
--    il_erp_tier2_issue: can finalize documents via gl_posting_rules, NOT manual post_entry()
--    il_erp_shaam_worker: exclusive non-guard access to shaam_oauth_tokens & SHAAM outbox
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_tier2_issue') THEN
    CREATE ROLE il_erp_tier2_issue NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_shaam_worker') THEN
    CREATE ROLE il_erp_shaam_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

GRANT il_erp_tier2_issue, il_erp_shaam_worker TO il_erp_gateway;
GRANT USAGE ON SCHEMA ledger TO il_erp_tier2_issue, il_erp_shaam_worker;

-- ----------------------------------------------------------------------------
-- 2. Additive Ring 1 Schema Extensions (02-ring2-documents-shaam-spec.md §1.3)
-- ----------------------------------------------------------------------------
SET LOCAL ROLE il_erp_owner;

-- 2.1 tenants: e-Sign (s.18b), Delivery Note Exemption, SHAAM Union/Auth, & Form 856 metadata
ALTER TABLE ledger.tenants
  ADD COLUMN IF NOT EXISTS esign_mode TEXT NOT NULL DEFAULT 'PRINT_ONLY'
    CHECK (esign_mode IN ('PRINT_ONLY','SECURE_ONLY','CERTIFIED')),
  ADD COLUMN IF NOT EXISTS esign_ita_notice_sent_at DATE,
  ADD COLUMN IF NOT EXISTS esign_ita_notice_ref TEXT,
  ADD COLUMN IF NOT EXISTS delivery_note_exemption_ref TEXT,
  ADD COLUMN IF NOT EXISTS delivery_note_exemption_valid_until DATE,
  ADD COLUMN IF NOT EXISTS shaam_union_vat_id CHAR(9)
    CHECK (shaam_union_vat_id IS NULL OR ledger.is_valid_il_id(shaam_union_vat_id)),
  ADD COLUMN IF NOT EXISTS shaam_authorized_company_id CHAR(9)
    CHECK (shaam_authorized_company_id IS NULL OR ledger.is_valid_il_id(shaam_authorized_company_id)),
  ADD COLUMN IF NOT EXISTS payer_legal_status_856 CHAR(1) NOT NULL DEFAULT '1'
    CHECK (payer_legal_status_856 IN ('1','2','3','4','5')),
  ADD COLUMN IF NOT EXISTS form856_contact_email VARCHAR(50),
  ADD COLUMN IF NOT EXISTS form856_preparer_phone CHAR(10)
    CHECK (form856_preparer_phone IS NULL OR form856_preparer_phone ~ '^[0-9]{10}$');

-- 2.2 statutory_exports: extend export_type for FORM_856, FORM_857, FORM_102
ALTER TABLE ledger.statutory_exports
  DROP CONSTRAINT IF EXISTS statutory_exports_export_type_check;
ALTER TABLE ledger.statutory_exports
  ADD CONSTRAINT statutory_exports_export_type_check
    CHECK (export_type IN ('OPEN_FORMAT_131','PCN874','FORM_6111','FORM_856','FORM_857','FORM_102'));

-- 2.3 approval_tokens: extend action_type for Ring 2 guarded operations
ALTER TABLE ledger.approval_tokens
  DROP CONSTRAINT IF EXISTS approval_tokens_action_type_check;
ALTER TABLE ledger.approval_tokens
  ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type IN (
    'POST_ENTRY','REOPEN_PERIOD','CLOSE_YEAR','CANCEL_RECON',
    'FINALIZE_DOCUMENT','SHAAM_DECISION','OVERRIDE_CREDIT_HOLD',
    'OVERRIDE_AP_UNVERIFIED','OVERRIDE_OVER_FULFILL','OVERRIDE_WHT_RATE',
    'OVERRIDE_CASH_UNLINKED','OVERRIDE_GL_ACCOUNT','LOCK_FORM102',
    'BOUNCE_CHECK','CLAIM_DOCUMENT_ORIGINAL','VOID_ORDER'
  ));

-- ----------------------------------------------------------------------------
-- 3. 3 Global Statutory Reference Tables (No tenant_id, No RLS)
-- ----------------------------------------------------------------------------

-- #1 shaam_minimum_amounts (Israel Invoices Model thresholds by date & env)
CREATE TABLE ledger.shaam_minimum_amounts (
  id                       UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  shaam_env                TEXT        NOT NULL CHECK (shaam_env IN ('SANDBOX','PRODUCTION')),
  effective_from           DATE        NOT NULL,
  effective_to             DATE,
  min_vat_amount_agorot    BIGINT      NOT NULL CHECK (min_vat_amount_agorot > 0),
  min_net_reference_agorot BIGINT      NOT NULL CHECK (min_net_reference_agorot > 0),
  source_payload           JSONB       NOT NULL DEFAULT '{}'::jsonb,
  synced_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  EXCLUDE USING gist (shaam_env WITH =, daterange(effective_from, effective_to, '[]') WITH &&)
);

-- Seed statutory Israel Invoices Model schedule (2024: 25K, 2025: 20K, Jan-May 2026: 10K, Jun 2026+: 5K)
INSERT INTO ledger.shaam_minimum_amounts (
  shaam_env, effective_from, effective_to, min_vat_amount_agorot, min_net_reference_agorot, source_payload
) VALUES
  ('PRODUCTION', '2024-05-05', '2024-12-31', 425000, 2500000, '{"law":"Israel Invoices 2024 17%"}'::jsonb),
  ('PRODUCTION', '2025-01-01', '2025-12-31', 360000, 2000000, '{"law":"Israel Invoices 2025 18%"}'::jsonb),
  ('PRODUCTION', '2026-01-01', '2026-05-31', 180000, 1000000, '{"law":"Israel Invoices Jan-May 2026 18%"}'::jsonb),
  ('PRODUCTION', '2026-06-01', NULL,          90000,  500000, '{"law":"Israel Invoices Jun 2026+ 18%"}'::jsonb),
  ('SANDBOX',    '2024-05-05', '2024-12-31', 425000, 2500000, '{"law":"Sandbox 2024"}'::jsonb),
  ('SANDBOX',    '2025-01-01', '2025-12-31', 360000, 2000000, '{"law":"Sandbox 2025"}'::jsonb),
  ('SANDBOX',    '2026-01-01', '2026-05-31', 180000, 1000000, '{"law":"Sandbox Jan-May 2026"}'::jsonb),
  ('SANDBOX',    '2026-06-01', NULL,          90000,  500000, '{"law":"Sandbox Jun 2026+"}'::jsonb);

-- #2 cash_law_thresholds (Israeli Cash Reduction Law — Aug 2022+ thresholds)
CREATE TABLE ledger.cash_law_thresholds (
  id                       UUID    PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  deal_party_kind          TEXT    NOT NULL CHECK (deal_party_kind IN ('DEALER_ANY','TOURIST')),
  effective_from           DATE    NOT NULL,
  effective_to             DATE,
  max_cash_agorot          BIGINT  NOT NULL CHECK (max_cash_agorot > 0),
  pct_cap_bps              INTEGER NOT NULL DEFAULT 1000 CHECK (pct_cap_bps BETWEEN 1 AND 10000),
  endorsement_limit_agorot BIGINT  NOT NULL DEFAULT 1000000 CHECK (endorsement_limit_agorot > 0),
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  EXCLUDE USING gist (deal_party_kind WITH =, daterange(effective_from, effective_to, '[]') WITH &&)
);

INSERT INTO ledger.cash_law_thresholds (
  deal_party_kind, effective_from, effective_to, max_cash_agorot, pct_cap_bps, endorsement_limit_agorot
) VALUES
  ('DEALER_ANY', '2022-08-01', NULL,  600000, 1000, 1000000), -- 6,000 ILS or 10% when deal > 6,000 ILS
  ('TOURIST',    '2022-08-01', NULL, 4000000, 1000, 1000000); -- 40,000 ILS for tourist

-- #3 wht_statutory_defaults (System 1000 sections 1..6 + Form 856 statutory default rates)
CREATE TABLE ledger.wht_statutory_defaults (
  system1000_section_no     SMALLINT NOT NULL CHECK (system1000_section_no BETWEEN 1 AND 6),
  form856_deduction_code    CHAR(2)  NOT NULL,
  effective_from            DATE     NOT NULL,
  effective_to              DATE,
  rate_no_cert_pct          SMALLINT NOT NULL CHECK (rate_no_cert_pct BETWEEN 0 AND 100),
  rate_bookkeeping_only_pct SMALLINT NOT NULL CHECK (rate_bookkeeping_only_pct BETWEEN 0 AND 100),
  description_he            TEXT     NOT NULL,
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  PRIMARY KEY (system1000_section_no, form856_deduction_code, effective_from)
);

INSERT INTO ledger.wht_statutory_defaults (
  system1000_section_no, form856_deduction_code, effective_from, effective_to,
  rate_no_cert_pct, rate_bookkeeping_only_pct, description_he
) VALUES
  (1, '06', '2023-01-01', NULL, 30, 20, 'שירותים ונכסים (סעיף 1)'),
  (2, '06', '2023-01-01', NULL, 30, 20, 'עבודות בנייה והובלה (סעיף 2)'),
  (3, '02', '2023-01-01', NULL, 30, 20, 'עמלות ביטוח (סעיף 3)'),
  (4, '03', '2023-01-01', NULL, 30, 20, 'שכר סופרים/אמנים/מרצים/דירקטורים (סעיף 4)'),
  (5, '01', '2023-01-01', NULL, 25, 25, 'ריבית ושוק ההון (סעיף 5)'),
  (6, '13', '2023-01-01', NULL, 35, 35, 'דמי שכירות מקרקעין (סעיף 6)'),
  (1, '07', '2023-01-01', NULL, 25, 25, 'תושב חוץ סעיף 170 - ניכוי ע"י משלם'),
  (1, '08', '2023-01-01', NULL, 25, 25, 'תושב חוץ סעיף 170 - ניכוי ע"י בנק'),
  (5, '18', '2023-01-01', NULL, 30, 30, 'דיבידנד רגיל');

RESET ROLE;
