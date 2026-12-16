-- ============================================================================
-- il-erp-kernel | Ring 3: Open Banking & Treasury
-- Migration 0012: Ring 3 role, additive Ring 1/2 extensions, Masav return-code
--                 domain and the 3 global reference tables
-- Spec: research/05-schema/03-ring3-open-banking-treasury-spec.md (v1.4) §1.3, §2.א, §5.1
-- Binding: research/05-schema/red-team-ring3/adjudication-verdict.md (R3-ADJ-01..22)
-- Rules: additive only (no edits to 0001-0011), money as BIGINT agorot/minor,
--        zero floats, composite tenant FKs, FORCE RLS on every tenant table.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. Runtime role: il_erp_treasury_worker (spec §1.1 — the only non-guard role
--    with access to open_banking_credentials, FINANCY_PSD2 ingestion,
--    PENDING -> BOOKED transitions and global reference syncs)
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_treasury_worker') THEN
    CREATE ROLE il_erp_treasury_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

GRANT il_erp_treasury_worker TO il_erp_gateway;
GRANT USAGE ON SCHEMA ledger TO il_erp_treasury_worker;

SET LOCAL ROLE il_erp_owner;

-- ----------------------------------------------------------------------------
-- 2. tenants (Ring 1): Masav identifiers, restricted-check policy, solo mode
--    R3-ADJ-03: solo_owner_mode is one-way (true -> false only). The spec §1.3
--    routes transitions via Layer-6 tenant_mode_transitions (not built); the
--    binding verdict wins: false -> true is blocked by trigger (see 0014).
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.tenants
  ADD COLUMN IF NOT EXISTS masav_institution_code CHAR(8)
    CHECK (masav_institution_code IS NULL OR masav_institution_code ~ '^[0-9]{8}$'),
  ADD COLUMN IF NOT EXISTS masav_sender_code CHAR(5)
    CHECK (masav_sender_code IS NULL OR masav_sender_code ~ '^[0-9]{5}$'),
  ADD COLUMN IF NOT EXISTS restricted_check_policy TEXT NOT NULL DEFAULT 'WARN'
    CHECK (restricted_check_policy IN ('WARN','BLOCK_WITH_OVERRIDE')),
  ADD COLUMN IF NOT EXISTS solo_owner_mode BOOLEAN NOT NULL DEFAULT false;

-- ----------------------------------------------------------------------------
-- 3. users (Ring 1): created_by for straw-user control in DUAL mode
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.users
  ADD COLUMN IF NOT EXISTS created_by UUID;
ALTER TABLE ledger.users
  ADD CONSTRAINT fk_users_created_by
    FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT;

-- ----------------------------------------------------------------------------
-- 4. gl_accounts (Ring 1): uq_gl_id_kind + Ring 3 system roles.
--    C2: the spec's VAT_INPUT_IMPORT / VAT_INPUT_IMPORT_EQUIP / WITHHOLDING_PAYABLE
--    already exist as VAT_INPUT_IMPORT_OTHER / VAT_INPUT_IMPORT_EQUIPMENT /
--    WHT_PAYABLE (Ring 1/2). They are reused, not duplicated.
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.gl_accounts
  ADD CONSTRAINT uq_gl_id_kind UNIQUE (tenant_id, id, subledger_kind);

ALTER TABLE ledger.gl_accounts
  DROP CONSTRAINT IF EXISTS gl_accounts_system_role_check;
ALTER TABLE ledger.gl_accounts
  ADD CONSTRAINT gl_accounts_system_role_check CHECK (system_role IS NULL OR system_role IN (
    'RETAINED_EARNINGS','VAT_OUTPUT','VAT_INPUT_OTHER','VAT_INPUT_EQUIPMENT',
    'VAT_INPUT_IMPORT_OTHER','VAT_INPUT_IMPORT_EQUIPMENT','VAT_CLEARING','FX_DIFF','RECON_ADJ',
    'AR_CONTROL','AP_CONTROL','CUSTOMER_DISCOUNT_EXPENSE','SUPPLIER_DISCOUNT_INCOME',
    'PURCHASE_TAX_PAYABLE','CUSTOMER_INTEREST_INCOME','BANK_MAIN','BANK_FOREIGN','BANK_USD','BANK_EUR',
    'WHT_PAYABLE',
    -- Ring 3
    'CASH_IN_TRANSIT','MASAV_CLEARING','MASAV_DEBIT_CLEARING','SUPPLIER_ADVANCES','FX_BROKER_CLEARING',
    'BANK_FEE_EXPENSE','CASH_OVER_SHORT','POSTDATED_CHECKS_PAYABLE','WITHHOLDING_RECEIVABLE',
    'WHT_GROSS_UP_EXPENSE','INCOME_TAX_ADVANCES','INCOME_TAX_ADVANCES_PAYABLE',
    'SOCIAL_SECURITY_PAYABLE','VAT_ROUNDING'
  ));

-- ----------------------------------------------------------------------------
-- 5. journal_entries (Ring 1): Ring 3 entry modes + CHECK_MATURITY exclusion
--    from uq_je_primary_source_doc (R3-ADJ-09: several maturity postings per 420)
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.journal_entries
  DROP CONSTRAINT IF EXISTS journal_entries_entry_mode_check;
ALTER TABLE ledger.journal_entries
  ADD CONSTRAINT journal_entries_entry_mode_check CHECK (entry_mode IN (
    'GENERAL','SALES_INVOICE','SALES_CREDIT','RECEIPT','RECEIPT_REVERSAL','CASH_DISBURSEMENT',
    'CASH_DISBURSEMENT_REVERSAL','BANK_DEPOSIT','BANK_DEPOSIT_REVERSAL','SUPPLIER_INVOICE',
    'SUPPLIER_CREDIT','SELF_INVOICE','BANK_FEE_INTEREST','PAYROLL','DEPRECIATION','ACCRUAL',
    'FX_DIFF','FX_REVAL','RECON_ADJ','PARTY_TRANSFER','PARTY_NETTING','VAT_SETTLEMENT',
    'ADJUSTING','YEAR_END_CLOSE','OPENING_BALANCE','STORNO',
    -- Ring 3
    'INTER_BANK_TRANSFER','CHECK_MATURITY','CHECK_MATURITY_REVERSAL','CARD_SETTLEMENT',
    'CARD_EXPENSE','ACQUIRER_SETTLEMENT','MASAV_SETTLEMENT','TAX_ADVANCE_ACCRUAL',
    'TAX_PAYMENT','CASHBOX_VARIANCE'
  ));

DROP INDEX IF EXISTS ledger.uq_je_primary_source_doc;
CREATE UNIQUE INDEX uq_je_primary_source_doc ON ledger.journal_entries (tenant_id, source_doc_id)
  WHERE source_doc_id IS NOT NULL
    AND entry_mode NOT IN ('STORNO','RECEIPT_REVERSAL','BANK_DEPOSIT_REVERSAL',
                           'CHECK_MATURITY','CHECK_MATURITY_REVERSAL');

-- Treasury idempotency key (spec §1.3: UNIQUE (tenant_id, source_system, external_ref))
CREATE UNIQUE INDEX uq_je_treasury_external_ref ON ledger.journal_entries (tenant_id, source_system, external_ref)
  WHERE source_system LIKE 'TREASURY:%' AND external_ref IS NOT NULL;

-- ----------------------------------------------------------------------------
-- 6. sequence_counters (Ring 1): Ring 3 scopes
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.sequence_counters
  DROP CONSTRAINT IF EXISTS sequence_counters_scope_key_check;
ALTER TABLE ledger.sequence_counters
  ADD CONSTRAINT sequence_counters_scope_key_check
    CHECK (scope_key IN ('JE','RECON_INTERNAL','RECON_EXTERNAL','PAYMENT_RUN','MASAV_DEBIT_RUN'));

-- ----------------------------------------------------------------------------
-- 7. reconciliations (Ring 1): INTERNAL vs EXTERNAL layers (R3-ADJ-05/11)
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.reconciliations
  DROP CONSTRAINT IF EXISTS reconciliations_recon_scope_check;
ALTER TABLE ledger.reconciliations
  ADD CONSTRAINT reconciliations_recon_scope_check CHECK (recon_scope IN (
    'INTERNAL','EXTERNAL_BANK','EXTERNAL_CARD','EXTERNAL_BANK_ONESIDED','EXTERNAL_CARD_ONESIDED'));

ALTER TABLE ledger.reconciliations
  ADD COLUMN IF NOT EXISTS recon_layer TEXT
    GENERATED ALWAYS AS (CASE WHEN recon_scope = 'INTERNAL' THEN 'INTERNAL' ELSE 'EXTERNAL' END) STORED,
  ADD COLUMN IF NOT EXISTS origin_kind TEXT NOT NULL DEFAULT 'MANUAL'
    CHECK (origin_kind IN ('MANUAL','PAYMENT_RUN','CARD_CYCLE','ACQUIRER_BATCH','TREASURY_TRANSFER',
                           'CHECK_MATURITY','CHECK_BOUNCE','STATUTORY_PAYMENT','BANK_FEE')),
  ADD COLUMN IF NOT EXISTS origin_id UUID,
  ADD COLUMN IF NOT EXISTS approval_token_id UUID,
  ADD COLUMN IF NOT EXISTS revision BIGINT NOT NULL DEFAULT 0;

ALTER TABLE ledger.reconciliations
  ADD CONSTRAINT ck_recon_origin CHECK ((origin_kind = 'MANUAL') = (origin_id IS NULL)),
  ADD CONSTRAINT fk_recon_approval_token
    FOREIGN KEY (tenant_id, approval_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT;
CREATE UNIQUE INDEX uq_recon_approval_token ON ledger.reconciliations (tenant_id, approval_token_id)
  WHERE approval_token_id IS NOT NULL;

-- ----------------------------------------------------------------------------
-- 8. approval_tokens (Ring 1): Ring 3 action types
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.approval_tokens
  DROP CONSTRAINT IF EXISTS approval_tokens_action_type_check;
ALTER TABLE ledger.approval_tokens
  ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type IN (
    'POST_ENTRY','REOPEN_PERIOD','CLOSE_YEAR','CANCEL_RECON','FINALIZE_DOCUMENT','SHAAM_DECISION',
    'OVERRIDE_CREDIT_HOLD','OVERRIDE_AP_UNVERIFIED','OVERRIDE_OVER_FULFILL','OVERRIDE_WHT_RATE',
    'OVERRIDE_CASH_UNLINKED','OVERRIDE_GL_ACCOUNT','LOCK_FORM102','BOUNCE_CHECK',
    'CLAIM_DOCUMENT_ORIGINAL','VOID_ORDER','EXPORT_TENANT_EXIT_BUNDLE','BULK_SMALL_BALANCE_WRITEOFF',
    'NET_CUSTOMER_SUPPLIER','OVERRIDE_BELOW_COST','CLOSE_ORDER_BALANCE','APPROVE_MASAV_DEBIT_RUN',
    'POST_INVENTORY_DISPOSAL','MANAGE_FEATURE_FLAGS','MANAGE_TENANT_LIFECYCLE','OVERRIDE_STALE_INPUT_6M',
    'AUTHORIZE_PAPER_DESTRUCTION','EDITION_CHANGE','OVERRIDE_INV_TIMING_14D','TRANSMIT_OPEN_FORMAT',
    'LIFT_LEGAL_HOLD','OVERRIDE_CASH_DEAL_KIND','FILE_ANNUAL_RETURN_S131','RESIDENCY_EXCEPTION_130A2',
    -- Ring 3 (spec §1.3)
    'APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE','APPROVE_PAYMENT_RUN',
    'DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN','SETTLE_PAYMENT_RUN','APPROVE_FX_REVAL',
    'VOID_FX_REVAL','OVERRIDE_RESTRICTED_ACCOUNT','MANUAL_BANK_MATCH_OVERRIDE',
    'LINK_NON_BUSINESS_BANK_ACCOUNT','DECIDE_FEED_OVERLAP','APPROVE_RECON_RULE','VOID_MASAV_BATCH',
    'REVERSE_WHT_CROSS_YEAR','CREATE_RECON','CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON',
    'POST_TAX_ADVANCE_ACCRUAL','APPROVE_DUPLICATE_SUPPLIER_VAT','SOLO_OWNER_STEPUP'
  ));

-- ----------------------------------------------------------------------------
-- 9. payment_terms (Ring 2): "שוטף + X" conventions (R3-ADJ-20). days_offset
--    already exists (Ring 2) and is not re-added.
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.payment_terms
  ADD COLUMN IF NOT EXISTS months_offset SMALLINT NOT NULL DEFAULT 0
    CHECK (months_offset BETWEEN 0 AND 24),
  ADD COLUMN IF NOT EXISTS base_date_mode TEXT NOT NULL DEFAULT 'DOC_DATE'
    CHECK (base_date_mode IN ('DOC_DATE','ACTIVITY_DATE','RECEIVED_DATE')),
  ADD COLUMN IF NOT EXISTS term_convention TEXT NOT NULL DEFAULT 'EOM_PLUS_MONTHS_AND_DAYS'
    CHECK (term_convention IN ('EOM_PLUS_CALENDAR_DAYS','EOM_PLUS_MONTHS_AND_DAYS'));
ALTER TABLE ledger.payment_terms
  ADD CONSTRAINT ck_pt_months_basis      CHECK (basis = 'EOM_PLUS_DAYS' OR months_offset = 0),
  ADD CONSTRAINT ck_pt_months_convention CHECK (term_convention = 'EOM_PLUS_MONTHS_AND_DAYS' OR months_offset = 0),
  ADD CONSTRAINT ck_pt_immediate_days    CHECK (basis <> 'IMMEDIATE' OR days_offset = 0);

-- ----------------------------------------------------------------------------
-- 10. documents / check_lifecycle_events / document_payments (Ring 2)
--     FKs to the Ring 3 tables are added in 0013 once those tables exist.
--     C6: the conditional NOT NULLs (420 deposited_bank_account_id,
--     DEPOSITED bank_account_id, method-3 card_acquirer_id) are enforced by
--     trigger in 0014 only for tenants that have Ring 3 treasury configured.
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.documents
  ADD COLUMN IF NOT EXISTS deposited_bank_account_id UUID,
  ADD COLUMN IF NOT EXISTS cashbox_id UUID;

ALTER TABLE ledger.check_lifecycle_events
  ADD COLUMN IF NOT EXISTS bank_account_id UUID,
  ADD COLUMN IF NOT EXISTS boi_restricted_checked_at_date DATE,
  ADD COLUMN IF NOT EXISTS boi_restricted_result BOOLEAN;

ALTER TABLE ledger.document_payments
  ADD COLUMN IF NOT EXISTS card_acquirer_id UUID,
  ADD COLUMN IF NOT EXISTS emv_tx_ref VARCHAR(64),
  ADD COLUMN IF NOT EXISTS entry_mode TEXT
    CHECK (entry_mode IS NULL OR entry_mode IN ('EMV_CHIP','CONTACTLESS','ECOM_HOSTED')),
  ADD COLUMN IF NOT EXISTS psp_card_token_id UUID;
ALTER TABLE ledger.document_payments
  ADD CONSTRAINT fk_docpay_psp_card_token
    FOREIGN KEY (tenant_id, psp_card_token_id) REFERENCES ledger.psp_card_tokens(tenant_id, id) ON DELETE RESTRICT;

-- ----------------------------------------------------------------------------
-- 11. suppliers (Ring 2): duplicate active VAT id block (R3-ADJ-02).
--     Column grants + Anti-BEC trigger are installed in 0014.
-- ----------------------------------------------------------------------------
CREATE UNIQUE INDEX uq_suppliers_vat_active ON ledger.suppliers (tenant_id, vat_id)
  WHERE vat_id IS NOT NULL AND is_active;

-- ----------------------------------------------------------------------------
-- 12. withholding_tax_ledger (Ring 2): payment-run item source (R3-ADJ-08).
--     Composite FK to payment_run_items is added in 0013.
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.withholding_tax_ledger
  ADD COLUMN IF NOT EXISTS source_payment_run_item_id UUID;
ALTER TABLE ledger.withholding_tax_ledger
  ADD CONSTRAINT ck_wht_single_source
    CHECK (num_nonnulls(source_payment_line_id, source_payment_run_item_id) <= 1);
CREATE UNIQUE INDEX uq_wht_run_item ON ledger.withholding_tax_ledger (tenant_id, source_payment_run_item_id)
  WHERE source_payment_run_item_id IS NOT NULL AND reverses_ledger_id IS NULL;

-- ----------------------------------------------------------------------------
-- 13. Masav return-code domain (spec §5.2.1)
-- ----------------------------------------------------------------------------
CREATE DOMAIN ledger.masav_return_code_t AS CHAR(2)
  CHECK (VALUE ~ '^[0-9]{2}$' AND VALUE IN
    ('00','01','02','03','04','05','06','07','08','09','10','11','12','13','14','15','99'));

-- ----------------------------------------------------------------------------
-- 14. Global reference tables (no tenant_id, no RLS)
-- ----------------------------------------------------------------------------
-- #1 il_bank_directory (Bank of Israel banks & branches)
CREATE TABLE ledger.il_bank_directory (
  bank_code      SMALLINT     NOT NULL CHECK (bank_code BETWEEN 1 AND 999),
  branch_no      SMALLINT     NOT NULL CHECK (branch_no BETWEEN 0 AND 9999),
  bank_name_he   VARCHAR(60)  NOT NULL,
  branch_name_he VARCHAR(80),
  city_he        VARCHAR(40),
  bic_swift      VARCHAR(11),
  is_active      BOOLEAN      NOT NULL DEFAULT true,
  synced_at      TIMESTAMPTZ  NOT NULL,
  PRIMARY KEY (bank_code, branch_no)
);

-- #2 boi_restricted_accounts (R3-ADJ-21: no direct SELECT; is_restricted() only)
CREATE TABLE ledger.boi_restricted_accounts (
  bank_code            SMALLINT    NOT NULL,
  branch_no            SMALLINT    NOT NULL,
  account_no_norm      VARCHAR(15) NOT NULL CHECK (account_no_norm ~ '^[1-9][0-9]{0,14}$'),
  restriction_end_date DATE        NOT NULL,
  source_file_date     DATE        NOT NULL,
  synced_at            TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (bank_code, branch_no, account_no_norm)
);

-- #3 business_calendar (R3-ADJ-12/17, REG-13)
CREATE TABLE ledger.business_calendar (
  day                  DATE        PRIMARY KEY,
  is_bank_business_day BOOLEAN     NOT NULL,
  is_tax_business_day  BOOLEAN     NOT NULL,
  holiday_name_he      VARCHAR(40)
);

RESET ROLE;

-- Global table privileges: read for every runtime role except restricted list;
-- writes only by il_erp_treasury_worker / il_erp_guard.
REVOKE ALL ON ledger.il_bank_directory, ledger.boi_restricted_accounts, ledger.business_calendar FROM PUBLIC;
GRANT SELECT ON ledger.il_bank_directory, ledger.business_calendar
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor,
     il_erp_treasury_worker, il_erp_guard;
GRANT INSERT, UPDATE, DELETE ON ledger.il_bank_directory, ledger.business_calendar
  TO il_erp_treasury_worker, il_erp_guard;
GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.boi_restricted_accounts TO il_erp_treasury_worker, il_erp_guard;
