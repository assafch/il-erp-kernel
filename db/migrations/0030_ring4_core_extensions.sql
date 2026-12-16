-- ============================================================================
-- 0030  Ring 4 — additive extensions to Rings 1–3 (spec 04 §1.4)
-- ----------------------------------------------------------------------------
-- Only widens CHECK lists, adds nullable/defaulted columns and partial unique
-- indexes. Nothing here changes behaviour for a tenant that has no pack
-- enabled. Core tables get NO foreign keys into pack tables (spec line 4 and
-- REG-15: "0 Core->Pack dependencies"); the pack migrations validate those
-- references with tenant-checked triggers instead.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- Ring 1 §1.4.2 — gl_accounts.system_role
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.gl_accounts DROP CONSTRAINT gl_accounts_system_role_check;
ALTER TABLE ledger.gl_accounts ADD CONSTRAINT gl_accounts_system_role_check CHECK (
  system_role IS NULL OR system_role = ANY (ARRAY[
    'RETAINED_EARNINGS','VAT_OUTPUT','VAT_INPUT_OTHER','VAT_INPUT_EQUIPMENT','VAT_INPUT_IMPORT_OTHER',
    'VAT_INPUT_IMPORT_EQUIPMENT','VAT_CLEARING','FX_DIFF','RECON_ADJ','AR_CONTROL','AP_CONTROL',
    'CUSTOMER_DISCOUNT_EXPENSE','SUPPLIER_DISCOUNT_INCOME','PURCHASE_TAX_PAYABLE','CUSTOMER_INTEREST_INCOME',
    'BANK_MAIN','BANK_FOREIGN','BANK_USD','BANK_EUR','WHT_PAYABLE','CASH_IN_TRANSIT','MASAV_CLEARING',
    'MASAV_DEBIT_CLEARING','SUPPLIER_ADVANCES','FX_BROKER_CLEARING','BANK_FEE_EXPENSE','CASH_OVER_SHORT',
    'POSTDATED_CHECKS_PAYABLE','WITHHOLDING_RECEIVABLE','WHT_GROSS_UP_EXPENSE','INCOME_TAX_ADVANCES',
    'INCOME_TAX_ADVANCES_PAYABLE','SOCIAL_SECURITY_PAYABLE','VAT_ROUNDING',
    -- Ring 4
    'INVENTORY_NON_BONDED','INVENTORY_BONDED','INVENTORY_CHANGE_PERIODIC','GRNI_CLEARING',
    'PURCHASE_PRICE_VARIANCE','LANDED_COST_ACCRUAL','COGS_DEFAULT','INVENTORY_SHRINKAGE_ADJ',
    'INVENTORY_SCRAP_EXPENSE','INVENTORY_NRV_WRITEDOWN','ASSET_DISPOSAL_CLEARING','ASSETS_UNDER_CONSTRUCTION',
    'CUSTOMS_AUTHORITY_PAYABLE','PAYROLL_WAGES_PAYABLE','PAYROLL_TAX_102_PAYABLE','PAYROLL_PENSION_PAYABLE',
    'PAYROLL_SEVERANCE_PAYABLE','PAYROLL_STUDY_FUND_PAYABLE','PAYROLL_WAGES_EXPENSE',
    'PAYROLL_EMPLOYER_NI_EXPENSE','PAYROLL_PENSION_EXPENSE','PAYROLL_SEVERANCE_EXPENSE',
    'PAYROLL_STUDY_FUND_EXPENSE','PAYROLL_OTHER_DEDUCTIONS_CLEARING'
  ]::text[]));

-- ---------------------------------------------------------------------------
-- Ring 1 §1.4.3 — journal_entries.entry_mode (UNIQUE (tenant_id,id,entry_mode) exists)
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.journal_entries DROP CONSTRAINT journal_entries_entry_mode_check;
ALTER TABLE ledger.journal_entries ADD CONSTRAINT journal_entries_entry_mode_check CHECK (
  entry_mode = ANY (ARRAY[
    'GENERAL','SALES_INVOICE','SALES_CREDIT','RECEIPT','RECEIPT_REVERSAL','CASH_DISBURSEMENT',
    'CASH_DISBURSEMENT_REVERSAL','BANK_DEPOSIT','BANK_DEPOSIT_REVERSAL','SUPPLIER_INVOICE','SUPPLIER_CREDIT',
    'SELF_INVOICE','BANK_FEE_INTEREST','PAYROLL','DEPRECIATION','ACCRUAL','FX_DIFF','FX_REVAL','RECON_ADJ',
    'PARTY_TRANSFER','PARTY_NETTING','VAT_SETTLEMENT','ADJUSTING','YEAR_END_CLOSE','OPENING_BALANCE','STORNO',
    'INTER_BANK_TRANSFER','CHECK_MATURITY','CHECK_MATURITY_REVERSAL','CARD_SETTLEMENT','CARD_EXPENSE',
    'ACQUIRER_SETTLEMENT','MASAV_SETTLEMENT','TAX_ADVANCE_ACCRUAL','TAX_PAYMENT','CASHBOX_VARIANCE',
    -- Ring 4
    'INVENTORY_RECEIPT','INVENTORY_COGS','INVENTORY_ADJUSTMENT','INVENTORY_NRV','PERIODIC_INVENTORY_CLOSE',
    'WAREHOUSE_ASSEMBLY','LANDED_COST_ALLOCATION','IMPORT_VAT_DECLARATION','BONDED_RELEASE','ASSET_DISPOSAL',
    'LOAN_REPAYMENT','LOAN_RECLASS'
  ]::text[]));

-- ---------------------------------------------------------------------------
-- Ring 1 §1.4.4 — sequence_counters.scope_key
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.sequence_counters DROP CONSTRAINT sequence_counters_scope_key_check;
ALTER TABLE ledger.sequence_counters ADD CONSTRAINT sequence_counters_scope_key_check CHECK (
  scope_key = ANY (ARRAY['JE','RECON_INTERNAL','RECON_EXTERNAL','PAYMENT_RUN','MASAV_DEBIT_RUN','INV_MOVEMENT']::text[]));

-- ---------------------------------------------------------------------------
-- Ring 1 §1.4.5 — approval_tokens.action_type (UNIQUE (tenant_id,id,action_type) exists)
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.approval_tokens DROP CONSTRAINT approval_tokens_action_type_check;
ALTER TABLE ledger.approval_tokens ADD CONSTRAINT approval_tokens_action_type_check CHECK (
  action_type = ANY (ARRAY[
    'POST_ENTRY','REOPEN_PERIOD','CLOSE_YEAR','CANCEL_RECON','FINALIZE_DOCUMENT','SHAAM_DECISION',
    'OVERRIDE_CREDIT_HOLD','OVERRIDE_AP_UNVERIFIED','OVERRIDE_OVER_FULFILL','OVERRIDE_WHT_RATE',
    'OVERRIDE_CASH_UNLINKED','OVERRIDE_GL_ACCOUNT','LOCK_FORM102','BOUNCE_CHECK','CLAIM_DOCUMENT_ORIGINAL',
    'VOID_ORDER','EXPORT_TENANT_EXIT_BUNDLE','BULK_SMALL_BALANCE_WRITEOFF','NET_CUSTOMER_SUPPLIER',
    'OVERRIDE_BELOW_COST','CLOSE_ORDER_BALANCE','APPROVE_MASAV_DEBIT_RUN','POST_INVENTORY_DISPOSAL',
    'MANAGE_FEATURE_FLAGS','MANAGE_TENANT_LIFECYCLE','OVERRIDE_STALE_INPUT_6M','AUTHORIZE_PAPER_DESTRUCTION',
    'EDITION_CHANGE','OVERRIDE_INV_TIMING_14D','TRANSMIT_OPEN_FORMAT','LIFT_LEGAL_HOLD',
    'OVERRIDE_CASH_DEAL_KIND','FILE_ANNUAL_RETURN_S131','RESIDENCY_EXCEPTION_130A2',
    'APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE','APPROVE_PAYMENT_RUN','DISPATCH_PAYMENT_RUN',
    'APPROVE_AND_DISPATCH_PAYMENT_RUN','SETTLE_PAYMENT_RUN','APPROVE_FX_REVAL','VOID_FX_REVAL',
    'OVERRIDE_RESTRICTED_ACCOUNT','MANUAL_BANK_MATCH_OVERRIDE','LINK_NON_BUSINESS_BANK_ACCOUNT',
    'DECIDE_FEED_OVERLAP','APPROVE_RECON_RULE','VOID_MASAV_BATCH','REVERSE_WHT_CROSS_YEAR','CREATE_RECON',
    'CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON','POST_TAX_ADVANCE_ACCRUAL','APPROVE_DUPLICATE_SUPPLIER_VAT',
    'SOLO_OWNER_STEPUP',
    -- Ring 4
    'ENABLE_PACK','DISABLE_PACK','UPDATE_PACK_SETTINGS','CHANGE_INVENTORY_GL_MODE','COMPLETE_ASSEMBLY','POST_STOCK_COUNT',
    'POST_INVENTORY_NRV','POST_PERIODIC_CLOSE','POST_IMPORT_VAT','POST_BROKER_IMPORT_SETTLEMENT',
    'RELEASE_BONDED_WAREHOUSE','POST_ESTIMATED_LANDED_COST','CLOSE_IMPORT_CASE','POST_SUPPLEMENTARY_IMPORT_COST',
    'ACTIVATE_FIXED_ASSET','POST_DEPRECIATION_RUN','DISPOSE_FIXED_ASSET','REVERSE_DEPRECIATION_RUN',
    'OVERRIDE_NEGATIVE_STOCK','POST_LOAN_INSTALLMENT','POST_DEFERRAL_LINE','CANCEL_DEFERRAL',
    'POST_PAYROLL_BATCH','REVERSE_PAYROLL_BATCH','CLOSE_RECALL_EVENT'
  ]::text[]));

-- ---------------------------------------------------------------------------
-- Ring 1 §1.4.6 — statutory_exports.export_type
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.statutory_exports DROP CONSTRAINT statutory_exports_export_type_check;
ALTER TABLE ledger.statutory_exports ADD CONSTRAINT statutory_exports_export_type_check CHECK (
  export_type = ANY (ARRAY['OPEN_FORMAT_131','PCN874','FORM_6111','FORM_856','FORM_857','FORM_102',
                           'FORM_1342_ASSETS','INVENTORY_VALUATION_REPORT']::text[]));

-- ---------------------------------------------------------------------------
-- Ring 1 §1.4.1 — K / R hardening on vat_rules and journal_vat_facts (R4-ADJ-01/07)
-- K = petty-cash summary line: always OTHER, no counterparty, no allocation, no customs.
-- R = import declaration: counterparty is the customs authority (000000000) and the
--     VAT may not exceed base x rate by more than 1 ILS (PCN874 error 212).
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.vat_rules ADD CONSTRAINT ck_vat_rules_k_other
  CHECK (pcn874_tx_type IS DISTINCT FROM 'K' OR default_input_category = 'OTHER');

ALTER TABLE ledger.journal_vat_facts ADD CONSTRAINT ck_jvf_k_shape
  CHECK (pcn874_tx_type <> 'K' OR (input_category = 'OTHER' AND counterparty_vat_id = '000000000'
                                   AND allocation_number IS NULL AND customs_declaration_no IS NULL));
-- The R VAT cap holds for every tenant. The "R counterparty = 000000000" rule is
-- enforced only for Pack B tenants (trg_pack_b_jvf_r_declaration_guard, 0035):
-- existing Ring 1 tenants may carry the broker's VAT id on R facts today.
ALTER TABLE ledger.journal_vat_facts ADD CONSTRAINT ck_jvf_r_shape
  CHECK (pcn874_tx_type <> 'R' OR (base_agorot <> 0
         AND ABS(vat_total_agorot) <= ledger.round_half_up_div(ABS(base_agorot) * rate_bps_snapshot, 10000) + 100));

-- ---------------------------------------------------------------------------
-- Ring 2 §1.4.1 — one primary JE per source document; inventory JEs are extra
-- ---------------------------------------------------------------------------
DROP INDEX ledger.uq_je_primary_source_doc;
CREATE UNIQUE INDEX uq_je_primary_source_doc ON ledger.journal_entries (tenant_id, source_doc_id)
  WHERE source_doc_id IS NOT NULL AND entry_mode <> ALL (ARRAY[
    'STORNO','RECEIPT_REVERSAL','BANK_DEPOSIT_REVERSAL','CHECK_MATURITY','CHECK_MATURITY_REVERSAL',
    'INVENTORY_COGS','INVENTORY_RECEIPT','INVENTORY_ADJUSTMENT','LANDED_COST_ALLOCATION',
    'IMPORT_VAT_DECLARATION','BONDED_RELEASE','ASSET_DISPOSAL']::text[]);
CREATE UNIQUE INDEX uq_je_inventory_per_doc ON ledger.journal_entries (tenant_id, source_doc_id, entry_mode)
  WHERE source_doc_id IS NOT NULL
    AND entry_mode IN ('INVENTORY_COGS','INVENTORY_RECEIPT','INVENTORY_ADJUSTMENT','ASSET_DISPOSAL')
    AND status = 'POSTED';

-- ---------------------------------------------------------------------------
-- Ring 2 §1.4.2 — document_lines stock columns
-- (item_id / lot_id / import_case_id already exist from Ring 2; their pack
--  targets are validated by Pack A/B triggers, not FKs — see header.)
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.document_lines
  ADD COLUMN warehouse_id UUID,
  ADD COLUMN to_warehouse_id UUID,
  ADD COLUMN is_financial_credit_only BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN inventory_moved_qty_scaled4 BIGINT,
  ADD CONSTRAINT ck_dl_to_warehouse_differs CHECK (to_warehouse_id IS NULL OR to_warehouse_id IS DISTINCT FROM warehouse_id),
  ADD CONSTRAINT ck_dl_to_warehouse_needs_from CHECK (to_warehouse_id IS NULL OR warehouse_id IS NOT NULL),
  ADD CONSTRAINT ck_dl_lot_needs_item CHECK (lot_id IS NULL OR item_id IS NOT NULL);

-- vat_rule_id may be NULL only on stock documents (doc_type >= '800'), and
-- those carry no VAT. Enforced by trigger because doc_type lives on the header.
ALTER TABLE ledger.document_lines ALTER COLUMN vat_rule_id DROP NOT NULL;

CREATE FUNCTION ledger.tg_dl_vat_rule_by_doc_type()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_doc_type TEXT;
BEGIN
  SELECT d.doc_type INTO v_doc_type
    FROM ledger.documents d
   WHERE d.tenant_id = NEW.tenant_id AND d.id = NEW.document_id;
  IF v_doc_type IS NULL THEN
    RETURN NEW;  -- the composite FK reports the missing header
  END IF;
  IF v_doc_type < '800' AND NEW.vat_rule_id IS NULL THEN
    RAISE EXCEPTION 'DOCUMENT_LINE_VAT_RULE_REQUIRED: doc_type % line needs vat_rule_id', v_doc_type
      USING ERRCODE = '23502';
  END IF;
  IF v_doc_type >= '800' AND (NEW.vat_rule_id IS NOT NULL OR NEW.line_vat_agorot <> 0) THEN
    RAISE EXCEPTION 'STOCK_DOCUMENT_LINE_HAS_VAT: doc_type % lines carry no VAT rule and no VAT', v_doc_type
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_dl_vat_rule_by_doc_type
  BEFORE INSERT OR UPDATE OF vat_rule_id, line_vat_agorot, document_id ON ledger.document_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_dl_vat_rule_by_doc_type();
ALTER TABLE ledger.document_lines ENABLE ALWAYS TRIGGER trg_dl_vat_rule_by_doc_type;

-- inventory_moved_qty_scaled4 is written once, by the guard, at FINALIZED.
CREATE FUNCTION ledger.tg_dl_inventory_moved_qty_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.inventory_moved_qty_scaled4 IS NOT NULL AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'INVENTORY_MOVED_QTY_SERVER_ONLY: inventory_moved_qty_scaled4 is written by the guard'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.inventory_moved_qty_scaled4 IS DISTINCT FROM OLD.inventory_moved_qty_scaled4 THEN
    IF current_user <> 'il_erp_guard' OR OLD.inventory_moved_qty_scaled4 IS NOT NULL THEN
      RAISE EXCEPTION 'INVENTORY_MOVED_QTY_WRITE_ONCE: inventory_moved_qty_scaled4 is write-once by the guard'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  IF (NEW.warehouse_id IS DISTINCT FROM OLD.warehouse_id OR NEW.to_warehouse_id IS DISTINCT FROM OLD.to_warehouse_id
      OR NEW.is_financial_credit_only IS DISTINCT FROM OLD.is_financial_credit_only)
     AND OLD.inventory_moved_qty_scaled4 IS NOT NULL THEN
    RAISE EXCEPTION 'INVENTORY_LINE_FROZEN: stock columns of a moved line are frozen' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_dl_inventory_moved_qty_guard
  BEFORE INSERT OR UPDATE ON ledger.document_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_dl_inventory_moved_qty_guard();
ALTER TABLE ledger.document_lines ENABLE ALWAYS TRIGGER trg_dl_inventory_moved_qty_guard;

-- ---------------------------------------------------------------------------
-- Ring 2 §1.4.4 — gl_posting_rules.line_role
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.gl_posting_rules DROP CONSTRAINT gl_posting_rules_line_role_check;
ALTER TABLE ledger.gl_posting_rules ADD CONSTRAINT gl_posting_rules_line_role_check CHECK (
  line_role = ANY (ARRAY['REVENUE','SALES_DISCOUNT','PURCHASE_DISCOUNT','ROUNDING','EXPENSE','PURCHASE','COGS',
                         'INVENTORY','GRNI_CLEARING','AR','AP','CASH','CHECK_BOX','BANK_CUSTODY','CARD_CLEARING',
                         'BANK','WITHHOLDING_PAYABLE','WITHHOLDING_RECEIVABLE',
                         'LANDED_COST_ACCRUAL','ASSET_DISPOSAL_CLEARING']::text[]));

-- ---------------------------------------------------------------------------
-- Ring 2 §1.4.5 — customers default price list code + default discount
-- (code, not UUID, so it survives the yearly price-list version change;
--  existence of a SALES price list with that code is checked by a Pack A trigger)
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.customers
  ADD COLUMN default_price_list_code VARCHAR(20),
  ADD COLUMN default_discount_bps INTEGER NOT NULL DEFAULT 0
    CONSTRAINT ck_customers_default_discount_bps CHECK (default_discount_bps BETWEEN 0 AND 10000);

-- ---------------------------------------------------------------------------
-- Ring 3 §1.4.1 — bank_feed_tx_claims: loans and payroll as claim owners
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.bank_feed_tx_claims
  ADD COLUMN loan_amortization_line_id UUID,
  ADD COLUMN loan_id UUID,
  ADD COLUMN payroll_batch_id UUID;

ALTER TABLE ledger.bank_feed_tx_claims DROP CONSTRAINT bank_feed_tx_claims_claim_kind_check;
ALTER TABLE ledger.bank_feed_tx_claims ADD CONSTRAINT bank_feed_tx_claims_claim_kind_check CHECK (
  claim_kind = ANY (ARRAY['PAYMENT_RUN_SETTLEMENT','PAYMENT_ITEM_SETTLEMENT','PAYMENT_ITEM_RETURN','CARD_CYCLE',
                          'ACQUIRER_BATCH','TREASURY_SRC','TREASURY_DST','STATUTORY_PAYMENT','CHECK_MATURITY',
                          'CHECK_BOUNCE','BANK_FEE','MANUAL_GL','MASAV_DEBIT_RUN_SETTLEMENT','MASAV_DEBIT_ITEM_RETURN',
                          'LOAN_REPAYMENT','LOAN_DRAWDOWN','PAYROLL_WAGES_BATCH']::text[]));

ALTER TABLE ledger.bank_feed_tx_claims DROP CONSTRAINT ck_claim_single_owner;
ALTER TABLE ledger.bank_feed_tx_claims ADD CONSTRAINT ck_claim_single_owner CHECK (
  num_nonnulls(payment_run_id, payment_run_item_id, card_billing_cycle_id, acquirer_batch_id, treasury_transfer_id,
               statutory_payment_id, check_id, journal_entry_id, masav_debit_run_id, masav_debit_run_item_id,
               loan_amortization_line_id, loan_id, payroll_batch_id) = 1);

-- the new kinds must name their owner; the existing ck_claim_kind_owner keeps
-- covering the Ring 3 kinds (it is an OR-list, so new kinds need their own arm)
ALTER TABLE ledger.bank_feed_tx_claims ADD CONSTRAINT ck_claim_kind_owner_r4 CHECK (
  (claim_kind <> 'LOAN_REPAYMENT' OR loan_amortization_line_id IS NOT NULL)
  AND (claim_kind <> 'LOAN_DRAWDOWN' OR loan_id IS NOT NULL)
  AND (claim_kind <> 'PAYROLL_WAGES_BATCH' OR (payroll_batch_id IS NOT NULL AND claimed_signed_minor < 0))
  AND (loan_amortization_line_id IS NULL OR claim_kind = 'LOAN_REPAYMENT')
  AND (loan_id IS NULL OR claim_kind = 'LOAN_DRAWDOWN')
  AND (payroll_batch_id IS NULL OR claim_kind = 'PAYROLL_WAGES_BATCH'));

-- one active claim per loan line / loan drawdown; payroll may be split over
-- several transfers (capped by trigger in the Pack D migration)
CREATE UNIQUE INDEX uq_claim_loan_line_active ON ledger.bank_feed_tx_claims (tenant_id, loan_amortization_line_id)
  WHERE status = 'ACTIVE' AND loan_amortization_line_id IS NOT NULL;
CREATE UNIQUE INDEX uq_claim_loan_active ON ledger.bank_feed_tx_claims (tenant_id, loan_id)
  WHERE status = 'ACTIVE' AND loan_id IS NOT NULL;
DROP INDEX ledger.uq_claim_owner;
CREATE UNIQUE INDEX uq_claim_owner ON ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind,
  payment_run_id, payment_run_item_id, card_billing_cycle_id, acquirer_batch_id, treasury_transfer_id,
  statutory_payment_id, check_id, journal_entry_id, masav_debit_run_id, masav_debit_run_item_id,
  loan_amortization_line_id, loan_id, payroll_batch_id) NULLS NOT DISTINCT
  WHERE status = 'ACTIVE';

-- the new kinds need the check_maturity/manual arms of ck_claim_kind_owner to
-- stay satisfiable: that constraint lists Ring 3 kinds only, so rebuild it with
-- the Ring 4 arms appended.
DO $$
DECLARE
  v_def TEXT;
BEGIN
  SELECT pg_get_constraintdef(oid) INTO v_def
    FROM pg_constraint
   WHERE conrelid = 'ledger.bank_feed_tx_claims'::regclass AND conname = 'ck_claim_kind_owner';
  -- strip the outer "CHECK (" ... ")" and OR the Ring 4 arms in
  v_def := regexp_replace(v_def, '^CHECK \((.*)\)$', '\1');
  EXECUTE 'ALTER TABLE ledger.bank_feed_tx_claims DROP CONSTRAINT ck_claim_kind_owner';
  EXECUTE format('ALTER TABLE ledger.bank_feed_tx_claims ADD CONSTRAINT ck_claim_kind_owner CHECK ((%s) OR '
    || '((claim_kind = ''LOAN_REPAYMENT'') AND (loan_amortization_line_id IS NOT NULL)) OR '
    || '((claim_kind = ''LOAN_DRAWDOWN'') AND (loan_id IS NOT NULL)) OR '
    || '((claim_kind = ''PAYROLL_WAGES_BATCH'') AND (payroll_batch_id IS NOT NULL)))', v_def);
END $$;

-- ---------------------------------------------------------------------------
-- Ring 3 §1.4.2 — reconciliations.origin_kind
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.reconciliations DROP CONSTRAINT reconciliations_origin_kind_check;
ALTER TABLE ledger.reconciliations ADD CONSTRAINT reconciliations_origin_kind_check CHECK (
  origin_kind = ANY (ARRAY['MANUAL','PAYMENT_RUN','CARD_CYCLE','ACQUIRER_BATCH','TREASURY_TRANSFER','CHECK_MATURITY',
                           'CHECK_BOUNCE','STATUTORY_PAYMENT','BANK_FEE','FX_REVAL',
                           'LOAN_REPAYMENT','LOAN_DRAWDOWN','PAYROLL_WAGES_BATCH']::text[]));

-- ---------------------------------------------------------------------------
-- Ring 3 §1.4.4 — cashflow_forecast_items superseded by a loan line
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.cashflow_forecast_items ADD COLUMN superseded_by_loan_line_id UUID;
ALTER TABLE ledger.cashflow_forecast_items DROP CONSTRAINT cashflow_forecast_items_check1;
ALTER TABLE ledger.cashflow_forecast_items ADD CONSTRAINT cashflow_forecast_items_check1 CHECK (
  (status = 'SUPERSEDED') = (num_nonnulls(superseded_by_document_id, superseded_by_statutory_id,
                                          superseded_by_loan_line_id) = 1));

REVOKE ALL ON FUNCTION ledger.tg_dl_vat_rule_by_doc_type() FROM PUBLIC;
REVOKE ALL ON FUNCTION ledger.tg_dl_inventory_moved_qty_guard() FROM PUBLIC;
