-- ============================================================================
-- 0033  Ring 4 — cost-adjustment ledgers, Pack C fixed assets, Pack D finance
--       ops, and the remaining v1.4 compliance tables
--       (spec 04 §2 #14, #15, #35, #38–47, #63–66; §5.1 #69–72, #77–81, #88, #90–95)
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ===========================================================================
-- Pack C — fixed assets
-- ===========================================================================

-- §2 #38 asset_categories
CREATE TABLE ledger.asset_categories (
  id                              UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  category_code                   VARCHAR(20) NOT NULL,
  category_name                   VARCHAR(60) NOT NULL,
  statutory_rate_code             VARCHAR(24) NOT NULL REFERENCES ledger.il_statutory_depreciation_rates(rate_code) ON DELETE RESTRICT,
  default_annual_rate_bps         INTEGER NOT NULL CHECK (default_annual_rate_bps BETWEEN 0 AND 10000),
  asset_cost_gl_account_id        UUID NOT NULL,
  accum_depr_gl_account_id        UUID NOT NULL,
  depr_expense_gl_account_id      UUID NOT NULL,
  capital_gain_loss_gl_account_id UUID NOT NULL,
  is_active                       BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, category_code),
  FOREIGN KEY (tenant_id, asset_cost_gl_account_id)        REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, accum_depr_gl_account_id)        REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, depr_expense_gl_account_id)      REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, capital_gain_loss_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #39 fixed_assets
CREATE TABLE ledger.fixed_assets (
  id                                      UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                               UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  asset_no                                VARCHAR(20) NOT NULL,
  asset_name                              VARCHAR(80) NOT NULL,
  serial_or_plate_no                      VARCHAR(30),
  category_id                             UUID NOT NULL,
  is_opening_cutover                      BOOLEAN NOT NULL DEFAULT false,
  acquisition_date                        DATE NOT NULL,
  in_service_date                         DATE NOT NULL,
  cost_ex_vat_agorot                      BIGINT NOT NULL CHECK (cost_ex_vat_agorot > 0),
  non_deductible_vat_capitalized_agorot   BIGINT NOT NULL DEFAULT 0 CHECK (non_deductible_vat_capitalized_agorot >= 0),
  total_depreciable_cost_agorot           BIGINT GENERATED ALWAYS AS (cost_ex_vat_agorot + non_deductible_vat_capitalized_agorot) STORED,
  acq_vat_deductible_num                  SMALLINT NOT NULL DEFAULT 1 CHECK (acq_vat_deductible_num >= 0),
  acq_vat_deductible_den                  SMALLINT NOT NULL DEFAULT 1 CHECK (acq_vat_deductible_den > 0 AND acq_vat_deductible_num <= acq_vat_deductible_den),
  acq_input_vat_regime                    TEXT NOT NULL DEFAULT 'FULL_DEDUCTIBLE' CHECK (acq_input_vat_regime IN ('FULL_DEDUCTIBLE','PARTIAL_REG18','BLOCKED_REG14','EXEMPT_ACQUISITION')),
  tax_salvage_value_agorot                BIGINT NOT NULL DEFAULT 0 CHECK (tax_salvage_value_agorot = 0),
  book_salvage_value_agorot               BIGINT NOT NULL DEFAULT 0 CHECK (book_salvage_value_agorot >= 0),
  annual_rate_bps                         INTEGER NOT NULL CHECK (annual_rate_bps BETWEEN 0 AND 10000),
  rate_override_basis                     VARCHAR(80),
  opening_accumulated_depreciation_agorot BIGINT NOT NULL DEFAULT 0 CHECK (opening_accumulated_depreciation_agorot >= 0),
  accumulated_depreciation_agorot         BIGINT NOT NULL DEFAULT 0 CHECK (accumulated_depreciation_agorot >= 0),
  depreciated_through                     DATE,
  status                                  TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','ACTIVE','FULLY_DEPRECIATED','DISPOSED','WRITTEN_OFF')),
  disposal_date                           DATE,
  disposal_proceeds_ex_vat_agorot         BIGINT CHECK (disposal_proceeds_ex_vat_agorot IS NULL OR disposal_proceeds_ex_vat_agorot >= 0),
  disposal_document_id                    UUID,
  disposal_document_line_id               UUID,
  disposal_je_id                          UUID,
  disposal_je_mode                        TEXT GENERATED ALWAYS AS ('ASSET_DISPOSAL') STORED,
  activation_approval_token_id            UUID,
  activation_approval_token_id_action     TEXT GENERATED ALWAYS AS ('ACTIVATE_FIXED_ASSET') STORED,
  disposal_approval_token_id              UUID,
  disposal_approval_token_id_action       TEXT GENERATED ALWAYS AS ('DISPOSE_FIXED_ASSET') STORED,
  revision                                BIGINT NOT NULL DEFAULT 0,
  created_by                              UUID NOT NULL,
  created_at                              TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, asset_no),
  FOREIGN KEY (tenant_id, category_id) REFERENCES ledger.asset_categories(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, disposal_document_id, disposal_document_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, disposal_je_id, disposal_je_mode) REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, activation_approval_token_id, activation_approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, disposal_approval_token_id, disposal_approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (in_service_date >= acquisition_date),
  CHECK (accumulated_depreciation_agorot <= cost_ex_vat_agorot + non_deductible_vat_capitalized_agorot),
  CHECK (opening_accumulated_depreciation_agorot = 0 OR is_opening_cutover),
  CHECK ((disposal_document_id IS NULL) = (disposal_document_line_id IS NULL)),
  CHECK (status NOT IN ('DISPOSED','WRITTEN_OFF') OR (disposal_date IS NOT NULL AND disposal_je_id IS NOT NULL AND disposal_approval_token_id IS NOT NULL)),
  CHECK (status = 'DRAFT' OR is_opening_cutover OR activation_approval_token_id IS NOT NULL)
);

-- ===========================================================================
-- Pack B — landed-cost allocations + Pack A cost-adjustment ledgers
-- ===========================================================================

-- §2 #35 import_cost_allocations
CREATE TABLE ledger.import_cost_allocations (
  id                              UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  import_case_id                  UUID NOT NULL,
  cost_line_id                    UUID NOT NULL,
  allocation_stage                TEXT NOT NULL CHECK (allocation_stage IN ('ESTIMATED','FINAL_TRUEUP','SUPPLEMENTARY')),
  cost_layer_id                   UUID,
  avg_item_id                     UUID,
  avg_valuation_pool              TEXT CHECK (avg_valuation_pool IS NULL OR avg_valuation_pool IN ('NON_BONDED','BONDED')),
  fixed_asset_id                  UUID,
  allocation_weight_num           BIGINT NOT NULL CHECK (allocation_weight_num > 0),
  allocated_agorot                BIGINT NOT NULL,
  capitalized_to_inventory_agorot BIGINT NOT NULL DEFAULT 0,
  expensed_to_cogs_agorot         BIGINT NOT NULL DEFAULT 0,
  expensed_to_other_agorot        BIGINT NOT NULL DEFAULT 0,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, import_case_id) REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_case_id, cost_line_id) REFERENCES ledger.import_case_cost_lines(tenant_id, import_case_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cost_layer_id) REFERENCES ledger.inventory_cost_layers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, avg_item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, fixed_asset_id) REFERENCES ledger.fixed_assets(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((avg_item_id IS NULL) = (avg_valuation_pool IS NULL)),
  CHECK (num_nonnulls(cost_layer_id, avg_item_id, fixed_asset_id) = 1),
  CHECK (capitalized_to_inventory_agorot + expensed_to_cogs_agorot + expensed_to_other_agorot = allocated_agorot)
);
CREATE UNIQUE INDEX uq_ica_target ON ledger.import_cost_allocations
  (tenant_id, cost_line_id, allocation_stage, COALESCE(cost_layer_id, avg_item_id, fixed_asset_id), COALESCE(avg_valuation_pool, ''));

-- §2 #14 inventory_layer_cost_adjustments (append-only; deferred value_asof >= 0 trigger in Pack A migration)
CREATE TABLE ledger.inventory_layer_cost_adjustments (
  id                        UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  cost_layer_id             UUID NOT NULL,
  effective_date            DATE NOT NULL,
  source_kind               TEXT NOT NULL CHECK (source_kind IN ('LANDED_TRUEUP','PPV','NEG_BACKLOG','RECOST','NRV')),
  delta_value_agorot        BIGINT NOT NULL CHECK (delta_value_agorot <> 0),
  import_cost_allocation_id UUID,
  nrv_writedown_id          UUID,
  source_document_line_id   UUID,
  je_id                     UUID,
  created_by                UUID NOT NULL,
  created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, cost_layer_id) REFERENCES ledger.inventory_cost_layers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_cost_allocation_id) REFERENCES ledger.import_cost_allocations(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, nrv_writedown_id) REFERENCES ledger.inventory_nrv_writedowns(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_document_line_id) REFERENCES ledger.document_lines(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, je_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (source_kind <> 'LANDED_TRUEUP' OR import_cost_allocation_id IS NOT NULL),
  CHECK (source_kind <> 'NRV' OR (nrv_writedown_id IS NOT NULL AND delta_value_agorot < 0))
);
CREATE INDEX ix_layer_adj_asof ON ledger.inventory_layer_cost_adjustments (tenant_id, cost_layer_id, effective_date);

-- §2 #15 inventory_avg_cost_ledger (append-only)
CREATE TABLE ledger.inventory_avg_cost_ledger (
  id                    UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id             UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id               UUID NOT NULL,
  valuation_pool        TEXT NOT NULL CHECK (valuation_pool IN ('NON_BONDED','BONDED')),
  event_date            DATE NOT NULL,
  event_seq             BIGINT NOT NULL CHECK (event_seq > 0),
  movement_id           UUID,
  layer_adjustment_id   UUID,
  delta_qty_scaled4     BIGINT NOT NULL,
  delta_value_agorot    BIGINT NOT NULL,
  post_qty_scaled4      BIGINT NOT NULL,
  post_value_agorot     BIGINT NOT NULL CHECK (post_value_agorot >= 0 OR post_qty_scaled4 < 0),
  post_unit_cost_micros BIGINT NOT NULL CHECK (post_unit_cost_micros >= 0),
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, item_id, valuation_pool, event_seq),
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, movement_id, item_id, valuation_pool) REFERENCES ledger.inventory_movements(tenant_id, id, item_id, valuation_pool) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, layer_adjustment_id) REFERENCES ledger.inventory_layer_cost_adjustments(tenant_id, id) ON DELETE RESTRICT,
  CHECK (num_nonnulls(movement_id, layer_adjustment_id) = 1)
);
CREATE UNIQUE INDEX uq_avg_ledger_movement ON ledger.inventory_avg_cost_ledger (tenant_id, movement_id) WHERE movement_id IS NOT NULL;

-- §2 #40 fixed_asset_sources
CREATE TABLE ledger.fixed_asset_sources (
  id                                    UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                             UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  fixed_asset_id                        UUID NOT NULL,
  source_document_id                    UUID,
  source_document_line_id               UUID,
  customs_declaration_id                UUID,
  capitalized_net_agorot                BIGINT NOT NULL CHECK (capitalized_net_agorot >= 0),
  capitalized_non_deductible_vat_agorot BIGINT NOT NULL DEFAULT 0 CHECK (capitalized_non_deductible_vat_agorot >= 0),
  created_at                            TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, fixed_asset_id) REFERENCES ledger.fixed_assets(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_document_id, source_document_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customs_declaration_id) REFERENCES ledger.customs_declarations(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((source_document_id IS NULL) = (source_document_line_id IS NULL)),
  CHECK (num_nonnulls(source_document_line_id, customs_declaration_id) = 1),
  CHECK (capitalized_net_agorot + capitalized_non_deductible_vat_agorot > 0)
);

-- §2 #41 depreciation_runs
CREATE TABLE ledger.depreciation_runs (
  id                                UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                         UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  fiscal_year_id                    UUID NOT NULL,
  fiscal_period_id                  UUID NOT NULL,
  period_from                       DATE NOT NULL,
  period_to                         DATE NOT NULL,
  status                            TEXT NOT NULL DEFAULT 'PREVIEW' CHECK (status IN ('PREVIEW','POSTED','REVERSED')),
  total_depreciation_agorot         BIGINT NOT NULL DEFAULT 0 CHECK (total_depreciation_agorot >= 0),
  depreciation_je_id                UUID,
  depreciation_je_mode              TEXT GENERATED ALWAYS AS ('DEPRECIATION') STORED,
  approval_token_id                 UUID,
  approval_token_id_action          TEXT GENERATED ALWAYS AS ('POST_DEPRECIATION_RUN') STORED,
  reversal_je_id                    UUID,
  reversal_approval_token_id        UUID,
  reversal_approval_token_id_action TEXT GENERATED ALWAYS AS ('REVERSE_DEPRECIATION_RUN') STORED,
  revision                          BIGINT NOT NULL DEFAULT 0,
  posted_by                         UUID,
  posted_at                         TIMESTAMPTZ,
  reversed_by                       UUID,
  reversed_at                       TIMESTAMPTZ,
  created_at                        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, fiscal_year_id) REFERENCES ledger.fiscal_years(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, fiscal_year_id, fiscal_period_id) REFERENCES ledger.fiscal_periods(tenant_id, fiscal_year_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, depreciation_je_id, depreciation_je_mode) REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reversal_je_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reversal_approval_token_id, reversal_approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, posted_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reversed_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (period_to >= period_from AND EXTRACT(YEAR FROM period_from) = EXTRACT(YEAR FROM period_to)),
  CHECK (status = 'PREVIEW' OR (depreciation_je_id IS NOT NULL AND approval_token_id IS NOT NULL AND posted_by IS NOT NULL AND posted_at IS NOT NULL)),
  CHECK (status <> 'REVERSED' OR (reversal_je_id IS NOT NULL AND reversal_approval_token_id IS NOT NULL AND reversed_by IS NOT NULL AND reversed_at IS NOT NULL))
);
CREATE UNIQUE INDEX uq_depr_run_period ON ledger.depreciation_runs (tenant_id, fiscal_period_id) WHERE status = 'POSTED';

-- §2 #42 depreciation_lines
CREATE TABLE ledger.depreciation_lines (
  id                  UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id           UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  depreciation_run_id UUID,
  fixed_asset_id      UUID NOT NULL,
  line_kind           TEXT NOT NULL DEFAULT 'PERIODIC_RUN' CHECK (line_kind IN ('PERIODIC_RUN','DISPOSAL_PARTIAL')),
  period_from         DATE NOT NULL,
  period_to           DATE NOT NULL,
  days_in_period      SMALLINT NOT NULL CHECK (days_in_period > 0),
  days_in_year        SMALLINT NOT NULL CHECK (days_in_year IN (365,366)),
  depreciation_agorot BIGINT NOT NULL CHECK (depreciation_agorot >= 0),
  accum_after_agorot  BIGINT NOT NULL,
  nbv_after_agorot    BIGINT NOT NULL CHECK (nbv_after_agorot >= 0),
  reversed_at         TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, depreciation_run_id) REFERENCES ledger.depreciation_runs(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, fixed_asset_id) REFERENCES ledger.fixed_assets(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((line_kind = 'PERIODIC_RUN') = (depreciation_run_id IS NOT NULL)),
  CHECK (period_to >= period_from AND days_in_period = (period_to - period_from + 1))
);
CREATE UNIQUE INDEX uq_depr_line_run_asset ON ledger.depreciation_lines (tenant_id, depreciation_run_id, fixed_asset_id) WHERE depreciation_run_id IS NOT NULL AND reversed_at IS NULL;
CREATE UNIQUE INDEX uq_depr_line_disposal ON ledger.depreciation_lines (tenant_id, fixed_asset_id) WHERE line_kind = 'DISPOSAL_PARTIAL' AND reversed_at IS NULL;

-- ===========================================================================
-- Pack D — finance ops
-- ===========================================================================

-- §2 #43 loans
CREATE TABLE ledger.loans (
  id                                UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                         UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  loan_no                           VARCHAR(30) NOT NULL,
  loan_kind                         TEXT NOT NULL DEFAULT 'BANK_LOAN' CHECK (loan_kind IN ('BANK_LOAN','NON_BANK_LOAN','IMPORT_FINANCING','EMPLOYEE_LOAN_3T')),
  loan_name                         VARCHAR(60) NOT NULL,
  lender_name                       VARCHAR(60) NOT NULL,
  bank_account_id                   UUID,
  currency_code                     CHAR(3) NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  principal_original_minor          BIGINT NOT NULL CHECK (principal_original_minor > 0),
  opening_remaining_principal_minor BIGINT CHECK (opening_remaining_principal_minor IS NULL OR opening_remaining_principal_minor BETWEEN 0 AND principal_original_minor),
  principal_gl_account_id           UUID NOT NULL,
  short_term_maturity_gl_account_id UUID,
  interest_expense_gl_account_id    UUID NOT NULL,
  linkage_income_gl_account_id      UUID,
  fee_gl_account_id                 UUID,
  linkage_type                      TEXT NOT NULL CHECK (linkage_type IN ('UNLINKED_PRIME','FIXED_ILS','CPI_LINKED','FX_LINKED')),
  start_date                        DATE NOT NULL,
  maturity_date                     DATE NOT NULL,
  origination_je_id                 UUID,
  status                            TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','PAID_OFF','REFINANCED')),
  revision                          BIGINT NOT NULL DEFAULT 0,
  created_by                        UUID NOT NULL,
  created_at                        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, loan_no),
  FOREIGN KEY (tenant_id, bank_account_id) REFERENCES ledger.bank_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, principal_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, short_term_maturity_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, interest_expense_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, linkage_income_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, fee_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, origination_je_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (maturity_date > start_date),
  CHECK (linkage_type NOT IN ('CPI_LINKED','FX_LINKED') OR linkage_income_gl_account_id IS NOT NULL),
  CHECK (linkage_type <> 'FX_LINKED' OR currency_code <> 'ILS')
);

-- §2 #44 loan_amortization_lines
CREATE TABLE ledger.loan_amortization_lines (
  id                        UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  loan_id                   UUID NOT NULL,
  installment_no            SMALLINT NOT NULL CHECK (installment_no > 0),
  due_date                  DATE NOT NULL,
  principal_minor           BIGINT NOT NULL CHECK (principal_minor >= 0),
  interest_minor            BIGINT NOT NULL DEFAULT 0 CHECK (interest_minor >= 0),
  linkage_diff_minor        BIGINT NOT NULL DEFAULT 0,
  fee_minor                 BIGINT NOT NULL DEFAULT 0 CHECK (fee_minor >= 0),
  total_payment_minor       BIGINT GENERATED ALWAYS AS (principal_minor + interest_minor + linkage_diff_minor + fee_minor) STORED,
  actual_payment_date       DATE,
  actual_principal_minor    BIGINT CHECK (actual_principal_minor IS NULL OR actual_principal_minor >= 0),
  actual_interest_minor     BIGINT CHECK (actual_interest_minor IS NULL OR actual_interest_minor >= 0),
  actual_linkage_diff_minor BIGINT,
  actual_fee_minor          BIGINT CHECK (actual_fee_minor IS NULL OR actual_fee_minor >= 0),
  payment_fx_rate_micros    BIGINT CHECK (payment_fx_rate_micros IS NULL OR payment_fx_rate_micros > 0),
  fx_rate_unit              SMALLINT CHECK (fx_rate_unit IS NULL OR fx_rate_unit IN (1,100,1000)),
  principal_base_agorot     BIGINT,
  interest_base_agorot      BIGINT,
  linkage_base_agorot       BIGINT,
  fee_base_agorot           BIGINT,
  fx_diff_agorot            BIGINT,
  status                    TEXT NOT NULL DEFAULT 'PLANNED' CHECK (status IN ('PLANNED','POSTED','RECONCILED','DEFERRED_SKIPPED')),
  payment_je_id             UUID,
  payment_je_mode           TEXT GENERATED ALWAYS AS ('LOAN_REPAYMENT') STORED,
  approval_token_id         UUID,
  approval_token_id_action  TEXT GENERATED ALWAYS AS ('POST_LOAN_INSTALLMENT') STORED,
  revision                  BIGINT NOT NULL DEFAULT 0,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, loan_id, installment_no),
  UNIQUE (tenant_id, loan_id, id),
  FOREIGN KEY (tenant_id, loan_id) REFERENCES ledger.loans(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, payment_je_id, payment_je_mode) REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  CHECK (principal_minor + interest_minor + linkage_diff_minor + fee_minor > 0),
  CHECK ((payment_fx_rate_micros IS NULL) = (fx_rate_unit IS NULL)),
  CHECK (status NOT IN ('POSTED','RECONCILED') OR (payment_je_id IS NOT NULL AND approval_token_id IS NOT NULL AND actual_payment_date IS NOT NULL))
);

-- §2 #45 deferral_schedules
CREATE TABLE ledger.deferral_schedules (
  id                                    UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                             UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  schedule_no                           VARCHAR(20) NOT NULL,
  deferral_kind                         TEXT NOT NULL CHECK (deferral_kind IN ('PREPAID_EXPENSE','DEFERRED_REVENUE')),
  is_opening_cutover                    BOOLEAN NOT NULL DEFAULT false,
  source_document_id                    UUID,
  source_document_line_id               UUID,
  source_je_id                          UUID,
  balance_sheet_gl_account_id           UUID NOT NULL,
  pnl_gl_account_id                     UUID NOT NULL,
  total_amount_agorot                   BIGINT NOT NULL CHECK (total_amount_agorot > 0),
  opening_recognized_agorot             BIGINT NOT NULL DEFAULT 0 CHECK (opening_recognized_agorot >= 0 AND opening_recognized_agorot < total_amount_agorot),
  start_date                            DATE NOT NULL,
  end_date                              DATE NOT NULL,
  periods_count                         SMALLINT NOT NULL CHECK (periods_count BETWEEN 2 AND 120),
  status                                TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','COMPLETED','CANCELLED')),
  cancellation_mode                     TEXT CHECK (cancellation_mode IS NULL OR cancellation_mode IN ('ACCELERATE_TO_PNL','OFFSET_BY_CREDIT_DOC')),
  cancellation_je_id                    UUID,
  cancellation_approval_token_id        UUID,
  cancellation_approval_token_id_action TEXT GENERATED ALWAYS AS ('CANCEL_DEFERRAL') STORED,
  created_by                            UUID NOT NULL,
  created_at                            TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, schedule_no),
  FOREIGN KEY (tenant_id, source_document_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_document_id, source_document_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_je_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, balance_sheet_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, pnl_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cancellation_je_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cancellation_approval_token_id, cancellation_approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (end_date >= start_date),
  CHECK (is_opening_cutover OR num_nonnulls(source_document_id, source_je_id) = 1),
  CHECK (opening_recognized_agorot = 0 OR is_opening_cutover),
  CHECK (status <> 'CANCELLED' OR (cancellation_mode IS NOT NULL AND cancellation_approval_token_id IS NOT NULL))
);

-- §2 #46 deferral_schedule_lines
CREATE TABLE ledger.deferral_schedule_lines (
  id                       UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  deferral_schedule_id     UUID NOT NULL,
  line_seq                 SMALLINT NOT NULL CHECK (line_seq > 0),
  fiscal_period_id         UUID,
  recognition_date         DATE NOT NULL,
  amount_agorot            BIGINT NOT NULL CHECK (amount_agorot > 0),
  recognition_je_id        UUID,
  recognition_je_mode      TEXT GENERATED ALWAYS AS ('ACCRUAL') STORED,
  approval_token_id        UUID,
  approval_token_id_action TEXT GENERATED ALWAYS AS ('POST_DEFERRAL_LINE') STORED,
  status                   TEXT NOT NULL DEFAULT 'PLANNED' CHECK (status IN ('PLANNED','POSTED','CANCELLED')),
  revision                 BIGINT NOT NULL DEFAULT 0,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, deferral_schedule_id, line_seq),
  FOREIGN KEY (tenant_id, deferral_schedule_id) REFERENCES ledger.deferral_schedules(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, fiscal_period_id) REFERENCES ledger.fiscal_periods(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, recognition_je_id, recognition_je_mode) REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  CHECK (status <> 'POSTED' OR (fiscal_period_id IS NOT NULL AND recognition_je_id IS NOT NULL AND approval_token_id IS NOT NULL))
);

-- §2 #47 payroll_batches
CREATE TABLE ledger.payroll_batches (
  id                                UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                         UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  fiscal_period_id                  UUID NOT NULL,
  payroll_year                      SMALLINT NOT NULL CHECK (payroll_year BETWEEN 2000 AND 2100),
  payroll_month                     SMALLINT NOT NULL CHECK (payroll_month BETWEEN 1 AND 12),
  batch_kind                        TEXT NOT NULL DEFAULT 'REGULAR' CHECK (batch_kind IN ('REGULAR','ADVANCE','SUPPLEMENTARY','BONUS_SEVERANCE')),
  batch_seq                         SMALLINT NOT NULL DEFAULT 1 CHECK (batch_seq > 0),
  source_payroll_system             VARCHAR(30) NOT NULL,
  employee_count                    INTEGER NOT NULL CHECK (employee_count >= 0),
  gross_wages_agorot                BIGINT NOT NULL CHECK (gross_wages_agorot >= 0),
  employer_ni_agorot                BIGINT NOT NULL DEFAULT 0 CHECK (employer_ni_agorot >= 0),
  employee_ni_agorot                BIGINT NOT NULL DEFAULT 0 CHECK (employee_ni_agorot >= 0),
  employee_health_agorot            BIGINT NOT NULL DEFAULT 0 CHECK (employee_health_agorot >= 0),
  employee_income_tax_102_agorot    BIGINT NOT NULL DEFAULT 0 CHECK (employee_income_tax_102_agorot >= 0),
  employer_pension_agorot           BIGINT NOT NULL DEFAULT 0 CHECK (employer_pension_agorot >= 0),
  employee_pension_agorot           BIGINT NOT NULL DEFAULT 0 CHECK (employee_pension_agorot >= 0),
  employer_severance_agorot         BIGINT NOT NULL DEFAULT 0 CHECK (employer_severance_agorot >= 0),
  employee_study_fund_agorot        BIGINT NOT NULL DEFAULT 0 CHECK (employee_study_fund_agorot >= 0),
  employer_study_fund_agorot        BIGINT NOT NULL DEFAULT 0 CHECK (employer_study_fund_agorot >= 0),
  employee_loan_3t_agorot           BIGINT NOT NULL DEFAULT 0 CHECK (employee_loan_3t_agorot >= 0),
  other_deductions_agorot           BIGINT NOT NULL DEFAULT 0,
  other_deductions_gl_account_id    UUID,
  net_wages_payable_agorot          BIGINT NOT NULL CHECK (net_wages_payable_agorot >= 0),
  file_sha256                       BYTEA NOT NULL CHECK (octet_length(file_sha256) = 32),
  payroll_je_id                     UUID,
  payroll_je_mode                   TEXT GENERATED ALWAYS AS ('PAYROLL') STORED,
  reversal_je_id                    UUID,
  status                            TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','POSTED','REVERSED')),
  approval_token_id                 UUID,
  approval_token_id_action          TEXT GENERATED ALWAYS AS ('POST_PAYROLL_BATCH') STORED,
  reversal_approval_token_id        UUID,
  reversal_approval_token_id_action TEXT GENERATED ALWAYS AS ('REVERSE_PAYROLL_BATCH') STORED,
  created_by                        UUID NOT NULL,
  posted_by                         UUID,
  posted_at                         TIMESTAMPTZ,
  reversed_by                       UUID,
  reversed_at                       TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, payroll_year, payroll_month, batch_kind, batch_seq),
  FOREIGN KEY (tenant_id, fiscal_period_id) REFERENCES ledger.fiscal_periods(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, other_deductions_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, payroll_je_id, payroll_je_mode) REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reversal_je_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reversal_approval_token_id, reversal_approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, posted_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reversed_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (gross_wages_agorot - employee_income_tax_102_agorot - employee_ni_agorot - employee_health_agorot - employee_pension_agorot
         - employee_study_fund_agorot - employee_loan_3t_agorot - other_deductions_agorot = net_wages_payable_agorot),
  CHECK (other_deductions_agorot = 0 OR other_deductions_gl_account_id IS NOT NULL),
  CHECK (status <> 'POSTED' OR (payroll_je_id IS NOT NULL AND posted_by IS NOT NULL AND posted_at IS NOT NULL AND approval_token_id IS NOT NULL)),
  CHECK (status <> 'REVERSED' OR (reversal_je_id IS NOT NULL AND reversed_by IS NOT NULL AND reversed_at IS NOT NULL))
);
CREATE UNIQUE INDEX uq_payroll_sha256 ON ledger.payroll_batches (tenant_id, file_sha256) WHERE status <> 'REVERSED';
CREATE UNIQUE INDEX uq_payroll_regular_month ON ledger.payroll_batches (tenant_id, payroll_year, payroll_month) WHERE batch_kind = 'REGULAR' AND status = 'POSTED';

-- §2 #66 payroll_batch_lines
CREATE TABLE ledger.payroll_batch_lines (
  id                 UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  payroll_batch_id   UUID NOT NULL,
  line_seq           INTEGER NOT NULL CHECK (line_seq > 0),
  payroll_component  TEXT NOT NULL CHECK (payroll_component IN ('GROSS_WAGES','NET_WAGES','EMPLOYER_NI','EMPLOYEE_NI','EMPLOYEE_HEALTH','INCOME_TAX_102','EMPLOYER_PENSION','EMPLOYEE_PENSION','EMPLOYER_SEVERANCE','EMPLOYEE_STUDY_FUND','EMPLOYER_STUDY_FUND','EMPLOYEE_LOAN_3T','OTHER_DEDUCTION')),
  gl_account_id      UUID NOT NULL,
  dimension_value_id UUID,
  employee_loan_id   UUID,
  side               TEXT NOT NULL CHECK (side IN ('DEBIT','CREDIT')),
  amount_agorot      BIGINT NOT NULL CHECK (amount_agorot > 0),
  description        VARCHAR(60),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, payroll_batch_id, line_seq),
  FOREIGN KEY (tenant_id, payroll_batch_id) REFERENCES ledger.payroll_batches(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, dimension_value_id) REFERENCES ledger.dimension_values(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, employee_loan_id) REFERENCES ledger.loans(tenant_id, id) ON DELETE RESTRICT,
  CHECK (payroll_component <> 'EMPLOYEE_LOAN_3T' OR employee_loan_id IS NOT NULL),
  CHECK (employee_loan_id IS NULL OR payroll_component = 'EMPLOYEE_LOAN_3T')
);

-- §5.1 #69 payroll_import_templates
CREATE TABLE ledger.payroll_import_templates (
  id                     UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  template_code          VARCHAR(30) NOT NULL,
  vendor_name            VARCHAR(50) NOT NULL CHECK (vendor_name IN ('Hilan','Malam','Michpal','Synel','Har-Gal','Oketz','Shiklulit')),
  file_format            TEXT NOT NULL CHECK (file_format IN ('CSV','TXT_FIXED','XLSX','MOVEIN','FNC')),
  encoding               TEXT NOT NULL DEFAULT 'UTF8' CHECK (encoding IN ('UTF8','CP862_VISUAL','WINDOWS_1255','ISO_8859_8')),
  column_map_jsonb       JSONB NOT NULL CHECK (column_map_jsonb->>'schema_version' = '1.0' AND jsonb_typeof(column_map_jsonb) = 'object'),
  component_gl_map_jsonb JSONB NOT NULL CHECK (jsonb_typeof(component_gl_map_jsonb) = 'object'),
  is_active              BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, template_code)
);

-- §2 #64 budgets
CREATE TABLE ledger.budgets (
  id             UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  budget_code    VARCHAR(20) NOT NULL,
  budget_name    VARCHAR(60) NOT NULL,
  fiscal_year_id UUID NOT NULL,
  version_no     SMALLINT NOT NULL DEFAULT 1 CHECK (version_no > 0),
  status         TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','APPROVED','ARCHIVED')),
  approved_by    UUID,
  approved_at    TIMESTAMPTZ,
  created_by     UUID NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, budget_code, fiscal_year_id, version_no),
  UNIQUE (tenant_id, id, fiscal_year_id),
  FOREIGN KEY (tenant_id, fiscal_year_id) REFERENCES ledger.fiscal_years(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approved_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
  CHECK (status = 'DRAFT' OR approved_by IS NOT NULL)
);

-- §2 #65 budget_lines (period must belong to the budget's fiscal year)
CREATE TABLE ledger.budget_lines (
  id                   UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  budget_id            UUID NOT NULL,
  fiscal_year_id       UUID NOT NULL,
  fiscal_period_id     UUID NOT NULL,
  gl_account_id        UUID NOT NULL,
  dimension_value_id   UUID,
  budget_amount_agorot BIGINT NOT NULL,
  notes                VARCHAR(100),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, budget_id, fiscal_year_id) REFERENCES ledger.budgets(tenant_id, id, fiscal_year_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, fiscal_year_id, fiscal_period_id) REFERENCES ledger.fiscal_periods(tenant_id, fiscal_year_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, dimension_value_id) REFERENCES ledger.dimension_values(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_budget_line ON ledger.budget_lines (tenant_id, budget_id, fiscal_period_id, gl_account_id, dimension_value_id) NULLS NOT DISTINCT;

-- §2 #63 rma_orders (Pack A)
CREATE TABLE ledger.rma_orders (
  id            UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id     UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  rma_no        VARCHAR(20) NOT NULL,
  customer_id   UUID NOT NULL,
  warehouse_id  UUID NOT NULL,
  item_id       UUID NOT NULL,
  serial_no     VARCHAR(50),
  qty_scaled4   BIGINT NOT NULL CHECK (qty_scaled4 > 0),
  rma_kind      TEXT NOT NULL CHECK (rma_kind IN ('REPAIR_CUSTOMER_OWNED','WARRANTY_REPLACE','RETURN_CREDIT')),
  status        TEXT NOT NULL DEFAULT 'RECEIVED' CHECK (status IN ('RECEIVED','IN_DIAGNOSIS','REPAIRED','SHIPPED_BACK','CREDITED','CLOSED')),
  source_doc_id UUID,
  return_doc_id UUID,
  notes         VARCHAR(140),
  created_by    UUID NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, rma_no),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, warehouse_id) REFERENCES ledger.warehouses(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_doc_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, return_doc_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (status <> 'CREDITED' OR rma_kind = 'RETURN_CREDIT')
);

-- ===========================================================================
-- v1.4 Pack B compliance (REG-15 / REG-16)
-- ===========================================================================

-- §5.1 #70 importer_authorizations
CREATE TABLE ledger.importer_authorizations (
  id                         UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  auth_kind                  TEXT NOT NULL CHECK (auth_kind IN ('CUSTOMS_BROKER_POA_168','ANNUAL_IMPORTER_DECLARATION')),
  customs_broker_supplier_id UUID,
  auth_ref_no                VARCHAR(60) NOT NULL,
  smart_card_cert_ref        TEXT NOT NULL CHECK (btrim(smart_card_cert_ref) <> ''),
  valid_from                 DATE NOT NULL,
  valid_to                   DATE NOT NULL,
  attachment_scan_job_id     UUID,
  retain_until               DATE NOT NULL,
  alert_30d_sent_at          TIMESTAMPTZ,
  alert_7d_sent_at           TIMESTAMPTZ,
  status                     TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','EXPIRED','REVOKED')),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customs_broker_supplier_id) REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  CHECK (valid_to >= valid_from),
  CHECK (auth_kind <> 'CUSTOMS_BROKER_POA_168' OR customs_broker_supplier_id IS NOT NULL),
  CHECK (status <> 'ACTIVE' OR (smart_card_cert_ref IS NOT NULL AND btrim(smart_card_cert_ref) <> '')),
  CHECK (retain_until >= (make_date(EXTRACT(YEAR FROM valid_to)::int, 12, 31) + INTERVAL '7 years')::date)
);

-- §5.1 #71 product_compliance_files
CREATE TABLE ledger.product_compliance_files (
  id                                         UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                                  UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id                                    UUID NOT NULL,
  model_family_code                          VARCHAR(40),
  product_category                           TEXT NOT NULL DEFAULT 'GENERAL' CHECK (product_category IN ('GENERAL','CLEANING','CHEMICAL','COSMETICS','ELECTRICAL','TOYS','OTHER')),
  official_standard_no                       VARCHAR(40),
  import_group                               SMALLINT NOT NULL CHECK (import_group BETWEEN 1 AND 4),
  compliance_route                           TEXT NOT NULL CHECK (compliance_route IN ('ISRAELI','CASSIS','EU','TRADITIONAL_DECLARATION','EXEMPT')),
  eu_code_65_used                            BOOLEAN NOT NULL DEFAULT false,
  is_consumer_marketable                     BOOLEAN NOT NULL DEFAULT true,
  customs_exemption_code                     VARCHAR(10),
  approved_lab_id                            UUID REFERENCES ledger.approved_standards_labs(id) ON DELETE RESTRICT,
  eu_group1_approver_code                    VARCHAR(10) CHECK (eu_group1_approver_code IS NULL OR eu_group1_approver_code IN ('24','3')),
  approver_code                              VARCHAR(10) CHECK (approver_code IS NULL OR approver_code IN ('24','3')),
  lab_test_cert_attachment_id                UUID,
  sii_approval_code                          VARCHAR(60),
  matam_approval_ref                         VARCHAR(60),
  eu_conformity_alternative                  TEXT CHECK (eu_conformity_alternative IS NULL OR eu_conformity_alternative IN ('EU_MARKET_FREE_CIRCULATION','EU_DOC_EN_STANDARD','PRODUCER_DECLARATION')),
  doc_or_alternative_attachment_id           UUID,
  exemption_legal_basis                      VARCHAR(120),
  eu_directives                              TEXT[] NOT NULL DEFAULT '{}',
  fifth_schedule_conditions_jsonb            JSONB NOT NULL DEFAULT '{}'::jsonb,
  manufacturer_name                          VARCHAR(80) NOT NULL,
  manufacturer_address                       VARCHAR(160) NOT NULL,
  manufacturer_contact                       VARCHAR(80) NOT NULL,
  origin_country_code                        CHAR(2) NOT NULL,
  israeli_or_cassis_test_cert_id             UUID,
  eu_free_circulation_evidence_attachment_id UUID,
  doc_file_attachment_id                     UUID,
  producer_declaration_attachment_id         UUID,
  importer_declaration_kind                  TEXT CHECK (importer_declaration_kind IS NULL OR importer_declaration_kind IN ('2V_A','2V_B','2V_B1')),
  importer_declaration_attachment_id         UUID,
  product_label_photo_attachment_id          UUID,
  conformity_evidence_attachment_id          UUID,
  hebrew_label_attachment_id                 UUID NOT NULL,
  distribution_channels_jsonb                JSONB,
  audit_ready                                BOOLEAN NOT NULL DEFAULT false,
  formulation_version                        VARCHAR(30) NOT NULL DEFAULT 'v1',
  valid_from                                 DATE NOT NULL,
  valid_until                                DATE,
  status                                     TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','NEEDS_RENEWAL','REQUIRES_RECERTIFICATION','EXPIRED','SUSPENDED')),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  CHECK (valid_until IS NULL OR valid_until >= valid_from),
  -- (1) no code 65 in group 1
  CHECK (import_group <> 1 OR (eu_code_65_used = false AND customs_exemption_code IS DISTINCT FROM '65')),
  -- (2) group 1 EU route = EU_NO_CODE_65
  CHECK (import_group <> 1 OR compliance_route <> 'EU' OR (eu_code_65_used = false AND approved_lab_id IS NOT NULL
         AND eu_group1_approver_code IN ('24','3') AND lab_test_cert_attachment_id IS NOT NULL
         AND matam_approval_ref IS NOT NULL AND btrim(matam_approval_ref) <> '')),
  -- (3) group 1 Israeli/CASSIS
  CHECK (import_group <> 1 OR compliance_route NOT IN ('ISRAELI','CASSIS') OR (israeli_or_cassis_test_cert_id IS NOT NULL
         AND sii_approval_code IS NOT NULL AND approver_code IN ('24','3') AND matam_approval_ref IS NOT NULL AND btrim(matam_approval_ref) <> '')),
  CHECK (import_group <> 1 OR compliance_route IN ('ISRAELI','CASSIS','EU')),
  -- (4) Israeli / CASSIS declarations
  CHECK (compliance_route NOT IN ('ISRAELI','CASSIS') OR (importer_declaration_kind IN ('2V_A','2V_B')
         AND importer_declaration_attachment_id IS NOT NULL AND israeli_or_cassis_test_cert_id IS NOT NULL)),
  -- (5) EU route
  CHECK (compliance_route <> 'EU' OR (importer_declaration_kind = '2V_B1' AND importer_declaration_attachment_id IS NOT NULL)),
  CHECK (compliance_route <> 'EU' OR product_category <> 'CLEANING' OR (fifth_schedule_conditions_jsonb IS NOT NULL AND fifth_schedule_conditions_jsonb <> '{}'::jsonb)),
  CHECK (import_group <> 2 OR compliance_route <> 'EU' OR doc_or_alternative_attachment_id IS NOT NULL),
  CHECK (NOT eu_code_65_used OR (compliance_route = 'EU' AND import_group IN (2,3) AND eu_conformity_alternative IS NOT NULL AND (
         (eu_conformity_alternative = 'EU_MARKET_FREE_CIRCULATION' AND eu_free_circulation_evidence_attachment_id IS NOT NULL)
      OR (eu_conformity_alternative = 'EU_DOC_EN_STANDARD' AND doc_file_attachment_id IS NOT NULL)
      OR (eu_conformity_alternative = 'PRODUCER_DECLARATION' AND producer_declaration_attachment_id IS NOT NULL)))),
  -- (6) traditional / exempt
  CHECK (compliance_route <> 'TRADITIONAL_DECLARATION' OR (importer_declaration_kind IN ('2V_A','2V_B') AND importer_declaration_attachment_id IS NOT NULL)),
  CHECK (compliance_route <> 'EXEMPT' OR (exemption_legal_basis IS NOT NULL AND length(btrim(exemption_legal_basis)) >= 5)),
  -- (7) group 4 never to consumers
  CHECK (import_group <> 4 OR is_consumer_marketable = false),
  -- (8) audit-ready completeness
  CHECK (NOT audit_ready OR (status = 'ACTIVE' AND model_family_code IS NOT NULL AND btrim(model_family_code) <> ''
         AND product_label_photo_attachment_id IS NOT NULL AND conformity_evidence_attachment_id IS NOT NULL
         AND hebrew_label_attachment_id IS NOT NULL AND distribution_channels_jsonb IS NOT NULL))
);

-- §5.1 #95 product_compliance_shipments
CREATE TABLE ledger.product_compliance_shipments (
  id                               UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                        UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  compliance_file_id               UUID NOT NULL,
  import_case_id                   UUID NOT NULL,
  commercial_invoice_attachment_id UUID NOT NULL,
  commercial_invoice_doc_id        UUID,
  commercial_invoice_doc_type      CHAR(3) GENERATED ALWAYS AS (CASE WHEN commercial_invoice_doc_id IS NOT NULL THEN '700' END) STORED,
  commercial_invoice_supplier_id   UUID,
  bl_awb_attachment_id             UUID NOT NULL,
  import_declaration_attachment_id UUID NOT NULL,
  import_declaration_id            UUID,
  created_by                       UUID NOT NULL,
  created_at                       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, compliance_file_id, import_case_id),
  FOREIGN KEY (tenant_id, compliance_file_id) REFERENCES ledger.product_compliance_files(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_case_id) REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, commercial_invoice_doc_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, commercial_invoice_doc_id, commercial_invoice_doc_type, commercial_invoice_supplier_id)
    REFERENCES ledger.documents(tenant_id, id, doc_type, supplier_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_declaration_id) REFERENCES ledger.customs_declarations(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((commercial_invoice_doc_id IS NULL) = (commercial_invoice_supplier_id IS NULL))
);

-- §5.1 #72 importer_commitment_letters
CREATE TABLE ledger.importer_commitment_letters (
  id                      UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_id             UUID NOT NULL,
  compliance_file_ids     UUID[] NOT NULL CHECK (cardinality(compliance_file_ids) >= 1),
  purchase_source_doc_ids UUID[] NOT NULL DEFAULT '{}',
  status                  TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','ISSUED','REVOKED')),
  valid_from              DATE NOT NULL,
  valid_until             DATE NOT NULL,
  signed_pdf_storage_uri  TEXT,
  pdf_sha256              BYTEA CHECK (pdf_sha256 IS NULL OR octet_length(pdf_sha256) = 32),
  issued_by               UUID NOT NULL,
  issued_at               TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, issued_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (valid_until >= valid_from),
  CHECK (status = 'DRAFT' OR cardinality(purchase_source_doc_ids) >= 1),
  CHECK (status <> 'ISSUED' OR (signed_pdf_storage_uri IS NOT NULL AND pdf_sha256 IS NOT NULL AND issued_at IS NOT NULL))
);

-- ===========================================================================
-- v1.4 Pack A compliance (REG-17 / REG-18 / REG-19 / REG-20)
-- ===========================================================================

-- §5.1 #77 poison_ledger (append-only; counterparty_id is polymorphic — trigger-validated)
CREATE TABLE ledger.poison_ledger (
  id                              UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  entry_seq                       BIGINT NOT NULL CHECK (entry_seq > 0),
  tx_date                         DATE NOT NULL,
  tx_kind                         TEXT NOT NULL CHECK (tx_kind IN ('PURCHASE_RECEIPT','SALE_DISPATCH','TRANSFER','DISPOSAL')),
  document_id                     UUID NOT NULL,
  item_id                         UUID NOT NULL,
  substance_description           VARCHAR(120) NOT NULL,
  qty_kg                          NUMERIC(14,3) NOT NULL CHECK (qty_kg > 0),
  intended_use                    VARCHAR(100) NOT NULL,
  counterparty_kind               TEXT NOT NULL CHECK (counterparty_kind IN ('SUPPLIER','CUSTOMER','INTERNAL','DISPOSAL_FACILITY')),
  counterparty_id                 UUID,
  counterparty_name               VARCHAR(80),
  counterparty_address            VARCHAR(160),
  counterparty_poison_permit_no   VARCHAR(30),
  counterparty_permit_valid_until DATE,
  created_at                      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, entry_seq),
  FOREIGN KEY (tenant_id, document_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  CHECK (counterparty_kind NOT IN ('SUPPLIER','CUSTOMER') OR (counterparty_id IS NOT NULL
         AND counterparty_name IS NOT NULL AND btrim(counterparty_name) <> ''
         AND counterparty_address IS NOT NULL AND btrim(counterparty_address) <> ''
         AND counterparty_poison_permit_no IS NOT NULL AND btrim(counterparty_poison_permit_no) <> ''))
);

-- §5.1 #78 recall_events
CREATE TABLE ledger.recall_events (
  id                               UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                        UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  recall_no                        VARCHAR(20) NOT NULL,
  mode                             TEXT NOT NULL CHECK (mode IN ('DRILL_DRY_RUN','LIVE_RECALL_FREEZE')),
  reason                           TEXT NOT NULL,
  affected_lots_count              INTEGER NOT NULL DEFAULT 0,
  affected_customers_count         INTEGER NOT NULL DEFAULT 0,
  affected_documents_count         INTEGER NOT NULL DEFAULT 0,
  frozen_qty_scaled4               BIGINT NOT NULL DEFAULT 0,
  execution_ms                     INTEGER NOT NULL CHECK (execution_ms >= 0),
  status                           TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','IN_PROGRESS','RECONCILED_CLOSED')),
  closure_approval_token_id        UUID,
  closure_approval_token_id_action TEXT GENERATED ALWAYS AS ('CLOSE_RECALL_EVENT') STORED,
  closed_by                        UUID,
  closed_at                        TIMESTAMPTZ,
  trace_manifest_jsonb             JSONB NOT NULL,
  initiated_by                     UUID NOT NULL,
  created_at                       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, recall_no),
  FOREIGN KEY (tenant_id, closure_approval_token_id, closure_approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, closed_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, initiated_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (affected_lots_count >= 0 AND affected_customers_count >= 0 AND affected_documents_count >= 0 AND frozen_qty_scaled4 >= 0),
  CHECK (status <> 'RECONCILED_CLOSED' OR (closure_approval_token_id IS NOT NULL AND closed_by IS NOT NULL AND closed_at IS NOT NULL))
);

-- §5.1 #91 recall_event_lots
CREATE TABLE ledger.recall_event_lots (
  id                           UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  recall_event_id              UUID NOT NULL,
  lot_id                       UUID NOT NULL,
  item_id                      UUID NOT NULL,
  frozen_qty_scaled4           BIGINT NOT NULL DEFAULT 0 CHECK (frozen_qty_scaled4 >= 0),
  shipped_qty_scaled4          BIGINT NOT NULL DEFAULT 0 CHECK (shipped_qty_scaled4 >= 0),
  returned_qty_scaled4         BIGINT NOT NULL DEFAULT 0 CHECK (returned_qty_scaled4 >= 0 AND returned_qty_scaled4 <= shipped_qty_scaled4),
  customer_notification_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (customer_notification_status IN ('PENDING','PARTIALLY_NOTIFIED','ALL_NOTIFIED','NOT_APPLICABLE')),
  notified_at                  TIMESTAMPTZ,
  credit_doc_id                UUID,
  created_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, recall_event_id, lot_id),
  FOREIGN KEY (tenant_id, recall_event_id) REFERENCES ledger.recall_events(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, credit_doc_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  CHECK (customer_notification_status <> 'ALL_NOTIFIED' OR notified_at IS NOT NULL)
);

-- §5.1 #79 recall_notifications
CREATE TABLE ledger.recall_notifications (
  id                  UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id           UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  recall_event_id     UUID NOT NULL,
  customer_id         UUID NOT NULL,
  shipping_address_id UUID,
  source_document_id  UUID NOT NULL,
  lot_id              UUID NOT NULL,
  shipped_qty_scaled4 BIGINT NOT NULL CHECK (shipped_qty_scaled4 > 0),
  notified_at         TIMESTAMPTZ,
  draft_return_210_id UUID,
  draft_credit_330_id UUID,
  status              TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','NOTIFIED','RETURN_ISSUED','CLOSED')),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, recall_event_id, lot_id) REFERENCES ledger.recall_event_lots(tenant_id, recall_event_id, lot_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customer_id, shipping_address_id) REFERENCES ledger.customer_addresses(tenant_id, customer_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_document_id, customer_id) REFERENCES ledger.documents(tenant_id, id, customer_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, draft_return_210_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, draft_credit_330_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  CHECK (status = 'PENDING' OR notified_at IS NOT NULL)
);

-- §5.1 #80 incoming_qc_inspections
CREATE TABLE ledger.incoming_qc_inspections (
  id                   UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  grn_document_id      UUID NOT NULL,
  grn_document_line_id UUID NOT NULL,
  lot_id               UUID NOT NULL,
  inspector_user_id    UUID NOT NULL,
  decision             TEXT NOT NULL CHECK (decision IN ('PASS','FAIL','HOLD')),
  coa_verified         BOOLEAN NOT NULL DEFAULT false,
  notes                TEXT,
  inspected_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, grn_document_id, grn_document_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, inspector_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- §5.1 #81 lot_certificates
CREATE TABLE ledger.lot_certificates (
  id                 UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  lot_id             UUID NOT NULL,
  cert_kind          TEXT NOT NULL CHECK (cert_kind IN ('COA','COC','STANDARDS_MARK')),
  issuer_name        VARCHAR(80) NOT NULL,
  cert_no            VARCHAR(50) NOT NULL,
  file_attachment_id UUID NOT NULL,
  file_sha256        BYTEA NOT NULL CHECK (octet_length(file_sha256) = 32),
  valid_until        DATE,
  uploaded_by        UUID NOT NULL,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, lot_id, cert_kind, cert_no),
  FOREIGN KEY (tenant_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, uploaded_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- §5.1 #88 tamir_filings
CREATE TABLE ledger.tamir_filings (
  id                        UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  reporting_year            SMALLINT NOT NULL CHECK (reporting_year BETWEEN 2020 AND 2100),
  filing_period             TEXT NOT NULL CHECK (filing_period IN ('H1','H2','ANNUAL_AUDITED')),
  due_date                  DATE NOT NULL,
  status                    TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','PENDING','SUBMITTED','CPA_AUDITED_FILED')),
  cpa_auditor_user_id       UUID,
  cpa_license_no            VARCHAR(30),
  cpa_opinion_attachment_id UUID,
  cpa_signed_at             TIMESTAMPTZ,
  approval_token_id         UUID,
  summary_jsonb             JSONB NOT NULL,
  file_sha256               BYTEA CHECK (file_sha256 IS NULL OR octet_length(file_sha256) = 32),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, reporting_year, filing_period),
  FOREIGN KEY (tenant_id, cpa_auditor_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((filing_period = 'H1' AND due_date = make_date(reporting_year, 7, 31))
      OR (filing_period = 'H2' AND due_date = make_date(reporting_year + 1, 1, 31))
      OR (filing_period = 'ANNUAL_AUDITED' AND due_date = make_date(reporting_year + 1, 4, 30))),
  CHECK (filing_period <> 'ANNUAL_AUDITED' OR status IN ('DRAFT','PENDING') OR (cpa_license_no IS NOT NULL AND btrim(cpa_license_no) <> ''
         AND cpa_opinion_attachment_id IS NOT NULL AND cpa_signed_at IS NOT NULL))
);

-- §5.1 #90 hazardous_waste_annual_filings
CREATE TABLE ledger.hazardous_waste_annual_filings (
  id                        UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  tax_year                  SMALLINT NOT NULL CHECK (tax_year BETWEEN 2020 AND 2100),
  reporting_period_from     DATE NOT NULL,
  reporting_period_to       DATE NOT NULL,
  due_date                  DATE NOT NULL,
  status                    TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','VALIDATED','SUBMITTED','ACKNOWLEDGED')),
  moep_payload_jsonb        JSONB NOT NULL,
  disposal_order_ids        UUID[] NOT NULL,
  total_hazardous_weight_kg NUMERIC(14,3) NOT NULL CHECK (total_hazardous_weight_kg >= 0),
  submission_receipt_ref    VARCHAR(80),
  submitted_at              TIMESTAMPTZ,
  submitted_by              UUID,
  acknowledged_at           TIMESTAMPTZ,
  file_sha256               BYTEA CHECK (file_sha256 IS NULL OR octet_length(file_sha256) = 32),
  created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, tax_year),
  FOREIGN KEY (tenant_id, submitted_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (reporting_period_from = make_date(tax_year, 1, 1) AND reporting_period_to = make_date(tax_year, 12, 31)),
  CHECK (due_date = make_date(tax_year + 1, 3, 31)),
  CHECK (status NOT IN ('SUBMITTED','ACKNOWLEDGED') OR (submission_receipt_ref IS NOT NULL AND submitted_at IS NOT NULL
         AND submitted_by IS NOT NULL AND file_sha256 IS NOT NULL)),
  CHECK (status <> 'ACKNOWLEDGED' OR acknowledged_at IS NOT NULL)
);

-- §5.1 #92 consumer_cancellation_requests (deadline + window/exception triggers in the v1.4 guard migration)
CREATE TABLE ledger.consumer_cancellation_requests (
  id                                      UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                               UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  cancellation_no                         VARCHAR(20) NOT NULL,
  source_document_id                      UUID NOT NULL,
  source_sale_line_id                     UUID,
  customer_id                             UUID NOT NULL,
  sale_date                               DATE NOT NULL,
  cancellation_window_kind                TEXT NOT NULL DEFAULT 'STANDARD_14D' CHECK (cancellation_window_kind IN ('STANDARD_14D','EXTENDED_4M')),
  extended_eligibility_class              TEXT CHECK (extended_eligibility_class IS NULL OR extended_eligibility_class IN ('SENIOR_65_PLUS','DISABILITY','NEW_IMMIGRANT')),
  consumer_eligibility_class              TEXT GENERATED ALWAYS AS (CASE WHEN cancellation_window_kind = 'STANDARD_14D' THEN 'STANDARD_14D'
                                                                         WHEN extended_eligibility_class = 'SENIOR_65_PLUS' THEN 'SENIOR_65_PLUS_4M'
                                                                         WHEN extended_eligibility_class = 'DISABILITY' THEN 'DISABILITY_4M'
                                                                         ELSE 'NEW_IMMIGRANT_OLIM_4M' END) STORED,
  conversation_evidence_ref               TEXT,
  eligibility_proof_attachment_id         UUID,
  aliyah_date                             DATE,
  delivery_or_disclosure_date             DATE NOT NULL,
  statutory_cancel_deadline               DATE NOT NULL,
  cancellation_received_at                TIMESTAMPTZ NOT NULL,
  cancellation_reason_kind                TEXT NOT NULL CHECK (cancellation_reason_kind IN ('REMORSE_NON_DEFECT','DEFECT_OR_NON_CONFORMITY','LATE_DELIVERY')),
  non_cancellable_exception               TEXT CHECK (non_cancellable_exception IS NULL OR non_cancellable_exception IN ('OPENED_SEALED_HYGIENE','PERISHABLE','CUSTOM_MADE')),
  product_statutory_cancel_exception_kind TEXT CHECK (product_statutory_cancel_exception_kind IS NULL OR product_statutory_cancel_exception_kind IN ('OPENED_SEALED_HYGIENE','PERISHABLE','CUSTOM_MADE')),
  exception_evidence_ref                  TEXT,
  deal_total_inc_vat_agorot               BIGINT NOT NULL CHECK (deal_total_inc_vat_agorot > 0),
  cancellation_fee_agorot                 BIGINT NOT NULL DEFAULT 0 CHECK (cancellation_fee_agorot >= 0),
  refund_amount_agorot                    BIGINT NOT NULL CHECK (refund_amount_agorot >= 0),
  refund_deadline_date                    DATE NOT NULL,
  refund_doc_id                           UUID,
  refund_payment_ref                      VARCHAR(80),
  refunded_at                             TIMESTAMPTZ,
  status                                  TEXT NOT NULL DEFAULT 'RECEIVED' CHECK (status IN ('RECEIVED','APPROVED_PENDING_REFUND','REFUNDED','REJECTED','REJECTED_STATUTORY_EXCEPTION','REJECTED_OUT_OF_WINDOW')),
  created_by                              UUID NOT NULL,
  created_at                              TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, cancellation_no),
  FOREIGN KEY (tenant_id, source_document_id, customer_id) REFERENCES ledger.documents(tenant_id, id, customer_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_document_id, source_sale_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, refund_doc_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((cancellation_window_kind = 'STANDARD_14D' AND extended_eligibility_class IS NULL)
      OR (cancellation_window_kind = 'EXTENDED_4M' AND extended_eligibility_class IS NOT NULL)),
  CHECK (cancellation_window_kind <> 'EXTENDED_4M' OR (conversation_evidence_ref IS NOT NULL AND btrim(conversation_evidence_ref) <> ''
         AND eligibility_proof_attachment_id IS NOT NULL)),
  CHECK (extended_eligibility_class IS DISTINCT FROM 'NEW_IMMIGRANT' OR (aliyah_date IS NOT NULL
         AND aliyah_date >= (sale_date - INTERVAL '5 years')::date AND aliyah_date <= sale_date)),
  CHECK ((cancellation_window_kind = 'STANDARD_14D' AND statutory_cancel_deadline = delivery_or_disclosure_date + 14)
      OR (cancellation_window_kind = 'EXTENDED_4M' AND statutory_cancel_deadline = (delivery_or_disclosure_date + INTERVAL '4 months')::date)),
  CHECK (status NOT IN ('APPROVED_PENDING_REFUND','REFUNDED') OR (cancellation_received_at AT TIME ZONE 'Asia/Jerusalem')::date <= statutory_cancel_deadline),
  CHECK ((cancellation_received_at AT TIME ZONE 'Asia/Jerusalem')::date <= statutory_cancel_deadline OR status = 'REJECTED_OUT_OF_WINDOW'),
  CHECK (cancellation_reason_kind <> 'REMORSE_NON_DEFECT' OR cancellation_fee_agorot <= LEAST(ROUND(deal_total_inc_vat_agorot * 0.05)::bigint, 10000)),
  CHECK (cancellation_reason_kind = 'REMORSE_NON_DEFECT' OR cancellation_fee_agorot = 0),
  CHECK (status NOT IN ('REJECTED','REJECTED_STATUTORY_EXCEPTION','REJECTED_OUT_OF_WINDOW') OR (refund_amount_agorot = 0 AND cancellation_fee_agorot = 0)),
  CHECK (status IN ('REJECTED','REJECTED_STATUTORY_EXCEPTION','REJECTED_OUT_OF_WINDOW') OR (deal_total_inc_vat_agorot - cancellation_fee_agorot = refund_amount_agorot)),
  CHECK (status <> 'REJECTED_STATUTORY_EXCEPTION' OR (non_cancellable_exception IS NOT NULL AND source_sale_line_id IS NOT NULL
         AND product_statutory_cancel_exception_kind IS NOT NULL AND product_statutory_cancel_exception_kind = non_cancellable_exception
         AND exception_evidence_ref IS NOT NULL AND btrim(exception_evidence_ref) <> '')),
  CHECK (status <> 'REFUNDED' OR (refund_doc_id IS NOT NULL AND refund_payment_ref IS NOT NULL AND refunded_at IS NOT NULL
         AND (refunded_at AT TIME ZONE 'Asia/Jerusalem')::date <= refund_deadline_date))
);

-- §5.1 #93 consumer_price_history (append-only; prior-30d guard in the v1.4 guard migration)
CREATE TABLE ledger.consumer_price_history (
  id                              UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id                         UUID NOT NULL,
  price_list_id                   UUID NOT NULL,
  price_kind                      TEXT NOT NULL CHECK (price_kind IN ('REGULAR','SALE_PROMO')),
  price_inc_vat_agorot            BIGINT NOT NULL CHECK (price_inc_vat_agorot > 0),
  effective_from                  TIMESTAMPTZ NOT NULL,
  effective_to                    TIMESTAMPTZ,
  prior_30d_lowest_regular_agorot BIGINT CHECK (prior_30d_lowest_regular_agorot IS NULL OR prior_30d_lowest_regular_agorot > 0),
  prior_regular_days_count        SMALLINT NOT NULL DEFAULT 0 CHECK (prior_regular_days_count >= 0),
  promo_campaign_id               UUID,
  recorded_by                     UUID NOT NULL,
  created_at                      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, price_list_id) REFERENCES ledger.price_lists(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, promo_campaign_id) REFERENCES ledger.promotional_campaigns(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, recorded_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (effective_to IS NULL OR effective_to > effective_from)
);
CREATE INDEX ix_cph_item_time ON ledger.consumer_price_history (tenant_id, item_id, price_list_id, effective_from);

-- §5.1 #94 packaging_exemption_tracking
CREATE TABLE ledger.packaging_exemption_tracking (
  id                              UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  tax_year                        SMALLINT NOT NULL CHECK (tax_year BETWEEN 2020 AND 2100),
  as_of_date                      DATE NOT NULL,
  gross_packaging_grams           BIGINT NOT NULL DEFAULT 0 CHECK (gross_packaging_grams >= 0),
  returns_exports_deduction_grams BIGINT NOT NULL DEFAULT 0 CHECK (returns_exports_deduction_grams >= 0),
  cumulative_packaging_grams      BIGINT GENERATED ALWAYS AS (GREATEST(0, gross_packaging_grams - returns_exports_deduction_grams)) STORED,
  exemption_threshold_grams       BIGINT NOT NULL DEFAULT 1000000 CHECK (exemption_threshold_grams = 1000000),
  is_below_1000kg_exempt          BOOLEAN GENERATED ALWAYS AS (GREATEST(0, gross_packaging_grams - returns_exports_deduction_grams) <= 1000000) STORED,
  threshold_crossed_at            TIMESTAMPTZ,
  exemption_status                TEXT NOT NULL CHECK (exemption_status IN ('EXEMPT_UNDER_1000KG','OBLIGATED_FULL','OBLIGATED_MID_YEAR_CROSSING')),
  last_source_doc_id              UUID,
  updated_at                      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, tax_year),
  FOREIGN KEY (tenant_id, last_source_doc_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((exemption_status = 'EXEMPT_UNDER_1000KG') = (GREATEST(0, gross_packaging_grams - returns_exports_deduction_grams) <= 1000000 AND threshold_crossed_at IS NULL)),
  CHECK (exemption_status <> 'OBLIGATED_MID_YEAR_CROSSING' OR threshold_crossed_at IS NOT NULL)
);

RESET ROLE;
