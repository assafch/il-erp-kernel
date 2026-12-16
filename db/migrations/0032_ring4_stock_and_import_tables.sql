-- ============================================================================
-- 0032  Ring 4 — Pack A stock ledger tables + Pack B import tables
--       (spec 04 §2 #9–26, #32–34, #36–37, #50, #55, #57; §5.1 #89; §5.2 core adds)
-- ----------------------------------------------------------------------------
-- Same conventions as 0031. Item+lot pairs carry BOTH (tenant_id,item_id)->items
-- and (tenant_id,item_id,lot_id)->inventory_lots so a NULL lot never leaves the
-- item unchecked (MATCH SIMPLE). Typed JE references pin entry_mode through a
-- generated column; token references pin action_type the same way.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- §5.2 REG-16 / REG-18 additive core columns (nullable or defaulted: no-op for
-- tenants without packs)
ALTER TABLE ledger.tenants
  ADD COLUMN standards_breach_of_trust_until DATE,
  ADD COLUMN proper_importer_reg_no VARCHAR(40);
ALTER TABLE ledger.suppliers
  ADD COLUMN avl_status TEXT NOT NULL DEFAULT 'UNAPPROVED'
    CHECK (avl_status IN ('APPROVED','PROBATION','SUSPENDED','UNAPPROVED')),
  ADD COLUMN avl_valid_until DATE,
  ADD COLUMN last_vendor_audit_date DATE,
  ADD COLUMN vendor_iso_cert_ref VARCHAR(60);

-- ===========================================================================
-- Pack B heads that Pack A rows reference
-- ===========================================================================

-- §2 #32 import_cases
CREATE TABLE ledger.import_cases (
  id                            UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                     UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  import_no                     VARCHAR(20) NOT NULL,
  supplier_id                   UUID NOT NULL,
  customs_broker_supplier_id    UUID,
  incoterms                     TEXT NOT NULL CHECK (incoterms IN ('EXW','FCA','FOB','CFR','CIF','DAP','DDP')),
  origin_country_code           CHAR(2) NOT NULL CHECK (origin_country_code ~ '^[A-Z]{2}$'),
  trade_agreement               TEXT NOT NULL DEFAULT 'NONE' CHECK (trade_agreement IN ('NONE','EU_EUR1','US_FTA','UK_FTA','OTHER_FTA')),
  transport_doc_kind            TEXT CHECK (transport_doc_kind IS NULL OR transport_doc_kind IN ('BL','AWB')),
  transport_doc_no              VARCHAR(40),
  bl_awb_attachment_id          UUID,
  origin_proof_attachment_id    UUID,
  currency_code                 CHAR(3) NOT NULL REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  destination_warehouse_id      UUID NOT NULL,
  status                        TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','IN_TRANSIT','BONDED_STORED','CLEARED_PROVISIONAL','CLOSED_FINAL','CLOSED_SUPPLEMENTED','CANCELLED')),
  fob_total_fx_minor            BIGINT NOT NULL DEFAULT 0 CHECK (fob_total_fx_minor >= 0),
  fob_total_base_agorot         BIGINT NOT NULL DEFAULT 0 CHECK (fob_total_base_agorot >= 0),
  estimated_landed_costs_agorot BIGINT NOT NULL DEFAULT 0 CHECK (estimated_landed_costs_agorot >= 0),
  actual_landed_costs_agorot    BIGINT NOT NULL DEFAULT 0 CHECK (actual_landed_costs_agorot >= 0),
  landed_cost_trueup_je_id      UUID,
  closed_by                     UUID,
  closed_at                     TIMESTAMPTZ,
  approval_token_id             UUID,
  approval_token_id_action      TEXT GENERATED ALWAYS AS ('CLOSE_IMPORT_CASE') STORED,
  revision                      BIGINT NOT NULL DEFAULT 0,
  created_by                    UUID NOT NULL,
  created_at                    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, import_no),
  FOREIGN KEY (tenant_id, supplier_id)                REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customs_broker_supplier_id) REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, destination_warehouse_id)   REFERENCES ledger.warehouses(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, landed_cost_trueup_je_id)   REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, closed_by)                  REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)                 REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (status IN ('DRAFT','CANCELLED') OR trade_agreement = 'NONE' OR origin_proof_attachment_id IS NOT NULL),
  CHECK (status IN ('DRAFT','CANCELLED') OR (transport_doc_kind IS NOT NULL AND transport_doc_no IS NOT NULL AND bl_awb_attachment_id IS NOT NULL)),
  CHECK ((closed_by IS NULL) = (closed_at IS NULL))
);

-- §2 #50 import_case_documents
CREATE TABLE ledger.import_case_documents (
  tenant_id      UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  import_case_id UUID NOT NULL,
  document_id    UUID NOT NULL,
  link_role      TEXT NOT NULL CHECK (link_role IN ('PURCHASE_ORDER','GOODS_RECEIPT','SUPPLIER_INVOICE','BROKER_BILL','FREIGHT_BILL')),
  linked_by      UUID NOT NULL,
  linked_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, import_case_id, document_id),
  FOREIGN KEY (tenant_id, import_case_id) REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, document_id)    REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, linked_by)      REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #9 inventory_lots
CREATE TABLE ledger.inventory_lots (
  id                UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id           UUID NOT NULL,
  lot_no            VARCHAR(30) NOT NULL,
  manufactured_date DATE,
  expiry_date       DATE,
  supplier_lot_no   VARCHAR(30),
  import_case_id    UUID,
  qc_status         TEXT NOT NULL DEFAULT 'RELEASED' CHECK (qc_status IN ('QUARANTINE','RELEASED','REJECTED','RECALL_HOLD','EXPIRED_BLOCKED')),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, item_id, lot_no),
  UNIQUE (tenant_id, item_id, id),
  FOREIGN KEY (tenant_id, item_id)        REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_case_id) REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT,
  CHECK (expiry_date IS NULL OR manufactured_date IS NULL OR expiry_date >= manufactured_date)
);

-- §2 #36 bonded_warehouse_releases
CREATE TABLE ledger.bonded_warehouse_releases (
  id                         UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  import_case_id             UUID NOT NULL,
  release_no                 VARCHAR(20) NOT NULL,
  release_date               DATE NOT NULL,
  from_warehouse_id          UUID NOT NULL,
  from_wh_kind               TEXT GENERATED ALWAYS AS ('BONDED') STORED,
  to_warehouse_id            UUID NOT NULL,
  to_wh_kind                 TEXT GENERATED ALWAYS AS ('REGULAR') STORED,
  duty_settlement_mode       TEXT NOT NULL DEFAULT 'CUSTOMS_BROKER_AP' CHECK (duty_settlement_mode IN ('CUSTOMS_BROKER_AP','DIRECT_CUSTOMS_PAYABLE')),
  broker_supplier_id         UUID,
  duty_paid_agorot           BIGINT NOT NULL DEFAULT 0 CHECK (duty_paid_agorot >= 0),
  purchase_tax_paid_agorot   BIGINT NOT NULL DEFAULT 0 CHECK (purchase_tax_paid_agorot >= 0),
  other_release_costs_agorot BIGINT NOT NULL DEFAULT 0 CHECK (other_release_costs_agorot >= 0),
  release_je_id              UUID,
  release_je_mode            TEXT GENERATED ALWAYS AS ('BONDED_RELEASE') STORED,
  approval_token_id          UUID,
  approval_token_id_action   TEXT GENERATED ALWAYS AS ('RELEASE_BONDED_WAREHOUSE') STORED,
  status                     TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','RELEASED','CANCELLED')),
  revision                   BIGINT NOT NULL DEFAULT 0,
  released_by                UUID,
  released_at                TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, release_no),
  UNIQUE (tenant_id, id, import_case_id),
  FOREIGN KEY (tenant_id, import_case_id)                  REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, from_warehouse_id, from_wh_kind) REFERENCES ledger.warehouses(tenant_id, id, warehouse_kind) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, to_warehouse_id, to_wh_kind)     REFERENCES ledger.warehouses(tenant_id, id, warehouse_kind) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, broker_supplier_id)              REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, release_je_id, release_je_mode)  REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, released_by)                     REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (duty_settlement_mode <> 'CUSTOMS_BROKER_AP' OR broker_supplier_id IS NOT NULL),
  CHECK ((released_by IS NULL) = (released_at IS NULL))
);

-- §2 #33 customs_declarations (REG-15; freeze/reconcile triggers in the Pack B migration)
CREATE TABLE ledger.customs_declarations (
  id                           UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  declaration_no               VARCHAR(14) NOT NULL CHECK (ledger.il_customs_decl_ok(declaration_no)),
  declaration_no_9             CHAR(9) GENERATED ALWAYS AS (RIGHT(declaration_no, 9)) STORED,
  declaration_kind             TEXT NOT NULL CHECK (declaration_kind IN ('HOME_USE','BOND_ENTRY','EX_BOND_RELEASE')),
  importer_vat_id              CHAR(9) NOT NULL CHECK (importer_vat_id ~ '^[0-9]{9}$'),
  declaration_date             DATE NOT NULL,
  import_case_id               UUID NOT NULL,
  trade_agreement              TEXT NOT NULL DEFAULT 'NONE' CHECK (trade_agreement IN ('NONE','EU_EUR1','US_FTA','UK_FTA','OTHER_FTA')),
  transport_doc_kind           TEXT NOT NULL CHECK (transport_doc_kind IN ('BL','AWB')),
  transport_doc_no             VARCHAR(40) NOT NULL,
  bl_awb_attachment_id         UUID NOT NULL,
  origin_proof_attachment_id   UUID,
  bonded_release_id            UUID,
  customs_exchange_rate_micros BIGINT NOT NULL CHECK (customs_exchange_rate_micros > 0),
  customs_taxable_base_agorot  BIGINT NOT NULL CHECK (customs_taxable_base_agorot >= 0),
  duty_agorot                  BIGINT NOT NULL DEFAULT 0 CHECK (duty_agorot >= 0),
  purchase_tax_agorot          BIGINT NOT NULL DEFAULT 0 CHECK (purchase_tax_agorot >= 0),
  import_vat_agorot            BIGINT NOT NULL DEFAULT 0 CHECK (import_vat_agorot >= 0),
  import_vat_rule_id           UUID,
  input_category               TEXT NOT NULL DEFAULT 'OTHER' CHECK (input_category IN ('OTHER','EQUIPMENT')),
  settlement_mode              TEXT NOT NULL CHECK (settlement_mode IN ('CUSTOMS_BROKER_AP','DIRECT_CUSTOMS_PAYABLE')),
  broker_supplier_id           UUID,
  broker_doc_type_gen          CHAR(3) GENERATED ALWAYS AS (CASE WHEN linked_broker_document_id IS NOT NULL THEN '700' END) STORED,
  linked_broker_document_id    UUID,
  attachment_scan_job_id       UUID NOT NULL,
  retain_until                 DATE NOT NULL,
  import_vat_je_id             UUID,
  import_vat_je_mode_gen       TEXT GENERATED ALWAYS AS (CASE WHEN import_vat_je_id IS NOT NULL THEN 'IMPORT_VAT_DECLARATION' END) STORED,
  approval_token_id            UUID,
  approval_token_id_action     TEXT GENERATED ALWAYS AS ('POST_IMPORT_VAT') STORED,
  status                       TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','POSTED','CANCELLED')),
  revision                     BIGINT NOT NULL DEFAULT 0,
  posted_by                    UUID,
  posted_at                    TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, import_case_id)                        REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, bonded_release_id, import_case_id)     REFERENCES ledger.bonded_warehouse_releases(tenant_id, id, import_case_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_vat_je_id, import_vat_je_mode_gen) REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_vat_rule_id)                    REFERENCES ledger.vat_rules(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, broker_supplier_id)                    REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, linked_broker_document_id, broker_doc_type_gen, broker_supplier_id)
                                                                 REFERENCES ledger.documents(tenant_id, id, doc_type, supplier_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, posted_by)                             REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (retain_until >= (make_date(EXTRACT(YEAR FROM declaration_date)::int, 12, 31) + INTERVAL '7 years')::date),
  CHECK (trade_agreement = 'NONE' OR origin_proof_attachment_id IS NOT NULL),
  CHECK ((declaration_kind = 'EX_BOND_RELEASE') = (bonded_release_id IS NOT NULL)),
  CHECK (declaration_kind <> 'BOND_ENTRY' OR (import_vat_agorot = 0 AND duty_agorot = 0 AND purchase_tax_agorot = 0)),
  CHECK (settlement_mode <> 'CUSTOMS_BROKER_AP' OR broker_supplier_id IS NOT NULL),
  CHECK (linked_broker_document_id IS NULL OR settlement_mode = 'CUSTOMS_BROKER_AP'),
  CHECK (linked_broker_document_id IS NULL OR broker_supplier_id IS NOT NULL),
  CHECK (import_vat_agorot = 0 OR (customs_taxable_base_agorot > 0 AND import_vat_rule_id IS NOT NULL)),
  CHECK ((posted_by IS NULL) = (posted_at IS NULL))
);
CREATE UNIQUE INDEX uq_cdecl_no9 ON ledger.customs_declarations (tenant_id, declaration_no_9) WHERE status <> 'CANCELLED';
CREATE UNIQUE INDEX uq_cdecl_bonded_rel ON ledger.customs_declarations (tenant_id, bonded_release_id) WHERE bonded_release_id IS NOT NULL AND status <> 'CANCELLED';
CREATE UNIQUE INDEX uq_cdecl_broker_doc ON ledger.customs_declarations (tenant_id, linked_broker_document_id) WHERE linked_broker_document_id IS NOT NULL AND status <> 'CANCELLED';

-- §5.1 #89 customs_declaration_lines
CREATE TABLE ledger.customs_declaration_lines (
  id                     UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customs_declaration_id UUID NOT NULL,
  line_no                INTEGER NOT NULL CHECK (line_no > 0),
  item_id                UUID NOT NULL,
  hs_code                VARCHAR(10) NOT NULL CHECK (hs_code ~ '^[0-9]{8,10}$'),
  customs_value_agorot   BIGINT NOT NULL CHECK (customs_value_agorot >= 0),
  duty_agorot            BIGINT NOT NULL DEFAULT 0 CHECK (duty_agorot >= 0),
  purchase_tax_agorot    BIGINT NOT NULL DEFAULT 0 CHECK (purchase_tax_agorot >= 0),
  vat_agorot             BIGINT NOT NULL DEFAULT 0 CHECK (vat_agorot >= 0),
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, customs_declaration_id, line_no),
  FOREIGN KEY (tenant_id, customs_declaration_id) REFERENCES ledger.customs_declarations(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id)                REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #34 import_case_cost_lines
CREATE TABLE ledger.import_case_cost_lines (
  id                                    UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                             UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  import_case_id                        UUID NOT NULL,
  cost_category                         TEXT NOT NULL CHECK (cost_category IN ('FREIGHT_SEA_AIR','INSURANCE','CUSTOMS_DUTY','PURCHASE_TAX','PORT_FEES','CUSTOMS_BROKER_FEE','LOCAL_TRUCKING','STORAGE_DEMURRAGE','LAB_STANDARDS_FEE','OTHER_CAPITALIZABLE')),
  cost_stage                            TEXT NOT NULL CHECK (cost_stage IN ('ESTIMATED_ACCRUAL','ACTUAL_INVOICED','SUPPLEMENTARY_ACTUAL')),
  allocation_method                     TEXT NOT NULL CHECK (allocation_method IN ('BY_FOB_VALUE','BY_WEIGHT','BY_VOLUME','BY_QUANTITY','BY_TARIFF_DUTY')),
  supplier_document_id                  UUID,
  supplier_document_line_id             UUID,
  customs_declaration_id                UUID,
  amount_ex_vat_agorot                  BIGINT NOT NULL CHECK (amount_ex_vat_agorot <> 0),
  accrual_je_id                         UUID,
  supplementary_approval_token_id       UUID,
  supplementary_approval_token_id_action TEXT GENERATED ALWAYS AS ('POST_SUPPLEMENTARY_IMPORT_COST') STORED,
  notes                                 VARCHAR(100),
  created_by                            UUID NOT NULL,
  created_at                            TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, import_case_id, id),
  FOREIGN KEY (tenant_id, import_case_id) REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_document_id, supplier_document_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customs_declaration_id) REFERENCES ledger.customs_declarations(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, accrual_je_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplementary_approval_token_id, supplementary_approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((supplier_document_id IS NULL) = (supplier_document_line_id IS NULL)),
  CHECK (cost_stage = 'ESTIMATED_ACCRUAL' OR num_nonnulls(supplier_document_line_id, customs_declaration_id) = 1),
  CHECK ((cost_stage = 'SUPPLEMENTARY_ACTUAL') OR supplementary_approval_token_id IS NULL)
);

-- ===========================================================================
-- Pack A operation heads
-- ===========================================================================

-- §2 #20 warehouse_assemblies
CREATE TABLE ledger.warehouse_assemblies (
  id                           UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  assembly_no                  VARCHAR(20) NOT NULL,
  kit_item_id                  UUID NOT NULL,
  kit_item_kind                TEXT GENERATED ALWAYS AS ('PRE_ASSEMBLED_KIT') STORED,
  warehouse_id                 UUID NOT NULL,
  warehouse_kind               TEXT GENERATED ALWAYS AS ('REGULAR') STORED,
  assembly_date                DATE NOT NULL,
  planned_qty_scaled4          BIGINT NOT NULL CHECK (planned_qty_scaled4 > 0),
  actual_qty_scaled4           BIGINT CHECK (actual_qty_scaled4 IS NULL OR actual_qty_scaled4 > 0),
  output_lot_id                UUID,
  total_components_cost_agorot BIGINT NOT NULL DEFAULT 0 CHECK (total_components_cost_agorot >= 0),
  status                       TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','COMPLETED','CANCELLED')),
  output_doc_900_id            UUID,
  consumption_doc_910_id       UUID,
  assembly_je_id               UUID,
  assembly_je_mode             TEXT GENERATED ALWAYS AS ('WAREHOUSE_ASSEMBLY') STORED,
  approval_token_id            UUID,
  approval_token_id_action     TEXT GENERATED ALWAYS AS ('COMPLETE_ASSEMBLY') STORED,
  revision                     BIGINT NOT NULL DEFAULT 0,
  created_by                   UUID NOT NULL,
  completed_by                 UUID,
  completed_at                 TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, assembly_no),
  FOREIGN KEY (tenant_id, kit_item_id, kit_item_kind)     REFERENCES ledger.items(tenant_id, id, item_kind) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, warehouse_id, warehouse_kind)   REFERENCES ledger.warehouses(tenant_id, id, warehouse_kind) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, kit_item_id, output_lot_id)     REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, output_doc_900_id)              REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, consumption_doc_910_id)         REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, assembly_je_id, assembly_je_mode) REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)                     REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, completed_by)                   REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((completed_by IS NULL) = (completed_at IS NULL)),
  CHECK (status <> 'COMPLETED' OR (actual_qty_scaled4 IS NOT NULL AND completed_by IS NOT NULL AND approval_token_id IS NOT NULL))
);

-- §2 #22 stock_counts (§26 trigger in the Pack A migration)
CREATE TABLE ledger.stock_counts (
  id                       UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  count_no                 VARCHAR(20) NOT NULL,
  count_kind               TEXT NOT NULL CHECK (count_kind IN ('ANNUAL_YEAR_END','CYCLE_COUNT','AD_HOC')),
  fiscal_year_id           UUID NOT NULL,
  balance_sheet_date       DATE NOT NULL,
  count_date               DATE NOT NULL,
  warehouse_id             UUID NOT NULL,
  cutoff_movement_seq      BIGINT CHECK (cutoff_movement_seq IS NULL OR cutoff_movement_seq >= 0),
  assessor_notice_ref      VARCHAR(40),
  assessor_notice_date     DATE,
  holder_confirmation_ref  VARCHAR(60),
  status                   TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','COUNTING','LOCKED_FOR_REVIEW','POSTED','CANCELLED')),
  doc_840_id               UUID,
  adjustment_je_id         UUID,
  adjustment_je_mode       TEXT GENERATED ALWAYS AS ('INVENTORY_ADJUSTMENT') STORED,
  counted_by               UUID NOT NULL,
  verified_by              UUID,
  signed_at                TIMESTAMPTZ,
  approval_token_id        UUID,
  approval_token_id_action TEXT GENERATED ALWAYS AS ('POST_STOCK_COUNT') STORED,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, count_no),
  FOREIGN KEY (tenant_id, fiscal_year_id)  REFERENCES ledger.fiscal_years(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, warehouse_id)    REFERENCES ledger.warehouses(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, doc_840_id)      REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, adjustment_je_id, adjustment_je_mode) REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, counted_by)      REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, verified_by)     REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  CHECK (assessor_notice_date IS NULL OR assessor_notice_ref IS NOT NULL)
);

-- §2 #23 stock_count_sheets
CREATE TABLE ledger.stock_count_sheets (
  id             UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  stock_count_id UUID NOT NULL,
  sheet_no       INTEGER NOT NULL CHECK (sheet_no > 0),
  location_desc  VARCHAR(80) NOT NULL,
  counter_names  VARCHAR(100) NOT NULL,
  signed_at      TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, stock_count_id, sheet_no),
  UNIQUE (tenant_id, stock_count_id, id),
  FOREIGN KEY (tenant_id, stock_count_id) REFERENCES ledger.stock_counts(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #26 periodic_inventory_closings
CREATE TABLE ledger.periodic_inventory_closings (
  id                           UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  fiscal_year_id               UUID NOT NULL,
  fiscal_period_id             UUID NOT NULL,
  closing_date                 DATE NOT NULL,
  opening_inventory_agorot     BIGINT NOT NULL CHECK (opening_inventory_agorot >= 0),
  closing_inventory_agorot     BIGINT NOT NULL CHECK (closing_inventory_agorot >= 0),
  inventory_change_agorot      BIGINT GENERATED ALWAYS AS (closing_inventory_agorot - opening_inventory_agorot) STORED,
  year_end_grni_accrual_agorot BIGINT NOT NULL DEFAULT 0 CHECK (year_end_grni_accrual_agorot >= 0),
  closing_je_id                UUID,
  closing_je_mode              TEXT GENERATED ALWAYS AS ('PERIODIC_INVENTORY_CLOSE') STORED,
  grni_accrual_je_id           UUID,
  grni_reversal_je_id          UUID,
  approval_token_id            UUID,
  approval_token_id_action     TEXT GENERATED ALWAYS AS ('POST_PERIODIC_CLOSE') STORED,
  status                       TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','POSTED','REVERSED')),
  revision                     BIGINT NOT NULL DEFAULT 0,
  posted_by                    UUID,
  posted_at                    TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, fiscal_year_id) REFERENCES ledger.fiscal_years(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, fiscal_year_id, fiscal_period_id) REFERENCES ledger.fiscal_periods(tenant_id, fiscal_year_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, closing_je_id, closing_je_mode) REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, grni_accrual_je_id)  REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, grni_reversal_je_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, posted_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((posted_by IS NULL) = (posted_at IS NULL)),
  CHECK (status = 'DRAFT' OR (closing_je_id IS NOT NULL AND approval_token_id IS NOT NULL))
);
CREATE UNIQUE INDEX uq_periodic_close_fy ON ledger.periodic_inventory_closings (tenant_id, fiscal_year_id) WHERE status = 'POSTED';

-- ===========================================================================
-- §2 #12 inventory_movements — append-only stock ledger (guards in Pack A migration)
-- ===========================================================================
CREATE TABLE ledger.inventory_movements (
  id                       UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  movement_seq             BIGINT NOT NULL CHECK (movement_seq > 0),
  movement_date            DATE NOT NULL,
  fiscal_period_id         UUID NOT NULL,
  item_id                  UUID NOT NULL,
  warehouse_id             UUID NOT NULL,
  valuation_pool           TEXT NOT NULL CHECK (valuation_pool IN ('NON_BONDED','BONDED','EXCLUDED_CONSIGNMENT')),
  lot_id                   UUID,
  movement_kind            TEXT NOT NULL CHECK (movement_kind IN ('OPENING_800','PURCHASE_RECEIPT_600','PURCHASE_DIRECT_700','PURCHASE_RETURN_610','PURCHASE_CREDIT_710','SALES_DELIVERY_200','SALES_DIRECT_305_320','SALES_RETURN_210','SALES_CREDIT_330','GENERAL_IN_810','GENERAL_OUT_820','TRANSFER_OUT_830','TRANSFER_IN_830','STOCK_COUNT_ADJ_840','ASSEMBLY_OUT_910','ASSEMBLY_IN_900','BONDED_RELEASE_OUT','BONDED_RELEASE_IN','KIT_COMPONENT_OUT','KIT_COMPONENT_RETURN')),
  qty_delta_scaled4        BIGINT NOT NULL CHECK (qty_delta_scaled4 <> 0),
  unit_cost_micros         BIGINT NOT NULL CHECK (unit_cost_micros >= 0),
  total_cost_agorot        BIGINT NOT NULL,
  source_document_id       UUID,
  source_document_line_id  UUID,
  transfer_pair_id         UUID,
  reverses_movement_id     UUID,
  assembly_order_id        UUID,
  import_case_id           UUID,
  bonded_release_id        UUID,
  stock_count_id           UUID,
  cogs_je_id               UUID,
  override_token_id        UUID,
  override_token_id_action TEXT GENERATED ALWAYS AS ('OVERRIDE_NEGATIVE_STOCK') STORED,
  adjustment_reason        VARCHAR(100),
  created_by               UUID NOT NULL,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, movement_seq),
  UNIQUE (tenant_id, id, item_id, valuation_pool),
  FOREIGN KEY (tenant_id, fiscal_period_id) REFERENCES ledger.fiscal_periods(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, warehouse_id, valuation_pool) REFERENCES ledger.warehouses(tenant_id, id, valuation_pool) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_document_id, source_document_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reverses_movement_id) REFERENCES ledger.inventory_movements(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, assembly_order_id) REFERENCES ledger.warehouse_assemblies(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_case_id) REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, bonded_release_id) REFERENCES ledger.bonded_warehouse_releases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, stock_count_id) REFERENCES ledger.stock_counts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cogs_je_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, override_token_id, override_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((source_document_id IS NULL) = (source_document_line_id IS NULL)),
  CHECK (reverses_movement_id IS DISTINCT FROM id),
  -- direction by kind
  CHECK (CASE
    WHEN movement_kind IN ('OPENING_800','PURCHASE_RECEIPT_600','PURCHASE_DIRECT_700','SALES_RETURN_210','SALES_CREDIT_330',
                           'GENERAL_IN_810','TRANSFER_IN_830','ASSEMBLY_IN_900','BONDED_RELEASE_IN','KIT_COMPONENT_RETURN')
      THEN qty_delta_scaled4 > 0
    WHEN movement_kind IN ('PURCHASE_RETURN_610','PURCHASE_CREDIT_710','SALES_DELIVERY_200','SALES_DIRECT_305_320','GENERAL_OUT_820',
                           'TRANSFER_OUT_830','ASSEMBLY_OUT_910','BONDED_RELEASE_OUT','KIT_COMPONENT_OUT')
      THEN qty_delta_scaled4 < 0
    ELSE true END),
  -- owner by kind
  CHECK (movement_kind NOT IN ('TRANSFER_OUT_830','TRANSFER_IN_830') OR transfer_pair_id IS NOT NULL),
  CHECK (movement_kind NOT IN ('ASSEMBLY_OUT_910','ASSEMBLY_IN_900') OR assembly_order_id IS NOT NULL),
  CHECK (movement_kind NOT IN ('BONDED_RELEASE_OUT','BONDED_RELEASE_IN') OR (bonded_release_id IS NOT NULL AND import_case_id IS NOT NULL)),
  CHECK (movement_kind <> 'STOCK_COUNT_ADJ_840' OR stock_count_id IS NOT NULL),
  CHECK (movement_kind NOT IN ('PURCHASE_RECEIPT_600','PURCHASE_DIRECT_700','PURCHASE_RETURN_610','PURCHASE_CREDIT_710',
                               'SALES_DELIVERY_200','SALES_DIRECT_305_320','SALES_RETURN_210','SALES_CREDIT_330',
                               'GENERAL_IN_810','GENERAL_OUT_820','KIT_COMPONENT_OUT','KIT_COMPONENT_RETURN')
         OR source_document_line_id IS NOT NULL),
  CHECK (movement_kind NOT IN ('BONDED_RELEASE_OUT') OR valuation_pool = 'BONDED'),
  CHECK (movement_kind NOT IN ('BONDED_RELEASE_IN') OR valuation_pool = 'NON_BONDED')
);
CREATE INDEX ix_inv_mov_item_pool_chrono ON ledger.inventory_movements (tenant_id, item_id, valuation_pool, movement_date, movement_seq);
CREATE INDEX ix_inv_mov_src_line ON ledger.inventory_movements (tenant_id, source_document_line_id) WHERE source_document_line_id IS NOT NULL;
CREATE UNIQUE INDEX uq_inv_mov_transfer_leg ON ledger.inventory_movements (tenant_id, transfer_pair_id, movement_kind) WHERE transfer_pair_id IS NOT NULL;

-- §2 #24 stock_count_lines
CREATE TABLE ledger.stock_count_lines (
  id                        UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  stock_count_id            UUID NOT NULL,
  sheet_id                  UUID NOT NULL,
  line_no                   INTEGER NOT NULL CHECK (line_no > 0),
  item_id                   UUID NOT NULL,
  lot_id                    UUID,
  condition_code            TEXT NOT NULL DEFAULT 'GOOD' CHECK (condition_code IN ('GOOD','OBSOLETE','DAMAGED','SLOW_MOVING','SCRAP','CONSIGNMENT_THIRD_PARTY')),
  consignment_owner_name    VARCHAR(60),
  consignment_owner_address VARCHAR(100),
  counted_qty_scaled4       BIGINT NOT NULL CHECK (counted_qty_scaled4 >= 0),
  notes                     VARCHAR(100),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, sheet_id, line_no),
  FOREIGN KEY (tenant_id, stock_count_id) REFERENCES ledger.stock_counts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, stock_count_id, sheet_id) REFERENCES ledger.stock_count_sheets(tenant_id, stock_count_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  CHECK (condition_code <> 'CONSIGNMENT_THIRD_PARTY' OR (consignment_owner_name IS NOT NULL AND consignment_owner_address IS NOT NULL))
);

-- §2 #25 stock_count_reconciliations (server-computed only)
CREATE TABLE ledger.stock_count_reconciliations (
  id                            UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                     UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  stock_count_id                UUID NOT NULL,
  item_id                       UUID NOT NULL,
  lot_id                        UUID,
  ownership_kind                TEXT NOT NULL CHECK (ownership_kind IN ('OWNED','CONSIGNMENT_THIRD_PARTY')),
  total_counted_qty_scaled4     BIGINT NOT NULL CHECK (total_counted_qty_scaled4 >= 0),
  system_qty_at_cutoff_scaled4  BIGINT NOT NULL,
  roll_delta_to_bs_date_scaled4 BIGINT NOT NULL DEFAULT 0,
  variance_qty_scaled4          BIGINT GENERATED ALWAYS AS (total_counted_qty_scaled4 - system_qty_at_cutoff_scaled4) STORED,
  server_unit_cost_micros       BIGINT NOT NULL CHECK (server_unit_cost_micros >= 0),
  variance_value_agorot         BIGINT NOT NULL DEFAULT 0,
  explanation                   VARCHAR(100),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, stock_count_id) REFERENCES ledger.stock_counts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  CHECK (ownership_kind = 'CONSIGNMENT_THIRD_PARTY' OR (total_counted_qty_scaled4 - system_qty_at_cutoff_scaled4) = 0
         OR length(btrim(COALESCE(explanation,''))) >= 3)
);
CREATE UNIQUE INDEX uq_sc_recon_key ON ledger.stock_count_reconciliations (tenant_id, stock_count_id, item_id, lot_id, ownership_kind) NULLS NOT DISTINCT;

-- §2 #10 inventory_stock_balances (written only by il_erp_guard under lock 16b)
CREATE TABLE ledger.inventory_stock_balances (
  id                   UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id              UUID NOT NULL,
  warehouse_id         UUID NOT NULL,
  valuation_pool       TEXT NOT NULL CHECK (valuation_pool IN ('NON_BONDED','BONDED','EXCLUDED_CONSIGNMENT')),
  lot_id               UUID,
  on_hand_qty_scaled4  BIGINT NOT NULL DEFAULT 0,
  reserved_qty_scaled4 BIGINT NOT NULL DEFAULT 0 CHECK (reserved_qty_scaled4 >= 0),
  updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, warehouse_id, valuation_pool) REFERENCES ledger.warehouses(tenant_id, id, valuation_pool) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_stock_bal_key ON ledger.inventory_stock_balances (tenant_id, item_id, warehouse_id, lot_id) NULLS NOT DISTINCT;

-- §2 #11 inventory_reservations
CREATE TABLE ledger.inventory_reservations (
  id                   UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  document_id          UUID NOT NULL,
  document_line_id     UUID NOT NULL,
  item_id              UUID NOT NULL,
  warehouse_id         UUID NOT NULL,
  lot_id               UUID,
  reserved_qty_scaled4 BIGINT NOT NULL CHECK (reserved_qty_scaled4 > 0),
  status               TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','CONSUMED','RELEASED')),
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at          TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, document_id, document_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, warehouse_id) REFERENCES ledger.warehouses(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  CHECK ((status = 'ACTIVE') = (resolved_at IS NULL))
);
CREATE UNIQUE INDEX uq_inv_resv_active_line ON ledger.inventory_reservations (tenant_id, document_line_id, warehouse_id, lot_id) NULLS NOT DISTINCT WHERE status = 'ACTIVE';

-- §2 #13 inventory_cost_layers (base cost immutable; adjustments in #14)
CREATE TABLE ledger.inventory_cost_layers (
  id                          UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id                     UUID NOT NULL,
  valuation_pool              TEXT NOT NULL CHECK (valuation_pool IN ('NON_BONDED','BONDED')),
  lot_id                      UUID,
  source_movement_id          UUID NOT NULL,
  parent_outbound_movement_id UUID,
  assembly_order_id           UUID,
  import_case_id              UUID,
  layer_date                  DATE NOT NULL,
  layer_seq                   BIGINT NOT NULL,
  original_qty_scaled4        BIGINT NOT NULL CHECK (original_qty_scaled4 > 0),
  remaining_qty_scaled4       BIGINT NOT NULL CHECK (remaining_qty_scaled4 >= 0 AND remaining_qty_scaled4 <= original_qty_scaled4),
  original_value_agorot       BIGINT NOT NULL CHECK (original_value_agorot >= 0),
  base_unit_cost_micros       BIGINT NOT NULL CHECK (base_unit_cost_micros >= 0),
  is_exhausted                BOOLEAN GENERATED ALWAYS AS (remaining_qty_scaled4 = 0) STORED,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, source_movement_id),
  UNIQUE (tenant_id, id, item_id, valuation_pool),
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_movement_id, item_id, valuation_pool) REFERENCES ledger.inventory_movements(tenant_id, id, item_id, valuation_pool) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, parent_outbound_movement_id) REFERENCES ledger.inventory_movements(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, assembly_order_id) REFERENCES ledger.warehouse_assemblies(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_case_id) REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX ix_cost_layers_fifo ON ledger.inventory_cost_layers (tenant_id, item_id, valuation_pool, layer_date, layer_seq) WHERE remaining_qty_scaled4 > 0;

-- §2 #16 inventory_cost_consumptions
CREATE TABLE ledger.inventory_cost_consumptions (
  id                              UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  outbound_movement_id            UUID NOT NULL,
  cost_layer_id                   UUID NOT NULL,
  item_id                         UUID NOT NULL,
  valuation_pool                  TEXT NOT NULL CHECK (valuation_pool IN ('NON_BONDED','BONDED')),
  consumption_date                DATE NOT NULL,
  consumed_qty_scaled4            BIGINT NOT NULL CHECK (consumed_qty_scaled4 > 0),
  unit_cost_at_consumption_micros BIGINT NOT NULL CHECK (unit_cost_at_consumption_micros >= 0),
  cost_agorot                     BIGINT NOT NULL CHECK (cost_agorot >= 0),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, outbound_movement_id, cost_layer_id),
  FOREIGN KEY (tenant_id, outbound_movement_id, item_id, valuation_pool) REFERENCES ledger.inventory_movements(tenant_id, id, item_id, valuation_pool) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cost_layer_id, item_id, valuation_pool) REFERENCES ledger.inventory_cost_layers(tenant_id, id, item_id, valuation_pool) ON DELETE RESTRICT
);

-- §2 #17 inventory_shortfall_queue
CREATE TABLE ledger.inventory_shortfall_queue (
  id                           UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id                      UUID NOT NULL,
  valuation_pool               TEXT NOT NULL CHECK (valuation_pool IN ('NON_BONDED','BONDED')),
  lot_id                       UUID,
  outbound_movement_id         UUID NOT NULL,
  shortfall_date               DATE NOT NULL,
  original_deficit_scaled4     BIGINT NOT NULL CHECK (original_deficit_scaled4 > 0),
  remaining_deficit_scaled4    BIGINT NOT NULL CHECK (remaining_deficit_scaled4 >= 0 AND remaining_deficit_scaled4 <= original_deficit_scaled4),
  provisional_unit_cost_micros BIGINT NOT NULL CHECK (provisional_unit_cost_micros >= 0),
  settled_at                   TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, outbound_movement_id),
  FOREIGN KEY (tenant_id, item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, outbound_movement_id, item_id, valuation_pool) REFERENCES ledger.inventory_movements(tenant_id, id, item_id, valuation_pool) ON DELETE RESTRICT,
  CHECK ((remaining_deficit_scaled4 = 0) = (settled_at IS NOT NULL))
);

-- §2 #18 inventory_valuation_snapshots
CREATE TABLE ledger.inventory_valuation_snapshots (
  id                 UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  fiscal_year_id     UUID NOT NULL,
  as_of_date         DATE NOT NULL,
  item_id            UUID NOT NULL,
  valuation_pool     TEXT NOT NULL CHECK (valuation_pool IN ('NON_BONDED','BONDED')),
  qty_scaled4        BIGINT NOT NULL CHECK (qty_scaled4 >= 0),
  total_value_agorot BIGINT NOT NULL CHECK (total_value_agorot >= 0),
  unit_cost_micros   BIGINT NOT NULL CHECK (unit_cost_micros >= 0),
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, fiscal_year_id, item_id, valuation_pool),
  FOREIGN KEY (tenant_id, fiscal_year_id) REFERENCES ledger.fiscal_years(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #19 inventory_nrv_writedowns
CREATE TABLE ledger.inventory_nrv_writedowns (
  id                          UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  writedown_no                VARCHAR(20) NOT NULL,
  fiscal_period_id            UUID NOT NULL,
  as_of_date                  DATE NOT NULL,
  stock_count_id              UUID,
  item_id                     UUID NOT NULL,
  valuation_pool              TEXT NOT NULL CHECK (valuation_pool IN ('NON_BONDED','BONDED')),
  cost_layer_id               UUID,
  book_value_agorot           BIGINT NOT NULL CHECK (book_value_agorot >= 0),
  net_realizable_value_agorot BIGINT NOT NULL CHECK (net_realizable_value_agorot >= 0 AND net_realizable_value_agorot < book_value_agorot),
  writedown_agorot            BIGINT GENERATED ALWAYS AS (book_value_agorot - net_realizable_value_agorot) STORED,
  evidence_reason             VARCHAR(120) NOT NULL CHECK (length(btrim(evidence_reason)) >= 3),
  writedown_je_id             UUID,
  writedown_je_mode           TEXT GENERATED ALWAYS AS ('INVENTORY_NRV') STORED,
  approval_token_id           UUID NOT NULL,
  approval_token_id_action    TEXT GENERATED ALWAYS AS ('POST_INVENTORY_NRV') STORED,
  posted_by                   UUID NOT NULL,
  posted_at                   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, writedown_no),
  FOREIGN KEY (tenant_id, fiscal_period_id) REFERENCES ledger.fiscal_periods(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, stock_count_id) REFERENCES ledger.stock_counts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cost_layer_id, item_id, valuation_pool) REFERENCES ledger.inventory_cost_layers(tenant_id, id, item_id, valuation_pool) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, writedown_je_id, writedown_je_mode) REFERENCES ledger.journal_entries(tenant_id, id, entry_mode) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, posted_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #21 warehouse_assembly_lines
CREATE TABLE ledger.warehouse_assembly_lines (
  id                          UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  assembly_id                 UUID NOT NULL,
  line_no                     SMALLINT NOT NULL CHECK (line_no > 0),
  component_item_id           UUID NOT NULL,
  lot_id                      UUID,
  planned_qty_scaled4         BIGINT NOT NULL CHECK (planned_qty_scaled4 > 0),
  actual_consumed_qty_scaled4 BIGINT CHECK (actual_consumed_qty_scaled4 IS NULL OR actual_consumed_qty_scaled4 > 0),
  consumed_cost_agorot        BIGINT NOT NULL DEFAULT 0 CHECK (consumed_cost_agorot >= 0),
  out_movement_id             UUID,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, assembly_id, line_no),
  FOREIGN KEY (tenant_id, assembly_id) REFERENCES ledger.warehouse_assemblies(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, component_item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, component_item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, out_movement_id) REFERENCES ledger.inventory_movements(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #37 bonded_warehouse_release_lines
CREATE TABLE ledger.bonded_warehouse_release_lines (
  id                                   UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                            UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  bonded_release_id                    UUID NOT NULL,
  import_case_id                       UUID NOT NULL,
  line_no                              SMALLINT NOT NULL CHECK (line_no > 0),
  item_id                              UUID NOT NULL,
  lot_id                               UUID,
  source_cost_layer_id                 UUID,
  source_pool                          TEXT GENERATED ALWAYS AS ('BONDED') STORED,
  released_qty_scaled4                 BIGINT NOT NULL CHECK (released_qty_scaled4 > 0),
  allocated_duty_agorot                BIGINT NOT NULL DEFAULT 0 CHECK (allocated_duty_agorot >= 0),
  allocated_purchase_tax_agorot        BIGINT NOT NULL DEFAULT 0 CHECK (allocated_purchase_tax_agorot >= 0),
  allocated_other_release_costs_agorot BIGINT NOT NULL DEFAULT 0 CHECK (allocated_other_release_costs_agorot >= 0),
  out_movement_id                      UUID,
  in_movement_id                       UUID,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, bonded_release_id, line_no),
  FOREIGN KEY (tenant_id, bonded_release_id, import_case_id) REFERENCES ledger.bonded_warehouse_releases(tenant_id, id, import_case_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, source_cost_layer_id, item_id, source_pool) REFERENCES ledger.inventory_cost_layers(tenant_id, id, item_id, valuation_pool) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, out_movement_id) REFERENCES ledger.inventory_movements(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, in_movement_id) REFERENCES ledger.inventory_movements(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_bwrl_source_layer ON ledger.bonded_warehouse_release_lines (tenant_id, bonded_release_id, source_cost_layer_id) WHERE source_cost_layer_id IS NOT NULL;

-- §2 #55 inventory_serials
CREATE TABLE ledger.inventory_serials (
  id                  UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id           UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id             UUID NOT NULL,
  serial_no           VARCHAR(50) NOT NULL,
  lot_id              UUID,
  warehouse_id        UUID,
  location_id         UUID,
  status              TEXT NOT NULL DEFAULT 'IN_STOCK' CHECK (status IN ('IN_STOCK','RESERVED','SHIPPED','RETURNED','SCRAPPED')),
  in_movement_id      UUID,
  out_movement_id     UUID,
  shipped_document_id UUID,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, item_id, serial_no),
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id, lot_id) REFERENCES ledger.inventory_lots(tenant_id, item_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, warehouse_id) REFERENCES ledger.warehouses(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, warehouse_id, location_id) REFERENCES ledger.warehouse_locations(tenant_id, warehouse_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, in_movement_id) REFERENCES ledger.inventory_movements(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, out_movement_id) REFERENCES ledger.inventory_movements(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, shipped_document_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  CHECK (location_id IS NULL OR warehouse_id IS NOT NULL),
  CHECK (status <> 'SHIPPED' OR shipped_document_id IS NOT NULL)
);

-- §2 #57 inventory_disposal_orders (+ REG-17 hazardous-waste columns)
CREATE TABLE ledger.inventory_disposal_orders (
  id                              UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  disposal_no                     VARCHAR(20) NOT NULL,
  warehouse_id                    UUID NOT NULL,
  disposal_date                   DATE NOT NULL,
  reason_code                     TEXT NOT NULL CHECK (reason_code IN ('EXPIRED','DAMAGED','OBSOLETE','REGULATORY_RECALL')),
  witness_names                   VARCHAR(100) NOT NULL,
  evidence_attachment_id          UUID,
  status                          TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','POSTED','CANCELLED')),
  doc_820_id                      UUID,
  disposal_je_id                  UUID,
  approval_token_id               UUID,
  approval_token_id_action        TEXT GENERATED ALWAYS AS ('POST_INVENTORY_DISPOSAL') STORED,
  created_by                      UUID NOT NULL,
  posted_by                       UUID,
  posted_at                       TIMESTAMPTZ,
  is_hazardous_waste              BOOLEAN NOT NULL DEFAULT false,
  moep_waste_manifest_no          VARCHAR(40),
  licensed_disposal_facility_name VARCHAR(80),
  disposal_facility_permit_no     VARCHAR(40),
  total_hazardous_weight_kg       NUMERIC(14,3),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, disposal_no),
  FOREIGN KEY (tenant_id, warehouse_id) REFERENCES ledger.warehouses(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, doc_820_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, disposal_je_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, posted_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((posted_by IS NULL) = (posted_at IS NULL)),
  CHECK (NOT is_hazardous_waste OR (moep_waste_manifest_no IS NOT NULL AND disposal_facility_permit_no IS NOT NULL AND total_hazardous_weight_kg > 0))
);

RESET ROLE;
