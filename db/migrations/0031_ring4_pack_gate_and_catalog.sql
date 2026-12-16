-- ============================================================================
-- 0031  Ring 4 — pack gate functions, global reference tables, pack registry
--       and the Pack A catalog / pricing / compliance tables (spec 04 §1.2, §2, §5.1)
-- ----------------------------------------------------------------------------
-- Conventions (spec 04 §2 preamble, REG-15 R14, R4-ADJ-18):
--  * every tenant table: tenant_id NOT NULL, UNIQUE (tenant_id, id), every
--    *_id / *_by column carries a composite (tenant_id, col) FK ON DELETE RESTRICT;
--  * *_token_id columns pin the action type: (tenant_id, col, <col>_action)
--    -> approval_tokens(tenant_id, id, action_type);
--  * *_attachment_id columns are UUIDs without FK: attachment_scan_jobs is a
--    Layer 6 table that does not exist yet (listed as a spec conflict);
--  * RLS / FORCE RLS / truncate guards / grants / one-shot unique indexes on
--    *_token_id and 1:1 *_je_id columns are applied in 0034 for all tables.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------------------
-- §5.1 #97 approved_standards_labs (global)
-- ---------------------------------------------------------------------------
CREATE TABLE ledger.approved_standards_labs (
  id                      UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  lab_code                VARCHAR(40) NOT NULL UNIQUE,
  lab_name                TEXT NOT NULL,
  accreditation_authority TEXT NOT NULL,
  approver_code           VARCHAR(10) NOT NULL CHECK (approver_code IN ('24','3')),
  is_active               BOOLEAN NOT NULL DEFAULT true,
  created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- §2 #1 il_statutory_depreciation_rates (global)
CREATE TABLE ledger.il_statutory_depreciation_rates (
  rate_code      VARCHAR(24) PRIMARY KEY,
  category_he    VARCHAR(80) NOT NULL,
  is_depreciable BOOLEAN NOT NULL DEFAULT true,
  law_citation   VARCHAR(80) NOT NULL,
  is_active      BOOLEAN NOT NULL DEFAULT true
);

-- §2 #2 il_statutory_depreciation_rate_versions (global, R4-ADJ-10)
CREATE TABLE ledger.il_statutory_depreciation_rate_versions (
  id                       UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  rate_code                VARCHAR(24) NOT NULL REFERENCES ledger.il_statutory_depreciation_rates(rate_code) ON DELETE RESTRICT,
  effective_from           DATE NOT NULL,
  effective_to             DATE,
  annual_rate_bps          INTEGER NOT NULL CHECK (annual_rate_bps BETWEEN 0 AND 10000),
  max_accelerated_rate_bps INTEGER CHECK (max_accelerated_rate_bps IS NULL OR max_accelerated_rate_bps BETWEEN annual_rate_bps AND 10000),
  law_amendment_ref        VARCHAR(80),
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  EXCLUDE USING gist (rate_code WITH =, daterange(effective_from, effective_to, '[]') WITH &&)
);

-- §2 #48 standard_uom_conversions (global seed)
CREATE TABLE ledger.standard_uom_conversions (
  from_uom         VARCHAR(20) NOT NULL,
  to_uom           VARCHAR(20) NOT NULL,
  from_qty_scaled4 BIGINT NOT NULL CHECK (from_qty_scaled4 > 0),
  to_qty_scaled4   BIGINT NOT NULL CHECK (to_qty_scaled4 > 0),
  PRIMARY KEY (from_uom, to_uom),
  CHECK (from_uom <> to_uom)
);

-- §5.1 #67 tmir_product_families (global)
CREATE TABLE ledger.tmir_product_families (
  family_code    VARCHAR(10) PRIMARY KEY,
  description_he VARCHAR(120) NOT NULL,
  stream         TEXT NOT NULL CHECK (stream IN ('HOUSEHOLD','COMMERCIAL')),
  is_active      BOOLEAN NOT NULL DEFAULT true
);

-- §5.1 #68 tmir_tariff_versions (global)
CREATE TABLE ledger.tmir_tariff_versions (
  id                        UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tax_year                  SMALLINT NOT NULL,
  method                    TEXT NOT NULL CHECK (method IN ('DETAILED','REDUCED')),
  family_code               VARCHAR(10) REFERENCES ledger.tmir_product_families(family_code) ON DELETE RESTRICT,
  stream                    TEXT NOT NULL CHECK (stream IN ('HOUSEHOLD','COMMERCIAL')),
  material_type             TEXT NOT NULL CHECK (material_type IN ('PLASTIC','PAPER_CARDBOARD','GLASS','METAL','WOOD','BEVERAGE_CARTON','COMPOSITE','OTHER')),
  base_tariff_agorot_per_kg BIGINT NOT NULL CHECK (base_tariff_agorot_per_kg >= 0),
  eco_modulation_category   VARCHAR(30) NOT NULL DEFAULT 'STANDARD',
  recyclability_grade       TEXT NOT NULL DEFAULT 'B' CHECK (recyclability_grade IN ('A','B','C','D','NON_RECYCLABLE')),
  min_recycled_content_pct  SMALLINT NOT NULL DEFAULT 0 CHECK (min_recycled_content_pct BETWEEN 0 AND 100),
  eco_bonus_malus_bps       INTEGER NOT NULL DEFAULT 0 CHECK (eco_bonus_malus_bps BETWEEN -5000 AND 10000),
  UNIQUE NULLS NOT DISTINCT (tax_year, method, family_code, stream, material_type, eco_modulation_category, recyclability_grade)
);

-- ---------------------------------------------------------------------------
-- §2 #3 tenant_enabled_packs (R4-ADJ-03/09/15) — written only by enable_pack()/
-- update_pack_settings()/disable_pack() (0035); no direct DML grant.
-- ---------------------------------------------------------------------------
CREATE TABLE ledger.tenant_enabled_packs (
  id                               UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                        UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  pack_code                        TEXT NOT NULL CHECK (pack_code IN ('PACK_INVENTORY_COMMERCE','PACK_IMPORT_LANDED_COST','PACK_FIXED_ASSETS','PACK_FINANCE_OPS')),
  inventory_costing_method         TEXT CHECK (inventory_costing_method IS NULL OR inventory_costing_method IN ('MOVING_AVERAGE','FIFO')),
  inventory_gl_mode                TEXT CHECK (inventory_gl_mode IS NULL OR inventory_gl_mode IN ('PERPETUAL','PERIODIC')),
  import_receipt_rate_source       TEXT CHECK (import_receipt_rate_source IS NULL OR import_receipt_rate_source IN ('BOI_EVENT_DATE','CUSTOMS_DECLARATION')),
  depreciation_proration_mode      TEXT CHECK (depreciation_proration_mode IS NULL OR depreciation_proration_mode IN ('EXACT_DAYS','WHOLE_MONTHS')),
  disposal_vat_policy              TEXT CHECK (disposal_vat_policy IS NULL OR disposal_vat_policy IN ('EXEMPT_WHEN_BLOCKED_FULL_WHEN_PARTIAL','PRO_RATA_PARTIAL')),
  allow_negative_stock             BOOLEAN NOT NULL DEFAULT false,
  inventory_locked_through         DATE,
  cycle_count_assessor_notice_ref  VARCHAR(40),
  cycle_count_notice_date          DATE,
  cycle_count_assessor_objected_at TIMESTAMPTZ,
  enabled_by                       UUID NOT NULL,
  approval_token_id                UUID NOT NULL,
  approval_token_id_action         TEXT GENERATED ALWAYS AS ('ENABLE_PACK') STORED,
  enabled_at                       TIMESTAMPTZ NOT NULL DEFAULT now(),
  disabled_at                      TIMESTAMPTZ,
  disabled_by                      UUID,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, pack_code),
  FOREIGN KEY (tenant_id, enabled_by)  REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, disabled_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, approval_token_id_action) REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT,
  CHECK (pack_code <> 'PACK_INVENTORY_COMMERCE' OR (inventory_costing_method IS NOT NULL AND inventory_gl_mode IS NOT NULL)),
  CHECK (pack_code <> 'PACK_IMPORT_LANDED_COST' OR import_receipt_rate_source IS NOT NULL),
  CHECK (pack_code <> 'PACK_FIXED_ASSETS' OR (depreciation_proration_mode IS NOT NULL AND disposal_vat_policy IS NOT NULL)),
  CHECK ((disabled_at IS NULL) = (disabled_by IS NULL))
);

RESET ROLE;

-- ---------------------------------------------------------------------------
-- §1.2 pack gate functions. pack_enabled() is called from every Ring 4 RLS
-- WITH CHECK, so it is SECURITY DEFINER (reads the registry past RLS) and is
-- executable by every role that can write a Ring 4 table.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.pack_enabled(p_tenant_id UUID, p_pack_code TEXT)
RETURNS BOOLEAN
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT EXISTS (
    SELECT 1 FROM ledger.tenant_enabled_packs p
     WHERE p.tenant_id = p_tenant_id AND p.pack_code = p_pack_code AND p.disabled_at IS NULL
  );
$$;
ALTER FUNCTION ledger.pack_enabled(UUID, TEXT) OWNER TO il_erp_guard;

CREATE FUNCTION ledger.require_tenant(p_tenant_id UUID)
RETURNS VOID
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF p_tenant_id IS NULL OR ledger.current_tenant_id() IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: function called for tenant % from context %',
      p_tenant_id, ledger.current_tenant_id() USING ERRCODE = '42501';
  END IF;
END;
$$;
ALTER FUNCTION ledger.require_tenant(UUID) OWNER TO il_erp_guard;

-- raising variant used by every pack RPC
CREATE FUNCTION ledger.require_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID
LANGUAGE plpgsql
STABLE
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF NOT ledger.pack_enabled(p_tenant_id, p_pack_code) THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: % is not enabled for tenant %', p_pack_code, p_tenant_id
      USING ERRCODE = '42501';
  END IF;
END;
$$;
ALTER FUNCTION ledger.require_pack(UUID, TEXT) OWNER TO il_erp_guard;

REVOKE ALL ON FUNCTION ledger.pack_enabled(UUID, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION ledger.require_tenant(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION ledger.require_pack(UUID, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.pack_enabled(UUID, TEXT) TO il_erp_owner, il_erp_guard, il_erp_tier1_ro,
  il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker,
  il_erp_treasury_worker;
GRANT EXECUTE ON FUNCTION ledger.require_tenant(UUID) TO il_erp_owner, il_erp_guard, il_erp_tier1_ro,
  il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker,
  il_erp_treasury_worker;
GRANT EXECUTE ON FUNCTION ledger.require_pack(UUID, TEXT) TO il_erp_owner, il_erp_guard, il_erp_tier1_ro,
  il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker,
  il_erp_treasury_worker;

SET LOCAL ROLE il_erp_owner;

-- ===========================================================================
-- Pack A catalog (PACK_INVENTORY_COMMERCE)
-- ===========================================================================

-- §2 #4 item_families (cycle guard trigger in 0036)
CREATE TABLE ledger.item_families (
  id               UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id        UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  family_code      VARCHAR(10) NOT NULL,
  family_name      VARCHAR(30) NOT NULL,
  parent_family_id UUID,
  sku_pattern      VARCHAR(30),
  sku_next_seq     BIGINT NOT NULL DEFAULT 1 CHECK (sku_next_seq >= 1),
  is_active        BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, family_code),
  FOREIGN KEY (tenant_id, parent_family_id) REFERENCES ledger.item_families(tenant_id, id) ON DELETE RESTRICT,
  CHECK (parent_family_id IS DISTINCT FROM id)
);

-- §2 #51 item_templates
CREATE TABLE ledger.item_templates (
  id            UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id     UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  template_code VARCHAR(20) NOT NULL,
  template_name VARCHAR(60) NOT NULL,
  name_en       VARCHAR(80),
  family_id     UUID,
  is_active     BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, template_code),
  FOREIGN KEY (tenant_id, family_id) REFERENCES ledger.item_families(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #52 variant_attributes
CREATE TABLE ledger.variant_attributes (
  id             UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  attr_code      VARCHAR(20) NOT NULL,
  attr_name_he   VARCHAR(40) NOT NULL,
  attr_name_en   VARCHAR(40),
  allowed_values TEXT[] NOT NULL CHECK (cardinality(allowed_values) > 0),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, attr_code)
);

-- §2 #30 customs_tariffs (Pack B table; created here because items reference it)
CREATE TABLE ledger.customs_tariffs (
  id                            UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                     UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  hs_code                       VARCHAR(10) NOT NULL CHECK (hs_code ~ '^[0-9]{8,10}$'),
  description_he                VARCHAR(100) NOT NULL,
  general_duty_bps              INTEGER NOT NULL DEFAULT 0 CHECK (general_duty_bps BETWEEN 0 AND 10000),
  purchase_tax_bps              INTEGER NOT NULL DEFAULT 0 CHECK (purchase_tax_bps BETWEEN 0 AND 10000),
  specific_duty_agorot_per_unit BIGINT NOT NULL DEFAULT 0 CHECK (specific_duty_agorot_per_unit >= 0),
  standards_req_code            VARCHAR(20),
  is_active                     BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, hs_code)
);

-- §2 #31 customs_tariff_fta_rates (Pack B)
CREATE TABLE ledger.customs_tariff_fta_rates (
  id                            UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                     UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customs_tariff_id             UUID NOT NULL,
  trade_agreement               TEXT NOT NULL CHECK (trade_agreement IN ('EU_EUR1','US_FTA','UK_FTA','OTHER_FTA')),
  effective_from                DATE NOT NULL,
  effective_to                  DATE,
  duty_bps                      INTEGER NOT NULL CHECK (duty_bps BETWEEN 0 AND 10000),
  specific_duty_agorot_per_unit BIGINT NOT NULL DEFAULT 0 CHECK (specific_duty_agorot_per_unit >= 0),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customs_tariff_id) REFERENCES ledger.customs_tariffs(tenant_id, id) ON DELETE RESTRICT,
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  EXCLUDE USING gist (tenant_id WITH =, customs_tariff_id WITH =, trade_agreement WITH =,
                      daterange(effective_from, effective_to, '[]') WITH &&)
);

-- §2 #5 items (+ REG-17/18/19 columns from §5.2)
CREATE TABLE ledger.items (
  id                              UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  internal_sku                    VARCHAR(20) NOT NULL,
  universal_barcode               VARCHAR(20),
  supplier_sku                    VARCHAR(20),
  item_name                       VARCHAR(50) NOT NULL,
  name_en                         VARCHAR(80),
  template_id                     UUID,
  variant_attrs_jsonb             JSONB,
  item_kind                       TEXT NOT NULL CHECK (item_kind IN ('STOCK','VIRTUAL_KIT','PRE_ASSEMBLED_KIT','SERVICE','IMPORT_COST_TYPE','FIXED_ASSET_TEMPLATE')),
  family_id                       UUID,
  base_uom                        VARCHAR(20) NOT NULL DEFAULT 'יחידה',
  track_lots                      BOOLEAN NOT NULL DEFAULT false,
  track_serials                   BOOLEAN NOT NULL DEFAULT false,
  unit_weight_grams               BIGINT CHECK (unit_weight_grams IS NULL OR unit_weight_grams >= 0),
  unit_volume_cm3                 BIGINT CHECK (unit_volume_cm3 IS NULL OR unit_volume_cm3 >= 0),
  customs_tariff_id               UUID,
  shaam_category_code             CHAR(6),
  default_vat_rule_id             UUID,
  preferred_supplier_id           UUID,
  min_stock_scaled4               BIGINT NOT NULL DEFAULT 0 CHECK (min_stock_scaled4 >= 0),
  is_active                       BOOLEAN NOT NULL DEFAULT true,
  created_at                      TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- REG-18
  requires_incoming_qc            BOOLEAN NOT NULL DEFAULT false,
  -- REG-19
  net_content_value               NUMERIC(12,3) CHECK (net_content_value IS NULL OR net_content_value > 0),
  net_content_unit                TEXT CHECK (net_content_unit IS NULL OR net_content_unit IN ('ML','L','G','KG','UNIT','TABS')),
  unit_price_basis                TEXT CHECK (unit_price_basis IS NULL OR unit_price_basis IN ('PER_100ML','PER_100G','PER_1L','PER_1KG','PER_UNIT')),
  statutory_cancel_exception_kind TEXT CHECK (statutory_cancel_exception_kind IS NULL OR statutory_cancel_exception_kind IN ('OPENED_SEALED_HYGIENE','PERISHABLE','CUSTOM_MADE')),
  replaces_item_id                UUID,
  previous_net_content_value      NUMERIC(12,3),
  shrinkflation_disclosure_until  DATE,
  label_marketing_claims          TEXT[] NOT NULL DEFAULT '{}',
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, internal_sku),
  UNIQUE (tenant_id, id, item_kind),
  FOREIGN KEY (tenant_id, template_id)           REFERENCES ledger.item_templates(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, family_id)             REFERENCES ledger.item_families(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customs_tariff_id)     REFERENCES ledger.customs_tariffs(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, default_vat_rule_id)   REFERENCES ledger.vat_rules(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, preferred_supplier_id) REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, replaces_item_id)      REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  CHECK (item_kind <> 'VIRTUAL_KIT' OR (track_lots = false AND track_serials = false)),
  CHECK (replaces_item_id IS DISTINCT FROM id),
  CHECK ((net_content_unit IN ('ML','L') AND unit_price_basis IN ('PER_100ML','PER_1L'))
      OR (net_content_unit IN ('G','KG') AND unit_price_basis IN ('PER_100G','PER_1KG'))
      OR (net_content_unit IN ('UNIT','TABS') AND unit_price_basis = 'PER_UNIT')
      OR (net_content_unit IS NULL AND unit_price_basis IS NULL))
);
CREATE UNIQUE INDEX uq_items_barcode ON ledger.items (tenant_id, universal_barcode) WHERE universal_barcode IS NOT NULL;

-- §2 #6 item_uom_conversions
CREATE TABLE ledger.item_uom_conversions (
  id                    UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id             UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id               UUID NOT NULL,
  uom_name              VARCHAR(20) NOT NULL,
  factor_to_base_micros BIGINT NOT NULL CHECK (factor_to_base_micros > 0),
  uom_barcode           VARCHAR(20),
  is_default_purchase   BOOLEAN NOT NULL DEFAULT false,
  is_default_sales      BOOLEAN NOT NULL DEFAULT false,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, item_id, uom_name),
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_uom_barcode ON ledger.item_uom_conversions (tenant_id, uom_barcode) WHERE uom_barcode IS NOT NULL;
CREATE UNIQUE INDEX uq_uom_def_purch ON ledger.item_uom_conversions (tenant_id, item_id) WHERE is_default_purchase;
CREATE UNIQUE INDEX uq_uom_def_sales ON ledger.item_uom_conversions (tenant_id, item_id) WHERE is_default_sales;

-- §2 #7 item_components (R4-ADJ-17)
CREATE TABLE ledger.item_components (
  id                      UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  parent_item_id          UUID NOT NULL,
  component_item_id       UUID NOT NULL,
  parent_qty_scaled4      BIGINT NOT NULL DEFAULT 10000 CHECK (parent_qty_scaled4 > 0),
  component_qty_scaled4   BIGINT NOT NULL CHECK (component_qty_scaled4 > 0),
  component_rounding_mode TEXT NOT NULL DEFAULT 'EXACT_SCALED4' CHECK (component_rounding_mode IN ('EXACT_SCALED4','CEIL_WHOLE_UNIT')),
  is_info_only            BOOLEAN NOT NULL DEFAULT false,
  effective_from          DATE NOT NULL DEFAULT CURRENT_DATE,
  effective_to            DATE,
  sort_order              SMALLINT NOT NULL DEFAULT 10,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, parent_item_id)    REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, component_item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  CHECK (parent_item_id <> component_item_id),
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  EXCLUDE USING gist (tenant_id WITH =, parent_item_id WITH =, component_item_id WITH =,
                      daterange(effective_from, effective_to, '[]') WITH &&)
);

-- §2 #53 item_supplier_mappings
CREATE TABLE ledger.item_supplier_mappings (
  id                         UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id                    UUID NOT NULL,
  supplier_id                UUID NOT NULL,
  manufacturer_name          VARCHAR(60),
  supplier_sku               VARCHAR(30) NOT NULL,
  supplier_barcode           VARCHAR(20),
  purchase_uom               VARCHAR(20) NOT NULL DEFAULT 'יחידה',
  lead_time_days             SMALLINT CHECK (lead_time_days IS NULL OR lead_time_days >= 0),
  moq_scaled4                BIGINT CHECK (moq_scaled4 IS NULL OR moq_scaled4 > 0),
  last_purchase_price_micros BIGINT CHECK (last_purchase_price_micros IS NULL OR last_purchase_price_micros >= 0),
  currency_code              CHAR(3) REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  is_preferred               BOOLEAN NOT NULL DEFAULT false,
  is_active                  BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, item_id, supplier_id, supplier_sku),
  FOREIGN KEY (tenant_id, item_id)     REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_id) REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #8 warehouses (R4-ADJ-06/18) + REG-17 zone columns
CREATE TABLE ledger.warehouses (
  id                       UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  warehouse_code           VARCHAR(15) NOT NULL,
  warehouse_name           VARCHAR(50) NOT NULL,
  branch_id                UUID,
  warehouse_kind           TEXT NOT NULL CHECK (warehouse_kind IN ('REGULAR','BONDED','QUARANTINE_DAMAGED','CONSIGNMENT_IN','CONSIGNMENT_OUT','TECHNICIAN_VAN','CUSTOMER_REWORK')),
  valuation_pool           TEXT GENERATED ALWAYS AS (CASE WHEN warehouse_kind = 'BONDED' THEN 'BONDED'
                                                          WHEN warehouse_kind IN ('CONSIGNMENT_IN','CUSTOMER_REWORK') THEN 'EXCLUDED_CONSIGNMENT'
                                                          ELSE 'NON_BONDED' END) STORED,
  is_atp_available         BOOLEAN NOT NULL DEFAULT true,
  is_default_po_ship_to    BOOLEAN NOT NULL DEFAULT false,
  holder_name              VARCHAR(60),
  holder_address           VARCHAR(100),
  is_default               BOOLEAN NOT NULL DEFAULT false,
  is_active                BOOLEAN NOT NULL DEFAULT true,
  storage_zone_group       TEXT NOT NULL DEFAULT 'GENERAL' CHECK (storage_zone_group IN ('ACID','ALKALI_BLEACH','FLAMMABLE','FOOD','GENERAL')),
  incompatible_with_groups TEXT[] NOT NULL DEFAULT '{}',
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, warehouse_code),
  UNIQUE (tenant_id, id, valuation_pool),
  UNIQUE (tenant_id, id, warehouse_kind),
  FOREIGN KEY (tenant_id, branch_id) REFERENCES ledger.branches(tenant_id, id) ON DELETE RESTRICT,
  CHECK (NOT is_default OR warehouse_kind = 'REGULAR'),
  CHECK (warehouse_kind <> 'CONSIGNMENT_OUT' OR (length(btrim(COALESCE(holder_name,''))) >= 2 AND length(btrim(COALESCE(holder_address,''))) >= 3))
);
CREATE UNIQUE INDEX uq_wh_default ON ledger.warehouses (tenant_id, branch_id) NULLS NOT DISTINCT WHERE is_default AND is_active;
CREATE UNIQUE INDEX uq_wh_default_po ON ledger.warehouses (tenant_id) WHERE is_default_po_ship_to AND is_active;

-- §2 #54 warehouse_locations (+ REG-17 zone columns)
CREATE TABLE ledger.warehouse_locations (
  id                       UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  warehouse_id             UUID NOT NULL,
  location_code            VARCHAR(30) NOT NULL,
  zone                     VARCHAR(15),
  aisle                    VARCHAR(15),
  shelf                    VARCHAR(15),
  bin                      VARCHAR(15),
  location_barcode         VARCHAR(30),
  is_pickable              BOOLEAN NOT NULL DEFAULT true,
  is_active                BOOLEAN NOT NULL DEFAULT true,
  storage_zone_group       TEXT NOT NULL DEFAULT 'GENERAL' CHECK (storage_zone_group IN ('ACID','ALKALI_BLEACH','FLAMMABLE','FOOD','GENERAL')),
  incompatible_with_groups TEXT[] NOT NULL DEFAULT '{}',
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, warehouse_id, location_code),
  UNIQUE (tenant_id, warehouse_id, id),
  FOREIGN KEY (tenant_id, warehouse_id) REFERENCES ledger.warehouses(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #56 tenant_inventory_guardrails (one row per tenant)
CREATE TABLE ledger.tenant_inventory_guardrails (
  tenant_id                   UUID PRIMARY KEY REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  duplicate_sku_in_order_mode TEXT NOT NULL DEFAULT 'WARN' CHECK (duplicate_sku_in_order_mode IN ('BLOCK','WARN','ALLOW')),
  below_cost_sale_mode        TEXT NOT NULL DEFAULT 'WARN' CHECK (below_cost_sale_mode IN ('BLOCK','WARN','ALLOW')),
  min_margin_bps              INTEGER CHECK (min_margin_bps IS NULL OR min_margin_bps BETWEEN -10000 AND 10000),
  enforce_serial_on_delivery  BOOLEAN NOT NULL DEFAULT true,
  updated_by                  UUID NOT NULL,
  updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, updated_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #27 price_lists (+ REG-19 is_b2c_consumer)
CREATE TABLE ledger.price_lists (
  id                 UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  price_list_code    VARCHAR(20) NOT NULL,
  price_list_name    VARCHAR(50) NOT NULL,
  list_kind          TEXT NOT NULL CHECK (list_kind IN ('SALES','COST_REFERENCE','PURCHASE')),
  currency_code      CHAR(3) NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  prices_include_vat BOOLEAN NOT NULL DEFAULT false,
  effective_from     DATE NOT NULL,
  effective_to       DATE,
  is_active          BOOLEAN NOT NULL DEFAULT true,
  is_b2c_consumer    BOOLEAN NOT NULL DEFAULT false,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, price_list_code, effective_from),
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  CHECK (NOT is_b2c_consumer OR (currency_code = 'ILS' AND prices_include_vat = true)),
  EXCLUDE USING gist (tenant_id WITH =, price_list_code WITH =, daterange(effective_from, effective_to, '[]') WITH &&)
    WHERE (is_active = true)
);

-- §2 #28 price_list_items
CREATE TABLE ledger.price_list_items (
  id                UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  price_list_id     UUID NOT NULL,
  item_id           UUID NOT NULL,
  uom_name          VARCHAR(20) NOT NULL DEFAULT 'יחידה',
  min_qty_scaled4   BIGINT NOT NULL DEFAULT 10000 CHECK (min_qty_scaled4 > 0),
  unit_price_micros BIGINT NOT NULL CHECK (unit_price_micros >= 0),
  discount_bps      INTEGER NOT NULL DEFAULT 0 CHECK (discount_bps BETWEEN 0 AND 10000),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, price_list_id, item_id, uom_name, min_qty_scaled4),
  FOREIGN KEY (tenant_id, price_list_id) REFERENCES ledger.price_lists(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id)       REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT
);

-- §2 #29 customer_item_codes
CREATE TABLE ledger.customer_item_codes (
  id                         UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_id                UUID NOT NULL,
  customer_sku               VARCHAR(30) NOT NULL,
  customer_barcode           VARCHAR(20),
  item_id                    UUID NOT NULL,
  uom_name                   VARCHAR(20) NOT NULL DEFAULT 'יחידה',
  expected_unit_price_micros BIGINT CHECK (expected_unit_price_micros IS NULL OR expected_unit_price_micros >= 0),
  price_tolerance_bps        INTEGER NOT NULL DEFAULT 0 CHECK (price_tolerance_bps BETWEEN 0 AND 10000),
  is_active                  BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, customer_id, customer_sku),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id)     REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_cust_item_barcode ON ledger.customer_item_codes (tenant_id, customer_id, customer_barcode) WHERE customer_barcode IS NOT NULL;

-- §2 #49 customer_family_discounts
CREATE TABLE ledger.customer_family_discounts (
  id             UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_id    UUID NOT NULL,
  family_id      UUID NOT NULL,
  discount_bps   INTEGER NOT NULL CHECK (discount_bps BETWEEN 0 AND 10000),
  effective_from DATE NOT NULL DEFAULT CURRENT_DATE,
  effective_to   DATE,
  is_active      BOOLEAN NOT NULL DEFAULT true,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, family_id)   REFERENCES ledger.item_families(tenant_id, id) ON DELETE RESTRICT,
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  EXCLUDE USING gist (tenant_id WITH =, customer_id WITH =, family_id WITH =, daterange(effective_from, effective_to, '[]') WITH &&)
    WHERE (is_active = true)
);

-- §2 #58 customer_special_prices
CREATE TABLE ledger.customer_special_prices (
  id                        UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_id               UUID NOT NULL,
  item_id                   UUID NOT NULL,
  uom_name                  VARCHAR(20) NOT NULL DEFAULT 'יחידה',
  min_qty_scaled4           BIGINT NOT NULL DEFAULT 10000 CHECK (min_qty_scaled4 > 0),
  currency_code             CHAR(3) NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  special_unit_price_micros BIGINT CHECK (special_unit_price_micros IS NULL OR special_unit_price_micros >= 0),
  special_discount_bps      INTEGER CHECK (special_discount_bps IS NULL OR special_discount_bps BETWEEN 0 AND 10000),
  effective_from            DATE NOT NULL,
  effective_to              DATE,
  is_active                 BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id)     REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  CHECK (num_nonnulls(special_unit_price_micros, special_discount_bps) = 1),
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  EXCLUDE USING gist (tenant_id WITH =, customer_id WITH =, item_id WITH =, uom_name WITH =, min_qty_scaled4 WITH =,
                      daterange(effective_from, effective_to, '[]') WITH &&) WHERE (is_active = true)
);

-- §2 #59 promotional_campaigns
CREATE TABLE ledger.promotional_campaigns (
  id                    UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id             UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  promo_code            VARCHAR(20) NOT NULL,
  promo_name            VARCHAR(60) NOT NULL,
  target_item_id        UUID,
  target_family_id      UUID,
  customer_segment_code VARCHAR(20),
  discount_bps          INTEGER NOT NULL CHECK (discount_bps BETWEEN 1 AND 10000),
  min_qty_scaled4       BIGINT NOT NULL DEFAULT 10000 CHECK (min_qty_scaled4 > 0),
  effective_from        DATE NOT NULL,
  effective_to          DATE NOT NULL,
  priority              SMALLINT NOT NULL DEFAULT 100,
  is_active             BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, promo_code),
  FOREIGN KEY (tenant_id, target_item_id)   REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, target_family_id) REFERENCES ledger.item_families(tenant_id, id) ON DELETE RESTRICT,
  CHECK (effective_to >= effective_from)
);

-- §2 #60 shipping_fee_rules
CREATE TABLE ledger.shipping_fee_rules (
  id                         UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  rule_name                  VARCHAR(50) NOT NULL,
  customer_segment_code      VARCHAR(20),
  min_order_ex_vat_agorot    BIGINT NOT NULL CHECK (min_order_ex_vat_agorot > 0),
  shipping_fee_ex_vat_agorot BIGINT NOT NULL CHECK (shipping_fee_ex_vat_agorot > 0),
  shipping_service_item_id   UUID NOT NULL,
  shipping_service_item_kind TEXT GENERATED ALWAYS AS ('SERVICE') STORED,
  effective_from             DATE NOT NULL,
  effective_to               DATE,
  is_active                  BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, shipping_service_item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, shipping_service_item_id, shipping_service_item_kind) REFERENCES ledger.items(tenant_id, id, item_kind) ON DELETE RESTRICT,
  CHECK (effective_to IS NULL OR effective_to >= effective_from)
);

-- §2 #61 blanket_orders
CREATE TABLE ledger.blanket_orders (
  id               UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id        UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  blanket_no       VARCHAR(20) NOT NULL,
  order_side       TEXT NOT NULL CHECK (order_side IN ('SALES','PURCHASE')),
  customer_id      UUID,
  supplier_id      UUID,
  currency_code    CHAR(3) NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  valid_from       DATE NOT NULL,
  valid_to         DATE NOT NULL,
  max_total_agorot BIGINT CHECK (max_total_agorot IS NULL OR max_total_agorot > 0),
  status           TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','ACTIVE','EXHAUSTED','EXPIRED','CLOSED')),
  created_by       UUID NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, blanket_no),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_id) REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)  REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (valid_to >= valid_from),
  CHECK ((order_side = 'SALES' AND customer_id IS NOT NULL AND supplier_id IS NULL)
      OR (order_side = 'PURCHASE' AND supplier_id IS NOT NULL AND customer_id IS NULL))
);

-- §2 #62 blanket_order_lines
CREATE TABLE ledger.blanket_order_lines (
  id                       UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  blanket_order_id         UUID NOT NULL,
  line_no                  SMALLINT NOT NULL CHECK (line_no > 0),
  item_id                  UUID NOT NULL,
  committed_qty_scaled4    BIGINT NOT NULL CHECK (committed_qty_scaled4 > 0),
  unit_price_ex_vat_micros BIGINT NOT NULL CHECK (unit_price_ex_vat_micros >= 0),
  fulfilled_qty_scaled4    BIGINT NOT NULL DEFAULT 0 CHECK (fulfilled_qty_scaled4 >= 0),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, blanket_order_id, line_no),
  FOREIGN KEY (tenant_id, blanket_order_id) REFERENCES ledger.blanket_orders(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id)          REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT
);

-- ===========================================================================
-- Pack A compliance catalog (v1.4: REG-16/17/18/19/20)
-- ===========================================================================

-- §5.1 #73 item_chemical_compliance (1:1 with items)
CREATE TABLE ledger.item_chemical_compliance (
  item_id                               UUID NOT NULL,
  tenant_id                             UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  is_hazardous_chemical                 BOOLEAN NOT NULL DEFAULT false,
  applicable_il_standards               TEXT[] NOT NULL DEFAULT '{}'
    CHECK (applicable_il_standards <@ ARRAY['SI_2302_1','SI_438_1','SI_1417','SI_139','SI_261','SI_2250_1','SI_4272']::text[]),
  is_biocide                            BOOLEAN NOT NULL DEFAULT false,
  biocide_bpr_approval_no               VARCHAR(50),
  current_sds_attachment_id             UUID,
  sds_version_no                        VARCHAR(20),
  sds_version_date                      DATE,
  current_sds_language                  CHAR(2) NOT NULL DEFAULT 'he',
  sds_matches_current_formulation       BOOLEAN NOT NULL DEFAULT false,
  clp_hazard_pictograms                 TEXT[] NOT NULL DEFAULT '{}',
  clp_h_statements                      TEXT[] NOT NULL DEFAULT '{}',
  clp_p_statements                      TEXT[] NOT NULL DEFAULT '{}',
  un_number                             VARCHAR(10),
  hazard_class                          VARCHAR(20),
  emergency_code                        VARCHAR(20),
  requires_child_cap                    BOOLEAN NOT NULL DEFAULT false,
  requires_tactile_triangle             BOOLEAN NOT NULL DEFAULT false,
  storage_incompatibility_group         TEXT NOT NULL DEFAULT 'GENERAL' CHECK (storage_incompatibility_group IN ('ACID','ALKALI_BLEACH','FLAMMABLE','FOOD','GENERAL')),
  poison_permit_required                BOOLEAN NOT NULL DEFAULT false,
  poison_class                          CHAR(1) CHECK (poison_class IS NULL OR poison_class IN ('A','B','C','D')),
  max_warehouse_qty_kg                  NUMERIC(14,3) CHECK (max_warehouse_qty_kg IS NULL OR max_warehouse_qty_kg > 0),
  hebrew_label_verified_for_sds_version VARCHAR(20),
  PRIMARY KEY (tenant_id, item_id),
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  CHECK (NOT is_biocide OR biocide_bpr_approval_no IS NOT NULL),
  CHECK (NOT poison_permit_required OR poison_class IS NOT NULL)
);

-- §5.1 #74 item_sds_versions (append-only)
CREATE TABLE ledger.item_sds_versions (
  id                         UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id                    UUID NOT NULL,
  version_no                 VARCHAR(20) NOT NULL,
  version_date               DATE NOT NULL,
  language                   CHAR(2) NOT NULL,
  file_attachment_id         UUID NOT NULL,
  file_sha256                BYTEA NOT NULL CHECK (octet_length(file_sha256) = 32),
  clp_diff_summary           TEXT,
  hebrew_label_review_status TEXT NOT NULL DEFAULT 'PENDING_REVIEW' CHECK (hebrew_label_review_status IN ('PENDING_REVIEW','VERIFIED')),
  hebrew_label_verified_at   TIMESTAMPTZ,
  verified_by                UUID,
  created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, item_id, version_no),
  FOREIGN KEY (tenant_id, item_id)     REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, verified_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((hebrew_label_review_status = 'VERIFIED') = (verified_by IS NOT NULL AND hebrew_label_verified_at IS NOT NULL))
);

-- §5.1 #75 tenant_poison_permits
CREATE TABLE ledger.tenant_poison_permits (
  id               UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id        UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  permit_no        VARCHAR(40) NOT NULL,
  permit_class     CHAR(1) NOT NULL CHECK (permit_class IN ('A','B','C','D')),
  licensing_regime TEXT NOT NULL CHECK (licensing_regime IN ('TRANSITIONAL_7Y_2024','INTEGRATED_2027')),
  valid_from       DATE NOT NULL,
  valid_until      DATE NOT NULL,
  moep_district    VARCHAR(40) NOT NULL,
  status           TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','EXPIRED','REVOKED')),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, permit_no),
  CHECK (valid_until >= valid_from)
);

-- §5.1 #76 tenant_poison_permit_limits
CREATE TABLE ledger.tenant_poison_permit_limits (
  id                   UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  permit_id            UUID NOT NULL,
  un_number            VARCHAR(10),
  item_id              UUID,
  substance_name_he    VARCHAR(100) NOT NULL,
  max_warehouse_qty_kg NUMERIC(14,3) NOT NULL CHECK (max_warehouse_qty_kg > 0),
  alert_threshold_pct  SMALLINT NOT NULL DEFAULT 80 CHECK (alert_threshold_pct BETWEEN 1 AND 100),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, permit_id) REFERENCES ledger.tenant_poison_permits(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id)   REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  CHECK (num_nonnulls(un_number, item_id) >= 1)
);

-- §5.1 #82 cosmetic_responsible_persons
CREATE TABLE ledger.cosmetic_responsible_persons (
  id                 UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  full_name          VARCHAR(80) NOT NULL,
  il_id_or_vat       CHAR(9) NOT NULL CHECK (il_id_or_vat ~ '^[0-9]{9}$'),
  address_he         VARCHAR(160) NOT NULL,
  email              TEXT NOT NULL,
  phone              VARCHAR(30) NOT NULL,
  license_or_reg_ref VARCHAR(60),
  status             TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SUSPENDED','REVOKED')),
  is_active          BOOLEAN GENERATED ALWAYS AS (status = 'ACTIVE') STORED,
  UNIQUE (tenant_id, id)
);

-- §5.1 #83 item_cosmetic_compliance (1:1 with items)
CREATE TABLE ledger.item_cosmetic_compliance (
  tenant_id               UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id                 UUID NOT NULL,
  cosmetic_route          TEXT NOT NULL CHECK (cosmetic_route IN ('LEGACY_LICENSE','EU_NOTIFICATION')),
  moh_license_no          VARCHAR(40),
  moh_license_valid_until DATE,
  admin_extension_until   DATE,
  portal_notification_no  VARCHAR(40),
  notification_valid_until DATE,
  responsible_person_id   UUID NOT NULL,
  pif_file_attachment_id  UUID NOT NULL,
  effective_valid_until   DATE GENERATED ALWAYS AS (CASE WHEN cosmetic_route = 'LEGACY_LICENSE'
                                                         THEN GREATEST(moh_license_valid_until, admin_extension_until)
                                                         ELSE notification_valid_until END) STORED,
  PRIMARY KEY (tenant_id, item_id),
  FOREIGN KEY (tenant_id, item_id)               REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, responsible_person_id) REFERENCES ledger.cosmetic_responsible_persons(tenant_id, id) ON DELETE RESTRICT,
  CHECK (cosmetic_route <> 'LEGACY_LICENSE' OR (moh_license_no IS NOT NULL AND moh_license_valid_until IS NOT NULL)),
  CHECK (cosmetic_route <> 'EU_NOTIFICATION' OR (portal_notification_no IS NOT NULL AND notification_valid_until IS NOT NULL))
);

-- §5.1 #84 item_consumer_labeling (payload validated by trigger in 0039)
CREATE TABLE ledger.item_consumer_labeling (
  tenant_id            UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id              UUID NOT NULL,
  hebrew_label_payload JSONB NOT NULL CHECK (jsonb_typeof(hebrew_label_payload) = 'object'),
  schema_version       VARCHAR(10) NOT NULL DEFAULT '1.0' CHECK (schema_version = '1.0'),
  label_template_code  VARCHAR(30) NOT NULL DEFAULT 'IL_CONSUMER_STD',
  updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, item_id),
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT
);

-- §5.1 #85 item_shrinkflation_events
CREATE TABLE ledger.item_shrinkflation_events (
  id                          UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id                     UUID NOT NULL,
  replaced_item_id            UUID,
  old_net_content_scaled4     BIGINT NOT NULL CHECK (old_net_content_scaled4 > 0),
  new_net_content_scaled4     BIGINT NOT NULL CHECK (new_net_content_scaled4 > 0),
  net_content_unit            TEXT NOT NULL CHECK (net_content_unit IN ('ML','L','G','KG','UNIT','TABS')),
  reduction_abs_scaled4       BIGINT GENERATED ALWAYS AS (old_net_content_scaled4 - new_net_content_scaled4) STORED,
  disclosed_reduction_pct_bps INTEGER NOT NULL CHECK (disclosed_reduction_pct_bps > 0),
  first_market_date           DATE NOT NULL,
  banner_placement            VARCHAR(20) NOT NULL DEFAULT 'FRONT' CHECK (banner_placement = 'FRONT'),
  disclosure_text_he          VARCHAR(120) NOT NULL,
  disclosure_until            DATE NOT NULL,
  detected_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, item_id)          REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, replaced_item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  CHECK (new_net_content_scaled4 < old_net_content_scaled4),
  CHECK (disclosure_until >= (first_market_date + INTERVAL '6 months')::date),
  CHECK (disclosed_reduction_pct_bps = ROUND(((old_net_content_scaled4 - new_net_content_scaled4)::numeric
                                              / old_net_content_scaled4::numeric) * 10000)::integer)
);

-- §5.1 #86 item_packaging_sheets
CREATE TABLE ledger.item_packaging_sheets (
  id                      UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  item_id                 UUID NOT NULL,
  stream                  TEXT NOT NULL CHECK (stream IN ('HOUSEHOLD','COMMERCIAL')),
  tmir_family_code        VARCHAR(10) NOT NULL REFERENCES ledger.tmir_product_families(family_code) ON DELETE RESTRICT,
  level                   TEXT NOT NULL CHECK (level IN ('SALES','GROUP','TRANSPORT')),
  material_type           TEXT NOT NULL CHECK (material_type IN ('PLASTIC','PAPER_CARDBOARD','GLASS','METAL','WOOD','BEVERAGE_CARTON','COMPOSITE','OTHER')),
  eco_modulation_category VARCHAR(30) NOT NULL DEFAULT 'STANDARD',
  recyclability_grade     TEXT NOT NULL DEFAULT 'B' CHECK (recyclability_grade IN ('A','B','C','D','NON_RECYCLABLE')),
  recycled_content_pct    SMALLINT NOT NULL DEFAULT 0 CHECK (recycled_content_pct BETWEEN 0 AND 100),
  is_reusable             BOOLEAN NOT NULL DEFAULT false CHECK (is_reusable = false),
  disposable_weight_grams NUMERIC(12,3) NOT NULL CHECK (disposable_weight_grams > 0),
  billing_stream_derived  TEXT GENERATED ALWAYS AS (CASE WHEN level = 'TRANSPORT' THEN 'COMMERCIAL' ELSE stream END) STORED,
  effective_from          DATE NOT NULL,
  effective_to            DATE,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, item_id) REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  EXCLUDE USING gist (tenant_id WITH =, item_id WITH =, level WITH =, material_type WITH =,
                      daterange(effective_from, effective_to, '[]') WITH &&)
);

-- §5.1 #87 tenant_tamir_profiles
CREATE TABLE ledger.tenant_tamir_profiles (
  id                               UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                        UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  reporting_year                   SMALLINT NOT NULL CHECK (reporting_year BETWEEN 2020 AND 2100),
  first_reporting_year             SMALLINT NOT NULL CHECK (first_reporting_year BETWEEN 2020 AND 2100),
  household_method                 TEXT NOT NULL CHECK (household_method IN ('DETAILED','REDUCED','TURNOVER')),
  local_turnover_agorot            BIGINT NOT NULL CHECK (local_turnover_agorot >= 0),
  prior_year_packaging_tons        NUMERIC(12,3) NOT NULL DEFAULT 0 CHECK (prior_year_packaging_tons >= 0),
  is_five_year_detailed_reset_year BOOLEAN GENERATED ALWAYS AS (((reporting_year - 2027) % 5 = 0) AND reporting_year >= 2027) STORED,
  commercial_tr_enabled            BOOLEAN NOT NULL DEFAULT true,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, reporting_year),
  CHECK (first_reporting_year <= reporting_year),
  CHECK (reporting_year <> first_reporting_year OR household_method <> 'TURNOVER'),
  CHECK (local_turnover_agorot <= 4000000000 OR household_method = 'DETAILED'),
  CHECK (household_method <> 'TURNOVER' OR prior_year_packaging_tons < 300),
  CHECK (NOT (((reporting_year - 2027) % 5 = 0) AND reporting_year >= 2027) OR household_method <> 'TURNOVER')
);

-- §5.1 #96 packaging_reduced_conversion_factors
CREATE TABLE ledger.packaging_reduced_conversion_factors (
  id                     UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  family_code            VARCHAR(10) NOT NULL REFERENCES ledger.tmir_product_families(family_code) ON DELETE RESTRICT,
  unit_kind              TEXT NOT NULL CHECK (unit_kind IN ('UNIT','PACK','CARTON','LITER','KG')),
  packaging_material     TEXT NOT NULL CHECK (packaging_material IN ('PLASTIC','PAPER_CARDBOARD','GLASS','METAL','WOOD','BEVERAGE_CARTON','COMPOSITE','OTHER')),
  grams_per_unit_scaled4 NUMERIC(12,4) NOT NULL CHECK (grams_per_unit_scaled4 > 0),
  valid_from             DATE NOT NULL,
  valid_to               DATE,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, family_code, unit_kind, packaging_material, valid_from),
  CHECK (valid_to IS NULL OR valid_to >= valid_from),
  EXCLUDE USING gist (tenant_id WITH =, family_code WITH =, unit_kind WITH =, packaging_material WITH =,
                      daterange(valid_from, valid_to, '[]') WITH &&)
);

RESET ROLE;
