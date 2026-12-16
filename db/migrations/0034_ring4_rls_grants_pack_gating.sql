-- ============================================================================
-- 0034  Ring 4 — ENABLE + FORCE RLS with pack gating, TRUNCATE block,
--       one-shot unique indexes, least-privilege grants (spec 04 §1.2)
-- ----------------------------------------------------------------------------
--  * every Ring 4 tenant table: p_tenant_iso USING tenant match,
--    WITH CHECK tenant match AND ledger.pack_enabled(tenant_id, <pack>) —
--    a write into a table of a disabled pack fails at the DB even with a GRANT;
--  * tenant_enabled_packs: tenant match only (written by guard RPCs);
--  * global tables (#1, #2, #48, #67, #68, #97): no RLS, SELECT for readers;
--  * every *_token_id column is one-shot (UNIQUE partial); every 1:1 *_je_id
--    too, except the many-to-one columns the spec allows.
-- ============================================================================

CREATE TABLE ledger._r4_pack_tables (
  table_name TEXT PRIMARY KEY,
  pack_code  TEXT NOT NULL CHECK (pack_code IN ('PACK_INVENTORY_COMMERCE','PACK_IMPORT_LANDED_COST','PACK_FIXED_ASSETS','PACK_FINANCE_OPS','REGISTRY')),
  tier2_writable BOOLEAN NOT NULL DEFAULT false
);
ALTER TABLE ledger._r4_pack_tables OWNER TO il_erp_owner;
COMMENT ON TABLE ledger._r4_pack_tables IS 'Ring 4 catalog: which pack gates each tenant table (read by tests and pack agents; static).';

INSERT INTO ledger._r4_pack_tables (table_name, pack_code, tier2_writable) VALUES
  ('tenant_enabled_packs','REGISTRY',false),
  -- Pack A
  ('item_families','PACK_INVENTORY_COMMERCE',true),('item_templates','PACK_INVENTORY_COMMERCE',true),
  ('variant_attributes','PACK_INVENTORY_COMMERCE',true),('items','PACK_INVENTORY_COMMERCE',true),
  ('item_uom_conversions','PACK_INVENTORY_COMMERCE',true),('item_components','PACK_INVENTORY_COMMERCE',true),
  ('item_supplier_mappings','PACK_INVENTORY_COMMERCE',true),('warehouses','PACK_INVENTORY_COMMERCE',true),
  ('warehouse_locations','PACK_INVENTORY_COMMERCE',true),('tenant_inventory_guardrails','PACK_INVENTORY_COMMERCE',false),
  ('price_lists','PACK_INVENTORY_COMMERCE',true),('price_list_items','PACK_INVENTORY_COMMERCE',true),
  ('customer_item_codes','PACK_INVENTORY_COMMERCE',true),('customer_family_discounts','PACK_INVENTORY_COMMERCE',true),
  ('customer_special_prices','PACK_INVENTORY_COMMERCE',true),('promotional_campaigns','PACK_INVENTORY_COMMERCE',true),
  ('shipping_fee_rules','PACK_INVENTORY_COMMERCE',true),('blanket_orders','PACK_INVENTORY_COMMERCE',true),
  ('blanket_order_lines','PACK_INVENTORY_COMMERCE',true),('inventory_lots','PACK_INVENTORY_COMMERCE',true),
  ('inventory_stock_balances','PACK_INVENTORY_COMMERCE',false),('inventory_reservations','PACK_INVENTORY_COMMERCE',false),
  ('inventory_movements','PACK_INVENTORY_COMMERCE',false),('inventory_cost_layers','PACK_INVENTORY_COMMERCE',false),
  ('inventory_layer_cost_adjustments','PACK_INVENTORY_COMMERCE',false),('inventory_avg_cost_ledger','PACK_INVENTORY_COMMERCE',false),
  ('inventory_cost_consumptions','PACK_INVENTORY_COMMERCE',false),('inventory_shortfall_queue','PACK_INVENTORY_COMMERCE',false),
  ('inventory_valuation_snapshots','PACK_INVENTORY_COMMERCE',false),('inventory_nrv_writedowns','PACK_INVENTORY_COMMERCE',false),
  ('warehouse_assemblies','PACK_INVENTORY_COMMERCE',true),('warehouse_assembly_lines','PACK_INVENTORY_COMMERCE',true),
  ('stock_counts','PACK_INVENTORY_COMMERCE',true),('stock_count_sheets','PACK_INVENTORY_COMMERCE',true),
  ('stock_count_lines','PACK_INVENTORY_COMMERCE',true),('stock_count_reconciliations','PACK_INVENTORY_COMMERCE',false),
  ('periodic_inventory_closings','PACK_INVENTORY_COMMERCE',false),('inventory_serials','PACK_INVENTORY_COMMERCE',false),
  ('inventory_disposal_orders','PACK_INVENTORY_COMMERCE',true),('rma_orders','PACK_INVENTORY_COMMERCE',true),
  ('item_chemical_compliance','PACK_INVENTORY_COMMERCE',false),('item_sds_versions','PACK_INVENTORY_COMMERCE',false),
  ('tenant_poison_permits','PACK_INVENTORY_COMMERCE',false),('tenant_poison_permit_limits','PACK_INVENTORY_COMMERCE',false),
  ('poison_ledger','PACK_INVENTORY_COMMERCE',false),('recall_events','PACK_INVENTORY_COMMERCE',false),
  ('recall_event_lots','PACK_INVENTORY_COMMERCE',false),('recall_notifications','PACK_INVENTORY_COMMERCE',false),
  ('incoming_qc_inspections','PACK_INVENTORY_COMMERCE',false),('lot_certificates','PACK_INVENTORY_COMMERCE',false),
  ('cosmetic_responsible_persons','PACK_INVENTORY_COMMERCE',false),('item_cosmetic_compliance','PACK_INVENTORY_COMMERCE',false),
  ('item_consumer_labeling','PACK_INVENTORY_COMMERCE',false),('item_shrinkflation_events','PACK_INVENTORY_COMMERCE',false),
  ('item_packaging_sheets','PACK_INVENTORY_COMMERCE',false),('tenant_tamir_profiles','PACK_INVENTORY_COMMERCE',false),
  ('tamir_filings','PACK_INVENTORY_COMMERCE',false),('hazardous_waste_annual_filings','PACK_INVENTORY_COMMERCE',false),
  ('consumer_cancellation_requests','PACK_INVENTORY_COMMERCE',false),('consumer_price_history','PACK_INVENTORY_COMMERCE',false),
  ('packaging_exemption_tracking','PACK_INVENTORY_COMMERCE',false),('packaging_reduced_conversion_factors','PACK_INVENTORY_COMMERCE',false),
  -- Pack B
  ('customs_tariffs','PACK_IMPORT_LANDED_COST',true),('customs_tariff_fta_rates','PACK_IMPORT_LANDED_COST',true),
  ('import_cases','PACK_IMPORT_LANDED_COST',true),('import_case_documents','PACK_IMPORT_LANDED_COST',true),
  ('customs_declarations','PACK_IMPORT_LANDED_COST',true),('customs_declaration_lines','PACK_IMPORT_LANDED_COST',true),
  ('import_case_cost_lines','PACK_IMPORT_LANDED_COST',true),('import_cost_allocations','PACK_IMPORT_LANDED_COST',false),
  ('bonded_warehouse_releases','PACK_IMPORT_LANDED_COST',true),('bonded_warehouse_release_lines','PACK_IMPORT_LANDED_COST',true),
  ('importer_authorizations','PACK_IMPORT_LANDED_COST',false),('product_compliance_files','PACK_IMPORT_LANDED_COST',false),
  ('importer_commitment_letters','PACK_IMPORT_LANDED_COST',false),('product_compliance_shipments','PACK_IMPORT_LANDED_COST',false),
  -- Pack C
  ('asset_categories','PACK_FIXED_ASSETS',true),('fixed_assets','PACK_FIXED_ASSETS',true),
  ('fixed_asset_sources','PACK_FIXED_ASSETS',true),('depreciation_runs','PACK_FIXED_ASSETS',false),
  ('depreciation_lines','PACK_FIXED_ASSETS',false),
  -- Pack D
  ('loans','PACK_FINANCE_OPS',true),('loan_amortization_lines','PACK_FINANCE_OPS',true),
  ('deferral_schedules','PACK_FINANCE_OPS',true),('deferral_schedule_lines','PACK_FINANCE_OPS',true),
  ('payroll_batches','PACK_FINANCE_OPS',true),('payroll_batch_lines','PACK_FINANCE_OPS',false),
  ('payroll_import_templates','PACK_FINANCE_OPS',false),('budgets','PACK_FINANCE_OPS',false),
  ('budget_lines','PACK_FINANCE_OPS',false);

-- every catalogued table must exist and carry tenant_id; every Ring 4 tenant table must be catalogued
DO $$
DECLARE v_missing TEXT; v_n INT;
BEGIN
  SELECT string_agg(t.table_name, ',') INTO v_missing FROM ledger._r4_pack_tables t
   WHERE NOT EXISTS (SELECT 1 FROM information_schema.columns c
                      WHERE c.table_schema = 'ledger' AND c.table_name = t.table_name AND c.column_name = 'tenant_id');
  IF v_missing IS NOT NULL THEN RAISE EXCEPTION '0034: catalogued tables missing or without tenant_id: %', v_missing; END IF;
  SELECT count(*) INTO v_n FROM ledger._r4_pack_tables;
  IF v_n <> 91 THEN RAISE EXCEPTION '0034: expected 91 Ring 4 tenant tables, catalogued %', v_n; END IF;
END $$;

-- ---------------------------------------------------------------------------
-- RLS + FORCE + TRUNCATE block
-- ---------------------------------------------------------------------------
SET LOCAL ROLE il_erp_owner;
DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT table_name, pack_code FROM ledger._r4_pack_tables ORDER BY table_name LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY', r.table_name);
    EXECUTE format('ALTER TABLE ledger.%I FORCE ROW LEVEL SECURITY', r.table_name);
    IF r.pack_code = 'REGISTRY' THEN
      EXECUTE format('CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
                        USING (tenant_id = ledger.current_tenant_id())
                        WITH CHECK (tenant_id = ledger.current_tenant_id())', r.table_name);
    ELSE
      EXECUTE format('CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
                        USING (tenant_id = ledger.current_tenant_id())
                        WITH CHECK (tenant_id = ledger.current_tenant_id() AND ledger.pack_enabled(tenant_id, %L))',
                     r.table_name, r.pack_code);
    END IF;
    EXECUTE format('CREATE TRIGGER trg_%s_no_truncate BEFORE TRUNCATE ON ledger.%I
                      FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate()', r.table_name, r.table_name);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%s_no_truncate', r.table_name, r.table_name);
  END LOOP;
END $$;

-- global tables: TRUNCATE block too (reference data is statutory)
DO $$
DECLARE v TEXT;
BEGIN
  FOREACH v IN ARRAY ARRAY['il_statutory_depreciation_rates','il_statutory_depreciation_rate_versions',
                           'standard_uom_conversions','tmir_product_families','tmir_tariff_versions','approved_standards_labs'] LOOP
    EXECUTE format('CREATE TRIGGER trg_%s_no_truncate BEFORE TRUNCATE ON ledger.%I
                      FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate()', v, v);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%s_no_truncate', v, v);
  END LOOP;
END $$;

-- ---------------------------------------------------------------------------
-- One-shot unique indexes: every header-level *_token_id, and every 1:1 *_je_id
-- (many-to-one by spec: inventory_movements.cogs_je_id,
--  import_case_cost_lines.accrual_je_id, inventory_layer_cost_adjustments.je_id;
--  deferral_schedules.source_je_id — one source JE may seed several schedules)
-- ---------------------------------------------------------------------------
DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN
    SELECT c.table_name, c.column_name
      FROM information_schema.columns c
      JOIN ledger._r4_pack_tables t ON t.table_name = c.table_name
     WHERE c.table_schema = 'ledger' AND c.data_type = 'uuid'
       AND (c.column_name LIKE '%token_id' OR c.column_name LIKE '%je_id')
       AND (c.table_name, c.column_name) NOT IN (
             ('inventory_movements','cogs_je_id'),
             ('import_case_cost_lines','accrual_je_id'),
             ('inventory_layer_cost_adjustments','je_id'),
             ('deferral_schedules','source_je_id'),
             -- line-level token stamps: one consumed batch/document token may cover many rows
             -- (one-shot consumption is enforced by _r3_consume_token, not by the stamp)
             ('inventory_movements','override_token_id'),
             ('import_case_cost_lines','supplementary_approval_token_id'),
             ('deferral_schedule_lines','approval_token_id'),
             ('loan_amortization_lines','approval_token_id'))
     ORDER BY 1, 2
  LOOP
    EXECUTE format('CREATE UNIQUE INDEX %I ON ledger.%I (tenant_id, %I) WHERE %I IS NOT NULL',
                   left('uq_r4_' || r.table_name || '_' || r.column_name, 63), r.table_name, r.column_name, r.column_name);
  END LOOP;
END $$;
RESET ROLE;

-- ---------------------------------------------------------------------------
-- Grants (spec §1.2 / R4-ADJ-15)
-- ---------------------------------------------------------------------------
DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT table_name, pack_code, tier2_writable FROM ledger._r4_pack_tables ORDER BY table_name LOOP
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', r.table_name);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.%I TO il_erp_guard', r.table_name);
    EXECUTE format('GRANT SELECT ON ledger.%I TO il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post', r.table_name);
    IF r.tier2_writable THEN
      EXECUTE format('GRANT INSERT, UPDATE ON ledger.%I TO il_erp_tier2_draft, il_erp_tier2_issue', r.table_name);
    END IF;
    IF r.pack_code = 'PACK_FINANCE_OPS' THEN
      EXECUTE format('GRANT SELECT ON ledger.%I TO il_erp_treasury_worker', r.table_name);
    END IF;
  END LOOP;
END $$;
-- payroll lines: SELECT is routed through read_payroll_batch_lines() (Layer 6) — no tier read
REVOKE SELECT ON ledger.payroll_batch_lines FROM il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

DO $$
DECLARE v TEXT;
BEGIN
  FOREACH v IN ARRAY ARRAY['il_statutory_depreciation_rates','il_statutory_depreciation_rate_versions',
                           'standard_uom_conversions','tmir_product_families','tmir_tariff_versions','approved_standards_labs'] LOOP
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', v);
    EXECUTE format('GRANT SELECT ON ledger.%I TO il_erp_guard, il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_treasury_worker', v);
  END LOOP;
END $$;

REVOKE ALL ON ledger._r4_pack_tables FROM PUBLIC;
GRANT SELECT ON ledger._r4_pack_tables TO il_erp_guard, il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
