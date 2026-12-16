-- ============================================================================
-- 0500 — History cut-over: opening stock may be NEGATIVE per (item, warehouse), as the old system held it.
--
-- Why: at the cut-over the kernel on-hand quantity per (item, warehouse) must equal the old system exactly, negative
-- rows included. A type-800 opening receipt is inbound only (OPENING_800 > 0). A negative opening row is an EXIT on the
-- cut-over day, before any live document.
--
-- 1. inventory_movements.movement_kind takes OPENING_NEGATIVE_800: an outbound opening movement (qty < 0), with no
--    source document and with a reason. OPENING_800 keeps its meaning (inbound, > 0). The seal check
--    (_r4a_before_seal_migration, INV_OPENING_GAP) still sums OPENING_800 only: this migration does not change it.
-- 2. mig_key_map.entity takes OPENING_NEG_STOCK: the importer maps each negative row (cut-over|item|warehouse) to its
--    movement, so a re-run writes nothing twice.
-- 3. ledger.import_opening_negative_stock(): writes ONE such movement through the Pack A cost engine (_r4a_move):
--    - the on-hand balance of (item, warehouse) goes down by the quantity (it may go below 0);
--    - the exit first takes the pool's cost layers (stock of the same pool in another warehouse, loaded before it);
--    - the rest of the quantity is a pool deficit: one row in inventory_shortfall_queue at the given provisional unit
--      cost. A later receipt or a stock count settles it (FIFO by shortfall date), as for any live negative exit.
--    - no journal entry, in either inventory GL mode (as for OPENING_800).
--    Only before the migration seal, only inside an import batch, only with the migration-import permission.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- 1. movement kinds -----------------------------------------------------------
ALTER TABLE ledger.inventory_movements DROP CONSTRAINT inventory_movements_movement_kind_check;
ALTER TABLE ledger.inventory_movements ADD CONSTRAINT inventory_movements_movement_kind_check CHECK (movement_kind IN (
  'OPENING_800','OPENING_NEGATIVE_800','PURCHASE_RECEIPT_600','PURCHASE_DIRECT_700','PURCHASE_RETURN_610','PURCHASE_CREDIT_710',
  'SALES_DELIVERY_200','SALES_DIRECT_305_320','SALES_RETURN_210','SALES_CREDIT_330','GENERAL_IN_810','GENERAL_OUT_820',
  'TRANSFER_OUT_830','TRANSFER_IN_830','STOCK_COUNT_ADJ_840','ASSEMBLY_OUT_910','ASSEMBLY_IN_900','BONDED_RELEASE_OUT',
  'BONDED_RELEASE_IN','KIT_COMPONENT_OUT','KIT_COMPONENT_RETURN'));

-- the direction check of 0032 has a generated name: find it by its text, then replace it with a named one
DO $$
DECLARE v_name TEXT;
BEGIN
  SELECT c.conname INTO v_name FROM pg_constraint c
   WHERE c.conrelid = 'ledger.inventory_movements'::regclass AND c.contype = 'c'
     AND pg_get_constraintdef(c.oid) LIKE '%OPENING_800%' AND pg_get_constraintdef(c.oid) LIKE '%qty_delta_scaled4 > 0%'
     AND pg_get_constraintdef(c.oid) LIKE '%qty_delta_scaled4 < 0%';
  IF v_name IS NULL THEN
    RAISE EXCEPTION '0500: the movement direction check of inventory_movements was not found';
  END IF;
  EXECUTE format('ALTER TABLE ledger.inventory_movements DROP CONSTRAINT %I', v_name);
END $$;
ALTER TABLE ledger.inventory_movements ADD CONSTRAINT inventory_movements_direction_check CHECK (CASE
    WHEN movement_kind IN ('OPENING_800','PURCHASE_RECEIPT_600','PURCHASE_DIRECT_700','SALES_RETURN_210','SALES_CREDIT_330',
                           'GENERAL_IN_810','TRANSFER_IN_830','ASSEMBLY_IN_900','BONDED_RELEASE_IN','KIT_COMPONENT_RETURN')
      THEN qty_delta_scaled4 > 0
    WHEN movement_kind IN ('OPENING_NEGATIVE_800','PURCHASE_RETURN_610','PURCHASE_CREDIT_710','SALES_DELIVERY_200','SALES_DIRECT_305_320',
                           'GENERAL_OUT_820','TRANSFER_OUT_830','ASSEMBLY_OUT_910','BONDED_RELEASE_OUT','KIT_COMPONENT_OUT')
      THEN qty_delta_scaled4 < 0
    ELSE true END);
-- a negative opening row is never a document line, and it always says why it exists
ALTER TABLE ledger.inventory_movements ADD CONSTRAINT inventory_movements_opening_negative_check CHECK (
  movement_kind <> 'OPENING_NEGATIVE_800'
  OR (source_document_id IS NULL AND transfer_pair_id IS NULL AND reverses_movement_id IS NULL AND stock_count_id IS NULL
      AND length(btrim(COALESCE(adjustment_reason, ''))) >= 3));

-- 2. importer key map ---------------------------------------------------------
ALTER TABLE ledger.mig_key_map DROP CONSTRAINT mig_key_map_entity_check;
ALTER TABLE ledger.mig_key_map ADD CONSTRAINT mig_key_map_entity_check CHECK (entity = ANY (ARRAY[
  'GL_ACCOUNT'::text, 'CUSTOMER'::text, 'SUPPLIER'::text, 'WAREHOUSE'::text, 'ITEM'::text, 'IMPORT_BATCH'::text,
  'OPENING_JE'::text, 'OPENING_STOCK_DOC'::text, 'PAYMENT_TERM'::text, 'SUPPLIER_BANK_REQUEST'::text,
  'OPENING_NEG_STOCK'::text]));

-- 3. the loader ---------------------------------------------------------------
CREATE FUNCTION ledger.import_opening_negative_stock(p_tenant_id uuid, p_import_batch_id uuid, p_movement_date date,
  p_item_id uuid, p_warehouse_id uuid, p_qty_scaled4 bigint, p_unit_cost_micros bigint, p_reason text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx    UUID := ledger.current_tenant_id();
  v_actor  UUID;
  v_sealed TIMESTAMPTZ;
  v_kind   TEXT;
  v_pool   TEXT;
  mv       RECORD;
BEGIN
  PERFORM ledger.l6_guard_irreversible('IMPORT_OPENING_NEGATIVE_STOCK', 'ledger.migration_import',
    p_warehouse_ids => ARRAY[p_warehouse_id]);   -- 0500: IRREVERSIBLE
  IF v_ctx IS NULL OR v_ctx <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: import_opening_negative_stock forbidden after %', v_sealed USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM ledger.import_batches WHERE tenant_id = p_tenant_id AND id = p_import_batch_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_BATCH_UNKNOWN: %', p_import_batch_id USING ERRCODE = 'P0002';
  END IF;
  IF p_movement_date IS NULL THEN
    RAISE EXCEPTION 'INV_OPENING_NEG_ARGS: the movement date is required' USING ERRCODE = '22023';
  END IF;
  IF p_qty_scaled4 IS NULL OR p_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'INV_OPENING_NEG_ARGS: pass the negative quantity as a positive number (got %)', p_qty_scaled4 USING ERRCODE = '22023';
  END IF;
  IF p_unit_cost_micros IS NULL OR p_unit_cost_micros < 0 THEN
    RAISE EXCEPTION 'INV_OPENING_NEG_ARGS: the provisional unit cost must be 0 or more (got %)', p_unit_cost_micros USING ERRCODE = '22023';
  END IF;
  IF length(btrim(COALESCE(p_reason, ''))) < 3 THEN
    RAISE EXCEPTION 'INV_OPENING_NEG_ARGS: a reason is required' USING ERRCODE = '22023';
  END IF;
  SELECT item_kind INTO v_kind FROM ledger.items WHERE tenant_id = p_tenant_id AND id = p_item_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_ITEM_UNKNOWN: %', p_item_id USING ERRCODE = '23503';
  END IF;
  SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = p_warehouse_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_UNKNOWN: %', p_warehouse_id USING ERRCODE = '23503';
  END IF;
  IF v_pool = 'EXCLUDED_CONSIGNMENT' THEN
    RAISE EXCEPTION 'INV_OPENING_NEG_POOL: third-party consignment stock is not owned stock' USING ERRCODE = '23514';
  END IF;

  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[p_movement_date], ARRAY[p_item_id], ARRAY[v_pool],
                               ARRAY[p_warehouse_id], NULL);                                        -- 1-5, 17, 18, 19
  SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_actor, p_movement_date, 'OPENING_NEGATIVE_800', p_item_id,
    p_warehouse_id, NULL, -p_qty_scaled4, NULL, NULL, NULL,
    p_reason => p_reason, p_allow_negative => true, p_provisional_unit_micros => p_unit_cost_micros);   -- 30, movement
  RETURN mv.movement_id;
END;
$function$;
ALTER FUNCTION ledger.import_opening_negative_stock(uuid, uuid, date, uuid, uuid, bigint, bigint, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.import_opening_negative_stock(uuid, uuid, date, uuid, uuid, bigint, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.import_opening_negative_stock(uuid, uuid, date, uuid, uuid, bigint, bigint, text) TO il_erp_tier3_post;
