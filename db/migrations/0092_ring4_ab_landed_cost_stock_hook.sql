-- =============================================================================
-- 0092  Ring 4 integration — Pack B (import / landed cost) x Pack A (inventory)
-- -----------------------------------------------------------------------------
-- Pack B (0051/0052) computes landed-cost and bonded-release values, posts the GL side and hands the
-- stock side to ledger.r4_apply_stock_cost_adjustment(). Pack B shipped a STUB that only staged rows.
-- This file makes the stock side real and closes the gaps between the two packs:
--
--   A. Case stamp       a 600/700 receipt line that names an import case stamps import_case_id on its
--                       movement and its FIFO layer (Pack A's planner never passed the case to _r4a_move).
--   B. Bonded release   ledger._r4ab_bonded_release_move(): BONDED_RELEASE_OUT of the NAMED source layer at
--                       exactly Pack B's transferred value + BONDED_RELEASE_IN into a child layer
--                       (parent_outbound_movement_id = the OUT movement) carrying value + capitalised duty.
--                       Follows _r4a_move's conventions: guard-owned, rank-18 pool locks asserted, balances
--                       (30) before cost rows (32), shortfall queue settled first, average ledger in MA.
--   C. The hook         r4_apply_stock_cost_adjustment() (same signature, idempotent per batch_ref):
--                       LANDED_COST -> Pack A _r4a_apply_cost_adjustment() (FIFO: the named layer;
--                       MOVING_AVERAGE: a layer of the (item, pool) is chosen, Pack A appends the avg row);
--                       BONDED_RELEASE -> B above, then the release line's out/in movement ids are stamped.
--                       Staging rows are kept as the audit trail / idempotency key (payload + applied ids).
--   D. Pack B readers   _r4b_layer_value / _r4b_layer_open no longer add or subtract staging rows (they would
--                       double count now that the rows are real); _r4b_layer_open values a MOVING_AVERAGE
--                       layer at its pro-rata share of the pool average.
--   E. Locks            _r4b_lock_case_items() takes rank 18 for every item reachable from the case's layers
--                       (bonded-release / 830 children, assembly kits), so the hook only ASSERTS rank 18.
--   F. MA allocation    _r4b_emit_landed_cost_adjustments(): the MOVING_AVERAGE branch now follows released
--                       bonded units into the NON_BONDED pool and floors a negative share at the pool value.
--   G. Pack A guard     tg_r4a_cost_rows_append_only(): refused UPDATEs now raise INV_APPEND_ONLY (42501), not 42703.
--
-- Every replaced object is the base text plus the lines marked [0092]. Guard-owned objects are replaced as
-- superuser (RESET ROLE), so owner and ACL are kept; every new function is guard-owned and not PUBLIC.
-- =============================================================================

RESET ROLE;

-- ---------------------------------------------------------------------------
-- A. Case stamp on receipts (600 / 700 lines with document_lines.import_case_id)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4ab_movement_case_stamp()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_case UUID; v_status TEXT;
BEGIN
  IF NEW.import_case_id IS NOT NULL OR NEW.source_document_line_id IS NULL
     OR NEW.movement_kind NOT IN ('PURCHASE_RECEIPT_600','PURCHASE_DIRECT_700') THEN
    RETURN NEW;
  END IF;
  SELECT import_case_id INTO v_case FROM ledger.document_lines
   WHERE tenant_id = NEW.tenant_id AND id = NEW.source_document_line_id;
  IF v_case IS NULL THEN RETURN NEW; END IF;
  SELECT status INTO v_status FROM ledger.import_cases WHERE tenant_id = NEW.tenant_id AND id = v_case;
  IF v_status IN ('CLOSED_FINAL','CLOSED_SUPPLEMENTED','CANCELLED') THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: a receipt cannot join import case % (%)', v_case, v_status USING ERRCODE = '23514';
  END IF;
  NEW.import_case_id := v_case;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4ab_movement_case_stamp BEFORE INSERT ON ledger.inventory_movements
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4ab_movement_case_stamp();
ALTER TABLE ledger.inventory_movements ENABLE ALWAYS TRIGGER trg_r4ab_movement_case_stamp;

-- a root layer inherits the case of its receipt movement (children carry their own, set by their writer)
CREATE FUNCTION ledger.tg_r4ab_layer_case_stamp()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF NEW.import_case_id IS NULL AND NEW.parent_outbound_movement_id IS NULL AND NEW.assembly_order_id IS NULL THEN
    SELECT m.import_case_id INTO NEW.import_case_id FROM ledger.inventory_movements m
     WHERE m.tenant_id = NEW.tenant_id AND m.id = NEW.source_movement_id
       AND m.movement_kind IN ('PURCHASE_RECEIPT_600','PURCHASE_DIRECT_700');
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4ab_layer_case_stamp BEFORE INSERT ON ledger.inventory_cost_layers
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4ab_layer_case_stamp();
ALTER TABLE ledger.inventory_cost_layers ENABLE ALWAYS TRIGGER trg_r4ab_layer_case_stamp;

-- ---------------------------------------------------------------------------
-- B. Bonded release: one release line = BONDED_RELEASE_OUT (named layer) + BONDED_RELEASE_IN (child layer)
--    p_out_value : value leaving INVENTORY_BONDED (Pack B already credited it; never recomputed here)
--    p_cap       : duty + purchase tax + other release costs, capitalised on top of p_out_value
--    Returns the two movements, the child layer and any shortfall COGS true-up of the NON_BONDED pool.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4ab_bonded_release_move(
  p_tenant_id UUID, p_actor UUID, p_date DATE, p_case_id UUID, p_release_id UUID, p_source_layer_id UUID,
  p_item_id UUID, p_lot_id UUID, p_from_wh UUID, p_to_wh UUID, p_qty BIGINT, p_out_value BIGINT, p_cap BIGINT,
  OUT out_movement_id UUID, OUT in_movement_id UUID, OUT child_layer_id UUID, OUT cogs_trueup BIGINT)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c       ledger.tenant_enabled_packs%ROWTYPE := ledger._r4a_cfg(p_tenant_id);
  v_ma    BOOLEAN := c.inventory_costing_method = 'MOVING_AVERAGE';
  v_layer ledger.inventory_cost_layers%ROWTYPE;
  v_from  RECORD;
  v_to    RECORD;
  v_bal   RECORD;
  v_val   BIGINT;
  v_avg   RECORD;
  v_in    BIGINT;
  v_seq   BIGINT;
  v_l     RECORD;
  v_rem   BIGINT;
  v_s     BIGINT;
  v_act   BIGINT;
  v_alloc BIGINT := 0;
  v_settled BIGINT := 0;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  cogs_trueup := 0;
  IF p_qty IS NULL OR p_qty <= 0 OR p_out_value IS NULL OR p_out_value < 0 OR p_cap IS NULL OR p_cap < 0 THEN
    RAISE EXCEPTION 'INV_BONDED_RELEASE_ARGS: qty > 0, transferred value >= 0 and capitalised >= 0 are required' USING ERRCODE = '22023';
  END IF;
  SELECT warehouse_kind, valuation_pool INTO v_from FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = p_from_wh;
  SELECT warehouse_kind, valuation_pool INTO v_to   FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = p_to_wh;
  IF v_from.valuation_pool IS DISTINCT FROM 'BONDED' OR v_to.valuation_pool IS DISTINCT FROM 'NON_BONDED' THEN
    RAISE EXCEPTION 'INV_BONDED_RELEASE_POOLS: a release moves BONDED -> NON_BONDED (got % -> %)', v_from.valuation_pool, v_to.valuation_pool
      USING ERRCODE = '23514';
  END IF;
  -- rank 18 for both pools must already be held by the caller (taken before its rank-20 case lock)
  PERFORM ledger._r4a_assert_pool_locked(p_tenant_id, p_item_id, 'BONDED');
  PERFORM ledger._r4a_assert_pool_locked(p_tenant_id, p_item_id, 'NON_BONDED');

  -- balances (rank 30) before cost rows (rank 32)
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, jsonb_build_array(
    jsonb_build_object('item_id', p_item_id, 'warehouse_id', p_from_wh, 'lot_id', p_lot_id),
    jsonb_build_object('item_id', p_item_id, 'warehouse_id', p_to_wh, 'lot_id', p_lot_id)));
  SELECT * INTO v_layer FROM ledger.inventory_cost_layers WHERE tenant_id = p_tenant_id AND id = p_source_layer_id FOR UPDATE;
  IF NOT FOUND OR v_layer.item_id <> p_item_id OR v_layer.valuation_pool <> 'BONDED'
     OR v_layer.import_case_id IS DISTINCT FROM p_case_id OR v_layer.lot_id IS DISTINCT FROM p_lot_id THEN
    RAISE EXCEPTION 'INV_BONDED_RELEASE_LAYER: layer % is not a BONDED layer of item % / lot % in case %',
      p_source_layer_id, p_item_id, p_lot_id, p_case_id USING ERRCODE = '23514';
  END IF;
  IF p_qty > v_layer.remaining_qty_scaled4 THEN
    RAISE EXCEPTION 'INV_BONDED_RELEASE_QTY: layer % holds %, release asks %', p_source_layer_id, v_layer.remaining_qty_scaled4, p_qty
      USING ERRCODE = '23514';
  END IF;
  -- the value leaving must be what the subledger holds (Pack B's GL is already posted: fail closed, never recompute)
  IF v_ma THEN
    SELECT * INTO v_avg FROM ledger._r4a_avg_state(p_tenant_id, p_item_id, 'BONDED');
    IF p_out_value > GREATEST(v_avg.post_value, 0) OR (p_qty = v_avg.post_qty AND p_out_value <> v_avg.post_value) THEN
      RAISE EXCEPTION 'INV_BONDED_RELEASE_VALUE: % agorot for % of the BONDED pool (qty %, value %)', p_out_value, p_qty,
        v_avg.post_qty, v_avg.post_value USING ERRCODE = '23514';
    END IF;
  ELSE
    v_val := ledger._r4a_layer_value_asof(p_tenant_id, p_source_layer_id, 'infinity'::date);
    IF p_out_value > v_val OR (p_qty = v_layer.remaining_qty_scaled4 AND p_out_value <> v_val) THEN
      RAISE EXCEPTION 'INV_BONDED_RELEASE_VALUE: % agorot for % of layer % (remaining %, value %)', p_out_value, p_qty,
        p_source_layer_id, v_layer.remaining_qty_scaled4, v_val USING ERRCODE = '23514';
    END IF;
  END IF;
  SELECT on_hand_qty_scaled4 AS on_hand, reserved_qty_scaled4 AS reserved INTO v_bal FROM ledger.inventory_stock_balances
   WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND warehouse_id = p_from_wh AND lot_id IS NOT DISTINCT FROM p_lot_id;
  IF p_qty > COALESCE(v_bal.on_hand, 0) - COALESCE(v_bal.reserved, 0) THEN
    RAISE EXCEPTION 'INV_NEGATIVE_STOCK: bonded warehouse holds % free of item %, release asks %',
      COALESCE(v_bal.on_hand, 0) - COALESCE(v_bal.reserved, 0), p_item_id, p_qty USING ERRCODE = '23514';
  END IF;

  -- ===================== OUT (BONDED) =====================
  UPDATE ledger.inventory_stock_balances SET on_hand_qty_scaled4 = on_hand_qty_scaled4 - p_qty, updated_at = now()
   WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND warehouse_id = p_from_wh AND lot_id IS NOT DISTINCT FROM p_lot_id;
  out_movement_id := ledger.gen_uuid_v7();
  v_seq := ledger.r4_next_sequence(p_tenant_id, 'INV_MOVEMENT');
  INSERT INTO ledger.inventory_movements (id, tenant_id, movement_seq, movement_date, fiscal_period_id, item_id, warehouse_id,
    valuation_pool, lot_id, movement_kind, qty_delta_scaled4, unit_cost_micros, total_cost_agorot, import_case_id, bonded_release_id, created_by)
  VALUES (out_movement_id, p_tenant_id, v_seq, p_date, (ledger._r3_period(p_tenant_id, p_date)).id, p_item_id, p_from_wh,
    'BONDED', p_lot_id, 'BONDED_RELEASE_OUT', -p_qty, ledger._r4a_rdiv(p_out_value::numeric * 100000000, p_qty), -p_out_value,
    p_case_id, p_release_id, p_actor);
  INSERT INTO ledger.inventory_cost_consumptions (tenant_id, outbound_movement_id, cost_layer_id, item_id, valuation_pool,
    consumption_date, consumed_qty_scaled4, unit_cost_at_consumption_micros, cost_agorot)
  VALUES (p_tenant_id, out_movement_id, p_source_layer_id, p_item_id, 'BONDED', p_date, p_qty,
    ledger._r4a_rdiv(p_out_value::numeric * 100000000, p_qty), p_out_value);
  UPDATE ledger.inventory_cost_layers SET remaining_qty_scaled4 = remaining_qty_scaled4 - p_qty
   WHERE tenant_id = p_tenant_id AND id = p_source_layer_id;
  IF v_ma THEN
    INSERT INTO ledger.inventory_avg_cost_ledger (tenant_id, item_id, valuation_pool, event_date, event_seq, movement_id,
      delta_qty_scaled4, delta_value_agorot, post_qty_scaled4, post_value_agorot, post_unit_cost_micros)
    VALUES (p_tenant_id, p_item_id, 'BONDED', p_date, v_avg.event_seq + 1, out_movement_id, -p_qty, -p_out_value,
      v_avg.post_qty - p_qty, v_avg.post_value - p_out_value,
      CASE WHEN v_avg.post_qty - p_qty > 0 THEN v_avg.unit_micros ELSE 0 END);   -- an exit does not move the average
  END IF;

  -- ===================== IN (NON_BONDED) =====================
  v_in := p_out_value + p_cap;
  UPDATE ledger.inventory_stock_balances SET on_hand_qty_scaled4 = on_hand_qty_scaled4 + p_qty, updated_at = now()
   WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND warehouse_id = p_to_wh AND lot_id IS NOT DISTINCT FROM p_lot_id;
  in_movement_id := ledger.gen_uuid_v7();
  v_seq := ledger.r4_next_sequence(p_tenant_id, 'INV_MOVEMENT');
  INSERT INTO ledger.inventory_movements (id, tenant_id, movement_seq, movement_date, fiscal_period_id, item_id, warehouse_id,
    valuation_pool, lot_id, movement_kind, qty_delta_scaled4, unit_cost_micros, total_cost_agorot, import_case_id, bonded_release_id, created_by)
  VALUES (in_movement_id, p_tenant_id, v_seq, p_date, (ledger._r3_period(p_tenant_id, p_date)).id, p_item_id, p_to_wh,
    'NON_BONDED', p_lot_id, 'BONDED_RELEASE_IN', p_qty, ledger._r4a_rdiv(v_in::numeric * 100000000, p_qty), v_in,
    p_case_id, p_release_id, p_actor);
  child_layer_id := ledger.gen_uuid_v7();
  INSERT INTO ledger.inventory_cost_layers (id, tenant_id, item_id, valuation_pool, lot_id, source_movement_id, parent_outbound_movement_id,
    import_case_id, layer_date, layer_seq, original_qty_scaled4, remaining_qty_scaled4, original_value_agorot, base_unit_cost_micros)
  VALUES (child_layer_id, p_tenant_id, p_item_id, 'NON_BONDED', p_lot_id, in_movement_id, out_movement_id,
    p_case_id, p_date, v_seq, p_qty, p_qty, v_in, ledger._r4a_rdiv(v_in::numeric * 100000000, p_qty));

  -- the NON_BONDED shortfall queue is settled first, oldest first (as _r4a_move does for any entry)
  v_rem := p_qty;
  FOR v_l IN SELECT q.id, q.outbound_movement_id, q.remaining_deficit_scaled4 AS rem, q.provisional_unit_cost_micros AS prov
               FROM ledger.inventory_shortfall_queue q
              WHERE q.tenant_id = p_tenant_id AND q.item_id = p_item_id AND q.valuation_pool = 'NON_BONDED' AND q.remaining_deficit_scaled4 > 0
              ORDER BY q.shortfall_date, q.id FOR UPDATE LOOP
    EXIT WHEN v_rem = 0;
    v_s := LEAST(v_rem, v_l.rem);
    v_act := CASE WHEN v_settled + v_s = p_qty THEN v_in - v_alloc ELSE ledger._r4a_rdiv(v_in::numeric * v_s, p_qty) END;
    v_alloc := v_alloc + v_act;
    v_settled := v_settled + v_s;
    cogs_trueup := cogs_trueup + v_act - ledger._r4a_rdiv(v_s::numeric * v_l.prov, 100000000);
    INSERT INTO ledger.inventory_cost_consumptions (tenant_id, outbound_movement_id, cost_layer_id, item_id, valuation_pool,
      consumption_date, consumed_qty_scaled4, unit_cost_at_consumption_micros, cost_agorot)
    VALUES (p_tenant_id, v_l.outbound_movement_id, child_layer_id, p_item_id, 'NON_BONDED', p_date, v_s,
      ledger._r4a_rdiv(v_act::numeric * 100000000, v_s), v_act);
    UPDATE ledger.inventory_shortfall_queue
       SET remaining_deficit_scaled4 = remaining_deficit_scaled4 - v_s,
           settled_at = CASE WHEN remaining_deficit_scaled4 - v_s = 0 THEN now() END
     WHERE tenant_id = p_tenant_id AND id = v_l.id;
    v_rem := v_rem - v_s;
  END LOOP;
  IF v_settled > 0 THEN
    UPDATE ledger.inventory_cost_layers SET remaining_qty_scaled4 = remaining_qty_scaled4 - v_settled
     WHERE tenant_id = p_tenant_id AND id = child_layer_id;
  END IF;

  IF v_ma THEN
    SELECT * INTO v_avg FROM ledger._r4a_avg_state(p_tenant_id, p_item_id, 'NON_BONDED');
    INSERT INTO ledger.inventory_avg_cost_ledger (tenant_id, item_id, valuation_pool, event_date, event_seq, movement_id,
      delta_qty_scaled4, delta_value_agorot, post_qty_scaled4, post_value_agorot, post_unit_cost_micros)
    VALUES (p_tenant_id, p_item_id, 'NON_BONDED', p_date, v_avg.event_seq + 1, in_movement_id, p_qty, v_in,
      v_avg.post_qty + p_qty, v_avg.post_value + v_in,
      CASE WHEN v_avg.post_qty + p_qty > 0 THEN ledger._r4a_rdiv((v_avg.post_value + v_in)::numeric * 100000000, v_avg.post_qty + p_qty)
           ELSE 0 END);
    IF cogs_trueup <> 0 THEN
      SELECT * INTO v_avg FROM ledger._r4a_avg_state(p_tenant_id, p_item_id, 'NON_BONDED');
      INSERT INTO ledger.inventory_avg_cost_ledger (tenant_id, item_id, valuation_pool, event_date, event_seq, movement_id,
        delta_qty_scaled4, delta_value_agorot, post_qty_scaled4, post_value_agorot, post_unit_cost_micros)
      VALUES (p_tenant_id, p_item_id, 'NON_BONDED', p_date, v_avg.event_seq + 1, in_movement_id, 0, -cogs_trueup,
        v_avg.post_qty, v_avg.post_value - cogs_trueup,
        CASE WHEN v_avg.post_qty > 0 THEN ledger._r4a_rdiv((v_avg.post_value - cogs_trueup)::numeric * 100000000, v_avg.post_qty) ELSE 0 END);
    END IF;
  END IF;
END;
$$;

-- MOVING_AVERAGE target layer for a pool-level landed-cost delta: a layer of (item, pool) that still holds units,
-- dated on/before the effective date, whose value stays >= 0 after the delta; the case's own layers first.
CREATE FUNCTION ledger._r4ab_ma_target_layer(p_tenant_id UUID, p_case_id UUID, p_item_id UUID, p_pool TEXT, p_date DATE, p_delta BIGINT)
RETURNS UUID LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT l.id FROM ledger.inventory_cost_layers l
   WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.valuation_pool = p_pool
     AND l.remaining_qty_scaled4 > 0 AND l.layer_date <= p_date
     AND ledger._r4a_layer_value_asof(p_tenant_id, l.id, 'infinity'::date) + p_delta >= 0
   ORDER BY (l.import_case_id IS NOT DISTINCT FROM p_case_id) DESC, l.layer_date DESC, l.layer_seq DESC, l.id
   LIMIT 1
$$;

-- ---------------------------------------------------------------------------
-- C. The hook (replaces Pack B's 0051 stub; same signature, same RETURNS, same idempotency per batch_ref)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.r4_apply_stock_cost_adjustment(p_tenant_id UUID, p_adjustments JSONB)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $body$
DECLARE
  v_ref    TEXT := p_adjustments->>'batch_ref';
  v_case   UUID := (p_adjustments->>'import_case_id')::uuid;
  v_je     UUID := (p_adjustments->>'je_id')::uuid;
  v_date   DATE := (p_adjustments->>'effective_date')::date;
  v_actor  UUID := (p_adjustments->>'actor_user_id')::uuid;
  c        ledger.tenant_enabled_packs%ROWTYPE;
  v_n      INTEGER := 0;
  v_old    INTEGER;
  e        JSONB;
  v_layer  UUID;
  v_adj    UUID;
  v_delta  BIGINT;
  v_mv     RECORD;
  v_line   RECORD;
  v_trueup BIGINT := 0;
  v_out    JSONB := '[]'::jsonb;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  c := ledger._r4a_cfg(p_tenant_id);
  IF jsonb_typeof(p_adjustments) IS DISTINCT FROM 'object' OR v_ref IS NULL OR length(v_ref) NOT BETWEEN 1 AND 64
     OR v_case IS NULL OR v_date IS NULL OR v_actor IS NULL
     OR jsonb_typeof(p_adjustments->'adjustments') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'R4_STOCK_ADJ_SHAPE: batch_ref, import_case_id, effective_date, actor_user_id and an adjustments array are required'
      USING ERRCODE = '22023';
  END IF;
  -- idempotency: a batch is applied once; its staging rows are the receipt
  SELECT count(*) INTO v_old FROM ledger.r4b_stock_cost_adjustment_staging WHERE tenant_id = p_tenant_id AND batch_ref = v_ref;
  IF v_old > 0 THEN
    RETURN jsonb_build_object('accepted', v_old, 'replay', true);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = v_case) THEN
    RAISE EXCEPTION 'R4_STOCK_ADJ_CASE: import case % not found', v_case USING ERRCODE = '23503';
  END IF;

  FOR e IN SELECT x FROM jsonb_array_elements(p_adjustments->'adjustments') x LOOP
    v_n := v_n + 1;
    IF e->>'kind' = 'LANDED_COST' THEN
      v_delta := (e->>'delta_value_agorot')::bigint;
      IF COALESCE(e->>'stage', '') NOT IN ('ESTIMATED','FINAL_TRUEUP','SUPPLEMENTARY') OR COALESCE(v_delta, 0) = 0
         OR (e->>'import_cost_allocation_id') IS NULL
         OR num_nonnulls(e->>'cost_layer_id', e->>'avg_item_id') <> 1 THEN
        RAISE EXCEPTION 'R4_STOCK_ADJ_SHAPE: LANDED_COST #% needs stage, a non-zero delta, an allocation and exactly one target', v_n
          USING ERRCODE = '22023';
      END IF;
      IF NOT EXISTS (SELECT 1 FROM ledger.import_cost_allocations a WHERE a.tenant_id = p_tenant_id
                        AND a.id = (e->>'import_cost_allocation_id')::uuid AND a.import_case_id = v_case) THEN
        RAISE EXCEPTION 'R4_STOCK_ADJ_ALLOCATION: % is not an allocation of case %', e->>'import_cost_allocation_id', v_case
          USING ERRCODE = '23503';
      END IF;
      IF (e->>'cost_layer_id') IS NOT NULL THEN
        IF c.inventory_costing_method <> 'FIFO' THEN
          RAISE EXCEPTION 'R4_STOCK_ADJ_TARGET: a layer target needs FIFO (tenant is %)', c.inventory_costing_method USING ERRCODE = '23514';
        END IF;
        v_layer := (e->>'cost_layer_id')::uuid;
      ELSE
        IF c.inventory_costing_method <> 'MOVING_AVERAGE' OR COALESCE(e->>'valuation_pool', '') NOT IN ('NON_BONDED','BONDED') THEN
          RAISE EXCEPTION 'R4_STOCK_ADJ_TARGET: an (item, pool) target needs MOVING_AVERAGE and a pool (tenant is %)',
            c.inventory_costing_method USING ERRCODE = '23514';
        END IF;
        v_layer := ledger._r4ab_ma_target_layer(p_tenant_id, v_case, (e->>'avg_item_id')::uuid, e->>'valuation_pool', v_date, v_delta);
        IF v_layer IS NULL THEN
          RAISE EXCEPTION 'R4_STOCK_ADJ_NO_LAYER: no layer of item % / pool % can carry % agorot on %', e->>'avg_item_id',
            e->>'valuation_pool', v_delta, v_date USING ERRCODE = '23514';
        END IF;
      END IF;
      -- Pack A asserts rank 18, locks the layer (32), keeps value_asof >= 0 and, in MOVING_AVERAGE, appends the avg row
      v_adj := ledger._r4a_apply_cost_adjustment(p_tenant_id, v_layer, v_date, 'LANDED_TRUEUP', v_delta, v_actor,
                 (e->>'import_cost_allocation_id')::uuid, NULL, NULL, v_je);
      INSERT INTO ledger.r4b_stock_cost_adjustment_staging (tenant_id, batch_ref, seq, import_case_id, je_id, kind, stage,
        cost_layer_id, avg_item_id, valuation_pool, import_cost_allocation_id, delta_value_agorot, payload, effective_date, created_by)
      VALUES (p_tenant_id, v_ref, v_n, v_case, v_je, 'LANDED_COST', e->>'stage',
        (e->>'cost_layer_id')::uuid, (e->>'avg_item_id')::uuid, e->>'valuation_pool',
        (e->>'import_cost_allocation_id')::uuid, v_delta,
        e || jsonb_build_object('applied_layer_id', v_layer, 'layer_adjustment_id', v_adj), v_date, v_actor);
      v_out := v_out || jsonb_build_array(jsonb_build_object('seq', v_n, 'layer_adjustment_id', v_adj, 'cost_layer_id', v_layer));

    ELSIF e->>'kind' = 'BONDED_RELEASE' THEN
      SELECT l.*, r.from_warehouse_id AS r_from, r.to_warehouse_id AS r_to, r.status AS r_status
        INTO v_line
        FROM ledger.bonded_warehouse_release_lines l
        JOIN ledger.bonded_warehouse_releases r ON r.tenant_id = l.tenant_id AND r.id = l.bonded_release_id
       WHERE l.tenant_id = p_tenant_id AND l.id = (e->>'bonded_release_line_id')::uuid FOR UPDATE OF l;
      IF NOT FOUND OR v_line.bonded_release_id IS DISTINCT FROM (e->>'bonded_release_id')::uuid OR v_line.import_case_id <> v_case
         OR v_line.item_id IS DISTINCT FROM (e->>'item_id')::uuid OR v_line.lot_id IS DISTINCT FROM (e->>'lot_id')::uuid
         OR v_line.source_cost_layer_id IS DISTINCT FROM (e->>'source_cost_layer_id')::uuid
         OR v_line.released_qty_scaled4 IS DISTINCT FROM (e->>'qty_scaled4')::bigint
         OR v_line.r_from IS DISTINCT FROM (e->>'from_warehouse_id')::uuid OR v_line.r_to IS DISTINCT FROM (e->>'to_warehouse_id')::uuid
         OR (v_line.allocated_duty_agorot + v_line.allocated_purchase_tax_agorot + v_line.allocated_other_release_costs_agorot)
            IS DISTINCT FROM (e->>'capitalized_agorot')::bigint THEN
        RAISE EXCEPTION 'R4_STOCK_ADJ_RELEASE_MISMATCH: BONDED_RELEASE #% does not match release line %', v_n, e->>'bonded_release_line_id'
          USING ERRCODE = '23514';
      END IF;
      IF v_line.out_movement_id IS NOT NULL OR v_line.r_status <> 'DRAFT' THEN
        RAISE EXCEPTION 'R4_STOCK_ADJ_RELEASE_DONE: release line % already moved stock', v_line.id USING ERRCODE = '23514';
      END IF;
      SELECT * INTO v_mv FROM ledger._r4ab_bonded_release_move(p_tenant_id, v_actor, v_date, v_case, v_line.bonded_release_id,
        v_line.source_cost_layer_id, v_line.item_id, v_line.lot_id, v_line.r_from, v_line.r_to, v_line.released_qty_scaled4,
        (e->>'transferred_value_agorot')::bigint, (e->>'capitalized_agorot')::bigint);
      UPDATE ledger.bonded_warehouse_release_lines SET out_movement_id = v_mv.out_movement_id, in_movement_id = v_mv.in_movement_id
       WHERE tenant_id = p_tenant_id AND id = v_line.id;
      v_trueup := v_trueup + v_mv.cogs_trueup;
      INSERT INTO ledger.r4b_stock_cost_adjustment_staging (tenant_id, batch_ref, seq, import_case_id, je_id, kind,
        cost_layer_id, bonded_release_id, bonded_release_line_id, qty_scaled4, delta_value_agorot, payload, effective_date, created_by)
      VALUES (p_tenant_id, v_ref, v_n, v_case, v_je, 'BONDED_RELEASE',
        v_line.source_cost_layer_id, v_line.bonded_release_id, v_line.id, v_line.released_qty_scaled4, (e->>'capitalized_agorot')::bigint,
        e || jsonb_build_object('out_movement_id', v_mv.out_movement_id, 'in_movement_id', v_mv.in_movement_id,
                                'child_layer_id', v_mv.child_layer_id, 'cogs_trueup_agorot', v_mv.cogs_trueup), v_date, v_actor);
      v_out := v_out || jsonb_build_array(jsonb_build_object('seq', v_n, 'out_movement_id', v_mv.out_movement_id,
                 'in_movement_id', v_mv.in_movement_id, 'child_layer_id', v_mv.child_layer_id));
    ELSE
      RAISE EXCEPTION 'R4_STOCK_ADJ_KIND: unknown adjustment kind %', COALESCE(e->>'kind', 'NULL') USING ERRCODE = '22023';
    END IF;
  END LOOP;

  -- a release that settled a NON_BONDED shortfall moves the (actual - provisional) difference to COGS (Pack A's path)
  IF v_trueup <> 0 AND c.inventory_gl_mode = 'PERPETUAL' THEN
    PERFORM ledger._r4a_post_gl(p_tenant_id, v_actor, v_date, NULL, 'SF:' || md5(v_ref), 'מלאי שחרור מפיקוח - חוסר',
      ARRAY['INVENTORY_COGS','INVENTORY_COGS'],
      ARRAY[ledger._r4a_role(p_tenant_id, 'COGS_DEFAULT'), ledger._r4a_inventory_account(p_tenant_id, 'NON_BONDED')],
      ARRAY[v_trueup, -v_trueup]);
  END IF;
  RETURN jsonb_build_object('accepted', v_n, 'replay', false, 'applied', v_out, 'cogs_trueup_agorot', v_trueup);
END;
$body$;
COMMENT ON FUNCTION ledger.r4_apply_stock_cost_adjustment(uuid,jsonb) IS
  'Ring 4 A x B (0092): LANDED_COST -> _r4a_apply_cost_adjustment (FIFO layer / MOVING_AVERAGE pool via a chosen layer); BONDED_RELEASE -> _r4ab_bonded_release_move. Idempotent per batch_ref; staging rows are the audit trail. Shape: see 0051 header.';

-- ---------------------------------------------------------------------------
-- D. Pack B readers: the real rows replace the staging rows
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._r4b_layer_value(p_tenant_id UUID, p_layer_id UUID)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  -- [0092] Pack A's own value (original + adjustments - consumptions); staging rows are audit only now
  SELECT ledger._r4a_layer_value_asof(p_tenant_id, p_layer_id, 'infinity'::date)
$$;

CREATE OR REPLACE FUNCTION ledger._r4b_layer_open(p_tenant_id UUID, p_layer_id UUID, OUT qty BIGINT, OUT val BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  -- [0092] released units really left the layer (BONDED_RELEASE_OUT consumptions); no staging term.
  -- MOVING_AVERAGE: the layer's units are worth their pro-rata share of the pool (the whole pool when it holds them all).
  SELECT l.remaining_qty_scaled4,
         CASE WHEN p.inventory_costing_method = 'MOVING_AVERAGE' THEN
                CASE WHEN s.post_qty <= 0 OR l.remaining_qty_scaled4 = 0 THEN 0
                     WHEN l.remaining_qty_scaled4 >= s.post_qty THEN GREATEST(s.post_value, 0)
                     ELSE ledger.round_half_up_div(GREATEST(s.post_value, 0)::numeric * l.remaining_qty_scaled4, s.post_qty)::bigint END
              ELSE ledger._r4a_layer_value_asof(p_tenant_id, l.id, 'infinity'::date) END
    FROM ledger.inventory_cost_layers l
    JOIN ledger.tenant_enabled_packs p ON p.tenant_id = l.tenant_id AND p.pack_code = 'PACK_INVENTORY_COMMERCE' AND p.disabled_at IS NULL
    CROSS JOIN LATERAL ledger._r4a_avg_state(p_tenant_id, l.item_id, l.valuation_pool) s
   WHERE l.tenant_id = p_tenant_id AND l.id = p_layer_id
$$;

-- ---------------------------------------------------------------------------
-- E. rank 18 for everything the walk can reach: the case's items plus kit items of assemblies that consumed them
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._r4b_lock_case_items(p_tenant_id UUID, p_case_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_items UUID[];
BEGIN
  -- [0092] closure over the consumption graph (children of BONDED_RELEASE_OUT / TRANSFER_OUT_830 / ASSEMBLY_OUT_910)
  WITH RECURSIVE g(layer_id, item_id, depth) AS (
    SELECT l.id, l.item_id, 0 FROM ledger.inventory_cost_layers l WHERE l.tenant_id = p_tenant_id AND l.import_case_id = p_case_id
    UNION
    SELECT k.id, k.item_id, g.depth + 1
      FROM g
      JOIN ledger.inventory_cost_consumptions cc ON cc.tenant_id = p_tenant_id AND cc.cost_layer_id = g.layer_id
      JOIN ledger.inventory_movements m ON m.tenant_id = p_tenant_id AND m.id = cc.outbound_movement_id
      JOIN ledger.inventory_cost_layers k ON k.tenant_id = p_tenant_id
       AND ((m.movement_kind IN ('BONDED_RELEASE_OUT','TRANSFER_OUT_830') AND k.parent_outbound_movement_id = m.id)
         OR (m.movement_kind = 'ASSEMBLY_OUT_910' AND k.assembly_order_id = m.assembly_order_id))
     WHERE g.depth < 16
  )
  SELECT array_agg(DISTINCT x.item_id) INTO v_items FROM (
    SELECT g.item_id FROM g
    UNION SELECT m.item_id FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id AND m.import_case_id = p_case_id) x;
  IF v_items IS NULL THEN RETURN; END IF;
  PERFORM ledger.r4_lock_inventory_pools(p_tenant_id, v_items || v_items,
    array_fill('NON_BONDED'::text, ARRAY[array_length(v_items, 1)]) || array_fill('BONDED'::text, ARRAY[array_length(v_items, 1)]));
  PERFORM ledger.r4_lock_inventory_master(p_tenant_id, v_items, NULL);
END;
$$;

-- ---------------------------------------------------------------------------
-- F. _r4b_emit_landed_cost_adjustments(): base text (0051 §G) + the MOVING_AVERAGE branch [0092]
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._r4b_emit_landed_cost_adjustments(p_tenant_id UUID, p_import_case_id UUID, p_stage TEXT,
  p_lines JSONB, p_posting_date DATE, p_actor UUID, p_external_ref TEXT)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  ln       RECORD;
  tg       RECORD;
  fr       RECORD;
  v_line   ledger.import_case_cost_lines%ROWTYPE;
  v_alloc  UUID;
  v_cap    BIGINT;
  v_cogs   BIGINT;
  v_other  BIGINT;
  v_run    JSONB := '{}'::jsonb;    -- layer_id (FIFO) / 'MA:item:pool' -> running remaining value (floor state)
  v_cur    BIGINT;
  v_take   BIGINT;
  v_adj    JSONB := '[]'::jsonb;
  v_acct   JSONB := '{}'::jsonb;    -- role -> net signed agorot
  v_role   TEXT;
  v_total  BIGINT := 0;
  v_jl     JSONB := '[]'::jsonb;
  v_je     UUID;
  v_n      INTEGER := 0;
  v_sum_cap BIGINT := 0; v_sum_cogs BIGINT := 0; v_sum_other BIGINT := 0;
  -- [0092] MOVING_AVERAGE
  v_recv   NUMERIC; v_rel NUMERIC; v_boh NUMERIC; v_noh NUMERIC;
  v_kinds  TEXT[]; v_pools TEXT[]; v_w NUMERIC[]; v_p BIGINT[]; v_key TEXT; i INTEGER;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_stage NOT IN ('ESTIMATED','FINAL_TRUEUP','SUPPLEMENTARY') OR jsonb_typeof(p_lines) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'R4B_ARGS: stage % / lines %', p_stage, jsonb_typeof(p_lines) USING ERRCODE = '22023';
  END IF;

  FOR ln IN SELECT (e->>'cost_line_id')::uuid AS id, (e->>'amount')::bigint AS amt, n
              FROM jsonb_array_elements(p_lines) WITH ORDINALITY AS x(e, n)
             ORDER BY ((e->>'amount')::bigint < 0), n
  LOOP
    CONTINUE WHEN ln.amt = 0;
    SELECT * INTO v_line FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND id = ln.id AND import_case_id = p_import_case_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_NOT_IN_CASE: % is not a cost line of %', ln.id, p_import_case_id USING ERRCODE = '23514';
    END IF;
    FOR tg IN SELECT * FROM ledger._r4b_allocate_cost_line(p_tenant_id, p_import_case_id, ln.id, ln.amt, v_line.allocation_method) LOOP
      CONTINUE WHEN tg.share = 0;
      v_cap := 0; v_cogs := 0; v_other := 0;
      v_alloc := ledger.gen_uuid_v7();
      IF tg.cost_layer_id IS NOT NULL THEN
        FOR fr IN SELECT s.fate, s.layer_id, s.pool, sum(s.amount)::bigint AS amount
                    FROM ledger._r4b_split_layer(p_tenant_id, tg.cost_layer_id, tg.share) s
                   GROUP BY s.fate, s.layer_id, s.pool ORDER BY s.fate, s.layer_id
        LOOP
          IF fr.fate = 'INVENTORY' THEN
            v_cur := COALESCE((v_run->>fr.layer_id::text)::bigint, ledger._r4b_layer_value(p_tenant_id, fr.layer_id));
            v_take := GREATEST(fr.amount, -v_cur);            -- floor: value_asof >= 0
            v_run := v_run || jsonb_build_object(fr.layer_id::text, v_cur + v_take);
            IF v_take <> 0 THEN
              v_cap := v_cap + v_take;
              v_role := CASE fr.pool WHEN 'BONDED' THEN 'INVENTORY_BONDED' ELSE 'INVENTORY_NON_BONDED' END;
              v_acct := v_acct || jsonb_build_object(v_role, COALESCE((v_acct->>v_role)::bigint, 0) + v_take);
              v_adj := v_adj || jsonb_build_array(jsonb_build_object('kind', 'LANDED_COST', 'stage', p_stage,
                         'cost_layer_id', fr.layer_id, 'valuation_pool', fr.pool, 'delta_value_agorot', v_take,
                         'import_cost_allocation_id', v_alloc));
            END IF;
            IF fr.amount - v_take <> 0 THEN                    -- below the floor: the excess is cost of sales
              v_cogs := v_cogs + (fr.amount - v_take);
              v_acct := v_acct || jsonb_build_object('COGS_DEFAULT', COALESCE((v_acct->>'COGS_DEFAULT')::bigint, 0) + fr.amount - v_take);
            END IF;
          ELSE
            v_role := CASE fr.fate WHEN 'COGS' THEN 'COGS_DEFAULT' WHEN 'SHRINKAGE' THEN 'INVENTORY_SHRINKAGE_ADJ'
                                   ELSE 'PURCHASE_PRICE_VARIANCE' END;
            IF fr.fate = 'COGS' THEN v_cogs := v_cogs + fr.amount; ELSE v_other := v_other + fr.amount; END IF;
            v_acct := v_acct || jsonb_build_object(v_role, COALESCE((v_acct->>v_role)::bigint, 0) + fr.amount);
          END IF;
        END LOOP;
      ELSE
        -- [0092] MOVING_AVERAGE: the case's received units of (item, root pool) split three ways, largest remainder:
        --   still on hand in the root pool (capped at received - released), released to NON_BONDED and still on
        --   hand there (capped at released), and the rest (sold / written off) -> COGS. Units are fungible in a pool,
        --   so "on hand" is the pool balance capped at what the case brought in.
        SELECT COALESCE(sum(m.qty_delta_scaled4), 0) INTO v_recv FROM ledger.inventory_movements m
         WHERE m.tenant_id = p_tenant_id AND m.import_case_id = p_import_case_id AND m.item_id = tg.avg_item_id
           AND m.valuation_pool = tg.avg_pool AND m.movement_kind IN ('PURCHASE_RECEIPT_600','PURCHASE_DIRECT_700') AND m.qty_delta_scaled4 > 0;
        v_rel := 0;
        IF tg.avg_pool = 'BONDED' THEN
          SELECT COALESCE(sum(m.qty_delta_scaled4), 0) INTO v_rel FROM ledger.inventory_movements m
           WHERE m.tenant_id = p_tenant_id AND m.import_case_id = p_import_case_id AND m.item_id = tg.avg_item_id
             AND m.movement_kind = 'BONDED_RELEASE_IN';
          v_rel := LEAST(v_rel, v_recv);
        END IF;
        SELECT COALESCE(sum(b.on_hand_qty_scaled4), 0) INTO v_boh FROM ledger.inventory_stock_balances b
         WHERE b.tenant_id = p_tenant_id AND b.item_id = tg.avg_item_id AND b.valuation_pool = tg.avg_pool;
        v_boh := LEAST(GREATEST(v_boh, 0), v_recv - v_rel);
        v_noh := 0;
        IF v_rel > 0 THEN
          SELECT COALESCE(sum(b.on_hand_qty_scaled4), 0) INTO v_noh FROM ledger.inventory_stock_balances b
           WHERE b.tenant_id = p_tenant_id AND b.item_id = tg.avg_item_id AND b.valuation_pool = 'NON_BONDED';
          v_noh := LEAST(GREATEST(v_noh, 0), v_rel);
        END IF;
        v_kinds := ARRAY[]::text[]; v_pools := ARRAY[]::text[]; v_w := ARRAY[]::numeric[];
        IF v_boh > 0 THEN v_kinds := v_kinds || 'INV'::text; v_pools := v_pools || tg.avg_pool; v_w := v_w || v_boh; END IF;
        IF v_noh > 0 THEN v_kinds := v_kinds || 'INV'::text; v_pools := v_pools || 'NON_BONDED'::text; v_w := v_w || v_noh; END IF;
        IF v_recv - v_boh - v_noh > 0 THEN v_kinds := v_kinds || 'COGS'::text; v_pools := v_pools || NULL::text; v_w := v_w || (v_recv - v_boh - v_noh); END IF;
        v_p := ledger._r4b_lr_split(tg.share, v_w);
        FOR i IN 1..COALESCE(array_length(v_kinds, 1), 0) LOOP
          CONTINUE WHEN v_p[i] = 0;
          IF v_kinds[i] = 'INV' THEN
            -- floor: the pool value never goes below 0; the excess of a negative share is cost of sales
            v_key := 'MA:' || tg.avg_item_id::text || ':' || v_pools[i];
            v_cur := COALESCE((v_run->>v_key)::bigint,
                              GREATEST((SELECT s.post_value FROM ledger._r4a_avg_state(p_tenant_id, tg.avg_item_id, v_pools[i]) s), 0));
            v_take := GREATEST(v_p[i], -v_cur);
            v_run := v_run || jsonb_build_object(v_key, v_cur + v_take);
            IF v_take <> 0 THEN
              v_cap := v_cap + v_take;
              v_role := CASE v_pools[i] WHEN 'BONDED' THEN 'INVENTORY_BONDED' ELSE 'INVENTORY_NON_BONDED' END;
              v_acct := v_acct || jsonb_build_object(v_role, COALESCE((v_acct->>v_role)::bigint, 0) + v_take);
              v_adj := v_adj || jsonb_build_array(jsonb_build_object('kind', 'LANDED_COST', 'stage', p_stage,
                         'avg_item_id', tg.avg_item_id, 'valuation_pool', v_pools[i], 'delta_value_agorot', v_take,
                         'import_cost_allocation_id', v_alloc));
            END IF;
            IF v_p[i] - v_take <> 0 THEN
              v_cogs := v_cogs + (v_p[i] - v_take);
              v_acct := v_acct || jsonb_build_object('COGS_DEFAULT', COALESCE((v_acct->>'COGS_DEFAULT')::bigint, 0) + v_p[i] - v_take);
            END IF;
          ELSE
            v_cogs := v_cogs + v_p[i];
            v_acct := v_acct || jsonb_build_object('COGS_DEFAULT', COALESCE((v_acct->>'COGS_DEFAULT')::bigint, 0) + v_p[i]);
          END IF;
        END LOOP;
      END IF;
      INSERT INTO ledger.import_cost_allocations (id, tenant_id, import_case_id, cost_line_id, allocation_stage, cost_layer_id,
        avg_item_id, avg_valuation_pool, allocation_weight_num, allocated_agorot,
        capitalized_to_inventory_agorot, expensed_to_cogs_agorot, expensed_to_other_agorot)
      VALUES (v_alloc, p_tenant_id, p_import_case_id, ln.id, p_stage, tg.cost_layer_id, tg.avg_item_id, tg.avg_pool,
        LEAST(tg.weight, 9223372036854775807)::bigint, tg.share, v_cap, v_cogs, v_other);
      v_n := v_n + 1;
      v_sum_cap := v_sum_cap + v_cap; v_sum_cogs := v_sum_cogs + v_cogs; v_sum_other := v_sum_other + v_other;
    END LOOP;
  END LOOP;

  -- GL side: each role's net on its own line, the accrual takes the opposite total
  FOR ln IN SELECT key AS role, value::bigint AS amt FROM jsonb_each_text(v_acct) ORDER BY key LOOP
    CONTINUE WHEN ln.amt = 0;
    v_total := v_total + ln.amt;
    v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r3_role_account(p_tenant_id, ln.role),
              'side', CASE WHEN ln.amt > 0 THEN 'DEBIT' ELSE 'CREDIT' END, 'amount', abs(ln.amt), 'memo', left(p_stage || ' ' || ln.role, 50)));
  END LOOP;
  IF jsonb_array_length(v_jl) > 0 THEN
    IF v_total <> 0 THEN
      v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r3_role_account(p_tenant_id, 'LANDED_COST_ACCRUAL'),
                'side', CASE WHEN v_total > 0 THEN 'CREDIT' ELSE 'DEBIT' END, 'amount', abs(v_total), 'memo', 'LANDED_COST_ACCRUAL'));
    END IF;
    v_je := ledger.post_entry_from_pack(p_tenant_id, jsonb_build_object(
              'entry_mode', 'LANDED_COST_ALLOCATION', 'posting_date', p_posting_date,
              'description', left('עלויות יבוא ' || p_stage, 50), 'actor_user_id', p_actor, 'lines', v_jl),
            'PACK_IMPORT_LANDED_COST', 'import_cost_allocations', p_external_ref);
  END IF;

  IF jsonb_array_length(v_adj) > 0 THEN
    PERFORM ledger.r4_apply_stock_cost_adjustment(p_tenant_id, jsonb_build_object(
      'batch_ref', p_external_ref, 'import_case_id', p_import_case_id, 'je_id', v_je,
      'effective_date', p_posting_date, 'actor_user_id', p_actor, 'adjustments', v_adj));
  END IF;

  RETURN jsonb_build_object('je_id', v_je, 'allocations', v_n, 'capitalized_agorot', v_sum_cap,
    'cogs_agorot', v_sum_cogs, 'other_agorot', v_sum_other, 'adjustments', jsonb_array_length(v_adj));
END;
$$;

-- ---------------------------------------------------------------------------
-- G. Pack A append-only guard (0041): the same rules, but each table's fields are read only for that table.
--    The 0041 body read NEW.remaining_deficit_scaled4 for every table, so a refused UPDATE of a layer /
--    consumption / avg row failed with 42703 ("record new has no field") instead of INV_APPEND_ONLY 42501.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.tg_r4a_cost_rows_append_only()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER   -- invoker: current_user must be the real writer
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND current_user = 'il_erp_guard' THEN
    IF TG_TABLE_NAME = 'inventory_cost_layers' THEN
      IF (to_jsonb(NEW) - 'remaining_qty_scaled4' - 'is_exhausted') = (to_jsonb(OLD) - 'remaining_qty_scaled4' - 'is_exhausted') THEN
        RETURN NEW;
      END IF;
    ELSIF TG_TABLE_NAME = 'inventory_shortfall_queue' THEN
      IF (to_jsonb(NEW)->>'remaining_deficit_scaled4')::bigint <= (to_jsonb(OLD)->>'remaining_deficit_scaled4')::bigint
         AND (to_jsonb(NEW) - 'remaining_deficit_scaled4' - 'settled_at') = (to_jsonb(OLD) - 'remaining_deficit_scaled4' - 'settled_at') THEN
        RETURN NEW;
      END IF;
    END IF;
  END IF;
  RAISE EXCEPTION 'INV_APPEND_ONLY: % is append-only (%)', TG_TABLE_NAME, TG_OP USING ERRCODE = '42501';
END;
$$;

-- ---------------------------------------------------------------------------
-- H. Ownership + EXECUTE: guard only, never PUBLIC (replaced functions keep owner and ACL)
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.tg_r4ab_movement_case_stamp()', 'ledger.tg_r4ab_layer_case_stamp()',
    'ledger._r4ab_bonded_release_move(uuid,uuid,date,uuid,uuid,uuid,uuid,uuid,uuid,uuid,bigint,bigint,bigint)',
    'ledger._r4ab_ma_target_layer(uuid,uuid,uuid,text,date,bigint)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
