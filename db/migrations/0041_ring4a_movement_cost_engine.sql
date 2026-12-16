-- =============================================================================
-- 0041  Ring 4 · Pack A — inventory movement ledger guards + dual cost engine
-- -----------------------------------------------------------------------------
-- Units: money in agorot (BIGINT), unit costs in micros (1 ILS = 1,000,000 micros, so
-- 1 agora = 10,000 micros), quantities scaled4 (1 unit = 10,000). Rounding is ROUND_HALF_UP
-- on NUMERIC only (PostgreSQL round() on numeric rounds half away from zero). No floats.
--
-- Cost is kept per (item, valuation_pool):
--   * FIFO            value_asof(layer, d) = original + SUM(adj eff<=d) - SUM(consumptions date<=d);
--                     partial exit = ROUND(value_asof * take / remaining); the last unit sweeps value_asof.
--   * MOVING_AVERAGE  inventory_avg_cost_ledger: exit = ROUND(prev_value * out / prev_qty);
--                     an exit that empties the pool sweeps prev_value. Layers are still kept
--                     (quantities FIFO) so landed-cost true-ups can trace them.
--   * Shortfall       an exit beyond stock (allow_negative_stock / OVERRIDE_NEGATIVE_STOCK) is costed at a
--                     provisional unit cost and queued; the next receipt settles the queue first and
--                     returns the (actual - provisional) COGS true-up to the caller.
-- Transfers (830) move balances only: same pool => layers and pool value unchanged.
-- Every function here runs inside a caller that already holds ranks 1-19 (r4_prelock / the
-- document wrapper) and locks balances (rank 30) before cost rows (rank 32).
-- =============================================================================

-- ---------------------------------------------------------------------------
-- A. Settings, helpers
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_cfg(p_tenant_id UUID)
RETURNS ledger.tenant_enabled_packs LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v ledger.tenant_enabled_packs%ROWTYPE;
BEGIN
  SELECT * INTO v FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = 'PACK_INVENTORY_COMMERCE' AND disabled_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: PACK_INVENTORY_COMMERCE is not enabled for tenant %', p_tenant_id USING ERRCODE = '42501';
  END IF;
  RETURN v;
END;
$$;

-- ROUND_HALF_UP(n / d) on exact numerics
CREATE FUNCTION ledger._r4a_rdiv(p_num NUMERIC, p_den NUMERIC)
RETURNS BIGINT LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog
AS $$ SELECT round(p_num / p_den)::bigint $$;

CREATE FUNCTION ledger._r4a_inventory_account(p_tenant_id UUID, p_pool TEXT)
RETURNS UUID LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$ SELECT ledger._r3_role_account(p_tenant_id, CASE p_pool WHEN 'BONDED' THEN 'INVENTORY_BONDED' ELSE 'INVENTORY_NON_BONDED' END) $$;

-- the caller must hold the rank-18 advisory lock of (item, pool) in THIS backend
CREATE FUNCTION ledger._r4a_assert_pool_locked(p_tenant_id UUID, p_item_id UUID, p_pool TEXT)
RETURNS VOID LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE k BIGINT := hashtextextended('INV:' || p_tenant_id::text || ':' || p_item_id::text || ':' || COALESCE(p_pool, ''), 0);
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_locks l
                  WHERE l.locktype = 'advisory' AND l.pid = pg_backend_pid() AND l.granted AND l.objsubid = 1
                    AND ((l.classid::bigint << 32) | l.objid::bigint) = k) THEN
    RAISE EXCEPTION 'INV_POOL_NOT_LOCKED: caller must hold the rank-18 lock of item % / pool %', p_item_id, p_pool
      USING ERRCODE = '55P03';
  END IF;
END;
$$;

-- value of a FIFO layer as of a date (adjustments and consumptions dated <= d)
CREATE FUNCTION ledger._r4a_layer_value_asof(p_tenant_id UUID, p_layer_id UUID, p_date DATE)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT l.original_value_agorot
       + COALESCE((SELECT sum(a.delta_value_agorot) FROM ledger.inventory_layer_cost_adjustments a
                    WHERE a.tenant_id = p_tenant_id AND a.cost_layer_id = l.id AND a.effective_date <= p_date), 0)
       - COALESCE((SELECT sum(c.cost_agorot) FROM ledger.inventory_cost_consumptions c
                    WHERE c.tenant_id = p_tenant_id AND c.cost_layer_id = l.id AND c.consumption_date <= p_date), 0)
    FROM ledger.inventory_cost_layers l WHERE l.tenant_id = p_tenant_id AND l.id = p_layer_id
$$;

CREATE FUNCTION ledger._r4a_layer_qty_asof(p_tenant_id UUID, p_layer_id UUID, p_date DATE)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT CASE WHEN l.layer_date > p_date THEN 0 ELSE
         l.original_qty_scaled4
       - COALESCE((SELECT sum(c.consumed_qty_scaled4) FROM ledger.inventory_cost_consumptions c
                    WHERE c.tenant_id = p_tenant_id AND c.cost_layer_id = l.id AND c.consumption_date <= p_date), 0) END
    FROM ledger.inventory_cost_layers l WHERE l.tenant_id = p_tenant_id AND l.id = p_layer_id
$$;

-- latest moving-average state of a pool (qty, value); (0,0) when empty
CREATE FUNCTION ledger._r4a_avg_state(p_tenant_id UUID, p_item_id UUID, p_pool TEXT,
  OUT post_qty BIGINT, OUT post_value BIGINT, OUT event_seq BIGINT, OUT unit_micros BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(x.post_qty_scaled4, 0), COALESCE(x.post_value_agorot, 0), COALESCE(x.event_seq, 0),
         COALESCE(x.post_unit_cost_micros, 0)
    FROM (SELECT 1) one
    LEFT JOIN LATERAL (SELECT a.* FROM ledger.inventory_avg_cost_ledger a
                        WHERE a.tenant_id = p_tenant_id AND a.item_id = p_item_id AND a.valuation_pool = p_pool
                        ORDER BY a.event_seq DESC LIMIT 1) x ON true
$$;

-- current pool state (qty, value) in either method
CREATE FUNCTION ledger._r4a_pool_state(p_tenant_id UUID, p_item_id UUID, p_pool TEXT,
  OUT qty BIGINT, OUT value BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE c ledger.tenant_enabled_packs%ROWTYPE := ledger._r4a_cfg(p_tenant_id);
BEGIN
  IF c.inventory_costing_method = 'MOVING_AVERAGE' THEN
    SELECT s.post_qty, s.post_value INTO qty, value FROM ledger._r4a_avg_state(p_tenant_id, p_item_id, p_pool) s;
  ELSE
    SELECT COALESCE(sum(l.remaining_qty_scaled4), 0),
           COALESCE(sum(ledger._r4a_layer_value_asof(p_tenant_id, l.id, 'infinity'::date)), 0)
      INTO qty, value
      FROM ledger.inventory_cost_layers l
     WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.valuation_pool = p_pool AND l.remaining_qty_scaled4 > 0;
    qty := qty - COALESCE((SELECT sum(q.remaining_deficit_scaled4) FROM ledger.inventory_shortfall_queue q
                            WHERE q.tenant_id = p_tenant_id AND q.item_id = p_item_id AND q.valuation_pool = p_pool), 0);
    value := value - COALESCE((SELECT sum(ledger._r4a_rdiv(q.remaining_deficit_scaled4::numeric * q.provisional_unit_cost_micros, 100000000))
                                FROM ledger.inventory_shortfall_queue q
                               WHERE q.tenant_id = p_tenant_id AND q.item_id = p_item_id AND q.valuation_pool = p_pool), 0);
  END IF;
END;
$$;

-- last known unit cost (micros) of a pool: MA average, else newest layer, else 0
CREATE FUNCTION ledger._r4a_last_unit_cost(p_tenant_id UUID, p_item_id UUID, p_pool TEXT)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(
    (SELECT NULLIF(a.post_unit_cost_micros, 0) FROM ledger.inventory_avg_cost_ledger a
      WHERE a.tenant_id = p_tenant_id AND a.item_id = p_item_id AND a.valuation_pool = p_pool AND a.post_qty_scaled4 > 0
      ORDER BY a.event_seq DESC LIMIT 1),
    (SELECT l.base_unit_cost_micros FROM ledger.inventory_cost_layers l
      WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.valuation_pool = p_pool
      ORDER BY l.layer_date DESC, l.layer_seq DESC LIMIT 1),
    0)
$$;

-- ---------------------------------------------------------------------------
-- B. inventory_movements guards (append-only ledger, period, chronology, expiry, warehouse matrix)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4a_movement_before_insert()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER   -- invoker: current_user must be the real writer
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c      ledger.tenant_enabled_packs%ROWTYPE;
  v_fp   ledger.fiscal_periods%ROWTYPE;
  v_wh   RECORD;
  v_item RECORD;
  v_lot  RECORD;
  v_out  BOOLEAN := NEW.qty_delta_scaled4 < 0;
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'INV_MOVEMENT_SERVER_ONLY: inventory_movements are written by Pack A functions only' USING ERRCODE = '42501';
  END IF;
  c := ledger._r4a_cfg(NEW.tenant_id);
  SELECT warehouse_kind, valuation_pool, is_active INTO v_wh FROM ledger.warehouses WHERE tenant_id = NEW.tenant_id AND id = NEW.warehouse_id;
  SELECT item_kind, track_lots INTO v_item FROM ledger.items WHERE tenant_id = NEW.tenant_id AND id = NEW.item_id;
  NEW.valuation_pool := v_wh.valuation_pool;

  -- period: REGULAR + gl OPEN, and after inventory_locked_through
  SELECT * INTO v_fp FROM ledger.fiscal_periods
   WHERE tenant_id = NEW.tenant_id AND period_kind = 'REGULAR' AND NEW.movement_date BETWEEN start_date AND end_date
   ORDER BY start_date DESC LIMIT 1;
  IF NOT FOUND OR v_fp.gl_status <> 'OPEN' THEN
    RAISE EXCEPTION 'INV_PERIOD_CLOSED: no OPEN regular period covers %', NEW.movement_date USING ERRCODE = '23514';
  END IF;
  NEW.fiscal_period_id := v_fp.id;
  IF c.inventory_locked_through IS NOT NULL AND NEW.movement_date <= c.inventory_locked_through THEN
    RAISE EXCEPTION 'INV_LOCKED_THROUGH: inventory is locked through %', c.inventory_locked_through USING ERRCODE = '23514';
  END IF;
  -- chronology: never before an existing exit of the same item/pool (cost already consumed)
  IF EXISTS (SELECT 1 FROM ledger.inventory_movements m
              WHERE m.tenant_id = NEW.tenant_id AND m.item_id = NEW.item_id AND m.valuation_pool = NEW.valuation_pool
                AND m.qty_delta_scaled4 < 0 AND m.movement_date > NEW.movement_date) THEN
    RAISE EXCEPTION 'INV_BACKDATED: % precedes an existing exit of item %', NEW.movement_date, NEW.item_id USING ERRCODE = '23514';
  END IF;

  IF v_item.item_kind NOT IN ('STOCK','PRE_ASSEMBLED_KIT') THEN
    RAISE EXCEPTION 'INV_ITEM_NOT_STOCKED: item kind % carries no stock', v_item.item_kind USING ERRCODE = '23514';
  END IF;
  IF v_item.track_lots AND NEW.lot_id IS NULL THEN
    RAISE EXCEPTION 'INV_LOT_REQUIRED: item % tracks lots', NEW.item_id USING ERRCODE = '23514';
  END IF;
  IF NOT v_wh.is_active THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_INACTIVE' USING ERRCODE = '23514';
  END IF;

  -- warehouse x movement-kind matrix (R4-ADJ-06)
  IF NEW.movement_kind IN ('SALES_DELIVERY_200','SALES_DIRECT_305_320','KIT_COMPONENT_OUT')
     AND v_wh.warehouse_kind IN ('BONDED','QUARANTINE_DAMAGED','CUSTOMER_REWORK') THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_KIND_FORBIDDEN: % may not leave a % warehouse', NEW.movement_kind, v_wh.warehouse_kind USING ERRCODE = '23514';
  END IF;
  IF NEW.movement_kind IN ('ASSEMBLY_OUT_910','ASSEMBLY_IN_900') AND v_wh.warehouse_kind <> 'REGULAR' THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_KIND_FORBIDDEN: assembly only in a REGULAR warehouse' USING ERRCODE = '23514';
  END IF;
  IF NEW.movement_kind = 'BONDED_RELEASE_OUT' AND v_wh.warehouse_kind <> 'BONDED' THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_KIND_FORBIDDEN: bonded release leaves a BONDED warehouse' USING ERRCODE = '23514';
  END IF;
  IF NEW.movement_kind = 'BONDED_RELEASE_IN' AND v_wh.warehouse_kind = 'BONDED' THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_KIND_FORBIDDEN: bonded release enters a non-BONDED warehouse' USING ERRCODE = '23514';
  END IF;

  -- lots: an exit to a customer may not use an expired or held lot (R4-ADJ-18, REG-19)
  IF NEW.lot_id IS NOT NULL THEN
    SELECT expiry_date, qc_status INTO v_lot FROM ledger.inventory_lots WHERE tenant_id = NEW.tenant_id AND id = NEW.lot_id;
    IF v_out AND NEW.movement_kind IN ('SALES_DELIVERY_200','SALES_DIRECT_305_320','KIT_COMPONENT_OUT') THEN
      IF v_lot.expiry_date IS NOT NULL AND v_lot.expiry_date < NEW.movement_date THEN
        RAISE EXCEPTION 'INV_LOT_EXPIRED: lot % expired on %', NEW.lot_id, v_lot.expiry_date USING ERRCODE = '23514';
      END IF;
      IF v_lot.qc_status <> 'RELEASED' THEN
        RAISE EXCEPTION 'INV_LOT_NOT_RELEASED: lot % is %', NEW.lot_id, v_lot.qc_status USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4a_movement_before_insert BEFORE INSERT ON ledger.inventory_movements
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_movement_before_insert();
ALTER TABLE ledger.inventory_movements ENABLE ALWAYS TRIGGER trg_r4a_movement_before_insert;

-- append-only; the one allowed write is stamping cogs_je_id once (by the guard)
CREATE FUNCTION ledger.tg_r4a_movement_append_only()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER   -- invoker: current_user must be the real writer
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND current_user = 'il_erp_guard' AND OLD.cogs_je_id IS NULL AND NEW.cogs_je_id IS NOT NULL
     -- stored generated columns are still NULL in NEW inside a BEFORE trigger: leave them out
     AND (to_jsonb(NEW) - 'cogs_je_id' - 'override_token_id_action') = (to_jsonb(OLD) - 'cogs_je_id' - 'override_token_id_action') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'INV_APPEND_ONLY: inventory_movements is append-only (%)', TG_OP USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER trg_r4a_movement_append_only BEFORE UPDATE OR DELETE ON ledger.inventory_movements
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_movement_append_only();
ALTER TABLE ledger.inventory_movements ENABLE ALWAYS TRIGGER trg_r4a_movement_append_only;

-- the cost sub-ledgers are append-only too (layers may only have remaining_qty lowered by the guard)
CREATE FUNCTION ledger.tg_r4a_cost_rows_append_only()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER   -- invoker: current_user must be the real writer
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_TABLE_NAME = 'inventory_cost_layers' AND TG_OP = 'UPDATE' AND current_user = 'il_erp_guard'
     AND (to_jsonb(NEW) - 'remaining_qty_scaled4' - 'is_exhausted') = (to_jsonb(OLD) - 'remaining_qty_scaled4' - 'is_exhausted') THEN
    RETURN NEW;
  END IF;
  IF TG_TABLE_NAME = 'inventory_shortfall_queue' AND TG_OP = 'UPDATE' AND current_user = 'il_erp_guard'
     AND NEW.remaining_deficit_scaled4 <= OLD.remaining_deficit_scaled4
     AND (to_jsonb(NEW) - 'remaining_deficit_scaled4' - 'settled_at') = (to_jsonb(OLD) - 'remaining_deficit_scaled4' - 'settled_at') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'INV_APPEND_ONLY: % is append-only (%)', TG_TABLE_NAME, TG_OP USING ERRCODE = '42501';
END;
$$;
DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['inventory_cost_layers','inventory_cost_consumptions','inventory_avg_cost_ledger',
                           'inventory_layer_cost_adjustments','inventory_shortfall_queue'] LOOP
    EXECUTE format('CREATE TRIGGER trg_r4a_%s_append_only BEFORE UPDATE OR DELETE ON ledger.%I
                      FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_cost_rows_append_only()', t, t);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_r4a_%s_append_only', t, t);
  END LOOP;
END $$;

-- 830 pair: deferred two-row zero-sum check + same pool on both legs (R4-ADJ-06)
CREATE FUNCTION ledger.tg_r4a_transfer_pair_check()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v RECORD;
BEGIN
  IF NEW.transfer_pair_id IS NULL THEN RETURN NULL; END IF;
  SELECT count(*) AS n, sum(qty_delta_scaled4) AS s, count(DISTINCT valuation_pool) AS pools, count(DISTINCT item_id) AS items,
         count(DISTINCT warehouse_id) AS whs
    INTO v FROM ledger.inventory_movements
   WHERE tenant_id = NEW.tenant_id AND transfer_pair_id = NEW.transfer_pair_id;
  IF v.n <> 2 OR v.s <> 0 OR v.items <> 1 OR v.whs <> 2 THEN
    RAISE EXCEPTION 'INV_TRANSFER_PAIR_INVALID: transfer % needs one OUT and one IN of the same item and quantity', NEW.transfer_pair_id
      USING ERRCODE = '23514';
  END IF;
  IF v.pools <> 1 THEN
    RAISE EXCEPTION 'INV_TRANSFER_POOL_MISMATCH: 830 must stay inside one valuation pool' USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_r4a_transfer_pair_check AFTER INSERT ON ledger.inventory_movements
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_transfer_pair_check();

-- ---------------------------------------------------------------------------
-- C. The movement engine
--   p_qty signed (scaled4). Inbound value: p_in_value (agorot) when given; else the reversed
--   movement's exact proportional cost (p_reverses); else last known unit cost.
--   Returns the movement, its signed inventory value delta, and any shortfall COGS true-up.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_move(
  p_tenant_id UUID, p_actor UUID, p_date DATE, p_kind TEXT, p_item_id UUID, p_warehouse_id UUID, p_lot_id UUID,
  p_qty BIGINT, p_in_value BIGINT, p_src_doc UUID, p_src_line UUID,
  p_pair UUID DEFAULT NULL, p_reverses UUID DEFAULT NULL, p_assembly UUID DEFAULT NULL, p_count UUID DEFAULT NULL,
  p_override_token UUID DEFAULT NULL, p_reason TEXT DEFAULT NULL, p_allow_negative BOOLEAN DEFAULT false,
  p_import_case UUID DEFAULT NULL, p_provisional_unit_micros BIGINT DEFAULT NULL,
  OUT movement_id UUID, OUT value_delta BIGINT, OUT cogs_trueup BIGINT)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c        ledger.tenant_enabled_packs%ROWTYPE := ledger._r4a_cfg(p_tenant_id);
  v_pool   TEXT;
  v_bal    RECORD;
  v_seq    BIGINT;
  v_costed BOOLEAN;
  v_ma     BOOLEAN := c.inventory_costing_method = 'MOVING_AVERAGE';
  v_out    BIGINT;          -- exit quantity (positive)
  v_need   BIGINT;
  v_take   BIGINT;
  v_cost   BIGINT := 0;     -- covered exit cost (agorot)
  v_def    BIGINT := 0;     -- deficit qty
  v_prov   BIGINT := 0;     -- provisional unit micros
  v_defc   BIGINT := 0;     -- deficit cost
  v_l      RECORD;
  v_val    BIGINT;
  v_c      BIGINT;
  v_layers UUID[] := '{}';
  v_takes  BIGINT[] := '{}';
  v_costs  BIGINT[] := '{}';
  v_avg    RECORD;
  v_unit   BIGINT;
  v_layer  UUID;
  v_rem    BIGINT;
  v_s      BIGINT;
  v_act    BIGINT;
  v_alloc  BIGINT := 0;
  v_settled BIGINT := 0;
  v_rev    RECORD;
  i        INT;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_qty IS NULL OR p_qty = 0 THEN
    RAISE EXCEPTION 'INV_QTY_ZERO' USING ERRCODE = '22023';
  END IF;
  SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = p_warehouse_id;
  IF v_pool IS NULL THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_UNKNOWN: %', p_warehouse_id USING ERRCODE = '23503';
  END IF;
  PERFORM ledger._r4a_assert_pool_locked(p_tenant_id, p_item_id, v_pool);
  v_costed := v_pool <> 'EXCLUDED_CONSIGNMENT' AND p_pair IS NULL;
  movement_id := ledger.gen_uuid_v7();
  value_delta := 0;
  cogs_trueup := 0;

  -- balance (rank 30): lock (idempotent) and enforce the no-negative rule at (item, warehouse, lot)
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id,
    jsonb_build_array(jsonb_build_object('item_id', p_item_id, 'warehouse_id', p_warehouse_id, 'lot_id', p_lot_id)));
  SELECT on_hand_qty_scaled4 AS on_hand, reserved_qty_scaled4 AS reserved INTO v_bal
    FROM ledger.inventory_stock_balances
   WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND warehouse_id = p_warehouse_id AND lot_id IS NOT DISTINCT FROM p_lot_id;
  IF p_qty < 0 AND -p_qty > v_bal.on_hand - v_bal.reserved
     AND NOT (p_allow_negative OR c.allow_negative_stock OR p_override_token IS NOT NULL) THEN
    RAISE EXCEPTION 'INV_NEGATIVE_STOCK: item % needs %, available % (on hand %, reserved %)',
      p_item_id, -p_qty, v_bal.on_hand - v_bal.reserved, v_bal.on_hand, v_bal.reserved USING ERRCODE = '23514';
  END IF;
  UPDATE ledger.inventory_stock_balances SET on_hand_qty_scaled4 = on_hand_qty_scaled4 + p_qty, updated_at = now()
   WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND warehouse_id = p_warehouse_id AND lot_id IS NOT DISTINCT FROM p_lot_id;

  v_seq := ledger.r4_next_sequence(p_tenant_id, 'INV_MOVEMENT');

  -- ===================== EXIT =====================
  IF p_qty < 0 THEN
    v_out := -p_qty;
    IF v_costed THEN
      -- quantities FIFO over layers (both methods), values per method
      v_need := v_out;
      FOR v_l IN SELECT l.id, l.remaining_qty_scaled4 AS rem, l.base_unit_cost_micros AS base_unit FROM ledger.inventory_cost_layers l
                  WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.valuation_pool = v_pool
                    AND l.remaining_qty_scaled4 > 0
                    AND (p_lot_id IS NULL OR l.lot_id IS NOT DISTINCT FROM p_lot_id)
                  ORDER BY l.layer_date, l.layer_seq, l.id FOR UPDATE LOOP
        EXIT WHEN v_need = 0;
        v_take := LEAST(v_need, v_l.rem);
        IF NOT v_ma THEN
          v_val := ledger._r4a_layer_value_asof(p_tenant_id, v_l.id, p_date);
          -- a partial exit is charged at the layer's unit cost (fixed at creation or at its last cost adjustment),
          -- the unit that empties the layer sweeps the remaining value: 10.00 / 3 -> 3.33, 3.33, 3.34
          v_unit := COALESCE((SELECT ledger._r4a_rdiv(ledger._r4a_layer_value_asof(p_tenant_id, v_l.id, a.effective_date)::numeric * 100000000,
                                                      NULLIF(ledger._r4a_layer_qty_asof(p_tenant_id, v_l.id, a.effective_date), 0))
                                FROM ledger.inventory_layer_cost_adjustments a
                               WHERE a.tenant_id = p_tenant_id AND a.cost_layer_id = v_l.id AND a.effective_date <= p_date
                               ORDER BY a.effective_date DESC, a.id DESC LIMIT 1), v_l.base_unit);
          v_c := CASE WHEN v_take = v_l.rem THEN v_val
                      ELSE GREATEST(0, LEAST(v_val, ledger._r4a_rdiv(v_unit::numeric * v_take, 100000000))) END;
          v_cost := v_cost + v_c;
        ELSE
          v_c := 0;   -- assigned below from the average
        END IF;
        v_layers := v_layers || v_l.id; v_takes := v_takes || v_take; v_costs := v_costs || v_c;
        v_need := v_need - v_take;
      END LOOP;
      IF v_ma THEN
        SELECT * INTO v_avg FROM ledger._r4a_avg_state(p_tenant_id, p_item_id, v_pool);
        v_take := LEAST(v_out, GREATEST(v_avg.post_qty, 0));
        -- charged at the running average (set by receipts / adjustments, carried by exits); the last unit sweeps
        v_cost := CASE WHEN v_take = 0 THEN 0
                       WHEN v_take = v_avg.post_qty THEN v_avg.post_value
                       ELSE GREATEST(0, LEAST(v_avg.post_value, ledger._r4a_rdiv(v_avg.unit_micros::numeric * v_take, 100000000))) END;
        v_def := v_out - v_take;
        -- spread the average cost over the layer quantities (largest share last takes the remainder)
        v_alloc := 0;
        FOR i IN 1 .. COALESCE(array_length(v_layers, 1), 0) LOOP
          IF i = array_length(v_layers, 1) THEN
            v_costs[i] := v_cost - v_alloc;
          ELSE
            v_costs[i] := CASE WHEN v_take = 0 THEN 0 ELSE ledger._r4a_rdiv(v_cost::numeric * v_takes[i], v_take) END;
            v_alloc := v_alloc + v_costs[i];
          END IF;
        END LOOP;
      ELSE
        v_def := v_need;
      END IF;
      IF v_def > 0 THEN
        IF NOT (p_allow_negative OR c.allow_negative_stock OR p_override_token IS NOT NULL) THEN
          RAISE EXCEPTION 'INV_NEGATIVE_STOCK: pool % of item % is short by %', v_pool, p_item_id, v_def USING ERRCODE = '23514';
        END IF;
        v_prov := COALESCE(p_provisional_unit_micros, ledger._r4a_last_unit_cost(p_tenant_id, p_item_id, v_pool));
        v_defc := ledger._r4a_rdiv(v_def::numeric * v_prov, 100000000);
      END IF;
      value_delta := -(v_cost + v_defc);
    END IF;

    INSERT INTO ledger.inventory_movements (id, tenant_id, movement_seq, movement_date, fiscal_period_id, item_id, warehouse_id,
      valuation_pool, lot_id, movement_kind, qty_delta_scaled4, unit_cost_micros, total_cost_agorot, source_document_id,
      source_document_line_id, transfer_pair_id, reverses_movement_id, assembly_order_id, import_case_id, stock_count_id,
      override_token_id, adjustment_reason, created_by)
    VALUES (movement_id, p_tenant_id, v_seq, p_date, (ledger._r3_period(p_tenant_id, p_date)).id, p_item_id, p_warehouse_id,
      v_pool, p_lot_id, p_kind, p_qty,
      CASE WHEN v_costed THEN ledger._r4a_rdiv((-value_delta)::numeric * 100000000, v_out)
           ELSE ledger._r4a_last_unit_cost(p_tenant_id, p_item_id, v_pool) END,
      value_delta, p_src_doc, p_src_line, p_pair, p_reverses, p_assembly, p_import_case, p_count,
      p_override_token, left(p_reason, 100), p_actor);

    IF v_costed THEN
      FOR i IN 1 .. COALESCE(array_length(v_layers, 1), 0) LOOP
        INSERT INTO ledger.inventory_cost_consumptions (tenant_id, outbound_movement_id, cost_layer_id, item_id, valuation_pool,
          consumption_date, consumed_qty_scaled4, unit_cost_at_consumption_micros, cost_agorot)
        VALUES (p_tenant_id, movement_id, v_layers[i], p_item_id, v_pool, p_date, v_takes[i],
          ledger._r4a_rdiv(v_costs[i]::numeric * 100000000, v_takes[i]), v_costs[i]);
        UPDATE ledger.inventory_cost_layers SET remaining_qty_scaled4 = remaining_qty_scaled4 - v_takes[i]
         WHERE tenant_id = p_tenant_id AND id = v_layers[i];
      END LOOP;
      IF v_def > 0 THEN
        INSERT INTO ledger.inventory_shortfall_queue (tenant_id, item_id, valuation_pool, lot_id, outbound_movement_id, shortfall_date,
          original_deficit_scaled4, remaining_deficit_scaled4, provisional_unit_cost_micros)
        VALUES (p_tenant_id, p_item_id, v_pool, p_lot_id, movement_id, p_date, v_def, v_def, v_prov);
      END IF;
      IF v_ma THEN
        SELECT * INTO v_avg FROM ledger._r4a_avg_state(p_tenant_id, p_item_id, v_pool);
        INSERT INTO ledger.inventory_avg_cost_ledger (tenant_id, item_id, valuation_pool, event_date, event_seq, movement_id,
          delta_qty_scaled4, delta_value_agorot, post_qty_scaled4, post_value_agorot, post_unit_cost_micros)
        VALUES (p_tenant_id, p_item_id, v_pool, p_date, v_avg.event_seq + 1, movement_id, p_qty, value_delta,
          v_avg.post_qty + p_qty, v_avg.post_value + value_delta,
          CASE WHEN v_avg.post_qty + p_qty > 0 THEN v_avg.unit_micros ELSE 0 END);   -- an exit does not move the average
      END IF;
    END IF;
    RETURN;
  END IF;

  -- ===================== ENTRY =====================
  IF v_costed THEN
    IF p_in_value IS NOT NULL THEN
      value_delta := p_in_value;
    ELSIF p_reverses IS NOT NULL THEN
      SELECT qty_delta_scaled4, total_cost_agorot INTO v_rev FROM ledger.inventory_movements
       WHERE tenant_id = p_tenant_id AND id = p_reverses AND item_id = p_item_id;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'INV_REVERSAL_SOURCE_INVALID: % is not a movement of item %', p_reverses, p_item_id USING ERRCODE = '23503';
      END IF;
      value_delta := ledger._r4a_rdiv(abs(v_rev.total_cost_agorot)::numeric * p_qty, abs(v_rev.qty_delta_scaled4));
    ELSE
      value_delta := ledger._r4a_rdiv(ledger._r4a_last_unit_cost(p_tenant_id, p_item_id, v_pool)::numeric * p_qty, 100000000);
    END IF;
    IF value_delta < 0 THEN
      RAISE EXCEPTION 'INV_VALUE_NEGATIVE: an entry cannot carry a negative value' USING ERRCODE = '23514';
    END IF;
  END IF;

  INSERT INTO ledger.inventory_movements (id, tenant_id, movement_seq, movement_date, fiscal_period_id, item_id, warehouse_id,
    valuation_pool, lot_id, movement_kind, qty_delta_scaled4, unit_cost_micros, total_cost_agorot, source_document_id,
    source_document_line_id, transfer_pair_id, reverses_movement_id, assembly_order_id, import_case_id, stock_count_id,
    override_token_id, adjustment_reason, created_by)
  VALUES (movement_id, p_tenant_id, v_seq, p_date, (ledger._r3_period(p_tenant_id, p_date)).id, p_item_id, p_warehouse_id,
    v_pool, p_lot_id, p_kind, p_qty,
    CASE WHEN v_costed THEN ledger._r4a_rdiv(value_delta::numeric * 100000000, p_qty)
         ELSE ledger._r4a_last_unit_cost(p_tenant_id, p_item_id, v_pool) END,
    value_delta, p_src_doc, p_src_line, p_pair, p_reverses, p_assembly, p_import_case, p_count,
    p_override_token, left(p_reason, 100), p_actor);
  IF NOT v_costed THEN RETURN; END IF;

  v_layer := ledger.gen_uuid_v7();
  INSERT INTO ledger.inventory_cost_layers (id, tenant_id, item_id, valuation_pool, lot_id, source_movement_id, assembly_order_id,
    import_case_id, layer_date, layer_seq, original_qty_scaled4, remaining_qty_scaled4, original_value_agorot, base_unit_cost_micros)
  VALUES (v_layer, p_tenant_id, p_item_id, v_pool, p_lot_id, movement_id, p_assembly, p_import_case, p_date, v_seq,
    p_qty, p_qty, value_delta, ledger._r4a_rdiv(value_delta::numeric * 100000000, p_qty));

  -- settle the shortfall queue first (oldest first): actual cost replaces the provisional one
  v_rem := p_qty;
  FOR v_l IN SELECT q.id, q.outbound_movement_id, q.remaining_deficit_scaled4 AS rem, q.provisional_unit_cost_micros AS prov
               FROM ledger.inventory_shortfall_queue q
              WHERE q.tenant_id = p_tenant_id AND q.item_id = p_item_id AND q.valuation_pool = v_pool AND q.remaining_deficit_scaled4 > 0
              ORDER BY q.shortfall_date, q.id FOR UPDATE LOOP
    EXIT WHEN v_rem = 0;
    v_s := LEAST(v_rem, v_l.rem);
    v_act := CASE WHEN v_settled + v_s = p_qty THEN value_delta - v_alloc
                  ELSE ledger._r4a_rdiv(value_delta::numeric * v_s, p_qty) END;
    v_alloc := v_alloc + v_act;
    v_settled := v_settled + v_s;
    cogs_trueup := cogs_trueup + v_act - ledger._r4a_rdiv(v_s::numeric * v_l.prov, 100000000);
    INSERT INTO ledger.inventory_cost_consumptions (tenant_id, outbound_movement_id, cost_layer_id, item_id, valuation_pool,
      consumption_date, consumed_qty_scaled4, unit_cost_at_consumption_micros, cost_agorot)
    VALUES (p_tenant_id, v_l.outbound_movement_id, v_layer, p_item_id, v_pool, p_date, v_s,
      ledger._r4a_rdiv(v_act::numeric * 100000000, v_s), v_act);
    UPDATE ledger.inventory_shortfall_queue
       SET remaining_deficit_scaled4 = remaining_deficit_scaled4 - v_s,
           settled_at = CASE WHEN remaining_deficit_scaled4 - v_s = 0 THEN now() END
     WHERE tenant_id = p_tenant_id AND id = v_l.id;
    v_rem := v_rem - v_s;
  END LOOP;
  IF v_settled > 0 THEN
    UPDATE ledger.inventory_cost_layers SET remaining_qty_scaled4 = remaining_qty_scaled4 - v_settled
     WHERE tenant_id = p_tenant_id AND id = v_layer;
  END IF;

  IF v_ma THEN
    SELECT * INTO v_avg FROM ledger._r4a_avg_state(p_tenant_id, p_item_id, v_pool);
    INSERT INTO ledger.inventory_avg_cost_ledger (tenant_id, item_id, valuation_pool, event_date, event_seq, movement_id,
      delta_qty_scaled4, delta_value_agorot, post_qty_scaled4, post_value_agorot, post_unit_cost_micros)
    VALUES (p_tenant_id, p_item_id, v_pool, p_date, v_avg.event_seq + 1, movement_id, p_qty, value_delta,
      v_avg.post_qty + p_qty, v_avg.post_value + value_delta,
      CASE WHEN v_avg.post_qty + p_qty > 0 THEN ledger._r4a_rdiv((v_avg.post_value + value_delta)::numeric * 100000000, v_avg.post_qty + p_qty)
           ELSE 0 END);
    IF cogs_trueup <> 0 THEN
      -- the deficit units were carried at provisional cost: move the difference to COGS
      SELECT * INTO v_avg FROM ledger._r4a_avg_state(p_tenant_id, p_item_id, v_pool);
      INSERT INTO ledger.inventory_avg_cost_ledger (tenant_id, item_id, valuation_pool, event_date, event_seq, movement_id,
        delta_qty_scaled4, delta_value_agorot, post_qty_scaled4, post_value_agorot, post_unit_cost_micros)
      VALUES (p_tenant_id, p_item_id, v_pool, p_date, v_avg.event_seq + 1, movement_id, 0, -cogs_trueup,
        v_avg.post_qty, v_avg.post_value - cogs_trueup,
        CASE WHEN v_avg.post_qty > 0 THEN ledger._r4a_rdiv((v_avg.post_value - cogs_trueup)::numeric * 100000000, v_avg.post_qty) ELSE 0 END);
    END IF;
  END IF;
  -- GL contract for the caller: the entry is booked at its full value (value_delta, e.g. DR INVENTORY / CR GRNI)
  -- and the true-up separately (DR COGS / CR INVENTORY cogs_trueup; reversed when negative).
END;
$$;

-- ---------------------------------------------------------------------------
-- D. Cost adjustment entry point for other packs (Pack B landed cost true-ups, PPV, NRV, re-cost)
--    Subledger only: the caller posts the journal entry and passes its id (p_je_id) if it has one.
--    The caller must hold the rank-18 lock of (layer.item, layer.pool) (asserted).
--    FIFO: the adjustment lands on the layer (value_asof must stay >= 0 and the layer must still hold units).
--    MOVING_AVERAGE: the same adjustment row is also appended to inventory_avg_cost_ledger (qty 0).
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_apply_cost_adjustment(
  p_tenant_id UUID, p_cost_layer_id UUID, p_effective_date DATE, p_source_kind TEXT, p_delta_value_agorot BIGINT,
  p_actor UUID, p_import_cost_allocation_id UUID DEFAULT NULL, p_nrv_writedown_id UUID DEFAULT NULL,
  p_source_document_line_id UUID DEFAULT NULL, p_je_id UUID DEFAULT NULL)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c       ledger.tenant_enabled_packs%ROWTYPE := ledger._r4a_cfg(p_tenant_id);
  v_layer ledger.inventory_cost_layers%ROWTYPE;
  v_id    UUID := ledger.gen_uuid_v7();
  v_avg   RECORD;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_delta_value_agorot IS NULL OR p_delta_value_agorot = 0 THEN
    RAISE EXCEPTION 'INV_ADJ_ZERO: an adjustment needs a non-zero delta' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_layer FROM ledger.inventory_cost_layers WHERE tenant_id = p_tenant_id AND id = p_cost_layer_id FOR UPDATE;   -- rank 32
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_ADJ_LAYER_UNKNOWN: %', p_cost_layer_id USING ERRCODE = '23503';
  END IF;
  PERFORM ledger._r4a_assert_pool_locked(p_tenant_id, v_layer.item_id, v_layer.valuation_pool);
  IF v_layer.remaining_qty_scaled4 = 0 THEN
    RAISE EXCEPTION 'INV_ADJ_LAYER_EXHAUSTED: layer % holds no units; route the delta to COGS', p_cost_layer_id USING ERRCODE = '23514';
  END IF;
  IF p_effective_date < v_layer.layer_date THEN
    RAISE EXCEPTION 'INV_ADJ_BEFORE_LAYER: % precedes layer date %', p_effective_date, v_layer.layer_date USING ERRCODE = '23514';
  END IF;
  IF ledger._r4a_layer_value_asof(p_tenant_id, p_cost_layer_id, 'infinity'::date) + p_delta_value_agorot < 0 THEN
    RAISE EXCEPTION 'INV_ADJ_NEGATIVE_VALUE: layer value would drop below zero' USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.inventory_layer_cost_adjustments (id, tenant_id, cost_layer_id, effective_date, source_kind, delta_value_agorot,
    import_cost_allocation_id, nrv_writedown_id, source_document_line_id, je_id, created_by)
  VALUES (v_id, p_tenant_id, p_cost_layer_id, p_effective_date, p_source_kind, p_delta_value_agorot,
    p_import_cost_allocation_id, p_nrv_writedown_id, p_source_document_line_id, p_je_id, p_actor);
  IF c.inventory_costing_method = 'MOVING_AVERAGE' THEN
    SELECT * INTO v_avg FROM ledger._r4a_avg_state(p_tenant_id, v_layer.item_id, v_layer.valuation_pool);
    IF v_avg.post_value + p_delta_value_agorot < 0 THEN
      RAISE EXCEPTION 'INV_ADJ_NEGATIVE_VALUE: pool value would drop below zero' USING ERRCODE = '23514';
    END IF;
    INSERT INTO ledger.inventory_avg_cost_ledger (tenant_id, item_id, valuation_pool, event_date, event_seq, layer_adjustment_id,
      delta_qty_scaled4, delta_value_agorot, post_qty_scaled4, post_value_agorot, post_unit_cost_micros)
    VALUES (p_tenant_id, v_layer.item_id, v_layer.valuation_pool, p_effective_date, v_avg.event_seq + 1, v_id, 0, p_delta_value_agorot,
      v_avg.post_qty, v_avg.post_value + p_delta_value_agorot,
      CASE WHEN v_avg.post_qty > 0 THEN ledger._r4a_rdiv((v_avg.post_value + p_delta_value_agorot)::numeric * 100000000, v_avg.post_qty) ELSE 0 END);
  END IF;
  RETURN v_id;
END;
$$;

-- ---------------------------------------------------------------------------
-- E. Ownership + EXECUTE (internal: guard only)
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._r4a_cfg(uuid)', 'ledger._r4a_rdiv(numeric,numeric)', 'ledger._r4a_inventory_account(uuid,text)',
    'ledger._r4a_assert_pool_locked(uuid,uuid,text)', 'ledger._r4a_layer_value_asof(uuid,uuid,date)',
    'ledger._r4a_layer_qty_asof(uuid,uuid,date)', 'ledger._r4a_avg_state(uuid,uuid,text)', 'ledger._r4a_pool_state(uuid,uuid,text)',
    'ledger._r4a_last_unit_cost(uuid,uuid,text)',
    'ledger.tg_r4a_movement_before_insert()', 'ledger.tg_r4a_movement_append_only()', 'ledger.tg_r4a_cost_rows_append_only()',
    'ledger.tg_r4a_transfer_pair_check()',
    'ledger._r4a_move(uuid,uuid,date,text,uuid,uuid,uuid,bigint,bigint,uuid,uuid,uuid,uuid,uuid,uuid,uuid,text,boolean,uuid,bigint)',
    'ledger._r4a_apply_cost_adjustment(uuid,uuid,date,text,bigint,uuid,uuid,uuid,uuid,uuid)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
  END LOOP;
END $$;
