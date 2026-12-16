-- =============================================================================
-- 0043 Ring 4 Pack A (PACK_INVENTORY_COMMERCE) — stock counts (sections 10/26), NRV write-downs,
--      periodic inventory closing, warehouse assembly, GL-mode change at fiscal-year start,
--      as-of valuation / M100 rows, and the Pack A bodies of the shared lifecycle hooks.
--
-- Lock order of every RPC here (R4-ADJ-14), all blocking and strictly ascending:
--   1-5 + 17   r4_prelock (tenant, actor, fiscal years/periods, Pack A control accounts, pack row)
--   18         r4_lock_inventory_pools (advisory, item x pool, sorted)
--   19         r4_lock_inventory_master (items, warehouses, lots)
--   23         the header row (stock_counts / warehouse_assemblies), FOR NO KEY UPDATE
--   30         r4_lock_stock_balances
--   32         cost layers / avg ledger (inside _r4a_move / _r4a_apply_cost_adjustment)
--   50         approval token (_r3_consume_token)
--   51+        journal entries (post_entry_from_pack)
-- Shared objects: only the three hook dispatchers are replaced, each with the one pack-gated line.
-- =============================================================================

-- ---------------------------------------------------------------------------
-- A. Helpers
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_rpc_lock(p_tenant_id UUID, p_actor UUID, p_dates DATE[],
  p_items UUID[], p_pools TEXT[], p_warehouses UUID[], p_lots UUID[])
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_i UUID[]; v_p TEXT[];
BEGIN
  PERFORM ledger.r4_prelock(p_tenant_id, p_actor, 'PACK_INVENTORY_COMMERCE', p_dates, ledger._r4a_pack_accounts(p_tenant_id));
  SELECT array_agg(k.i ORDER BY k.i, k.p), array_agg(k.p ORDER BY k.i, k.p) INTO v_i, v_p
    FROM (SELECT DISTINCT x.i, x.p FROM unnest(COALESCE(p_items, '{}'), COALESCE(p_pools, '{}')) x(i, p) WHERE x.i IS NOT NULL) k;
  IF v_i IS NOT NULL THEN
    PERFORM ledger.r4_lock_inventory_pools(p_tenant_id, v_i, v_p);                                  -- 18
  END IF;
  PERFORM ledger.r4_lock_inventory_master(p_tenant_id, COALESCE(p_items, '{}'), COALESCE(p_warehouses, '{}'), NULL,
                                          p_lots, NULL);                                             -- 19
END;
$$;

-- pool state as of a date, from the append-only ledgers (movements + layer cost adjustments)
CREATE FUNCTION ledger._r4a_pool_state_asof(p_tenant_id UUID, p_item_id UUID, p_pool TEXT, p_date DATE,
  OUT qty BIGINT, OUT value BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE((SELECT sum(m.qty_delta_scaled4) FROM ledger.inventory_movements m
                    WHERE m.tenant_id = p_tenant_id AND m.item_id = p_item_id AND m.valuation_pool = p_pool
                      AND m.movement_date <= p_date), 0)::bigint,
         (COALESCE((SELECT sum(m.total_cost_agorot) FROM ledger.inventory_movements m
                     WHERE m.tenant_id = p_tenant_id AND m.item_id = p_item_id AND m.valuation_pool = p_pool
                       AND m.movement_date <= p_date), 0)
          + COALESCE((SELECT sum(a.delta_value_agorot) FROM ledger.inventory_layer_cost_adjustments a
                        JOIN ledger.inventory_cost_layers l ON l.tenant_id = a.tenant_id AND l.id = a.cost_layer_id
                       WHERE a.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.valuation_pool = p_pool
                         AND a.effective_date <= p_date), 0))::bigint
$$;

-- signed GL balance (debit positive) of one account over POSTED entries up to a date
CREATE FUNCTION ledger._r4a_gl_balance(p_tenant_id UUID, p_account_id UUID, p_through DATE)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END), 0)::bigint
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
   WHERE jl.tenant_id = p_tenant_id AND jl.account_id = p_account_id AND je.status = 'POSTED'
     AND je.posting_date <= p_through
$$;

-- generic "written by Pack A functions only" guard (SECURITY INVOKER: current_user is the caller,
-- il_erp_guard inside the SECURITY DEFINER RPCs)
CREATE FUNCTION ledger.tg_r4a_server_only()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'INV_SERVER_ONLY: % rows are written by Pack A functions only', TG_TABLE_NAME USING ERRCODE = '42501';
  END IF;
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;

-- ---------------------------------------------------------------------------
-- B. Costing method / GL mode change at a fiscal-year start (R4-ADJ-15)
--    update_pack_settings() keeps refusing these keys (PACK_SETTING_LOCKED); this is the one path.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.change_inventory_gl_mode_fy_start(p_tenant_id UUID, p_fiscal_year_id UUID,
  p_settings JSONB, p_approval_token_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_fy    ledger.fiscal_years%ROWTYPE;
  v_pack  ledger.tenant_enabled_packs%ROWTYPE;
  v_key   TEXT;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_settings IS NULL OR jsonb_typeof(p_settings) <> 'object' OR p_settings = '{}'::jsonb THEN
    RAISE EXCEPTION 'INV_GL_MODE_CHANGE_KEYS: pass inventory_costing_method and/or inventory_gl_mode' USING ERRCODE = '22023';
  END IF;
  FOR v_key IN SELECT jsonb_object_keys(p_settings) LOOP
    IF v_key NOT IN ('inventory_costing_method', 'inventory_gl_mode') THEN
      RAISE EXCEPTION 'INV_GL_MODE_CHANGE_KEYS: only inventory_costing_method / inventory_gl_mode change here (got %)', v_key
        USING ERRCODE = '22023';
    END IF;
  END LOOP;
  SELECT * INTO v_fy FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_FY_UNKNOWN: %', p_fiscal_year_id USING ERRCODE = '23503';
  END IF;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_fy.start_date], ledger._r4a_pack_accounts(p_tenant_id));  -- 1-5
  SELECT * INTO v_pack FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = 'PACK_INVENTORY_COMMERCE' AND disabled_at IS NULL FOR UPDATE;      -- 17
  IF NOT FOUND THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: PACK_INVENTORY_COMMERCE is not enabled for tenant %', p_tenant_id USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_fy FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF v_fy.status <> 'OPEN' THEN
    RAISE EXCEPTION 'INV_FY_NOT_OPEN: fiscal year % is %', v_fy.tax_year, v_fy.status USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id AND m.movement_date >= v_fy.start_date) THEN
    RAISE EXCEPTION 'INV_GL_MODE_CHANGE_TOO_LATE: fiscal year % already has inventory movements; the change applies only from the first day of a year with none', v_fy.tax_year
      USING ERRCODE = '23514';
  END IF;
  IF p_settings ? 'inventory_costing_method'
     AND p_settings->>'inventory_costing_method' IS DISTINCT FROM v_pack.inventory_costing_method
     AND EXISTS (SELECT 1 FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id
                  GROUP BY m.item_id, m.valuation_pool HAVING sum(m.qty_delta_scaled4) <> 0) THEN
    RAISE EXCEPTION 'INV_COSTING_CHANGE_WITH_STOCK: switching FIFO <-> MOVING_AVERAGE needs every pool at zero quantity'
      USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'CHANGE_INVENTORY_GL_MODE', p_fiscal_year_id, v_actor);  -- 50
  PERFORM ledger._r4_apply_pack_settings(v_pack.id, p_settings, true);
END;
$$;

-- ---------------------------------------------------------------------------
-- C. Stock counts — header, sheet/line and reconciliation guards (sections 10 and 26, R4-ADJ-09)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4a_stock_count_guard()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_server BOOLEAN := current_user = 'il_erp_guard';
  v_fy     RECORD;
  c        RECORD;
  v_whkind TEXT;
  v_gap    INTEGER;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'INV_COUNT_NO_DELETE: cancel the count instead (status CANCELLED)' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.status IN ('POSTED', 'CANCELLED') THEN
    RAISE EXCEPTION 'INV_COUNT_FINAL: count % is %', OLD.count_no, OLD.status USING ERRCODE = '55000';
  END IF;
  SELECT * INTO c FROM ledger.tenant_enabled_packs
   WHERE tenant_id = NEW.tenant_id AND pack_code = 'PACK_INVENTORY_COMMERCE' AND disabled_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: PACK_INVENTORY_COMMERCE is not enabled' USING ERRCODE = '42501';
  END IF;
  SELECT id, start_date, end_date INTO v_fy FROM ledger.fiscal_years WHERE tenant_id = NEW.tenant_id AND id = NEW.fiscal_year_id;
  NEW.balance_sheet_date := v_fy.end_date;                          -- server-set, never trusted from the client

  IF NOT v_server THEN
    IF TG_OP = 'INSERT' THEN
      IF NEW.status NOT IN ('DRAFT', 'COUNTING') OR NEW.cutoff_movement_seq IS NOT NULL OR NEW.doc_840_id IS NOT NULL
         OR NEW.adjustment_je_id IS NOT NULL OR NEW.approval_token_id IS NOT NULL OR NEW.signed_at IS NOT NULL THEN
        RAISE EXCEPTION 'INV_COUNT_SERVER_ONLY: a count starts as DRAFT/COUNTING; review and posting are server steps' USING ERRCODE = '42501';
      END IF;
    ELSE
      IF NEW.cutoff_movement_seq IS DISTINCT FROM OLD.cutoff_movement_seq OR NEW.doc_840_id IS DISTINCT FROM OLD.doc_840_id
         OR NEW.adjustment_je_id IS DISTINCT FROM OLD.adjustment_je_id OR NEW.approval_token_id IS DISTINCT FROM OLD.approval_token_id
         OR NEW.signed_at IS DISTINCT FROM OLD.signed_at
         OR (NEW.status IS DISTINCT FROM OLD.status AND NEW.status NOT IN ('DRAFT', 'COUNTING', 'CANCELLED'))
         OR (OLD.status = 'LOCKED_FOR_REVIEW' AND NEW.status NOT IN ('LOCKED_FOR_REVIEW', 'CANCELLED')) THEN
        RAISE EXCEPTION 'INV_COUNT_SERVER_ONLY: cutoff, review lock, posting and signature are set by lock_stock_count_for_review / post_stock_count'
          USING ERRCODE = '42501';
      END IF;
      IF OLD.status = 'LOCKED_FOR_REVIEW'
         AND (to_jsonb(NEW) - 'verified_by' - 'holder_confirmation_ref' - 'status' - 'adjustment_je_mode' - 'approval_token_id_action')
             IS DISTINCT FROM (to_jsonb(OLD) - 'verified_by' - 'holder_confirmation_ref' - 'status' - 'adjustment_je_mode' - 'approval_token_id_action') THEN
        RAISE EXCEPTION 'INV_COUNT_LOCKED: only verified_by / holder_confirmation_ref may change during review' USING ERRCODE = '55000';
      END IF;
    END IF;
  END IF;

  -- section 26 windows
  IF NEW.count_kind = 'ANNUAL_YEAR_END' THEN
    v_gap := abs(NEW.count_date - NEW.balance_sheet_date);
    IF v_gap > 10 AND (v_gap > 30 OR NEW.assessor_notice_ref IS NULL OR NEW.assessor_notice_date IS NULL
                       OR NEW.assessor_notice_date >= NEW.count_date) THEN
      RAISE EXCEPTION 'INV_COUNT_WINDOW: annual count on % is % days from %; section 26 allows 10, or 30 with an assessor notice given before the count',
        NEW.count_date, v_gap, NEW.balance_sheet_date USING ERRCODE = '23514';
    END IF;
  ELSE
    IF NEW.count_date NOT BETWEEN v_fy.start_date AND v_fy.end_date THEN
      RAISE EXCEPTION 'INV_COUNT_DATE_OUTSIDE_FY: % count on % is outside its fiscal year', NEW.count_kind, NEW.count_date USING ERRCODE = '23514';
    END IF;
    IF NEW.count_kind = 'CYCLE_COUNT' AND (c.cycle_count_assessor_notice_ref IS NULL OR c.cycle_count_notice_date IS NULL
         OR c.cycle_count_notice_date > v_fy.start_date OR c.cycle_count_assessor_objected_at IS NOT NULL) THEN
      RAISE EXCEPTION 'INV_CYCLE_COUNT_NOT_NOTIFIED: cycle counting needs an assessor notice dated on or before % and no objection', v_fy.start_date
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- verifier: never the counter, unless the tenant runs in solo-owner mode
  IF NEW.verified_by IS NOT NULL AND NEW.verified_by = NEW.counted_by
     AND NOT COALESCE((SELECT t.solo_owner_mode FROM ledger.tenants t WHERE t.id = NEW.tenant_id), false) THEN
    RAISE EXCEPTION 'INV_COUNT_SAME_VERIFIER: the verifier must differ from the counter' USING ERRCODE = '42501';
  END IF;
  IF NEW.status = 'POSTED' AND (TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM 'POSTED') THEN
    IF NEW.verified_by IS NULL THEN
      RAISE EXCEPTION 'INV_COUNT_VERIFIER_REQUIRED: a count is posted only after verification' USING ERRCODE = '23514';
    END IF;
    SELECT warehouse_kind INTO v_whkind FROM ledger.warehouses WHERE tenant_id = NEW.tenant_id AND id = NEW.warehouse_id;
    IF v_whkind = 'CONSIGNMENT_OUT' AND NEW.count_kind = 'ANNUAL_YEAR_END'
       AND length(btrim(COALESCE(NEW.holder_confirmation_ref, ''))) = 0 THEN
      RAISE EXCEPTION 'INV_COUNT_HOLDER_CONFIRMATION: a year-end count of a CONSIGNMENT_OUT warehouse needs the holder''s confirmation'
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_r4a_stock_count_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.stock_counts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_stock_count_guard();

-- sheets and lines are editable only while the count is DRAFT / COUNTING
CREATE FUNCTION ledger.tg_r4a_stock_count_child_guard()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_status TEXT; v_row JSONB := to_jsonb(CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END);
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.stock_count_id IS DISTINCT FROM OLD.stock_count_id THEN
    RAISE EXCEPTION 'INV_COUNT_REPARENT: a sheet or line stays with its count' USING ERRCODE = '42501';
  END IF;
  -- FOR SHARE waits for a concurrent lock_stock_count_for_review and then sees its status
  SELECT status INTO v_status FROM ledger.stock_counts
   WHERE tenant_id = (v_row->>'tenant_id')::uuid AND id = (v_row->>'stock_count_id')::uuid FOR SHARE;
  IF v_status IS NULL OR v_status NOT IN ('DRAFT', 'COUNTING') THEN
    RAISE EXCEPTION 'INV_COUNT_LOCKED: count sheets and lines are frozen once the count is %', COALESCE(v_status, 'missing')
      USING ERRCODE = '55000';
  END IF;
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;

CREATE TRIGGER trg_r4a_stock_count_sheet_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.stock_count_sheets
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_stock_count_child_guard();
CREATE TRIGGER trg_r4a_stock_count_line_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.stock_count_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_stock_count_child_guard();

-- reconciliations are server-computed; reviewers may only reword the explanation
CREATE FUNCTION ledger.tg_r4a_stock_count_recon_guard()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
  END IF;
  IF TG_OP = 'UPDATE'
     AND (to_jsonb(NEW) - 'explanation' - 'variance_qty_scaled4') = (to_jsonb(OLD) - 'explanation' - 'variance_qty_scaled4')
     AND (SELECT sc.status FROM ledger.stock_counts sc WHERE sc.tenant_id = OLD.tenant_id AND sc.id = OLD.stock_count_id) = 'LOCKED_FOR_REVIEW' THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'INV_COUNT_SERVER_COMPUTED: reconciliations come from lock_stock_count_for_review; only explanation is editable during review'
    USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_r4a_stock_count_recon_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.stock_count_reconciliations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_stock_count_recon_guard();

-- ---------------------------------------------------------------------------
-- D. lock_stock_count_for_review — cutoff, sheet consolidation, uncounted items, server cost
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.lock_stock_count_for_review(p_tenant_id UUID, p_stock_count_id UUID)
RETURNS INTEGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  sc      ledger.stock_counts%ROWTYPE;
  v_pool  TEXT;
  v_items UUID[];
  v_cut   BIGINT;
  v_n     INTEGER;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger._r4a_cfg(p_tenant_id);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_COUNT_UNKNOWN: %', p_stock_count_id USING ERRCODE = '23503';
  END IF;
  SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = sc.warehouse_id;
  SELECT array_agg(DISTINCT z.i ORDER BY z.i) INTO v_items
    FROM (SELECT m.item_id AS i FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id AND m.warehouse_id = sc.warehouse_id
          UNION SELECT l.item_id FROM ledger.stock_count_lines l WHERE l.tenant_id = p_tenant_id AND l.stock_count_id = sc.id) z;
  v_items := COALESCE(v_items, '{}');
  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[sc.count_date], v_items,
                               array_fill(v_pool, ARRAY[cardinality(v_items)]), ARRAY[sc.warehouse_id], NULL);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id FOR NO KEY UPDATE;   -- 23
  IF sc.status NOT IN ('DRAFT', 'COUNTING') THEN
    RAISE EXCEPTION 'INV_COUNT_STATE: count % is %', sc.count_no, sc.status USING ERRCODE = '55000';
  END IF;
  v_cut := COALESCE((SELECT max(m.movement_seq) FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id), 0);

  DELETE FROM ledger.stock_count_reconciliations WHERE tenant_id = p_tenant_id AND stock_count_id = sc.id;
  -- owned stock: sheets consolidated per (item, lot); an ANNUAL_YEAR_END count also lists every item the system holds
  -- at cutoff, counted or not (counted = 0). Cycle / ad-hoc counts cover only what was counted.
  INSERT INTO ledger.stock_count_reconciliations (tenant_id, stock_count_id, item_id, lot_id, ownership_kind,
    total_counted_qty_scaled4, system_qty_at_cutoff_scaled4, roll_delta_to_bs_date_scaled4, server_unit_cost_micros,
    variance_value_agorot, explanation)
  WITH counted AS (
         SELECT l.item_id, l.lot_id, sum(l.counted_qty_scaled4)::bigint AS q
           FROM ledger.stock_count_lines l JOIN ledger.items i ON i.tenant_id = l.tenant_id AND i.id = l.item_id
          WHERE l.tenant_id = p_tenant_id AND l.stock_count_id = sc.id
            AND COALESCE(l.condition_code, 'GOOD') <> 'CONSIGNMENT_THIRD_PARTY'
            AND i.item_kind IN ('STOCK', 'PRE_ASSEMBLED_KIT')
          GROUP BY l.item_id, l.lot_id),
       sys AS (
         SELECT m.item_id, m.lot_id, sum(m.qty_delta_scaled4)::bigint AS q,
                sum(CASE WHEN m.movement_date > sc.balance_sheet_date THEN m.qty_delta_scaled4 ELSE 0 END)::bigint AS after_bs
           FROM ledger.inventory_movements m
          WHERE m.tenant_id = p_tenant_id AND m.warehouse_id = sc.warehouse_id AND m.movement_seq <= v_cut
          GROUP BY m.item_id, m.lot_id),
       keys AS (SELECT item_id, lot_id FROM counted
                UNION SELECT item_id, lot_id FROM sys WHERE q <> 0 AND sc.count_kind = 'ANNUAL_YEAR_END')
  SELECT p_tenant_id, sc.id, k.item_id, k.lot_id, 'OWNED', COALESCE(c.q, 0), COALESCE(s.q, 0), -COALESCE(s.after_bs, 0),
         u.unit, ledger._r4a_rdiv(u.unit::numeric * (COALESCE(c.q, 0) - COALESCE(s.q, 0)), 100000000),
         CASE WHEN c.item_id IS NULL THEN 'AUTO: on no count sheet, counted as 0'
              WHEN COALESCE(c.q, 0) <> COALESCE(s.q, 0) THEN 'AUTO: variance against cutoff ' || v_cut END
    FROM keys k
    LEFT JOIN counted c ON c.item_id = k.item_id AND c.lot_id IS NOT DISTINCT FROM k.lot_id
    LEFT JOIN sys s ON s.item_id = k.item_id AND s.lot_id IS NOT DISTINCT FROM k.lot_id
    CROSS JOIN LATERAL (SELECT CASE WHEN ps.qty > 0 AND ps.value >= 0 THEN ledger._r4a_rdiv(ps.value::numeric * 100000000, ps.qty)
                                    ELSE ledger._r4a_last_unit_cost(p_tenant_id, k.item_id, v_pool) END AS unit
                          FROM ledger._r4a_pool_state(p_tenant_id, k.item_id, v_pool) ps) u;
  -- third-party consignment: recorded, never valued, never adjusted
  INSERT INTO ledger.stock_count_reconciliations (tenant_id, stock_count_id, item_id, lot_id, ownership_kind,
    total_counted_qty_scaled4, system_qty_at_cutoff_scaled4, roll_delta_to_bs_date_scaled4, server_unit_cost_micros,
    variance_value_agorot, explanation)
  SELECT p_tenant_id, sc.id, l.item_id, l.lot_id, 'CONSIGNMENT_THIRD_PARTY', sum(l.counted_qty_scaled4), 0, 0, 0, 0,
         left('Held for ' || max(l.consignment_owner_name), 100)
    FROM ledger.stock_count_lines l
   WHERE l.tenant_id = p_tenant_id AND l.stock_count_id = sc.id AND l.condition_code = 'CONSIGNMENT_THIRD_PARTY'
   GROUP BY l.item_id, l.lot_id;

  SELECT count(*) INTO v_n FROM ledger.stock_count_reconciliations WHERE tenant_id = p_tenant_id AND stock_count_id = sc.id;
  UPDATE ledger.stock_counts SET status = 'LOCKED_FOR_REVIEW', cutoff_movement_seq = v_cut
   WHERE tenant_id = p_tenant_id AND id = sc.id;
  RETURN v_n;
END;
$$;

-- ---------------------------------------------------------------------------
-- E. post_stock_count — STOCK_COUNT_ADJ_840 movements for OWNED variances + INVENTORY_ADJUSTMENT JE
--    (no 840 document row is produced: doc_840_id stays NULL — see the report)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.post_stock_count(p_tenant_id UUID, p_stock_count_id UUID, p_approval_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  c       ledger.tenant_enabled_packs%ROWTYPE;
  sc      ledger.stock_counts%ROWTYPE;
  v_pool  TEXT;
  v_items UUID[];
  v_lots  UUID[];
  v_keys  JSONB;
  r       RECORD;
  mv      RECORD;
  v_modes TEXT[] := '{}';
  v_accs  UUID[] := '{}';
  v_amts  BIGINT[] := '{}';
  v_je    UUID;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  c := ledger._r4a_cfg(p_tenant_id);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_COUNT_UNKNOWN: %', p_stock_count_id USING ERRCODE = '23503';
  END IF;
  SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = sc.warehouse_id;
  SELECT array_agg(DISTINCT r2.item_id ORDER BY r2.item_id), array_agg(DISTINCT r2.lot_id) FILTER (WHERE r2.lot_id IS NOT NULL)
    INTO v_items, v_lots
    FROM ledger.stock_count_reconciliations r2
   WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0;
  v_items := COALESCE(v_items, '{}');
  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[sc.count_date], v_items,
                               array_fill(v_pool, ARRAY[cardinality(v_items)]), ARRAY[sc.warehouse_id], v_lots);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id FOR NO KEY UPDATE;   -- 23
  IF sc.status <> 'LOCKED_FOR_REVIEW' THEN
    RAISE EXCEPTION 'INV_COUNT_STATE: count % is %, post needs LOCKED_FOR_REVIEW', sc.count_no, sc.status USING ERRCODE = '55000';
  END IF;
  IF sc.verified_by IS NULL THEN
    RAISE EXCEPTION 'INV_COUNT_VERIFIER_REQUIRED: a count is posted only after verification' USING ERRCODE = '23514';
  END IF;
  IF sc.verified_by = sc.counted_by AND NOT COALESCE((SELECT t.solo_owner_mode FROM ledger.tenants t WHERE t.id = p_tenant_id), false) THEN
    RAISE EXCEPTION 'INV_COUNT_SAME_VERIFIER: the verifier must differ from the counter' USING ERRCODE = '42501';
  END IF;
  SELECT COALESCE(jsonb_agg(jsonb_build_object('item_id', r2.item_id, 'warehouse_id', sc.warehouse_id, 'lot_id', r2.lot_id)), '[]')
    INTO v_keys FROM ledger.stock_count_reconciliations r2
   WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0;
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, v_keys);                                        -- 30

  FOR r IN SELECT r2.* FROM ledger.stock_count_reconciliations r2
            WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0
            ORDER BY r2.item_id, r2.lot_id NULLS FIRST LOOP
    SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_actor, sc.count_date, 'STOCK_COUNT_ADJ_840', r.item_id, sc.warehouse_id,
      r.lot_id, r.variance_qty_scaled4, CASE WHEN r.variance_qty_scaled4 > 0 THEN COALESCE(r.variance_value_agorot, 0) END, NULL, NULL,
      p_count => sc.id, p_reason => COALESCE(r.explanation, 'stock count ' || sc.count_no));
    IF mv.value_delta <> 0 THEN
      v_modes := v_modes || 'INVENTORY_ADJUSTMENT'::text || 'INVENTORY_ADJUSTMENT'::text;
      v_accs := v_accs || ledger._r4a_inventory_account(p_tenant_id, v_pool) || ledger._r4a_role(p_tenant_id, 'INVENTORY_SHRINKAGE_ADJ');
      v_amts := v_amts || mv.value_delta || (-mv.value_delta);
    END IF;
    IF COALESCE(mv.cogs_trueup, 0) <> 0 THEN          -- a count-in that settles a shortfall trues up its provisional COGS
      v_modes := v_modes || 'INVENTORY_ADJUSTMENT'::text || 'INVENTORY_ADJUSTMENT'::text;
      v_accs := v_accs || ledger._r4a_role(p_tenant_id, 'COGS_DEFAULT') || ledger._r4a_inventory_account(p_tenant_id, v_pool);
      v_amts := v_amts || mv.cogs_trueup || (-mv.cogs_trueup);
    END IF;
  END LOOP;

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_STOCK_COUNT', sc.id, v_actor);   -- 50
  IF c.inventory_gl_mode = 'PERPETUAL' AND cardinality(v_modes) > 0 THEN
    v_je := (ledger._r4a_post_gl(p_tenant_id, v_actor, sc.count_date, NULL, 'CNT:' || sc.id::text, 'Stock count ' || sc.count_no,
                                 v_modes, v_accs, v_amts, 'stock_counts') ->> 'INVENTORY_ADJUSTMENT')::uuid;
    UPDATE ledger.inventory_movements SET cogs_je_id = v_je
     WHERE tenant_id = p_tenant_id AND stock_count_id = sc.id AND v_je IS NOT NULL;
  END IF;
  UPDATE ledger.stock_counts SET status = 'POSTED', adjustment_je_id = v_je, approval_token_id = p_approval_token_id, signed_at = now()
   WHERE tenant_id = p_tenant_id AND id = sc.id;
  RETURN v_je;
END;
$$;

-- ---------------------------------------------------------------------------
-- F. NRV write-down (R4-ADJ-09): value only, no quantity; DR INVENTORY_NRV_WRITEDOWN / CR INVENTORY
-- ---------------------------------------------------------------------------
CREATE TRIGGER trg_r4a_nrv_server_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.inventory_nrv_writedowns
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_server_only();

CREATE FUNCTION ledger.post_inventory_nrv_writedown(p_tenant_id UUID, p_item_id UUID, p_valuation_pool TEXT, p_as_of_date DATE,
  p_net_realizable_value_agorot BIGINT, p_evidence_reason TEXT, p_approval_token_id UUID, p_stock_count_id UUID DEFAULT NULL)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  c       ledger.tenant_enabled_packs%ROWTYPE;
  v_id    UUID := ledger.gen_uuid_v7();
  st      RECORD;
  v_wd    BIGINT;
  v_tot   BIGINT;
  v_alloc BIGINT := 0;
  v_part  BIGINT;
  ly      RECORD;
  v_je    UUID;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  c := ledger._r4a_cfg(p_tenant_id);
  IF p_valuation_pool IS NULL OR p_valuation_pool NOT IN ('NON_BONDED', 'BONDED') THEN
    RAISE EXCEPTION 'INV_POOL_UNKNOWN: %', p_valuation_pool USING ERRCODE = '22023';
  END IF;
  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[p_as_of_date], ARRAY[p_item_id], ARRAY[p_valuation_pool], NULL, NULL);
  IF EXISTS (SELECT 1 FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id AND m.item_id = p_item_id
                AND m.valuation_pool = p_valuation_pool AND m.movement_date > p_as_of_date) THEN
    RAISE EXCEPTION 'INV_NRV_BACKDATED: the pool moved after %', p_as_of_date USING ERRCODE = '23514';
  END IF;
  SELECT * INTO st FROM ledger._r4a_pool_state(p_tenant_id, p_item_id, p_valuation_pool);
  IF st.qty <= 0 THEN
    RAISE EXCEPTION 'INV_NRV_NO_STOCK: nothing on hand to write down' USING ERRCODE = '23514';
  END IF;
  IF p_net_realizable_value_agorot IS NULL OR p_net_realizable_value_agorot < 0 OR p_net_realizable_value_agorot >= st.value THEN
    RAISE EXCEPTION 'INV_NRV_NOT_BELOW_BOOK: NRV % must be at least 0 and below book value %', p_net_realizable_value_agorot, st.value
      USING ERRCODE = '23514';
  END IF;
  v_wd := st.value - p_net_realizable_value_agorot;
  INSERT INTO ledger.inventory_nrv_writedowns (id, tenant_id, writedown_no, fiscal_period_id, as_of_date, stock_count_id, item_id,
    valuation_pool, cost_layer_id, book_value_agorot, net_realizable_value_agorot, evidence_reason, approval_token_id, posted_by, posted_at)
  VALUES (v_id, p_tenant_id, 'NRV-' || upper(substr(replace(v_id::text, '-', ''), 21, 12)),
    (ledger._r3_period(p_tenant_id, p_as_of_date)).id, p_as_of_date, p_stock_count_id, p_item_id, p_valuation_pool, NULL,
    st.value, p_net_realizable_value_agorot, p_evidence_reason, p_approval_token_id, v_actor, now());
  -- spread the write-down over the open layers by value; the newest layer takes the rounding remainder
  SELECT COALESCE(sum(ledger._r4a_layer_value_asof(p_tenant_id, l.id, 'infinity'::date)), 0) INTO v_tot
    FROM ledger.inventory_cost_layers l
   WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.valuation_pool = p_valuation_pool AND l.remaining_qty_scaled4 > 0;
  IF v_tot < v_wd THEN
    RAISE EXCEPTION 'INV_NRV_LAYERS_SHORT: open layers hold % but the write-down is %', v_tot, v_wd USING ERRCODE = '23514';
  END IF;
  FOR ly IN SELECT l.id, ledger._r4a_layer_value_asof(p_tenant_id, l.id, 'infinity'::date) AS v,
                   row_number() OVER (ORDER BY l.layer_date DESC, l.layer_seq DESC, l.id DESC) AS rn
              FROM ledger.inventory_cost_layers l
             WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.valuation_pool = p_valuation_pool
               AND l.remaining_qty_scaled4 > 0
             ORDER BY l.layer_date, l.layer_seq, l.id LOOP
    v_part := CASE WHEN ly.rn = 1 THEN v_wd - v_alloc ELSE ledger._r4a_rdiv(v_wd::numeric * ly.v, v_tot) END;
    IF v_part <> 0 THEN
      PERFORM ledger._r4a_apply_cost_adjustment(p_tenant_id, ly.id, p_as_of_date, 'NRV', -v_part, v_actor, NULL, v_id, NULL, NULL);  -- 32
    END IF;
    v_alloc := v_alloc + v_part;
  END LOOP;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_INVENTORY_NRV', p_item_id, v_actor);   -- 50
  IF c.inventory_gl_mode = 'PERPETUAL' THEN
    v_je := (ledger._r4a_post_gl(p_tenant_id, v_actor, p_as_of_date, NULL, 'NRV:' || v_id::text, 'Inventory NRV write-down',
               ARRAY['INVENTORY_NRV', 'INVENTORY_NRV'],
               ARRAY[ledger._r4a_role(p_tenant_id, 'INVENTORY_NRV_WRITEDOWN'), ledger._r4a_inventory_account(p_tenant_id, p_valuation_pool)],
               ARRAY[v_wd, -v_wd], 'inventory_nrv_writedowns') ->> 'INVENTORY_NRV')::uuid;
    UPDATE ledger.inventory_nrv_writedowns SET writedown_je_id = v_je WHERE tenant_id = p_tenant_id AND id = v_id;
  END IF;
  RETURN v_id;
END;
$$;

-- ---------------------------------------------------------------------------
-- G. Periodic inventory closing (R4-ADJ-16): posts only the change against the GL balance,
--    plus the year-end GRNI accrual for un-invoiced 600 receipts, reversed on the next 1 January
-- ---------------------------------------------------------------------------
CREATE TRIGGER trg_r4a_periodic_close_server_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.periodic_inventory_closings
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_server_only();

CREATE FUNCTION ledger.post_periodic_closing_inventory(p_tenant_id UUID, p_fiscal_year_id UUID,
  p_closing_inventory_agorot BIGINT, p_approval_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  c       ledger.tenant_enabled_packs%ROWTYPE;
  fy      ledger.fiscal_years%ROWTYPE;
  v_next  ledger.fiscal_years%ROWTYPE;
  v_id    UUID := ledger.gen_uuid_v7();
  v_inv   UUID;
  v_open  BIGINT;
  v_close BIGINT;
  v_delta BIGINT;
  v_acr   BIGINT := 0;
  v_grni  UUID;
  l       RECORD;
  v_val   BIGINT;
  am      TEXT[] := '{}';
  aa      UUID[] := '{}';
  av      BIGINT[] := '{}';
  v_cl    UUID;
  v_ac    UUID;
  v_rv    UUID;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  c := ledger._r4a_cfg(p_tenant_id);
  IF c.inventory_gl_mode <> 'PERIODIC' THEN
    RAISE EXCEPTION 'INV_NOT_PERIODIC: the tenant keeps a perpetual inventory' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO fy FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_FY_UNKNOWN: %', p_fiscal_year_id USING ERRCODE = '23503';
  END IF;
  SELECT * INTO v_next FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND start_date = fy.end_date + 1;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE',
    CASE WHEN v_next.id IS NULL THEN ARRAY[fy.end_date] ELSE ARRAY[fy.end_date, v_next.start_date] END,
    ledger._r4a_pack_accounts(p_tenant_id));                                                           -- 1-5, 17
  PERFORM pg_advisory_xact_lock(hashtextextended('INVPIC:' || p_tenant_id::text, 0));                   -- 18 (tenant-wide closing slot)
  IF EXISTS (SELECT 1 FROM ledger.periodic_inventory_closings pc
              WHERE pc.tenant_id = p_tenant_id AND pc.fiscal_year_id = fy.id AND pc.status IN ('POSTED', 'DRAFT')) THEN
    RAISE EXCEPTION 'INV_PERIODIC_ALREADY_CLOSED: fiscal year % already has a closing', fy.tax_year USING ERRCODE = '23505';
  END IF;
  v_inv := ledger._r4a_inventory_account(p_tenant_id, 'NON_BONDED');
  v_close := COALESCE(p_closing_inventory_agorot,
    (SELECT COALESCE(sum(s.value), 0) FROM (SELECT DISTINCT m.item_id, m.valuation_pool FROM ledger.inventory_movements m
                                              WHERE m.tenant_id = p_tenant_id AND m.valuation_pool IN ('NON_BONDED', 'BONDED')
                                                AND m.movement_date <= fy.end_date) k
       CROSS JOIN LATERAL ledger._r4a_pool_state_asof(p_tenant_id, k.item_id, k.valuation_pool, fy.end_date) s));
  IF v_close < 0 THEN
    RAISE EXCEPTION 'INV_PERIODIC_NEGATIVE: closing inventory % is negative', v_close USING ERRCODE = '23514';
  END IF;
  v_open := ledger._r4a_gl_balance(p_tenant_id, v_inv, fy.end_date);     -- what the books already carry
  IF v_open < 0 THEN
    RAISE EXCEPTION 'INV_PERIODIC_NEGATIVE: the inventory account carries %', v_open USING ERRCODE = '23514';
  END IF;
  v_delta := v_close - v_open;

  -- year-end GRNI accrual: finalized 600 lines not yet invoiced by a finalized 700 of the same year
  v_grni := ledger._r4a_role(p_tenant_id, 'GRNI_CLEARING');
  FOR l IN SELECT dl.id, dl.base_qty_scaled4,
                  abs(dl.line_total_ex_vat_agorot - COALESCE(dl.line_doc_discount_alloc_agorot, 0)) AS val,
                  abs(dl.base_qty_scaled4) - COALESCE((
                    SELECT sum(COALESCE(lk.linked_qty_scaled4, abs(tl.base_qty_scaled4)))
                      FROM ledger.document_line_links lk
                      JOIN ledger.document_lines tl ON tl.tenant_id = lk.tenant_id
                       AND tl.id = CASE WHEN lk.source_line_id = dl.id THEN lk.target_line_id ELSE lk.source_line_id END
                      JOIN ledger.documents td ON td.tenant_id = tl.tenant_id AND td.id = tl.document_id
                     WHERE lk.tenant_id = p_tenant_id AND (lk.source_line_id = dl.id OR lk.target_line_id = dl.id)
                       AND lk.link_kind = 'FULFILLMENT' AND td.doc_type = '700' AND td.status = 'FINALIZED'
                       AND td.posting_date <= fy.end_date), 0) AS open_qty
             FROM ledger.document_lines dl
             JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id
             JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
            WHERE dl.tenant_id = p_tenant_id AND d.doc_type = '600' AND d.status = 'FINALIZED' AND d.posting_date <= fy.end_date
              AND i.item_kind IN ('STOCK', 'PRE_ASSEMBLED_KIT') AND dl.base_qty_scaled4 <> 0
            ORDER BY dl.id LOOP
    CONTINUE WHEN l.open_qty <= 0;
    v_val := ledger._r4a_rdiv(l.val::numeric * LEAST(l.open_qty, abs(l.base_qty_scaled4)), abs(l.base_qty_scaled4));
    CONTINUE WHEN v_val = 0;
    am := am || 'PERIODIC_INVENTORY_CLOSE'::text || 'PERIODIC_INVENTORY_CLOSE'::text;
    aa := aa || ledger._r4a_purchase_line_account(p_tenant_id, l.id) || v_grni;
    av := av || v_val || (-v_val);
    v_acr := v_acr + v_val;
  END LOOP;
  IF v_acr > 0 AND v_next.id IS NULL THEN
    RAISE EXCEPTION 'INV_NEXT_FY_MISSING: the GRNI accrual reverses on %, open that fiscal year first', fy.end_date + 1 USING ERRCODE = '23514';
  END IF;

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_PERIODIC_CLOSE', fy.id, v_actor);   -- 50
  IF v_delta <> 0 THEN
    v_cl := (ledger._r4a_post_gl(p_tenant_id, v_actor, fy.end_date, NULL, 'PIC:' || v_id::text, 'Periodic inventory close',
              ARRAY['PERIODIC_INVENTORY_CLOSE', 'PERIODIC_INVENTORY_CLOSE'],
              ARRAY[v_inv, ledger._r4a_role(p_tenant_id, 'INVENTORY_CHANGE_PERIODIC')], ARRAY[v_delta, -v_delta],
              'periodic_inventory_closings') ->> 'PERIODIC_INVENTORY_CLOSE')::uuid;
  END IF;
  IF v_acr > 0 THEN
    v_ac := (ledger._r4a_post_gl(p_tenant_id, v_actor, fy.end_date, NULL, 'PIA:' || v_id::text, 'Year-end GRNI accrual',
              am, aa, av, 'periodic_inventory_closings') ->> 'PERIODIC_INVENTORY_CLOSE')::uuid;
    v_rv := (ledger._r4a_post_gl(p_tenant_id, v_actor, v_next.start_date, NULL, 'PIR:' || v_id::text, 'GRNI accrual reversal',
              am, aa, (SELECT array_agg(-x ORDER BY o) FROM unnest(av) WITH ORDINALITY u(x, o)),
              'periodic_inventory_closings') ->> 'PERIODIC_INVENTORY_CLOSE')::uuid;
  END IF;
  -- a year whose inventory did not change has nothing to post; it is recorded DRAFT with its token (the FY gate accepts it)
  INSERT INTO ledger.periodic_inventory_closings (id, tenant_id, fiscal_year_id, fiscal_period_id, closing_date, opening_inventory_agorot,
    closing_inventory_agorot, year_end_grni_accrual_agorot, closing_je_id, grni_accrual_je_id, grni_reversal_je_id, approval_token_id,
    status, posted_by, posted_at)
  VALUES (v_id, p_tenant_id, fy.id, (ledger._r3_period(p_tenant_id, fy.end_date)).id, fy.end_date, v_open, v_close, v_acr,
    v_cl, v_ac, v_rv, p_approval_token_id, CASE WHEN v_cl IS NULL THEN 'DRAFT' ELSE 'POSTED' END,
    CASE WHEN v_cl IS NULL THEN NULL ELSE v_actor END, CASE WHEN v_cl IS NULL THEN NULL ELSE now() END);
  RETURN v_id;
END;
$$;

-- ---------------------------------------------------------------------------
-- H. Warehouse assembly (R4-ADJ-17): 910 consumes components, 900 receives the kit at exactly their cost
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4a_assembly_guard()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_status TEXT; v_row JSONB := to_jsonb(CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END);
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
  END IF;
  IF TG_TABLE_NAME = 'warehouse_assemblies' THEN
    IF TG_OP = 'DELETE' THEN
      RAISE EXCEPTION 'INV_ASSEMBLY_NO_DELETE: cancel the assembly instead' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'INV_ASSEMBLY_STATE: assembly % is %', OLD.assembly_no, OLD.status USING ERRCODE = '55000';
    END IF;
    IF NEW.status NOT IN ('DRAFT', 'CANCELLED') OR NEW.actual_qty_scaled4 IS NOT NULL OR COALESCE(NEW.total_components_cost_agorot, 0) <> 0
       OR NEW.output_doc_900_id IS NOT NULL OR NEW.consumption_doc_910_id IS NOT NULL OR NEW.assembly_je_id IS NOT NULL
       OR NEW.approval_token_id IS NOT NULL OR NEW.completed_by IS NOT NULL OR NEW.completed_at IS NOT NULL THEN
      RAISE EXCEPTION 'INV_ASSEMBLY_SERVER_ONLY: completion is written by complete_warehouse_assembly' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  -- warehouse_assembly_lines
  IF TG_OP = 'UPDATE' AND NEW.assembly_id IS DISTINCT FROM OLD.assembly_id THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_REPARENT' USING ERRCODE = '42501';
  END IF;
  SELECT status INTO v_status FROM ledger.warehouse_assemblies
   WHERE tenant_id = (v_row->>'tenant_id')::uuid AND id = (v_row->>'assembly_id')::uuid FOR SHARE;
  IF v_status IS DISTINCT FROM 'DRAFT' THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_STATE: lines are frozen once the assembly is %', COALESCE(v_status, 'missing') USING ERRCODE = '55000';
  END IF;
  IF TG_OP <> 'DELETE' AND (COALESCE(NEW.consumed_cost_agorot, 0) <> 0 OR NEW.out_movement_id IS NOT NULL) THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_SERVER_ONLY: consumed cost and movement are written by complete_warehouse_assembly' USING ERRCODE = '42501';
  END IF;
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;

CREATE TRIGGER trg_r4a_assembly_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.warehouse_assemblies
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_assembly_guard();
CREATE TRIGGER trg_r4a_assembly_line_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.warehouse_assembly_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_assembly_guard();

CREATE FUNCTION ledger.complete_warehouse_assembly(p_tenant_id UUID, p_assembly_id UUID, p_actual_qty_scaled4 BIGINT,
  p_approval_token_id UUID)
RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  wa      ledger.warehouse_assemblies%ROWTYPE;
  v_pool  TEXT;
  v_items UUID[];
  v_lots  UUID[];
  v_keys  JSONB;
  l       RECORD;
  mv      RECORD;
  v_q     BIGINT;
  v_tot   BIGINT := 0;
  v_trueup BIGINT := 0;
  v_je    UUID;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger._r4a_cfg(p_tenant_id);
  IF p_actual_qty_scaled4 IS NULL OR p_actual_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_QTY: the assembled quantity must be positive' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO wa FROM ledger.warehouse_assemblies WHERE tenant_id = p_tenant_id AND id = p_assembly_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_UNKNOWN: %', p_assembly_id USING ERRCODE = '23503';
  END IF;
  SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = wa.warehouse_id;
  SELECT array_agg(DISTINCT z.i ORDER BY z.i) INTO v_items
    FROM (SELECT wa.kit_item_id AS i UNION SELECT al.component_item_id FROM ledger.warehouse_assembly_lines al
           WHERE al.tenant_id = p_tenant_id AND al.assembly_id = wa.id) z;
  SELECT array_agg(DISTINCT z.lot) INTO v_lots
    FROM (SELECT wa.output_lot_id AS lot UNION SELECT al.lot_id FROM ledger.warehouse_assembly_lines al
           WHERE al.tenant_id = p_tenant_id AND al.assembly_id = wa.id) z WHERE z.lot IS NOT NULL;
  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[wa.assembly_date], v_items,
                               array_fill(v_pool, ARRAY[cardinality(v_items)]), ARRAY[wa.warehouse_id], v_lots);
  SELECT * INTO wa FROM ledger.warehouse_assemblies WHERE tenant_id = p_tenant_id AND id = p_assembly_id FOR NO KEY UPDATE;   -- 23
  IF wa.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_STATE: assembly % is %', wa.assembly_no, wa.status USING ERRCODE = '55000';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.warehouse_assembly_lines al WHERE al.tenant_id = p_tenant_id AND al.assembly_id = wa.id) THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_NO_LINES: assembly % has no components', wa.assembly_no USING ERRCODE = '23514';
  END IF;
  SELECT jsonb_agg(jsonb_build_object('item_id', z.i, 'warehouse_id', wa.warehouse_id, 'lot_id', z.lot)) INTO v_keys
    FROM (SELECT wa.kit_item_id AS i, wa.output_lot_id AS lot
          UNION SELECT al.component_item_id, al.lot_id FROM ledger.warehouse_assembly_lines al
                 WHERE al.tenant_id = p_tenant_id AND al.assembly_id = wa.id) z;
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, v_keys);                                        -- 30

  FOR l IN SELECT al.* FROM ledger.warehouse_assembly_lines al
            WHERE al.tenant_id = p_tenant_id AND al.assembly_id = wa.id ORDER BY al.line_no LOOP
    v_q := COALESCE(l.actual_consumed_qty_scaled4,
                    ledger._r4a_rdiv(l.planned_qty_scaled4::numeric * p_actual_qty_scaled4, wa.planned_qty_scaled4));
    IF v_q <= 0 THEN
      RAISE EXCEPTION 'INV_ASSEMBLY_QTY: line % consumes nothing', l.line_no USING ERRCODE = '22023';
    END IF;
    SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_actor, wa.assembly_date, 'ASSEMBLY_OUT_910', l.component_item_id,
      wa.warehouse_id, l.lot_id, -v_q, NULL, NULL, NULL, p_assembly => wa.id, p_reason => 'assembly ' || wa.assembly_no);
    UPDATE ledger.warehouse_assembly_lines
       SET actual_consumed_qty_scaled4 = v_q, consumed_cost_agorot = -mv.value_delta, out_movement_id = mv.movement_id
     WHERE tenant_id = p_tenant_id AND id = l.id;
    v_tot := v_tot - mv.value_delta;
  END LOOP;
  SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_actor, wa.assembly_date, 'ASSEMBLY_IN_900', wa.kit_item_id, wa.warehouse_id,
    wa.output_lot_id, p_actual_qty_scaled4, v_tot, NULL, NULL, p_assembly => wa.id, p_reason => 'assembly ' || wa.assembly_no);
  v_trueup := COALESCE(mv.cogs_trueup, 0);

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'COMPLETE_ASSEMBLY', wa.id, v_actor);  -- 50
  -- components and kit share the warehouse's pool account, so the stock legs net to zero; a WAREHOUSE_ASSEMBLY entry is
  -- posted only when the kit receipt settles an open kit shortfall (provisional COGS true-up)
  IF v_trueup <> 0 AND (ledger._r4a_cfg(p_tenant_id)).inventory_gl_mode = 'PERPETUAL' THEN
    v_je := (ledger._r4a_post_gl(p_tenant_id, v_actor, wa.assembly_date, NULL, 'ASM:' || wa.id::text, 'Assembly ' || wa.assembly_no,
               ARRAY['WAREHOUSE_ASSEMBLY', 'WAREHOUSE_ASSEMBLY'],
               ARRAY[ledger._r4a_role(p_tenant_id, 'COGS_DEFAULT'), ledger._r4a_inventory_account(p_tenant_id, v_pool)],
               ARRAY[v_trueup, -v_trueup], 'warehouse_assemblies') ->> 'WAREHOUSE_ASSEMBLY')::uuid;
  END IF;
  UPDATE ledger.warehouse_assemblies
     SET status = 'COMPLETED', actual_qty_scaled4 = p_actual_qty_scaled4, total_components_cost_agorot = v_tot, assembly_je_id = v_je,
         approval_token_id = p_approval_token_id, completed_by = v_actor, completed_at = now(), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = wa.id;
  RETURN v_tot;
END;
$$;

-- ---------------------------------------------------------------------------
-- I. As-of valuation, M100 rows with an overflow pre-flight (R4-ADJ-04), year-end snapshot
-- ---------------------------------------------------------------------------
CREATE TRIGGER trg_r4a_valuation_snapshot_server_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.inventory_valuation_snapshots
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_server_only();

CREATE FUNCTION ledger.inventory_valuation_asof(p_tenant_id UUID, p_as_of DATE)
RETURNS TABLE (item_id UUID, valuation_pool TEXT, qty_scaled4 BIGINT, total_value_agorot BIGINT, unit_cost_micros BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  RETURN QUERY
  SELECT k.item_id, k.valuation_pool, s.qty, s.value,
         CASE WHEN s.qty > 0 AND s.value > 0 THEN ledger._r4a_rdiv(s.value::numeric * 100000000, s.qty) ELSE 0 END
    FROM (SELECT DISTINCT m.item_id, m.valuation_pool FROM ledger.inventory_movements m
           WHERE m.tenant_id = p_tenant_id AND m.valuation_pool IN ('NON_BONDED', 'BONDED') AND m.movement_date <= p_as_of) k
    CROSS JOIN LATERAL ledger._r4a_pool_state_asof(p_tenant_id, k.item_id, k.valuation_pool, p_as_of) s
   ORDER BY k.item_id, k.valuation_pool;
END;
$$;

-- M100 inventory rows of a tax year: quantity, unit cost and value at 31/12 (9(8)v99 = at most 9,999,999,999 agorot)
CREATE FUNCTION ledger.m100_inventory_rows(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS TABLE (item_id UUID, internal_sku TEXT, item_name TEXT, valuation_pool TEXT, qty_scaled4 BIGINT,
               unit_cost_agorot BIGINT, total_value_agorot BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_end DATE; r RECORD;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT end_date INTO v_end FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF v_end IS NULL THEN
    RAISE EXCEPTION 'M100_FY_UNKNOWN: %', p_fiscal_year_id USING ERRCODE = '23503';
  END IF;
  -- pre-flight: nothing is returned if any field overflows
  SELECT v.item_id, v.total_value_agorot INTO r FROM ledger.inventory_valuation_asof(p_tenant_id, v_end) v
   WHERE abs(v.total_value_agorot) > 9999999999 OR v.unit_cost_micros / 10000 > 9999999999 LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'M100_FIELD_OVERFLOW: item % value % agorot exceeds the 9(8)v99 field', r.item_id, r.total_value_agorot
      USING ERRCODE = '22003';
  END IF;
  RETURN QUERY
  SELECT v.item_id, i.internal_sku::text, i.item_name::text, v.valuation_pool, v.qty_scaled4,
         CASE WHEN v.qty_scaled4 > 0 THEN ledger._r4a_rdiv(v.total_value_agorot::numeric * 10000, v.qty_scaled4) ELSE 0 END,
         v.total_value_agorot
    FROM ledger.inventory_valuation_asof(p_tenant_id, v_end) v
    JOIN ledger.items i ON i.tenant_id = p_tenant_id AND i.id = v.item_id
   ORDER BY i.internal_sku, v.valuation_pool;
END;
$$;

CREATE FUNCTION ledger._r4a_snapshot_year(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS INTEGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_end DATE; v_n INTEGER;
BEGIN
  SELECT end_date INTO v_end FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  INSERT INTO ledger.inventory_valuation_snapshots (tenant_id, fiscal_year_id, as_of_date, item_id, valuation_pool, qty_scaled4,
    total_value_agorot, unit_cost_micros)
  SELECT p_tenant_id, p_fiscal_year_id, v_end, v.item_id, v.valuation_pool, v.qty_scaled4, v.total_value_agorot, v.unit_cost_micros
    FROM ledger.inventory_valuation_asof(p_tenant_id, v_end) v
   WHERE v.qty_scaled4 >= 0 AND v.total_value_agorot >= 0
  ON CONFLICT (tenant_id, fiscal_year_id, item_id, valuation_pool) DO NOTHING;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$$;

-- ---------------------------------------------------------------------------
-- J. Pack A bodies of the shared lifecycle hooks
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_before_close_fiscal_year(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c  ledger.tenant_enabled_packs%ROWTYPE := ledger._r4a_cfg(p_tenant_id);
  fy ledger.fiscal_years%ROWTYPE;
  w  RECORD;
BEGIN
  SELECT * INTO fy FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF EXISTS (SELECT 1 FROM ledger.inventory_shortfall_queue q
              WHERE q.tenant_id = p_tenant_id AND q.settled_at IS NULL AND q.remaining_deficit_scaled4 > 0
                AND q.shortfall_date <= fy.end_date) THEN
    RAISE EXCEPTION 'INV_FY_OPEN_SHORTFALL: settle the negative-stock queue before closing %', fy.tax_year USING ERRCODE = '23514';
  END IF;
  -- every (warehouse, item) that moved in the year or holds stock at its end must be counted:
  -- a posted ANNUAL_YEAR_END count of the warehouse, or posted CYCLE_COUNTs of that year covering the item
  FOR w IN WITH scope AS (
             SELECT m.warehouse_id, m.item_id FROM ledger.inventory_movements m
              WHERE m.tenant_id = p_tenant_id AND m.movement_date <= fy.end_date AND m.valuation_pool <> 'EXCLUDED_CONSIGNMENT'
              GROUP BY m.warehouse_id, m.item_id
             HAVING sum(m.qty_delta_scaled4) <> 0 OR bool_or(m.movement_date >= fy.start_date))
           SELECT DISTINCT s.warehouse_id FROM scope s
            WHERE NOT EXISTS (SELECT 1 FROM ledger.stock_counts sc
                               WHERE sc.tenant_id = p_tenant_id AND sc.fiscal_year_id = fy.id AND sc.warehouse_id = s.warehouse_id
                                 AND sc.count_kind = 'ANNUAL_YEAR_END' AND sc.status = 'POSTED')
              AND NOT EXISTS (SELECT 1 FROM ledger.stock_count_reconciliations r
                                JOIN ledger.stock_counts sc ON sc.tenant_id = r.tenant_id AND sc.id = r.stock_count_id
                               WHERE r.tenant_id = p_tenant_id AND r.item_id = s.item_id AND sc.fiscal_year_id = fy.id
                                 AND sc.warehouse_id = s.warehouse_id AND sc.count_kind = 'CYCLE_COUNT' AND sc.status = 'POSTED')
            ORDER BY 1 LIMIT 1 LOOP
    RAISE EXCEPTION 'INV_FY_STATUTORY_COUNT_MISSING: warehouse % has no posted year-end count and no full cycle-count coverage for %',
      w.warehouse_id, fy.tax_year USING ERRCODE = '23514';
  END LOOP;
  IF c.inventory_gl_mode = 'PERIODIC' AND NOT EXISTS (
       SELECT 1 FROM ledger.periodic_inventory_closings pc
        WHERE pc.tenant_id = p_tenant_id AND pc.fiscal_year_id = fy.id
          AND (pc.status = 'POSTED' OR (pc.status = 'DRAFT' AND pc.approval_token_id IS NOT NULL
                                        AND pc.closing_inventory_agorot = pc.opening_inventory_agorot))) THEN
    RAISE EXCEPTION 'INV_FY_PERIODIC_CLOSE_MISSING: post_periodic_closing_inventory has not run for %', fy.tax_year USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4a_snapshot_year(p_tenant_id, fy.id);
END;
$$;

CREATE FUNCTION ledger._r4a_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF p_pack_code <> 'PACK_INVENTORY_COMMERCE' THEN RETURN; END IF;
  IF EXISTS (SELECT 1 FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id
              GROUP BY m.item_id, m.warehouse_id, m.lot_id HAVING sum(m.qty_delta_scaled4) <> 0) THEN
    RAISE EXCEPTION 'INV_PACK_HAS_STOCK: stock is still on hand; count it out before disabling the pack' USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.inventory_reservations r WHERE r.tenant_id = p_tenant_id AND r.status = 'ACTIVE') THEN
    RAISE EXCEPTION 'INV_PACK_HAS_RESERVATIONS: active stock reservations exist' USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.inventory_shortfall_queue q WHERE q.tenant_id = p_tenant_id AND q.settled_at IS NULL) THEN
    RAISE EXCEPTION 'INV_PACK_HAS_SHORTFALL: the negative-stock queue is not settled' USING ERRCODE = '23514';
  END IF;
END;
$$;

-- cutover (R4-ADJ-19): the OPENING_800 receipts of each pool must equal, to the agora, the opening balance the
-- migration imported into the pool's GL inventory account (journal entries carrying an import_batch_id).
-- Live postings are irrelevant here: the seal fires on the first live non-import posting.
CREATE FUNCTION ledger._r4a_before_seal_migration(p_tenant_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_pool TEXT; v_stock BIGINT; v_gl BIGINT;
BEGIN
  FOREACH v_pool IN ARRAY ARRAY['NON_BONDED', 'BONDED'] LOOP
    v_stock := COALESCE((SELECT sum(m.total_cost_agorot) FROM ledger.inventory_movements m
                          WHERE m.tenant_id = p_tenant_id AND m.valuation_pool = v_pool AND m.movement_kind = 'OPENING_800'), 0);
    v_gl := COALESCE((SELECT sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
                        FROM ledger.journal_lines jl
                        JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
                        JOIN ledger.gl_accounts a ON a.tenant_id = jl.tenant_id AND a.id = jl.account_id
                       WHERE jl.tenant_id = p_tenant_id AND je.status = 'POSTED' AND je.import_batch_id IS NOT NULL
                         AND a.system_role = CASE v_pool WHEN 'BONDED' THEN 'INVENTORY_BONDED' ELSE 'INVENTORY_NON_BONDED' END), 0);
    IF v_stock <> v_gl THEN
      RAISE EXCEPTION 'INV_OPENING_GAP: % OPENING_800 value % vs imported GL opening % agorot (gap %)', v_pool, v_stock, v_gl, v_stock - v_gl
        USING ERRCODE = '23514';
    END IF;
  END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_close_fiscal_year(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    PERFORM ledger._r4a_before_close_fiscal_year(p_tenant_id, p_fiscal_year_id);
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_seal_migration(p_tenant_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    PERFORM ledger._r4a_before_seal_migration(p_tenant_id);
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    PERFORM ledger._r4a_before_disable_pack(p_tenant_id, p_pack_code);
  END IF;
END;
$$;

-- ---------------------------------------------------------------------------
-- K. Ownership + EXECUTE
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._r4a_rpc_lock(uuid,uuid,date[],uuid[],text[],uuid[],uuid[])', 'ledger._r4a_pool_state_asof(uuid,uuid,text,date)',
    'ledger._r4a_gl_balance(uuid,uuid,date)', 'ledger.tg_r4a_server_only()',
    'ledger.change_inventory_gl_mode_fy_start(uuid,uuid,jsonb,uuid)',
    'ledger.tg_r4a_stock_count_guard()', 'ledger.tg_r4a_stock_count_child_guard()', 'ledger.tg_r4a_stock_count_recon_guard()',
    'ledger.lock_stock_count_for_review(uuid,uuid)', 'ledger.post_stock_count(uuid,uuid,uuid)',
    'ledger.post_inventory_nrv_writedown(uuid,uuid,text,date,bigint,text,uuid,uuid)',
    'ledger.post_periodic_closing_inventory(uuid,uuid,bigint,uuid)',
    'ledger.tg_r4a_assembly_guard()', 'ledger.complete_warehouse_assembly(uuid,uuid,bigint,uuid)',
    'ledger.inventory_valuation_asof(uuid,date)', 'ledger.m100_inventory_rows(uuid,uuid)', 'ledger._r4a_snapshot_year(uuid,uuid)',
    'ledger._r4a_before_close_fiscal_year(uuid,uuid)', 'ledger._r4a_before_disable_pack(uuid,text)',
    'ledger._r4a_before_seal_migration(uuid)',
    'ledger.r4_before_close_fiscal_year(uuid,uuid)', 'ledger.r4_before_seal_migration(uuid)', 'ledger.r4_before_disable_pack(uuid,text)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
  END LOOP;
  FOREACH f IN ARRAY ARRAY['ledger.change_inventory_gl_mode_fy_start(uuid,uuid,jsonb,uuid)',
    'ledger.lock_stock_count_for_review(uuid,uuid)', 'ledger.post_stock_count(uuid,uuid,uuid)',
    'ledger.post_inventory_nrv_writedown(uuid,uuid,text,date,bigint,text,uuid,uuid)',
    'ledger.post_periodic_closing_inventory(uuid,uuid,bigint,uuid)', 'ledger.complete_warehouse_assembly(uuid,uuid,bigint,uuid)'] LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_tier3_post', f);
  END LOOP;
  FOREACH f IN ARRAY ARRAY['ledger.inventory_valuation_asof(uuid,date)', 'ledger.m100_inventory_rows(uuid,uuid)'] LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor', f);
  END LOOP;
END $$;
