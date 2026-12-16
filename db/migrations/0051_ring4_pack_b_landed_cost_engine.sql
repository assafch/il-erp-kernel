-- ============================================================================
-- 0051  Ring 4 Pack B — landed-cost engine (recursive, largest remainder, to the agora)
-- ----------------------------------------------------------------------------
-- Pack B never writes Pack A's cost-layer / pool tables. It computes the per-layer
-- (FIFO) or per item+pool (MOVING_AVERAGE) value deltas, posts the GL side itself
-- (post_entry_from_pack, entry_mode LANDED_COST_ALLOCATION / BONDED_RELEASE) and hands the
-- stock side to ONE hook:
--
--   ledger.r4_apply_stock_cost_adjustment(p_tenant_id UUID, p_adjustments JSONB) RETURNS JSONB
--
-- p_adjustments (exact shape):
--   { "batch_ref":      text 1..64    -- idempotency key = the GL external_ref of the batch
--     "import_case_id": uuid,
--     "je_id":          uuid|null     -- the Pack B JE that already carries the GL side
--     "effective_date": "YYYY-MM-DD",
--     "actor_user_id":  uuid,
--     "adjustments": [
--       { "kind": "LANDED_COST",                         -- -> inventory_layer_cost_adjustments
--         "stage": "ESTIMATED"|"FINAL_TRUEUP"|"SUPPLEMENTARY",  --    source_kind 'LANDED_TRUEUP'
--         "cost_layer_id": uuid|null,                    -- FIFO target (exactly one of these two)
--         "avg_item_id": uuid|null, "valuation_pool": "NON_BONDED"|"BONDED",   -- MOVING_AVERAGE target
--         "delta_value_agorot": bigint <> 0,             -- signed; never drives a layer below 0
--         "import_cost_allocation_id": uuid },           -- the root allocation row
--       { "kind": "BONDED_RELEASE",                      -- -> BONDED_RELEASE_OUT/IN movements + layer
--         "bonded_release_id": uuid, "bonded_release_line_id": uuid,
--         "source_cost_layer_id": uuid|null, "item_id": uuid, "lot_id": uuid|null,
--         "from_warehouse_id": uuid, "to_warehouse_id": uuid,
--         "qty_scaled4": bigint > 0,
--         "transferred_value_agorot": bigint >= 0,       -- leaves INVENTORY_BONDED
--         "capitalized_agorot": bigint >= 0 } ] }        -- duty + purchase tax + other, added on top
-- Returns { "accepted": n, "replay": bool }.
--
-- Pack B ships a STUB (created only when no implementation exists yet) that validates the shape
-- and appends to the Pack B-owned table r4b_stock_cost_adjustment_staging. Pack A replaces the
-- stub (CREATE OR REPLACE, same signature + RETURNS JSONB) with the real layer/movement writer.
-- Contract: the caller holds ranks 1-5, 17, 18 (item/pool advisory), 19, 20-22 and the rank-30
-- stock-balance rows of every BONDED_RELEASE key before calling; the hook may take ranks >= 30.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------------------
-- A. Pack B staging table (append-only; FORCE RLS; pack-gated WITH CHECK).
--    Not catalogued in _r4_pack_tables: that registry is the frozen 91-table Ring 4 base.
-- ---------------------------------------------------------------------------
CREATE TABLE ledger.r4b_stock_cost_adjustment_staging (
  id                        UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  batch_ref                 VARCHAR(64) NOT NULL,
  seq                       INTEGER NOT NULL CHECK (seq > 0),
  import_case_id            UUID NOT NULL,
  je_id                     UUID,
  kind                      TEXT NOT NULL CHECK (kind IN ('LANDED_COST','BONDED_RELEASE')),
  stage                     TEXT CHECK (stage IS NULL OR stage IN ('ESTIMATED','FINAL_TRUEUP','SUPPLEMENTARY')),
  cost_layer_id             UUID,
  avg_item_id               UUID,
  valuation_pool            TEXT CHECK (valuation_pool IS NULL OR valuation_pool IN ('NON_BONDED','BONDED')),
  import_cost_allocation_id UUID,
  bonded_release_id         UUID,
  bonded_release_line_id    UUID,
  qty_scaled4               BIGINT,
  delta_value_agorot        BIGINT NOT NULL,
  payload                   JSONB NOT NULL,
  effective_date            DATE NOT NULL,
  created_by                UUID NOT NULL,
  created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, batch_ref, seq),
  FOREIGN KEY (tenant_id, import_case_id)            REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, je_id)                     REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cost_layer_id)             REFERENCES ledger.inventory_cost_layers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, avg_item_id)               REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, import_cost_allocation_id) REFERENCES ledger.import_cost_allocations(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, bonded_release_id)         REFERENCES ledger.bonded_warehouse_releases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, bonded_release_line_id)    REFERENCES ledger.bonded_warehouse_release_lines(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)                REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (kind <> 'LANDED_COST' OR (stage IS NOT NULL AND import_cost_allocation_id IS NOT NULL AND delta_value_agorot <> 0
                                   AND num_nonnulls(cost_layer_id, avg_item_id) = 1
                                   AND (avg_item_id IS NULL) = (valuation_pool IS NULL OR cost_layer_id IS NOT NULL))),
  CHECK (kind <> 'BONDED_RELEASE' OR (bonded_release_id IS NOT NULL AND bonded_release_line_id IS NOT NULL
                                      AND qty_scaled4 > 0 AND delta_value_agorot >= 0))
);
CREATE INDEX idx_r4b_staging_layer ON ledger.r4b_stock_cost_adjustment_staging (tenant_id, cost_layer_id) WHERE cost_layer_id IS NOT NULL;

ALTER TABLE ledger.r4b_stock_cost_adjustment_staging ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.r4b_stock_cost_adjustment_staging FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.r4b_stock_cost_adjustment_staging FOR ALL
  USING (tenant_id = ledger.current_tenant_id())
  WITH CHECK (tenant_id = ledger.current_tenant_id() AND ledger.pack_enabled(tenant_id, 'PACK_IMPORT_LANDED_COST'));
CREATE TRIGGER trg_r4b_stock_cost_adjustment_staging_no_truncate BEFORE TRUNCATE ON ledger.r4b_stock_cost_adjustment_staging
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.r4b_stock_cost_adjustment_staging ENABLE ALWAYS TRIGGER trg_r4b_stock_cost_adjustment_staging_no_truncate;

CREATE FUNCTION ledger.tg_r4b_staging_append_only()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  RAISE EXCEPTION 'R4B_STAGING_APPEND_ONLY: r4b_stock_cost_adjustment_staging rows are permanent (% refused)', TG_OP
    USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER trg_r4b_staging_append_only BEFORE UPDATE OR DELETE ON ledger.r4b_stock_cost_adjustment_staging
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4b_staging_append_only();
ALTER TABLE ledger.r4b_stock_cost_adjustment_staging ENABLE ALWAYS TRIGGER trg_r4b_staging_append_only;

RESET ROLE;
REVOKE ALL ON ledger.r4b_stock_cost_adjustment_staging FROM PUBLIC;
GRANT SELECT, INSERT ON ledger.r4b_stock_cost_adjustment_staging TO il_erp_guard;
GRANT SELECT ON ledger.r4b_stock_cost_adjustment_staging TO il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier3_post;
SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------------------
-- B. The hook stub — created only when no implementation exists (merge-safe vs Pack A).
-- ---------------------------------------------------------------------------
DO $do$
BEGIN
  IF to_regprocedure('ledger.r4_apply_stock_cost_adjustment(uuid,jsonb)') IS NULL THEN
    EXECUTE $f$
CREATE FUNCTION ledger.r4_apply_stock_cost_adjustment(p_tenant_id UUID, p_adjustments JSONB)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $body$
DECLARE
  v_ref   TEXT := p_adjustments->>'batch_ref';
  v_case  UUID := (p_adjustments->>'import_case_id')::uuid;
  v_je    UUID := (p_adjustments->>'je_id')::uuid;
  v_date  DATE := (p_adjustments->>'effective_date')::date;
  v_actor UUID := (p_adjustments->>'actor_user_id')::uuid;
  v_n     INTEGER := 0;
  v_old   INTEGER;
  e       JSONB;
BEGIN
  -- STUB (Pack B 0051): records the stock side for Pack A; Pack A replaces this body.
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  IF jsonb_typeof(p_adjustments) IS DISTINCT FROM 'object' OR v_ref IS NULL OR length(v_ref) NOT BETWEEN 1 AND 64
     OR v_case IS NULL OR v_date IS NULL OR v_actor IS NULL
     OR jsonb_typeof(p_adjustments->'adjustments') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'R4_STOCK_ADJ_SHAPE: batch_ref, import_case_id, effective_date, actor_user_id and an adjustments array are required'
      USING ERRCODE = '22023';
  END IF;
  SELECT count(*) INTO v_old FROM ledger.r4b_stock_cost_adjustment_staging WHERE tenant_id = p_tenant_id AND batch_ref = v_ref;
  IF v_old > 0 THEN
    RETURN jsonb_build_object('accepted', v_old, 'replay', true);
  END IF;
  FOR e IN SELECT x FROM jsonb_array_elements(p_adjustments->'adjustments') x LOOP
    v_n := v_n + 1;
    IF e->>'kind' = 'LANDED_COST' THEN
      INSERT INTO ledger.r4b_stock_cost_adjustment_staging (tenant_id, batch_ref, seq, import_case_id, je_id, kind, stage,
        cost_layer_id, avg_item_id, valuation_pool, import_cost_allocation_id, delta_value_agorot, payload, effective_date, created_by)
      VALUES (p_tenant_id, v_ref, v_n, v_case, v_je, 'LANDED_COST', e->>'stage',
        (e->>'cost_layer_id')::uuid, (e->>'avg_item_id')::uuid, e->>'valuation_pool',
        (e->>'import_cost_allocation_id')::uuid, (e->>'delta_value_agorot')::bigint, e, v_date, v_actor);
    ELSIF e->>'kind' = 'BONDED_RELEASE' THEN
      INSERT INTO ledger.r4b_stock_cost_adjustment_staging (tenant_id, batch_ref, seq, import_case_id, je_id, kind,
        cost_layer_id, bonded_release_id, bonded_release_line_id, qty_scaled4, delta_value_agorot, payload, effective_date, created_by)
      VALUES (p_tenant_id, v_ref, v_n, v_case, v_je, 'BONDED_RELEASE',
        (e->>'source_cost_layer_id')::uuid, (e->>'bonded_release_id')::uuid, (e->>'bonded_release_line_id')::uuid,
        (e->>'qty_scaled4')::bigint, (e->>'capitalized_agorot')::bigint, e, v_date, v_actor);
    ELSE
      RAISE EXCEPTION 'R4_STOCK_ADJ_KIND: unknown adjustment kind %', COALESCE(e->>'kind', 'NULL') USING ERRCODE = '22023';
    END IF;
  END LOOP;
  RETURN jsonb_build_object('accepted', v_n, 'replay', false);
END;
$body$;
$f$;
    EXECUTE 'COMMENT ON FUNCTION ledger.r4_apply_stock_cost_adjustment(uuid,jsonb) IS '
      || quote_literal('STUB by Pack B 0051: appends to r4b_stock_cost_adjustment_staging. Pack A replaces it (same signature, RETURNS jsonb). Shape: see 0051 header.');
  END IF;
END
$do$;

-- ---------------------------------------------------------------------------
-- C. Largest remainder: split a signed amount over positive weights, exact to the agora.
--    base_i = trunc(A*w_i/W) (toward zero); the |A - sum(base)| leftover agorot go one each,
--    with A's sign, to the largest |A*w_i mod W|, ties by position.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4b_lr_split(p_amount BIGINT, p_weights NUMERIC[])
RETURNS BIGINT[] LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  n     INTEGER := COALESCE(array_length(p_weights, 1), 0);
  w_tot NUMERIC := 0;
  res   BIGINT[] := ARRAY[]::bigint[];
  rem   NUMERIC[] := ARRAY[]::numeric[];
  ex    NUMERIC;
  b     BIGINT;
  left_ BIGINT;
  i     INTEGER;
BEGIN
  IF n = 0 THEN
    IF COALESCE(p_amount, 0) <> 0 THEN
      RAISE EXCEPTION 'IMPORT_ALLOC_TARGET_MISSING: % agorot have no allocation target', p_amount USING ERRCODE = '23514';
    END IF;
    RETURN res;
  END IF;
  FOR i IN 1..n LOOP
    IF p_weights[i] IS NULL OR p_weights[i] <= 0 THEN
      RAISE EXCEPTION 'IMPORT_ALLOC_WEIGHT_INVALID: weight #% is %', i, p_weights[i] USING ERRCODE = '23514';
    END IF;
    w_tot := w_tot + p_weights[i];
  END LOOP;
  FOR i IN 1..n LOOP
    ex := p_amount::numeric * p_weights[i];
    b  := trunc(ex / w_tot)::bigint;
    res := res || b;
    rem := rem || abs(ex - b::numeric * w_tot);
  END LOOP;
  left_ := p_amount - (SELECT sum(x) FROM unnest(res) x)::bigint;
  FOR i IN SELECT s.i FROM unnest(rem) WITH ORDINALITY AS s(r, i) ORDER BY s.r DESC, s.i LIMIT abs(left_) LOOP
    res[i] := res[i] + sign(left_)::bigint;
  END LOOP;
  RETURN res;
END;
$$;

-- ---------------------------------------------------------------------------
-- D. Remaining value of a FIFO layer as Pack B sees it: original + every landed/PPV/NRV
--    adjustment (Pack A's table, plus this stub's staging rows) - every consumption.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4b_layer_value(p_tenant_id UUID, p_layer_id UUID)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT l.original_value_agorot
       + COALESCE((SELECT sum(a.delta_value_agorot) FROM ledger.inventory_layer_cost_adjustments a
                    WHERE a.tenant_id = l.tenant_id AND a.cost_layer_id = l.id), 0)
       + COALESCE((SELECT sum(s.delta_value_agorot) FROM ledger.r4b_stock_cost_adjustment_staging s
                    WHERE s.tenant_id = l.tenant_id AND s.cost_layer_id = l.id AND s.kind = 'LANDED_COST'), 0)
       - COALESCE((SELECT sum(c.cost_agorot) FROM ledger.inventory_cost_consumptions c
                    WHERE c.tenant_id = l.tenant_id AND c.cost_layer_id = l.id), 0)
    FROM ledger.inventory_cost_layers l
   WHERE l.tenant_id = p_tenant_id AND l.id = p_layer_id;
$$;

-- ---------------------------------------------------------------------------
-- E. Recursive walk of the consumption graph from one layer (R4-ADJ-08 (3)).
--    The layer's original qty splits into: what still remains on it, and each consumption.
--    Fate by outbound movement kind:
--      remaining                                        -> INVENTORY (this layer, its pool)
--      SALES_DELIVERY_200 / SALES_DIRECT_305_320 / KIT_COMPONENT_OUT -> COGS
--      STOCK_COUNT_ADJ_840 / GENERAL_OUT_820            -> SHRINKAGE (INVENTORY_SHRINKAGE_ADJ)
--      PURCHASE_RETURN_610 / PURCHASE_CREDIT_710        -> PPV (PURCHASE_PRICE_VARIANCE)
--      BONDED_RELEASE_OUT / TRANSFER_OUT_830            -> child layers (parent_outbound_movement_id)
--      ASSEMBLY_OUT_910                                 -> the assembly's ASSEMBLY_IN_900 layers
--    Every split is largest-remainder, so the returned amounts sum to p_amount exactly.
--    Fails closed: quantities that do not add up, a broken edge, an unknown kind, depth > 16.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4b_split_layer(p_tenant_id UUID, p_layer_id UUID, p_amount BIGINT, p_depth INTEGER DEFAULT 0)
RETURNS TABLE (fate TEXT, layer_id UUID, pool TEXT, amount BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  l       RECORD;
  v_kind  TEXT[]    := ARRAY[]::text[];
  v_qty   NUMERIC[] := ARRAY[]::numeric[];
  v_mov   UUID[]    := ARRAY[]::uuid[];
  v_asm   UUID[]    := ARRAY[]::uuid[];
  v_parts BIGINT[];
  v_kids  UUID[];
  v_kqty  NUMERIC[];
  v_kpart BIGINT[];
  c       RECORD;
  i       INTEGER;
  j       INTEGER;
  a       BIGINT;
BEGIN
  IF p_amount = 0 THEN RETURN; END IF;
  IF p_depth > 16 THEN
    RAISE EXCEPTION 'IMPORT_TRUEUP_GRAPH_TOO_DEEP: consumption graph deeper than 16 from layer %', p_layer_id USING ERRCODE = '23514';
  END IF;
  SELECT * INTO l FROM ledger.inventory_cost_layers WHERE tenant_id = p_tenant_id AND id = p_layer_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_TRUEUP_GRAPH_BROKEN: layer % not found', p_layer_id USING ERRCODE = '23514';
  END IF;
  IF l.remaining_qty_scaled4 > 0 THEN
    v_kind := v_kind || 'REMAIN'::text; v_qty := v_qty || l.remaining_qty_scaled4::numeric;
    v_mov := v_mov || NULL::uuid; v_asm := v_asm || NULL::uuid;
  END IF;
  FOR c IN SELECT cc.consumed_qty_scaled4 AS q, m.id AS mid, m.movement_kind AS mk, m.assembly_order_id AS aid
             FROM ledger.inventory_cost_consumptions cc
             JOIN ledger.inventory_movements m ON m.tenant_id = cc.tenant_id AND m.id = cc.outbound_movement_id
            WHERE cc.tenant_id = p_tenant_id AND cc.cost_layer_id = p_layer_id
            ORDER BY m.movement_seq, cc.id
  LOOP
    v_kind := v_kind || c.mk; v_qty := v_qty || c.q::numeric; v_mov := v_mov || c.mid; v_asm := v_asm || c.aid;
  END LOOP;
  IF COALESCE((SELECT sum(x) FROM unnest(v_qty) x), 0) <> l.original_qty_scaled4 THEN
    RAISE EXCEPTION 'IMPORT_TRUEUP_QTY_GRAPH_MISMATCH: layer % remaining+consumed % <> original %',
      p_layer_id, COALESCE((SELECT sum(x) FROM unnest(v_qty) x), 0), l.original_qty_scaled4 USING ERRCODE = '23514';
  END IF;
  v_parts := ledger._r4b_lr_split(p_amount, v_qty);
  FOR i IN 1..array_length(v_kind, 1) LOOP
    a := v_parts[i];
    CONTINUE WHEN a = 0;
    IF v_kind[i] = 'REMAIN' THEN
      fate := 'INVENTORY'; layer_id := l.id; pool := l.valuation_pool; amount := a; RETURN NEXT;
    ELSIF v_kind[i] IN ('SALES_DELIVERY_200','SALES_DIRECT_305_320','KIT_COMPONENT_OUT') THEN
      fate := 'COGS'; layer_id := NULL; pool := NULL; amount := a; RETURN NEXT;
    ELSIF v_kind[i] IN ('STOCK_COUNT_ADJ_840','GENERAL_OUT_820') THEN
      fate := 'SHRINKAGE'; layer_id := NULL; pool := NULL; amount := a; RETURN NEXT;
    ELSIF v_kind[i] IN ('PURCHASE_RETURN_610','PURCHASE_CREDIT_710') THEN
      fate := 'PPV'; layer_id := NULL; pool := NULL; amount := a; RETURN NEXT;
    ELSIF v_kind[i] IN ('BONDED_RELEASE_OUT','TRANSFER_OUT_830','ASSEMBLY_OUT_910') THEN
      IF v_kind[i] = 'ASSEMBLY_OUT_910' THEN
        SELECT array_agg(k.id ORDER BY k.id), array_agg(k.original_qty_scaled4::numeric ORDER BY k.id) INTO v_kids, v_kqty
          FROM ledger.inventory_cost_layers k
          JOIN ledger.inventory_movements sm ON sm.tenant_id = k.tenant_id AND sm.id = k.source_movement_id
         WHERE k.tenant_id = p_tenant_id AND k.assembly_order_id = v_asm[i] AND sm.movement_kind = 'ASSEMBLY_IN_900';
      ELSE
        SELECT array_agg(k.id ORDER BY k.id), array_agg(k.original_qty_scaled4::numeric ORDER BY k.id) INTO v_kids, v_kqty
          FROM ledger.inventory_cost_layers k
         WHERE k.tenant_id = p_tenant_id AND k.parent_outbound_movement_id = v_mov[i];
      END IF;
      IF v_kids IS NULL THEN
        RAISE EXCEPTION 'IMPORT_TRUEUP_GRAPH_BROKEN: % movement % of layer % has no child layer', v_kind[i], v_mov[i], p_layer_id
          USING ERRCODE = '23514';
      END IF;
      v_kpart := ledger._r4b_lr_split(a, v_kqty);
      FOR j IN 1..array_length(v_kids, 1) LOOP
        RETURN QUERY SELECT * FROM ledger._r4b_split_layer(p_tenant_id, v_kids[j], v_kpart[j], p_depth + 1);
      END LOOP;
    ELSE
      RAISE EXCEPTION 'IMPORT_TRUEUP_MOVEMENT_KIND_UNSUPPORTED: % consumed layer %', v_kind[i], p_layer_id USING ERRCODE = '23514';
    END IF;
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------------------
-- F. Allocation weights of one cost line over the case's root targets.
--    FIFO roots   : layers of the case that are not children (no parent movement, no assembly).
--    MOVING_AVERAGE roots: (item, pool) of the case's receipt movements (600 / 700).
--    Returns one row per target with weight > 0 and its signed share (largest remainder).
--    Fails closed on a missing weight / volume / FOB value (R4-ADJ-08).
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4b_case_targets(p_tenant_id UUID, p_case_id UUID)
RETURNS TABLE (t_layer UUID, t_item UUID, t_pool TEXT, t_qty NUMERIC, t_value NUMERIC, t_wgt NUMERIC, t_vol NUMERIC)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  WITH fifo AS (
    SELECT COALESCE((SELECT p.inventory_costing_method = 'FIFO' FROM ledger.tenant_enabled_packs p
                      WHERE p.tenant_id = p_tenant_id AND p.pack_code = 'PACK_INVENTORY_COMMERCE' AND p.disabled_at IS NULL), false) AS on_
  )
  SELECT l.id, l.item_id, l.valuation_pool, l.original_qty_scaled4::numeric, l.original_value_agorot::numeric,
         i.unit_weight_grams::numeric, i.unit_volume_cm3::numeric
    FROM ledger.inventory_cost_layers l
    JOIN ledger.items i ON i.tenant_id = l.tenant_id AND i.id = l.item_id
   WHERE (SELECT on_ FROM fifo)
     AND l.tenant_id = p_tenant_id AND l.import_case_id = p_case_id
     AND l.parent_outbound_movement_id IS NULL AND l.assembly_order_id IS NULL
  UNION ALL
  SELECT NULL::uuid, m.item_id, m.valuation_pool, sum(m.qty_delta_scaled4)::numeric, sum(m.total_cost_agorot)::numeric,
         max(i.unit_weight_grams)::numeric, max(i.unit_volume_cm3)::numeric
    FROM ledger.inventory_movements m
    JOIN ledger.items i ON i.tenant_id = m.tenant_id AND i.id = m.item_id
   WHERE NOT (SELECT on_ FROM fifo)
     AND m.tenant_id = p_tenant_id AND m.import_case_id = p_case_id
     AND m.movement_kind IN ('PURCHASE_RECEIPT_600','PURCHASE_DIRECT_700') AND m.qty_delta_scaled4 > 0
   GROUP BY m.item_id, m.valuation_pool;
$$;

CREATE FUNCTION ledger._r4b_allocate_cost_line(p_tenant_id UUID, p_case_id UUID, p_cost_line_id UUID, p_amount BIGINT, p_method TEXT)
RETURNS TABLE (cost_layer_id UUID, avg_item_id UUID, avg_pool TEXT, weight NUMERIC, share BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_line   ledger.import_case_cost_lines%ROWTYPE;
  v_bad    TEXT;
  v_items  UUID[];
  v_iw     NUMERIC[];
  v_ipart  BIGINT[];
  v_tl     UUID[];
  v_ti     UUID[];
  v_tp     TEXT[];
  v_tw     NUMERIC[];
  v_lpart  BIGINT[];
  i        INTEGER;
  j        INTEGER;
BEGIN
  SELECT * INTO v_line FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND id = p_cost_line_id;
  IF NOT EXISTS (SELECT 1 FROM ledger._r4b_case_targets(p_tenant_id, p_case_id)) THEN
    RAISE EXCEPTION 'IMPORT_CASE_NO_STOCK_LAYERS: import case % has no received stock to carry landed cost', p_case_id USING ERRCODE = '23514';
  END IF;

  IF p_method = 'BY_TARIFF_DUTY' THEN
    -- two levels: items by their declared duty (or purchase tax), then that item's targets by quantity
    SELECT array_agg(d.item_id ORDER BY d.item_id), array_agg(d.w ORDER BY d.item_id) INTO v_items, v_iw
      FROM (SELECT cl.item_id,
                   sum(CASE WHEN v_line.cost_category = 'PURCHASE_TAX' THEN cl.purchase_tax_agorot
                            WHEN v_line.cost_category = 'CUSTOMS_DUTY' THEN cl.duty_agorot
                            ELSE cl.duty_agorot + cl.purchase_tax_agorot END)::numeric AS w
              FROM ledger.customs_declaration_lines cl
              JOIN ledger.customs_declarations d ON d.tenant_id = cl.tenant_id AND d.id = cl.customs_declaration_id
             WHERE cl.tenant_id = p_tenant_id AND d.import_case_id = p_case_id AND d.status = 'POSTED'
               AND (v_line.customs_declaration_id IS NULL OR d.id = v_line.customs_declaration_id)
             GROUP BY cl.item_id) d
     WHERE d.w > 0;
    IF v_items IS NULL THEN
      RAISE EXCEPTION 'IMPORT_ALLOC_TARIFF_BASIS_MISSING: cost line % has no declared duty to weight by', p_cost_line_id USING ERRCODE = '23514';
    END IF;
    v_ipart := ledger._r4b_lr_split(p_amount, v_iw);
    FOR i IN 1..array_length(v_items, 1) LOOP
      SELECT array_agg(t.t_layer ORDER BY t.t_layer, t.t_pool), array_agg(t.t_pool ORDER BY t.t_layer, t.t_pool),
             array_agg(t.t_qty ORDER BY t.t_layer, t.t_pool)
        INTO v_tl, v_tp, v_tw
        FROM ledger._r4b_case_targets(p_tenant_id, p_case_id) t WHERE t.t_item = v_items[i];
      IF v_tw IS NULL THEN
        RAISE EXCEPTION 'IMPORT_ALLOC_TARGET_MISSING: declared item % has no received stock in case %', v_items[i], p_case_id USING ERRCODE = '23514';
      END IF;
      v_lpart := ledger._r4b_lr_split(v_ipart[i], v_tw);
      FOR j IN 1..array_length(v_tw, 1) LOOP
        cost_layer_id := v_tl[j];
        avg_item_id := CASE WHEN v_tl[j] IS NULL THEN v_items[i] END;
        avg_pool := CASE WHEN v_tl[j] IS NULL THEN v_tp[j] END;
        weight := v_iw[i] * v_tw[j];
        share := v_lpart[j];
        RETURN NEXT;
      END LOOP;
    END LOOP;
    RETURN;
  END IF;

  IF p_method = 'BY_WEIGHT' THEN
    SELECT string_agg(DISTINCT t.t_item::text, ',') INTO v_bad FROM ledger._r4b_case_targets(p_tenant_id, p_case_id) t
     WHERE t.t_wgt IS NULL OR t.t_wgt <= 0;
    IF v_bad IS NOT NULL THEN
      RAISE EXCEPTION 'IMPORT_ALLOC_WEIGHT_MISSING: BY_WEIGHT needs unit_weight_grams > 0 for item(s) %', v_bad USING ERRCODE = '23514';
    END IF;
  ELSIF p_method = 'BY_VOLUME' THEN
    SELECT string_agg(DISTINCT t.t_item::text, ',') INTO v_bad FROM ledger._r4b_case_targets(p_tenant_id, p_case_id) t
     WHERE t.t_vol IS NULL OR t.t_vol <= 0;
    IF v_bad IS NOT NULL THEN
      RAISE EXCEPTION 'IMPORT_ALLOC_VOLUME_MISSING: BY_VOLUME needs unit_volume_cm3 > 0 for item(s) %', v_bad USING ERRCODE = '23514';
    END IF;
  ELSIF p_method = 'BY_FOB_VALUE' THEN
    SELECT string_agg(DISTINCT t.t_item::text, ',') INTO v_bad FROM ledger._r4b_case_targets(p_tenant_id, p_case_id) t
     WHERE t.t_value IS NULL OR t.t_value <= 0;
    IF v_bad IS NOT NULL THEN
      RAISE EXCEPTION 'IMPORT_ALLOC_FOB_MISSING: BY_FOB_VALUE needs a positive received value for item(s) %', v_bad USING ERRCODE = '23514';
    END IF;
  ELSIF p_method IS DISTINCT FROM 'BY_QUANTITY' THEN
    RAISE EXCEPTION 'IMPORT_ALLOC_METHOD_UNKNOWN: %', p_method USING ERRCODE = '22023';
  END IF;

  SELECT array_agg(t.t_layer ORDER BY t.t_layer, t.t_item, t.t_pool), array_agg(t.t_item ORDER BY t.t_layer, t.t_item, t.t_pool),
         array_agg(t.t_pool ORDER BY t.t_layer, t.t_item, t.t_pool),
         array_agg(CASE p_method WHEN 'BY_QUANTITY' THEN t.t_qty WHEN 'BY_WEIGHT' THEN t.t_qty * t.t_wgt
                                 WHEN 'BY_VOLUME' THEN t.t_qty * t.t_vol ELSE t.t_value END ORDER BY t.t_layer, t.t_item, t.t_pool)
    INTO v_tl, v_ti, v_tp, v_tw
    FROM ledger._r4b_case_targets(p_tenant_id, p_case_id) t;
  v_lpart := ledger._r4b_lr_split(p_amount, v_tw);
  FOR j IN 1..array_length(v_tw, 1) LOOP
    cost_layer_id := v_tl[j];
    avg_item_id := CASE WHEN v_tl[j] IS NULL THEN v_ti[j] END;
    avg_pool := CASE WHEN v_tl[j] IS NULL THEN v_tp[j] END;
    weight := v_tw[j];
    share := v_lpart[j];
    RETURN NEXT;
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------------------
-- G. _r4b_emit_landed_cost_adjustments(): THE landed-cost writer.
--    p_stage : 'ESTIMATED' | 'FINAL_TRUEUP' | 'SUPPLEMENTARY'
--    p_lines : [{"cost_line_id": uuid, "amount": signed agorot}]  (FINAL_TRUEUP passes each
--              actual line at +amount and each estimate at -amount; net = actual - estimated)
--    For every (line, root target): largest-remainder share -> recursive fates -> floor
--    (a remaining layer never goes below 0; the excess goes to COGS) -> import_cost_allocations
--    row; then ONE LANDED_COST_ALLOCATION JE (INVENTORY_* / COGS / SHRINKAGE / PPV against
--    LANDED_COST_ACCRUAL) and ONE r4_apply_stock_cost_adjustment() call.
--    Lines are processed positive-first so an estimate reversal floors against the new value.
--    Caller holds all locks (ranks 1-5, 17, 18, 20, 32) and every account in _r4b_role_accounts().
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4b_role_accounts(p_tenant_id UUID)
RETURNS UUID[] LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(array_agg(a.id ORDER BY a.id), ARRAY[]::uuid[]) FROM ledger.gl_accounts a
   WHERE a.tenant_id = p_tenant_id AND a.is_active
     AND a.system_role IN ('INVENTORY_NON_BONDED','INVENTORY_BONDED','COGS_DEFAULT','INVENTORY_SHRINKAGE_ADJ',
                           'PURCHASE_PRICE_VARIANCE','LANDED_COST_ACCRUAL','CUSTOMS_AUTHORITY_PAYABLE',
                           'VAT_INPUT_IMPORT_OTHER','VAT_INPUT_IMPORT_EQUIPMENT');
$$;

CREATE FUNCTION ledger._r4b_emit_landed_cost_adjustments(p_tenant_id UUID, p_import_case_id UUID, p_stage TEXT,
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
  v_run    JSONB := '{}'::jsonb;    -- layer_id -> running remaining value (floor state)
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
        -- MOVING_AVERAGE: remaining share by current on-hand (capped at received), the rest is sold
        DECLARE
          v_onhand NUMERIC; v_recv NUMERIC; v_p BIGINT[];
        BEGIN
          SELECT COALESCE(sum(b.on_hand_qty_scaled4), 0) INTO v_onhand FROM ledger.inventory_stock_balances b
           WHERE b.tenant_id = p_tenant_id AND b.item_id = tg.avg_item_id AND b.valuation_pool = tg.avg_pool;
          SELECT sum(m.qty_delta_scaled4) INTO v_recv FROM ledger.inventory_movements m
           WHERE m.tenant_id = p_tenant_id AND m.import_case_id = p_import_case_id AND m.item_id = tg.avg_item_id
             AND m.valuation_pool = tg.avg_pool AND m.movement_kind IN ('PURCHASE_RECEIPT_600','PURCHASE_DIRECT_700') AND m.qty_delta_scaled4 > 0;
          v_onhand := LEAST(GREATEST(v_onhand, 0), v_recv);
          IF v_onhand = 0 THEN v_p := ARRAY[0::bigint, tg.share];
          ELSIF v_onhand = v_recv THEN v_p := ARRAY[tg.share, 0::bigint];
          ELSE v_p := ledger._r4b_lr_split(tg.share, ARRAY[v_onhand, v_recv - v_onhand]); END IF;
          IF v_p[1] <> 0 THEN
            v_cap := v_p[1];
            v_role := CASE tg.avg_pool WHEN 'BONDED' THEN 'INVENTORY_BONDED' ELSE 'INVENTORY_NON_BONDED' END;
            v_acct := v_acct || jsonb_build_object(v_role, COALESCE((v_acct->>v_role)::bigint, 0) + v_p[1]);
            v_adj := v_adj || jsonb_build_array(jsonb_build_object('kind', 'LANDED_COST', 'stage', p_stage,
                       'avg_item_id', tg.avg_item_id, 'valuation_pool', tg.avg_pool, 'delta_value_agorot', v_p[1],
                       'import_cost_allocation_id', v_alloc));
          END IF;
          IF v_p[2] <> 0 THEN
            v_cogs := v_p[2];
            v_acct := v_acct || jsonb_build_object('COGS_DEFAULT', COALESCE((v_acct->>'COGS_DEFAULT')::bigint, 0) + v_p[2]);
          END IF;
        END;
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

RESET ROLE;
