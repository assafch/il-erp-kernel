-- =============================================================================
-- 0042  Ring 4 · Pack A — document hooks: reservations (PENDING_SHAAM), stock moves + COGS (FINALIZED),
--       release (CANCELLED_BEFORE_ISSUE), pre-finalize validation.
-- -----------------------------------------------------------------------------
-- Quantity ownership (R4-ADJ-03): a stock line moves
--     unlinked = GREATEST(0, ABS(base_qty) - SUM(moved qty of SAME-DIRECTION linked lines))
-- where same-direction links are FULFILLMENT / CONSOLIDATION / RESERVATION_FULFILLMENT / PROFORMA_CONVERT
-- between two stock lines of documents that move stock the same way (200<->305, 600<->700 ...), in
-- either link direction. The result is frozen into document_lines.inventory_moved_qty_scaled4 (write-once).
-- RETURN_AGAINST / CREDIT_AGAINST links name the movements a return reverses (exact cost and kit components).
-- 310, 340, 330/710 with is_financial_credit_only, 700 with import_case_id => no movement.
-- Locks: the wrapper (0040) already holds ranks 1-19; hooks re-take them NOWAIT (_r4a_hook_relock),
-- then balances (30) sorted, reservations (31), cost rows (32), journal (51+).
-- =============================================================================

-- the reservation key must include the item: one kit line reserves several components in one warehouse
DROP INDEX ledger.uq_inv_resv_active_line;
CREATE UNIQUE INDEX uq_inv_resv_active_line ON ledger.inventory_reservations (tenant_id, document_line_id, item_id, warehouse_id, lot_id)
  NULLS NOT DISTINCT WHERE status = 'ACTIVE';

-- ---------------------------------------------------------------------------
-- A. Classification
-- ---------------------------------------------------------------------------
-- +1 = a positive line moves stock IN, -1 = OUT, 0 = no stock effect (830 is handled apart)
CREATE FUNCTION ledger._r4a_doc_direction(p_doc_type TEXT)
RETURNS INT LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT CASE
    WHEN p_doc_type IN ('200','205','305','320','345','610','710','820') THEN -1
    WHEN p_doc_type IN ('210','330','600','700','800','810') THEN 1
    ELSE 0 END
$$;

CREATE FUNCTION ledger._r4a_movement_kind(p_doc_type TEXT, p_in BOOLEAN, p_kit BOOLEAN)
RETURNS TEXT LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT CASE
    WHEN p_kit THEN CASE WHEN p_in THEN 'KIT_COMPONENT_RETURN' ELSE 'KIT_COMPONENT_OUT' END
    WHEN p_doc_type IN ('200','205') THEN CASE WHEN p_in THEN 'SALES_RETURN_210' ELSE 'SALES_DELIVERY_200' END
    WHEN p_doc_type IN ('305','320','345') THEN CASE WHEN p_in THEN 'SALES_RETURN_210' ELSE 'SALES_DIRECT_305_320' END
    WHEN p_doc_type = '210' THEN CASE WHEN p_in THEN 'SALES_RETURN_210' ELSE 'SALES_DELIVERY_200' END
    WHEN p_doc_type = '330' THEN CASE WHEN p_in THEN 'SALES_CREDIT_330' ELSE 'SALES_DIRECT_305_320' END
    WHEN p_doc_type = '600' THEN CASE WHEN p_in THEN 'PURCHASE_RECEIPT_600' ELSE 'PURCHASE_RETURN_610' END
    WHEN p_doc_type = '610' THEN CASE WHEN p_in THEN 'PURCHASE_RECEIPT_600' ELSE 'PURCHASE_RETURN_610' END
    WHEN p_doc_type = '700' THEN CASE WHEN p_in THEN 'PURCHASE_DIRECT_700' ELSE 'PURCHASE_CREDIT_710' END
    WHEN p_doc_type = '710' THEN CASE WHEN p_in THEN 'PURCHASE_DIRECT_700' ELSE 'PURCHASE_CREDIT_710' END
    WHEN p_doc_type = '800' AND p_in THEN 'OPENING_800'
    WHEN p_doc_type = '810' AND p_in THEN 'GENERAL_IN_810'
    WHEN p_doc_type = '820' AND NOT p_in THEN 'GENERAL_OUT_820'
  END
$$;

-- journal entry mode + counter role per movement kind (PERPETUAL). NULL mode => no GL (opening, transfer, assembly).
CREATE FUNCTION ledger._r4a_kind_gl(p_kind TEXT, OUT entry_mode TEXT, OUT counter_role TEXT)
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT CASE
           WHEN p_kind IN ('SALES_DELIVERY_200','SALES_DIRECT_305_320','SALES_RETURN_210','SALES_CREDIT_330',
                           'KIT_COMPONENT_OUT','KIT_COMPONENT_RETURN') THEN 'INVENTORY_COGS'
           WHEN p_kind IN ('PURCHASE_RECEIPT_600','PURCHASE_RETURN_610','PURCHASE_DIRECT_700','PURCHASE_CREDIT_710') THEN 'INVENTORY_RECEIPT'
           WHEN p_kind IN ('GENERAL_IN_810','GENERAL_OUT_820','STOCK_COUNT_ADJ_840') THEN 'INVENTORY_ADJUSTMENT'
         END,
         CASE
           WHEN p_kind IN ('SALES_DELIVERY_200','SALES_DIRECT_305_320','SALES_RETURN_210','SALES_CREDIT_330',
                           'KIT_COMPONENT_OUT','KIT_COMPONENT_RETURN') THEN 'COGS_DEFAULT'
           WHEN p_kind IN ('PURCHASE_RECEIPT_600','PURCHASE_RETURN_610') THEN 'GRNI_CLEARING'
           WHEN p_kind IN ('PURCHASE_DIRECT_700','PURCHASE_CREDIT_710') THEN 'PURCHASE_LINE'
           WHEN p_kind = 'GENERAL_OUT_820' THEN 'INVENTORY_SCRAP_EXPENSE'
           WHEN p_kind IN ('GENERAL_IN_810','STOCK_COUNT_ADJ_840') THEN 'INVENTORY_SHRINKAGE_ADJ'
         END
$$;

-- role account with an optional fallback role
CREATE FUNCTION ledger._r4a_role(p_tenant_id UUID, p_role TEXT, p_fallback TEXT DEFAULT NULL)
RETURNS UUID LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v UUID;
BEGIN
  SELECT id INTO v FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = p_role AND is_active ORDER BY id LIMIT 1;
  IF v IS NULL AND p_fallback IS NOT NULL THEN
    SELECT id INTO v FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = p_fallback AND is_active ORDER BY id LIMIT 1;
  END IF;
  IF v IS NULL THEN
    RAISE EXCEPTION 'INV_GL_ROLE_UNMAPPED: tenant has no active % account', p_role USING ERRCODE = 'P0002';
  END IF;
  RETURN v;
END;
$$;

-- the account Ring 2 debits (700) / credits (710) for a purchase line, so Pack A reclasses the same account
CREATE FUNCTION ledger._r4a_purchase_line_account(p_tenant_id UUID, p_line_id UUID)
RETURNS UUID LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(dl.gl_account_override_id,
           ledger._resolve_gl_rule(p_tenant_id, d.doc_type, COALESCE(s.tax_classification, 'INTERNAL'), dl.item_family_code,
                                   'EXPENSE', d.posting_date))
    FROM ledger.document_lines dl
    JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id
    LEFT JOIN ledger.suppliers s ON s.tenant_id = d.tenant_id AND s.id = d.supplier_id
   WHERE dl.tenant_id = p_tenant_id AND dl.id = p_line_id
$$;

-- quantity already moved by same-direction linked lines (either link direction)
CREATE FUNCTION ledger._r4a_linked_moved(p_tenant_id UUID, p_line_id UUID, p_doc_type TEXT)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(sum(LEAST(o.inventory_moved_qty_scaled4, COALESCE(k.linked_qty_scaled4, o.inventory_moved_qty_scaled4))), 0)::bigint
    FROM ledger.document_line_links k
    JOIN ledger.document_lines o ON o.tenant_id = k.tenant_id
     AND o.id = CASE WHEN k.target_line_id = p_line_id THEN k.source_line_id ELSE k.target_line_id END
    JOIN ledger.documents od ON od.tenant_id = o.tenant_id AND od.id = o.document_id
   WHERE k.tenant_id = p_tenant_id
     AND (k.target_line_id = p_line_id OR k.source_line_id = p_line_id)
     AND k.link_kind IN ('FULFILLMENT','CONSOLIDATION','RESERVATION_FULFILLMENT','PROFORMA_CONVERT')
     AND od.status = 'FINALIZED' AND o.inventory_moved_qty_scaled4 IS NOT NULL
     AND ledger._r4a_doc_direction(od.doc_type) = ledger._r4a_doc_direction(p_doc_type)
     AND ledger._r4a_doc_direction(p_doc_type) <> 0
$$;

-- ---------------------------------------------------------------------------
-- B. Planner: every movement a document (or its PENDING_SHAAM reservation) needs
-- ---------------------------------------------------------------------------
CREATE TYPE ledger._r4a_move_plan AS (
  ord         INT,
  line_id     UUID,
  item_id     UUID,
  warehouse_id UUID,
  lot_id      UUID,
  qty         BIGINT,     -- signed
  kind        TEXT,
  in_value    BIGINT,     -- agorot for priced entries, NULL => engine decides
  reverses    UUID,
  pair_id     UUID,
  moved_qty   BIGINT      -- parent-line unlinked qty (frozen into the line), repeated on each row of the line
);

-- FEFO split of an exit over released, unexpired lots with stock
CREATE FUNCTION ledger._r4a_fefo(p_tenant_id UUID, p_item_id UUID, p_warehouse_id UUID, p_qty BIGINT, p_date DATE, p_doc_id UUID)
RETURNS TABLE (lot_id UUID, qty BIGINT) LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD; v_need BIGINT := p_qty; v_last UUID;
BEGIN
  -- available = on hand - reserved by OTHER documents (this document's own PENDING_SHAAM reservation counts as its stock)
  FOR r IN SELECT * FROM (
             SELECT b.lot_id AS lid, l.expiry_date AS exp, l.lot_no AS lno,
                    b.on_hand_qty_scaled4 - b.reserved_qty_scaled4
                    + COALESCE((SELECT sum(rv.reserved_qty_scaled4) FROM ledger.inventory_reservations rv
                                 WHERE rv.tenant_id = b.tenant_id AND rv.document_id = p_doc_id AND rv.status = 'ACTIVE'
                                   AND rv.item_id = b.item_id AND rv.warehouse_id = b.warehouse_id AND rv.lot_id = b.lot_id), 0) AS avail
               FROM ledger.inventory_stock_balances b
               JOIN ledger.inventory_lots l ON l.tenant_id = b.tenant_id AND l.id = b.lot_id
              WHERE b.tenant_id = p_tenant_id AND b.item_id = p_item_id AND b.warehouse_id = p_warehouse_id
                AND l.qc_status = 'RELEASED' AND (l.expiry_date IS NULL OR l.expiry_date >= p_date)) z
            WHERE z.avail > 0
            ORDER BY z.exp NULLS LAST, z.lno, z.lid LOOP
    EXIT WHEN v_need = 0;
    lot_id := r.lid; qty := LEAST(v_need, r.avail); v_need := v_need - qty; v_last := r.lid;
    RETURN NEXT;
  END LOOP;
  IF v_need > 0 THEN
    -- nothing (more) available: let the engine refuse (or queue a shortfall under an override) on the best lot
    lot_id := COALESCE(v_last, (SELECT l.id FROM ledger.inventory_lots l
                                 WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.qc_status = 'RELEASED'
                                   AND (l.expiry_date IS NULL OR l.expiry_date >= p_date)
                                 ORDER BY l.expiry_date NULLS LAST, l.lot_no, l.id LIMIT 1));
    IF lot_id IS NULL THEN
      RAISE EXCEPTION 'INV_LOT_REQUIRED: no released lot of item % can cover the exit', p_item_id USING ERRCODE = '23514';
    END IF;
    qty := v_need;
    RETURN NEXT;
  END IF;
END;
$$;

CREATE FUNCTION ledger._r4a_plan_document(p_tenant_id UUID, p_doc_id UUID, p_outs_only BOOLEAN DEFAULT false)
RETURNS SETOF ledger._r4a_move_plan LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  d       RECORD;
  l       RECORD;
  c       RECORD;
  m       RECORD;
  p       ledger._r4a_move_plan;
  v_dir   INT;
  v_def   UUID;
  v_wh    UUID;
  v_unl   BIGINT;
  v_in    BOOLEAN;
  v_cq    BIGINT;
  v_srcl  UUID;
  v_srcm  BIGINT;
  v_left  BIGINT;
  v_take  BIGINT;
  v_ord   INT := 0;
  f       RECORD;
  v_pair  UUID;
BEGIN
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  v_dir := ledger._r4a_doc_direction(d.doc_type);
  IF v_dir = 0 AND d.doc_type <> '830' THEN RETURN; END IF;
  SELECT id INTO v_def FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND is_default AND is_active ORDER BY id LIMIT 1;

  FOR l IN SELECT dl.*, i.item_kind, i.track_lots
             FROM ledger.document_lines dl JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
            WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id
              AND i.item_kind IN ('STOCK','VIRTUAL_KIT','PRE_ASSEMBLED_KIT')
            ORDER BY dl.line_no LOOP
    CONTINUE WHEN d.doc_type IN ('330','710') AND l.is_financial_credit_only;
    CONTINUE WHEN d.doc_type = '700' AND l.import_case_id IS NOT NULL;
    v_wh := COALESCE(l.warehouse_id, v_def);
    IF v_wh IS NULL THEN
      RAISE EXCEPTION 'INV_WAREHOUSE_REQUIRED: line % has no warehouse and the tenant has no default', l.line_no USING ERRCODE = '23514';
    END IF;
    v_unl := GREATEST(0, abs(l.base_qty_scaled4) - ledger._r4a_linked_moved(p_tenant_id, l.id, d.doc_type));
    p := NULL;
    p.line_id := l.id; p.moved_qty := v_unl;
    IF v_unl = 0 THEN
      -- still emit a marker so the line's moved qty (0) gets frozen
      v_ord := v_ord + 1; p.ord := v_ord; p.qty := 0; RETURN NEXT p; CONTINUE;
    END IF;

    -- ------------------------- 830 transfer -------------------------
    IF d.doc_type = '830' THEN
      CONTINUE WHEN p_outs_only;
      IF l.to_warehouse_id IS NULL THEN
        RAISE EXCEPTION 'INV_TRANSFER_TO_WAREHOUSE_REQUIRED: 830 line % needs to_warehouse_id', l.line_no USING ERRCODE = '23514';
      END IF;
      IF l.item_kind = 'VIRTUAL_KIT' THEN
        RAISE EXCEPTION 'INV_KIT_NOT_STOCKED: a VIRTUAL_KIT cannot be transferred' USING ERRCODE = '23514';
      END IF;
      FOR f IN SELECT * FROM (SELECT l.lot_id AS lot_id, v_unl AS qty WHERE l.lot_id IS NOT NULL OR NOT l.track_lots) a
               UNION ALL SELECT * FROM ledger._r4a_fefo(p_tenant_id, l.item_id, v_wh, v_unl, d.posting_date, p_doc_id)
                          WHERE l.lot_id IS NULL AND l.track_lots LOOP
        v_pair := ledger.gen_uuid_v7();
        v_ord := v_ord + 1;
        p.ord := v_ord; p.item_id := l.item_id; p.warehouse_id := v_wh; p.lot_id := f.lot_id; p.qty := -f.qty;
        p.kind := 'TRANSFER_OUT_830'; p.pair_id := v_pair; p.in_value := NULL; p.reverses := NULL;
        RETURN NEXT p;
        v_ord := v_ord + 1;
        p.ord := v_ord; p.warehouse_id := l.to_warehouse_id; p.qty := f.qty; p.kind := 'TRANSFER_IN_830';
        RETURN NEXT p;
      END LOOP;
      CONTINUE;
    END IF;

    v_in := (v_dir > 0) = (l.base_qty_scaled4 > 0);
    CONTINUE WHEN p_outs_only AND v_in;
    p.pair_id := NULL;

    -- return source (exact components and cost of the original exit)
    v_srcl := NULL;
    IF v_in AND d.doc_type IN ('200','205','210','305','320','330','345') THEN
      SELECT k.source_line_id, sl.inventory_moved_qty_scaled4 INTO v_srcl, v_srcm
        FROM ledger.document_line_links k
        JOIN ledger.document_lines sl ON sl.tenant_id = k.tenant_id AND sl.id = k.source_line_id
       WHERE k.tenant_id = p_tenant_id AND k.target_line_id = l.id AND k.link_kind IN ('RETURN_AGAINST','CREDIT_AGAINST')
         AND sl.item_id = l.item_id AND COALESCE(sl.inventory_moved_qty_scaled4, 0) > 0
       ORDER BY k.id LIMIT 1;
    END IF;

    IF l.item_kind = 'VIRTUAL_KIT' THEN
      IF d.doc_type NOT IN ('200','205','210','305','320','330','345') THEN
        RAISE EXCEPTION 'INV_KIT_DOC_FORBIDDEN: a VIRTUAL_KIT moves only on sales documents' USING ERRCODE = '23514';
      END IF;
      IF v_srcl IS NOT NULL THEN
        -- mirror the original component exits pro rata (BOM changes after the sale do not matter)
        FOR m IN SELECT * FROM ledger.inventory_movements
                  WHERE tenant_id = p_tenant_id AND source_document_line_id = v_srcl AND movement_kind = 'KIT_COMPONENT_OUT'
                  ORDER BY movement_seq LOOP
          v_cq := ledger._r4a_rdiv(abs(m.qty_delta_scaled4)::numeric * v_unl, v_srcm);
          CONTINUE WHEN v_cq = 0;
          v_ord := v_ord + 1;
          p.ord := v_ord; p.item_id := m.item_id; p.warehouse_id := COALESCE(l.warehouse_id, m.warehouse_id); p.lot_id := m.lot_id;
          p.qty := v_cq; p.kind := 'KIT_COMPONENT_RETURN'; p.reverses := m.id; p.in_value := NULL;
          RETURN NEXT p;
        END LOOP;
        CONTINUE;
      END IF;
      FOR c IN SELECT ic.*, ci.track_lots AS c_lots FROM ledger.item_components ic
                 JOIN ledger.items ci ON ci.tenant_id = ic.tenant_id AND ci.id = ic.component_item_id
                WHERE ic.tenant_id = p_tenant_id AND ic.parent_item_id = l.item_id AND NOT ic.is_info_only
                  AND d.doc_date BETWEEN ic.effective_from AND COALESCE(ic.effective_to, 'infinity'::date)
                ORDER BY ic.sort_order, ic.component_item_id LOOP
        v_cq := CASE c.component_rounding_mode
                  WHEN 'CEIL_WHOLE_UNIT' THEN (ceil((v_unl::numeric * c.component_qty_scaled4 / c.parent_qty_scaled4) / 10000) * 10000)::bigint
                  ELSE ledger._r4a_rdiv(v_unl::numeric * c.component_qty_scaled4, c.parent_qty_scaled4) END;
        CONTINUE WHEN v_cq = 0;
        IF NOT v_in AND c.c_lots THEN
          FOR f IN SELECT * FROM ledger._r4a_fefo(p_tenant_id, c.component_item_id, v_wh, v_cq, d.posting_date, p_doc_id) LOOP
            v_ord := v_ord + 1;
            p.ord := v_ord; p.item_id := c.component_item_id; p.warehouse_id := v_wh; p.lot_id := f.lot_id;
            p.qty := -f.qty; p.kind := 'KIT_COMPONENT_OUT'; p.reverses := NULL; p.in_value := NULL;
            RETURN NEXT p;
          END LOOP;
        ELSE
          v_ord := v_ord + 1;
          p.ord := v_ord; p.item_id := c.component_item_id; p.warehouse_id := v_wh; p.lot_id := NULL;
          p.qty := CASE WHEN v_in THEN v_cq ELSE -v_cq END; p.reverses := NULL; p.in_value := NULL;
          p.kind := ledger._r4a_movement_kind(d.doc_type, v_in, true);
          RETURN NEXT p;
        END IF;
      END LOOP;
      IF NOT FOUND AND NOT EXISTS (SELECT 1 FROM ledger.item_components ic WHERE ic.tenant_id = p_tenant_id AND ic.parent_item_id = l.item_id
                      AND NOT ic.is_info_only AND d.doc_date BETWEEN ic.effective_from AND COALESCE(ic.effective_to, 'infinity'::date)) THEN
        RAISE EXCEPTION 'INV_KIT_BOM_MISSING: VIRTUAL_KIT % has no BOM effective on %', l.item_id, d.doc_date USING ERRCODE = '23514';
      END IF;
      CONTINUE;
    END IF;

    p.item_id := l.item_id; p.warehouse_id := v_wh;
    p.kind := ledger._r4a_movement_kind(d.doc_type, v_in, false);
    IF p.kind IS NULL THEN
      RAISE EXCEPTION 'INV_DIRECTION_FORBIDDEN: document % cannot move stock in this direction', d.doc_type USING ERRCODE = '23514';
    END IF;

    IF v_in THEN
      IF v_srcl IS NOT NULL THEN
        v_left := v_unl;
        FOR m IN SELECT * FROM ledger.inventory_movements
                  WHERE tenant_id = p_tenant_id AND source_document_line_id = v_srcl AND item_id = l.item_id AND qty_delta_scaled4 < 0
                  ORDER BY movement_seq LOOP
          EXIT WHEN v_left = 0;
          v_take := LEAST(v_left, abs(m.qty_delta_scaled4));
          v_ord := v_ord + 1;
          p.ord := v_ord; p.lot_id := COALESCE(l.lot_id, m.lot_id); p.qty := v_take; p.reverses := m.id; p.in_value := NULL;
          RETURN NEXT p;
          v_left := v_left - v_take;
        END LOOP;
        IF v_left > 0 THEN
          v_ord := v_ord + 1;
          p.ord := v_ord; p.lot_id := l.lot_id; p.qty := v_left; p.reverses := NULL; p.in_value := NULL;
          RETURN NEXT p;
        END IF;
        CONTINUE;
      END IF;
      v_ord := v_ord + 1;
      p.ord := v_ord; p.lot_id := l.lot_id; p.qty := v_unl; p.reverses := NULL;
      -- priced entries carry their (pro rata) ILS line value; returns without a source use the last cost
      p.in_value := CASE WHEN d.doc_type IN ('600','700','800','810','610','710')
                         THEN ledger._r4a_rdiv(abs(l.line_total_ex_vat_agorot - COALESCE(l.line_doc_discount_alloc_agorot, 0))::numeric * v_unl,
                                                abs(l.base_qty_scaled4)) END;
      RETURN NEXT p;
      CONTINUE;
    END IF;

    -- exit
    IF l.lot_id IS NULL AND l.track_lots THEN
      FOR f IN SELECT * FROM ledger._r4a_fefo(p_tenant_id, l.item_id, v_wh, v_unl, d.posting_date, p_doc_id) LOOP
        v_ord := v_ord + 1;
        p.ord := v_ord; p.lot_id := f.lot_id; p.qty := -f.qty; p.reverses := NULL; p.in_value := NULL;
        RETURN NEXT p;
      END LOOP;
    ELSE
      v_ord := v_ord + 1;
      p.ord := v_ord; p.lot_id := l.lot_id; p.qty := -v_unl; p.reverses := NULL; p.in_value := NULL;
      RETURN NEXT p;
    END IF;
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------------------
-- C. Journal builder: (mode, account, signed amount; + = DEBIT) rows -> one entry per mode
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_post_gl(p_tenant_id UUID, p_actor UUID, p_date DATE, p_source_doc UUID,
  p_ref_prefix TEXT, p_description TEXT, p_modes TEXT[], p_accounts UUID[], p_amounts BIGINT[],
  p_source_table TEXT DEFAULT 'inventory_movements')
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_mode  TEXT;
  v_lines JSONB;
  v_je    UUID;
  v_out   JSONB := '{}';
BEGIN
  FOR v_mode IN SELECT DISTINCT x.m FROM unnest(p_modes) x(m) WHERE x.m IS NOT NULL ORDER BY 1 LOOP
    SELECT jsonb_agg(jsonb_build_object('account_id', a, 'side', CASE WHEN s > 0 THEN 'DEBIT' ELSE 'CREDIT' END, 'amount', abs(s))
                     ORDER BY CASE WHEN s > 0 THEN 0 ELSE 1 END, a)
      INTO v_lines
      FROM (SELECT x.a, sum(x.v)::bigint AS s FROM unnest(p_modes, p_accounts, p_amounts) x(m, a, v)
             WHERE x.m = v_mode GROUP BY x.a HAVING sum(x.v) <> 0) t;
    CONTINUE WHEN v_lines IS NULL OR jsonb_array_length(v_lines) < 2;
    v_je := ledger.post_entry_from_pack(p_tenant_id,
      jsonb_build_object('entry_mode', v_mode, 'posting_date', p_date, 'description', left(p_description, 50),
                         'actor_user_id', p_actor, 'source_doc_id', p_source_doc, 'lines', v_lines),
      'PACK_INVENTORY_COMMERCE', p_source_table, left(p_ref_prefix || ':' || v_mode, 64));
    v_out := v_out || jsonb_build_object(v_mode, v_je);
  END LOOP;
  RETURN v_out;
END;
$$;

-- an active, non-system user to author pack journal entries for a document
CREATE FUNCTION ledger._r4a_doc_actor(p_tenant_id UUID, p_doc_id UUID)
RETURNS UUID LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT u.id FROM ledger.documents d
    JOIN ledger.users u ON u.tenant_id = d.tenant_id
     AND u.id IN (d.finalized_by, NULLIF(current_setting('r4a.actor', true), '')::uuid, d.created_by)
   WHERE d.tenant_id = p_tenant_id AND d.id = p_doc_id AND u.is_active AND NOT u.is_system
   ORDER BY (u.id = d.finalized_by) DESC, (u.id = NULLIF(current_setting('r4a.actor', true), '')::uuid) DESC
   LIMIT 1
$$;

-- ---------------------------------------------------------------------------
-- D. Lock + reserve / move a planned document
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_lock_plan(p_tenant_id UUID, p_actor UUID, p_date DATE, p_plan ledger._r4a_move_plan[])
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_items UUID[]; v_pools TEXT[]; v_whs UUID[]; v_lots UUID[]; v_keys JSONB;
BEGIN
  SELECT array_agg(k.item_id ORDER BY k.item_id, k.pool), array_agg(k.pool ORDER BY k.item_id, k.pool)
    INTO v_items, v_pools
    FROM (SELECT DISTINCT x.item_id, w.valuation_pool AS pool
            FROM unnest(p_plan) x JOIN ledger.warehouses w ON w.tenant_id = p_tenant_id AND w.id = x.warehouse_id
           WHERE x.qty <> 0) k;
  SELECT array_agg(DISTINCT x.warehouse_id), array_agg(DISTINCT x.lot_id) FILTER (WHERE x.lot_id IS NOT NULL)
    INTO v_whs, v_lots FROM unnest(p_plan) x WHERE x.qty <> 0;
  PERFORM ledger._r4a_hook_relock(p_tenant_id, p_actor, ARRAY[p_date], v_items, v_pools, v_whs, v_lots);
  SELECT COALESCE(jsonb_agg(jsonb_build_object('item_id', x.item_id, 'warehouse_id', x.warehouse_id, 'lot_id', x.lot_id)), '[]')
    INTO v_keys FROM unnest(p_plan) x WHERE x.qty <> 0;
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, v_keys);                                        -- rank 30
END;
$$;

-- PENDING_SHAAM: reserve the exits (R4-ADJ-02). Refuses when another document already holds the stock.
CREATE FUNCTION ledger._r4a_on_pending_shaam(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  d      RECORD;
  v_plan ledger._r4a_move_plan[];
  v_act  UUID;
  r      RECORD;
  b      RECORD;
BEGIN
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  SELECT array_agg(x ORDER BY x.ord) INTO v_plan FROM ledger._r4a_plan_document(p_tenant_id, p_doc_id, true) x
   WHERE x.qty < 0 AND x.kind NOT IN ('TRANSFER_OUT_830');
  IF v_plan IS NULL THEN RETURN; END IF;
  v_act := COALESCE(ledger._r4a_doc_actor(p_tenant_id, p_doc_id), d.created_by);
  PERFORM ledger._r4a_lock_plan(p_tenant_id, v_act, d.posting_date, v_plan);
  FOR r IN SELECT x.line_id, x.item_id, x.warehouse_id, x.lot_id, sum(-x.qty)::bigint AS q
             FROM unnest(v_plan) x GROUP BY 1, 2, 3, 4 ORDER BY 2, 3, 4 NULLS FIRST, 1 LOOP
    SELECT on_hand_qty_scaled4 AS on_hand, reserved_qty_scaled4 AS reserved INTO b FROM ledger.inventory_stock_balances
     WHERE tenant_id = p_tenant_id AND item_id = r.item_id AND warehouse_id = r.warehouse_id AND lot_id IS NOT DISTINCT FROM r.lot_id;
    IF r.q > b.on_hand - b.reserved AND NOT (ledger._r4a_cfg(p_tenant_id)).allow_negative_stock THEN
      RAISE EXCEPTION 'INV_NEGATIVE_STOCK: item % needs %, available % (reserved %)', r.item_id, r.q, b.on_hand - b.reserved, b.reserved
        USING ERRCODE = '23514';
    END IF;
    UPDATE ledger.inventory_stock_balances SET reserved_qty_scaled4 = reserved_qty_scaled4 + r.q, updated_at = now()
     WHERE tenant_id = p_tenant_id AND item_id = r.item_id AND warehouse_id = r.warehouse_id AND lot_id IS NOT DISTINCT FROM r.lot_id;
    INSERT INTO ledger.inventory_reservations (tenant_id, document_id, document_line_id, item_id, warehouse_id, lot_id, reserved_qty_scaled4)
    VALUES (p_tenant_id, p_doc_id, r.line_id, r.item_id, r.warehouse_id, r.lot_id, r.q);
  END LOOP;
END;
$$;

-- release (CANCELLED_BEFORE_ISSUE) or consume (FINALIZED) every ACTIVE reservation of a document.
-- Balances (30) are locked before reservations (31).
CREATE FUNCTION ledger._r4a_resolve_reservations(p_tenant_id UUID, p_doc_id UUID, p_status TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_keys JSONB; r RECORD;
BEGIN
  SELECT jsonb_agg(jsonb_build_object('item_id', item_id, 'warehouse_id', warehouse_id, 'lot_id', lot_id)) INTO v_keys
    FROM ledger.inventory_reservations WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND status = 'ACTIVE';
  IF v_keys IS NULL THEN RETURN; END IF;
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, v_keys);                                        -- rank 30
  FOR r IN SELECT * FROM ledger.inventory_reservations
            WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND status = 'ACTIVE' ORDER BY id FOR UPDATE LOOP   -- rank 31
    UPDATE ledger.inventory_stock_balances SET reserved_qty_scaled4 = reserved_qty_scaled4 - r.reserved_qty_scaled4, updated_at = now()
     WHERE tenant_id = p_tenant_id AND item_id = r.item_id AND warehouse_id = r.warehouse_id AND lot_id IS NOT DISTINCT FROM r.lot_id;
    UPDATE ledger.inventory_reservations SET status = p_status, resolved_at = now() WHERE tenant_id = p_tenant_id AND id = r.id;
  END LOOP;
END;
$$;

-- FINALIZED: consume reservations, freeze moved quantities, write movements, post COGS / receipt / adjustment
CREATE FUNCTION ledger._r4a_on_finalized(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c       ledger.tenant_enabled_packs%ROWTYPE := ledger._r4a_cfg(p_tenant_id);
  d       RECORD;
  v_plan  ledger._r4a_move_plan[];
  v_act   UUID;
  v_tok   UUID := NULLIF(current_setting('r4a.override_token', true), '')::uuid;
  x       ledger._r4a_move_plan;
  mv      RECORD;
  g       RECORD;
  v_pool  TEXT;
  v_inv   UUID;
  v_ctr   UUID;
  v_modes TEXT[] := '{}';
  v_accts UUID[] := '{}';
  v_amts  BIGINT[] := '{}';
  v_mids  UUID[] := '{}';
  v_mmode TEXT[] := '{}';
  v_jes   JSONB;
  v_cogs  UUID;
  v_resv  BOOLEAN;
  v_short BOOLEAN := false;
  i       INT;
BEGIN
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF ledger._r4a_doc_direction(d.doc_type) = 0 AND d.doc_type <> '830' THEN RETURN; END IF;
  SELECT array_agg(p ORDER BY p.ord) INTO v_plan FROM ledger._r4a_plan_document(p_tenant_id, p_doc_id, false) p;
  IF v_plan IS NULL THEN RETURN; END IF;
  v_act := ledger._r4a_doc_actor(p_tenant_id, p_doc_id);
  IF v_act IS NULL THEN
    RAISE EXCEPTION 'PACK_ACTOR_INVALID: no active user can author the stock entries of document %', p_doc_id USING ERRCODE = '42501';
  END IF;

  PERFORM ledger._r4a_lock_plan(p_tenant_id, v_act, d.posting_date, v_plan);                       -- 1-19 NOWAIT, 30
  -- a document that held a PENDING_SHAAM reservation already has its allocation number: its stock was promised,
  -- so approval never fails on quantity; a deficit (another document went negative meanwhile) is queued instead
  v_resv := EXISTS (SELECT 1 FROM ledger.inventory_reservations
                     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND status = 'ACTIVE');
  PERFORM ledger._r4a_resolve_reservations(p_tenant_id, p_doc_id, 'CONSUMED');                      -- 30, 31

  -- freeze the moved quantity of every stock line (write-once, guard only)
  FOR g IN SELECT DISTINCT y.line_id, y.moved_qty FROM unnest(v_plan) y LOOP
    UPDATE ledger.document_lines SET inventory_moved_qty_scaled4 = g.moved_qty
     WHERE tenant_id = p_tenant_id AND id = g.line_id AND inventory_moved_qty_scaled4 IS NULL;
  END LOOP;

  FOREACH x IN ARRAY v_plan LOOP
    CONTINUE WHEN x.qty = 0;
    SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_act, d.posting_date, x.kind, x.item_id, x.warehouse_id, x.lot_id,
      x.qty, x.in_value, p_doc_id, x.line_id, x.pair_id, x.reverses, NULL, NULL, v_tok, NULL, v_resv);
    IF c.inventory_gl_mode = 'PERPETUAL' THEN
      SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = x.warehouse_id;
      SELECT * INTO g FROM ledger._r4a_kind_gl(x.kind);
      IF g.entry_mode IS NOT NULL AND v_pool <> 'EXCLUDED_CONSIGNMENT' THEN
        v_inv := ledger._r4a_inventory_account(p_tenant_id, v_pool);
        v_ctr := CASE g.counter_role WHEN 'PURCHASE_LINE' THEN ledger._r4a_purchase_line_account(p_tenant_id, x.line_id)
                                     WHEN 'INVENTORY_SCRAP_EXPENSE' THEN ledger._r4a_role(p_tenant_id, 'INVENTORY_SCRAP_EXPENSE', 'INVENTORY_SHRINKAGE_ADJ')
                                     ELSE ledger._r4a_role(p_tenant_id, g.counter_role) END;
        v_modes := v_modes || g.entry_mode || g.entry_mode;
        v_accts := v_accts || v_inv || v_ctr;
        v_amts  := v_amts || mv.value_delta || (-mv.value_delta);
        v_mids  := v_mids || mv.movement_id; v_mmode := v_mmode || g.entry_mode;
        IF mv.cogs_trueup <> 0 THEN
          v_cogs := ledger._r4a_role(p_tenant_id, 'COGS_DEFAULT');
          v_modes := v_modes || 'INVENTORY_COGS'::text || 'INVENTORY_COGS'::text;
          v_accts := v_accts || v_cogs || v_inv;
          v_amts  := v_amts || mv.cogs_trueup || (-mv.cogs_trueup);
        END IF;
      END IF;
    END IF;
  END LOOP;

  -- 700 linked to 600: clear GRNI at the 600 value, FX difference to FX_DIFF, PPV split stock/COGS (R4-ADJ-03)
  IF d.doc_type = '700' AND c.inventory_gl_mode = 'PERPETUAL' THEN
    SELECT * INTO g FROM ledger._r4a_grni_clear_700(p_tenant_id, p_doc_id, v_act);
    v_modes := v_modes || g.modes; v_accts := v_accts || g.accounts; v_amts := v_amts || g.amounts;
  END IF;

  -- the override token is consumed (rank 50) only when an exit of this document actually went short
  IF v_tok IS NOT NULL AND EXISTS (
       SELECT 1 FROM ledger.inventory_shortfall_queue q JOIN ledger.inventory_movements m
         ON m.tenant_id = q.tenant_id AND m.id = q.outbound_movement_id
        WHERE q.tenant_id = p_tenant_id AND m.source_document_id = p_doc_id) THEN
    PERFORM ledger._r3_consume_token(p_tenant_id, v_tok, 'OVERRIDE_NEGATIVE_STOCK', p_doc_id, v_act);
  END IF;

  IF c.inventory_gl_mode = 'PERPETUAL' AND array_length(v_modes, 1) > 0 THEN
    v_jes := ledger._r4a_post_gl(p_tenant_id, v_act, d.posting_date, p_doc_id, 'DOC:' || p_doc_id::text,
      'מלאי ' || d.doc_type || ' ' || COALESCE(d.doc_no, ''), v_modes, v_accts, v_amts);
    FOR i IN 1 .. COALESCE(array_length(v_mids, 1), 0) LOOP
      IF v_jes ? v_mmode[i] THEN
        UPDATE ledger.inventory_movements SET cogs_je_id = (v_jes->>v_mmode[i])::uuid
         WHERE tenant_id = p_tenant_id AND id = v_mids[i];
      END IF;
    END LOOP;
  END IF;
  PERFORM set_config('r4a.override_token', '', true);
END;
$$;

-- ---------------------------------------------------------------------------
-- E. 700 linked to 600 (PERPETUAL): GRNI clearing + FX_DIFF + PPV split, as journal rows.
--    For each 700 stock line linked (FULFILLMENT) to 600 lines:
--      grni   = 600 value of the linked quantity (its movements, pro rata)
--      fx     = ROUND((rate_700 - rate_600) / rate_unit * fx_minor_600(linked) / 1e6)   [foreign docs only]
--      ppv    = value_700(linked) - grni - fx
--      split  = ppv * remaining / original over the 600 layers (stock => layer adjustment PPV), rest => COGS
--    Rows: DR GRNI grni, DR FX_DIFF fx, DR INVENTORY ppv_stock, DR COGS ppv_sold, CR <700 line account> value_700.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_grni_clear_700(p_tenant_id UUID, p_doc_id UUID, p_actor UUID,
  OUT modes TEXT[], OUT accounts UUID[], OUT amounts BIGINT[])
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  d        RECORD;
  l        RECORD;
  k        RECORD;
  ly       RECORD;
  v_val700 BIGINT;
  v_grni   BIGINT;
  v_fx     BIGINT;
  v_ppv    BIGINT;
  v_orig   BIGINT;
  v_rem    BIGINT;
  v_stock  BIGINT;
  v_alloc  BIGINT;
  v_part   BIGINT;
  v_mode   TEXT := 'INVENTORY_RECEIPT';
BEGIN
  modes := '{}'; accounts := '{}'; amounts := '{}';
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  FOR l IN SELECT dl.* FROM ledger.document_lines dl JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
            WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id AND i.item_kind IN ('STOCK','PRE_ASSEMBLED_KIT')
              AND dl.import_case_id IS NULL ORDER BY dl.line_no LOOP
    FOR k IN SELECT sl.id AS sline, sl.base_qty_scaled4 AS sqty, sl.line_total_fx_minor AS sfx, sd.fx_rate_micros AS srate,
                    sd.fx_rate_unit AS sunit, sd.currency_code AS sccy,
                    LEAST(abs(l.base_qty_scaled4), sl.inventory_moved_qty_scaled4,
                          COALESCE(lk.linked_qty_scaled4, sl.inventory_moved_qty_scaled4)) AS q
               FROM ledger.document_line_links lk
               JOIN ledger.document_lines sl ON sl.tenant_id = lk.tenant_id
                AND sl.id = CASE WHEN lk.target_line_id = l.id THEN lk.source_line_id ELSE lk.target_line_id END
               JOIN ledger.documents sd ON sd.tenant_id = sl.tenant_id AND sd.id = sl.document_id
              WHERE lk.tenant_id = p_tenant_id AND (lk.target_line_id = l.id OR lk.source_line_id = l.id)
                AND lk.link_kind = 'FULFILLMENT' AND sd.doc_type = '600' AND sd.status = 'FINALIZED'
                AND COALESCE(sl.inventory_moved_qty_scaled4, 0) > 0 LOOP
      v_val700 := ledger._r4a_rdiv(abs(l.line_total_ex_vat_agorot - COALESCE(l.line_doc_discount_alloc_agorot, 0))::numeric * k.q, abs(l.base_qty_scaled4));
      SELECT COALESCE(sum(m.total_cost_agorot), 0) INTO v_grni FROM ledger.inventory_movements m
       WHERE m.tenant_id = p_tenant_id AND m.source_document_line_id = k.sline AND m.qty_delta_scaled4 > 0;
      v_grni := ledger._r4a_rdiv(v_grni::numeric * k.q, abs(k.sqty));
      v_fx := 0;
      IF d.currency_code <> 'ILS' AND k.sccy = d.currency_code AND k.sfx IS NOT NULL AND d.fx_rate_micros IS NOT NULL THEN
        v_fx := ledger._r4a_rdiv((d.fx_rate_micros - k.srate)::numeric * abs(k.sfx) * k.q,
                                 abs(k.sqty)::numeric * 1000000 * COALESCE(NULLIF(k.sunit, 0), 1));
      END IF;
      v_ppv := v_val700 - v_grni - v_fx;
      -- split the PPV over the 600 layers by what is still in stock
      SELECT COALESCE(sum(cl.original_qty_scaled4), 0), COALESCE(sum(cl.remaining_qty_scaled4), 0) INTO v_orig, v_rem
        FROM ledger.inventory_cost_layers cl JOIN ledger.inventory_movements m ON m.tenant_id = cl.tenant_id AND m.id = cl.source_movement_id
       WHERE cl.tenant_id = p_tenant_id AND m.source_document_line_id = k.sline;
      v_stock := CASE WHEN v_orig = 0 THEN 0 ELSE ledger._r4a_rdiv(v_ppv::numeric * v_rem, v_orig) END;
      IF v_stock <> 0 THEN
        v_alloc := 0;
        FOR ly IN SELECT cl.id, cl.remaining_qty_scaled4 AS rem, cl.valuation_pool, cl.layer_seq
                    FROM ledger.inventory_cost_layers cl JOIN ledger.inventory_movements m ON m.tenant_id = cl.tenant_id AND m.id = cl.source_movement_id
                   WHERE cl.tenant_id = p_tenant_id AND m.source_document_line_id = k.sline AND cl.remaining_qty_scaled4 > 0
                   ORDER BY cl.layer_seq LOOP
          v_part := ledger._r4a_rdiv(v_stock::numeric * ly.rem, v_rem);
          IF v_alloc + v_part <> v_stock AND NOT EXISTS (
               SELECT 1 FROM ledger.inventory_cost_layers cl2 JOIN ledger.inventory_movements m2 ON m2.tenant_id = cl2.tenant_id AND m2.id = cl2.source_movement_id
                WHERE cl2.tenant_id = p_tenant_id AND m2.source_document_line_id = k.sline AND cl2.remaining_qty_scaled4 > 0 AND cl2.layer_seq > ly.layer_seq) THEN
            v_part := v_stock - v_alloc;          -- last layer takes the rounding remainder
          END IF;
          IF v_part <> 0 THEN
            PERFORM ledger._r4a_apply_cost_adjustment(p_tenant_id, ly.id, d.posting_date, 'PPV', v_part, p_actor, NULL, NULL, l.id, NULL);
          END IF;
          v_alloc := v_alloc + v_part;
          modes := modes || v_mode; accounts := accounts || ledger._r4a_inventory_account(p_tenant_id, ly.valuation_pool); amounts := amounts || v_part;
        END LOOP;
      END IF;
      modes := modes || v_mode || v_mode || v_mode;
      accounts := accounts || ledger._r4a_role(p_tenant_id, 'GRNI_CLEARING') || ledger._r4a_role(p_tenant_id, 'COGS_DEFAULT')
                           || ledger._r4a_purchase_line_account(p_tenant_id, l.id);
      amounts := amounts || v_grni || (v_ppv - v_stock) || (-v_val700);
      IF v_fx <> 0 THEN
        modes := modes || v_mode; accounts := accounts || ledger._r4a_role(p_tenant_id, 'FX_DIFF'); amounts := amounts || v_fx;
      END IF;
    END LOOP;
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------------------
-- F. Pre-finalize validation (DRAFT -> PENDING_SHAAM / FINALIZED, before the row changes)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_before_document_finalize(p_tenant_id UUID, p_doc_id UUID, p_new_status TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE d RECORD; l RECORD;
BEGIN
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF d.doc_type IN ('840','900','910') AND EXISTS (
       SELECT 1 FROM ledger.document_lines dl JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
        WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id AND i.item_kind IN ('STOCK','VIRTUAL_KIT','PRE_ASSEMBLED_KIT')) THEN
    RAISE EXCEPTION 'INV_DOC_RPC_ONLY: % stock documents are produced by post_stock_count / complete_warehouse_assembly', d.doc_type
      USING ERRCODE = '42501';
  END IF;
  IF d.doc_type = '830' THEN
    FOR l IN SELECT dl.line_no, dl.warehouse_id, dl.to_warehouse_id FROM ledger.document_lines dl
               JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
              WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id AND i.item_kind IN ('STOCK','PRE_ASSEMBLED_KIT','VIRTUAL_KIT') LOOP
      IF l.to_warehouse_id IS NULL THEN
        RAISE EXCEPTION 'INV_TRANSFER_TO_WAREHOUSE_REQUIRED: 830 line % needs to_warehouse_id', l.line_no USING ERRCODE = '23514';
      END IF;
      IF (SELECT valuation_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id
            AND id = COALESCE(l.warehouse_id, (SELECT id FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND is_default AND is_active ORDER BY id LIMIT 1)))
         IS DISTINCT FROM (SELECT valuation_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = l.to_warehouse_id) THEN
        RAISE EXCEPTION 'INV_TRANSFER_POOL_MISMATCH: 830 line % crosses valuation pools', l.line_no USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END IF;
END;
$$;

-- ---------------------------------------------------------------------------
-- G. The hooks. r4_before_document_finalize is shared with Pack B: the Pack A body is only the dispatch line.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.r4_before_document_finalize(p_tenant_id UUID, p_document_id UUID, p_new_status TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    PERFORM ledger._r4a_before_document_finalize(p_tenant_id, p_document_id, p_new_status);
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.on_document_pending_shaam(p_tenant_id UUID, p_document_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    PERFORM ledger._r4a_on_pending_shaam(p_tenant_id, p_document_id);
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.on_document_finalized(p_tenant_id UUID, p_document_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    PERFORM ledger._r4a_on_finalized(p_tenant_id, p_document_id);
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.on_document_cancelled_before_issue(p_tenant_id UUID, p_document_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  -- release even if the pack was disabled meanwhile: a reservation must never outlive its document
  PERFORM ledger._r4a_resolve_reservations(p_tenant_id, p_document_id, 'RELEASED');
END;
$$;

-- ---------------------------------------------------------------------------
-- H. Ownership + EXECUTE
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._r4a_doc_direction(text)', 'ledger._r4a_movement_kind(text,boolean,boolean)', 'ledger._r4a_kind_gl(text)',
    'ledger._r4a_role(uuid,text,text)', 'ledger._r4a_purchase_line_account(uuid,uuid)', 'ledger._r4a_linked_moved(uuid,uuid,text)',
    'ledger._r4a_fefo(uuid,uuid,uuid,bigint,date,uuid)', 'ledger._r4a_plan_document(uuid,uuid,boolean)',
    'ledger._r4a_post_gl(uuid,uuid,date,uuid,text,text,text[],uuid[],bigint[],text)', 'ledger._r4a_doc_actor(uuid,uuid)',
    'ledger._r4a_lock_plan(uuid,uuid,date,ledger._r4a_move_plan[])', 'ledger._r4a_on_pending_shaam(uuid,uuid)',
    'ledger._r4a_resolve_reservations(uuid,uuid,text)', 'ledger._r4a_on_finalized(uuid,uuid)',
    'ledger._r4a_grni_clear_700(uuid,uuid,uuid)', 'ledger._r4a_before_document_finalize(uuid,uuid,text)',
    'ledger.r4_before_document_finalize(uuid,uuid,text)', 'ledger.on_document_pending_shaam(uuid,uuid)',
    'ledger.on_document_finalized(uuid,uuid)', 'ledger.on_document_cancelled_before_issue(uuid,uuid)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
  END LOOP;
END $$;
ALTER TYPE ledger._r4a_move_plan OWNER TO il_erp_guard;

-- Pack A posts the 700-vs-600 exchange difference (R4-ADJ-03) to the FX_DIFF account
INSERT INTO ledger._r4_pack_control_roles (pack_code, system_role_like) VALUES ('PACK_INVENTORY_COMMERCE', 'FX_DIFF')
ON CONFLICT DO NOTHING;
