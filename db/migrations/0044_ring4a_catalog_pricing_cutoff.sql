-- =============================================================================
-- 0044 — Ring 4 Pack A (PACK_INVENTORY_COMMERCE): catalog freeze, price resolution,
--        EDI price tolerance, cut-off views.
--
--   A. Master-data freeze after use (R4-ADJ-18, torture #40)
--        items.item_kind / track_lots / track_serials / base_uom / internal_sku
--        warehouses.warehouse_kind (valuation_pool is generated from it)
--        item_uom_conversions.item_id / uom_name / factor_to_base_micros (and DELETE)
--   B. Catalog graph integrity: item_families parent cycle, item_components (BOM) cycle
--   C. resolve_item_price()  — special price > promotion > customer family discount
--                              > price-list line discount > customer default discount
--   D. edi_price_check()     — customer_item_codes.price_tolerance_bps exception flag (#42)
--   E. v_unbilled_deliveries, v_grni_unbilled_receipts (R4-ADJ-04, torture #29)
--
-- Shared objects touched (no definition in 0001–0039 is altered): five NEW, non-pack-gated triggers on the
-- shared 0031 catalog tables items, warehouses, item_uom_conversions, item_families, item_components;
-- insert-only rows in _r4_lock_order. m100_inventory_rows (Pack A, 0043) is replaced.
-- =============================================================================

-- ---------------------------------------------------------------------------
-- A. Freeze after use
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4a_item_freeze()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_col TEXT;
BEGIN
  v_col := CASE
    WHEN NEW.item_kind     IS DISTINCT FROM OLD.item_kind     THEN 'item_kind'
    WHEN NEW.track_lots    IS DISTINCT FROM OLD.track_lots    THEN 'track_lots'
    WHEN NEW.track_serials IS DISTINCT FROM OLD.track_serials THEN 'track_serials'
    WHEN NEW.base_uom      IS DISTINCT FROM OLD.base_uom      THEN 'base_uom'
    WHEN NEW.internal_sku  IS DISTINCT FROM OLD.internal_sku  THEN 'internal_sku'
  END;
  IF v_col IS NOT NULL AND (
       EXISTS (SELECT 1 FROM ledger.document_lines dl WHERE dl.tenant_id = OLD.tenant_id AND dl.item_id = OLD.id)
    OR EXISTS (SELECT 1 FROM ledger.inventory_movements m WHERE m.tenant_id = OLD.tenant_id AND m.item_id = OLD.id)) THEN
    RAISE EXCEPTION 'ITEM_FROZEN_AFTER_USE: %.% cannot change once the item is used', 'items', v_col
      USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4a_item_freeze
  BEFORE UPDATE OF item_kind, track_lots, track_serials, base_uom, internal_sku ON ledger.items
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_item_freeze();

CREATE FUNCTION ledger.tg_r4a_warehouse_freeze()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF NEW.warehouse_kind IS DISTINCT FROM OLD.warehouse_kind AND (
       EXISTS (SELECT 1 FROM ledger.inventory_movements m WHERE m.tenant_id = OLD.tenant_id AND m.warehouse_id = OLD.id)
    OR EXISTS (SELECT 1 FROM ledger.document_lines dl WHERE dl.tenant_id = OLD.tenant_id
                 AND (dl.warehouse_id = OLD.id OR dl.to_warehouse_id = OLD.id))) THEN
    RAISE EXCEPTION 'WAREHOUSE_FROZEN_AFTER_USE: warehouses.warehouse_kind cannot change once the warehouse is used'
      USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4a_warehouse_freeze
  BEFORE UPDATE OF warehouse_kind ON ledger.warehouses
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_warehouse_freeze();

CREATE FUNCTION ledger.tg_r4a_uom_freeze()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF (TG_OP = 'DELETE' OR NEW.item_id IS DISTINCT FROM OLD.item_id OR NEW.uom_name IS DISTINCT FROM OLD.uom_name
      OR NEW.factor_to_base_micros IS DISTINCT FROM OLD.factor_to_base_micros)
     AND EXISTS (SELECT 1 FROM ledger.document_lines dl
                  WHERE dl.tenant_id = OLD.tenant_id
                    AND (dl.uom_conversion_id = OLD.id OR (dl.item_id = OLD.item_id AND dl.trans_uom_desc = OLD.uom_name))) THEN
    RAISE EXCEPTION 'UOM_FROZEN_AFTER_USE: item_uom_conversions % cannot change once used by a document line', OLD.uom_name
      USING ERRCODE = '55000';
  END IF;
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
CREATE TRIGGER trg_r4a_uom_freeze
  BEFORE UPDATE OR DELETE ON ledger.item_uom_conversions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_uom_freeze();

-- ---------------------------------------------------------------------------
-- B. Graph integrity. A per-tenant advisory lock serialises edits so two sessions
--    cannot each add one half of a cycle (A->B and B->A) concurrently.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4a_family_cycle()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF NEW.parent_family_id IS NULL THEN RETURN NEW; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('R4A_FAM:' || NEW.tenant_id::text, 0));
  IF NEW.parent_family_id = NEW.id OR EXISTS (
       WITH RECURSIVE up(fid, depth) AS (
         SELECT NEW.parent_family_id, 1
         UNION ALL
         SELECT f.parent_family_id, up.depth + 1 FROM up
           JOIN ledger.item_families f ON f.tenant_id = NEW.tenant_id AND f.id = up.fid
          WHERE f.parent_family_id IS NOT NULL AND up.depth < 64)
       SELECT 1 FROM up WHERE fid = NEW.id) THEN
    RAISE EXCEPTION 'ITEM_FAMILY_CYCLE: family % cannot be its own ancestor', NEW.family_code USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4a_family_cycle
  BEFORE INSERT OR UPDATE OF parent_family_id ON ledger.item_families
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_family_cycle();

CREATE FUNCTION ledger.tg_r4a_bom_cycle()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('R4A_BOM:' || NEW.tenant_id::text, 0));
  -- every version (any effective dates) counts: a cycle in any version is a cycle
  IF EXISTS (
       WITH RECURSIVE down(iid, depth) AS (
         SELECT NEW.component_item_id, 1
         UNION
         SELECT c.component_item_id, down.depth + 1 FROM down
           JOIN ledger.item_components c ON c.tenant_id = NEW.tenant_id AND c.parent_item_id = down.iid AND c.id <> NEW.id
          WHERE down.depth < 64)
       SELECT 1 FROM down WHERE iid = NEW.parent_item_id) THEN
    RAISE EXCEPTION 'ITEM_COMPONENT_CYCLE: item % would contain itself', NEW.parent_item_id USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4a_bom_cycle
  BEFORE INSERT OR UPDATE OF parent_item_id, component_item_id ON ledger.item_components
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_bom_cycle();

-- ---------------------------------------------------------------------------
-- C. Price resolution (STRENGTH-10). One rule wins; discounts do not stack.
--    1. customer_special_prices with a net unit price           -> SPECIAL_PRICE
--    base = the customer's SALES price list line (largest min_qty <= qty, same UOM), then
--    2. customer_special_prices with a discount                 -> SPECIAL_DISCOUNT
--    3. promotional_campaigns on the item or a family ancestor  -> PROMOTION
--       (priority ASC, discount DESC, promo_code; segment-targeted promos are skipped:
--        customers carry no segment code in this schema)
--    4. customer_family_discounts, nearest family ancestor      -> FAMILY_DISCOUNT
--    5. price_list_items.discount_bps                           -> PRICE_LIST_DISCOUNT
--    6. customers.default_discount_bps                          -> CUSTOMER_DISCOUNT
--    otherwise                                                  -> PRICE_LIST
--    unit = ROUND_HALF_UP(base * (10000 - bps) / 10000). No base and no net special -> NONE (NULL price).
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.resolve_item_price(p_tenant_id UUID, p_customer_id UUID, p_item_id UUID, p_date DATE,
  p_qty_scaled4 BIGINT DEFAULT 10000, p_uom_name TEXT DEFAULT NULL)
RETURNS TABLE (unit_price_micros BIGINT, list_price_micros BIGINT, discount_bps INTEGER, price_source TEXT,
               source_id UUID, price_list_id UUID, currency_code CHAR(3))
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  it   RECORD;
  cu   RECORD;
  sp   RECORD;
  pl   RECORD;
  pli  RECORD;
  pr   RECORD;
  fd   RECORD;
  v_uom TEXT;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_date IS NULL OR p_qty_scaled4 IS NULL OR p_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'PRICE_BAD_ARGS: date and a positive quantity are required' USING ERRCODE = '22023';
  END IF;
  SELECT i.id, i.family_id, i.base_uom INTO it FROM ledger.items i WHERE i.tenant_id = p_tenant_id AND i.id = p_item_id;
  IF it.id IS NULL THEN
    RAISE EXCEPTION 'PRICE_ITEM_UNKNOWN: %', p_item_id USING ERRCODE = '23503';
  END IF;
  SELECT NULL::uuid AS id, NULL::text AS default_price_list_code, NULL::integer AS default_discount_bps INTO cu;
  IF p_customer_id IS NOT NULL THEN
    SELECT c.id, c.default_price_list_code, c.default_discount_bps INTO cu
      FROM ledger.customers c WHERE c.tenant_id = p_tenant_id AND c.id = p_customer_id;
    IF cu.id IS NULL THEN
      RAISE EXCEPTION 'PRICE_CUSTOMER_UNKNOWN: %', p_customer_id USING ERRCODE = '23503';
    END IF;
  END IF;
  v_uom := COALESCE(p_uom_name, it.base_uom);
  -- give every optional record its shape (all NULL) before branches read it
  SELECT s.* INTO sp FROM ledger.customer_special_prices s WHERE false;
  SELECT NULL::uuid AS id, NULL::char(3) AS currency_code INTO pl;
  SELECT NULL::bigint AS unit_price_micros, NULL::integer AS discount_bps INTO pli;

  -- 1 / 2: customer special price
  IF p_customer_id IS NOT NULL THEN
    SELECT s.* INTO sp FROM ledger.customer_special_prices s
     WHERE s.tenant_id = p_tenant_id AND s.customer_id = p_customer_id AND s.item_id = p_item_id
       AND s.uom_name = v_uom AND s.is_active AND s.min_qty_scaled4 <= p_qty_scaled4
       AND s.effective_from <= p_date AND (s.effective_to IS NULL OR s.effective_to >= p_date)
     ORDER BY s.min_qty_scaled4 DESC, s.effective_from DESC, s.id LIMIT 1;
  END IF;

  -- base: the customer's SALES list
  IF cu.default_price_list_code IS NOT NULL THEN
    SELECT l.id, l.currency_code INTO pl FROM ledger.price_lists l
     WHERE l.tenant_id = p_tenant_id AND l.price_list_code = cu.default_price_list_code AND l.list_kind = 'SALES'
       AND l.is_active AND l.effective_from <= p_date AND (l.effective_to IS NULL OR l.effective_to >= p_date)
     ORDER BY l.effective_from DESC, l.id LIMIT 1;
    IF pl.id IS NOT NULL THEN
      SELECT x.unit_price_micros, x.discount_bps INTO pli FROM ledger.price_list_items x
       WHERE x.tenant_id = p_tenant_id AND x.price_list_id = pl.id AND x.item_id = p_item_id AND x.uom_name = v_uom
         AND x.min_qty_scaled4 <= p_qty_scaled4
       ORDER BY x.min_qty_scaled4 DESC, x.id LIMIT 1;
    END IF;
  END IF;

  IF sp.id IS NOT NULL AND sp.special_unit_price_micros IS NOT NULL THEN
    RETURN QUERY SELECT sp.special_unit_price_micros, pli.unit_price_micros, 0, 'SPECIAL_PRICE'::text, sp.id, pl.id, sp.currency_code;
    RETURN;
  END IF;
  IF pli.unit_price_micros IS NULL THEN
    RETURN QUERY SELECT NULL::bigint, NULL::bigint, NULL::integer, 'NONE'::text, NULL::uuid, pl.id, pl.currency_code;
    RETURN;
  END IF;

  IF sp.id IS NOT NULL THEN
    RETURN QUERY SELECT ledger._r4a_rdiv(pli.unit_price_micros::numeric * (10000 - sp.special_discount_bps), 10000),
      pli.unit_price_micros, sp.special_discount_bps, 'SPECIAL_DISCOUNT'::text, sp.id, pl.id, pl.currency_code;
    RETURN;
  END IF;

  -- 3: promotions on the item or any ancestor family
  SELECT p.id, p.discount_bps INTO pr FROM ledger.promotional_campaigns p
   WHERE p.tenant_id = p_tenant_id AND p.is_active AND p.customer_segment_code IS NULL
     AND p.min_qty_scaled4 <= p_qty_scaled4 AND p.effective_from <= p_date AND p.effective_to >= p_date
     AND (p.target_item_id = p_item_id OR p.target_family_id IN (
           WITH RECURSIVE up(fid, depth) AS (
             SELECT it.family_id, 0 WHERE it.family_id IS NOT NULL
             UNION ALL
             SELECT f.parent_family_id, up.depth + 1 FROM up JOIN ledger.item_families f ON f.tenant_id = p_tenant_id AND f.id = up.fid
              WHERE f.parent_family_id IS NOT NULL AND up.depth < 64)
           SELECT fid FROM up))
   ORDER BY p.priority, p.discount_bps DESC, p.promo_code LIMIT 1;
  IF pr.id IS NOT NULL THEN
    RETURN QUERY SELECT ledger._r4a_rdiv(pli.unit_price_micros::numeric * (10000 - pr.discount_bps), 10000),
      pli.unit_price_micros, pr.discount_bps, 'PROMOTION'::text, pr.id, pl.id, pl.currency_code;
    RETURN;
  END IF;

  -- 4: customer family discount, nearest ancestor first
  IF p_customer_id IS NOT NULL AND it.family_id IS NOT NULL THEN
    WITH RECURSIVE up(fid, depth) AS (
      SELECT it.family_id, 0
      UNION ALL
      SELECT f.parent_family_id, up.depth + 1 FROM up JOIN ledger.item_families f ON f.tenant_id = p_tenant_id AND f.id = up.fid
       WHERE f.parent_family_id IS NOT NULL AND up.depth < 64)
    SELECT d.id, d.discount_bps INTO fd FROM up JOIN ledger.customer_family_discounts d
        ON d.tenant_id = p_tenant_id AND d.customer_id = p_customer_id AND d.family_id = up.fid
     WHERE d.is_active AND d.effective_from <= p_date AND (d.effective_to IS NULL OR d.effective_to >= p_date)
     ORDER BY up.depth, d.effective_from DESC, d.id LIMIT 1;
    IF fd.id IS NOT NULL THEN
      RETURN QUERY SELECT ledger._r4a_rdiv(pli.unit_price_micros::numeric * (10000 - fd.discount_bps), 10000),
        pli.unit_price_micros, fd.discount_bps, 'FAMILY_DISCOUNT'::text, fd.id, pl.id, pl.currency_code;
      RETURN;
    END IF;
  END IF;

  -- 5 / 6
  IF COALESCE(pli.discount_bps, 0) > 0 THEN
    RETURN QUERY SELECT ledger._r4a_rdiv(pli.unit_price_micros::numeric * (10000 - pli.discount_bps), 10000),
      pli.unit_price_micros, pli.discount_bps, 'PRICE_LIST_DISCOUNT'::text, pl.id, pl.id, pl.currency_code;
    RETURN;
  END IF;
  IF COALESCE(cu.default_discount_bps, 0) > 0 THEN
    RETURN QUERY SELECT ledger._r4a_rdiv(pli.unit_price_micros::numeric * (10000 - cu.default_discount_bps), 10000),
      pli.unit_price_micros, cu.default_discount_bps, 'CUSTOMER_DISCOUNT'::text, cu.id, pl.id, pl.currency_code;
    RETURN;
  END IF;
  RETURN QUERY SELECT pli.unit_price_micros, pli.unit_price_micros, 0, 'PRICE_LIST'::text, pl.id, pl.id, pl.currency_code;
END;
$$;

-- ---------------------------------------------------------------------------
-- D. EDI price check (#42). expected = customer_item_codes.expected_unit_price_micros, else
--    resolve_item_price(). Exception iff |price - expected| * 10000 > tolerance_bps * expected
--    (exact integer comparison; no price found -> exception).
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.edi_price_check(p_tenant_id UUID, p_customer_id UUID, p_customer_sku TEXT,
  p_unit_price_micros BIGINT, p_date DATE, p_qty_scaled4 BIGINT DEFAULT 10000)
RETURNS TABLE (item_id UUID, expected_unit_price_micros BIGINT, expected_source TEXT, deviation_bps BIGINT,
               tolerance_bps INTEGER, is_price_exception BOOLEAN)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  ci    RECORD;
  v_exp BIGINT;
  v_src TEXT;
  v_tol INTEGER;
  v_dif NUMERIC;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_unit_price_micros IS NULL OR p_unit_price_micros < 0 THEN
    RAISE EXCEPTION 'EDI_BAD_PRICE: %', p_unit_price_micros USING ERRCODE = '22023';
  END IF;
  SELECT c.* INTO ci FROM ledger.customer_item_codes c
   WHERE c.tenant_id = p_tenant_id AND c.customer_id = p_customer_id AND c.is_active
     AND (c.customer_sku = p_customer_sku OR c.customer_barcode = p_customer_sku)
   ORDER BY (c.customer_sku = p_customer_sku) DESC, c.id LIMIT 1;
  IF ci.id IS NULL THEN
    RAISE EXCEPTION 'EDI_SKU_UNKNOWN: customer % code %', p_customer_id, p_customer_sku USING ERRCODE = '23503';
  END IF;
  v_tol := COALESCE(ci.price_tolerance_bps, 0);
  IF ci.expected_unit_price_micros IS NOT NULL THEN
    v_exp := ci.expected_unit_price_micros; v_src := 'CUSTOMER_ITEM_CODE';
  ELSE
    SELECT r.unit_price_micros, r.price_source INTO v_exp, v_src
      FROM ledger.resolve_item_price(p_tenant_id, p_customer_id, ci.item_id, p_date, p_qty_scaled4, ci.uom_name) r;
  END IF;
  IF v_exp IS NULL THEN
    RETURN QUERY SELECT ci.item_id, NULL::bigint, 'NONE'::text, NULL::bigint, v_tol, true;
    RETURN;
  END IF;
  v_dif := abs(p_unit_price_micros::numeric - v_exp);
  RETURN QUERY SELECT ci.item_id, v_exp, v_src,
    CASE WHEN v_exp = 0 THEN NULL ELSE ledger._r4a_rdiv(v_dif * 10000, v_exp) END,
    v_tol, v_dif * 10000 > v_tol::numeric * v_exp;
END;
$$;

-- ---------------------------------------------------------------------------
-- E. Cut-off views (R4-ADJ-04). security_invoker: RLS of the reader applies.
-- ---------------------------------------------------------------------------
-- 200 delivery lines not yet invoiced/credited. NON_SALE_DELIVERY series are excluded; quantities
-- linked (either direction) to finalized 305/310/320/340/345/210 lines are netted off.
CREATE VIEW ledger.v_unbilled_deliveries WITH (security_invoker = true) AS
SELECT d.tenant_id, d.id AS document_id, d.doc_no, d.doc_date, d.customer_id,
       dl.id AS line_id, dl.line_no, dl.item_id,
       abs(COALESCE(dl.base_qty_scaled4, dl.quantity_scaled4))                       AS delivered_qty_scaled4,
       COALESCE(b.billed, 0)                                                         AS billed_qty_scaled4,
       abs(COALESCE(dl.base_qty_scaled4, dl.quantity_scaled4)) - COALESCE(b.billed, 0) AS unbilled_qty_scaled4,
       CASE WHEN COALESCE(dl.base_qty_scaled4, dl.quantity_scaled4) = 0 THEN 0
            ELSE round(abs(dl.line_total_ex_vat_agorot)::numeric
                       * (abs(COALESCE(dl.base_qty_scaled4, dl.quantity_scaled4)) - COALESCE(b.billed, 0))
                       / abs(COALESCE(dl.base_qty_scaled4, dl.quantity_scaled4)))::bigint END AS unbilled_amount_agorot
  FROM ledger.documents d
  JOIN ledger.document_series s ON s.tenant_id = d.tenant_id AND s.id = d.series_id
  JOIN ledger.document_lines dl ON dl.tenant_id = d.tenant_id AND dl.document_id = d.id
  LEFT JOIN LATERAL (
    SELECT sum(COALESCE(lk.linked_qty_scaled4, abs(COALESCE(ol.base_qty_scaled4, ol.quantity_scaled4)))) AS billed
      FROM ledger.document_line_links lk
      JOIN ledger.document_lines ol ON ol.tenant_id = lk.tenant_id
       AND ol.id = CASE WHEN lk.source_line_id = dl.id THEN lk.target_line_id ELSE lk.source_line_id END
      JOIN ledger.documents od ON od.tenant_id = ol.tenant_id AND od.id = ol.document_id
     WHERE lk.tenant_id = dl.tenant_id AND (lk.source_line_id = dl.id OR lk.target_line_id = dl.id)
       AND lk.link_kind IN ('FULFILLMENT','CONSOLIDATION','CREDIT_AGAINST','RETURN_AGAINST','CORRECTION')
       AND od.doc_type IN ('305','310','320','340','345','210') AND od.status = 'FINALIZED') b ON true
 WHERE d.doc_type = '200' AND d.status = 'FINALIZED' AND s.series_purpose <> 'NON_SALE_DELIVERY'
   AND abs(COALESCE(dl.base_qty_scaled4, dl.quantity_scaled4)) - COALESCE(b.billed, 0) > 0;

-- Goods received (600) and returned (610) less what finalized 700 invoices cleared from GRNI_CLEARING.
-- The cleared amount is computed exactly as _r4a_grni_clear_700() posts it (per link, ROUND_HALF_UP),
-- so SUM(unbilled_value_agorot) equals the GRNI_CLEARING balance in PERPETUAL mode to the agora.
CREATE VIEW ledger.v_grni_unbilled_receipts WITH (security_invoker = true) AS
WITH rc AS (
  SELECT d.tenant_id, d.id AS document_id, d.doc_type, d.doc_no, d.doc_date, d.supplier_id,
         dl.id AS line_id, dl.line_no, dl.item_id,
         COALESCE(dl.base_qty_scaled4, dl.quantity_scaled4) AS qty_scaled4,
         (SELECT COALESCE(sum(m.total_cost_agorot), 0) FROM ledger.inventory_movements m
           WHERE m.tenant_id = dl.tenant_id AND m.source_document_line_id = dl.id
             AND m.movement_kind IN ('PURCHASE_RECEIPT_600','PURCHASE_RETURN_610')) AS received_value_agorot,
         (SELECT COALESCE(sum(m.total_cost_agorot), 0) FROM ledger.inventory_movements m
           WHERE m.tenant_id = dl.tenant_id AND m.source_document_line_id = dl.id AND m.qty_delta_scaled4 > 0) AS in_value_agorot
    FROM ledger.documents d
    JOIN ledger.document_lines dl ON dl.tenant_id = d.tenant_id AND dl.document_id = d.id
   WHERE d.doc_type IN ('600','610') AND d.status = 'FINALIZED' AND dl.import_case_id IS NULL
     AND EXISTS (SELECT 1 FROM ledger.inventory_movements m WHERE m.tenant_id = dl.tenant_id AND m.source_document_line_id = dl.id
                    AND m.movement_kind IN ('PURCHASE_RECEIPT_600','PURCHASE_RETURN_610'))
)
SELECT rc.tenant_id, rc.document_id, rc.doc_type, rc.doc_no, rc.doc_date, rc.supplier_id, rc.line_id, rc.line_no, rc.item_id,
       rc.qty_scaled4, rc.received_value_agorot,
       COALESCE(cl.cleared_qty, 0)   AS invoiced_qty_scaled4,
       COALESCE(cl.cleared_value, 0) AS invoiced_value_agorot,
       rc.received_value_agorot - COALESCE(cl.cleared_value, 0) AS unbilled_value_agorot
  FROM rc
  LEFT JOIN LATERAL (
    SELECT sum(x.q) AS cleared_qty,
           sum(round(rc.in_value_agorot::numeric * x.q / abs(rc.qty_scaled4))::bigint) AS cleared_value
      FROM (SELECT LEAST(abs(il.base_qty_scaled4), sl.inventory_moved_qty_scaled4,
                         COALESCE(lk.linked_qty_scaled4, sl.inventory_moved_qty_scaled4)) AS q
              FROM ledger.document_line_links lk
              JOIN ledger.document_lines sl ON sl.tenant_id = lk.tenant_id AND sl.id = rc.line_id
              JOIN ledger.document_lines il ON il.tenant_id = lk.tenant_id
               AND il.id = CASE WHEN lk.source_line_id = rc.line_id THEN lk.target_line_id ELSE lk.source_line_id END
              JOIN ledger.documents idoc ON idoc.tenant_id = il.tenant_id AND idoc.id = il.document_id
              JOIN ledger.items i ON i.tenant_id = il.tenant_id AND i.id = il.item_id
             WHERE lk.tenant_id = rc.tenant_id AND (lk.source_line_id = rc.line_id OR lk.target_line_id = rc.line_id)
               AND lk.link_kind = 'FULFILLMENT' AND idoc.doc_type = '700' AND idoc.status = 'FINALIZED'
               AND i.item_kind IN ('STOCK','PRE_ASSEMBLED_KIT') AND il.import_case_id IS NULL
               AND rc.doc_type = '600' AND COALESCE(sl.inventory_moved_qty_scaled4, 0) > 0) x) cl ON true;

-- ---------------------------------------------------------------------------
-- E2. M100 (R4-ADJ-17): a VIRTUAL_KIT sold in the year gets a pass-through row (0 qty / 0 cost) so
--     D110[1259] -> M100[1455] always resolves. Replaces the 0043 body (Pack A's own function).
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.m100_inventory_rows(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS TABLE (item_id UUID, internal_sku TEXT, item_name TEXT, valuation_pool TEXT, qty_scaled4 BIGINT,
               unit_cost_agorot BIGINT, total_value_agorot BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_start DATE; v_end DATE; r RECORD;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT start_date, end_date INTO v_start, v_end FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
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
  SELECT x.item_id, x.internal_sku, x.item_name, x.valuation_pool, x.qty_scaled4, x.unit_cost_agorot, x.total_value_agorot FROM (
    SELECT v.item_id, i.internal_sku::text AS internal_sku, i.item_name::text AS item_name, v.valuation_pool, v.qty_scaled4,
           CASE WHEN v.qty_scaled4 > 0 THEN ledger._r4a_rdiv(v.total_value_agorot::numeric * 10000, v.qty_scaled4) ELSE 0 END AS unit_cost_agorot,
           v.total_value_agorot
      FROM ledger.inventory_valuation_asof(p_tenant_id, v_end) v
      JOIN ledger.items i ON i.tenant_id = p_tenant_id AND i.id = v.item_id
    UNION ALL
    SELECT i.id, i.internal_sku::text, i.item_name::text, 'NON_BONDED'::text, 0::bigint, 0::bigint, 0::bigint
      FROM ledger.items i
     WHERE i.tenant_id = p_tenant_id AND i.item_kind = 'VIRTUAL_KIT'
       AND EXISTS (SELECT 1 FROM ledger.document_lines dl JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id
                    WHERE dl.tenant_id = p_tenant_id AND dl.item_id = i.id AND d.status = 'FINALIZED'
                      AND d.doc_date BETWEEN v_start AND v_end)) x
   ORDER BY x.internal_sku, x.valuation_pool;
END;
$$;

-- ---------------------------------------------------------------------------
-- E3. Register Pack A's advisory locks in the canonical lock order (insert-only).
-- ---------------------------------------------------------------------------
INSERT INTO ledger._r4_lock_order (rank, object, lock_mode, order_by, helper) VALUES
  (18, 'pg_advisory_xact_lock(INVPIC: tenant) — periodic closing slot', 'ADVISORY XACT', 'tenant_id', 'post_periodic_closing_inventory'),
  (19, 'pg_advisory_xact_lock(R4A_FAM: tenant) — item_families edits (after the edited row)', 'ADVISORY XACT', 'tenant_id', 'tg_r4a_family_cycle'),
  (19, 'pg_advisory_xact_lock(R4A_BOM: tenant) — item_components edits (after the edited row)', 'ADVISORY XACT', 'tenant_id', 'tg_r4a_bom_cycle')
ON CONFLICT DO NOTHING;

-- ---------------------------------------------------------------------------
-- F. Ownership + EXECUTE / SELECT
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.tg_r4a_item_freeze()', 'ledger.tg_r4a_warehouse_freeze()', 'ledger.tg_r4a_uom_freeze()',
    'ledger.tg_r4a_family_cycle()', 'ledger.tg_r4a_bom_cycle()',
    'ledger.resolve_item_price(uuid,uuid,uuid,date,bigint,text)',
    'ledger.edi_price_check(uuid,uuid,text,bigint,date,bigint)', 'ledger.m100_inventory_rows(uuid,uuid)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
  END LOOP;
  FOREACH f IN ARRAY ARRAY['ledger.resolve_item_price(uuid,uuid,uuid,date,bigint,text)',
                           'ledger.edi_price_check(uuid,uuid,text,bigint,date,bigint)'] LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post', f);
  END LOOP;
END $$;

REVOKE ALL ON ledger.v_unbilled_deliveries, ledger.v_grni_unbilled_receipts FROM PUBLIC;
GRANT SELECT ON ledger.v_unbilled_deliveries, ledger.v_grni_unbilled_receipts
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
