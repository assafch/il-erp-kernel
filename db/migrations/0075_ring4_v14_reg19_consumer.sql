-- ============================================================================
-- 0075 — Ring 4 v1.4 regulatory appendix: REG-19 consumer protection
--        (#84 item_consumer_labeling, #85 item_shrinkflation_events, #92 consumer_cancellation_requests,
--         #93 consumer_price_history, items REG-19 columns, price_lists.is_b2c_consumer;
--         spec §5.2 #6, torture test §5.3 #50)
--
-- Owns:
--   ledger.r4_validate_consumer_label(payload, storage_required) -> text[]   IsraeliConsumerGoodsLabelV1 (Draft 2020-12)
--   trg_r4r_consumer_label_guard on #84                     -> CONSUMER_LABEL_SCHEMA_INVALID (23514, every failing path listed)
--   tg_items_shrinkflation_guard on items                   -> #85 row + 6-month FRONT disclosure, 'חדש' blocked in the window
--   ledger.r4_record_net_content_change(tenant, item, new_value, first_market_date, disclosure_text)
--   ledger.r4_register_replacement_item(tenant, payload, first_market_date, disclosure_text)   smaller replacement SKU
--   tg_consumer_cancellation_set_deadline / tg_consumer_cancellation_window_and_exception_guard on #92
--   ledger.r4_register_consumer_cancellation(tenant, payload) / r4_decide_consumer_cancellation(tenant, id, status, payload)
--   tg_consumer_price_history_guard on #93 (server-side 30-day lowest regular price) -> CONSUMER_DECEPTIVE_SALE_PRICE
--   ledger.r4_record_consumer_price(tenant, payload)
--   ledger.v_b2c_catalog_prices(tenant, as_of)               consumer price + unit-of-measure price in whole agorot
-- Shared objects touched: a new trigger on ledger.items (Pack A table) — merge hazard, listed in the report.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- §1 IsraeliConsumerGoodsLabelV1 validator (spec §5.2 #6 JSON Schema, Draft 2020-12, additionalProperties: false)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_validate_consumer_label(p JSONB, p_storage_required BOOLEAN DEFAULT false)
RETURNS TEXT[]
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  e TEXT[] := '{}';
  k TEXT;
  -- key -> [min, max, nullable]
  v_str CONSTANT JSONB := '{
    "product_name_he": [2,120,false], "manufacturer_name_he": [2,100,false], "manufacturer_address_he": [5,180,false],
    "importer_name_he": [2,100,false], "importer_address_he": [5,180,false], "country_of_origin_he": [2,60,false],
    "ingredients_he": [2,2000,false], "usage_instructions_he": [3,2000,false], "storage_instructions_he": [2,1000,true],
    "safety_warnings_he": [2,2000,false], "shrinkflation_banner_he": [5,160,true]}';
  v_req CONSTANT TEXT[] := ARRAY['product_name_he','product_category','manufacturer_name_he','manufacturer_address_he','importer_name_he',
    'importer_address_he','country_of_origin_he','net_content_value','net_content_unit','ingredients_he','usage_instructions_he',
    'safety_warnings_he','unit_price_basis'];
  v JSONB; s TEXT;
BEGIN
  IF p IS NULL OR jsonb_typeof(p) <> 'object' THEN RETURN ARRAY['$: must be an object']; END IF;
  FOR k IN SELECT jsonb_object_keys(p) LOOP
    IF NOT (k = ANY (v_req) OR v_str ? k) THEN e := e || format('$.%s: additional property not allowed', k); END IF;
  END LOOP;
  FOREACH k IN ARRAY v_req LOOP
    IF NOT p ? k THEN e := e || format('$.%s: required', k); END IF;
  END LOOP;
  FOR k IN SELECT jsonb_object_keys(v_str) LOOP
    CONTINUE WHEN NOT p ? k;
    v := p->k;
    IF jsonb_typeof(v) = 'null' AND (v_str->k->>2)::boolean THEN CONTINUE; END IF;
    IF jsonb_typeof(v) <> 'string' THEN e := e || format('$.%s: must be a string', k); CONTINUE; END IF;
    s := v #>> '{}';
    IF char_length(s) < (v_str->k->>0)::int OR char_length(s) > (v_str->k->>1)::int THEN
      e := e || format('$.%s: length %s outside %s..%s', k, char_length(s), v_str->k->>0, v_str->k->>1);
    END IF;
    -- "pattern": "\\S" — at least one character that is not white space (NBSP / zero-width count as white space here)
    IF k <> 'shrinkflation_banner_he' AND s !~ '[^[:space:] ​‌‍⁠﻿]' THEN
      e := e || format('$.%s: blank', k);
    END IF;
  END LOOP;
  IF p ? 'product_category' AND COALESCE(p->>'product_category', '') NOT IN ('GENERAL','CHEMICAL','CLEANING','COSMETICS','FOOD','OTHER') THEN
    e := e || text '$.product_category: not in enum';
  END IF;
  IF p ? 'net_content_unit' AND COALESCE(p->>'net_content_unit', '') NOT IN ('ML','L','G','KG','UNIT','TABS') THEN
    e := e || text '$.net_content_unit: not in enum';
  END IF;
  IF p ? 'unit_price_basis' AND COALESCE(p->>'unit_price_basis', '') NOT IN ('PER_100ML','PER_100G','PER_1L','PER_1KG','PER_UNIT') THEN
    e := e || text '$.unit_price_basis: not in enum';
  END IF;
  IF p ? 'net_content_value' AND (jsonb_typeof(p->'net_content_value') <> 'number'
       OR (p->>'net_content_value')::numeric <= 0 OR (p->>'net_content_value')::numeric > 1000000) THEN
    e := e || text '$.net_content_value: number in (0, 1000000] required';
  END IF;
  -- unit <-> price basis (same rule as the items CHECK): ML + PER_100G is refused
  IF p ? 'net_content_unit' AND p ? 'unit_price_basis' AND NOT (
       (p->>'net_content_unit' IN ('ML','L') AND p->>'unit_price_basis' IN ('PER_100ML','PER_1L'))
    OR (p->>'net_content_unit' IN ('G','KG') AND p->>'unit_price_basis' IN ('PER_100G','PER_1KG'))
    OR (p->>'net_content_unit' IN ('UNIT','TABS') AND p->>'unit_price_basis' = 'PER_UNIT')) THEN
    e := e || format('$.unit_price_basis: %s does not fit net_content_unit %s', p->>'unit_price_basis', p->>'net_content_unit');
  END IF;
  -- allOf[0]: CHEMICAL / CLEANING / COSMETICS (or a #73 / #83 record) -> storage_instructions_he required, non-null
  IF (p->>'product_category' IN ('CHEMICAL','CLEANING','COSMETICS') OR p_storage_required)
     AND (NOT p ? 'storage_instructions_he' OR jsonb_typeof(p->'storage_instructions_he') <> 'string') THEN
    e := e || text '$.storage_instructions_he: required for chemical / cleaning / cosmetic products';
  END IF;
  RETURN e;
END;
$$;

CREATE FUNCTION ledger._r4r_has_new_claim(p TEXT)
RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$ SELECT COALESCE(p ~ '(^|[^א-ת])(ה|ו|ב|ש)?חדש(ה|ים|ות)?([^א-ת]|$)', false) $$;

CREATE FUNCTION ledger.tg_r4r_consumer_label_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_item RECORD;
  v_storage BOOLEAN;
  e TEXT[];
BEGIN
  SELECT net_content_value, net_content_unit, unit_price_basis, shrinkflation_disclosure_until INTO v_item
    FROM ledger.items WHERE tenant_id = NEW.tenant_id AND id = NEW.item_id;
  v_storage := EXISTS (SELECT 1 FROM ledger.item_chemical_compliance c WHERE c.tenant_id = NEW.tenant_id AND c.item_id = NEW.item_id)
            OR EXISTS (SELECT 1 FROM ledger.item_cosmetic_compliance c WHERE c.tenant_id = NEW.tenant_id AND c.item_id = NEW.item_id);
  e := ledger.r4_validate_consumer_label(NEW.hebrew_label_payload, v_storage);
  IF v_item.net_content_unit IS NOT NULL AND (NEW.hebrew_label_payload->>'net_content_unit' IS DISTINCT FROM v_item.net_content_unit
       OR (NEW.hebrew_label_payload->>'net_content_value')::numeric IS DISTINCT FROM v_item.net_content_value
       OR NEW.hebrew_label_payload->>'unit_price_basis' IS DISTINCT FROM v_item.unit_price_basis) THEN
    e := e || format('$.net_content_*: label %s %s / %s differs from the item master %s %s / %s',
                     NEW.hebrew_label_payload->>'net_content_value', NEW.hebrew_label_payload->>'net_content_unit',
                     NEW.hebrew_label_payload->>'unit_price_basis', v_item.net_content_value, v_item.net_content_unit, v_item.unit_price_basis);
  END IF;
  IF v_item.shrinkflation_disclosure_until IS NOT NULL AND CURRENT_DATE <= v_item.shrinkflation_disclosure_until THEN
    IF jsonb_typeof(NEW.hebrew_label_payload->'shrinkflation_banner_he') IS DISTINCT FROM 'string' THEN
      e := e || format('$.shrinkflation_banner_he: FRONT disclosure required until %s', v_item.shrinkflation_disclosure_until);
    END IF;
    IF ledger._r4r_has_new_claim(NEW.hebrew_label_payload::text) THEN
      e := e || format('$: the claim "חדש" is forbidden until %s (shrinkflation window)', v_item.shrinkflation_disclosure_until);
    END IF;
  END IF;
  IF cardinality(e) > 0 THEN
    RAISE EXCEPTION 'CONSUMER_LABEL_SCHEMA_INVALID: %', array_to_string(e, '; ') USING ERRCODE = '23514';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_consumer_label_guard BEFORE INSERT OR UPDATE ON ledger.item_consumer_labeling
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_consumer_label_guard();
ALTER TABLE ledger.item_consumer_labeling ENABLE ALWAYS TRIGGER trg_r4r_consumer_label_guard;

-- ---------------------------------------------------------------------------
-- §2 Shrinkflation (#85). A reduction is only accepted through r4_record_net_content_change(), which supplies the
--    market-launch date of the smaller pack (session flag) — the trigger never anchors the window to the edit date.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4r_net_content_base(p_value NUMERIC, p_unit TEXT)
RETURNS NUMERIC
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$ SELECT CASE WHEN p_unit IN ('L','KG') THEN p_value * 1000 ELSE p_value END $$;

CREATE FUNCTION ledger._r4r_net_content_family(p_unit TEXT)
RETURNS TEXT
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$ SELECT CASE WHEN p_unit IN ('ML','L') THEN 'ML' WHEN p_unit IN ('G','KG') THEN 'G' ELSE p_unit END $$;

-- the reduction a row represents (NULL when it is not a shrink): an UPDATE to less content, or a new SKU that
-- replaces an item of the same unit family with less content. Values in the smaller unit (ML / G), scaled by 10^4.
CREATE FUNCTION ledger._r4r_shrink_of(p_tenant_id UUID, p_old_val NUMERIC, p_old_unit TEXT, p_new_val NUMERIC, p_new_unit TEXT,
                                      OUT old_s4 BIGINT, OUT new_s4 BIGINT, OUT unit TEXT, OUT bps INTEGER)
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF p_old_val IS NULL OR p_new_val IS NULL
     OR ledger._r4r_net_content_family(p_old_unit) IS DISTINCT FROM ledger._r4r_net_content_family(p_new_unit)
     OR ledger._r4r_net_content_base(p_new_val, p_new_unit) >= ledger._r4r_net_content_base(p_old_val, p_old_unit) THEN
    RETURN;
  END IF;
  unit   := ledger._r4r_net_content_family(p_new_unit);
  old_s4 := round(ledger._r4r_net_content_base(p_old_val, p_old_unit) * 10000)::bigint;
  new_s4 := round(ledger._r4r_net_content_base(p_new_val, p_new_unit) * 10000)::bigint;
  bps    := round(((old_s4 - new_s4)::numeric / old_s4::numeric) * 10000)::integer;
END;
$$;

CREATE FUNCTION ledger._r4r_shrink_base(p_new ledger.items, p_old ledger.items, p_op TEXT, OUT old_val NUMERIC, OUT old_unit TEXT, OUT replaced UUID)
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF p_op = 'UPDATE' THEN
    old_val := p_old.net_content_value; old_unit := p_old.net_content_unit;
  ELSIF p_new.replaces_item_id IS NOT NULL THEN
    SELECT i.net_content_value, i.net_content_unit INTO old_val, old_unit
      FROM ledger.items i WHERE i.tenant_id = p_new.tenant_id AND i.id = p_new.replaces_item_id;
    replaced := p_new.replaces_item_id;
  END IF;
END;
$$;

-- BEFORE: a reduction needs the launch date; the item carries the window; "חדש" is blocked inside it; the window never shrinks
CREATE FUNCTION ledger.tg_items_shrinkflation_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE b RECORD; s RECORD; v_fmd DATE; v_until DATE;
BEGIN
  b := ledger._r4r_shrink_base(NEW, CASE WHEN TG_OP = 'UPDATE' THEN OLD END, TG_OP);
  s := ledger._r4r_shrink_of(NEW.tenant_id, b.old_val, b.old_unit, NEW.net_content_value, NEW.net_content_unit);
  IF s.old_s4 IS NOT NULL THEN
    v_fmd := NULLIF((CASE WHEN pg_has_role(current_user, 'il_erp_guard', 'MEMBER') THEN current_setting('ledger.r4r_first_market_date', true) END), '')::date;
    IF v_fmd IS NULL THEN
      RAISE EXCEPTION 'SHRINKFLATION_FIRST_MARKET_DATE_REQUIRED: reducing % from % % to % % needs the market-launch date (ledger.r4_record_net_content_change)',
        NEW.internal_sku, b.old_val, b.old_unit, NEW.net_content_value, NEW.net_content_unit USING ERRCODE = '23514';
    END IF;
    v_until := (v_fmd + INTERVAL '6 months')::date;
    NEW.previous_net_content_value := b.old_val;
    NEW.shrinkflation_disclosure_until := GREATEST(COALESCE(NEW.shrinkflation_disclosure_until, v_until), v_until);
  END IF;
  IF NEW.shrinkflation_disclosure_until IS NOT NULL AND CURRENT_DATE <= NEW.shrinkflation_disclosure_until
     AND ledger._r4r_has_new_claim(array_to_string(NEW.label_marketing_claims, ' ')) THEN
    RAISE EXCEPTION 'SHRINKFLATION_NEW_CLAIM_FORBIDDEN: % may not claim "חדש" until %', NEW.internal_sku, NEW.shrinkflation_disclosure_until
      USING ERRCODE = '23514';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.shrinkflation_disclosure_until IS NOT NULL
     AND (NEW.shrinkflation_disclosure_until IS NULL OR NEW.shrinkflation_disclosure_until < OLD.shrinkflation_disclosure_until) THEN
    RAISE EXCEPTION 'SHRINKFLATION_WINDOW_SHORTENED: % disclosure window cannot move back from %', NEW.internal_sku, OLD.shrinkflation_disclosure_until
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER tg_items_shrinkflation_guard BEFORE INSERT OR UPDATE OF net_content_value, net_content_unit, label_marketing_claims,
  shrinkflation_disclosure_until, replaces_item_id ON ledger.items
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_items_shrinkflation_guard();
ALTER TABLE ledger.items ENABLE ALWAYS TRIGGER tg_items_shrinkflation_guard;

-- AFTER: the item row exists (FK) and carries the new content — log #85 and put the disclosure on the front of the #84 label
-- (the label trigger then re-validates the whole payload against the updated item master).
CREATE FUNCTION ledger.tg_r4r_items_shrink_record()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE b RECORD; s RECORD; v_fmd DATE; v_text TEXT;
BEGIN
  b := ledger._r4r_shrink_base(NEW, CASE WHEN TG_OP = 'UPDATE' THEN OLD END, TG_OP);
  s := ledger._r4r_shrink_of(NEW.tenant_id, b.old_val, b.old_unit, NEW.net_content_value, NEW.net_content_unit);
  IF s.old_s4 IS NULL THEN RETURN NULL; END IF;
  v_fmd := (CASE WHEN pg_has_role(current_user, 'il_erp_guard', 'MEMBER') THEN current_setting('ledger.r4r_first_market_date', true) END)::date;
  v_text := COALESCE(NULLIF((CASE WHEN pg_has_role(current_user, 'il_erp_guard', 'MEMBER') THEN current_setting('ledger.r4r_shrink_text', true) END), ''),
              left(format('שימו לב: תכולת המוצר הוקטנה מ-%s %s ל-%s %s (%s%%)', trim_scale(b.old_val), b.old_unit,
                          trim_scale(NEW.net_content_value), NEW.net_content_unit, round(s.bps / 100.0, 2)), 120));
  INSERT INTO ledger.item_shrinkflation_events (tenant_id, item_id, replaced_item_id, old_net_content_scaled4, new_net_content_scaled4,
                                                net_content_unit, disclosed_reduction_pct_bps, first_market_date, banner_placement,
                                                disclosure_text_he, disclosure_until)
  VALUES (NEW.tenant_id, NEW.id, b.replaced, s.old_s4, s.new_s4, s.unit, s.bps, v_fmd, 'FRONT', v_text, (v_fmd + INTERVAL '6 months')::date);
  UPDATE ledger.item_consumer_labeling l
     SET hebrew_label_payload = l.hebrew_label_payload || jsonb_build_object('shrinkflation_banner_he', v_text,
           'net_content_value', NEW.net_content_value, 'net_content_unit', NEW.net_content_unit, 'unit_price_basis', NEW.unit_price_basis)
   WHERE l.tenant_id = NEW.tenant_id AND l.item_id = NEW.id;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_r4r_items_shrink_record AFTER INSERT OR UPDATE OF net_content_value, net_content_unit ON ledger.items
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_items_shrink_record();
ALTER TABLE ledger.items ENABLE ALWAYS TRIGGER trg_r4r_items_shrink_record;

CREATE FUNCTION ledger.r4_record_net_content_change(p_tenant_id UUID, p_item_id UUID, p_new_value NUMERIC, p_first_market_date DATE,
                                                    p_disclosure_text_he TEXT DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_ev UUID;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_first_market_date IS NULL THEN
    RAISE EXCEPTION 'SHRINKFLATION_FIRST_MARKET_DATE_REQUIRED: market-launch date of the reduced pack' USING ERRCODE = '23514';
  END IF;
  PERFORM set_config('ledger.r4r_first_market_date', p_first_market_date::text, true);
  PERFORM set_config('ledger.r4r_shrink_text', COALESCE(p_disclosure_text_he, ''), true);
  UPDATE ledger.items SET net_content_value = p_new_value WHERE tenant_id = p_tenant_id AND id = p_item_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ITEM_NOT_FOUND: %', p_item_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM set_config('ledger.r4r_first_market_date', '', true);
  PERFORM set_config('ledger.r4r_shrink_text', '', true);
  SELECT id INTO v_ev FROM ledger.item_shrinkflation_events WHERE tenant_id = p_tenant_id AND item_id = p_item_id
   ORDER BY detected_at DESC, id DESC LIMIT 1;
  PERFORM ledger.append_audit_event(p_tenant_id, 'ITEM_NET_CONTENT_CHANGED', 'items', p_item_id, v_actor, NULL, NULL,
    jsonb_build_object('new_value', p_new_value, 'first_market_date', p_first_market_date, 'shrinkflation_event_id', v_ev));
  RETURN v_ev;
END;
$$;

-- a smaller replacement SKU (replaces_item_id) is a shrink too: registered only through this RPC, which supplies the launch date
CREATE FUNCTION ledger.r4_register_replacement_item(p_tenant_id UUID, p_payload JSONB, p_first_market_date DATE, p_disclosure_text_he TEXT DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_id UUID;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_first_market_date IS NULL THEN
    RAISE EXCEPTION 'SHRINKFLATION_FIRST_MARKET_DATE_REQUIRED: market-launch date of the replacement pack' USING ERRCODE = '23514';
  END IF;
  IF (p_payload->>'replaces_item_id') IS NULL THEN
    RAISE EXCEPTION 'REPLACEMENT_ITEM_REQUIRED: payload.replaces_item_id' USING ERRCODE = '23514';
  END IF;
  PERFORM set_config('ledger.r4r_first_market_date', p_first_market_date::text, true);
  PERFORM set_config('ledger.r4r_shrink_text', COALESCE(p_disclosure_text_he, ''), true);
  INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, net_content_value, net_content_unit, unit_price_basis, replaces_item_id)
  VALUES (p_tenant_id, p_payload->>'internal_sku', p_payload->>'item_name', COALESCE(p_payload->>'item_kind', 'STOCK'),
          (p_payload->>'net_content_value')::numeric, p_payload->>'net_content_unit', p_payload->>'unit_price_basis',
          (p_payload->>'replaces_item_id')::uuid)
  RETURNING id INTO v_id;
  PERFORM set_config('ledger.r4r_first_market_date', '', true);
  PERFORM set_config('ledger.r4r_shrink_text', '', true);
  PERFORM ledger.append_audit_event(p_tenant_id, 'ITEM_REPLACEMENT_REGISTERED', 'items', v_id, v_actor, NULL, NULL,
    jsonb_build_object('replaces_item_id', p_payload->>'replaces_item_id', 'first_market_date', p_first_market_date));
  RETURN v_id;
END;
$$;

-- ---------------------------------------------------------------------------
-- §3 #92 consumer cancellations (spec trigger names)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_consumer_cancellation_set_deadline()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.refund_deadline_date := ((NEW.cancellation_received_at AT TIME ZONE 'Asia/Jerusalem')::date + 14);
    IF NEW.statutory_cancel_deadline IS NULL THEN
      NEW.statutory_cancel_deadline := CASE WHEN COALESCE(NEW.cancellation_window_kind, 'STANDARD_14D') = 'EXTENDED_4M'
                                            THEN (NEW.delivery_or_disclosure_date + INTERVAL '4 months')::date
                                            ELSE NEW.delivery_or_disclosure_date + 14 END;
    END IF;
  ELSE
    NEW.refund_deadline_date := OLD.refund_deadline_date;  -- computed once, never edited
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER tg_consumer_cancellation_set_deadline BEFORE INSERT OR UPDATE ON ledger.consumer_cancellation_requests
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_consumer_cancellation_set_deadline();
ALTER TABLE ledger.consumer_cancellation_requests ENABLE ALWAYS TRIGGER tg_consumer_cancellation_set_deadline;

CREATE FUNCTION ledger.tg_consumer_cancellation_window_and_exception_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_received DATE := (NEW.cancellation_received_at AT TIME ZONE 'Asia/Jerusalem')::date;
  v_kind TEXT;
  v_doc RECORD;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD.status IN ('REFUNDED','REJECTED','REJECTED_STATUTORY_EXCEPTION','REJECTED_OUT_OF_WINDOW') THEN
      RAISE EXCEPTION 'CONSUMER_CANCEL_TERMINAL: cancellation % is already %', OLD.cancellation_no, OLD.status USING ERRCODE = '42501';
    END IF;
    IF (NEW.source_document_id, NEW.source_sale_line_id, NEW.customer_id, NEW.sale_date, NEW.cancellation_window_kind,
        NEW.extended_eligibility_class, NEW.delivery_or_disclosure_date, NEW.statutory_cancel_deadline, NEW.cancellation_received_at,
        NEW.deal_total_inc_vat_agorot)
       IS DISTINCT FROM
       (OLD.source_document_id, OLD.source_sale_line_id, OLD.customer_id, OLD.sale_date, OLD.cancellation_window_kind,
        OLD.extended_eligibility_class, OLD.delivery_or_disclosure_date, OLD.statutory_cancel_deadline, OLD.cancellation_received_at,
        OLD.deal_total_inc_vat_agorot) THEN
      RAISE EXCEPTION 'CONSUMER_CANCEL_FACTS_IMMUTABLE: the sale / window facts of % cannot change', OLD.cancellation_no USING ERRCODE = '42501';
    END IF;
  END IF;
  -- the sale: a FINALIZED consumer sale document of the same customer
  SELECT doc_type, status, customer_id INTO v_doc FROM ledger.documents WHERE tenant_id = NEW.tenant_id AND id = NEW.source_document_id;
  IF NOT FOUND OR v_doc.status <> 'FINALIZED' OR v_doc.doc_type NOT IN ('305','310','320') OR v_doc.customer_id IS DISTINCT FROM NEW.customer_id THEN
    RAISE EXCEPTION 'CONSUMER_CANCEL_SOURCE_INVALID: % is not a finalized sale to this customer', NEW.source_document_id USING ERRCODE = '23514';
  END IF;
  -- (1) window, Asia/Jerusalem
  IF v_received > NEW.statutory_cancel_deadline AND NEW.status IS DISTINCT FROM 'REJECTED_OUT_OF_WINDOW' THEN
    RAISE EXCEPTION 'CONSUMER_CANCEL_OUT_OF_WINDOW: received % after the % deadline %; only REJECTED_OUT_OF_WINDOW is allowed (got %)',
      v_received, NEW.cancellation_window_kind, NEW.statutory_cancel_deadline, NEW.status USING ERRCODE = '23514';
  END IF;
  -- (2) statutory exception, verified against the item actually sold on that line
  IF NEW.status = 'REJECTED_STATUTORY_EXCEPTION' THEN
    SELECT i.statutory_cancel_exception_kind INTO v_kind
      FROM ledger.document_lines l JOIN ledger.items i ON i.tenant_id = l.tenant_id AND i.id = l.item_id
     WHERE l.tenant_id = NEW.tenant_id AND l.document_id = NEW.source_document_id AND l.id = NEW.source_sale_line_id;
    IF NEW.source_sale_line_id IS NULL OR v_kind IS NULL OR NEW.non_cancellable_exception IS DISTINCT FROM v_kind
       OR NEW.product_statutory_cancel_exception_kind IS DISTINCT FROM v_kind OR ledger._r4r_is_blank(NEW.exception_evidence_ref) THEN
      RAISE EXCEPTION 'CONSUMER_STATUTORY_EXCEPTION_UNVERIFIED: line %, item exception %, claimed % / %, evidence %',
        NEW.source_sale_line_id, v_kind, NEW.non_cancellable_exception, NEW.product_statutory_cancel_exception_kind,
        CASE WHEN ledger._r4r_is_blank(NEW.exception_evidence_ref) THEN 'missing' ELSE 'present' END USING ERRCODE = '23514';
    END IF;
  END IF;
  IF NEW.cancellation_window_kind = 'EXTENDED_4M'
     AND (ledger._r4r_is_blank(NEW.conversation_evidence_ref) OR NEW.eligibility_proof_attachment_id IS NULL) THEN
    RAISE EXCEPTION 'CONSUMER_EXTENDED_WINDOW_EVIDENCE_REQUIRED: the 4-month window needs the conversation record and the eligibility proof'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.cancellation_reason_kind = 'REMORSE_NON_DEFECT'
     AND NEW.cancellation_fee_agorot > LEAST(round(NEW.deal_total_inc_vat_agorot * 0.05)::bigint, 10000) THEN
    RAISE EXCEPTION 'CONSUMER_CANCEL_FEE_EXCEEDS_CAP: fee % > LEAST(5%%, 100 ILS) = %', NEW.cancellation_fee_agorot,
      LEAST(round(NEW.deal_total_inc_vat_agorot * 0.05)::bigint, 10000) USING ERRCODE = '23514';
  END IF;
  IF NEW.status = 'REFUNDED' AND (NEW.refund_doc_id IS NULL OR ledger._r4r_is_blank(NEW.refund_payment_ref) OR NEW.refunded_at IS NULL
       OR (NEW.refunded_at AT TIME ZONE 'Asia/Jerusalem')::date > NEW.refund_deadline_date) THEN
    RAISE EXCEPTION 'CONSUMER_REFUND_EVIDENCE_OR_SLA: REFUNDED needs refund doc, payment ref and refunded_at on/before %', NEW.refund_deadline_date
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER tg_consumer_cancellation_window_and_exception_guard BEFORE INSERT OR UPDATE ON ledger.consumer_cancellation_requests
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_consumer_cancellation_window_and_exception_guard();
ALTER TABLE ledger.consumer_cancellation_requests ENABLE ALWAYS TRIGGER tg_consumer_cancellation_window_and_exception_guard;

CREATE FUNCTION ledger.r4_register_consumer_cancellation(p_tenant_id UUID, p_payload JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_id UUID; r ledger.consumer_cancellation_requests;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  r := jsonb_populate_record(NULL::ledger.consumer_cancellation_requests, p_payload);
  INSERT INTO ledger.consumer_cancellation_requests (tenant_id, cancellation_no, source_document_id, source_sale_line_id, customer_id, sale_date,
      cancellation_window_kind, extended_eligibility_class, conversation_evidence_ref, eligibility_proof_attachment_id, aliyah_date,
      delivery_or_disclosure_date, statutory_cancel_deadline, cancellation_received_at, cancellation_reason_kind, non_cancellable_exception,
      product_statutory_cancel_exception_kind, exception_evidence_ref, deal_total_inc_vat_agorot, cancellation_fee_agorot,
      refund_amount_agorot, refund_deadline_date, status, created_by)
  VALUES (p_tenant_id, r.cancellation_no, r.source_document_id, r.source_sale_line_id, r.customer_id, r.sale_date,
      COALESCE(r.cancellation_window_kind, 'STANDARD_14D'), r.extended_eligibility_class, r.conversation_evidence_ref,
      r.eligibility_proof_attachment_id, r.aliyah_date, r.delivery_or_disclosure_date, r.statutory_cancel_deadline,
      r.cancellation_received_at, r.cancellation_reason_kind, r.non_cancellable_exception, r.product_statutory_cancel_exception_kind,
      r.exception_evidence_ref, r.deal_total_inc_vat_agorot, COALESCE(r.cancellation_fee_agorot, 0), r.refund_amount_agorot,
      CURRENT_DATE /* replaced by tg_consumer_cancellation_set_deadline */, COALESCE(r.status, 'RECEIVED'), v_actor)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'CONSUMER_CANCELLATION_RECEIVED', 'consumer_cancellation_requests', v_id, v_actor, NULL, NULL,
    jsonb_build_object('cancellation_no', r.cancellation_no, 'status', COALESCE(r.status, 'RECEIVED')));
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.r4_decide_consumer_cancellation(p_tenant_id UUID, p_cancellation_id UUID, p_status TEXT, p_payload JSONB DEFAULT '{}')
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_old TEXT;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT status INTO v_old FROM ledger.consumer_cancellation_requests WHERE tenant_id = p_tenant_id AND id = p_cancellation_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONSUMER_CANCEL_NOT_FOUND: %', p_cancellation_id USING ERRCODE = 'P0002';
  END IF;
  UPDATE ledger.consumer_cancellation_requests
     SET status = p_status,
         cancellation_fee_agorot = COALESCE((p_payload->>'cancellation_fee_agorot')::bigint, cancellation_fee_agorot),
         refund_amount_agorot = COALESCE((p_payload->>'refund_amount_agorot')::bigint, refund_amount_agorot),
         non_cancellable_exception = COALESCE(p_payload->>'non_cancellable_exception', non_cancellable_exception),
         product_statutory_cancel_exception_kind = COALESCE(p_payload->>'product_statutory_cancel_exception_kind', product_statutory_cancel_exception_kind),
         exception_evidence_ref = COALESCE(p_payload->>'exception_evidence_ref', exception_evidence_ref),
         refund_doc_id = COALESCE((p_payload->>'refund_doc_id')::uuid, refund_doc_id),
         refund_payment_ref = COALESCE(p_payload->>'refund_payment_ref', refund_payment_ref),
         refunded_at = COALESCE((p_payload->>'refunded_at')::timestamptz, refunded_at)
   WHERE tenant_id = p_tenant_id AND id = p_cancellation_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'CONSUMER_CANCELLATION_DECIDED', 'consumer_cancellation_requests', p_cancellation_id, v_actor,
    NULL, NULL, jsonb_build_object('from', v_old, 'to', p_status));
END;
$$;

-- ---------------------------------------------------------------------------
-- §4 #93 price history: append-only, server-computed 30-day lowest regular price, deceptive promo blocked
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_consumer_price_history_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_b2c BOOLEAN; v_low BIGINT; v_days INTEGER;
BEGIN
  SELECT is_b2c_consumer INTO v_b2c FROM ledger.price_lists WHERE tenant_id = NEW.tenant_id AND id = NEW.price_list_id;
  IF NOT COALESCE(v_b2c, false) THEN
    RAISE EXCEPTION 'CONSUMER_PRICE_LIST_NOT_B2C: price list % is not a consumer (ILS, VAT-inclusive) list', NEW.price_list_id
      USING ERRCODE = '23514';
  END IF;
  -- REGULAR rows in force at any moment of [effective_from - 30 days, effective_from)
  WITH w AS (SELECT NEW.effective_from - INTERVAL '30 days' AS a, NEW.effective_from AS b),
       reg AS (
         SELECT h.price_inc_vat_agorot, GREATEST(h.effective_from, w.a) AS s,
                LEAST(COALESCE(h.effective_to, w.b), w.b,
                      COALESCE((SELECT min(n.effective_from) FROM ledger.consumer_price_history n
                                 WHERE n.tenant_id = h.tenant_id AND n.item_id = h.item_id AND n.price_list_id = h.price_list_id
                                   AND n.price_kind = 'REGULAR' AND n.effective_from > h.effective_from), w.b)) AS e
           FROM ledger.consumer_price_history h, w
          WHERE h.tenant_id = NEW.tenant_id AND h.item_id = NEW.item_id AND h.price_list_id = NEW.price_list_id
            AND h.price_kind = 'REGULAR' AND h.effective_from < w.b AND COALESCE(h.effective_to, 'infinity') > w.a)
  SELECT min(price_inc_vat_agorot) FILTER (WHERE e > s),
         COALESCE((SELECT count(DISTINCT d::date)::int FROM reg r2, generate_series(r2.s, r2.e - INTERVAL '1 second', INTERVAL '1 day') d
                    WHERE r2.e > r2.s), 0)
    INTO v_low, v_days FROM reg;
  NEW.prior_30d_lowest_regular_agorot := v_low;   -- server-side: a client value is ignored
  NEW.prior_regular_days_count := LEAST(COALESCE(v_days, 0), 30);
  IF NEW.price_kind = 'SALE_PROMO' AND (v_low IS NULL OR NEW.price_inc_vat_agorot >= v_low) THEN
    RAISE EXCEPTION 'CONSUMER_DECEPTIVE_SALE_PRICE: promo % agorot vs lowest regular price of the prior 30 days %',
      NEW.price_inc_vat_agorot, COALESCE(v_low::text, 'none') USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER tg_consumer_price_history_guard BEFORE INSERT ON ledger.consumer_price_history
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_consumer_price_history_guard();
ALTER TABLE ledger.consumer_price_history ENABLE ALWAYS TRIGGER tg_consumer_price_history_guard;
CREATE TRIGGER trg_r4r_consumer_price_history_append_only BEFORE UPDATE OR DELETE ON ledger.consumer_price_history
  FOR EACH ROW EXECUTE FUNCTION ledger._r4r_tg_append_only();
ALTER TABLE ledger.consumer_price_history ENABLE ALWAYS TRIGGER trg_r4r_consumer_price_history_append_only;

CREATE FUNCTION ledger.r4_record_consumer_price(p_tenant_id UUID, p_payload JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_id UUID;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.consumer_price_history (tenant_id, item_id, price_list_id, price_kind, price_inc_vat_agorot, effective_from, effective_to,
                                             promo_campaign_id, recorded_by)
  VALUES (p_tenant_id, (p_payload->>'item_id')::uuid, (p_payload->>'price_list_id')::uuid, p_payload->>'price_kind',
          (p_payload->>'price_inc_vat_agorot')::bigint, (p_payload->>'effective_from')::timestamptz, (p_payload->>'effective_to')::timestamptz,
          (p_payload->>'promo_campaign_id')::uuid, v_actor)
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;

-- ---------------------------------------------------------------------------
-- §5 v_b2c_catalog_prices: consumer price (ILS incl. VAT) + unit-of-measure price in whole agorot (ROUND_HALF_UP)
--    price source: the #93 row in force at p_as_of, else the consumer price list's own line.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.v_b2c_catalog_prices(p_tenant_id UUID, p_as_of TIMESTAMPTZ DEFAULT now())
RETURNS TABLE (item_id UUID, internal_sku TEXT, price_list_id UUID, price_source TEXT, price_kind TEXT, price_inc_vat_agorot BIGINT,
               net_content_value NUMERIC, net_content_unit TEXT, unit_price_basis TEXT, unit_price_agorot BIGINT,
               prior_30d_lowest_regular_agorot BIGINT, promo_is_lawful BOOLEAN)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  RETURN QUERY
  WITH lists AS (
    SELECT pl.id FROM ledger.price_lists pl
     WHERE pl.tenant_id = p_tenant_id AND pl.is_b2c_consumer AND COALESCE(pl.is_active, true)
       AND pl.effective_from <= p_as_of::date AND (pl.effective_to IS NULL OR pl.effective_to >= p_as_of::date)
  ), hist AS (
    SELECT DISTINCT ON (h.item_id, h.price_list_id) h.item_id, h.price_list_id, h.price_kind, h.price_inc_vat_agorot,
           h.prior_30d_lowest_regular_agorot
      FROM ledger.consumer_price_history h JOIN lists l ON l.id = h.price_list_id
     WHERE h.tenant_id = p_tenant_id AND h.effective_from <= p_as_of AND (h.effective_to IS NULL OR h.effective_to > p_as_of)
     ORDER BY h.item_id, h.price_list_id, (h.price_kind = 'SALE_PROMO') DESC, h.effective_from DESC, h.created_at DESC
  ), base AS (
    SELECT pli.item_id, pli.price_list_id, ledger.round_half_up_div(pli.unit_price_micros::numeric, 10000) AS agorot
      FROM ledger.price_list_items pli JOIN lists l ON l.id = pli.price_list_id
     WHERE pli.tenant_id = p_tenant_id AND COALESCE(pli.min_qty_scaled4, 0) <= 10000
  ), priced AS (
    SELECT COALESCE(h.item_id, b.item_id) AS item_id, COALESCE(h.price_list_id, b.price_list_id) AS price_list_id,
           CASE WHEN h.item_id IS NOT NULL THEN 'PRICE_HISTORY' ELSE 'PRICE_LIST' END AS src,
           COALESCE(h.price_kind, 'REGULAR') AS kind, COALESCE(h.price_inc_vat_agorot, b.agorot) AS agorot,
           h.prior_30d_lowest_regular_agorot AS low
      FROM hist h FULL JOIN (SELECT DISTINCT ON (base.item_id, base.price_list_id) * FROM base) b
        ON b.item_id = h.item_id AND b.price_list_id = h.price_list_id
  )
  SELECT p.item_id, i.internal_sku::text, p.price_list_id, p.src, p.kind, p.agorot, i.net_content_value, i.net_content_unit, i.unit_price_basis,
         CASE WHEN i.net_content_value IS NULL THEN NULL
              ELSE ledger.round_half_up_div(p.agorot::numeric * CASE i.unit_price_basis WHEN 'PER_100ML' THEN 100 WHEN 'PER_100G' THEN 100
                                                                                          WHEN 'PER_1L' THEN 1000 WHEN 'PER_1KG' THEN 1000 ELSE 1 END,
                                            ledger._r4r_net_content_base(i.net_content_value, i.net_content_unit)) END,
         p.low,
         CASE WHEN p.kind = 'SALE_PROMO' THEN p.low IS NOT NULL AND p.agorot < p.low ELSE NULL END
    FROM priced p JOIN ledger.items i ON i.tenant_id = p_tenant_id AND i.id = p.item_id
   ORDER BY i.internal_sku, p.price_list_id;
END;
$$;

-- ---------------------------------------------------------------------------
-- §6 Ownership / grants
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.r4_validate_consumer_label(jsonb,boolean)', 'ledger._r4r_has_new_claim(text)', 'ledger.tg_r4r_consumer_label_guard()',
    'ledger._r4r_net_content_base(numeric,text)', 'ledger._r4r_net_content_family(text)', 'ledger.tg_items_shrinkflation_guard()',
    'ledger.tg_r4r_items_shrink_record()', 'ledger._r4r_shrink_of(uuid,numeric,text,numeric,text)',
    'ledger._r4r_shrink_base(ledger.items,ledger.items,text)',
    'ledger.r4_record_net_content_change(uuid,uuid,numeric,date,text)', 'ledger.r4_register_replacement_item(uuid,jsonb,date,text)',
    'ledger.tg_consumer_cancellation_set_deadline()',
    'ledger.tg_consumer_cancellation_window_and_exception_guard()', 'ledger.r4_register_consumer_cancellation(uuid,jsonb)',
    'ledger.r4_decide_consumer_cancellation(uuid,uuid,text,jsonb)', 'ledger.tg_consumer_price_history_guard()',
    'ledger.r4_record_consumer_price(uuid,jsonb)', 'ledger.v_b2c_catalog_prices(uuid,timestamptz)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.tg_r4r_consumer_label_guard(), ledger.tg_items_shrinkflation_guard(), ledger.tg_r4r_items_shrink_record(), ledger._r4r_shrink_of(uuid,numeric,text,numeric,text),
  ledger._r4r_shrink_base(ledger.items,ledger.items,text),
  ledger.tg_consumer_cancellation_set_deadline(), ledger.tg_consumer_cancellation_window_and_exception_guard(),
  ledger.tg_consumer_price_history_guard(), ledger.r4_validate_consumer_label(jsonb,boolean), ledger._r4r_has_new_claim(text),
  ledger._r4r_net_content_base(numeric,text), ledger._r4r_net_content_family(text)
  TO il_erp_owner, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.r4_record_net_content_change(uuid,uuid,numeric,date,text), ledger.r4_register_replacement_item(uuid,jsonb,date,text),
  ledger.r4_register_consumer_cancellation(uuid,jsonb),
  ledger.r4_decide_consumer_cancellation(uuid,uuid,text,jsonb), ledger.r4_record_consumer_price(uuid,jsonb),
  ledger.v_b2c_catalog_prices(uuid,timestamptz)
  TO il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.v_b2c_catalog_prices(uuid,timestamptz) TO il_erp_tier2_draft, il_erp_tier2_issue;

DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT p.oid::regprocedure AS sig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND has_function_privilege('public', p.oid, 'EXECUTE') LOOP
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', r.sig);
  END LOOP;
END $$;
