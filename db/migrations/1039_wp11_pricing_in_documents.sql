-- ============================================================================
-- 1039 — WP-11: Pricing in Documents (Price Lists, Item Families, Customer
--        Family Discounts, Customer Price-List Assignment & Auto-Resolution)
--
-- Adds Layer 5 gateway functions for Pack A pricing master data & resolution:
--   1. `ledger.gw_price_list_upsert(jsonb)`
--   2. `ledger.gw_price_list_line_upsert(jsonb)`
--   3. `ledger.gw_item_family_upsert(jsonb)`
--   4. `ledger.gw_customer_family_discount_upsert(jsonb)`
--   5. `ledger.gw_customer_set_price_list(jsonb)`
--   6. `ledger.gw_resolve_item_price(jsonb)`
--
-- Extends `ledger.gw_doc_create_draft(jsonb)` and
-- `ledger.gw_doc_upsert_line(uuid, jsonb)` (on top of 1033 WP-05 without
-- dropping any WP-05 fields):
--   * When `unit_price_ex_vat_micros` is NULL/omitted on a commercial line
--     (`doc_type < '800'`) that supplies `item_id`, automatically calls
--     `ledger.resolve_item_price(...)`.
--   * Populates `unit_price_ex_vat_micros` with the list price and
--     `line_discount_agorot` with the exact integer discount in agorot (for
--     positive quantities with `discount_bps > 0`) so list price and discount
--     are both shown transparently on the line.
--   * When `unit_price_ex_vat_micros` is explicitly supplied by the caller,
--     existing behavior is 100% preserved.
--
-- Security & Compliance Invariants:
--   * All functions are `SECURITY DEFINER`, owned by `il_erp_guard`, pinned
--     `search_path`, `REVOKE ALL FROM PUBLIC`, granted only to intended tier roles.
--   * All money/quantity/discount math is integer `BIGINT` micros/agorot/bps ONLY
--     (zero IEEE-754 floats).
--   * Enforces `ledger.l6_guard`, `ledger.l5_ctx()`, `ledger._l5_require_tier`,
--     and `ledger.require_pack(..., 'PACK_INVENTORY_COMMERCE')`.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- 1. ledger.gw_price_list_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_price_list_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_id              uuid;
  v_code            text;
  v_name            text;
  v_kind            text;
  v_currency        char(3);
  v_inc_vat         boolean;
  v_eff_from        date;
  v_eff_to          date;
  v_is_active       boolean;
  v_is_b2c          boolean;
  v_row             ledger.price_lists%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_id        := NULLIF(p_payload ->> 'id', '')::uuid;
  v_code      := NULLIF(btrim(p_payload ->> 'price_list_code'), '');
  v_name      := NULLIF(btrim(p_payload ->> 'price_list_name'), '');
  v_kind      := COALESCE(NULLIF(p_payload ->> 'list_kind', ''), 'SALES');
  v_currency  := COALESCE(NULLIF(p_payload ->> 'currency_code', ''), 'ILS')::char(3);
  v_inc_vat   := COALESCE((p_payload ->> 'prices_include_vat')::boolean, false);
  v_eff_from  := COALESCE(NULLIF(p_payload ->> 'effective_from', '')::date, CURRENT_DATE);
  v_eff_to    := NULLIF(p_payload ->> 'effective_to', '')::date;
  v_is_active := COALESCE((p_payload ->> 'is_active')::boolean, true);
  v_is_b2c    := COALESCE((p_payload ->> 'is_b2c_consumer')::boolean, false);

  IF v_id IS NOT NULL THEN
    UPDATE ledger.price_lists
       SET price_list_code    = COALESCE(v_code, price_list_code),
           price_list_name    = COALESCE(v_name, price_list_name),
           list_kind          = COALESCE(NULLIF(p_payload ->> 'list_kind', ''), list_kind),
           currency_code      = COALESCE(NULLIF(p_payload ->> 'currency_code', '')::char(3), currency_code),
           prices_include_vat = COALESCE((p_payload ->> 'prices_include_vat')::boolean, prices_include_vat),
           effective_from     = COALESCE(NULLIF(p_payload ->> 'effective_from', '')::date, effective_from),
           effective_to       = CASE WHEN p_payload ? 'effective_to' THEN v_eff_to ELSE effective_to END,
           is_active          = COALESCE((p_payload ->> 'is_active')::boolean, is_active),
           is_b2c_consumer    = COALESCE((p_payload ->> 'is_b2c_consumer')::boolean, is_b2c_consumer)
     WHERE tenant_id = c.tenant_id AND id = v_id
    RETURNING * INTO v_row;
    IF v_row.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: price_list %', v_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    IF v_code IS NULL OR v_name IS NULL THEN
      RAISE EXCEPTION 'PRICE_LIST_FIELDS_REQUIRED: price_list_code and price_list_name are required'
        USING ERRCODE = 'L5400';
    END IF;
    INSERT INTO ledger.price_lists (
      tenant_id, price_list_code, price_list_name, list_kind, currency_code,
      prices_include_vat, effective_from, effective_to, is_active, is_b2c_consumer
    )
    VALUES (
      c.tenant_id, v_code, v_name, v_kind, v_currency,
      v_inc_vat, v_eff_from, v_eff_to, v_is_active, v_is_b2c
    )
    ON CONFLICT (tenant_id, price_list_code, effective_from) DO UPDATE
       SET price_list_name    = EXCLUDED.price_list_name,
           list_kind          = EXCLUDED.list_kind,
           currency_code      = EXCLUDED.currency_code,
           prices_include_vat = EXCLUDED.prices_include_vat,
           effective_to       = EXCLUDED.effective_to,
           is_active          = EXCLUDED.is_active,
           is_b2c_consumer    = EXCLUDED.is_b2c_consumer
    RETURNING * INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'id', v_row.id::text,
    'price_list_code', v_row.price_list_code,
    'price_list_name', v_row.price_list_name,
    'list_kind', v_row.list_kind,
    'currency_code', btrim(v_row.currency_code),
    'prices_include_vat', v_row.prices_include_vat,
    'effective_from', v_row.effective_from,
    'effective_to', v_row.effective_to,
    'is_active', v_row.is_active,
    'is_b2c_consumer', v_row.is_b2c_consumer
  );
END;
$function$;

ALTER FUNCTION ledger.gw_price_list_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_price_list_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_price_list_upsert(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 2. ledger.gw_price_list_line_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_price_list_line_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_price_list_id   uuid;
  v_item_id         uuid;
  v_item_base_uom   text;
  v_uom             text;
  v_min_qty         bigint;
  v_unit_micros     bigint;
  v_discount_bps    integer;
  v_row             ledger.price_list_items%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_price_list_id := NULLIF(p_payload ->> 'price_list_id', '')::uuid;
  v_item_id       := NULLIF(p_payload ->> 'item_id', '')::uuid;
  v_min_qty       := COALESCE(NULLIF(p_payload ->> 'min_qty_scaled4', '')::bigint, 10000);
  v_unit_micros   := COALESCE(
    NULLIF(p_payload ->> 'unit_price_ex_vat_micros', '')::bigint,
    NULLIF(p_payload ->> 'unit_price_micros', '')::bigint
  );
  v_discount_bps  := COALESCE(NULLIF(p_payload ->> 'discount_bps', '')::integer, 0);

  IF v_price_list_id IS NULL OR v_item_id IS NULL OR v_unit_micros IS NULL THEN
    RAISE EXCEPTION 'PRICE_LIST_LINE_FIELDS_REQUIRED: price_list_id, item_id, and unit_price_ex_vat_micros are required'
      USING ERRCODE = 'L5400';
  END IF;
  IF v_unit_micros < 0 THEN
    RAISE EXCEPTION 'INVALID_UNIT_PRICE: unit_price_ex_vat_micros must be >= 0'
      USING ERRCODE = 'L5400';
  END IF;
  IF v_min_qty <= 0 THEN
    RAISE EXCEPTION 'INVALID_MIN_QTY: min_qty_scaled4 must be > 0'
      USING ERRCODE = 'L5400';
  END IF;
  IF v_discount_bps < 0 OR v_discount_bps > 10000 THEN
    RAISE EXCEPTION 'INVALID_DISCOUNT_BPS: discount_bps must be between 0 and 10000'
      USING ERRCODE = 'L5400';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM ledger.price_lists pl
     WHERE pl.tenant_id = c.tenant_id AND pl.id = v_price_list_id
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: price_list %', v_price_list_id USING ERRCODE = 'P0002';
  END IF;

  SELECT i.base_uom INTO v_item_base_uom
    FROM ledger.items i
   WHERE i.tenant_id = c.tenant_id AND i.id = v_item_id;
  IF v_item_base_uom IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: item %', v_item_id USING ERRCODE = 'P0002';
  END IF;

  v_uom := COALESCE(NULLIF(btrim(p_payload ->> 'uom_name'), ''), v_item_base_uom);

  INSERT INTO ledger.price_list_items (
    tenant_id, price_list_id, item_id, uom_name, min_qty_scaled4, unit_price_micros, discount_bps
  )
  VALUES (
    c.tenant_id, v_price_list_id, v_item_id, v_uom, v_min_qty, v_unit_micros, v_discount_bps
  )
  ON CONFLICT (tenant_id, price_list_id, item_id, uom_name, min_qty_scaled4) DO UPDATE
     SET unit_price_micros = EXCLUDED.unit_price_micros,
         discount_bps      = EXCLUDED.discount_bps
  RETURNING * INTO v_row;

  RETURN jsonb_build_object(
    'id', v_row.id::text,
    'price_list_id', v_row.price_list_id::text,
    'item_id', v_row.item_id::text,
    'uom_name', v_row.uom_name,
    'min_qty_scaled4', v_row.min_qty_scaled4,
    'unit_price_micros', v_row.unit_price_micros,
    'unit_price_ex_vat_micros', v_row.unit_price_micros,
    'discount_bps', v_row.discount_bps
  );
END;
$function$;

ALTER FUNCTION ledger.gw_price_list_line_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_price_list_line_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_price_list_line_upsert(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 3. ledger.gw_item_family_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_item_family_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_id              uuid;
  v_code            text;
  v_name            text;
  v_parent_id       uuid;
  v_sku_pattern     text;
  v_is_active       boolean;
  v_row             ledger.item_families%ROWTYPE;
  v_item_ids        uuid[] := ARRAY[]::uuid[];
  v_single_item_id  uuid;
  v_assigned_count  integer := 0;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_id          := NULLIF(p_payload ->> 'id', '')::uuid;
  v_code        := NULLIF(btrim(p_payload ->> 'family_code'), '');
  v_name        := NULLIF(btrim(p_payload ->> 'family_name'), '');
  v_parent_id   := NULLIF(p_payload ->> 'parent_family_id', '')::uuid;
  v_sku_pattern := NULLIF(btrim(p_payload ->> 'sku_pattern'), '');
  v_is_active   := COALESCE((p_payload ->> 'is_active')::boolean, true);

  IF v_parent_id IS NOT NULL THEN
    IF NOT EXISTS (
      SELECT 1 FROM ledger.item_families f
       WHERE f.tenant_id = c.tenant_id AND f.id = v_parent_id
    ) THEN
      RAISE EXCEPTION 'NOT_FOUND: parent_family %', v_parent_id USING ERRCODE = 'P0002';
    END IF;
  END IF;

  IF v_id IS NOT NULL THEN
    UPDATE ledger.item_families
       SET family_code      = COALESCE(v_code, family_code),
           family_name      = COALESCE(v_name, family_name),
           parent_family_id = CASE WHEN p_payload ? 'parent_family_id' THEN v_parent_id ELSE parent_family_id END,
           sku_pattern      = CASE WHEN p_payload ? 'sku_pattern' THEN v_sku_pattern ELSE sku_pattern END,
           is_active        = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_id
    RETURNING * INTO v_row;
    IF v_row.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: item_family %', v_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    IF v_code IS NULL OR v_name IS NULL THEN
      RAISE EXCEPTION 'ITEM_FAMILY_FIELDS_REQUIRED: family_code and family_name are required'
        USING ERRCODE = 'L5400';
    END IF;
    INSERT INTO ledger.item_families (
      tenant_id, family_code, family_name, parent_family_id, sku_pattern, is_active
    )
    VALUES (
      c.tenant_id, v_code, v_name, v_parent_id, v_sku_pattern, v_is_active
    )
    ON CONFLICT (tenant_id, family_code) DO UPDATE
       SET family_name      = EXCLUDED.family_name,
           parent_family_id = EXCLUDED.parent_family_id,
           sku_pattern      = EXCLUDED.sku_pattern,
           is_active        = EXCLUDED.is_active
    RETURNING * INTO v_row;
  END IF;

  v_single_item_id := NULLIF(p_payload ->> 'item_id', '')::uuid;
  IF v_single_item_id IS NOT NULL THEN
    v_item_ids := array_append(v_item_ids, v_single_item_id);
  END IF;
  IF p_payload ? 'item_ids' AND jsonb_typeof(p_payload -> 'item_ids') = 'array' THEN
    SELECT COALESCE(array_agg(DISTINCT x::uuid), ARRAY[]::uuid[])
      INTO v_item_ids
      FROM (
        SELECT unnest(v_item_ids) AS x
        UNION
        SELECT value::uuid AS x FROM jsonb_array_elements_text(p_payload -> 'item_ids')
      ) s;
  END IF;

  IF cardinality(v_item_ids) > 0 THEN
    UPDATE ledger.items
       SET family_id = v_row.id
     WHERE tenant_id = c.tenant_id AND id = ANY(v_item_ids);
    GET DIAGNOSTICS v_assigned_count = ROW_COUNT;
    IF v_assigned_count <> cardinality(v_item_ids) THEN
      RAISE EXCEPTION 'NOT_FOUND: one or more item_ids do not exist for this tenant'
        USING ERRCODE = 'P0002';
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'id', v_row.id::text,
    'family_code', v_row.family_code,
    'family_name', v_row.family_name,
    'parent_family_id', v_row.parent_family_id::text,
    'sku_pattern', v_row.sku_pattern,
    'is_active', v_row.is_active,
    'assigned_item_count', v_assigned_count
  );
END;
$function$;

ALTER FUNCTION ledger.gw_item_family_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_item_family_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_item_family_upsert(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 4. ledger.gw_customer_family_discount_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_customer_family_discount_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_id              uuid;
  v_customer_id     uuid;
  v_family_id       uuid;
  v_discount_bps    integer;
  v_eff_from        date;
  v_eff_to          date;
  v_is_active       boolean;
  v_existing_id     uuid;
  v_row             ledger.customer_family_discounts%ROWTYPE;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('docs.draft_invoice', NULL, NULL, NULL, NULL, v_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_id           := NULLIF(p_payload ->> 'id', '')::uuid;
  v_family_id    := NULLIF(p_payload ->> 'family_id', '')::uuid;
  v_discount_bps := NULLIF(p_payload ->> 'discount_bps', '')::integer;
  v_eff_from     := COALESCE(NULLIF(p_payload ->> 'effective_from', '')::date, CURRENT_DATE);
  v_eff_to       := NULLIF(p_payload ->> 'effective_to', '')::date;
  v_is_active    := COALESCE((p_payload ->> 'is_active')::boolean, true);

  IF v_id IS NOT NULL THEN
    UPDATE ledger.customer_family_discounts
       SET discount_bps   = COALESCE(v_discount_bps, discount_bps),
           effective_from = COALESCE(NULLIF(p_payload ->> 'effective_from', '')::date, effective_from),
           effective_to   = CASE WHEN p_payload ? 'effective_to' THEN v_eff_to ELSE effective_to END,
           is_active      = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_id
    RETURNING * INTO v_row;
    IF v_row.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: customer_family_discount %', v_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    IF v_customer_id IS NULL OR v_family_id IS NULL OR v_discount_bps IS NULL THEN
      RAISE EXCEPTION 'FAMILY_DISCOUNT_FIELDS_REQUIRED: customer_id, family_id, and discount_bps are required'
        USING ERRCODE = 'L5400';
    END IF;
    IF v_discount_bps < 0 OR v_discount_bps > 10000 THEN
      RAISE EXCEPTION 'INVALID_DISCOUNT_BPS: discount_bps must be between 0 and 10000'
        USING ERRCODE = 'L5400';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ledger.customers cu WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id) THEN
      RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ledger.item_families f WHERE f.tenant_id = c.tenant_id AND f.id = v_family_id) THEN
      RAISE EXCEPTION 'NOT_FOUND: item_family %', v_family_id USING ERRCODE = 'P0002';
    END IF;

    SELECT d.id INTO v_existing_id
      FROM ledger.customer_family_discounts d
     WHERE d.tenant_id = c.tenant_id
       AND d.customer_id = v_customer_id
       AND d.family_id = v_family_id
       AND d.effective_from = v_eff_from
     ORDER BY d.id
     LIMIT 1
     FOR UPDATE;

    IF v_existing_id IS NOT NULL THEN
      UPDATE ledger.customer_family_discounts
         SET discount_bps = v_discount_bps,
             effective_to = v_eff_to,
             is_active    = v_is_active
       WHERE tenant_id = c.tenant_id AND id = v_existing_id
      RETURNING * INTO v_row;
    ELSE
      INSERT INTO ledger.customer_family_discounts (
        tenant_id, customer_id, family_id, discount_bps, effective_from, effective_to, is_active
      )
      VALUES (
        c.tenant_id, v_customer_id, v_family_id, v_discount_bps, v_eff_from, v_eff_to, v_is_active
      )
      RETURNING * INTO v_row;
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'id', v_row.id::text,
    'customer_id', v_row.customer_id::text,
    'family_id', v_row.family_id::text,
    'discount_bps', v_row.discount_bps,
    'effective_from', v_row.effective_from,
    'effective_to', v_row.effective_to,
    'is_active', v_row.is_active
  );
END;
$function$;

ALTER FUNCTION ledger.gw_customer_family_discount_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_customer_family_discount_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_customer_family_discount_upsert(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 5. ledger.gw_customer_set_price_list(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_customer_set_price_list(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_customer_id     uuid;
  v_price_list_id   uuid;
  v_price_list_code text;
  v_has_list_change boolean := false;
  v_default_disc    integer;
  v_cust            RECORD;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('docs.draft_invoice', NULL, NULL, NULL, NULL, v_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  IF v_customer_id IS NULL THEN
    RAISE EXCEPTION 'CUSTOMER_ID_REQUIRED: customer_id is required' USING ERRCODE = 'L5400';
  END IF;

  v_price_list_id := NULLIF(p_payload ->> 'price_list_id', '')::uuid;
  IF v_price_list_id IS NOT NULL THEN
    SELECT pl.price_list_code INTO v_price_list_code
      FROM ledger.price_lists pl
     WHERE pl.tenant_id = c.tenant_id AND pl.id = v_price_list_id AND pl.list_kind = 'SALES';
    IF v_price_list_code IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: SALES price_list %', v_price_list_id USING ERRCODE = 'P0002';
    END IF;
    v_has_list_change := true;
  ELSIF p_payload ? 'price_list_code' OR p_payload ? 'default_price_list_code' THEN
    v_price_list_code := COALESCE(
      NULLIF(btrim(p_payload ->> 'price_list_code'), ''),
      NULLIF(btrim(p_payload ->> 'default_price_list_code'), '')
    );
    v_has_list_change := true;
  END IF;

  v_default_disc := NULLIF(p_payload ->> 'default_discount_bps', '')::integer;
  IF v_default_disc IS NOT NULL AND (v_default_disc < 0 OR v_default_disc > 10000) THEN
    RAISE EXCEPTION 'INVALID_DISCOUNT_BPS: default_discount_bps must be between 0 and 10000'
      USING ERRCODE = 'L5400';
  END IF;

  IF NOT v_has_list_change AND v_default_disc IS NULL THEN
    RAISE EXCEPTION 'PRICE_LIST_UPDATE_EMPTY: provide price_list_id, price_list_code, or default_discount_bps'
      USING ERRCODE = 'L5400';
  END IF;

  UPDATE ledger.customers
     SET default_price_list_code = CASE WHEN v_has_list_change THEN v_price_list_code ELSE default_price_list_code END,
         default_discount_bps    = COALESCE(v_default_disc, default_discount_bps)
   WHERE tenant_id = c.tenant_id AND id = v_customer_id
  RETURNING id, default_price_list_code, default_discount_bps INTO v_cust;

  IF v_cust.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
  END IF;

  RETURN jsonb_build_object(
    'customer_id', v_cust.id::text,
    'default_price_list_code', v_cust.default_price_list_code,
    'default_discount_bps', v_cust.default_discount_bps
  );
END;
$function$;

ALTER FUNCTION ledger.gw_customer_set_price_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_customer_set_price_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_customer_set_price_list(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 6. ledger.gw_resolve_item_price(jsonb) — read-only wrapper
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_resolve_item_price(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid;
  v_item_id     uuid;
  v_date        date;
  v_qty         bigint;
  v_uom         text;
  v_res         RECORD;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('pricing.read', NULL, NULL, NULL, NULL, v_customer_id);
  c := ledger.l5_ctx();

  v_item_id := NULLIF(p_payload ->> 'item_id', '')::uuid;
  v_date    := COALESCE(NULLIF(p_payload ->> 'date', '')::date, CURRENT_DATE);
  v_qty     := COALESCE(NULLIF(p_payload ->> 'quantity_scaled4', '')::bigint, 10000);
  v_uom     := NULLIF(btrim(p_payload ->> 'uom_name'), '');

  IF v_item_id IS NULL THEN
    RAISE EXCEPTION 'ITEM_ID_REQUIRED: item_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT * INTO v_res
    FROM ledger.resolve_item_price(c.tenant_id, v_customer_id, v_item_id, v_date, v_qty, v_uom);

  RETURN jsonb_build_object(
    'item_id', v_item_id::text,
    'customer_id', v_customer_id::text,
    'date', v_date,
    'quantity_scaled4', v_qty,
    'uom_name', v_uom,
    'list_price_micros', v_res.list_price_micros,
    'discount_bps', v_res.discount_bps,
    'unit_price_micros', v_res.unit_price_micros,
    'net_unit_price_micros', v_res.unit_price_micros,
    'price_source', v_res.price_source,
    'source_id', v_res.source_id::text,
    'price_list_id', v_res.price_list_id::text,
    'currency_code', CASE WHEN v_res.currency_code IS NOT NULL THEN btrim(v_res.currency_code) ELSE NULL END
  );
END;
$function$;

ALTER FUNCTION ledger.gw_resolve_item_price(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_resolve_item_price(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_resolve_item_price(jsonb) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 7. Extended ledger.gw_doc_create_draft(jsonb) — WP-05 + WP-11 Auto-Pricing
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_create_draft(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_doc_type        char(3);
  v_is_stock_doc    boolean;
  v_doc_date        date;
  v_post_date       date;
  v_val_date        date;
  v_due_date        date;
  v_customer_id     uuid;
  v_supplier_id     uuid;
  v_payment_term_id uuid;
  v_terms_days      integer;
  v_pt              ledger.payment_terms%ROWTYPE;
  v_series_id       uuid;
  v_vat_fp_id       uuid;
  v_doc_id          uuid;
  v_hdr_fin_credit  boolean;
  v_decl_no         text;
  v_alloc_no        text;
  v_line            jsonb;
  v_line_no         integer := 0;
  v_line_id         uuid;
  v_item_id         uuid;
  v_item_fam_code   text;
  v_uom_in          text;
  v_qty             bigint;
  v_unit_micros     bigint;
  v_disc            bigint;
  v_disc_in         bigint;
  v_gross_agorot    bigint;
  v_resolved        RECORD;
  v_line_net        bigint;
  v_vat_rule_id     uuid;
  v_bps             integer;
  v_line_vat        bigint;
  v_gl_override_id  uuid;
  v_fin_credit_only boolean;
  v_orig_cost       bigint;
  v_src_line_id     uuid;
  v_src_doc_id      uuid;
  v_link_kind       text;
  v_linked_qty      bigint;
  v_linked_amt      bigint;
  v_doc_row         ledger.documents%ROWTYPE;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  v_supplier_id := NULLIF(p_payload ->> 'supplier_id', '')::uuid;

  PERFORM ledger.l6_guard('docs.draft_invoice',
    NULLIF(p_payload ->> 'branch_id', '')::uuid,
    NULL,
    p_payload ->> 'doc_type',
    NULL,
    COALESCE(v_customer_id, v_supplier_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_doc_type := (p_payload ->> 'doc_type')::char(3);
  v_is_stock_doc := (btrim(v_doc_type) >= '800');
  v_doc_date := (p_payload ->> 'doc_date')::date;
  v_post_date := COALESCE(NULLIF(p_payload ->> 'posting_date', '')::date, v_doc_date);
  v_val_date := COALESCE(NULLIF(p_payload ->> 'value_date', '')::date, v_doc_date);

  v_payment_term_id := NULLIF(p_payload ->> 'payment_term_id', '')::uuid;
  v_terms_days := NULLIF(p_payload ->> 'payment_terms_days', '')::integer;
  v_due_date := NULLIF(p_payload ->> 'due_date', '')::date;

  IF v_due_date IS NULL AND v_terms_days IS NOT NULL THEN
    IF v_terms_days < 0 OR v_terms_days > 3650 THEN
      RAISE EXCEPTION 'INVALID_PAYMENT_TERMS_DAYS: payment_terms_days must be between 0 and 3650'
        USING ERRCODE = 'L5400';
    END IF;
    v_due_date := v_doc_date + v_terms_days;
  ELSIF v_due_date IS NULL AND v_payment_term_id IS NOT NULL THEN
    SELECT * INTO v_pt
      FROM ledger.payment_terms pt
     WHERE pt.tenant_id = c.tenant_id AND pt.id = v_payment_term_id;
    IF v_pt.id IS NOT NULL THEN
      IF v_pt.basis = 'IMMEDIATE' THEN
        v_due_date := v_doc_date;
      ELSIF v_pt.basis = 'NET_DAYS' THEN
        v_due_date := v_doc_date + v_pt.days_offset;
      ELSIF v_pt.basis = 'EOM_PLUS_DAYS' THEN
        v_due_date := ((date_trunc('month', v_doc_date) + interval '1 month - 1 day')::date
                       + make_interval(months => v_pt.months_offset, days => v_pt.days_offset))::date;
      END IF;
    END IF;
  END IF;

  v_series_id := NULLIF(p_payload ->> 'series_id', '')::uuid;
  IF v_series_id IS NULL THEN
    SELECT ds.id INTO v_series_id
      FROM ledger.document_series ds
     WHERE ds.tenant_id = c.tenant_id AND ds.doc_type = v_doc_type AND ds.is_default = true AND ds.is_active = true
     LIMIT 1;
  END IF;

  v_vat_fp_id := NULLIF(p_payload ->> 'vat_period_id', '')::uuid;
  IF v_vat_fp_id IS NULL THEN
    SELECT fp.id INTO v_vat_fp_id
      FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = c.tenant_id AND fp.period_kind = 'REGULAR'
       AND v_post_date BETWEEN fp.start_date AND fp.end_date
     LIMIT 1;
  END IF;

  v_decl_no := COALESCE(
    NULLIF(p_payload ->> 'customs_declaration_no', ''),
    NULLIF(p_payload ->> 'declaration_number', '')
  );
  v_alloc_no := COALESCE(
    NULLIF(p_payload ->> 'supplier_allocation_number_full', ''),
    NULLIF(p_payload ->> 'allocation_number', '')
  );
  v_hdr_fin_credit := COALESCE(
    (p_payload ->> 'is_financial_credit')::boolean,
    (p_payload ->> 'is_financial_credit_only')::boolean
  );

  INSERT INTO ledger.documents (
    tenant_id, doc_type, series_id, branch_id, status,
    customer_id, supplier_id, supplier_doc_no,
    shipping_address_id, payment_term_id, incoterms,
    original_document_id, credit_reason, credit_return_evidence_ref,
    tax_point_date, tax_point_override_reason,
    customs_declaration_no, supplier_allocation_number_full,
    doc_date, posting_date, value_date, due_date, vat_period_id,
    dispatch_timestamp, currency_code, fx_rate_micros,
    doc_discount_agorot, notes, source_system, external_ref,
    created_by, created_via_api_key_id
  )
  VALUES (
    c.tenant_id, v_doc_type, v_series_id, NULLIF(p_payload ->> 'branch_id', '')::uuid, 'DRAFT',
    v_customer_id, v_supplier_id,
    NULLIF(p_payload ->> 'supplier_doc_no', ''),
    NULLIF(p_payload ->> 'shipping_address_id', '')::uuid,
    v_payment_term_id,
    NULLIF(p_payload ->> 'incoterms', ''),
    NULLIF(p_payload ->> 'original_document_id', '')::uuid,
    NULLIF(p_payload ->> 'credit_reason', ''),
    NULLIF(p_payload ->> 'credit_return_evidence_ref', ''),
    NULLIF(p_payload ->> 'tax_point_date', '')::date,
    NULLIF(p_payload ->> 'tax_point_override_reason', ''),
    v_decl_no,
    v_alloc_no,
    v_doc_date, v_post_date, v_val_date, v_due_date, v_vat_fp_id,
    COALESCE(NULLIF(p_payload ->> 'dispatch_timestamp', '')::timestamptz,
             CASE WHEN btrim(v_doc_type) IN ('200', '205') THEN now() ELSE NULL END),
    COALESCE(NULLIF(p_payload ->> 'currency_code', ''), 'ILS')::char(3),
    NULLIF(p_payload ->> 'fx_rate_micros', '')::bigint,
    COALESCE(NULLIF(p_payload ->> 'doc_discount_agorot', '')::bigint, 0),
    NULLIF(p_payload ->> 'notes', ''),
    'GATEWAY',
    NULLIF(p_payload ->> 'external_ref', ''),
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END
  )
  RETURNING id INTO v_doc_id;

  IF p_payload ? 'lines' AND jsonb_typeof(p_payload -> 'lines') = 'array' THEN
    FOR v_line IN SELECT value FROM jsonb_array_elements(p_payload -> 'lines') LOOP
      v_line_no := v_line_no + 1;
      v_item_id := NULLIF(v_line ->> 'item_id', '')::uuid;
      v_uom_in  := NULLIF(btrim(v_line ->> 'trans_uom_desc'), '');
      v_qty     := (v_line ->> 'quantity_scaled4')::bigint;
      v_unit_micros := NULLIF(v_line ->> 'unit_price_ex_vat_micros', '')::bigint;
      v_disc_in := NULLIF(v_line ->> 'line_discount_agorot', '')::bigint;
      v_disc    := COALESCE(v_disc_in, 0);
      v_vat_rule_id := NULLIF(v_line ->> 'vat_rule_id', '')::uuid;

      -- WP-11: Auto-resolve price from price list + family/customer discount when unit_price_ex_vat_micros is omitted
      IF v_unit_micros IS NULL THEN
        IF v_is_stock_doc OR v_item_id IS NULL THEN
          RAISE EXCEPTION 'UNIT_PRICE_REQUIRED: unit_price_ex_vat_micros is required when item_id is omitted or on stock documents'
            USING ERRCODE = 'L5400';
        END IF;
        SELECT * INTO v_resolved
          FROM ledger.resolve_item_price(c.tenant_id, v_customer_id, v_item_id, v_doc_date, abs(v_qty), v_uom_in);
        IF v_resolved.price_source = 'NONE' OR v_resolved.unit_price_micros IS NULL THEN
          RAISE EXCEPTION 'PRICE_NOT_RESOLVED: no active price found for item % on %', v_item_id, v_doc_date
            USING ERRCODE = 'L5422';
        END IF;
        IF v_qty > 0 AND v_resolved.list_price_micros IS NOT NULL AND COALESCE(v_resolved.discount_bps, 0) > 0 THEN
          -- Show list price and discount transparently on the line
          v_unit_micros := v_resolved.list_price_micros;
          IF v_disc_in IS NULL THEN
            v_gross_agorot := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric);
            v_disc := ledger.round_half_up_div((v_gross_agorot::numeric * v_resolved.discount_bps::numeric), 10000::numeric);
          END IF;
        ELSE
          v_unit_micros := v_resolved.unit_price_micros;
        END IF;
      END IF;

      -- Auto-populate item_family_code from item's family if omitted
      v_item_fam_code := NULLIF(v_line ->> 'item_family_code', '');
      IF v_item_fam_code IS NULL AND v_item_id IS NOT NULL THEN
        SELECT f.family_code INTO v_item_fam_code
          FROM ledger.items i
          JOIN ledger.item_families f ON f.tenant_id = i.tenant_id AND f.id = i.family_id
         WHERE i.tenant_id = c.tenant_id AND i.id = v_item_id;
      END IF;

      IF v_is_stock_doc THEN
        IF v_vat_rule_id IS NOT NULL THEN
          RAISE EXCEPTION 'STOCK_DOCUMENT_LINE_HAS_VAT: doc_type % lines carry no VAT rule and no VAT', btrim(v_doc_type)
            USING ERRCODE = '23514';
        END IF;
        v_bps := 0;
        v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;
        v_line_vat := 0;
      ELSE
        IF v_vat_rule_id IS NULL THEN
          RAISE EXCEPTION 'DOCUMENT_LINE_VAT_RULE_REQUIRED: doc_type % line needs vat_rule_id', btrim(v_doc_type)
            USING ERRCODE = '23502';
        END IF;
        SELECT vr.statutory_rate_bps INTO v_bps
          FROM ledger.vat_rules vr
         WHERE vr.tenant_id = c.tenant_id AND vr.id = v_vat_rule_id;
        IF v_bps IS NULL THEN
          RAISE EXCEPTION 'NOT_FOUND: vat_rule %', v_vat_rule_id USING ERRCODE = 'P0002';
        END IF;
        -- Kernel calculates line net and VAT exclusively in integer agorot
        v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;
        v_line_vat := ledger.round_half_up_div((v_line_net::numeric * v_bps::numeric), 10000::numeric);
      END IF;

      v_gl_override_id := COALESCE(
        NULLIF(v_line ->> 'gl_account_override_id', '')::uuid,
        NULLIF(v_line ->> 'line_account_id', '')::uuid
      );
      v_fin_credit_only := COALESCE(
        (v_line ->> 'is_financial_credit_only')::boolean,
        (v_line ->> 'is_financial_credit')::boolean,
        v_hdr_fin_credit,
        false
      );
      v_orig_cost := NULLIF(v_line ->> 'original_unit_cost_micros', '')::bigint;

      INSERT INTO ledger.document_lines (
        tenant_id, document_id, line_no, transaction_type, item_id, item_family_code, description,
        trans_uom_desc, quantity_scaled4, unit_price_ex_vat_micros,
        line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
        gl_account_override_id, gl_account_override_token_id,
        import_case_id, warehouse_id, to_warehouse_id, lot_id,
        is_financial_credit_only, original_unit_cost_micros
      )
      VALUES (
        c.tenant_id, v_doc_id, v_line_no,
        COALESCE(NULLIF(v_line ->> 'transaction_type', ''), '2')::char(1),
        v_item_id,
        v_item_fam_code,
        v_line ->> 'description',
        COALESCE(v_uom_in, 'יחידה'),
        v_qty, v_unit_micros, v_disc, v_line_net,
        v_vat_rule_id, v_bps, v_line_vat,
        v_gl_override_id,
        NULLIF(v_line ->> 'gl_account_override_token_id', '')::uuid,
        NULLIF(v_line ->> 'import_case_id', '')::uuid,
        NULLIF(v_line ->> 'warehouse_id', '')::uuid,
        NULLIF(v_line ->> 'to_warehouse_id', '')::uuid,
        NULLIF(v_line ->> 'lot_id', '')::uuid,
        v_fin_credit_only,
        v_orig_cost
      )
      RETURNING id INTO v_line_id;

      v_src_line_id := COALESCE(
        NULLIF(v_line ->> 'source_document_line_id', '')::uuid,
        NULLIF(v_line ->> 'source_line_id', '')::uuid
      );
      IF v_src_line_id IS NOT NULL THEN
        SELECT dl.document_id INTO v_src_doc_id
          FROM ledger.document_lines dl
         WHERE dl.tenant_id = c.tenant_id AND dl.id = v_src_line_id;
        IF v_src_doc_id IS NULL THEN
          RAISE EXCEPTION 'NOT_FOUND: source_document_line %', v_src_line_id USING ERRCODE = 'P0002';
        END IF;
        v_link_kind := COALESCE(
          NULLIF(v_line ->> 'link_kind', ''),
          CASE
            WHEN btrim(v_doc_type) IN ('330', '331', '710') THEN 'CREDIT_AGAINST'
            WHEN btrim(v_doc_type) IN ('210', '610') THEN 'RETURN_AGAINST'
            ELSE 'FULFILLMENT'
          END
        );
        v_linked_qty := NULLIF(v_line ->> 'linked_qty_scaled4', '')::bigint;
        v_linked_amt := NULLIF(v_line ->> 'linked_amount_agorot', '')::bigint;
        IF v_linked_qty IS NULL AND v_linked_amt IS NULL THEN
          v_linked_qty := abs(v_qty);
        END IF;
        INSERT INTO ledger.document_line_links (
          tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
          link_kind, is_primary_base_doc, linked_qty_scaled4, linked_amount_agorot
        )
        VALUES (
          c.tenant_id, v_src_doc_id, v_src_line_id, v_doc_id, v_line_id,
          v_link_kind, COALESCE((v_line ->> 'is_primary_base_doc')::boolean, false),
          v_linked_qty, v_linked_amt
        );
      END IF;
    END LOOP;
    PERFORM ledger._gw_recalc_draft_doc(c.tenant_id, v_doc_id);
  END IF;

  SELECT * INTO v_doc_row FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id;
  RETURN jsonb_build_object(
    'document_id', v_doc_row.id::text,
    'doc_type', btrim(v_doc_row.doc_type),
    'status', v_doc_row.status,
    'doc_date', v_doc_row.doc_date,
    'posting_date', v_doc_row.posting_date,
    'due_date', v_doc_row.due_date,
    'tax_point_date', v_doc_row.tax_point_date,
    'original_document_id', v_doc_row.original_document_id::text,
    'credit_reason', v_doc_row.credit_reason,
    'customs_declaration_no', v_doc_row.customs_declaration_no,
    'supplier_allocation_number_full', v_doc_row.supplier_allocation_number_full,
    'shipping_address_id', v_doc_row.shipping_address_id::text,
    'payment_term_id', v_doc_row.payment_term_id::text,
    'dispatch_timestamp', v_doc_row.dispatch_timestamp,
    'amount_before_discount_agorot', v_doc_row.amount_before_discount_agorot,
    'doc_discount_agorot', v_doc_row.doc_discount_agorot,
    'amount_after_discount_agorot', v_doc_row.amount_after_discount_agorot,
    'vat_amount_agorot', v_doc_row.vat_amount_agorot,
    'total_inc_vat_agorot', v_doc_row.total_inc_vat_agorot,
    'line_count', v_line_no
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_create_draft(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_create_draft(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_create_draft(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 8. Extended ledger.gw_doc_upsert_line(uuid, jsonb) — WP-05 + WP-11 Auto-Pricing
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_upsert_line(p_document_id uuid, p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_doc             ledger.documents%ROWTYPE;
  v_is_stock_doc    boolean;
  v_line_id         uuid;
  v_line_no         integer;
  v_existing_item   uuid;
  v_item_id         uuid;
  v_item_fam_code   text;
  v_uom_in          text;
  v_qty             bigint;
  v_unit_micros     bigint;
  v_disc_in         bigint;
  v_disc            bigint;
  v_gross_agorot    bigint;
  v_resolved        RECORD;
  v_line_net        bigint;
  v_vat_rule_id     uuid;
  v_bps             integer;
  v_line_vat        bigint;
  v_gl_override_id  uuid;
  v_fin_credit_only boolean;
  v_orig_cost       bigint;
  v_src_line_id     uuid;
  v_src_doc_id      uuid;
  v_link_kind       text;
  v_linked_qty      bigint;
  v_linked_amt      bigint;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id FOR UPDATE;
  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
  END IF;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', p_document_id, v_doc.status USING ERRCODE = 'L5409';
  END IF;

  v_line_id := NULLIF(p_payload ->> 'line_id', '')::uuid;
  IF v_line_id IS NOT NULL THEN
    SELECT dl.item_id INTO v_existing_item
      FROM ledger.document_lines dl
     WHERE dl.tenant_id = c.tenant_id AND dl.document_id = p_document_id AND dl.id = v_line_id;
  END IF;

  v_is_stock_doc := (btrim(v_doc.doc_type) >= '800');
  v_item_id      := COALESCE(NULLIF(p_payload ->> 'item_id', '')::uuid, v_existing_item);
  v_uom_in       := NULLIF(btrim(p_payload ->> 'trans_uom_desc'), '');
  v_qty          := (p_payload ->> 'quantity_scaled4')::bigint;
  v_unit_micros  := NULLIF(p_payload ->> 'unit_price_ex_vat_micros', '')::bigint;
  v_disc_in      := NULLIF(p_payload ->> 'line_discount_agorot', '')::bigint;
  v_disc         := COALESCE(v_disc_in, 0);
  v_vat_rule_id  := NULLIF(p_payload ->> 'vat_rule_id', '')::uuid;

  -- WP-11: Auto-resolve price from price list + family/customer discount when unit_price_ex_vat_micros is omitted
  IF v_unit_micros IS NULL THEN
    IF v_is_stock_doc OR v_item_id IS NULL THEN
      RAISE EXCEPTION 'UNIT_PRICE_REQUIRED: unit_price_ex_vat_micros is required when item_id is omitted or on stock documents'
        USING ERRCODE = 'L5400';
    END IF;
    SELECT * INTO v_resolved
      FROM ledger.resolve_item_price(c.tenant_id, v_doc.customer_id, v_item_id, v_doc.doc_date, abs(v_qty), v_uom_in);
    IF v_resolved.price_source = 'NONE' OR v_resolved.unit_price_micros IS NULL THEN
      RAISE EXCEPTION 'PRICE_NOT_RESOLVED: no active price found for item % on %', v_item_id, v_doc.doc_date
        USING ERRCODE = 'L5422';
    END IF;
    IF v_qty > 0 AND v_resolved.list_price_micros IS NOT NULL AND COALESCE(v_resolved.discount_bps, 0) > 0 THEN
      -- Show list price and discount transparently on the line
      v_unit_micros := v_resolved.list_price_micros;
      IF v_disc_in IS NULL THEN
        v_gross_agorot := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric);
        v_disc := ledger.round_half_up_div((v_gross_agorot::numeric * v_resolved.discount_bps::numeric), 10000::numeric);
      END IF;
    ELSE
      v_unit_micros := v_resolved.unit_price_micros;
    END IF;
  END IF;

  v_item_fam_code := NULLIF(p_payload ->> 'item_family_code', '');
  IF v_item_fam_code IS NULL AND v_item_id IS NOT NULL THEN
    SELECT f.family_code INTO v_item_fam_code
      FROM ledger.items i
      JOIN ledger.item_families f ON f.tenant_id = i.tenant_id AND f.id = i.family_id
     WHERE i.tenant_id = c.tenant_id AND i.id = v_item_id;
  END IF;

  IF v_is_stock_doc THEN
    IF v_vat_rule_id IS NOT NULL THEN
      RAISE EXCEPTION 'STOCK_DOCUMENT_LINE_HAS_VAT: doc_type % lines carry no VAT rule and no VAT', btrim(v_doc.doc_type)
        USING ERRCODE = '23514';
    END IF;
    v_bps := 0;
    v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;
    v_line_vat := 0;
  ELSE
    IF v_vat_rule_id IS NULL THEN
      RAISE EXCEPTION 'DOCUMENT_LINE_VAT_RULE_REQUIRED: doc_type % line needs vat_rule_id', btrim(v_doc.doc_type)
        USING ERRCODE = '23502';
    END IF;
    SELECT vr.statutory_rate_bps INTO v_bps
      FROM ledger.vat_rules vr WHERE vr.tenant_id = c.tenant_id AND vr.id = v_vat_rule_id;
    IF v_bps IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: vat_rule %', v_vat_rule_id USING ERRCODE = 'P0002';
    END IF;
    v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;
    v_line_vat := ledger.round_half_up_div((v_line_net::numeric * v_bps::numeric), 10000::numeric);
  END IF;

  v_gl_override_id := COALESCE(
    NULLIF(p_payload ->> 'gl_account_override_id', '')::uuid,
    NULLIF(p_payload ->> 'line_account_id', '')::uuid
  );
  v_fin_credit_only := COALESCE(
    (p_payload ->> 'is_financial_credit_only')::boolean,
    (p_payload ->> 'is_financial_credit')::boolean
  );
  v_orig_cost := NULLIF(p_payload ->> 'original_unit_cost_micros', '')::bigint;

  IF v_line_id IS NOT NULL THEN
    UPDATE ledger.document_lines
       SET transaction_type = COALESCE(NULLIF(p_payload ->> 'transaction_type', '')::char(1), transaction_type),
           item_id = COALESCE(NULLIF(p_payload ->> 'item_id', '')::uuid, item_id),
           item_family_code = COALESCE(v_item_fam_code, item_family_code),
           description = p_payload ->> 'description',
           trans_uom_desc = COALESCE(v_uom_in, trans_uom_desc),
           quantity_scaled4 = v_qty,
           unit_price_ex_vat_micros = v_unit_micros,
           line_discount_agorot = v_disc,
           line_total_ex_vat_agorot = v_line_net,
           vat_rule_id = v_vat_rule_id,
           vat_rate_bps_snapshot = v_bps,
           line_vat_agorot = v_line_vat,
           gl_account_override_id = COALESCE(v_gl_override_id, gl_account_override_id),
           gl_account_override_token_id = COALESCE(NULLIF(p_payload ->> 'gl_account_override_token_id', '')::uuid, gl_account_override_token_id),
           import_case_id = COALESCE(NULLIF(p_payload ->> 'import_case_id', '')::uuid, import_case_id),
           warehouse_id = COALESCE(NULLIF(p_payload ->> 'warehouse_id', '')::uuid, warehouse_id),
           to_warehouse_id = COALESCE(NULLIF(p_payload ->> 'to_warehouse_id', '')::uuid, to_warehouse_id),
           lot_id = COALESCE(NULLIF(p_payload ->> 'lot_id', '')::uuid, lot_id),
           is_financial_credit_only = COALESCE(v_fin_credit_only, is_financial_credit_only),
           original_unit_cost_micros = COALESCE(v_orig_cost, original_unit_cost_micros)
     WHERE tenant_id = c.tenant_id AND document_id = p_document_id AND id = v_line_id
    RETURNING line_no INTO v_line_no;
    IF v_line_no IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document_line %', v_line_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    SELECT COALESCE(NULLIF(p_payload ->> 'line_no', '')::integer,
                    (SELECT COALESCE(max(line_no), 0) + 1 FROM ledger.document_lines
                      WHERE tenant_id = c.tenant_id AND document_id = p_document_id))
      INTO v_line_no;
    INSERT INTO ledger.document_lines (
      tenant_id, document_id, line_no, transaction_type, item_id, item_family_code, description,
      trans_uom_desc, quantity_scaled4, unit_price_ex_vat_micros,
      line_discount_agorot, line_total_ex_vat_agorot,
      vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
      gl_account_override_id, gl_account_override_token_id,
      import_case_id, warehouse_id, to_warehouse_id, lot_id,
      is_financial_credit_only, original_unit_cost_micros
    )
    VALUES (
      c.tenant_id, p_document_id, v_line_no,
      COALESCE(NULLIF(p_payload ->> 'transaction_type', ''), '2')::char(1),
      v_item_id,
      v_item_fam_code,
      p_payload ->> 'description',
      COALESCE(v_uom_in, 'יחידה'),
      v_qty, v_unit_micros, v_disc, v_line_net,
      v_vat_rule_id, v_bps, v_line_vat,
      v_gl_override_id,
      NULLIF(p_payload ->> 'gl_account_override_token_id', '')::uuid,
      NULLIF(p_payload ->> 'import_case_id', '')::uuid,
      NULLIF(p_payload ->> 'warehouse_id', '')::uuid,
      NULLIF(p_payload ->> 'to_warehouse_id', '')::uuid,
      NULLIF(p_payload ->> 'lot_id', '')::uuid,
      COALESCE(v_fin_credit_only, false),
      v_orig_cost
    )
    RETURNING id INTO v_line_id;
  END IF;

  v_src_line_id := COALESCE(
    NULLIF(p_payload ->> 'source_document_line_id', '')::uuid,
    NULLIF(p_payload ->> 'source_line_id', '')::uuid
  );
  IF v_src_line_id IS NOT NULL THEN
    SELECT dl.document_id INTO v_src_doc_id
      FROM ledger.document_lines dl
     WHERE dl.tenant_id = c.tenant_id AND dl.id = v_src_line_id;
    IF v_src_doc_id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: source_document_line %', v_src_line_id USING ERRCODE = 'P0002';
    END IF;
    v_link_kind := COALESCE(
      NULLIF(p_payload ->> 'link_kind', ''),
      CASE
        WHEN btrim(v_doc.doc_type) IN ('330', '331', '710') THEN 'CREDIT_AGAINST'
        WHEN btrim(v_doc.doc_type) IN ('210', '610') THEN 'RETURN_AGAINST'
        ELSE 'FULFILLMENT'
      END
    );
    v_linked_qty := NULLIF(p_payload ->> 'linked_qty_scaled4', '')::bigint;
    v_linked_amt := NULLIF(p_payload ->> 'linked_amount_agorot', '')::bigint;
    IF v_linked_qty IS NULL AND v_linked_amt IS NULL THEN
      v_linked_qty := abs(v_qty);
    END IF;
    INSERT INTO ledger.document_line_links (
      tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
      link_kind, is_primary_base_doc, linked_qty_scaled4, linked_amount_agorot
    )
    VALUES (
      c.tenant_id, v_src_doc_id, v_src_line_id, p_document_id, v_line_id,
      v_link_kind, COALESCE((p_payload ->> 'is_primary_base_doc')::boolean, false),
      v_linked_qty, v_linked_amt
    );
  END IF;

  PERFORM ledger._gw_recalc_draft_doc(c.tenant_id, p_document_id);
  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id;
  RETURN jsonb_build_object(
    'document_id', p_document_id::text,
    'line_id', v_line_id::text,
    'line_no', v_line_no,
    'unit_price_ex_vat_micros', v_unit_micros,
    'line_discount_agorot', v_disc,
    'line_total_ex_vat_agorot', v_line_net,
    'line_vat_agorot', v_line_vat,
    'document_vat_amount_agorot', v_doc.vat_amount_agorot,
    'document_total_inc_vat_agorot', v_doc.total_inc_vat_agorot
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_upsert_line(uuid, jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_upsert_line(uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_upsert_line(uuid, jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
