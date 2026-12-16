-- ============================================================================
-- 1055 — Priority 1 REST read/list gateways for erp-ux (ERP UX Tier 1)
--
-- Exposes existing kernel tables over SECURITY DEFINER gateway functions
-- (owned by il_erp_guard, REVOKE ALL FROM PUBLIC, pinned search_path,
-- c := ledger.l5_ctx() BEFORE any payload validation, l6_guard enforced):
--   1.  ledger.gw_supplier_bank_accounts_list(jsonb)
--   1b. ledger.gw_supplier_bank_account_request(jsonb)
--   2.  ledger.gw_pricing_customer_get(jsonb)
--   3.  ledger.gw_inventory_movements_list(jsonb)
--   4.  ledger.gw_stock_counts_list(jsonb)
--   5.  ledger.gw_price_lists_list(jsonb)
--   5b. ledger.gw_price_list_items_list(jsonb)
--   6.  ledger.gw_item_families_list(jsonb)
--   7.  ledger.gw_fiscal_years_list(jsonb)
--   8.  ledger.gw_erp_banks_list(jsonb)
--   9.  ledger.gw_budgets_list(jsonb)
--  10.  ledger.gw_dimensions_list(jsonb)
--  11.  ledger.gw_branches_list(jsonb)
--  12.  crm.gw_crm_territories_list(jsonb)
--  13.  ledger.gw_inventory_serials_list(jsonb)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- 1a. GET /v1/master/suppliers/:id/bank-accounts
CREATE OR REPLACE FUNCTION ledger.gw_supplier_bank_accounts_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_f           jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_supplier_id uuid;
  v_sup         RECORD;
  v_current     jsonb;
  v_requests    jsonb;
  v_items       jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  v_supplier_id := NULLIF(btrim(v_f ->> 'supplier_id'), '')::uuid;
  IF v_supplier_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: supplier_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT s.id, s.supplier_no, s.legal_name, s.bank_code, s.bank_branch, s.bank_account, s.iban, s.bic_swift
    INTO v_sup
    FROM ledger.suppliers s
   WHERE s.tenant_id = c.tenant_id AND s.id = v_supplier_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: supplier % not found', v_supplier_id USING ERRCODE = 'L5404';
  END IF;

  IF v_sup.bank_code IS NOT NULL OR v_sup.bank_account IS NOT NULL OR v_sup.iban IS NOT NULL THEN
    v_current := jsonb_build_object(
      'id',            v_sup.id::text,
      'supplier_id',   v_sup.id::text,
      'supplier_no',   v_sup.supplier_no,
      'legal_name',    v_sup.legal_name,
      'kind',          'ACTIVE',
      'status',        'ACTIVE',
      'bank_code',     v_sup.bank_code,
      'bank_branch',   v_sup.bank_branch,
      'bank_account',  v_sup.bank_account,
      'iban',          v_sup.iban,
      'bic_swift',     v_sup.bic_swift
    );
  ELSE
    v_current := NULL;
  END IF;

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_requests
    FROM (
      SELECT jsonb_build_object(
        'id',                        r.id::text,
        'supplier_id',               r.supplier_id::text,
        'kind',                      'CHANGE_REQUEST',
        'status',                    r.status,
        'bank_code',                 r.new_bank_code,
        'bank_branch',               r.new_bank_branch,
        'bank_account',              r.new_bank_account,
        'iban',                      r.new_iban,
        'bic_swift',                 r.new_bic_swift,
        'verification_evidence_ref', r.verification_evidence_ref,
        'requested_by',              r.requested_by::text,
        'requested_at',              r.requested_at::text,
        'approved_by',               r.approved_by::text,
        'decided_at',                r.decided_at::text,
        'decision_note',             r.decision_note,
        'revision',                  r.revision
      ) AS row_obj
        FROM ledger.supplier_bank_change_requests r
       WHERE r.tenant_id = c.tenant_id AND r.supplier_id = v_supplier_id
       ORDER BY r.requested_at DESC, r.id DESC
       LIMIT 100
    ) sub;

  v_items := CASE WHEN v_current IS NOT NULL THEN jsonb_build_array(v_current) || v_requests ELSE v_requests END;

  RETURN jsonb_build_object(
    'supplier_id',      v_supplier_id::text,
    'current_bank',     v_current,
    'pending_requests', v_requests,
    'items',            v_items,
    'count',            jsonb_array_length(v_items),
    'next_cursor',      NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_supplier_bank_accounts_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_supplier_bank_accounts_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_supplier_bank_accounts_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 1b. POST /v1/master/suppliers/:id/bank-accounts (governed maker-checker bank change request)
CREATE OR REPLACE FUNCTION ledger.gw_supplier_bank_account_request(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_p           jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_supplier_id uuid;
  v_req_id      uuid;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('treasury.supplier_bank_change');

  v_supplier_id := NULLIF(btrim(v_p ->> 'supplier_id'), '')::uuid;
  IF v_supplier_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: supplier_id is required' USING ERRCODE = 'L5400';
  END IF;

  v_req_id := ledger.request_supplier_bank_change(
    c.tenant_id,
    v_supplier_id,
    NULLIF(btrim(v_p ->> 'bank_code'), ''),
    NULLIF(btrim(v_p ->> 'bank_branch'), ''),
    NULLIF(btrim(v_p ->> 'bank_account'), ''),
    NULLIF(btrim(v_p ->> 'iban'), ''),
    NULLIF(btrim(v_p ->> 'bic_swift'), ''),
    COALESCE(NULLIF(btrim(v_p ->> 'verification_evidence_ref'), ''), 'erp-ux-supplier-bank-request')
  );

  RETURN jsonb_build_object(
    'request_id',  v_req_id::text,
    'supplier_id', v_supplier_id::text,
    'status',      'PENDING_APPROVAL'
  );
END;
$function$;

ALTER FUNCTION ledger.gw_supplier_bank_account_request(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_supplier_bank_account_request(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_supplier_bank_account_request(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 2. GET /v1/pricing/customer/:id
CREATE OR REPLACE FUNCTION ledger.gw_pricing_customer_get(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_f           jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_customer_id uuid;
  v_cust        RECORD;
  v_specials    jsonb;
  v_discounts   jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  v_customer_id := NULLIF(btrim(v_f ->> 'customer_id'), '')::uuid;
  IF v_customer_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: customer_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT cu.id, cu.customer_no, cu.legal_name, cu.default_price_list_code, cu.default_discount_bps
    INTO v_cust
    FROM ledger.customers cu
   WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: customer % not found', v_customer_id USING ERRCODE = 'L5404';
  END IF;

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_specials
    FROM (
      SELECT jsonb_build_object(
        'id',                        sp.id::text,
        'customer_id',               sp.customer_id::text,
        'item_id',                   sp.item_id::text,
        'internal_sku',              it.internal_sku,
        'item_name',                 it.item_name,
        'uom_name',                  sp.uom_name,
        'min_qty_scaled4',           sp.min_qty_scaled4,
        'currency_code',             btrim(sp.currency_code),
        'special_unit_price_micros', sp.special_unit_price_micros,
        'special_discount_bps',      sp.special_discount_bps,
        'effective_from',            sp.effective_from::text,
        'effective_to',              sp.effective_to::text,
        'is_active',                 sp.is_active
      ) AS row_obj
        FROM ledger.customer_special_prices sp
        JOIN ledger.items it
          ON it.tenant_id = sp.tenant_id AND it.id = sp.item_id
       WHERE sp.tenant_id = c.tenant_id AND sp.customer_id = v_customer_id
       ORDER BY it.internal_sku ASC, sp.min_qty_scaled4 ASC, sp.id ASC
    ) sub;

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_discounts
    FROM (
      SELECT jsonb_build_object(
        'id',             fd.id::text,
        'customer_id',    fd.customer_id::text,
        'family_id',      fd.family_id::text,
        'family_code',    fam.family_code,
        'family_name',    fam.family_name,
        'discount_bps',   fd.discount_bps,
        'effective_from', fd.effective_from::text,
        'effective_to',   fd.effective_to::text,
        'is_active',      fd.is_active,
        'created_at',     fd.created_at::text
      ) AS row_obj
        FROM ledger.customer_family_discounts fd
        JOIN ledger.item_families fam
          ON fam.tenant_id = fd.tenant_id AND fam.id = fd.family_id
       WHERE fd.tenant_id = c.tenant_id AND fd.customer_id = v_customer_id
       ORDER BY fam.family_code ASC, fd.effective_from DESC, fd.id ASC
    ) sub;

  RETURN jsonb_build_object(
    'customer_id',             v_cust.id::text,
    'customer_no',             v_cust.customer_no,
    'legal_name',              v_cust.legal_name,
    'default_price_list_code', v_cust.default_price_list_code,
    'default_discount_bps',    v_cust.default_discount_bps,
    'items',                   v_specials,
    'special_prices',          v_specials,
    'family_discounts',        v_discounts,
    'count',                   jsonb_array_length(v_specials),
    'next_cursor',             NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_pricing_customer_get(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_pricing_customer_get(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_pricing_customer_get(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 3. GET /v1/inventory/movements
CREATE OR REPLACE FUNCTION ledger.gw_inventory_movements_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c              ledger.request_context;
  v_f            jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_item_id      uuid := NULLIF(btrim(v_f ->> 'item_id'), '')::uuid;
  v_warehouse_id uuid := NULLIF(btrim(v_f ->> 'warehouse_id'), '')::uuid;
  v_from_date    date := NULLIF(btrim(v_f ->> 'from_date'), '')::date;
  v_to_date      date := NULLIF(btrim(v_f ->> 'to_date'), '')::date;
  v_cursor       bigint := NULLIF(btrim(v_f ->> 'cursor'), '')::bigint;
  v_limit        int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_rows         jsonb;
  v_next_cursor  text := NULL;
  v_cnt          int;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('inventory.read');

  WITH matched AS (
    SELECT
      m.id,
      m.movement_seq,
      m.movement_date,
      m.fiscal_period_id,
      m.item_id,
      it.internal_sku,
      it.item_name,
      m.warehouse_id,
      w.warehouse_code,
      w.warehouse_name,
      m.valuation_pool,
      m.lot_id,
      lt.lot_no,
      m.movement_kind,
      m.qty_delta_scaled4,
      m.unit_cost_micros,
      m.total_cost_agorot,
      m.source_document_id,
      d.doc_type,
      d.doc_no,
      m.source_document_line_id,
      m.transfer_pair_id,
      m.reverses_movement_id,
      m.assembly_order_id,
      m.import_case_id,
      m.bonded_release_id,
      m.stock_count_id,
      m.cogs_je_id,
      m.adjustment_reason,
      m.created_at
    FROM ledger.inventory_movements m
    JOIN ledger.items it
      ON it.tenant_id = m.tenant_id AND it.id = m.item_id
    JOIN ledger.warehouses w
      ON w.tenant_id = m.tenant_id AND w.id = m.warehouse_id
    LEFT JOIN ledger.inventory_lots lt
      ON lt.tenant_id = m.tenant_id AND lt.id = m.lot_id
    LEFT JOIN ledger.documents d
      ON d.tenant_id = m.tenant_id AND d.id = m.source_document_id
    WHERE m.tenant_id = c.tenant_id
      AND (v_item_id IS NULL OR m.item_id = v_item_id)
      AND (v_warehouse_id IS NULL OR m.warehouse_id = v_warehouse_id)
      AND (v_from_date IS NULL OR m.movement_date >= v_from_date)
      AND (v_to_date IS NULL OR m.movement_date <= v_to_date)
      AND (v_cursor IS NULL OR m.movement_seq < v_cursor)
    ORDER BY m.movement_seq DESC
    LIMIT v_limit + 1
  ),
  page AS (
    SELECT * FROM matched LIMIT v_limit
  )
  SELECT
    COALESCE(jsonb_agg(jsonb_build_object(
      'id',                      p.id::text,
      'movement_seq',            p.movement_seq,
      'movement_date',           p.movement_date::text,
      'fiscal_period_id',        p.fiscal_period_id::text,
      'item_id',                 p.item_id::text,
      'internal_sku',            p.internal_sku,
      'item_name',               p.item_name,
      'warehouse_id',            p.warehouse_id::text,
      'warehouse_code',          p.warehouse_code,
      'warehouse_name',          p.warehouse_name,
      'valuation_pool',          p.valuation_pool,
      'lot_id',                  p.lot_id::text,
      'lot_no',                  p.lot_no,
      'movement_kind',           p.movement_kind,
      'qty_delta_scaled4',       p.qty_delta_scaled4,
      'unit_cost_micros',        p.unit_cost_micros,
      'total_cost_agorot',       p.total_cost_agorot,
      'source_document_id',      p.source_document_id::text,
      'source_doc_type',         NULLIF(btrim(p.doc_type), ''),
      'source_doc_no',           p.doc_no,
      'source_document_line_id', p.source_document_line_id::text,
      'transfer_pair_id',        p.transfer_pair_id::text,
      'reverses_movement_id',    p.reverses_movement_id::text,
      'assembly_order_id',       p.assembly_order_id::text,
      'import_case_id',          p.import_case_id::text,
      'bonded_release_id',       p.bonded_release_id::text,
      'stock_count_id',          p.stock_count_id::text,
      'cogs_je_id',              p.cogs_je_id::text,
      'adjustment_reason',       p.adjustment_reason,
      'created_at',              p.created_at::text
    ) ORDER BY p.movement_seq DESC), '[]'::jsonb),
    (SELECT CASE WHEN count(*) > v_limit THEN (SELECT min(movement_seq)::text FROM page) ELSE NULL END FROM matched)
  INTO v_rows, v_next_cursor
  FROM page p;

  v_cnt := jsonb_array_length(v_rows);
  RETURN jsonb_build_object(
    'items',       v_rows,
    'count',       v_cnt,
    'next_cursor', v_next_cursor
  );
END;
$function$;

ALTER FUNCTION ledger.gw_inventory_movements_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_inventory_movements_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_inventory_movements_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 4. GET /v1/inventory/stock-counts
CREATE OR REPLACE FUNCTION ledger.gw_stock_counts_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c              ledger.request_context;
  v_f            jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_status       text := NULLIF(btrim(v_f ->> 'status'), '');
  v_warehouse_id uuid := NULLIF(btrim(v_f ->> 'warehouse_id'), '')::uuid;
  v_limit        int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_offset       int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows         jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('inventory.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                    sc.id::text,
        'count_no',              sc.count_no,
        'count_kind',            sc.count_kind,
        'fiscal_year_id',        sc.fiscal_year_id::text,
        'tax_year',              fy.tax_year,
        'balance_sheet_date',    sc.balance_sheet_date::text,
        'count_date',            sc.count_date::text,
        'warehouse_id',          sc.warehouse_id::text,
        'warehouse_code',        w.warehouse_code,
        'warehouse_name',        w.warehouse_name,
        'cutoff_movement_seq',   sc.cutoff_movement_seq,
        'status',                sc.status,
        'doc_840_id',            sc.doc_840_id::text,
        'adjustment_je_id',      sc.adjustment_je_id::text,
        'adjustment_je_mode',    sc.adjustment_je_mode,
        'line_count',            (SELECT count(*)::int FROM ledger.stock_count_lines l WHERE l.tenant_id = sc.tenant_id AND l.stock_count_id = sc.id),
        'signed_at',             sc.signed_at::text,
        'created_at',            sc.created_at::text
      ) AS row_obj
        FROM ledger.stock_counts sc
        LEFT JOIN ledger.warehouses w
          ON w.tenant_id = sc.tenant_id AND w.id = sc.warehouse_id
        LEFT JOIN ledger.fiscal_years fy
          ON fy.tenant_id = sc.tenant_id AND fy.id = sc.fiscal_year_id
       WHERE sc.tenant_id = c.tenant_id
         AND (v_status IS NULL OR sc.status = v_status)
         AND (v_warehouse_id IS NULL OR sc.warehouse_id = v_warehouse_id)
       ORDER BY sc.count_date DESC, sc.created_at DESC, sc.id DESC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'items',       v_rows,
    'count',       jsonb_array_length(v_rows),
    'next_cursor', NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_stock_counts_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_stock_counts_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_stock_counts_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 5a. GET /v1/pricing/price-lists
CREATE OR REPLACE FUNCTION ledger.gw_price_lists_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_search    text := NULLIF(btrim(v_f ->> 'search'), '');
  v_is_active boolean := CASE WHEN v_f ? 'is_active' AND v_f ->> 'is_active' IS NOT NULL THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_offset    int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows      jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                 pl.id::text,
        'price_list_code',    pl.price_list_code,
        'price_list_name',    pl.price_list_name,
        'list_kind',          pl.list_kind,
        'currency_code',      btrim(pl.currency_code),
        'prices_include_vat', pl.prices_include_vat,
        'effective_from',     pl.effective_from::text,
        'effective_to',       pl.effective_to::text,
        'is_active',          pl.is_active,
        'is_b2c_consumer',    pl.is_b2c_consumer,
        'item_count',         (SELECT count(*)::int FROM ledger.price_list_items pli WHERE pli.tenant_id = pl.tenant_id AND pli.price_list_id = pl.id)
      ) AS row_obj
        FROM ledger.price_lists pl
       WHERE pl.tenant_id = c.tenant_id
         AND (v_is_active IS NULL OR pl.is_active = v_is_active)
         AND (
           v_search IS NULL
           OR pl.price_list_code ILIKE '%' || v_search || '%'
           OR pl.price_list_name ILIKE '%' || v_search || '%'
         )
       ORDER BY pl.price_list_code ASC, pl.id ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'items',       v_rows,
    'count',       jsonb_array_length(v_rows),
    'next_cursor', NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_price_lists_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_price_lists_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_price_lists_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 5b. GET /v1/pricing/price-lists/:id/items
CREATE OR REPLACE FUNCTION ledger.gw_price_list_items_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c               ledger.request_context;
  v_f             jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_price_list_id uuid;
  v_search        text := NULLIF(btrim(v_f ->> 'search'), '');
  v_limit         int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_offset        int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows          jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  v_price_list_id := NULLIF(btrim(v_f ->> 'price_list_id'), '')::uuid;
  IF v_price_list_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: price_list_id is required' USING ERRCODE = 'L5400';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM ledger.price_lists pl WHERE pl.tenant_id = c.tenant_id AND pl.id = v_price_list_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: price_list % not found', v_price_list_id USING ERRCODE = 'L5404';
  END IF;

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                pli.id::text,
        'price_list_id',     pli.price_list_id::text,
        'item_id',           pli.item_id::text,
        'internal_sku',      it.internal_sku,
        'item_name',         it.item_name,
        'uom_name',          pli.uom_name,
        'min_qty_scaled4',   pli.min_qty_scaled4,
        'unit_price_micros', pli.unit_price_micros,
        'discount_bps',      pli.discount_bps
      ) AS row_obj
        FROM ledger.price_list_items pli
        JOIN ledger.items it
          ON it.tenant_id = pli.tenant_id AND it.id = pli.item_id
       WHERE pli.tenant_id = c.tenant_id
         AND pli.price_list_id = v_price_list_id
         AND (
           v_search IS NULL
           OR it.internal_sku ILIKE '%' || v_search || '%'
           OR it.item_name ILIKE '%' || v_search || '%'
         )
       ORDER BY it.internal_sku ASC, pli.min_qty_scaled4 ASC, pli.id ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'price_list_id', v_price_list_id::text,
    'items',         v_rows,
    'count',         jsonb_array_length(v_rows),
    'next_cursor',   NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_price_list_items_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_price_list_items_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_price_list_items_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 6. GET /v1/master/item-families
CREATE OR REPLACE FUNCTION ledger.gw_item_families_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_search    text := NULLIF(btrim(v_f ->> 'search'), '');
  v_is_active boolean := CASE WHEN v_f ? 'is_active' AND v_f ->> 'is_active' IS NOT NULL THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_offset    int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows      jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                 f.id::text,
        'family_code',        f.family_code,
        'family_name',        f.family_name,
        'parent_family_id',   f.parent_family_id::text,
        'parent_family_code', pf.family_code,
        'parent_family_name', pf.family_name,
        'sku_pattern',        f.sku_pattern,
        'sku_next_seq',       f.sku_next_seq,
        'is_active',          f.is_active
      ) AS row_obj
        FROM ledger.item_families f
        LEFT JOIN ledger.item_families pf
          ON pf.tenant_id = f.tenant_id AND pf.id = f.parent_family_id
       WHERE f.tenant_id = c.tenant_id
         AND (v_is_active IS NULL OR f.is_active = v_is_active)
         AND (
           v_search IS NULL
           OR f.family_code ILIKE '%' || v_search || '%'
           OR f.family_name ILIKE '%' || v_search || '%'
         )
       ORDER BY f.family_code ASC, f.id ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'items',       v_rows,
    'count',       jsonb_array_length(v_rows),
    'next_cursor', NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_item_families_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_item_families_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_item_families_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 7. GET /v1/accounting/fiscal-years
CREATE OR REPLACE FUNCTION ledger.gw_fiscal_years_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_f        jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_tax_year int := NULLIF(btrim(v_f ->> 'tax_year'), '')::int;
  v_status   text := NULLIF(btrim(v_f ->> 'status'), '');
  v_limit    int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 50), 1), 200);
  v_rows     jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('ledger.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',         fy.id::text,
        'tax_year',   fy.tax_year,
        'start_date', fy.start_date::text,
        'end_date',   fy.end_date::text,
        'status',     fy.status,
        'closed_by',  fy.closed_by::text,
        'closed_at',  fy.closed_at::text,
        'periods',    COALESCE((
          SELECT jsonb_agg(jsonb_build_object(
            'id',                fp.id::text,
            'period_kind',       fp.period_kind,
            'period_seq',        fp.period_seq,
            'period_code',       fp.period_code,
            'vat_report_period', NULLIF(btrim(fp.vat_report_period), ''),
            'start_date',        fp.start_date::text,
            'end_date',          fp.end_date::text,
            'gl_status',         fp.gl_status,
            'vat_status',        fp.vat_status,
            'vat_locked_at',     fp.vat_locked_at::text
          ) ORDER BY fp.period_seq ASC)
            FROM ledger.fiscal_periods fp
           WHERE fp.tenant_id = fy.tenant_id AND fp.fiscal_year_id = fy.id
        ), '[]'::jsonb)
      ) AS row_obj
        FROM ledger.fiscal_years fy
       WHERE fy.tenant_id = c.tenant_id
         AND (v_tax_year IS NULL OR fy.tax_year = v_tax_year)
         AND (v_status IS NULL OR fy.status = v_status)
       ORDER BY fy.tax_year DESC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object(
    'items',       v_rows,
    'count',       jsonb_array_length(v_rows),
    'next_cursor', NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_fiscal_years_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_fiscal_years_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_fiscal_years_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 8. GET /v1/master/banks
CREATE OR REPLACE FUNCTION ledger.gw_erp_banks_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_search    text := NULLIF(btrim(v_f ->> 'search'), '');
  v_bank_code int := NULLIF(btrim(v_f ->> 'bank_code'), '')::int;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_biz       jsonb;
  v_dir       jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_biz
    FROM (
      SELECT jsonb_build_object(
        'id',              ba.id::text,
        'bank_account_code', ba.bank_account_code,
        'account_label',   ba.account_label,
        'institution_kind', ba.institution_kind,
        'bank_code',       ba.bank_code,
        'branch_no',       ba.branch_no,
        'account_no',      ba.account_no_norm,
        'iban',            ba.iban,
        'bic_swift',       ba.bic_swift,
        'currency_code',   btrim(ba.currency_code),
        'gl_account_id',   ba.gl_account_id::text,
        'gl_account_no',   ga.account_no,
        'gl_account_name', ga.account_name,
        'gl_kind',         ba.gl_kind,
        'credit_facility_limit_agorot', ba.credit_facility_limit_agorot,
        'is_active',       ba.is_active
      ) AS row_obj
        FROM ledger.bank_accounts ba
        LEFT JOIN ledger.gl_accounts ga
          ON ga.tenant_id = ba.tenant_id AND ga.id = ba.gl_account_id
       WHERE ba.tenant_id = c.tenant_id
         AND (v_bank_code IS NULL OR ba.bank_code = v_bank_code)
         AND (
           v_search IS NULL
           OR ba.bank_account_code ILIKE '%' || v_search || '%'
           OR ba.account_label ILIKE '%' || v_search || '%'
           OR COALESCE(ba.account_no_norm, '') ILIKE '%' || v_search || '%'
         )
       ORDER BY ba.bank_account_code ASC, ba.id ASC
       LIMIT v_limit
    ) sub;

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_dir
    FROM (
      SELECT jsonb_build_object(
        'bank_code',      d.bank_code,
        'branch_no',      d.branch_no,
        'bank_name_he',   d.bank_name_he,
        'branch_name_he', d.branch_name_he,
        'city_he',        d.city_he,
        'bic_swift',      d.bic_swift,
        'is_active',      d.is_active
      ) AS row_obj
        FROM ledger.il_bank_directory d
       WHERE (v_bank_code IS NULL OR d.bank_code = v_bank_code)
         AND (
           v_search IS NULL
           OR d.bank_name_he ILIKE '%' || v_search || '%'
           OR COALESCE(d.branch_name_he, '') ILIKE '%' || v_search || '%'
           OR COALESCE(d.city_he, '') ILIKE '%' || v_search || '%'
           OR d.bank_code::text = v_search
         )
       ORDER BY d.bank_code ASC, d.branch_no ASC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object(
    'items',                  v_biz,
    'bank_accounts',          v_biz,
    'directory',              v_dir,
    'count',                  jsonb_array_length(v_biz),
    'directory_count',        jsonb_array_length(v_dir),
    'next_cursor',            NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_erp_banks_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_erp_banks_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_erp_banks_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 9. GET /v1/accounting/budgets
CREATE OR REPLACE FUNCTION ledger.gw_budgets_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_f           jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_fiscal_year int := NULLIF(btrim(v_f ->> 'fiscal_year'), '')::int;
  v_status      text := NULLIF(btrim(v_f ->> 'status'), '');
  v_limit       int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_offset      int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows        jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('ledger.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',             b.id::text,
        'budget_code',    b.budget_code,
        'budget_name',    b.budget_name,
        'fiscal_year_id', b.fiscal_year_id::text,
        'tax_year',       fy.tax_year,
        'version_no',     b.version_no,
        'status',         b.status,
        'approved_by',    b.approved_by::text,
        'approved_at',    b.approved_at::text,
        'created_at',     b.created_at::text,
        'lines',          COALESCE((
          SELECT jsonb_agg(jsonb_build_object(
            'id',                   bl.id::text,
            'fiscal_period_id',     bl.fiscal_period_id::text,
            'period_code',          fp.period_code,
            'gl_account_id',        bl.gl_account_id::text,
            'account_no',           ga.account_no,
            'account_name',         ga.account_name,
            'dimension_value_id',   bl.dimension_value_id::text,
            'dimension_value_code', dv.value_code,
            'budget_amount_agorot', bl.budget_amount_agorot,
            'notes',                bl.notes
          ) ORDER BY ga.account_no ASC, fp.period_seq ASC NULLS FIRST, bl.id ASC)
            FROM ledger.budget_lines bl
            JOIN ledger.gl_accounts ga
              ON ga.tenant_id = bl.tenant_id AND ga.id = bl.gl_account_id
            LEFT JOIN ledger.fiscal_periods fp
              ON fp.tenant_id = bl.tenant_id AND fp.id = bl.fiscal_period_id
            LEFT JOIN ledger.dimension_values dv
              ON dv.tenant_id = bl.tenant_id AND dv.id = bl.dimension_value_id
           WHERE bl.tenant_id = b.tenant_id AND bl.budget_id = b.id
        ), '[]'::jsonb)
      ) AS row_obj
        FROM ledger.budgets b
        JOIN ledger.fiscal_years fy
          ON fy.tenant_id = b.tenant_id AND fy.id = b.fiscal_year_id
       WHERE b.tenant_id = c.tenant_id
         AND (v_fiscal_year IS NULL OR fy.tax_year = v_fiscal_year)
         AND (v_status IS NULL OR b.status = v_status)
       ORDER BY fy.tax_year DESC, b.budget_code ASC, b.version_no DESC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'items',       v_rows,
    'count',       jsonb_array_length(v_rows),
    'next_cursor', NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_budgets_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_budgets_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_budgets_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 10. GET /v1/accounting/dimensions
CREATE OR REPLACE FUNCTION ledger.gw_dimensions_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_search    text := NULLIF(btrim(v_f ->> 'search'), '');
  v_is_active boolean := CASE WHEN v_f ? 'is_active' AND v_f ->> 'is_active' IS NOT NULL THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_rows      jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('ledger.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                   d.id::text,
        'dim_code',             d.dim_code,
        'dim_name',             d.dim_name,
        'required_for_classes', COALESCE(to_jsonb(d.required_for_classes), '[]'::jsonb),
        'is_active',            d.is_active,
        'values',               COALESCE((
          SELECT jsonb_agg(jsonb_build_object(
            'id',         dv.id::text,
            'value_code', dv.value_code,
            'value_name', dv.value_name,
            'is_active',  dv.is_active
          ) ORDER BY dv.value_code ASC)
            FROM ledger.dimension_values dv
           WHERE dv.tenant_id = d.tenant_id AND dv.dimension_id = d.id
        ), '[]'::jsonb)
      ) AS row_obj
        FROM ledger.dimensions d
       WHERE d.tenant_id = c.tenant_id
         AND (v_is_active IS NULL OR d.is_active = v_is_active)
         AND (
           v_search IS NULL
           OR d.dim_code ILIKE '%' || v_search || '%'
           OR d.dim_name ILIKE '%' || v_search || '%'
         )
       ORDER BY d.dim_code ASC, d.id ASC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object(
    'items',       v_rows,
    'count',       jsonb_array_length(v_rows),
    'next_cursor', NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_dimensions_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_dimensions_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_dimensions_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 11. GET /v1/master/branches
CREATE OR REPLACE FUNCTION ledger.gw_branches_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_search    text := NULLIF(btrim(v_f ->> 'search'), '');
  v_is_active boolean := CASE WHEN v_f ? 'is_active' AND v_f ->> 'is_active' IS NOT NULL THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_rows      jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',          b.id::text,
        'branch_code', b.branch_code,
        'branch_name', b.branch_name,
        'is_default',  b.is_default,
        'is_active',   b.is_active
      ) AS row_obj
        FROM ledger.branches b
       WHERE b.tenant_id = c.tenant_id
         AND (v_is_active IS NULL OR b.is_active = v_is_active)
         AND (
           v_search IS NULL
           OR b.branch_code ILIKE '%' || v_search || '%'
           OR b.branch_name ILIKE '%' || v_search || '%'
         )
       ORDER BY b.is_default DESC, b.branch_code ASC, b.id ASC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object(
    'items',       v_rows,
    'count',       jsonb_array_length(v_rows),
    'next_cursor', NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_branches_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_branches_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_branches_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 12. GET /v1/crm/territories
CREATE OR REPLACE FUNCTION crm.gw_crm_territories_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'crm', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_search    text := NULLIF(btrim(v_f ->> 'search'), '');
  v_is_active boolean := CASE WHEN v_f ? 'is_active' AND v_f ->> 'is_active' IS NOT NULL THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_rows      jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                       t.id::text,
        'territory_code',           t.territory_code,
        'territory_name',           t.territory_name,
        'is_system_unassigned',     t.is_system_unassigned,
        'agent_dimension_id',       t.agent_dimension_id::text,
        'agent_dimension_value_id', t.agent_dimension_value_id::text,
        'default_owner_user_id',    t.default_owner_user_id::text,
        'is_active',                t.is_active,
        'created_at',               t.created_at::text
      ) AS row_obj
        FROM crm.sales_territories t
       WHERE t.tenant_id = c.tenant_id
         AND (v_is_active IS NULL OR t.is_active = v_is_active)
         AND (
           v_search IS NULL
           OR t.territory_code ILIKE '%' || v_search || '%'
           OR t.territory_name ILIKE '%' || v_search || '%'
         )
       ORDER BY t.territory_code ASC, t.id ASC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object(
    'items',       v_rows,
    'count',       jsonb_array_length(v_rows),
    'next_cursor', NULL
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_territories_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_territories_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_territories_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 13. GET /v1/inventory/serials (serials + lots)
CREATE OR REPLACE FUNCTION ledger.gw_inventory_serials_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c              ledger.request_context;
  v_f            jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_item_id      uuid := NULLIF(btrim(v_f ->> 'item_id'), '')::uuid;
  v_warehouse_id uuid := NULLIF(btrim(v_f ->> 'warehouse_id'), '')::uuid;
  v_status       text := NULLIF(btrim(v_f ->> 'status'), '');
  v_search       text := NULLIF(btrim(v_f ->> 'search'), '');
  v_limit        int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_offset       int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_serials      jsonb;
  v_lots         jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('inventory.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_serials
    FROM (
      SELECT jsonb_build_object(
        'id',                  s.id::text,
        'item_id',             s.item_id::text,
        'internal_sku',        it.internal_sku,
        'item_name',           it.item_name,
        'serial_no',           s.serial_no,
        'lot_id',              s.lot_id::text,
        'lot_no',              lt.lot_no,
        'warehouse_id',        s.warehouse_id::text,
        'warehouse_code',      w.warehouse_code,
        'warehouse_name',      w.warehouse_name,
        'location_id',         s.location_id::text,
        'status',              s.status,
        'in_movement_id',      s.in_movement_id::text,
        'out_movement_id',     s.out_movement_id::text,
        'shipped_document_id', s.shipped_document_id::text,
        'created_at',          s.created_at::text
      ) AS row_obj
        FROM ledger.inventory_serials s
        JOIN ledger.items it
          ON it.tenant_id = s.tenant_id AND it.id = s.item_id
        LEFT JOIN ledger.warehouses w
          ON w.tenant_id = s.tenant_id AND w.id = s.warehouse_id
        LEFT JOIN ledger.inventory_lots lt
          ON lt.tenant_id = s.tenant_id AND lt.id = s.lot_id
       WHERE s.tenant_id = c.tenant_id
         AND (v_item_id IS NULL OR s.item_id = v_item_id)
         AND (v_warehouse_id IS NULL OR s.warehouse_id = v_warehouse_id)
         AND (v_status IS NULL OR s.status = v_status)
         AND (
           v_search IS NULL
           OR s.serial_no ILIKE '%' || v_search || '%'
           OR it.internal_sku ILIKE '%' || v_search || '%'
           OR it.item_name ILIKE '%' || v_search || '%'
           OR COALESCE(lt.lot_no, '') ILIKE '%' || v_search || '%'
         )
       ORDER BY s.created_at DESC, s.serial_no ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_lots
    FROM (
      SELECT jsonb_build_object(
        'id',                lt.id::text,
        'item_id',           lt.item_id::text,
        'internal_sku',      it.internal_sku,
        'item_name',         it.item_name,
        'lot_no',            lt.lot_no,
        'manufactured_date', lt.manufactured_date::text,
        'expiry_date',       lt.expiry_date::text,
        'supplier_lot_no',   lt.supplier_lot_no,
        'import_case_id',    lt.import_case_id::text,
        'qc_status',         lt.qc_status,
        'created_at',        lt.created_at::text
      ) AS row_obj
        FROM ledger.inventory_lots lt
        JOIN ledger.items it
          ON it.tenant_id = lt.tenant_id AND it.id = lt.item_id
       WHERE lt.tenant_id = c.tenant_id
         AND (v_item_id IS NULL OR lt.item_id = v_item_id)
         AND (
           v_search IS NULL
           OR lt.lot_no ILIKE '%' || v_search || '%'
           OR it.internal_sku ILIKE '%' || v_search || '%'
           OR it.item_name ILIKE '%' || v_search || '%'
         )
       ORDER BY lt.created_at DESC, lt.lot_no ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'items',       v_serials,
    'lots',        v_lots,
    'count',       jsonb_array_length(v_serials),
    'lots_count',  jsonb_array_length(v_lots),
    'next_cursor', NULL
  );
END;
$function$;

ALTER FUNCTION ledger.gw_inventory_serials_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_inventory_serials_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_inventory_serials_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
