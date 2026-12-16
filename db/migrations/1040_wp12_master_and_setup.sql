-- ============================================================================
-- 1040 — WP-12: Master Data Reads, Master Data Writers & Company Setup Update
--
-- Adds Layer 5 gateway functions (all SECURITY DEFINER, owned by il_erp_guard,
-- pinned search_path, REVOKE ALL FROM PUBLIC, integer BIGINT only, strict
-- tenant isolation, and hash-chained audit_events on every mutation):
--
--   Reads (STABLE; callable by il_erp_tier1_ro..il_erp_cpa_auditor):
--     1. ledger.gw_master_customers_list(jsonb)
--     2. ledger.gw_master_suppliers_list(jsonb)
--     3. ledger.gw_master_items_list(jsonb)
--     4. ledger.gw_master_warehouses_list(jsonb)
--     5. ledger.gw_master_accounts_list(jsonb)
--     6. ledger.gw_master_vat_rules_list(jsonb)
--
--   Writers (VOLATILE; with audit_events):
--     7. ledger.gw_master_customer_upsert(jsonb)
--     8. ledger.gw_master_supplier_upsert(jsonb)
--     9. ledger.gw_master_item_upsert(jsonb)
--    10. ledger.gw_master_warehouse_upsert(jsonb)
--    11. ledger.gw_master_account_upsert(jsonb)
--    12. ledger.gw_master_vat_rule_upsert(jsonb)
--    13. ledger.gw_master_bank_account_upsert(jsonb)
--    14. ledger.gw_master_cashbox_upsert(jsonb)
--    15. ledger.gw_setup_company_update(jsonb)  (console-only via l6a_console_ctx)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- Internal helper: allocate a unique gl_accounts.account_no (<= 15 chars)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._wp12_alloc_account_no(
  p_tenant_id uuid,
  p_prefix    text,
  p_code      text
)
RETURNS varchar(15)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_clean     text;
  v_candidate varchar(15);
  v_attempt   int := 0;
BEGIN
  v_clean := regexp_replace(COALESCE(p_code, ''), '[^A-Za-z0-9_.\-/א-ת]', '', 'g');
  IF v_clean = '' THEN
    v_clean := encode(public.gen_random_bytes(4), 'hex');
  END IF;

  v_candidate := left(p_prefix || v_clean, 15);
  WHILE EXISTS (
    SELECT 1 FROM ledger.gl_accounts
     WHERE tenant_id = p_tenant_id AND account_no = v_candidate
  ) LOOP
    v_attempt := v_attempt + 1;
    IF v_attempt > 20 THEN
      RAISE EXCEPTION 'ACCOUNT_NO_ALLOCATION_FAILED: unable to allocate unique account_no'
        USING ERRCODE = 'L5409';
    END IF;
    v_candidate := left(p_prefix || left(v_clean, 6) || '-' || encode(public.gen_random_bytes(3), 'hex'), 15);
  END LOOP;

  RETURN v_candidate;
END;
$function$;

ALTER FUNCTION ledger._wp12_alloc_account_no(uuid, text, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._wp12_alloc_account_no(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._wp12_alloc_account_no(uuid, text, text) TO il_erp_guard;

-- ============================================================================
-- READS (1..6)
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. ledger.gw_master_customers_list(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_customers_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_id        uuid := NULLIF(v_f ->> 'id', '')::uuid;
  v_no        text := NULLIF(btrim(v_f ->> 'customer_no'), '');
  v_vat_id    text := NULLIF(btrim(v_f ->> 'vat_id'), '');
  v_kind      text := NULLIF(btrim(v_f ->> 'customer_kind'), '');
  v_search    text := NULLIF(btrim(v_f ->> 'search'), '');
  v_is_active boolean := CASE WHEN v_f ? 'is_active' AND v_f ->> 'is_active' IS NOT NULL THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_offset    int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows      jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                      cu.id::text,
        'customer_no',             cu.customer_no,
        'gl_account_id',           cu.gl_account_id::text,
        'billing_customer_id',     cu.billing_customer_id::text,
        'customer_kind',           cu.customer_kind,
        'is_walkin_b2c_pool',      cu.is_walkin_b2c_pool,
        'tax_classification',      cu.tax_classification,
        'legal_name',              cu.legal_name,
        'vat_id',                  NULLIF(btrim(cu.vat_id), ''),
        'vat_union_id',            NULLIF(btrim(cu.vat_union_id), ''),
        'passport_no_for_tourist', cu.passport_no_for_tourist,
        'payment_term_id',         cu.payment_term_id::text,
        'credit_limit_agorot',     cu.credit_limit_agorot,
        'credit_hold',             cu.credit_hold,
        'phone',                   cu.phone,
        'email',                   cu.email,
        'default_price_list_code', cu.default_price_list_code,
        'default_discount_bps',    cu.default_discount_bps,
        'is_active',               cu.is_active
      ) AS row_obj
        FROM ledger.customers cu
       WHERE cu.tenant_id = c.tenant_id
         AND (v_id IS NULL OR cu.id = v_id)
         AND (v_no IS NULL OR cu.customer_no = v_no)
         AND (v_vat_id IS NULL OR btrim(cu.vat_id) = v_vat_id)
         AND (v_kind IS NULL OR cu.customer_kind = v_kind)
         AND (v_is_active IS NULL OR cu.is_active = v_is_active)
         AND (
           v_search IS NULL
           OR cu.legal_name ILIKE '%' || v_search || '%'
           OR cu.customer_no ILIKE '%' || v_search || '%'
           OR COALESCE(cu.vat_id, '') ILIKE '%' || v_search || '%'
         )
       ORDER BY cu.customer_no ASC, cu.id ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'customers', v_rows,
    'count',     jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_customers_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_customers_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_customers_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 2. ledger.gw_master_suppliers_list(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_suppliers_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_id        uuid := NULLIF(v_f ->> 'id', '')::uuid;
  v_no        text := NULLIF(btrim(v_f ->> 'supplier_no'), '');
  v_vat_id    text := NULLIF(btrim(v_f ->> 'vat_id'), '');
  v_kind      text := NULLIF(btrim(v_f ->> 'supplier_kind'), '');
  v_search    text := NULLIF(btrim(v_f ->> 'search'), '');
  v_is_active boolean := CASE WHEN v_f ? 'is_active' AND v_f ->> 'is_active' IS NOT NULL THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_offset    int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows      jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                         su.id::text,
        'supplier_no',                su.supplier_no,
        'form856_supplier_num',       su.form856_supplier_num,
        'gl_account_id',              su.gl_account_id::text,
        'supplier_kind',              su.supplier_kind,
        'tax_classification',         su.tax_classification,
        'residency_code_856',         btrim(su.residency_code_856),
        'entity_type_856',            btrim(su.entity_type_856),
        'legal_name',                 su.legal_name,
        'latin_name_856',             su.latin_name_856,
        'vat_id',                     NULLIF(btrim(su.vat_id), ''),
        'vat_union_id',               NULLIF(btrim(su.vat_union_id), ''),
        'income_tax_file_no',         NULLIF(btrim(su.income_tax_file_no), ''),
        'foreign_tax_id',             su.foreign_tax_id,
        'country_code',               btrim(su.country_code),
        'payment_term_id',            su.payment_term_id::text,
        'default_deduction_type_856', btrim(su.default_deduction_type_856),
        'default_system1000_section', su.default_system1000_section,
        'vat_registration_status',    su.vat_registration_status,
        'avl_status',                 su.avl_status,
        'is_active',                  su.is_active
      ) AS row_obj
        FROM ledger.suppliers su
       WHERE su.tenant_id = c.tenant_id
         AND (v_id IS NULL OR su.id = v_id)
         AND (v_no IS NULL OR su.supplier_no = v_no)
         AND (v_vat_id IS NULL OR btrim(su.vat_id) = v_vat_id)
         AND (v_kind IS NULL OR su.supplier_kind = v_kind)
         AND (v_is_active IS NULL OR su.is_active = v_is_active)
         AND (
           v_search IS NULL
           OR su.legal_name ILIKE '%' || v_search || '%'
           OR su.supplier_no ILIKE '%' || v_search || '%'
           OR COALESCE(su.vat_id, '') ILIKE '%' || v_search || '%'
         )
       ORDER BY su.supplier_no ASC, su.id ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'suppliers', v_rows,
    'count',     jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_suppliers_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_suppliers_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_suppliers_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 3. ledger.gw_master_items_list(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_items_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_id        uuid := NULLIF(v_f ->> 'id', '')::uuid;
  v_sku       text := NULLIF(btrim(v_f ->> 'internal_sku'), '');
  v_kind      text := NULLIF(btrim(v_f ->> 'item_kind'), '');
  v_family_id uuid := NULLIF(v_f ->> 'family_id', '')::uuid;
  v_search    text := NULLIF(btrim(v_f ->> 'search'), '');
  v_is_active boolean := CASE WHEN v_f ? 'is_active' AND v_f ->> 'is_active' IS NOT NULL THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_offset    int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows      jsonb;
BEGIN
  PERFORM ledger.l6_guard('inventory.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                    it.id::text,
        'internal_sku',          it.internal_sku,
        'universal_barcode',     it.universal_barcode,
        'supplier_sku',          it.supplier_sku,
        'item_name',             it.item_name,
        'name_en',               it.name_en,
        'item_kind',             it.item_kind,
        'family_id',             it.family_id::text,
        'base_uom',              it.base_uom,
        'track_lots',            it.track_lots,
        'track_serials',         it.track_serials,
        'unit_weight_grams',     it.unit_weight_grams,
        'unit_volume_cm3',       it.unit_volume_cm3,
        'default_vat_rule_id',   it.default_vat_rule_id::text,
        'preferred_supplier_id', it.preferred_supplier_id::text,
        'min_stock_scaled4',     it.min_stock_scaled4,
        'requires_incoming_qc',  it.requires_incoming_qc,
        'is_active',             it.is_active
      ) AS row_obj
        FROM ledger.items it
       WHERE it.tenant_id = c.tenant_id
         AND (v_id IS NULL OR it.id = v_id)
         AND (v_sku IS NULL OR it.internal_sku = v_sku)
         AND (v_kind IS NULL OR it.item_kind = v_kind)
         AND (v_family_id IS NULL OR it.family_id = v_family_id)
         AND (v_is_active IS NULL OR it.is_active = v_is_active)
         AND (
           v_search IS NULL
           OR it.item_name ILIKE '%' || v_search || '%'
           OR it.internal_sku ILIKE '%' || v_search || '%'
           OR COALESCE(it.universal_barcode, '') ILIKE '%' || v_search || '%'
         )
       ORDER BY it.internal_sku ASC, it.id ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'items', v_rows,
    'count', jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_items_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_items_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_items_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 4. ledger.gw_master_warehouses_list(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_warehouses_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_id        uuid := NULLIF(v_f ->> 'id', '')::uuid;
  v_code      text := NULLIF(btrim(v_f ->> 'warehouse_code'), '');
  v_kind      text := NULLIF(btrim(v_f ->> 'warehouse_kind'), '');
  v_is_active boolean := CASE WHEN v_f ? 'is_active' AND v_f ->> 'is_active' IS NOT NULL THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_offset    int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows      jsonb;
BEGIN
  PERFORM ledger.l6_guard('inventory.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                    wh.id::text,
        'warehouse_code',        wh.warehouse_code,
        'warehouse_name',        wh.warehouse_name,
        'branch_id',             wh.branch_id::text,
        'warehouse_kind',        wh.warehouse_kind,
        'valuation_pool',        wh.valuation_pool,
        'is_atp_available',      wh.is_atp_available,
        'is_default_po_ship_to', wh.is_default_po_ship_to,
        'holder_name',           wh.holder_name,
        'holder_address',        wh.holder_address,
        'is_default',            wh.is_default,
        'storage_zone_group',    wh.storage_zone_group,
        'is_active',             wh.is_active
      ) AS row_obj
        FROM ledger.warehouses wh
       WHERE wh.tenant_id = c.tenant_id
         AND (v_id IS NULL OR wh.id = v_id)
         AND (v_code IS NULL OR wh.warehouse_code = v_code)
         AND (v_kind IS NULL OR wh.warehouse_kind = v_kind)
         AND (v_is_active IS NULL OR wh.is_active = v_is_active)
       ORDER BY wh.warehouse_code ASC, wh.id ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'warehouses', v_rows,
    'count',      jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_warehouses_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_warehouses_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_warehouses_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 5. ledger.gw_master_accounts_list(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_accounts_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_f         jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_id        uuid := NULLIF(v_f ->> 'id', '')::uuid;
  v_no        text := NULLIF(btrim(v_f ->> 'account_no'), '');
  v_class     text := NULLIF(btrim(v_f ->> 'account_class'), '');
  v_subledger text := NULLIF(btrim(v_f ->> 'subledger_kind'), '');
  v_sys_role  text := NULLIF(btrim(v_f ->> 'system_role'), '');
  v_6111      text := NULLIF(btrim(v_f ->> 'form_6111_code'), '');
  v_search    text := NULLIF(btrim(v_f ->> 'search'), '');
  v_is_active boolean := CASE WHEN v_f ? 'is_active' AND v_f ->> 'is_active' IS NOT NULL THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit     int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_offset    int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows      jsonb;
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                     a.id::text,
        'account_no',             a.account_no,
        'account_name',           a.account_name,
        'account_class',          a.account_class,
        'normal_side',            a.normal_side,
        'subledger_kind',         a.subledger_kind,
        'system_role',            a.system_role,
        'trial_balance_code',     a.trial_balance_code,
        'trial_balance_desc',     a.trial_balance_desc,
        'form_6111_code',         NULLIF(btrim(a.form_6111_code), ''),
        'form_6111_code_debit',   NULLIF(btrim(a.form_6111_code_debit), ''),
        'form_6111_code_credit',  NULLIF(btrim(a.form_6111_code_credit), ''),
        'parent_account_id',      a.parent_account_id::text,
        'branch_id',              a.branch_id::text,
        'default_currency',       btrim(a.default_currency),
        'is_single_fx_currency',  a.is_single_fx_currency,
        'is_foreign',             a.is_foreign,
        'counterparty_vat_id',    NULLIF(btrim(a.counterparty_vat_id), ''),
        'allow_manual_posting',   a.allow_manual_posting,
        'require_reconciliation', a.require_reconciliation,
        'is_active',              a.is_active
      ) AS row_obj
        FROM ledger.gl_accounts a
       WHERE a.tenant_id = c.tenant_id
         AND (v_id IS NULL OR a.id = v_id)
         AND (v_no IS NULL OR a.account_no = v_no)
         AND (v_class IS NULL OR a.account_class = v_class)
         AND (v_subledger IS NULL OR a.subledger_kind = v_subledger)
         AND (v_sys_role IS NULL OR a.system_role = v_sys_role)
         AND (v_6111 IS NULL OR btrim(a.form_6111_code) = v_6111)
         AND (v_is_active IS NULL OR a.is_active = v_is_active)
         AND (
           v_search IS NULL
           OR a.account_name ILIKE '%' || v_search || '%'
           OR a.account_no ILIKE '%' || v_search || '%'
         )
       ORDER BY a.account_no ASC, a.id ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'accounts', v_rows,
    'count',    jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_accounts_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_accounts_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_accounts_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 6. ledger.gw_master_vat_rules_list(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_vat_rules_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_f        jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_id       uuid := NULLIF(v_f ->> 'id', '')::uuid;
  v_code     text := NULLIF(btrim(v_f ->> 'rule_code'), '');
  v_dir      text := NULLIF(btrim(v_f ->> 'direction'), '');
  v_pcn_type text := NULLIF(btrim(v_f ->> 'pcn874_tx_type'), '');
  v_as_of    date := NULLIF(v_f ->> 'as_of_date', '')::date;
  v_limit    int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_offset   int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows     jsonb;
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                     vr.id::text,
        'rule_code',              vr.rule_code,
        'description',            vr.description,
        'direction',              vr.direction,
        'effective_from',         vr.effective_from,
        'effective_to',           vr.effective_to,
        'statutory_rate_bps',     vr.statutory_rate_bps,
        'deductible_num',         vr.deductible_num,
        'deductible_den',         vr.deductible_den,
        'report_in_pcn874',       vr.report_in_pcn874,
        'pcn874_tx_type',         NULLIF(btrim(vr.pcn874_tx_type), ''),
        'default_input_category', vr.default_input_category
      ) AS row_obj
        FROM ledger.vat_rules vr
       WHERE vr.tenant_id = c.tenant_id
         AND (v_id IS NULL OR vr.id = v_id)
         AND (v_code IS NULL OR vr.rule_code = v_code)
         AND (v_dir IS NULL OR vr.direction = v_dir)
         AND (v_pcn_type IS NULL OR btrim(vr.pcn874_tx_type) = v_pcn_type)
         AND (
           v_as_of IS NULL
           OR (vr.effective_from <= v_as_of AND (vr.effective_to IS NULL OR vr.effective_to >= v_as_of))
         )
       ORDER BY vr.rule_code ASC, vr.effective_from DESC, vr.id ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'vat_rules', v_rows,
    'count',     jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_vat_rules_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_vat_rules_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_vat_rules_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ============================================================================
-- WRITERS (7..15)
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 7. ledger.gw_master_customer_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_customer_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c               ledger.request_context;
  v_id            uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_no            text := NULLIF(btrim(p_payload ->> 'customer_no'), '');
  v_legal_name    text := NULLIF(btrim(p_payload ->> 'legal_name'), '');
  v_kind          text := NULLIF(btrim(p_payload ->> 'customer_kind'), '');
  v_tax_class     text := NULLIF(btrim(p_payload ->> 'tax_classification'), '');
  v_gl_id         uuid := NULLIF(p_payload ->> 'gl_account_id', '')::uuid;
  v_vat_id        char(9) := NULLIF(btrim(p_payload ->> 'vat_id'), '')::char(9);
  v_existing      ledger.customers%ROWTYPE;
  v_row           ledger.customers%ROWTYPE;
  v_subledger     text;
  v_acc_no        varchar(15);
  v_is_create     boolean := false;
  v_event_type    text;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.customers
     WHERE tenant_id = c.tenant_id AND id = v_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'CUSTOMER_NOT_FOUND: customer % does not exist in this tenant', v_id
        USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_no IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.customers
     WHERE tenant_id = c.tenant_id AND customer_no = v_no
     FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    IF v_gl_id IS NOT NULL AND v_gl_id <> v_existing.gl_account_id THEN
      SELECT subledger_kind INTO v_subledger
        FROM ledger.gl_accounts
       WHERE tenant_id = c.tenant_id AND id = v_gl_id;
      IF NOT FOUND OR v_subledger <> 'CUSTOMER' THEN
        RAISE EXCEPTION 'INVALID_GL_ACCOUNT: gl_account_id must belong to tenant with subledger_kind = CUSTOMER'
          USING ERRCODE = 'L5400';
      END IF;
    END IF;

    UPDATE ledger.customers
       SET customer_no             = COALESCE(v_no, customer_no),
           gl_account_id           = COALESCE(v_gl_id, gl_account_id),
           billing_customer_id     = CASE WHEN p_payload ? 'billing_customer_id' THEN NULLIF(p_payload ->> 'billing_customer_id', '')::uuid ELSE billing_customer_id END,
           customer_kind           = COALESCE(v_kind, customer_kind),
           is_walkin_b2c_pool      = COALESCE((p_payload ->> 'is_walkin_b2c_pool')::boolean, is_walkin_b2c_pool),
           tax_classification      = COALESCE(v_tax_class, tax_classification),
           legal_name              = COALESCE(v_legal_name, legal_name),
           vat_id                  = CASE WHEN p_payload ? 'vat_id' THEN v_vat_id ELSE vat_id END,
           vat_union_id            = CASE WHEN p_payload ? 'vat_union_id' THEN NULLIF(btrim(p_payload ->> 'vat_union_id'), '')::char(9) ELSE vat_union_id END,
           passport_no_for_tourist = CASE WHEN p_payload ? 'passport_no_for_tourist' THEN NULLIF(btrim(p_payload ->> 'passport_no_for_tourist'), '') ELSE passport_no_for_tourist END,
           payment_term_id         = CASE WHEN p_payload ? 'payment_term_id' THEN NULLIF(p_payload ->> 'payment_term_id', '')::uuid ELSE payment_term_id END,
           credit_limit_agorot     = CASE WHEN p_payload ? 'credit_limit_agorot' THEN (p_payload ->> 'credit_limit_agorot')::bigint ELSE credit_limit_agorot END,
           credit_hold             = COALESCE((p_payload ->> 'credit_hold')::boolean, credit_hold),
           phone                   = CASE WHEN p_payload ? 'phone' THEN NULLIF(btrim(p_payload ->> 'phone'), '') ELSE phone END,
           email                   = CASE WHEN p_payload ? 'email' THEN NULLIF(btrim(p_payload ->> 'email'), '') ELSE email END,
           default_price_list_code = CASE WHEN p_payload ? 'default_price_list_code' THEN NULLIF(btrim(p_payload ->> 'default_price_list_code'), '') ELSE default_price_list_code END,
           default_discount_bps    = COALESCE((p_payload ->> 'default_discount_bps')::int, default_discount_bps),
           is_active               = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;

    v_event_type := CASE
      WHEN v_existing.is_active AND NOT v_row.is_active THEN 'MASTER_CUSTOMER_DEACTIVATED'
      ELSE 'MASTER_CUSTOMER_UPDATED'
    END;
  ELSE
    v_is_create := true;
    IF v_no IS NULL OR v_legal_name IS NULL THEN
      RAISE EXCEPTION 'CUSTOMER_FIELDS_REQUIRED: customer_no and legal_name are required'
        USING ERRCODE = 'L5400';
    END IF;
    v_kind      := COALESCE(v_kind, 'B2B_DEALER');
    v_tax_class := COALESCE(v_tax_class, 'IL_STANDARD');

    IF v_gl_id IS NULL THEN
      v_acc_no := ledger._wp12_alloc_account_no(c.tenant_id, 'C-', v_no);
      INSERT INTO ledger.gl_accounts (
        tenant_id, account_no, account_name, account_class, normal_side,
        subledger_kind, trial_balance_code, trial_balance_desc,
        counterparty_vat_id, is_foreign, allow_manual_posting, require_reconciliation
      ) VALUES (
        c.tenant_id, v_acc_no, left(v_legal_name, 50), 'ASSET', 'DEBIT',
        'CUSTOMER', '1300', 'לקוחות',
        v_vat_id, (v_kind IN ('FOREIGN_EXPORT', 'TOURIST')), true, true
      )
      RETURNING id INTO v_gl_id;
    ELSE
      SELECT subledger_kind INTO v_subledger
        FROM ledger.gl_accounts
       WHERE tenant_id = c.tenant_id AND id = v_gl_id;
      IF NOT FOUND OR v_subledger <> 'CUSTOMER' THEN
        RAISE EXCEPTION 'INVALID_GL_ACCOUNT: gl_account_id must belong to tenant with subledger_kind = CUSTOMER'
          USING ERRCODE = 'L5400';
      END IF;
    END IF;

    INSERT INTO ledger.customers (
      tenant_id, customer_no, gl_account_id, billing_customer_id,
      customer_kind, is_walkin_b2c_pool, tax_classification, legal_name,
      vat_id, vat_union_id, passport_no_for_tourist, payment_term_id,
      credit_limit_agorot, credit_hold, phone, email,
      default_price_list_code, default_discount_bps, is_active
    ) VALUES (
      c.tenant_id, v_no, v_gl_id, NULLIF(p_payload ->> 'billing_customer_id', '')::uuid,
      v_kind, COALESCE((p_payload ->> 'is_walkin_b2c_pool')::boolean, false), v_tax_class, v_legal_name,
      v_vat_id, NULLIF(btrim(p_payload ->> 'vat_union_id'), '')::char(9),
      NULLIF(btrim(p_payload ->> 'passport_no_for_tourist'), ''),
      NULLIF(p_payload ->> 'payment_term_id', '')::uuid,
      (p_payload ->> 'credit_limit_agorot')::bigint,
      COALESCE((p_payload ->> 'credit_hold')::boolean, false),
      NULLIF(btrim(p_payload ->> 'phone'), ''),
      NULLIF(btrim(p_payload ->> 'email'), ''),
      NULLIF(btrim(p_payload ->> 'default_price_list_code'), ''),
      COALESCE((p_payload ->> 'default_discount_bps')::int, 0),
      COALESCE((p_payload ->> 'is_active')::boolean, true)
    )
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_CUSTOMER_CREATED';
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    v_event_type,
    'customers',
    v_row.id,
    c.actor_user_id,
    NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object(
      'customer_no',   v_row.customer_no,
      'legal_name',    v_row.legal_name,
      'gl_account_id', v_row.gl_account_id::text,
      'is_active',     v_row.is_active,
      'created',       v_is_create
    )
  );

  RETURN jsonb_build_object(
    'id',                      v_row.id::text,
    'customer_no',             v_row.customer_no,
    'gl_account_id',           v_row.gl_account_id::text,
    'customer_kind',           v_row.customer_kind,
    'tax_classification',      v_row.tax_classification,
    'legal_name',              v_row.legal_name,
    'vat_id',                  NULLIF(btrim(v_row.vat_id), ''),
    'credit_limit_agorot',     v_row.credit_limit_agorot,
    'credit_hold',             v_row.credit_hold,
    'phone',                   v_row.phone,
    'email',                   v_row.email,
    'default_price_list_code', v_row.default_price_list_code,
    'default_discount_bps',    v_row.default_discount_bps,
    'is_active',               v_row.is_active,
    'created',                 v_is_create
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_customer_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_customer_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_customer_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 8. ledger.gw_master_supplier_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_supplier_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_id          uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_no          text := NULLIF(btrim(p_payload ->> 'supplier_no'), '');
  v_legal_name  text := NULLIF(btrim(p_payload ->> 'legal_name'), '');
  v_kind        text := NULLIF(btrim(p_payload ->> 'supplier_kind'), '');
  v_tax_class   text := NULLIF(btrim(p_payload ->> 'tax_classification'), '');
  v_gl_id       uuid := NULLIF(p_payload ->> 'gl_account_id', '')::uuid;
  v_vat_id      char(9) := NULLIF(btrim(p_payload ->> 'vat_id'), '')::char(9);
  v_vat_reg     text := NULLIF(btrim(p_payload ->> 'vat_registration_status'), '');
  v_f856_num    text := NULLIF(btrim(p_payload ->> 'form856_supplier_num'), '');
  v_existing    ledger.suppliers%ROWTYPE;
  v_row         ledger.suppliers%ROWTYPE;
  v_subledger   text;
  v_acc_no      varchar(15);
  v_is_create   boolean := false;
  v_event_type  text;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.suppliers
     WHERE tenant_id = c.tenant_id AND id = v_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'SUPPLIER_NOT_FOUND: supplier % does not exist in this tenant', v_id
        USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_no IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.suppliers
     WHERE tenant_id = c.tenant_id AND supplier_no = v_no
     FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    IF v_gl_id IS NOT NULL AND v_gl_id <> v_existing.gl_account_id THEN
      SELECT subledger_kind INTO v_subledger
        FROM ledger.gl_accounts
       WHERE tenant_id = c.tenant_id AND id = v_gl_id;
      IF NOT FOUND OR v_subledger <> 'SUPPLIER' THEN
        RAISE EXCEPTION 'INVALID_GL_ACCOUNT: gl_account_id must belong to tenant with subledger_kind = SUPPLIER'
          USING ERRCODE = 'L5400';
      END IF;
    END IF;

    UPDATE ledger.suppliers
       SET supplier_no                = COALESCE(v_no, supplier_no),
           form856_supplier_num       = COALESCE(v_f856_num, form856_supplier_num),
           gl_account_id              = COALESCE(v_gl_id, gl_account_id),
           supplier_kind              = COALESCE(v_kind, supplier_kind),
           tax_classification         = COALESCE(v_tax_class, tax_classification),
           residency_code_856         = COALESCE(NULLIF(btrim(p_payload ->> 'residency_code_856'), '')::char(1), residency_code_856),
           entity_type_856            = COALESCE(NULLIF(btrim(p_payload ->> 'entity_type_856'), '')::char(1), entity_type_856),
           legal_name                 = COALESCE(v_legal_name, legal_name),
           latin_name_856             = CASE WHEN p_payload ? 'latin_name_856' THEN NULLIF(btrim(p_payload ->> 'latin_name_856'), '') ELSE latin_name_856 END,
           vat_id                     = CASE WHEN p_payload ? 'vat_id' THEN v_vat_id ELSE vat_id END,
           vat_union_id               = CASE WHEN p_payload ? 'vat_union_id' THEN NULLIF(btrim(p_payload ->> 'vat_union_id'), '')::char(9) ELSE vat_union_id END,
           income_tax_file_no         = CASE WHEN p_payload ? 'income_tax_file_no' THEN NULLIF(btrim(p_payload ->> 'income_tax_file_no'), '')::char(9) ELSE income_tax_file_no END,
           foreign_tax_id             = CASE WHEN p_payload ? 'foreign_tax_id' THEN NULLIF(btrim(p_payload ->> 'foreign_tax_id'), '') ELSE foreign_tax_id END,
           occupation_856             = CASE WHEN p_payload ? 'occupation_856' THEN NULLIF(btrim(p_payload ->> 'occupation_856'), '') ELSE occupation_856 END,
           default_deduction_type_856 = COALESCE(NULLIF(btrim(p_payload ->> 'default_deduction_type_856'), '')::char(2), default_deduction_type_856),
           default_system1000_section = COALESCE((p_payload ->> 'default_system1000_section')::smallint, default_system1000_section),
           street                     = CASE WHEN p_payload ? 'street' THEN NULLIF(btrim(p_payload ->> 'street'), '') ELSE street END,
           house_no                   = CASE WHEN p_payload ? 'house_no' THEN NULLIF(btrim(p_payload ->> 'house_no'), '') ELSE house_no END,
           city                       = CASE WHEN p_payload ? 'city' THEN NULLIF(btrim(p_payload ->> 'city'), '') ELSE city END,
           zip                        = CASE WHEN p_payload ? 'zip' THEN NULLIF(btrim(p_payload ->> 'zip'), '') ELSE zip END,
           country                    = CASE WHEN p_payload ? 'country' THEN NULLIF(btrim(p_payload ->> 'country'), '') ELSE country END,
           country_code               = COALESCE(NULLIF(btrim(p_payload ->> 'country_code'), '')::char(2), country_code),
           payment_term_id            = CASE WHEN p_payload ? 'payment_term_id' THEN NULLIF(p_payload ->> 'payment_term_id', '')::uuid ELSE payment_term_id END,
           vat_registration_status    = COALESCE(v_vat_reg, vat_registration_status),
           avl_status                 = COALESCE(NULLIF(btrim(p_payload ->> 'avl_status'), ''), avl_status),
           is_active                  = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;

    v_event_type := CASE
      WHEN v_existing.is_active AND NOT v_row.is_active THEN 'MASTER_SUPPLIER_DEACTIVATED'
      ELSE 'MASTER_SUPPLIER_UPDATED'
    END;
  ELSE
    v_is_create := true;
    IF v_no IS NULL OR v_legal_name IS NULL THEN
      RAISE EXCEPTION 'SUPPLIER_FIELDS_REQUIRED: supplier_no and legal_name are required'
        USING ERRCODE = 'L5400';
    END IF;
    v_kind      := COALESCE(v_kind, 'LOCAL');
    v_tax_class := COALESCE(v_tax_class, CASE WHEN v_kind = 'FOREIGN' THEN 'FOREIGN_IMPORT' ELSE 'IL_STANDARD' END);
    v_vat_reg   := COALESCE(v_vat_reg, 'REGISTERED');
    IF v_f856_num IS NULL THEN
      v_f856_num := left(NULLIF(regexp_replace(COALESCE(btrim(v_vat_id), v_no), '[^0-9]', '', 'g'), ''), 14);
      IF v_f856_num IS NULL THEN
        v_f856_num := '0';
      END IF;
    END IF;

    IF v_gl_id IS NULL THEN
      v_acc_no := ledger._wp12_alloc_account_no(c.tenant_id, 'S-', v_no);
      INSERT INTO ledger.gl_accounts (
        tenant_id, account_no, account_name, account_class, normal_side,
        subledger_kind, trial_balance_code, trial_balance_desc,
        counterparty_vat_id, counterparty_unregistered, is_foreign,
        allow_manual_posting, require_reconciliation
      ) VALUES (
        c.tenant_id, v_acc_no, left(v_legal_name, 50), 'LIABILITY', 'CREDIT',
        'SUPPLIER', '2100', 'ספקים',
        v_vat_id, (v_vat_reg = 'UNREGISTERED'), (v_kind = 'FOREIGN'),
        true, true
      )
      RETURNING id INTO v_gl_id;
    ELSE
      SELECT subledger_kind INTO v_subledger
        FROM ledger.gl_accounts
       WHERE tenant_id = c.tenant_id AND id = v_gl_id;
      IF NOT FOUND OR v_subledger <> 'SUPPLIER' THEN
        RAISE EXCEPTION 'INVALID_GL_ACCOUNT: gl_account_id must belong to tenant with subledger_kind = SUPPLIER'
          USING ERRCODE = 'L5400';
      END IF;
    END IF;

    INSERT INTO ledger.suppliers (
      tenant_id, supplier_no, form856_supplier_num, gl_account_id,
      supplier_kind, tax_classification, residency_code_856, entity_type_856,
      legal_name, latin_name_856, vat_id, vat_union_id, income_tax_file_no,
      foreign_tax_id, occupation_856, default_deduction_type_856,
      default_system1000_section, street, house_no, city, zip, country,
      country_code, payment_term_id, vat_registration_status, avl_status, is_active
    ) VALUES (
      c.tenant_id, v_no, v_f856_num, v_gl_id,
      v_kind, v_tax_class,
      COALESCE(NULLIF(btrim(p_payload ->> 'residency_code_856'), '')::char(1), CASE WHEN v_kind = 'FOREIGN' THEN '3'::char(1) ELSE '0'::char(1) END),
      COALESCE(NULLIF(btrim(p_payload ->> 'entity_type_856'), '')::char(1), '1'::char(1)),
      v_legal_name,
      NULLIF(btrim(p_payload ->> 'latin_name_856'), ''),
      v_vat_id,
      NULLIF(btrim(p_payload ->> 'vat_union_id'), '')::char(9),
      NULLIF(btrim(p_payload ->> 'income_tax_file_no'), '')::char(9),
      NULLIF(btrim(p_payload ->> 'foreign_tax_id'), ''),
      NULLIF(btrim(p_payload ->> 'occupation_856'), ''),
      COALESCE(NULLIF(btrim(p_payload ->> 'default_deduction_type_856'), '')::char(2), '06'::char(2)),
      COALESCE((p_payload ->> 'default_system1000_section')::smallint, 1),
      NULLIF(btrim(p_payload ->> 'street'), ''),
      NULLIF(btrim(p_payload ->> 'house_no'), ''),
      NULLIF(btrim(p_payload ->> 'city'), ''),
      NULLIF(btrim(p_payload ->> 'zip'), ''),
      NULLIF(btrim(p_payload ->> 'country'), ''),
      COALESCE(NULLIF(btrim(p_payload ->> 'country_code'), '')::char(2), 'IL'::char(2)),
      NULLIF(p_payload ->> 'payment_term_id', '')::uuid,
      v_vat_reg,
      COALESCE(NULLIF(btrim(p_payload ->> 'avl_status'), ''), 'UNAPPROVED'),
      COALESCE((p_payload ->> 'is_active')::boolean, true)
    )
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_SUPPLIER_CREATED';
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    v_event_type,
    'suppliers',
    v_row.id,
    c.actor_user_id,
    NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object(
      'supplier_no',   v_row.supplier_no,
      'legal_name',    v_row.legal_name,
      'gl_account_id', v_row.gl_account_id::text,
      'is_active',     v_row.is_active,
      'created',       v_is_create
    )
  );

  RETURN jsonb_build_object(
    'id',                      v_row.id::text,
    'supplier_no',             v_row.supplier_no,
    'form856_supplier_num',    v_row.form856_supplier_num,
    'gl_account_id',           v_row.gl_account_id::text,
    'supplier_kind',           v_row.supplier_kind,
    'tax_classification',      v_row.tax_classification,
    'legal_name',              v_row.legal_name,
    'vat_id',                  NULLIF(btrim(v_row.vat_id), ''),
    'country_code',            btrim(v_row.country_code),
    'vat_registration_status', v_row.vat_registration_status,
    'avl_status',              v_row.avl_status,
    'is_active',               v_row.is_active,
    'created',                 v_is_create
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_supplier_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_supplier_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_supplier_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 9. ledger.gw_master_item_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_item_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_id         uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_sku        text := NULLIF(btrim(p_payload ->> 'internal_sku'), '');
  v_name       text := NULLIF(btrim(p_payload ->> 'item_name'), '');
  v_kind       text := NULLIF(btrim(p_payload ->> 'item_kind'), '');
  v_existing   ledger.items%ROWTYPE;
  v_row        ledger.items%ROWTYPE;
  v_is_create  boolean := false;
  v_event_type text;
BEGIN
  PERFORM ledger.l6_guard('inventory.move');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.items
     WHERE tenant_id = c.tenant_id AND id = v_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'ITEM_NOT_FOUND: item % does not exist in this tenant', v_id
        USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_sku IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.items
     WHERE tenant_id = c.tenant_id AND internal_sku = v_sku
     FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    -- trg_r4a_item_freeze enforces frozen item_kind, track_lots, track_serials, base_uom, internal_sku after first use.
    UPDATE ledger.items
       SET internal_sku          = COALESCE(v_sku, internal_sku),
           universal_barcode     = CASE WHEN p_payload ? 'universal_barcode' THEN NULLIF(btrim(p_payload ->> 'universal_barcode'), '') ELSE universal_barcode END,
           supplier_sku          = CASE WHEN p_payload ? 'supplier_sku' THEN NULLIF(btrim(p_payload ->> 'supplier_sku'), '') ELSE supplier_sku END,
           item_name             = COALESCE(v_name, item_name),
           name_en               = CASE WHEN p_payload ? 'name_en' THEN NULLIF(btrim(p_payload ->> 'name_en'), '') ELSE name_en END,
           item_kind             = COALESCE(v_kind, item_kind),
           family_id             = CASE WHEN p_payload ? 'family_id' THEN NULLIF(p_payload ->> 'family_id', '')::uuid ELSE family_id END,
           base_uom              = COALESCE(NULLIF(btrim(p_payload ->> 'base_uom'), ''), base_uom),
           track_lots            = COALESCE((p_payload ->> 'track_lots')::boolean, track_lots),
           track_serials         = COALESCE((p_payload ->> 'track_serials')::boolean, track_serials),
           unit_weight_grams     = CASE WHEN p_payload ? 'unit_weight_grams' THEN (p_payload ->> 'unit_weight_grams')::bigint ELSE unit_weight_grams END,
           unit_volume_cm3       = CASE WHEN p_payload ? 'unit_volume_cm3' THEN (p_payload ->> 'unit_volume_cm3')::bigint ELSE unit_volume_cm3 END,
           default_vat_rule_id   = CASE WHEN p_payload ? 'default_vat_rule_id' THEN NULLIF(p_payload ->> 'default_vat_rule_id', '')::uuid ELSE default_vat_rule_id END,
           preferred_supplier_id = CASE WHEN p_payload ? 'preferred_supplier_id' THEN NULLIF(p_payload ->> 'preferred_supplier_id', '')::uuid ELSE preferred_supplier_id END,
           min_stock_scaled4     = COALESCE((p_payload ->> 'min_stock_scaled4')::bigint, min_stock_scaled4),
           requires_incoming_qc  = COALESCE((p_payload ->> 'requires_incoming_qc')::boolean, requires_incoming_qc),
           is_active             = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;

    v_event_type := CASE
      WHEN v_existing.is_active AND NOT v_row.is_active THEN 'MASTER_ITEM_DEACTIVATED'
      ELSE 'MASTER_ITEM_UPDATED'
    END;
  ELSE
    v_is_create := true;
    IF v_sku IS NULL OR v_name IS NULL THEN
      RAISE EXCEPTION 'ITEM_FIELDS_REQUIRED: internal_sku and item_name are required'
        USING ERRCODE = 'L5400';
    END IF;
    v_kind := COALESCE(v_kind, 'STOCK');

    INSERT INTO ledger.items (
      tenant_id, internal_sku, universal_barcode, supplier_sku,
      item_name, name_en, item_kind, family_id, base_uom,
      track_lots, track_serials, unit_weight_grams, unit_volume_cm3,
      default_vat_rule_id, preferred_supplier_id, min_stock_scaled4,
      requires_incoming_qc, is_active
    ) VALUES (
      c.tenant_id, v_sku,
      NULLIF(btrim(p_payload ->> 'universal_barcode'), ''),
      NULLIF(btrim(p_payload ->> 'supplier_sku'), ''),
      v_name,
      NULLIF(btrim(p_payload ->> 'name_en'), ''),
      v_kind,
      NULLIF(p_payload ->> 'family_id', '')::uuid,
      COALESCE(NULLIF(btrim(p_payload ->> 'base_uom'), ''), 'יחידה'),
      COALESCE((p_payload ->> 'track_lots')::boolean, false),
      COALESCE((p_payload ->> 'track_serials')::boolean, false),
      (p_payload ->> 'unit_weight_grams')::bigint,
      (p_payload ->> 'unit_volume_cm3')::bigint,
      NULLIF(p_payload ->> 'default_vat_rule_id', '')::uuid,
      NULLIF(p_payload ->> 'preferred_supplier_id', '')::uuid,
      COALESCE((p_payload ->> 'min_stock_scaled4')::bigint, 0),
      COALESCE((p_payload ->> 'requires_incoming_qc')::boolean, false),
      COALESCE((p_payload ->> 'is_active')::boolean, true)
    )
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_ITEM_CREATED';
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    v_event_type,
    'items',
    v_row.id,
    c.actor_user_id,
    NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object(
      'internal_sku', v_row.internal_sku,
      'item_name',    v_row.item_name,
      'item_kind',    v_row.item_kind,
      'is_active',    v_row.is_active,
      'created',      v_is_create
    )
  );

  RETURN jsonb_build_object(
    'id',                    v_row.id::text,
    'internal_sku',          v_row.internal_sku,
    'universal_barcode',     v_row.universal_barcode,
    'supplier_sku',          v_row.supplier_sku,
    'item_name',             v_row.item_name,
    'name_en',               v_row.name_en,
    'item_kind',             v_row.item_kind,
    'family_id',             v_row.family_id::text,
    'base_uom',              v_row.base_uom,
    'track_lots',            v_row.track_lots,
    'track_serials',         v_row.track_serials,
    'default_vat_rule_id',   v_row.default_vat_rule_id::text,
    'preferred_supplier_id', v_row.preferred_supplier_id::text,
    'min_stock_scaled4',     v_row.min_stock_scaled4,
    'is_active',             v_row.is_active,
    'created',               v_is_create
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_item_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_item_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_item_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 10. ledger.gw_master_warehouse_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_warehouse_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_id         uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_code       text := NULLIF(btrim(p_payload ->> 'warehouse_code'), '');
  v_name       text := NULLIF(btrim(p_payload ->> 'warehouse_name'), '');
  v_kind       text := NULLIF(btrim(p_payload ->> 'warehouse_kind'), '');
  v_existing   ledger.warehouses%ROWTYPE;
  v_row        ledger.warehouses%ROWTYPE;
  v_is_create  boolean := false;
  v_event_type text;
BEGIN
  PERFORM ledger.l6_guard('inventory.manage_settings');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.warehouses
     WHERE tenant_id = c.tenant_id AND id = v_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'WAREHOUSE_NOT_FOUND: warehouse % does not exist in this tenant', v_id
        USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_code IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.warehouses
     WHERE tenant_id = c.tenant_id AND warehouse_code = v_code
     FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    -- trg_r4a_warehouse_freeze enforces frozen warehouse_kind after first movement/document line.
    UPDATE ledger.warehouses
       SET warehouse_code        = COALESCE(v_code, warehouse_code),
           warehouse_name        = COALESCE(v_name, warehouse_name),
           branch_id             = CASE WHEN p_payload ? 'branch_id' THEN NULLIF(p_payload ->> 'branch_id', '')::uuid ELSE branch_id END,
           warehouse_kind        = COALESCE(v_kind, warehouse_kind),
           is_atp_available      = COALESCE((p_payload ->> 'is_atp_available')::boolean, is_atp_available),
           is_default_po_ship_to = COALESCE((p_payload ->> 'is_default_po_ship_to')::boolean, is_default_po_ship_to),
           holder_name           = CASE WHEN p_payload ? 'holder_name' THEN NULLIF(btrim(p_payload ->> 'holder_name'), '') ELSE holder_name END,
           holder_address        = CASE WHEN p_payload ? 'holder_address' THEN NULLIF(btrim(p_payload ->> 'holder_address'), '') ELSE holder_address END,
           is_default            = COALESCE((p_payload ->> 'is_default')::boolean, is_default),
           storage_zone_group    = COALESCE(NULLIF(btrim(p_payload ->> 'storage_zone_group'), ''), storage_zone_group),
           is_active             = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;

    v_event_type := CASE
      WHEN v_existing.is_active AND NOT v_row.is_active THEN 'MASTER_WAREHOUSE_DEACTIVATED'
      ELSE 'MASTER_WAREHOUSE_UPDATED'
    END;
  ELSE
    v_is_create := true;
    IF v_code IS NULL OR v_name IS NULL THEN
      RAISE EXCEPTION 'WAREHOUSE_FIELDS_REQUIRED: warehouse_code and warehouse_name are required'
        USING ERRCODE = 'L5400';
    END IF;
    v_kind := COALESCE(v_kind, 'REGULAR');

    INSERT INTO ledger.warehouses (
      tenant_id, warehouse_code, warehouse_name, branch_id, warehouse_kind,
      is_atp_available, is_default_po_ship_to, holder_name, holder_address,
      is_default, storage_zone_group, is_active
    ) VALUES (
      c.tenant_id, v_code, v_name,
      NULLIF(p_payload ->> 'branch_id', '')::uuid,
      v_kind,
      COALESCE((p_payload ->> 'is_atp_available')::boolean, true),
      COALESCE((p_payload ->> 'is_default_po_ship_to')::boolean, false),
      NULLIF(btrim(p_payload ->> 'holder_name'), ''),
      NULLIF(btrim(p_payload ->> 'holder_address'), ''),
      COALESCE((p_payload ->> 'is_default')::boolean, false),
      COALESCE(NULLIF(btrim(p_payload ->> 'storage_zone_group'), ''), 'GENERAL'),
      COALESCE((p_payload ->> 'is_active')::boolean, true)
    )
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_WAREHOUSE_CREATED';
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    v_event_type,
    'warehouses',
    v_row.id,
    c.actor_user_id,
    NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object(
      'warehouse_code', v_row.warehouse_code,
      'warehouse_name', v_row.warehouse_name,
      'warehouse_kind', v_row.warehouse_kind,
      'is_active',      v_row.is_active,
      'created',        v_is_create
    )
  );

  RETURN jsonb_build_object(
    'id',                    v_row.id::text,
    'warehouse_code',        v_row.warehouse_code,
    'warehouse_name',        v_row.warehouse_name,
    'branch_id',             v_row.branch_id::text,
    'warehouse_kind',        v_row.warehouse_kind,
    'valuation_pool',        v_row.valuation_pool,
    'is_atp_available',      v_row.is_atp_available,
    'is_default_po_ship_to', v_row.is_default_po_ship_to,
    'is_default',            v_row.is_default,
    'storage_zone_group',    v_row.storage_zone_group,
    'is_active',             v_row.is_active,
    'created',               v_is_create
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_warehouse_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_warehouse_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_warehouse_upsert(jsonb)
  TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 11. ledger.gw_master_account_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_account_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_id         uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_no         text := NULLIF(btrim(p_payload ->> 'account_no'), '');
  v_name       text := NULLIF(btrim(p_payload ->> 'account_name'), '');
  v_class      text := NULLIF(btrim(p_payload ->> 'account_class'), '');
  v_side       text := NULLIF(btrim(p_payload ->> 'normal_side'), '');
  v_existing   ledger.gl_accounts%ROWTYPE;
  v_row        ledger.gl_accounts%ROWTYPE;
  v_is_create  boolean := false;
  v_event_type text;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.gl_accounts
     WHERE tenant_id = c.tenant_id AND id = v_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'ACCOUNT_NOT_FOUND: gl_account % does not exist in this tenant', v_id
        USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_no IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.gl_accounts
     WHERE tenant_id = c.tenant_id AND account_no = v_no
     FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE ledger.gl_accounts
       SET account_no             = COALESCE(v_no, account_no),
           account_name           = COALESCE(v_name, account_name),
           account_class          = COALESCE(v_class, account_class),
           normal_side            = COALESCE(v_side, normal_side),
           subledger_kind         = COALESCE(NULLIF(btrim(p_payload ->> 'subledger_kind'), ''), subledger_kind),
           system_role            = CASE WHEN p_payload ? 'system_role' THEN NULLIF(btrim(p_payload ->> 'system_role'), '') ELSE system_role END,
           trial_balance_code     = COALESCE(NULLIF(btrim(p_payload ->> 'trial_balance_code'), ''), trial_balance_code),
           trial_balance_desc     = COALESCE(NULLIF(btrim(p_payload ->> 'trial_balance_desc'), ''), trial_balance_desc),
           form_6111_code         = CASE WHEN p_payload ? 'form_6111_code' THEN NULLIF(btrim(p_payload ->> 'form_6111_code'), '')::char(4) ELSE form_6111_code END,
           form_6111_code_debit   = CASE WHEN p_payload ? 'form_6111_code_debit' THEN NULLIF(btrim(p_payload ->> 'form_6111_code_debit'), '')::char(4) ELSE form_6111_code_debit END,
           form_6111_code_credit  = CASE WHEN p_payload ? 'form_6111_code_credit' THEN NULLIF(btrim(p_payload ->> 'form_6111_code_credit'), '')::char(4) ELSE form_6111_code_credit END,
           parent_account_id      = CASE WHEN p_payload ? 'parent_account_id' THEN NULLIF(p_payload ->> 'parent_account_id', '')::uuid ELSE parent_account_id END,
           branch_id              = CASE WHEN p_payload ? 'branch_id' THEN NULLIF(p_payload ->> 'branch_id', '')::uuid ELSE branch_id END,
           default_currency       = COALESCE(NULLIF(btrim(p_payload ->> 'default_currency'), '')::char(3), default_currency),
           is_single_fx_currency  = COALESCE((p_payload ->> 'is_single_fx_currency')::boolean, is_single_fx_currency),
           is_foreign             = COALESCE((p_payload ->> 'is_foreign')::boolean, is_foreign),
           counterparty_vat_id    = CASE WHEN p_payload ? 'counterparty_vat_id' THEN NULLIF(btrim(p_payload ->> 'counterparty_vat_id'), '')::char(9) ELSE counterparty_vat_id END,
           allow_manual_posting   = COALESCE((p_payload ->> 'allow_manual_posting')::boolean, allow_manual_posting),
           require_reconciliation = COALESCE((p_payload ->> 'require_reconciliation')::boolean, require_reconciliation),
           is_active              = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;

    v_event_type := CASE
      WHEN v_existing.is_active AND NOT v_row.is_active THEN 'MASTER_ACCOUNT_DEACTIVATED'
      ELSE 'MASTER_ACCOUNT_UPDATED'
    END;
  ELSE
    v_is_create := true;
    IF v_no IS NULL OR v_name IS NULL OR v_class IS NULL THEN
      RAISE EXCEPTION 'ACCOUNT_FIELDS_REQUIRED: account_no, account_name, and account_class are required'
        USING ERRCODE = 'L5400';
    END IF;
    v_side := COALESCE(
      v_side,
      CASE WHEN v_class IN ('ASSET', 'COGS', 'EXPENSE') THEN 'DEBIT' ELSE 'CREDIT' END
    );

    INSERT INTO ledger.gl_accounts (
      tenant_id, account_no, account_name, account_class, normal_side,
      subledger_kind, system_role, trial_balance_code, trial_balance_desc,
      form_6111_code, form_6111_code_debit, form_6111_code_credit,
      parent_account_id, branch_id, default_currency,
      is_single_fx_currency, is_foreign, counterparty_vat_id,
      allow_manual_posting, require_reconciliation, is_active
    ) VALUES (
      c.tenant_id, v_no, v_name, v_class, v_side,
      COALESCE(NULLIF(btrim(p_payload ->> 'subledger_kind'), ''), 'GENERAL'),
      NULLIF(btrim(p_payload ->> 'system_role'), ''),
      COALESCE(NULLIF(btrim(p_payload ->> 'trial_balance_code'), ''), v_no),
      COALESCE(NULLIF(btrim(p_payload ->> 'trial_balance_desc'), ''), left(v_name, 30)),
      NULLIF(btrim(p_payload ->> 'form_6111_code'), '')::char(4),
      NULLIF(btrim(p_payload ->> 'form_6111_code_debit'), '')::char(4),
      NULLIF(btrim(p_payload ->> 'form_6111_code_credit'), '')::char(4),
      NULLIF(p_payload ->> 'parent_account_id', '')::uuid,
      NULLIF(p_payload ->> 'branch_id', '')::uuid,
      COALESCE(NULLIF(btrim(p_payload ->> 'default_currency'), '')::char(3), 'ILS'::char(3)),
      COALESCE((p_payload ->> 'is_single_fx_currency')::boolean, false),
      COALESCE((p_payload ->> 'is_foreign')::boolean, false),
      NULLIF(btrim(p_payload ->> 'counterparty_vat_id'), '')::char(9),
      COALESCE((p_payload ->> 'allow_manual_posting')::boolean, true),
      COALESCE((p_payload ->> 'require_reconciliation')::boolean, false),
      COALESCE((p_payload ->> 'is_active')::boolean, true)
    )
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_ACCOUNT_CREATED';
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    v_event_type,
    'gl_accounts',
    v_row.id,
    c.actor_user_id,
    NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object(
      'account_no',         v_row.account_no,
      'account_name',       v_row.account_name,
      'account_class',      v_row.account_class,
      'trial_balance_code', v_row.trial_balance_code,
      'form_6111_code',     NULLIF(btrim(v_row.form_6111_code), ''),
      'is_active',          v_row.is_active,
      'created',            v_is_create
    )
  );

  RETURN jsonb_build_object(
    'id',                     v_row.id::text,
    'account_no',             v_row.account_no,
    'account_name',           v_row.account_name,
    'account_class',          v_row.account_class,
    'normal_side',            v_row.normal_side,
    'subledger_kind',         v_row.subledger_kind,
    'system_role',            v_row.system_role,
    'trial_balance_code',     v_row.trial_balance_code,
    'trial_balance_desc',     v_row.trial_balance_desc,
    'form_6111_code',         NULLIF(btrim(v_row.form_6111_code), ''),
    'form_6111_code_debit',   NULLIF(btrim(v_row.form_6111_code_debit), ''),
    'form_6111_code_credit',  NULLIF(btrim(v_row.form_6111_code_credit), ''),
    'default_currency',       btrim(v_row.default_currency),
    'allow_manual_posting',   v_row.allow_manual_posting,
    'require_reconciliation', v_row.require_reconciliation,
    'is_active',              v_row.is_active,
    'created',                v_is_create
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_account_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_account_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_account_upsert(jsonb)
  TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 12. ledger.gw_master_vat_rule_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_vat_rule_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_id         uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_code       text := NULLIF(btrim(p_payload ->> 'rule_code'), '');
  v_desc       text := NULLIF(btrim(p_payload ->> 'description'), '');
  v_dir        text := NULLIF(btrim(p_payload ->> 'direction'), '');
  v_eff_from   date := NULLIF(p_payload ->> 'effective_from', '')::date;
  v_eff_to     date := NULLIF(p_payload ->> 'effective_to', '')::date;
  v_existing   ledger.vat_rules%ROWTYPE;
  v_row        ledger.vat_rules%ROWTYPE;
  v_is_create  boolean := false;
  v_event_type text;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.vat_rules
     WHERE tenant_id = c.tenant_id AND id = v_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'VAT_RULE_NOT_FOUND: vat_rule % does not exist in this tenant', v_id
        USING ERRCODE = 'L5404';
    END IF;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    -- trg_vat_rules_guard blocks modifying rate/fraction/direction/pcn874 after POSTED usage.
    UPDATE ledger.vat_rules
       SET rule_code              = COALESCE(v_code, rule_code),
           description            = COALESCE(v_desc, description),
           direction              = COALESCE(v_dir, direction),
           effective_from         = COALESCE(v_eff_from, effective_from),
           effective_to           = CASE WHEN p_payload ? 'effective_to' THEN v_eff_to ELSE effective_to END,
           statutory_rate_bps     = COALESCE((p_payload ->> 'statutory_rate_bps')::int, statutory_rate_bps),
           deductible_num         = COALESCE((p_payload ->> 'deductible_num')::smallint, deductible_num),
           deductible_den         = COALESCE((p_payload ->> 'deductible_den')::smallint, deductible_den),
           report_in_pcn874       = COALESCE((p_payload ->> 'report_in_pcn874')::boolean, report_in_pcn874),
           pcn874_tx_type         = CASE WHEN p_payload ? 'pcn874_tx_type' THEN NULLIF(btrim(p_payload ->> 'pcn874_tx_type'), '')::char(1) ELSE pcn874_tx_type END,
           default_input_category = CASE WHEN p_payload ? 'default_input_category' THEN NULLIF(btrim(p_payload ->> 'default_input_category'), '') ELSE default_input_category END
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_VAT_RULE_UPDATED';
  ELSE
    v_is_create := true;
    IF v_code IS NULL OR v_desc IS NULL OR v_dir IS NULL OR NOT (p_payload ? 'statutory_rate_bps') THEN
      RAISE EXCEPTION 'VAT_RULE_FIELDS_REQUIRED: rule_code, description, direction, and statutory_rate_bps are required'
        USING ERRCODE = 'L5400';
    END IF;

    INSERT INTO ledger.vat_rules (
      tenant_id, rule_code, description, direction,
      effective_from, effective_to, statutory_rate_bps,
      deductible_num, deductible_den, report_in_pcn874,
      pcn874_tx_type, default_input_category
    ) VALUES (
      c.tenant_id, v_code, v_desc, v_dir,
      COALESCE(v_eff_from, CURRENT_DATE), v_eff_to,
      (p_payload ->> 'statutory_rate_bps')::int,
      COALESCE((p_payload ->> 'deductible_num')::smallint, 1),
      COALESCE((p_payload ->> 'deductible_den')::smallint, 1),
      COALESCE((p_payload ->> 'report_in_pcn874')::boolean, true),
      NULLIF(btrim(p_payload ->> 'pcn874_tx_type'), '')::char(1),
      NULLIF(btrim(p_payload ->> 'default_input_category'), '')
    )
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_VAT_RULE_CREATED';
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    v_event_type,
    'vat_rules',
    v_row.id,
    c.actor_user_id,
    NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object(
      'rule_code',          v_row.rule_code,
      'direction',          v_row.direction,
      'statutory_rate_bps', v_row.statutory_rate_bps,
      'pcn874_tx_type',     NULLIF(btrim(v_row.pcn874_tx_type), ''),
      'created',            v_is_create
    )
  );

  RETURN jsonb_build_object(
    'id',                     v_row.id::text,
    'rule_code',              v_row.rule_code,
    'description',            v_row.description,
    'direction',              v_row.direction,
    'effective_from',         v_row.effective_from,
    'effective_to',           v_row.effective_to,
    'statutory_rate_bps',     v_row.statutory_rate_bps,
    'deductible_num',         v_row.deductible_num,
    'deductible_den',         v_row.deductible_den,
    'report_in_pcn874',       v_row.report_in_pcn874,
    'pcn874_tx_type',         NULLIF(btrim(v_row.pcn874_tx_type), ''),
    'default_input_category', v_row.default_input_category,
    'created',                v_is_create
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_vat_rule_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_vat_rule_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_vat_rule_upsert(jsonb)
  TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 13. ledger.gw_master_bank_account_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_bank_account_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_id         uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_code       text := NULLIF(btrim(p_payload ->> 'bank_account_code'), '');
  v_label      text := NULLIF(btrim(p_payload ->> 'account_label'), '');
  v_inst_kind  text := NULLIF(btrim(p_payload ->> 'institution_kind'), '');
  v_acct_no    text := NULLIF(btrim(p_payload ->> 'account_no_norm'), '');
  v_currency   char(3) := NULLIF(btrim(p_payload ->> 'currency_code'), '')::char(3);
  v_gl_id      uuid := NULLIF(p_payload ->> 'gl_account_id', '')::uuid;
  v_existing   ledger.bank_accounts%ROWTYPE;
  v_row        ledger.bank_accounts%ROWTYPE;
  v_subledger  text;
  v_acc_no     varchar(15);
  v_is_create  boolean := false;
  v_event_type text;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.bank_accounts
     WHERE tenant_id = c.tenant_id AND id = v_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'BANK_ACCOUNT_NOT_FOUND: bank_account % does not exist in this tenant', v_id
        USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_code IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.bank_accounts
     WHERE tenant_id = c.tenant_id AND bank_account_code = v_code
     FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    IF v_gl_id IS NOT NULL AND v_gl_id <> v_existing.gl_account_id THEN
      SELECT subledger_kind INTO v_subledger
        FROM ledger.gl_accounts
       WHERE tenant_id = c.tenant_id AND id = v_gl_id;
      IF NOT FOUND OR v_subledger <> 'BANK' THEN
        RAISE EXCEPTION 'INVALID_GL_ACCOUNT: gl_account_id must belong to tenant with subledger_kind = BANK'
          USING ERRCODE = 'L5400';
      END IF;
    END IF;

    UPDATE ledger.bank_accounts
       SET bank_account_code            = COALESCE(v_code, bank_account_code),
           account_label                = COALESCE(v_label, account_label),
           institution_kind             = COALESCE(v_inst_kind, institution_kind),
           bank_code                    = CASE WHEN p_payload ? 'bank_code' THEN (p_payload ->> 'bank_code')::smallint ELSE bank_code END,
           branch_no                    = CASE WHEN p_payload ? 'branch_no' THEN (p_payload ->> 'branch_no')::smallint ELSE branch_no END,
           account_no_norm              = COALESCE(v_acct_no, account_no_norm),
           iban                         = CASE WHEN p_payload ? 'iban' THEN NULLIF(btrim(p_payload ->> 'iban'), '') ELSE iban END,
           bic_swift                    = CASE WHEN p_payload ? 'bic_swift' THEN NULLIF(btrim(p_payload ->> 'bic_swift'), '') ELSE bic_swift END,
           currency_code                = COALESCE(v_currency, currency_code),
           gl_account_id                = COALESCE(v_gl_id, gl_account_id),
           credit_facility_limit_agorot = COALESCE((p_payload ->> 'credit_facility_limit_agorot')::bigint, credit_facility_limit_agorot),
           is_active                    = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;

    v_event_type := CASE
      WHEN v_existing.is_active AND NOT v_row.is_active THEN 'MASTER_BANK_ACCOUNT_DEACTIVATED'
      ELSE 'MASTER_BANK_ACCOUNT_UPDATED'
    END;
  ELSE
    v_is_create := true;
    IF v_code IS NULL OR v_label IS NULL OR v_inst_kind IS NULL OR v_acct_no IS NULL THEN
      RAISE EXCEPTION 'BANK_ACCOUNT_FIELDS_REQUIRED: bank_account_code, account_label, institution_kind, and account_no_norm are required'
        USING ERRCODE = 'L5400';
    END IF;
    v_currency := COALESCE(v_currency, 'ILS'::char(3));

    IF v_gl_id IS NULL THEN
      v_acc_no := ledger._wp12_alloc_account_no(c.tenant_id, 'B-', v_code);
      INSERT INTO ledger.gl_accounts (
        tenant_id, account_no, account_name, account_class, normal_side,
        subledger_kind, trial_balance_code, trial_balance_desc,
        default_currency, is_foreign, allow_manual_posting, require_reconciliation
      ) VALUES (
        c.tenant_id, v_acc_no, left(v_label, 50), 'ASSET', 'DEBIT',
        'BANK', '1100', 'בנקים',
        v_currency, (v_inst_kind <> 'ISRAELI_BANK'), true, true
      )
      RETURNING id INTO v_gl_id;
    ELSE
      SELECT subledger_kind INTO v_subledger
        FROM ledger.gl_accounts
       WHERE tenant_id = c.tenant_id AND id = v_gl_id;
      IF NOT FOUND OR v_subledger <> 'BANK' THEN
        RAISE EXCEPTION 'INVALID_GL_ACCOUNT: gl_account_id must belong to tenant with subledger_kind = BANK'
          USING ERRCODE = 'L5400';
      END IF;
    END IF;

    INSERT INTO ledger.bank_accounts (
      tenant_id, bank_account_code, account_label, institution_kind,
      bank_code, branch_no, account_no_norm, iban, bic_swift,
      currency_code, gl_account_id, gl_kind, credit_facility_limit_agorot, is_active
    ) VALUES (
      c.tenant_id, v_code, v_label, v_inst_kind,
      (p_payload ->> 'bank_code')::smallint,
      (p_payload ->> 'branch_no')::smallint,
      v_acct_no,
      NULLIF(btrim(p_payload ->> 'iban'), ''),
      NULLIF(btrim(p_payload ->> 'bic_swift'), ''),
      v_currency, v_gl_id, 'BANK',
      COALESCE((p_payload ->> 'credit_facility_limit_agorot')::bigint, 0),
      COALESCE((p_payload ->> 'is_active')::boolean, true)
    )
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_BANK_ACCOUNT_CREATED';
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    v_event_type,
    'bank_accounts',
    v_row.id,
    c.actor_user_id,
    NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object(
      'bank_account_code', v_row.bank_account_code,
      'account_label',     v_row.account_label,
      'institution_kind',  v_row.institution_kind,
      'currency_code',     btrim(v_row.currency_code),
      'gl_account_id',     v_row.gl_account_id::text,
      'is_active',         v_row.is_active,
      'created',           v_is_create
    )
  );

  RETURN jsonb_build_object(
    'id',                           v_row.id::text,
    'bank_account_code',            v_row.bank_account_code,
    'account_label',                v_row.account_label,
    'institution_kind',             v_row.institution_kind,
    'bank_code',                    v_row.bank_code,
    'branch_no',                    v_row.branch_no,
    'account_no_norm',              v_row.account_no_norm,
    'iban',                         v_row.iban,
    'bic_swift',                    v_row.bic_swift,
    'currency_code',                btrim(v_row.currency_code),
    'gl_account_id',                v_row.gl_account_id::text,
    'credit_facility_limit_agorot', v_row.credit_facility_limit_agorot,
    'is_active',                    v_row.is_active,
    'created',                      v_is_create
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_bank_account_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_bank_account_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_bank_account_upsert(jsonb)
  TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 14. ledger.gw_master_cashbox_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_cashbox_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_id         uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_code       text := NULLIF(btrim(p_payload ->> 'cashbox_code'), '');
  v_name       text := NULLIF(btrim(p_payload ->> 'cashbox_name'), '');
  v_currency   char(3) := NULLIF(btrim(p_payload ->> 'currency_code'), '')::char(3);
  v_gl_id      uuid := NULLIF(p_payload ->> 'cash_gl_account_id', '')::uuid;
  v_existing   ledger.cashboxes%ROWTYPE;
  v_row        ledger.cashboxes%ROWTYPE;
  v_subledger  text;
  v_acc_no     varchar(15);
  v_is_create  boolean := false;
  v_event_type text;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.cashboxes
     WHERE tenant_id = c.tenant_id AND id = v_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'CASHBOX_NOT_FOUND: cashbox % does not exist in this tenant', v_id
        USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_code IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.cashboxes
     WHERE tenant_id = c.tenant_id AND cashbox_code = v_code
     FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    IF v_gl_id IS NOT NULL AND v_gl_id <> v_existing.cash_gl_account_id THEN
      SELECT subledger_kind INTO v_subledger
        FROM ledger.gl_accounts
       WHERE tenant_id = c.tenant_id AND id = v_gl_id;
      IF NOT FOUND OR v_subledger <> 'CASH_BOX' THEN
        RAISE EXCEPTION 'INVALID_GL_ACCOUNT: cash_gl_account_id must belong to tenant with subledger_kind = CASH_BOX'
          USING ERRCODE = 'L5400';
      END IF;
    END IF;

    UPDATE ledger.cashboxes
       SET cashbox_code       = COALESCE(v_code, cashbox_code),
           cashbox_name       = COALESCE(v_name, cashbox_name),
           branch_id          = CASE WHEN p_payload ? 'branch_id' THEN NULLIF(p_payload ->> 'branch_id', '')::uuid ELSE branch_id END,
           currency_code      = COALESCE(v_currency, currency_code),
           cash_gl_account_id = COALESCE(v_gl_id, cash_gl_account_id),
           is_default         = COALESCE((p_payload ->> 'is_default')::boolean, is_default),
           is_active          = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;

    v_event_type := CASE
      WHEN v_existing.is_active AND NOT v_row.is_active THEN 'MASTER_CASHBOX_DEACTIVATED'
      ELSE 'MASTER_CASHBOX_UPDATED'
    END;
  ELSE
    v_is_create := true;
    IF v_code IS NULL OR v_name IS NULL THEN
      RAISE EXCEPTION 'CASHBOX_FIELDS_REQUIRED: cashbox_code and cashbox_name are required'
        USING ERRCODE = 'L5400';
    END IF;
    v_currency := COALESCE(v_currency, 'ILS'::char(3));

    IF v_gl_id IS NULL THEN
      v_acc_no := ledger._wp12_alloc_account_no(c.tenant_id, 'K-', v_code);
      INSERT INTO ledger.gl_accounts (
        tenant_id, account_no, account_name, account_class, normal_side,
        subledger_kind, trial_balance_code, trial_balance_desc,
        default_currency, allow_manual_posting, require_reconciliation
      ) VALUES (
        c.tenant_id, v_acc_no, left(v_name, 50), 'ASSET', 'DEBIT',
        'CASH_BOX', '1110', 'קופות',
        v_currency, true, false
      )
      RETURNING id INTO v_gl_id;
    ELSE
      SELECT subledger_kind INTO v_subledger
        FROM ledger.gl_accounts
       WHERE tenant_id = c.tenant_id AND id = v_gl_id;
      IF NOT FOUND OR v_subledger <> 'CASH_BOX' THEN
        RAISE EXCEPTION 'INVALID_GL_ACCOUNT: cash_gl_account_id must belong to tenant with subledger_kind = CASH_BOX'
          USING ERRCODE = 'L5400';
      END IF;
    END IF;

    INSERT INTO ledger.cashboxes (
      tenant_id, cashbox_code, cashbox_name, branch_id,
      currency_code, cash_gl_account_id, gl_kind, is_default, is_active
    ) VALUES (
      c.tenant_id, v_code, v_name,
      NULLIF(p_payload ->> 'branch_id', '')::uuid,
      v_currency, v_gl_id, 'CASH_BOX',
      COALESCE((p_payload ->> 'is_default')::boolean, false),
      COALESCE((p_payload ->> 'is_active')::boolean, true)
    )
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_CASHBOX_CREATED';
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    v_event_type,
    'cashboxes',
    v_row.id,
    c.actor_user_id,
    NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object(
      'cashbox_code',       v_row.cashbox_code,
      'cashbox_name',       v_row.cashbox_name,
      'currency_code',      btrim(v_row.currency_code),
      'cash_gl_account_id', v_row.cash_gl_account_id::text,
      'is_active',          v_row.is_active,
      'created',            v_is_create
    )
  );

  RETURN jsonb_build_object(
    'id',                 v_row.id::text,
    'cashbox_code',       v_row.cashbox_code,
    'cashbox_name',       v_row.cashbox_name,
    'branch_id',          v_row.branch_id::text,
    'currency_code',      btrim(v_row.currency_code),
    'cash_gl_account_id', v_row.cash_gl_account_id::text,
    'is_default',         v_row.is_default,
    'is_active',          v_row.is_active,
    'created',            v_is_create
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_cashbox_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_cashbox_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_cashbox_upsert(jsonb)
  TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 15. ledger.gw_setup_company_update(jsonb)  (CONSOLE-ONLY)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_setup_company_update(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  s           ledger.console_sessions;
  v_allowed   boolean;
  v_old       ledger.tenants%ROWTYPE;
  v_row       ledger.tenants%ROWTYPE;
  v_new_vat   char(9);
  v_new_reg   char(9);
BEGIN
  s := ledger.l6a_console_ctx();

  v_allowed := COALESCE(
    (ledger.iam_evaluate_access(s.tenant_id, s.user_id, 'ledger.tenant_settings') ->> 'allowed')::boolean,
    false
  );
  IF NOT v_allowed THEN
    RAISE EXCEPTION 'IAM_FORBIDDEN: updating company metadata requires ledger.tenant_settings permission'
      USING ERRCODE = 'L5403';
  END IF;

  SELECT * INTO v_old
    FROM ledger.tenants
   WHERE id = s.tenant_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'TENANT_NOT_FOUND: tenant % not found', s.tenant_id
      USING ERRCODE = 'L5404';
  END IF;

  IF p_payload ? 'vat_id' THEN
    v_new_vat := NULLIF(btrim(p_payload ->> 'vat_id'), '')::char(9);
    IF v_new_vat IS NULL THEN
      RAISE EXCEPTION 'INVALID_VAT_ID: vat_id cannot be cleared'
        USING ERRCODE = 'L5400';
    END IF;
    IF v_old.migration_sealed_at IS NOT NULL AND v_new_vat IS DISTINCT FROM v_old.vat_id THEN
      RAISE EXCEPTION 'VAT_ID_IMMUTABLE_AFTER_SEAL: statutory vat_id cannot be mutated once tenant is sealed'
        USING ERRCODE = 'L5409';
    END IF;
  END IF;

  IF p_payload ? 'company_reg_id' THEN
    v_new_reg := NULLIF(btrim(p_payload ->> 'company_reg_id'), '')::char(9);
    IF v_new_reg IS NULL THEN
      RAISE EXCEPTION 'INVALID_COMPANY_REG_ID: company_reg_id cannot be cleared'
        USING ERRCODE = 'L5400';
    END IF;
    IF v_old.migration_sealed_at IS NOT NULL AND v_new_reg IS DISTINCT FROM v_old.company_reg_id THEN
      RAISE EXCEPTION 'COMPANY_REG_ID_IMMUTABLE_AFTER_SEAL: company_reg_id cannot be mutated once tenant is sealed'
        USING ERRCODE = 'L5409';
    END IF;
  END IF;

  UPDATE ledger.tenants
     SET vat_id                                  = COALESCE(v_new_vat, vat_id),
         company_reg_id                          = COALESCE(v_new_reg, company_reg_id),
         legal_name                              = COALESCE(NULLIF(btrim(p_payload ->> 'legal_name'), ''), legal_name),
         deductions_file_no                      = CASE WHEN p_payload ? 'deductions_file_no' THEN NULLIF(btrim(p_payload ->> 'deductions_file_no'), '')::char(9) ELSE deductions_file_no END,
         street                                  = CASE WHEN p_payload ? 'street' THEN NULLIF(btrim(p_payload ->> 'street'), '') ELSE street END,
         house_no                                = CASE WHEN p_payload ? 'house_no' THEN NULLIF(btrim(p_payload ->> 'house_no'), '') ELSE house_no END,
         city                                    = CASE WHEN p_payload ? 'city' THEN NULLIF(btrim(p_payload ->> 'city'), '') ELSE city END,
         zip                                     = CASE WHEN p_payload ? 'zip' THEN NULLIF(btrim(p_payload ->> 'zip'), '') ELSE zip END,
         vat_basis                               = COALESCE(NULLIF(btrim(p_payload ->> 'vat_basis'), ''), vat_basis),
         vat_filing_frequency                    = COALESCE(NULLIF(btrim(p_payload ->> 'vat_filing_frequency'), ''), vat_filing_frequency),
         pcn874_report_type                      = COALESCE(NULLIF(btrim(p_payload ->> 'pcn874_report_type'), '')::char(1), pcn874_report_type),
         requires_6111                           = COALESCE((p_payload ->> 'requires_6111')::boolean, requires_6111),
         esign_mode                              = COALESCE(NULLIF(btrim(p_payload ->> 'esign_mode'), ''), esign_mode),
         esign_ita_notice_sent_at                = CASE WHEN p_payload ? 'esign_ita_notice_sent_at' THEN NULLIF(p_payload ->> 'esign_ita_notice_sent_at', '')::date ELSE esign_ita_notice_sent_at END,
         esign_ita_notice_ref                    = CASE WHEN p_payload ? 'esign_ita_notice_ref' THEN NULLIF(btrim(p_payload ->> 'esign_ita_notice_ref'), '') ELSE esign_ita_notice_ref END,
         delivery_note_exemption_ref             = CASE WHEN p_payload ? 'delivery_note_exemption_ref' THEN NULLIF(btrim(p_payload ->> 'delivery_note_exemption_ref'), '') ELSE delivery_note_exemption_ref END,
         delivery_note_exemption_valid_until     = CASE WHEN p_payload ? 'delivery_note_exemption_valid_until' THEN NULLIF(p_payload ->> 'delivery_note_exemption_valid_until', '')::date ELSE delivery_note_exemption_valid_until END,
         shaam_union_vat_id                      = CASE WHEN p_payload ? 'shaam_union_vat_id' THEN NULLIF(btrim(p_payload ->> 'shaam_union_vat_id'), '')::char(9) ELSE shaam_union_vat_id END,
         shaam_authorized_company_id             = CASE WHEN p_payload ? 'shaam_authorized_company_id' THEN NULLIF(btrim(p_payload ->> 'shaam_authorized_company_id'), '')::char(9) ELSE shaam_authorized_company_id END,
         payer_legal_status_856                  = COALESCE(NULLIF(btrim(p_payload ->> 'payer_legal_status_856'), '')::char(1), payer_legal_status_856),
         form856_contact_email                   = CASE WHEN p_payload ? 'form856_contact_email' THEN NULLIF(btrim(p_payload ->> 'form856_contact_email'), '') ELSE form856_contact_email END,
         form856_preparer_phone                  = CASE WHEN p_payload ? 'form856_preparer_phone' THEN NULLIF(btrim(p_payload ->> 'form856_preparer_phone'), '')::char(10) ELSE form856_preparer_phone END,
         dealer_vat_status                       = COALESCE(NULLIF(btrim(p_payload ->> 'dealer_vat_status'), ''), dealer_vat_status),
         require_receipt_400_signer              = COALESCE((p_payload ->> 'require_receipt_400_signer')::boolean, require_receipt_400_signer),
         masav_institution_code                  = CASE WHEN p_payload ? 'masav_institution_code' THEN NULLIF(btrim(p_payload ->> 'masav_institution_code'), '')::char(8) ELSE masav_institution_code END,
         masav_sender_code                       = CASE WHEN p_payload ? 'masav_sender_code' THEN NULLIF(btrim(p_payload ->> 'masav_sender_code'), '')::char(5) ELSE masav_sender_code END,
         restricted_check_policy                 = COALESCE(NULLIF(btrim(p_payload ->> 'restricted_check_policy'), ''), restricted_check_policy),
         proper_importer_reg_no                  = CASE WHEN p_payload ? 'proper_importer_reg_no' THEN NULLIF(btrim(p_payload ->> 'proper_importer_reg_no'), '') ELSE proper_importer_reg_no END,
         reverse_charge_foreign_supplier_id_mode = COALESCE(NULLIF(btrim(p_payload ->> 'reverse_charge_foreign_supplier_id_mode'), ''), reverse_charge_foreign_supplier_id_mode)
   WHERE id = s.tenant_id
  RETURNING * INTO v_row;

  PERFORM ledger.append_audit_event(
    s.tenant_id,
    'COMPANY_METADATA_UPDATED',
    'tenants',
    v_row.id,
    s.user_id,
    NULL,
    NULL,
    jsonb_build_object(
      'console_session_id',     s.id::text,
      'updated_fields',         (SELECT COALESCE(jsonb_agg(k ORDER BY k), '[]'::jsonb) FROM jsonb_object_keys(COALESCE(p_payload, '{}'::jsonb)) AS k),
      'legal_name',             v_row.legal_name,
      'deductions_file_no',     NULLIF(btrim(v_row.deductions_file_no), ''),
      'masav_institution_code', NULLIF(btrim(v_row.masav_institution_code), ''),
      'masav_sender_code',      NULLIF(btrim(v_row.masav_sender_code), '')
    )
  );

  RETURN jsonb_build_object(
    'id',                                      v_row.id::text,
    'environment',                             v_row.environment,
    'vat_id',                                  btrim(v_row.vat_id),
    'company_reg_id',                          btrim(v_row.company_reg_id),
    'legal_name',                              v_row.legal_name,
    'deductions_file_no',                      NULLIF(btrim(v_row.deductions_file_no), ''),
    'street',                                  v_row.street,
    'house_no',                                v_row.house_no,
    'city',                                    v_row.city,
    'zip',                                     v_row.zip,
    'vat_basis',                               v_row.vat_basis,
    'vat_filing_frequency',                    v_row.vat_filing_frequency,
    'pcn874_report_type',                      btrim(v_row.pcn874_report_type),
    'requires_6111',                           v_row.requires_6111,
    'esign_mode',                              v_row.esign_mode,
    'form856_contact_email',                   v_row.form856_contact_email,
    'form856_preparer_phone',                  NULLIF(btrim(v_row.form856_preparer_phone), ''),
    'masav_institution_code',                  NULLIF(btrim(v_row.masav_institution_code), ''),
    'masav_sender_code',                       NULLIF(btrim(v_row.masav_sender_code), ''),
    'proper_importer_reg_no',                  v_row.proper_importer_reg_no,
    'migration_sealed_at',                     v_row.migration_sealed_at
  );
END;
$function$;

ALTER FUNCTION ledger.gw_setup_company_update(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_setup_company_update(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_setup_company_update(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
