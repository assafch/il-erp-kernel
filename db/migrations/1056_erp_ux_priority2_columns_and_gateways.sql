-- ============================================================================
-- 1056 — Priority 2 schema columns & gateways for erp-ux (ERP UX Tier 2)
--
--   1. ledger.suppliers: add address, language, website, fax (+ expose city, zip, country)
--   2. ledger.items: add hs_code, country_of_origin, duty_rate_bps (+ family_id, preferred_supplier_id)
--   3. ledger.import_cases: add bl_number, vessel_name, container_number, etd, eta,
--      port_of_loading, port_of_discharge
--   4. Fix CURRENT_DATE -> (now() AT TIME ZONE 'Asia/Jerusalem')::date in gw_master_customer_upsert (BH-128)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- 1. Suppliers additive columns
ALTER TABLE ledger.suppliers
  ADD COLUMN IF NOT EXISTS address  varchar(80),
  ADD COLUMN IF NOT EXISTS language varchar(20),
  ADD COLUMN IF NOT EXISTS website  varchar(120),
  ADD COLUMN IF NOT EXISTS fax      varchar(25);

-- 2. Items additive columns
ALTER TABLE ledger.items
  ADD COLUMN IF NOT EXISTS hs_code           varchar(20),
  ADD COLUMN IF NOT EXISTS country_of_origin char(2),
  ADD COLUMN IF NOT EXISTS duty_rate_bps     integer CHECK (duty_rate_bps IS NULL OR (duty_rate_bps >= 0 AND duty_rate_bps <= 100000));

-- 3. Import cases additive shipping columns
ALTER TABLE ledger.import_cases
  ADD COLUMN IF NOT EXISTS bl_number         varchar(50),
  ADD COLUMN IF NOT EXISTS vessel_name       varchar(80),
  ADD COLUMN IF NOT EXISTS container_number  varchar(30),
  ADD COLUMN IF NOT EXISTS etd               date,
  ADD COLUMN IF NOT EXISTS eta               date,
  ADD COLUMN IF NOT EXISTS port_of_loading   varchar(60),
  ADD COLUMN IF NOT EXISTS port_of_discharge varchar(60);

-- 1a. Enriched ledger.gw_master_suppliers_list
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
        'address',                    COALESCE(su.address, su.street),
        'street',                     su.street,
        'house_no',                   su.house_no,
        'city',                       su.city,
        'zip',                        su.zip,
        'country',                    su.country,
        'country_code',               btrim(su.country_code),
        'language',                   su.language,
        'website',                    su.website,
        'fax',                        su.fax,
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

-- 1b. Enriched ledger.gw_master_supplier_upsert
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
           address                    = CASE WHEN p_payload ? 'address' THEN NULLIF(btrim(p_payload ->> 'address'), '') ELSE address END,
           country                    = CASE WHEN p_payload ? 'country' THEN NULLIF(btrim(p_payload ->> 'country'), '') ELSE country END,
           language                   = CASE WHEN p_payload ? 'language' THEN NULLIF(btrim(p_payload ->> 'language'), '') ELSE language END,
           website                    = CASE WHEN p_payload ? 'website' THEN NULLIF(btrim(p_payload ->> 'website'), '') ELSE website END,
           fax                        = CASE WHEN p_payload ? 'fax' THEN NULLIF(btrim(p_payload ->> 'fax'), '') ELSE fax END,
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
      default_system1000_section, address, street, house_no, city, zip, country,
      country_code, language, website, fax, payment_term_id, vat_registration_status, avl_status, is_active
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
      NULLIF(btrim(p_payload ->> 'address'), ''),
      NULLIF(btrim(p_payload ->> 'street'), ''),
      NULLIF(btrim(p_payload ->> 'house_no'), ''),
      NULLIF(btrim(p_payload ->> 'city'), ''),
      NULLIF(btrim(p_payload ->> 'zip'), ''),
      NULLIF(btrim(p_payload ->> 'country'), ''),
      COALESCE(NULLIF(btrim(p_payload ->> 'country_code'), '')::char(2), 'IL'::char(2)),
      NULLIF(btrim(p_payload ->> 'language'), ''),
      NULLIF(btrim(p_payload ->> 'website'), ''),
      NULLIF(btrim(p_payload ->> 'fax'), ''),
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
    'address',                 COALESCE(v_row.address, v_row.street),
    'city',                    v_row.city,
    'zip',                     v_row.zip,
    'country',                 v_row.country,
    'country_code',            btrim(v_row.country_code),
    'language',                v_row.language,
    'website',                 v_row.website,
    'fax',                     v_row.fax,
    'vat_registration_status', v_row.vat_registration_status,
    'avl_status',              v_row.avl_status,
    'is_active',               v_row.is_active,
    'created',                 v_is_create
  );
END;
$function$;

-- 2a. Enriched ledger.gw_master_items_list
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
        'hs_code',               it.hs_code,
        'country_of_origin',     NULLIF(btrim(it.country_of_origin), ''),
        'duty_rate_bps',         it.duty_rate_bps,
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

-- 2b. Enriched ledger.gw_master_item_upsert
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
           hs_code               = CASE WHEN p_payload ? 'hs_code' THEN NULLIF(btrim(p_payload ->> 'hs_code'), '') ELSE hs_code END,
           country_of_origin     = CASE WHEN p_payload ? 'country_of_origin' THEN NULLIF(upper(btrim(p_payload ->> 'country_of_origin')), '')::char(2) ELSE country_of_origin END,
           duty_rate_bps         = CASE WHEN p_payload ? 'duty_rate_bps' THEN (p_payload ->> 'duty_rate_bps')::integer ELSE duty_rate_bps END,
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
      default_vat_rule_id, preferred_supplier_id, hs_code, country_of_origin, duty_rate_bps,
      min_stock_scaled4, requires_incoming_qc, is_active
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
      NULLIF(btrim(p_payload ->> 'hs_code'), ''),
      NULLIF(upper(btrim(p_payload ->> 'country_of_origin')), '')::char(2),
      (p_payload ->> 'duty_rate_bps')::integer,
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
    'hs_code',               v_row.hs_code,
    'country_of_origin',     NULLIF(btrim(v_row.country_of_origin), ''),
    'duty_rate_bps',         v_row.duty_rate_bps,
    'min_stock_scaled4',     v_row.min_stock_scaled4,
    'is_active',             v_row.is_active,
    'created',               v_is_create
  );
END;
$function$;

-- 3a. Enriched ledger.gw_import_cases_list
CREATE OR REPLACE FUNCTION ledger.gw_import_cases_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c         ledger.request_context;
  v_f       jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_status  text := NULLIF(btrim(v_f ->> 'status'), '');
  v_search  text := NULLIF(btrim(v_f ->> 'search'), '');
  v_limit   int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_offset  int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows    jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                            ic.id::text,
        'import_no',                     ic.import_no,
        'supplier_id',                   ic.supplier_id::text,
        'supplier_name',                 s.legal_name,
        'customs_broker_supplier_id',    ic.customs_broker_supplier_id::text,
        'customs_broker_name',           sb.legal_name,
        'destination_warehouse_id',      ic.destination_warehouse_id::text,
        'warehouse_code',                w.warehouse_code,
        'warehouse_name',                w.warehouse_name,
        'incoterms',                     ic.incoterms,
        'origin_country_code',           btrim(ic.origin_country_code),
        'trade_agreement',               ic.trade_agreement,
        'transport_doc_kind',            ic.transport_doc_kind,
        'transport_doc_no',              ic.transport_doc_no,
        'bl_number',                     ic.bl_number,
        'vessel_name',                   ic.vessel_name,
        'container_number',              ic.container_number,
        'etd',                           ic.etd::text,
        'eta',                           ic.eta::text,
        'port_of_loading',               ic.port_of_loading,
        'port_of_discharge',             ic.port_of_discharge,
        'currency_code',                 btrim(ic.currency_code),
        'status',                        ic.status,
        'fob_total_fx_minor',            ic.fob_total_fx_minor,
        'fob_total_base_agorot',         ic.fob_total_base_agorot,
        'estimated_landed_costs_agorot', ic.estimated_landed_costs_agorot,
        'actual_landed_costs_agorot',    ic.actual_landed_costs_agorot,
        'reopen_count',                  ic.reopen_count,
        'reopen_reason',                 ic.reopen_reason,
        'created_at',                    ic.created_at::text
      ) AS row_obj
        FROM ledger.import_cases ic
        LEFT JOIN ledger.suppliers s
          ON s.tenant_id = ic.tenant_id AND s.id = ic.supplier_id
        LEFT JOIN ledger.suppliers sb
          ON sb.tenant_id = ic.tenant_id AND sb.id = ic.customs_broker_supplier_id
        LEFT JOIN ledger.warehouses w
          ON w.tenant_id = ic.tenant_id AND w.id = ic.destination_warehouse_id
       WHERE ic.tenant_id = c.tenant_id
         AND (v_status IS NULL OR ic.status = v_status)
         AND (
           v_search IS NULL
           OR ic.import_no ILIKE '%' || v_search || '%'
           OR COALESCE(s.legal_name, '') ILIKE '%' || v_search || '%'
           OR COALESCE(ic.transport_doc_no, '') ILIKE '%' || v_search || '%'
         )
       ORDER BY ic.import_no DESC, ic.id DESC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'import_cases', v_rows,
    'count',        jsonb_array_length(v_rows)
  );
END;
$function$;

-- 3b. Enriched ledger.gw_import_case_upsert
CREATE OR REPLACE FUNCTION ledger.gw_import_case_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_id          UUID;
  v_cur         ledger.import_cases%ROWTYPE;
  v_target_st   TEXT;
  v_wkind       TEXT;
  v_is_new      BOOLEAN := false;
  v_doc_id      UUID;
  v_doc_rec     RECORD;
  v_link        JSONB;
  v_link_role   TEXT;
  v_linked_cnt  INTEGER := 0;
BEGIN
  PERFORM ledger.l6_guard('import.manage');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  v_id := NULLIF(p_payload ->> 'id', '')::uuid;
  v_target_st := NULLIF(upper(btrim(COALESCE(p_payload ->> 'status', ''))), '');

  IF v_target_st IN ('CLOSED_FINAL', 'CLOSED_SUPPLEMENTED') THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSE_VIA_RPC: closing status must go through CLOSE_IMPORT_CASE action'
      USING ERRCODE = 'L5409';
  END IF;

  IF v_id IS NULL THEN
    v_is_new := true;
    INSERT INTO ledger.import_cases (
      tenant_id, import_no, supplier_id, customs_broker_supplier_id, incoterms,
      origin_country_code, trade_agreement, transport_doc_kind, transport_doc_no,
      bl_awb_attachment_id, origin_proof_attachment_id, currency_code,
      destination_warehouse_id, fob_total_fx_minor, fob_total_base_agorot,
      bl_number, vessel_name, container_number, etd, eta, port_of_loading, port_of_discharge, created_by
    )
    VALUES (
      c.tenant_id,
      btrim(p_payload ->> 'import_no'),
      (p_payload ->> 'supplier_id')::uuid,
      NULLIF(p_payload ->> 'customs_broker_supplier_id', '')::uuid,
      upper(btrim(p_payload ->> 'incoterms')),
      upper(btrim(p_payload ->> 'origin_country_code')),
      COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'trade_agreement', ''))), ''), 'NONE'),
      NULLIF(upper(btrim(COALESCE(p_payload ->> 'transport_doc_kind', ''))), ''),
      NULLIF(btrim(COALESCE(p_payload ->> 'transport_doc_no', '')), ''),
      NULLIF(p_payload ->> 'bl_awb_attachment_id', '')::uuid,
      NULLIF(p_payload ->> 'origin_proof_attachment_id', '')::uuid,
      upper(btrim(p_payload ->> 'currency_code')),
      (p_payload ->> 'destination_warehouse_id')::uuid,
      COALESCE((p_payload ->> 'fob_total_fx_minor')::bigint, 0),
      COALESCE((p_payload ->> 'fob_total_base_agorot')::bigint, 0),
      NULLIF(btrim(COALESCE(p_payload ->> 'bl_number', '')), ''),
      NULLIF(btrim(COALESCE(p_payload ->> 'vessel_name', '')), ''),
      NULLIF(btrim(COALESCE(p_payload ->> 'container_number', '')), ''),
      NULLIF(btrim(COALESCE(p_payload ->> 'etd', '')), '')::date,
      NULLIF(btrim(COALESCE(p_payload ->> 'eta', '')), '')::date,
      NULLIF(btrim(COALESCE(p_payload ->> 'port_of_loading', '')), ''),
      NULLIF(btrim(COALESCE(p_payload ->> 'port_of_discharge', '')), ''),
      c.actor_user_id
    )
    RETURNING * INTO v_cur;
    v_id := v_cur.id;

    IF v_target_st IS NOT NULL AND v_target_st <> 'DRAFT' THEN
      IF v_target_st = 'BONDED_STORED' THEN
        SELECT warehouse_kind INTO v_wkind FROM ledger.warehouses
         WHERE tenant_id = c.tenant_id AND id = v_cur.destination_warehouse_id;
        IF v_wkind IS DISTINCT FROM 'BONDED' THEN
          RAISE EXCEPTION 'IMPORT_CASE_NOT_BONDED: BONDED_STORED needs a BONDED destination warehouse'
            USING ERRCODE = 'L5409';
        END IF;
      ELSIF v_target_st NOT IN ('IN_TRANSIT', 'CLEARED_PROVISIONAL', 'CANCELLED') THEN
        RAISE EXCEPTION 'IMPORT_CASE_STATUS_TRANSITION: DRAFT -> % is not allowed', v_target_st
          USING ERRCODE = 'L5409';
      END IF;
      UPDATE ledger.import_cases
         SET status = v_target_st, revision = revision + 1
       WHERE tenant_id = c.tenant_id AND id = v_id
       RETURNING * INTO v_cur;
    END IF;
  ELSE
    SELECT * INTO v_cur FROM ledger.import_cases
     WHERE tenant_id = c.tenant_id AND id = v_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', v_id USING ERRCODE = 'P0002';
    END IF;
    IF ledger._r4b_is_closed(v_cur.status) THEN
      RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is % and frozen', v_cur.id, v_cur.status
        USING ERRCODE = 'L5409';
    END IF;

    IF v_target_st IS NOT NULL AND v_target_st <> v_cur.status THEN
      IF NOT (
        (v_cur.status, v_target_st) IN (
          ('DRAFT','IN_TRANSIT'), ('IN_TRANSIT','BONDED_STORED'), ('IN_TRANSIT','CLEARED_PROVISIONAL'),
          ('DRAFT','CLEARED_PROVISIONAL'), ('DRAFT','BONDED_STORED'), ('BONDED_STORED','CLEARED_PROVISIONAL')
        ) OR v_target_st = 'CANCELLED'
      ) THEN
        RAISE EXCEPTION 'IMPORT_CASE_STATUS_TRANSITION: % -> % is not allowed', v_cur.status, v_target_st
          USING ERRCODE = 'L5409';
      END IF;
      IF v_target_st = 'BONDED_STORED' THEN
        SELECT warehouse_kind INTO v_wkind FROM ledger.warehouses
         WHERE tenant_id = c.tenant_id
           AND id = COALESCE(NULLIF(p_payload ->> 'destination_warehouse_id', '')::uuid, v_cur.destination_warehouse_id);
        IF v_wkind IS DISTINCT FROM 'BONDED' THEN
          RAISE EXCEPTION 'IMPORT_CASE_NOT_BONDED: BONDED_STORED needs a BONDED destination warehouse'
            USING ERRCODE = 'L5409';
        END IF;
      END IF;
      IF v_target_st = 'CANCELLED' AND (
           EXISTS (SELECT 1 FROM ledger.customs_declarations d WHERE d.tenant_id = c.tenant_id AND d.import_case_id = v_id AND d.status = 'POSTED')
        OR EXISTS (SELECT 1 FROM ledger.import_cost_allocations a WHERE a.tenant_id = c.tenant_id AND a.import_case_id = v_id)
        OR EXISTS (SELECT 1 FROM ledger.bonded_warehouse_releases r WHERE r.tenant_id = c.tenant_id AND r.import_case_id = v_id AND r.status = 'RELEASED')
      ) THEN
        RAISE EXCEPTION 'IMPORT_CASE_HAS_POSTINGS: import case % has posted declarations, allocations or releases', v_id
          USING ERRCODE = 'L5409';
      END IF;
    END IF;

    UPDATE ledger.import_cases
       SET customs_broker_supplier_id = CASE WHEN p_payload ? 'customs_broker_supplier_id'
                                             THEN NULLIF(p_payload ->> 'customs_broker_supplier_id', '')::uuid
                                             ELSE customs_broker_supplier_id END,
           incoterms                  = COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'incoterms', ''))), ''), incoterms),
           origin_country_code        = COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'origin_country_code', ''))), ''), origin_country_code),
           trade_agreement            = COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'trade_agreement', ''))), ''), trade_agreement),
           transport_doc_kind         = CASE WHEN p_payload ? 'transport_doc_kind'
                                             THEN NULLIF(upper(btrim(COALESCE(p_payload ->> 'transport_doc_kind', ''))), '')
                                             ELSE transport_doc_kind END,
           transport_doc_no           = CASE WHEN p_payload ? 'transport_doc_no'
                                             THEN NULLIF(btrim(COALESCE(p_payload ->> 'transport_doc_no', '')), '')
                                             ELSE transport_doc_no END,
           bl_awb_attachment_id       = CASE WHEN p_payload ? 'bl_awb_attachment_id'
                                             THEN NULLIF(p_payload ->> 'bl_awb_attachment_id', '')::uuid
                                             ELSE bl_awb_attachment_id END,
           origin_proof_attachment_id = CASE WHEN p_payload ? 'origin_proof_attachment_id'
                                             THEN NULLIF(p_payload ->> 'origin_proof_attachment_id', '')::uuid
                                             ELSE origin_proof_attachment_id END,
           destination_warehouse_id   = COALESCE(NULLIF(p_payload ->> 'destination_warehouse_id', '')::uuid, destination_warehouse_id),
           fob_total_fx_minor         = COALESCE((p_payload ->> 'fob_total_fx_minor')::bigint, fob_total_fx_minor),
           fob_total_base_agorot      = COALESCE((p_payload ->> 'fob_total_base_agorot')::bigint, fob_total_base_agorot),
           bl_number                  = CASE WHEN p_payload ? 'bl_number' THEN NULLIF(btrim(COALESCE(p_payload ->> 'bl_number', '')), '') ELSE bl_number END,
           vessel_name                = CASE WHEN p_payload ? 'vessel_name' THEN NULLIF(btrim(COALESCE(p_payload ->> 'vessel_name', '')), '') ELSE vessel_name END,
           container_number           = CASE WHEN p_payload ? 'container_number' THEN NULLIF(btrim(COALESCE(p_payload ->> 'container_number', '')), '') ELSE container_number END,
           etd                        = CASE WHEN p_payload ? 'etd' THEN NULLIF(btrim(COALESCE(p_payload ->> 'etd', '')), '')::date ELSE etd END,
           eta                        = CASE WHEN p_payload ? 'eta' THEN NULLIF(btrim(COALESCE(p_payload ->> 'eta', '')), '')::date ELSE eta END,
           port_of_loading            = CASE WHEN p_payload ? 'port_of_loading' THEN NULLIF(btrim(COALESCE(p_payload ->> 'port_of_loading', '')), '') ELSE port_of_loading END,
           port_of_discharge          = CASE WHEN p_payload ? 'port_of_discharge' THEN NULLIF(btrim(COALESCE(p_payload ->> 'port_of_discharge', '')), '') ELSE port_of_discharge END,
           status                     = COALESCE(v_target_st, status),
           revision                   = revision + 1
     WHERE tenant_id = c.tenant_id AND id = v_id
     RETURNING * INTO v_cur;
  END IF;

  -- Link optional 600 GRN documents
  IF jsonb_typeof(p_payload -> 'grn_document_ids') = 'array' THEN
    FOR v_doc_id IN SELECT (e #>> '{}')::uuid FROM jsonb_array_elements(p_payload -> 'grn_document_ids') e LOOP
      SELECT id, btrim(doc_type) AS doc_type, status INTO v_doc_rec
        FROM ledger.documents
       WHERE tenant_id = c.tenant_id AND id = v_doc_id;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'DOCUMENT_NOT_FOUND: GRN document % not found', v_doc_id USING ERRCODE = 'P0002';
      END IF;
      IF v_doc_rec.doc_type <> '600' THEN
        RAISE EXCEPTION 'IMPORT_GRN_DOC_TYPE_INVALID: document % is type % (expected 600)', v_doc_id, v_doc_rec.doc_type
          USING ERRCODE = 'L5422';
      END IF;
      INSERT INTO ledger.import_case_documents (tenant_id, import_case_id, document_id, link_role, linked_by)
      VALUES (c.tenant_id, v_id, v_doc_id, 'GOODS_RECEIPT', c.actor_user_id)
      ON CONFLICT DO NOTHING;
      IF v_doc_rec.status = 'DRAFT' THEN
        UPDATE ledger.document_lines
           SET import_case_id = v_id
         WHERE tenant_id = c.tenant_id AND document_id = v_doc_id AND import_case_id IS NULL;
      END IF;
      v_linked_cnt := v_linked_cnt + 1;
    END LOOP;
  END IF;

  -- Link arbitrary case documents (PO / GRN / SUPPLIER_INVOICE / BROKER_BILL / FREIGHT_BILL)
  IF jsonb_typeof(p_payload -> 'link_documents') = 'array' THEN
    FOR v_link IN SELECT x FROM jsonb_array_elements(p_payload -> 'link_documents') x LOOP
      v_doc_id    := (v_link ->> 'document_id')::uuid;
      v_link_role := upper(btrim(v_link ->> 'link_role'));
      IF NOT EXISTS (SELECT 1 FROM ledger.documents WHERE tenant_id = c.tenant_id AND id = v_doc_id) THEN
        RAISE EXCEPTION 'DOCUMENT_NOT_FOUND: document % not found', v_doc_id USING ERRCODE = 'P0002';
      END IF;
      INSERT INTO ledger.import_case_documents (tenant_id, import_case_id, document_id, link_role, linked_by)
      VALUES (c.tenant_id, v_id, v_doc_id, v_link_role, c.actor_user_id)
      ON CONFLICT DO NOTHING;
      v_linked_cnt := v_linked_cnt + 1;
    END LOOP;
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    CASE WHEN v_is_new THEN 'IMPORT_CASE_CREATED' ELSE 'IMPORT_CASE_UPDATED' END,
    'import_cases',
    v_id,
    c.actor_user_id,
    NULL,
    c.credential_id,
    jsonb_build_object(
      'import_no', v_cur.import_no,
      'status', v_cur.status,
      'revision', v_cur.revision,
      'linked_documents_added', v_linked_cnt
    )
  );

  RETURN jsonb_build_object(
    'import_case_id', v_cur.id::text,
    'import_no', v_cur.import_no,
    'status', v_cur.status,
    'incoterms', v_cur.incoterms,
    'origin_country_code', v_cur.origin_country_code,
    'currency_code', v_cur.currency_code,
    'destination_warehouse_id', v_cur.destination_warehouse_id::text,
    'fob_total_fx_minor', v_cur.fob_total_fx_minor,
    'fob_total_base_agorot', v_cur.fob_total_base_agorot,
    'bl_number', v_cur.bl_number,
    'vessel_name', v_cur.vessel_name,
    'container_number', v_cur.container_number,
    'etd', v_cur.etd::text,
    'eta', v_cur.eta::text,
    'port_of_loading', v_cur.port_of_loading,
    'port_of_discharge', v_cur.port_of_discharge,
    'revision', v_cur.revision,
    'linked_documents', COALESCE((
      SELECT jsonb_agg(jsonb_build_object('document_id', d.document_id::text, 'link_role', d.link_role) ORDER BY d.linked_at)
        FROM ledger.import_case_documents d
       WHERE d.tenant_id = c.tenant_id AND d.import_case_id = v_id
    ), '[]'::jsonb)
  );
END;
$function$;

-- 4. Fix BH-128 Israeli date in ledger.gw_master_customer_upsert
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
       SET customer_no               = COALESCE(v_no, customer_no),
           gl_account_id             = COALESCE(v_gl_id, gl_account_id),
           billing_customer_id       = CASE WHEN p_payload ? 'billing_customer_id' THEN NULLIF(p_payload ->> 'billing_customer_id', '')::uuid ELSE billing_customer_id END,
           customer_kind             = COALESCE(v_kind, customer_kind),
           is_walkin_b2c_pool        = COALESCE((p_payload ->> 'is_walkin_b2c_pool')::boolean, is_walkin_b2c_pool),
           tax_classification        = COALESCE(v_tax_class, tax_classification),
           legal_name                = COALESCE(v_legal_name, legal_name),
           extended_name             = CASE WHEN p_payload ? 'extended_name' THEN NULLIF(btrim(p_payload ->> 'extended_name'), '') ELSE extended_name END,
           english_name              = CASE WHEN p_payload ? 'english_name' THEN NULLIF(btrim(p_payload ->> 'english_name'), '') ELSE english_name END,
           vat_id                    = CASE WHEN p_payload ? 'vat_id' THEN v_vat_id ELSE vat_id END,
           vat_union_id              = CASE WHEN p_payload ? 'vat_union_id' THEN NULLIF(btrim(p_payload ->> 'vat_union_id'), '')::char(9) ELSE vat_union_id END,
           passport_no_for_tourist   = CASE WHEN p_payload ? 'passport_no_for_tourist' THEN NULLIF(btrim(p_payload ->> 'passport_no_for_tourist'), '') ELSE passport_no_for_tourist END,
           poison_permit_number      = CASE WHEN p_payload ? 'poison_permit_number' THEN NULLIF(btrim(p_payload ->> 'poison_permit_number'), '') ELSE poison_permit_number END,
           poison_permit_valid_until = CASE WHEN p_payload ? 'poison_permit_valid_until' THEN NULLIF(btrim(p_payload ->> 'poison_permit_valid_until'), '')::date ELSE poison_permit_valid_until END,
           payment_term_id           = CASE WHEN p_payload ? 'payment_term_id' THEN NULLIF(p_payload ->> 'payment_term_id', '')::uuid ELSE payment_term_id END,
           credit_limit_agorot       = CASE WHEN p_payload ? 'credit_limit_agorot' THEN (p_payload ->> 'credit_limit_agorot')::bigint ELSE credit_limit_agorot END,
           credit_hold               = COALESCE((p_payload ->> 'credit_hold')::boolean, credit_hold),
           phone                     = CASE WHEN p_payload ? 'phone' THEN NULLIF(btrim(p_payload ->> 'phone'), '') ELSE phone END,
           fax                       = CASE WHEN p_payload ? 'fax' THEN NULLIF(btrim(p_payload ->> 'fax'), '') ELSE fax END,
           email                     = CASE WHEN p_payload ? 'email' THEN NULLIF(btrim(p_payload ->> 'email'), '') ELSE email END,
           website                   = CASE WHEN p_payload ? 'website' THEN NULLIF(btrim(p_payload ->> 'website'), '') ELSE website END,
           address_line1             = CASE WHEN p_payload ? 'address_line1' THEN NULLIF(btrim(p_payload ->> 'address_line1'), '') ELSE address_line1 END,
           address_line2             = CASE WHEN p_payload ? 'address_line2' THEN NULLIF(btrim(p_payload ->> 'address_line2'), '') ELSE address_line2 END,
           city                      = CASE WHEN p_payload ? 'city' THEN NULLIF(btrim(p_payload ->> 'city'), '') ELSE city END,
           zip_code                  = CASE WHEN p_payload ? 'zip_code' THEN NULLIF(btrim(p_payload ->> 'zip_code'), '') ELSE zip_code END,
           country_name              = CASE WHEN p_payload ? 'country_name' THEN NULLIF(btrim(p_payload ->> 'country_name'), '') ELSE country_name END,
           customer_type_code        = CASE WHEN p_payload ? 'customer_type_code' THEN NULLIF(btrim(p_payload ->> 'customer_type_code'), '') ELSE customer_type_code END,
           customer_type_desc        = CASE WHEN p_payload ? 'customer_type_desc' THEN NULLIF(btrim(p_payload ->> 'customer_type_desc'), '') ELSE customer_type_desc END,
           territory_code            = CASE WHEN p_payload ? 'territory_code' THEN NULLIF(btrim(p_payload ->> 'territory_code'), '') ELSE territory_code END,
           territory_desc            = CASE WHEN p_payload ? 'territory_desc' THEN NULLIF(btrim(p_payload ->> 'territory_desc'), '') ELSE territory_desc END,
           agent_code                = CASE WHEN p_payload ? 'agent_code' THEN NULLIF(btrim(p_payload ->> 'agent_code'), '') ELSE agent_code END,
           agent_name                = CASE WHEN p_payload ? 'agent_name' THEN NULLIF(btrim(p_payload ->> 'agent_name'), '') ELSE agent_name END,
           status_desc               = CASE WHEN p_payload ? 'status_desc' THEN NULLIF(btrim(p_payload ->> 'status_desc'), '') ELSE status_desc END,
           opened_date               = CASE WHEN p_payload ? 'opened_date' THEN NULLIF(btrim(p_payload ->> 'opened_date'), '')::date ELSE opened_date END,
           notes                     = CASE WHEN p_payload ? 'notes' THEN NULLIF(btrim(p_payload ->> 'notes'), '') ELSE notes END,
           default_price_list_code   = CASE WHEN p_payload ? 'default_price_list_code' THEN NULLIF(btrim(p_payload ->> 'default_price_list_code'), '') ELSE default_price_list_code END,
           default_discount_bps      = COALESCE((p_payload ->> 'default_discount_bps')::int, default_discount_bps),
           is_active                 = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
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
      extended_name, english_name,
      vat_id, vat_union_id, passport_no_for_tourist,
      poison_permit_number, poison_permit_valid_until,
      payment_term_id, credit_limit_agorot, credit_hold,
      phone, fax, email, website,
      address_line1, address_line2, city, zip_code, country_name,
      customer_type_code, customer_type_desc, territory_code, territory_desc,
      agent_code, agent_name, status_desc, opened_date, notes,
      default_price_list_code, default_discount_bps, is_active
    ) VALUES (
      c.tenant_id, v_no, v_gl_id, NULLIF(p_payload ->> 'billing_customer_id', '')::uuid,
      v_kind, COALESCE((p_payload ->> 'is_walkin_b2c_pool')::boolean, false), v_tax_class, v_legal_name,
      NULLIF(btrim(p_payload ->> 'extended_name'), ''),
      NULLIF(btrim(p_payload ->> 'english_name'), ''),
      v_vat_id, NULLIF(btrim(p_payload ->> 'vat_union_id'), '')::char(9),
      NULLIF(btrim(p_payload ->> 'passport_no_for_tourist'), ''),
      NULLIF(btrim(p_payload ->> 'poison_permit_number'), ''),
      NULLIF(btrim(p_payload ->> 'poison_permit_valid_until'), '')::date,
      NULLIF(p_payload ->> 'payment_term_id', '')::uuid,
      (p_payload ->> 'credit_limit_agorot')::bigint,
      COALESCE((p_payload ->> 'credit_hold')::boolean, false),
      NULLIF(btrim(p_payload ->> 'phone'), ''),
      NULLIF(btrim(p_payload ->> 'fax'), ''),
      NULLIF(btrim(p_payload ->> 'email'), ''),
      NULLIF(btrim(p_payload ->> 'website'), ''),
      NULLIF(btrim(p_payload ->> 'address_line1'), ''),
      NULLIF(btrim(p_payload ->> 'address_line2'), ''),
      NULLIF(btrim(p_payload ->> 'city'), ''),
      NULLIF(btrim(p_payload ->> 'zip_code'), ''),
      NULLIF(btrim(p_payload ->> 'country_name'), ''),
      NULLIF(btrim(p_payload ->> 'customer_type_code'), ''),
      NULLIF(btrim(p_payload ->> 'customer_type_desc'), ''),
      NULLIF(btrim(p_payload ->> 'territory_code'), ''),
      NULLIF(btrim(p_payload ->> 'territory_desc'), ''),
      NULLIF(btrim(p_payload ->> 'agent_code'), ''),
      NULLIF(btrim(p_payload ->> 'agent_name'), ''),
      COALESCE(NULLIF(btrim(p_payload ->> 'status_desc'), ''), 'פעיל'),
      COALESCE(NULLIF(btrim(p_payload ->> 'opened_date'), '')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date),
      NULLIF(btrim(p_payload ->> 'notes'), ''),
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
    'extended_name',           v_row.extended_name,
    'english_name',            v_row.english_name,
    'vat_id',                  NULLIF(btrim(v_row.vat_id), ''),
    'credit_limit_agorot',     v_row.credit_limit_agorot,
    'credit_hold',             v_row.credit_hold,
    'phone',                   v_row.phone,
    'fax',                     v_row.fax,
    'email',                   v_row.email,
    'website',                 v_row.website,
    'address_line1',           v_row.address_line1,
    'address_line2',           v_row.address_line2,
    'city',                    v_row.city,
    'zip_code',                v_row.zip_code,
    'country_name',            v_row.country_name,
    'customer_type_desc',      v_row.customer_type_desc,
    'territory_desc',          v_row.territory_desc,
    'agent_name',              v_row.agent_name,
    'status_desc',             v_row.status_desc,
    'opened_date',             v_row.opened_date::text,
    'notes',                   v_row.notes,
    'default_price_list_code', v_row.default_price_list_code,
    'default_discount_bps',    v_row.default_discount_bps,
    'is_active',               v_row.is_active,
    'created',                 v_is_create
  );
END;
$function$;
