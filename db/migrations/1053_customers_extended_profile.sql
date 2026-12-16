-- Extended customer master profile: additive profile columns on ledger.customers,
-- enriched customer list (GL account + live obligo), full upsert, and customer_addresses gateways.

ALTER TABLE ledger.customers
  ADD COLUMN IF NOT EXISTS extended_name       varchar(100),
  ADD COLUMN IF NOT EXISTS english_name        varchar(80),
  ADD COLUMN IF NOT EXISTS address_line1       varchar(80),
  ADD COLUMN IF NOT EXISTS address_line2       varchar(80),
  ADD COLUMN IF NOT EXISTS city                varchar(40),
  ADD COLUMN IF NOT EXISTS zip_code            varchar(16),
  ADD COLUMN IF NOT EXISTS country_name        varchar(40),
  ADD COLUMN IF NOT EXISTS fax                 varchar(25),
  ADD COLUMN IF NOT EXISTS website             varchar(120),
  ADD COLUMN IF NOT EXISTS customer_type_code  varchar(12),
  ADD COLUMN IF NOT EXISTS customer_type_desc  varchar(50),
  ADD COLUMN IF NOT EXISTS territory_code      varchar(12),
  ADD COLUMN IF NOT EXISTS territory_desc      varchar(50),
  ADD COLUMN IF NOT EXISTS agent_code          varchar(12),
  ADD COLUMN IF NOT EXISTS agent_name          varchar(60),
  ADD COLUMN IF NOT EXISTS status_desc         varchar(30),
  ADD COLUMN IF NOT EXISTS opened_date         date,
  ADD COLUMN IF NOT EXISTS notes               text;

-- 1. Enriched ledger.gw_master_customers_list(jsonb)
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
        'id',                        cu.id::text,
        'customer_no',               cu.customer_no,
        'gl_account_id',             cu.gl_account_id::text,
        'gl_account_no',             ga.account_no,
        'gl_account_name',           ga.account_name,
        'billing_customer_id',       cu.billing_customer_id::text,
        'customer_kind',             cu.customer_kind,
        'is_walkin_b2c_pool',        cu.is_walkin_b2c_pool,
        'tax_classification',        cu.tax_classification,
        'legal_name',                cu.legal_name,
        'extended_name',             cu.extended_name,
        'english_name',              cu.english_name,
        'vat_id',                    NULLIF(btrim(cu.vat_id), ''),
        'vat_union_id',              NULLIF(btrim(cu.vat_union_id), ''),
        'passport_no_for_tourist',   cu.passport_no_for_tourist,
        'poison_permit_number',      cu.poison_permit_number,
        'poison_permit_valid_until', cu.poison_permit_valid_until::text,
        'payment_term_id',           cu.payment_term_id::text,
        'credit_limit_agorot',       cu.credit_limit_agorot,
        'credit_hold',               cu.credit_hold,
        'phone',                     cu.phone,
        'fax',                       cu.fax,
        'email',                     cu.email,
        'website',                   cu.website,
        'address_line1',             cu.address_line1,
        'address_line2',             cu.address_line2,
        'city',                      cu.city,
        'zip_code',                  cu.zip_code,
        'country_name',              cu.country_name,
        'customer_type_code',        cu.customer_type_code,
        'customer_type_desc',        cu.customer_type_desc,
        'territory_code',            cu.territory_code,
        'territory_desc',            cu.territory_desc,
        'agent_code',                cu.agent_code,
        'agent_name',                cu.agent_name,
        'status_desc',               cu.status_desc,
        'opened_date',               cu.opened_date::text,
        'notes',                     cu.notes,
        'default_price_list_code',   cu.default_price_list_code,
        'default_discount_bps',      cu.default_discount_bps,
        'is_active',                 cu.is_active,
        'gl_ar_agorot',              ob.gl_ar_agorot,
        'open_checks_agorot',        ob.open_checks_agorot,
        'open_orders_agorot',        ob.open_orders_agorot,
        'open_delivery_notes_agorot',ob.open_delivery_notes_agorot,
        'total_obligo_agorot',       ob.total_obligo_agorot
      ) AS row_obj
        FROM ledger.customers cu
        LEFT JOIN ledger.gl_accounts ga
          ON ga.tenant_id = cu.tenant_id AND ga.id = cu.gl_account_id
        LEFT JOIN ledger.v_customer_obligo ob
          ON ob.tenant_id = cu.tenant_id AND ob.credit_group_id = COALESCE(cu.billing_customer_id, cu.id)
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
           OR COALESCE(cu.city, '') ILIKE '%' || v_search || '%'
           OR COALESCE(cu.agent_name, '') ILIKE '%' || v_search || '%'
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

-- 2. Enriched ledger.gw_master_customer_upsert(jsonb)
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
      COALESCE(NULLIF(btrim(p_payload ->> 'opened_date'), '')::date, CURRENT_DATE),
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

ALTER FUNCTION ledger.gw_master_customer_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_customer_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_customer_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 3. Customer Addresses List (GET /v1/master/customers/:id/addresses)
CREATE OR REPLACE FUNCTION ledger.gw_master_customer_addresses_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid := NULLIF(p_filter ->> 'customer_id', '')::uuid;
  v_rows        jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',           ca.id::text,
        'customer_id',  ca.customer_id::text,
        'address_kind', ca.address_kind,
        'dest_code',    ca.dest_code,
        'gln_code',     ca.gln_code,
        'street',       ca.street,
        'house_no',     ca.house_no,
        'city',         ca.city,
        'zip',          ca.zip,
        'country',      ca.country,
        'country_code', btrim(ca.country_code),
        'is_default',   ca.is_default
      ) AS row_obj
        FROM ledger.customer_addresses ca
       WHERE ca.tenant_id = c.tenant_id
         AND (v_customer_id IS NULL OR ca.customer_id = v_customer_id)
       ORDER BY ca.is_default DESC, ca.address_kind ASC, ca.id ASC
       LIMIT 100
    ) sub;

  RETURN jsonb_build_object('addresses', v_rows, 'count', jsonb_array_length(v_rows));
END;
$function$;

ALTER FUNCTION ledger.gw_master_customer_addresses_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_customer_addresses_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_customer_addresses_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 4. Customer Address Upsert (POST /v1/master/customers/:id/addresses)
CREATE OR REPLACE FUNCTION ledger.gw_master_customer_address_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_id          uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_customer_id uuid := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  v_kind        text := COALESCE(NULLIF(btrim(p_payload ->> 'address_kind'), ''), 'SHIPPING');
  v_row         ledger.customer_addresses%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF v_customer_id IS NULL THEN
    RAISE EXCEPTION 'CUSTOMER_ID_REQUIRED: customer_id is required' USING ERRCODE = 'L5400';
  END IF;

  IF v_id IS NOT NULL THEN
    UPDATE ledger.customer_addresses
       SET address_kind = COALESCE(NULLIF(btrim(p_payload ->> 'address_kind'), ''), address_kind),
           dest_code    = CASE WHEN p_payload ? 'dest_code' THEN NULLIF(btrim(p_payload ->> 'dest_code'), '') ELSE dest_code END,
           gln_code     = CASE WHEN p_payload ? 'gln_code' THEN NULLIF(btrim(p_payload ->> 'gln_code'), '') ELSE gln_code END,
           street       = CASE WHEN p_payload ? 'street' THEN NULLIF(btrim(p_payload ->> 'street'), '') ELSE street END,
           house_no     = CASE WHEN p_payload ? 'house_no' THEN NULLIF(btrim(p_payload ->> 'house_no'), '') ELSE house_no END,
           city         = CASE WHEN p_payload ? 'city' THEN NULLIF(btrim(p_payload ->> 'city'), '') ELSE city END,
           zip          = CASE WHEN p_payload ? 'zip' THEN NULLIF(btrim(p_payload ->> 'zip'), '') ELSE zip END,
           country      = CASE WHEN p_payload ? 'country' THEN NULLIF(btrim(p_payload ->> 'country'), '') ELSE country END,
           country_code = COALESCE(NULLIF(btrim(p_payload ->> 'country_code'), ''), country_code),
           is_default   = COALESCE((p_payload ->> 'is_default')::boolean, is_default)
     WHERE tenant_id = c.tenant_id AND customer_id = v_customer_id AND id = v_id
    RETURNING * INTO v_row;
  ELSE
    INSERT INTO ledger.customer_addresses (
      tenant_id, customer_id, address_kind, dest_code, gln_code,
      street, house_no, city, zip, country, country_code, is_default
    ) VALUES (
      c.tenant_id, v_customer_id, v_kind,
      NULLIF(btrim(p_payload ->> 'dest_code'), ''),
      NULLIF(btrim(p_payload ->> 'gln_code'), ''),
      NULLIF(btrim(p_payload ->> 'street'), ''),
      NULLIF(btrim(p_payload ->> 'house_no'), ''),
      NULLIF(btrim(p_payload ->> 'city'), ''),
      NULLIF(btrim(p_payload ->> 'zip'), ''),
      COALESCE(NULLIF(btrim(p_payload ->> 'country'), ''), 'ישראל'),
      COALESCE(NULLIF(btrim(p_payload ->> 'country_code'), ''), 'IL'),
      COALESCE((p_payload ->> 'is_default')::boolean, false)
    )
    RETURNING * INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'id',           v_row.id::text,
    'customer_id',  v_row.customer_id::text,
    'address_kind', v_row.address_kind,
    'dest_code',    v_row.dest_code,
    'gln_code',     v_row.gln_code,
    'street',       v_row.street,
    'house_no',     v_row.house_no,
    'city',         v_row.city,
    'zip',          v_row.zip,
    'country',      v_row.country,
    'country_code', btrim(v_row.country_code),
    'is_default',   v_row.is_default
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_customer_address_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_customer_address_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_customer_address_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
