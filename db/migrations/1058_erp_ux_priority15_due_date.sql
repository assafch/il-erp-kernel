-- ============================================================================
-- 1058 — Priority 1.5: Due Date ("לתשלום עד") End-to-End on Sales Documents
--
-- Scope:
--   1. Add `credit_days` and `payment_days` to `ledger.customers` (mapped from
--      Priority `Y_20077_0_ESH` and `Y_20076_0_ESH`), and expose them in
--      `gw_master_customers_list` and `gw_master_customer_upsert`.
--   2. Enforce `due_date >= doc_date` on `ledger.documents` (DB CHECK +
--      explicit L5422 in `gw_doc_create_draft`).
--   3. Customer payment-term inheritance in `gw_doc_create_draft`: when a new
--      document omits both `due_date` and `payment_terms_days` (and
--      `payment_term_id`), inherit from `ledger.customers` (`payment_term_id`,
--      then `COALESCE(payment_days, credit_days)`), falling back to the tenant
--      `DEFAULT` payment term if configured.
--   4. Return `due_date`, `payment_terms_days`, `payment_term_code`,
--      `payment_term_name` (Hebrew), and `days_overdue` on BOTH
--      `gw_doc_get` (`GET /v1/documents/:id`) and `gw_doc_list_paged`
--      (`GET /v1/documents` and `GET /v1/documents/paged`).
--   5. Extend `gw_open_items_list` (`GET /v1/open-items`, `GET /v1/ar/open-items`)
--      and `gw_report_aging` (`GET /v1/reports/aging`) with `due_date`,
--      `days_overdue`, `party_kind` (on open items), and `overdue_only=true`.
--
-- Invariants:
--   - All functions SECURITY DEFINER, owned by il_erp_guard, REVOKE ALL FROM
--     PUBLIC, pinned search_path, l6_guard() + l5_ctx() before validation.
--   - Israel wall-clock date `(now() AT TIME ZONE 'Asia/Jerusalem')::date`
--     (zero CURRENT_DATE, BH-128).
--   - Exact integer BIGINT agorot only (zero floats).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- 1. ledger.customers: credit_days & payment_days
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.customers
  ADD COLUMN IF NOT EXISTS credit_days  integer,
  ADD COLUMN IF NOT EXISTS payment_days integer;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.customers'::regclass
       AND conname = 'ck_customers_credit_days'
  ) THEN
    ALTER TABLE ledger.customers
      ADD CONSTRAINT ck_customers_credit_days
      CHECK (credit_days IS NULL OR (credit_days >= 0 AND credit_days <= 3650));
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.customers'::regclass
       AND conname = 'ck_customers_payment_days'
  ) THEN
    ALTER TABLE ledger.customers
      ADD CONSTRAINT ck_customers_payment_days
      CHECK (payment_days IS NULL OR (payment_days >= 0 AND payment_days <= 3650));
  END IF;
END;
$$;

-- ----------------------------------------------------------------------------
-- 2. ledger.documents: due_date >= doc_date invariant
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.documents'::regclass
       AND conname = 'ck_documents_due_date_ge_doc_date'
  ) THEN
    ALTER TABLE ledger.documents
      ADD CONSTRAINT ck_documents_due_date_ge_doc_date
      CHECK (due_date IS NULL OR due_date >= doc_date);
  END IF;
END;
$$;

-- ----------------------------------------------------------------------------
-- 3. Update ledger.gw_master_customers_list(jsonb) — expose credit_days & payment_days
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
        'credit_days',               cu.credit_days,
        'payment_days',              cu.payment_days,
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
    'items', v_rows,
    'customers', v_rows,
    'count', jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_customers_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_customers_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_customers_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 4. Update ledger.gw_master_customer_upsert(jsonb) — credit_days & payment_days
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_master_customer_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_id         uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_no         text := NULLIF(btrim(p_payload ->> 'customer_no'), '');
  v_legal_name text := NULLIF(btrim(p_payload ->> 'legal_name'), '');
  v_kind       text := NULLIF(btrim(p_payload ->> 'customer_kind'), '');
  v_tax_class  text := NULLIF(btrim(p_payload ->> 'tax_classification'), '');
  v_vat_id     char(9) := NULLIF(btrim(p_payload ->> 'vat_id'), '')::char(9);
  v_gl_id      uuid := NULLIF(p_payload ->> 'gl_account_id', '')::uuid;
  v_existing   ledger.customers%ROWTYPE;
  v_row        ledger.customers%ROWTYPE;
  v_subledger  text;
  v_acc_no     text;
  v_is_create  boolean := false;
  v_event_type text;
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
           credit_days               = CASE WHEN p_payload ? 'credit_days' THEN NULLIF(p_payload ->> 'credit_days', '')::integer ELSE credit_days END,
           payment_days              = CASE WHEN p_payload ? 'payment_days' THEN NULLIF(p_payload ->> 'payment_days', '')::integer ELSE payment_days END,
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
      payment_term_id, credit_days, payment_days, credit_limit_agorot, credit_hold,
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
      NULLIF(p_payload ->> 'credit_days', '')::integer,
      NULLIF(p_payload ->> 'payment_days', '')::integer,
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
    'payment_term_id',         v_row.payment_term_id::text,
    'credit_days',             v_row.credit_days,
    'payment_days',            v_row.payment_days,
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

-- ----------------------------------------------------------------------------
-- 5. Internal helper: compute due_date from a payment_terms row
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._compute_due_date_from_pt(
  p_doc_date date,
  p_basis text,
  p_months_offset integer,
  p_days_offset integer
)
RETURNS date
LANGUAGE sql
IMMUTABLE
SET search_path TO 'pg_catalog'
AS $function$
  SELECT CASE p_basis
    WHEN 'IMMEDIATE' THEN p_doc_date
    WHEN 'NET_DAYS'  THEN p_doc_date + COALESCE(p_days_offset, 0)
    WHEN 'EOM_PLUS_DAYS' THEN
      ((date_trunc('month', p_doc_date) + interval '1 month - 1 day')::date
       + make_interval(months => COALESCE(p_months_offset, 0), days => COALESCE(p_days_offset, 0)))::date
    ELSE p_doc_date
  END;
$function$;

ALTER FUNCTION ledger._compute_due_date_from_pt(date, text, integer, integer) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._compute_due_date_from_pt(date, text, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._compute_due_date_from_pt(date, text, integer, integer) TO il_erp_guard;

-- ----------------------------------------------------------------------------
-- 6. Extended ledger.gw_doc_create_draft(jsonb)
--    - Enforces due_date >= doc_date (L5422)
--    - Inherits customer payment_term_id / payment_days / credit_days, then
--      tenant DEFAULT payment term when due_date & payment_terms_days omitted.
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
  v_cust_pt_id      uuid;
  v_cust_pay_days   integer;
  v_cust_cred_days  integer;
  v_series_id       uuid;
  v_vat_fp_id       uuid;
  v_doc_id          uuid;
  v_hdr_fin_credit  boolean;
  v_decl_no         text;
  v_alloc_no        text;
  v_currency        char(3);
  v_is_fx           boolean;
  v_fx_minor_units  smallint := 2;
  v_fx_rate_micros  bigint;
  v_fx_rate_unit    integer;
  v_fx_lookup       RECORD;
  v_line            jsonb;
  v_line_no         integer := 0;
  v_line_id         uuid;
  v_item_id         uuid;
  v_item_fam_code   text;
  v_uom_in          text;
  v_qty             bigint;
  v_unit_micros     bigint;
  v_unit_fx_micros  bigint;
  v_disc_fx_minor   bigint;
  v_line_fx_gross   bigint;
  v_line_fx_net     bigint;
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

  -- Priority 1.5: reject due_date < doc_date with HTTP 422 (application/problem+json)
  IF v_due_date IS NOT NULL AND v_due_date < v_doc_date THEN
    RAISE EXCEPTION 'DUE_DATE_BEFORE_DOC_DATE: due_date (%) cannot precede doc_date (%)', v_due_date, v_doc_date
      USING ERRCODE = 'L5422';
  END IF;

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
      v_due_date := ledger._compute_due_date_from_pt(v_doc_date, v_pt.basis, v_pt.months_offset, v_pt.days_offset);
    END IF;
  ELSIF v_due_date IS NULL THEN
    -- Inherit payment terms from customer card (payment_term_id -> payment_days -> credit_days)
    IF v_customer_id IS NOT NULL THEN
      SELECT cu.payment_term_id, cu.payment_days, cu.credit_days
        INTO v_cust_pt_id, v_cust_pay_days, v_cust_cred_days
        FROM ledger.customers cu
       WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id;

      IF v_cust_pt_id IS NOT NULL THEN
        v_payment_term_id := v_cust_pt_id;
        SELECT * INTO v_pt
          FROM ledger.payment_terms pt
         WHERE pt.tenant_id = c.tenant_id AND pt.id = v_payment_term_id;
        IF v_pt.id IS NOT NULL THEN
          v_due_date := ledger._compute_due_date_from_pt(v_doc_date, v_pt.basis, v_pt.months_offset, v_pt.days_offset);
        END IF;
      ELSIF COALESCE(v_cust_pay_days, v_cust_cred_days) IS NOT NULL THEN
        v_due_date := v_doc_date + COALESCE(v_cust_pay_days, v_cust_cred_days);
      END IF;
    END IF;

    -- Fallback to tenant DEFAULT payment term only if still unresolved
    IF v_due_date IS NULL AND v_payment_term_id IS NULL THEN
      SELECT * INTO v_pt
        FROM ledger.payment_terms pt
       WHERE pt.tenant_id = c.tenant_id
         AND pt.is_active = true
         AND pt.term_code = 'DEFAULT'
       LIMIT 1;
      IF v_pt.id IS NOT NULL THEN
        v_payment_term_id := v_pt.id;
        v_due_date := ledger._compute_due_date_from_pt(v_doc_date, v_pt.basis, v_pt.months_offset, v_pt.days_offset);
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

  -- WP-14: Foreign-currency resolution & rate auto-lookup
  v_currency := COALESCE(NULLIF(p_payload ->> 'currency_code', ''), 'ILS')::char(3);
  v_is_fx := (btrim(v_currency) <> 'ILS');
  v_fx_rate_micros := NULLIF(p_payload ->> 'fx_rate_micros', '')::bigint;
  v_fx_rate_unit := NULLIF(p_payload ->> 'fx_rate_unit', '')::integer;

  IF v_is_fx THEN
    SELECT cu.minor_units INTO v_fx_minor_units
      FROM ledger.currencies cu
     WHERE cu.code = v_currency;
    IF v_fx_minor_units IS NULL THEN
      RAISE EXCEPTION 'UNKNOWN_CURRENCY: currency_code % is not supported', btrim(v_currency)
        USING ERRCODE = 'L5400';
    END IF;

    IF v_fx_rate_micros IS NULL THEN
      SELECT r.rate_micros, r.rate_unit INTO v_fx_lookup
        FROM ledger.fx_rates r
       WHERE r.tenant_id = c.tenant_id
         AND r.from_currency = v_currency
         AND r.to_currency = 'ILS'
         AND r.rate_date <= v_doc_date
       ORDER BY r.rate_date DESC, CASE r.source WHEN 'BOI_OFFICIAL' THEN 0 ELSE 1 END ASC
       LIMIT 1;
      IF v_fx_lookup.rate_micros IS NULL THEN
        RAISE EXCEPTION 'FX_RATE_REQUIRED: fx_rate_micros or an active fx_rates entry on or before % is required for %',
          v_doc_date, btrim(v_currency)
          USING ERRCODE = 'L5400';
      END IF;
      v_fx_rate_micros := v_fx_lookup.rate_micros;
      v_fx_rate_unit := COALESCE(v_fx_rate_unit, v_fx_lookup.rate_unit);
    END IF;

    IF v_fx_rate_micros <= 0 THEN
      RAISE EXCEPTION 'INVALID_FX_RATE: fx_rate_micros must be > 0' USING ERRCODE = 'L5400';
    END IF;
    v_fx_rate_unit := COALESCE(v_fx_rate_unit, 1);
    IF v_fx_rate_unit NOT IN (1, 100, 1000) THEN
      RAISE EXCEPTION 'INVALID_FX_RATE_UNIT: fx_rate_unit must be 1, 100, or 1000' USING ERRCODE = 'L5400';
    END IF;
  ELSE
    v_fx_rate_micros := NULL;
    v_fx_rate_unit := 1;
  END IF;

  INSERT INTO ledger.documents (
    tenant_id, doc_type, series_id, branch_id, status,
    customer_id, supplier_id, supplier_doc_no,
    shipping_address_id, payment_term_id, incoterms,
    original_document_id, credit_reason, credit_return_evidence_ref,
    tax_point_date, tax_point_override_reason,
    customs_declaration_no, supplier_allocation_number_full,
    doc_date, posting_date, value_date, due_date, vat_period_id,
    dispatch_timestamp, currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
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
    v_currency,
    v_fx_rate_micros,
    v_fx_rate_unit,
    CASE WHEN v_is_fx THEN 0 ELSE NULL END,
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
      v_unit_fx_micros := COALESCE(
        NULLIF(v_line ->> 'fx_unit_price_micros', '')::bigint,
        NULLIF(v_line ->> 'unit_price_fx_micros', '')::bigint
      );
      v_disc_fx_minor := COALESCE(NULLIF(v_line ->> 'line_discount_fx_minor', '')::bigint, 0);
      v_disc_in := NULLIF(v_line ->> 'line_discount_agorot', '')::bigint;
      v_disc    := COALESCE(v_disc_in, 0);
      v_vat_rule_id := NULLIF(v_line ->> 'vat_rule_id', '')::uuid;
      v_line_fx_net := NULL;

      IF v_is_fx AND v_unit_fx_micros IS NOT NULL THEN
        v_line_fx_gross := ledger.round_half_up_div(
          v_qty::numeric * v_unit_fx_micros::numeric,
          (10::numeric ^ (10 - v_fx_minor_units))
        );
        v_line_fx_net := v_line_fx_gross - v_disc_fx_minor;
        v_unit_micros := ledger.round_half_up_div(
          v_unit_fx_micros::numeric * v_fx_rate_micros::numeric,
          1000000::numeric * v_fx_rate_unit::numeric
        );
        IF v_disc_in IS NULL THEN
          v_disc := ledger.convert_fx_to_base(
            v_disc_fx_minor, v_fx_rate_micros, v_fx_rate_unit, v_fx_minor_units, 2::smallint
          );
        END IF;
        v_line_net := ledger.convert_fx_to_base(
          v_line_fx_net, v_fx_rate_micros, v_fx_rate_unit, v_fx_minor_units, 2::smallint
        );
      ELSE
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
            v_unit_micros := v_resolved.list_price_micros;
            IF v_disc_in IS NULL THEN
              v_gross_agorot := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric);
              v_disc := ledger.round_half_up_div((v_gross_agorot::numeric * v_resolved.discount_bps::numeric), 10000::numeric);
            END IF;
          ELSE
            v_unit_micros := v_resolved.unit_price_micros;
          END IF;
        END IF;

        v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;

        IF v_is_fx THEN
          v_unit_fx_micros := ledger.round_half_up_div(
            v_unit_micros::numeric * 1000000::numeric * v_fx_rate_unit::numeric,
            v_fx_rate_micros::numeric
          );
          v_disc_fx_minor := ledger.round_half_up_div(
            v_disc::numeric * 1000000::numeric * v_fx_rate_unit::numeric * (10::numeric ^ GREATEST(v_fx_minor_units - 2, 0)),
            v_fx_rate_micros::numeric * (10::numeric ^ GREATEST(2 - v_fx_minor_units, 0))
          );
          v_line_fx_net := ledger.round_half_up_div(
            v_line_net::numeric * 1000000::numeric * v_fx_rate_unit::numeric * (10::numeric ^ GREATEST(v_fx_minor_units - 2, 0)),
            v_fx_rate_micros::numeric * (10::numeric ^ GREATEST(2 - v_fx_minor_units, 0))
          );
        ELSE
          v_unit_fx_micros := NULL;
          v_disc_fx_minor := 0;
          v_line_fx_net := NULL;
        END IF;
      END IF;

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
        unit_price_fx_micros, line_discount_fx_minor, line_total_fx_minor,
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
        v_unit_fx_micros, v_disc_fx_minor, v_line_fx_net,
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
    'currency_code', btrim(v_doc_row.currency_code),
    'fx_rate_micros', v_doc_row.fx_rate_micros,
    'fx_rate_unit', v_doc_row.fx_rate_unit,
    'fx_total_minor', v_doc_row.fx_total_minor,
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
GRANT EXECUTE ON FUNCTION ledger.gw_doc_create_draft(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 7. Extended ledger.gw_doc_get(uuid) — exposes payment terms & days_overdue
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_get(p_document_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_doc         ledger.documents%ROWTYPE;
  v_pt          ledger.payment_terms%ROWTYPE;
  v_cust_days   integer;
  v_today       date := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
  v_terms_days  integer;
  v_term_code   text;
  v_term_name   text;
  v_days_over   integer := 0;
  v_doc_type_t  text;
  v_lines       jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();

  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id;
  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
  END IF;

  v_doc_type_t := btrim(v_doc.doc_type);

  IF v_doc.payment_term_id IS NOT NULL THEN
    SELECT * INTO v_pt FROM ledger.payment_terms pt WHERE pt.tenant_id = c.tenant_id AND pt.id = v_doc.payment_term_id;
  ELSIF v_doc.customer_id IS NOT NULL THEN
    SELECT pt.* INTO v_pt
      FROM ledger.customers cu
      JOIN ledger.payment_terms pt ON pt.tenant_id = cu.tenant_id AND pt.id = cu.payment_term_id
     WHERE cu.tenant_id = c.tenant_id AND cu.id = v_doc.customer_id;
  END IF;

  IF v_doc.customer_id IS NOT NULL THEN
    SELECT COALESCE(cu.payment_days, cu.credit_days) INTO v_cust_days
      FROM ledger.customers cu
     WHERE cu.tenant_id = c.tenant_id AND cu.id = v_doc.customer_id;
  END IF;

  v_terms_days := CASE
    WHEN v_doc.due_date IS NOT NULL THEN (v_doc.due_date - v_doc.doc_date)::integer
    WHEN v_pt.id IS NOT NULL THEN v_pt.days_offset::integer
    ELSE v_cust_days
  END;

  v_term_code := v_pt.term_code;
  v_term_name := COALESCE(
    v_pt.term_name,
    CASE
      WHEN v_doc_type_t IN ('320', '400') THEN 'מזומן'
      WHEN v_terms_days IS NULL THEN NULL
      WHEN v_terms_days = 0 THEN 'מזומן'
      ELSE 'שוטף+' || v_terms_days::text
    END
  );

  IF v_doc.due_date IS NOT NULL AND v_doc_type_t NOT IN ('320', '400') THEN
    v_days_over := GREATEST(0, (v_today - v_doc.due_date))::integer;
  ELSE
    v_days_over := 0;
  END IF;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', l.id::text,
           'line_no', l.line_no,
           'item_id', l.item_id::text,
           'item_family_code', l.item_family_code,
           'description', l.description,
           'quantity_scaled4', l.quantity_scaled4,
           'unit_price_ex_vat_micros', l.unit_price_ex_vat_micros,
           'line_discount_agorot', l.line_discount_agorot,
           'line_total_ex_vat_agorot', l.line_total_ex_vat_agorot,
           'unit_price_fx_micros', l.unit_price_fx_micros,
           'line_discount_fx_minor', l.line_discount_fx_minor,
           'line_total_fx_minor', l.line_total_fx_minor,
           'vat_rule_id', l.vat_rule_id::text,
           'vat_rate_bps_snapshot', l.vat_rate_bps_snapshot,
           'line_vat_agorot', l.line_vat_agorot,
           'gl_account_override_id', l.gl_account_override_id::text,
           'import_case_id', l.import_case_id::text,
           'warehouse_id', l.warehouse_id::text,
           'to_warehouse_id', l.to_warehouse_id::text,
           'lot_id', l.lot_id::text,
           'is_financial_credit_only', l.is_financial_credit_only,
           'original_unit_cost_micros', l.original_unit_cost_micros
         ) ORDER BY l.line_no), '[]'::jsonb)
    INTO v_lines
    FROM ledger.document_lines l
   WHERE l.tenant_id = c.tenant_id AND l.document_id = v_doc.id;

  RETURN jsonb_build_object(
    'id', v_doc.id::text,
    'doc_type', v_doc_type_t,
    'status', v_doc.status,
    'doc_no', v_doc.doc_no,
    'supplier_doc_no', v_doc.supplier_doc_no,
    'customer_id', v_doc.customer_id::text,
    'supplier_id', v_doc.supplier_id::text,
    'shipping_address_id', v_doc.shipping_address_id::text,
    'payment_term_id', v_doc.payment_term_id::text,
    'payment_terms_days', v_terms_days,
    'payment_term_code', v_term_code,
    'payment_term_name', v_term_name,
    'days_overdue', v_days_over,
    'incoterms', v_doc.incoterms,
    'original_document_id', v_doc.original_document_id::text,
    'credit_reason', v_doc.credit_reason,
    'credit_return_evidence_ref', v_doc.credit_return_evidence_ref,
    'tax_point_date', v_doc.tax_point_date,
    'tax_point_override_reason', v_doc.tax_point_override_reason,
    'customs_declaration_no', v_doc.customs_declaration_no,
    'supplier_allocation_number_full', v_doc.supplier_allocation_number_full,
    'doc_date', v_doc.doc_date,
    'posting_date', v_doc.posting_date,
    'value_date', v_doc.value_date,
    'due_date', v_doc.due_date,
    'dispatch_timestamp', v_doc.dispatch_timestamp,
    'currency_code', btrim(v_doc.currency_code),
    'fx_rate_micros', v_doc.fx_rate_micros,
    'fx_rate_unit', v_doc.fx_rate_unit,
    'fx_total_minor', v_doc.fx_total_minor,
    'amount_before_discount_agorot', v_doc.amount_before_discount_agorot,
    'doc_discount_agorot', v_doc.doc_discount_agorot,
    'amount_after_discount_agorot', v_doc.amount_after_discount_agorot,
    'vat_amount_agorot', v_doc.vat_amount_agorot,
    'total_inc_vat_agorot', v_doc.total_inc_vat_agorot,
    'lines', v_lines
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_get(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_get(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_get(uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 8. Extended ledger.gw_doc_list_paged(jsonb) — exposes payment terms & days_overdue
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_list_paged(p_payload jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_payload     jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_lim         integer := LEAST(GREATEST(COALESCE((v_payload->>'limit')::integer, 50), 1), 500);
  v_doc_type    text := NULLIF(btrim(v_payload->>'doc_type'), '');
  v_status      text := NULLIF(btrim(v_payload->>'status'), '');
  v_customer_id uuid := NULLIF(btrim(v_payload->>'customer_id'), '')::uuid;
  v_supplier_id uuid := NULLIF(btrim(v_payload->>'supplier_id'), '')::uuid;
  v_from_date   date := NULLIF(btrim(v_payload->>'from_date'), '')::date;
  v_to_date     date := NULLIF(btrim(v_payload->>'to_date'), '')::date;
  v_cursor      text := NULLIF(btrim(v_payload->>'cursor'), '');
  v_today       date := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
  v_cur_raw     text;
  v_cur_parts   text[];
  v_cur_date    date;
  v_cur_id      uuid;
  v_items       jsonb;
  v_has_more    boolean := false;
  v_next_cursor text := NULL;
  v_last_date   date;
  v_last_id     uuid;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  IF v_from_date IS NOT NULL AND v_to_date IS NOT NULL AND v_from_date > v_to_date THEN
    RAISE EXCEPTION 'INVALID_DATE_RANGE: from_date must be <= to_date' USING ERRCODE = 'L5400';
  END IF;

  IF v_cursor IS NOT NULL THEN
    v_cur_raw := ledger._wp16_b64url_decode(v_cursor);
    v_cur_parts := string_to_array(v_cur_raw, '|');
    IF array_length(v_cur_parts, 1) <> 2 THEN
      RAISE EXCEPTION 'INVALID_CURSOR: expected (doc_date|id)' USING ERRCODE = 'L5400';
    END IF;
    BEGIN
      v_cur_date := v_cur_parts[1]::date;
      v_cur_id   := v_cur_parts[2]::uuid;
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'INVALID_CURSOR: invalid cursor key values' USING ERRCODE = 'L5400';
    END;
  END IF;

  WITH fetched AS (
    SELECT d.id,
           btrim(d.doc_type) AS doc_type,
           d.status,
           d.doc_no,
           d.doc_date,
           d.posting_date,
           d.due_date,
           d.payment_term_id,
           CASE
             WHEN d.due_date IS NOT NULL THEN (d.due_date - d.doc_date)::integer
             WHEN pt.id IS NOT NULL THEN pt.days_offset::integer
             ELSE COALESCE(cu.payment_days, cu.credit_days)
           END AS payment_terms_days,
           pt.term_code AS payment_term_code,
           COALESCE(
             pt.term_name,
             CASE
               WHEN btrim(d.doc_type) IN ('320', '400') THEN 'מזומן'
               WHEN d.due_date IS NOT NULL AND d.due_date = d.doc_date THEN 'מזומן'
               WHEN d.due_date IS NOT NULL THEN 'שוטף+' || (d.due_date - d.doc_date)::text
               WHEN COALESCE(cu.payment_days, cu.credit_days) = 0 THEN 'מזומן'
               WHEN COALESCE(cu.payment_days, cu.credit_days) IS NOT NULL THEN 'שוטף+' || COALESCE(cu.payment_days, cu.credit_days)::text
               ELSE NULL
             END
           ) AS payment_term_name,
           CASE
             WHEN d.due_date IS NOT NULL AND btrim(d.doc_type) NOT IN ('320', '400')
             THEN GREATEST(0, (v_today - d.due_date))::integer
             ELSE 0
           END AS days_overdue,
           d.customer_id,
           d.supplier_id,
           d.snapshot_name,
           btrim(d.currency_code) AS currency_code,
           d.amount_after_discount_agorot,
           d.vat_amount_agorot,
           d.total_inc_vat_agorot,
           row_number() OVER (ORDER BY d.doc_date DESC, d.id DESC) AS rn
      FROM ledger.documents d
      LEFT JOIN ledger.customers cu
        ON cu.tenant_id = d.tenant_id AND cu.id = d.customer_id
      LEFT JOIN ledger.payment_terms pt
        ON pt.tenant_id = d.tenant_id AND pt.id = COALESCE(d.payment_term_id, cu.payment_term_id)
     WHERE d.tenant_id = c.tenant_id
       AND (v_doc_type IS NULL OR btrim(d.doc_type) = v_doc_type)
       AND (v_status IS NULL OR d.status = v_status)
       AND (v_customer_id IS NULL OR d.customer_id = v_customer_id)
       AND (v_supplier_id IS NULL OR d.supplier_id = v_supplier_id)
       AND (v_from_date IS NULL OR d.doc_date >= v_from_date)
       AND (v_to_date IS NULL OR d.doc_date <= v_to_date)
       AND (v_cursor IS NULL OR (d.doc_date, d.id) < (v_cur_date, v_cur_id))
     ORDER BY d.doc_date DESC, d.id DESC
     LIMIT v_lim + 1
  ),
  kept AS (
    SELECT * FROM fetched WHERE rn <= v_lim
  )
  SELECT COALESCE(
           jsonb_agg(
             jsonb_build_object(
               'id', k.id::text,
               'doc_type', k.doc_type,
               'status', k.status,
               'doc_no', k.doc_no,
               'doc_date', k.doc_date,
               'posting_date', k.posting_date,
               'due_date', k.due_date,
               'payment_term_id', k.payment_term_id::text,
               'payment_terms_days', k.payment_terms_days,
               'payment_term_code', k.payment_term_code,
               'payment_term_name', k.payment_term_name,
               'days_overdue', k.days_overdue,
               'customer_id', k.customer_id::text,
               'supplier_id', k.supplier_id::text,
               'snapshot_name', k.snapshot_name,
               'currency_code', k.currency_code,
               'amount_after_discount_agorot', k.amount_after_discount_agorot,
               'vat_amount_agorot', k.vat_amount_agorot,
               'total_inc_vat_agorot', k.total_inc_vat_agorot
             )
             ORDER BY k.rn
           ),
           '[]'::jsonb
         ),
         EXISTS (SELECT 1 FROM fetched WHERE rn > v_lim),
         (SELECT k2.doc_date FROM kept k2 ORDER BY k2.rn DESC LIMIT 1),
         (SELECT k2.id       FROM kept k2 ORDER BY k2.rn DESC LIMIT 1)
    INTO v_items, v_has_more, v_last_date, v_last_id
    FROM kept k;

  IF v_has_more AND v_last_date IS NOT NULL AND v_last_id IS NOT NULL THEN
    v_next_cursor := ledger._wp16_b64url_encode(to_char(v_last_date, 'YYYY-MM-DD') || '|' || v_last_id::text);
  END IF;

  RETURN jsonb_build_object(
    'items', v_items,
    'count', jsonb_array_length(v_items),
    'limit', v_lim,
    'has_more', v_has_more,
    'next_cursor', v_next_cursor
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_list_paged(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_list_paged(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_list_paged(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 9. Extended ledger.gw_open_items_list(jsonb)
--    Adds due_date, days_overdue, party_kind, and overdue_only filter.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_open_items_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                ledger.request_context;
  v_filter         jsonb   := COALESCE(p_filter, '{}'::jsonb);
  v_account_id     uuid    := NULLIF(v_filter ->> 'account_id', '')::uuid;
  v_customer_id    uuid    := NULLIF(v_filter ->> 'customer_id', '')::uuid;
  v_supplier_id    uuid    := NULLIF(v_filter ->> 'supplier_id', '')::uuid;
  v_party_id       uuid    := NULLIF(v_filter ->> 'party_id', '')::uuid;
  v_party_kind     text    := UPPER(NULLIF(btrim(v_filter ->> 'party_kind'), ''));
  v_entry_mode     text    := NULLIF(v_filter ->> 'entry_mode', '');
  v_as_of_date     date    := NULLIF(v_filter ->> 'as_of_date', '')::date;
  v_ref_date       date    := COALESCE(v_as_of_date, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
  v_only_open      boolean := COALESCE((v_filter ->> 'only_open')::boolean, true);
  v_overdue_only   boolean := COALESCE((v_filter ->> 'overdue_only')::boolean, false);
  v_limit          integer := LEAST(GREATEST(COALESCE(NULLIF(v_filter ->> 'limit', '')::integer, 200), 1), 1000);
  v_resolved_acct  uuid;
  v_items          jsonb;
  v_count          integer;
  v_total_open     bigint;
BEGIN
  PERFORM ledger.l6_guard('ledger.read', p_counterparty_id => COALESCE(v_customer_id, v_supplier_id, v_party_id));
  c := ledger.l5_ctx();

  IF v_party_kind IS NOT NULL AND v_party_kind NOT IN ('CUSTOMER', 'SUPPLIER') THEN
    RAISE EXCEPTION 'INVALID_PARTY_KIND: party_kind must be CUSTOMER or SUPPLIER' USING ERRCODE = 'L5400';
  END IF;

  IF v_customer_id IS NOT NULL THEN
    SELECT gl_account_id INTO v_resolved_acct
      FROM ledger.customers
     WHERE tenant_id = c.tenant_id AND id = v_customer_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
    END IF;
    IF v_account_id IS NOT NULL AND v_account_id <> v_resolved_acct THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: account_id does not match customer gl_account_id' USING ERRCODE = 'L5400';
    END IF;
    v_account_id := v_resolved_acct;
  ELSIF v_supplier_id IS NOT NULL THEN
    SELECT gl_account_id INTO v_resolved_acct
      FROM ledger.suppliers
     WHERE tenant_id = c.tenant_id AND id = v_supplier_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: supplier %', v_supplier_id USING ERRCODE = 'P0002';
    END IF;
    IF v_account_id IS NOT NULL AND v_account_id <> v_resolved_acct THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: account_id does not match supplier gl_account_id' USING ERRCODE = 'L5400';
    END IF;
    v_account_id := v_resolved_acct;
  ELSIF v_party_id IS NOT NULL THEN
    SELECT gl_account_id INTO v_resolved_acct
      FROM ledger.customers
     WHERE tenant_id = c.tenant_id AND id = v_party_id;
    IF NOT FOUND THEN
      SELECT gl_account_id INTO v_resolved_acct
        FROM ledger.suppliers
       WHERE tenant_id = c.tenant_id AND id = v_party_id;
    END IF;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: party %', v_party_id USING ERRCODE = 'P0002';
    END IF;
    IF v_account_id IS NOT NULL AND v_account_id <> v_resolved_acct THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: account_id does not match party gl_account_id' USING ERRCODE = 'L5400';
    END IF;
    v_account_id := v_resolved_acct;
  END IF;

  IF v_as_of_date IS NULL AND v_only_open THEN
    WITH raw_items AS (
      SELECT
        oi.journal_line_id,
        oi.journal_entry_id,
        oi.entry_no,
        oi.line_no,
        je.entry_mode,
        je.source_doc_id,
        btrim(d.doc_type) AS source_doc_type,
        d.doc_no          AS source_doc_no,
        oi.account_id,
        oi.account_no,
        oi.account_name,
        cu.id             AS customer_id,
        su.id             AS supplier_id,
        oi.posting_date,
        oi.value_date,
        COALESCE(d.due_date, oi.value_date, oi.posting_date) AS due_date,
        GREATEST(0, (v_ref_date - COALESCE(d.due_date, oi.value_date, oi.posting_date)))::integer AS days_overdue,
        oi.ref_1,
        oi.memo,
        oi.side,
        oi.line_signed_agorot,
        oi.allocated_signed_agorot,
        oi.open_signed_agorot,
        abs(oi.open_signed_agorot)::bigint AS open_abs_agorot,
        oi.fx_currency_code,
        oi.line_fx_signed_minor,
        oi.open_fx_signed_minor
      FROM ledger.v_open_items oi
      JOIN ledger.journal_entries je
        ON je.tenant_id = oi.tenant_id AND je.id = oi.journal_entry_id
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = oi.tenant_id AND ga.id = oi.account_id
      LEFT JOIN ledger.documents d
        ON d.tenant_id = je.tenant_id AND d.id = je.source_doc_id
      LEFT JOIN ledger.customers cu
        ON cu.tenant_id = oi.tenant_id AND cu.gl_account_id = oi.account_id
      LEFT JOIN ledger.suppliers su
        ON su.tenant_id = oi.tenant_id AND su.gl_account_id = oi.account_id
      WHERE oi.tenant_id = c.tenant_id
        AND (v_account_id IS NULL OR oi.account_id = v_account_id)
        AND (v_party_kind IS NULL OR ga.subledger_kind = v_party_kind)
        AND (v_entry_mode IS NULL OR je.entry_mode = v_entry_mode)
    ),
    filtered AS (
      SELECT *
        FROM raw_items
       WHERE (NOT v_overdue_only OR days_overdue > 0)
       ORDER BY posting_date, entry_no, line_no
       LIMIT v_limit
    )
    SELECT
      COALESCE(jsonb_agg(jsonb_build_object(
        'journal_line_id',         f.journal_line_id::text,
        'journal_entry_id',        f.journal_entry_id::text,
        'entry_no',                f.entry_no,
        'line_no',                 f.line_no,
        'entry_mode',              f.entry_mode,
        'source_doc_id',           f.source_doc_id::text,
        'source_doc_type',         f.source_doc_type,
        'source_doc_no',           f.source_doc_no,
        'account_id',              f.account_id::text,
        'account_no',              f.account_no,
        'account_name',            f.account_name,
        'customer_id',             f.customer_id::text,
        'supplier_id',             f.supplier_id::text,
        'posting_date',            f.posting_date,
        'value_date',              f.value_date,
        'due_date',                f.due_date,
        'days_overdue',            f.days_overdue,
        'ref_1',                   f.ref_1,
        'memo',                    f.memo,
        'side',                    f.side,
        'line_signed_agorot',      f.line_signed_agorot,
        'allocated_signed_agorot', f.allocated_signed_agorot,
        'open_signed_agorot',      f.open_signed_agorot,
        'open_abs_agorot',         f.open_abs_agorot,
        'fx_currency_code',        f.fx_currency_code,
        'line_fx_signed_minor',    f.line_fx_signed_minor,
        'open_fx_signed_minor',    f.open_fx_signed_minor
      ) ORDER BY f.posting_date, f.entry_no, f.line_no), '[]'::jsonb),
      COUNT(*)::integer,
      COALESCE(SUM(f.open_signed_agorot), 0)::bigint
    INTO v_items, v_count, v_total_open
    FROM filtered f;
  ELSE
    WITH active_allocs AS (
      SELECT
        rl.tenant_id,
        rl.journal_line_id,
        SUM(rl.allocated_signed_agorot)::bigint    AS allocated_signed_agorot,
        SUM(rl.allocated_fx_signed_minor)::bigint  AS allocated_fx_signed_minor
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
      WHERE rl.tenant_id = c.tenant_id
        AND r.status = 'ACTIVE'
        AND r.recon_layer = 'INTERNAL'
        AND (v_as_of_date IS NULL OR r.recon_date <= v_as_of_date)
      GROUP BY rl.tenant_id, rl.journal_line_id
    ),
    base AS (
      SELECT
        jl.id AS journal_line_id,
        jl.journal_entry_id,
        je.entry_no,
        jl.line_no,
        je.entry_mode,
        je.source_doc_id,
        btrim(d.doc_type) AS source_doc_type,
        d.doc_no          AS source_doc_no,
        jl.account_id,
        ga.account_no,
        ga.account_name,
        cu.id             AS customer_id,
        su.id             AS supplier_id,
        je.posting_date,
        COALESCE(jl.line_value_date, je.value_date) AS value_date,
        COALESCE(d.due_date, jl.line_value_date, je.value_date, je.posting_date) AS due_date,
        GREATEST(0, (v_ref_date - COALESCE(d.due_date, jl.line_value_date, je.value_date, je.posting_date)))::integer AS days_overdue,
        COALESCE(NULLIF(jl.line_ref_1::text, ''), je.ref_1::text) AS ref_1,
        COALESCE(NULLIF(jl.line_memo::text, ''), je.description::text) AS memo,
        jl.side,
        (CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)::bigint AS line_signed_agorot,
        COALESCE(aa.allocated_signed_agorot, 0)::bigint AS allocated_signed_agorot,
        ((CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
          - COALESCE(aa.allocated_signed_agorot, 0))::bigint AS open_signed_agorot,
        jl.fx_currency_code,
        CASE
          WHEN jl.fx_amount_minor IS NULL THEN NULL::bigint
          WHEN jl.side = 'DEBIT' THEN jl.fx_amount_minor
          ELSE -jl.fx_amount_minor
        END AS line_fx_signed_minor,
        CASE
          WHEN jl.fx_amount_minor IS NULL THEN NULL::bigint
          ELSE ((CASE jl.side WHEN 'DEBIT' THEN jl.fx_amount_minor ELSE -jl.fx_amount_minor END)
                - COALESCE(aa.allocated_fx_signed_minor, 0))::bigint
        END AS open_fx_signed_minor
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
      LEFT JOIN active_allocs aa
        ON aa.tenant_id = jl.tenant_id AND aa.journal_line_id = jl.id
      LEFT JOIN ledger.documents d
        ON d.tenant_id = je.tenant_id AND d.id = je.source_doc_id
      LEFT JOIN ledger.customers cu
        ON cu.tenant_id = jl.tenant_id AND cu.gl_account_id = jl.account_id
      LEFT JOIN ledger.suppliers su
        ON su.tenant_id = jl.tenant_id AND su.gl_account_id = jl.account_id
      WHERE jl.tenant_id = c.tenant_id
        AND je.status = 'POSTED'
        AND (v_account_id IS NULL OR jl.account_id = v_account_id)
        AND (v_party_kind IS NULL OR ga.subledger_kind = v_party_kind)
        AND (v_entry_mode IS NULL OR je.entry_mode = v_entry_mode)
        AND (v_as_of_date IS NULL OR je.posting_date <= v_as_of_date)
    ),
    filtered AS (
      SELECT *, abs(open_signed_agorot)::bigint AS open_abs_agorot
        FROM base
       WHERE (NOT v_only_open OR open_signed_agorot <> 0)
         AND (NOT v_overdue_only OR days_overdue > 0)
       ORDER BY posting_date, entry_no, line_no
       LIMIT v_limit
    )
    SELECT
      COALESCE(jsonb_agg(jsonb_build_object(
        'journal_line_id',         f.journal_line_id::text,
        'journal_entry_id',        f.journal_entry_id::text,
        'entry_no',                f.entry_no,
        'line_no',                 f.line_no,
        'entry_mode',              f.entry_mode,
        'source_doc_id',           f.source_doc_id::text,
        'source_doc_type',         f.source_doc_type,
        'source_doc_no',           f.source_doc_no,
        'account_id',              f.account_id::text,
        'account_no',              f.account_no,
        'account_name',            f.account_name,
        'customer_id',             f.customer_id::text,
        'supplier_id',             f.supplier_id::text,
        'posting_date',            f.posting_date,
        'value_date',              f.value_date,
        'due_date',                f.due_date,
        'days_overdue',            f.days_overdue,
        'ref_1',                   f.ref_1,
        'memo',                    f.memo,
        'side',                    f.side,
        'line_signed_agorot',      f.line_signed_agorot,
        'allocated_signed_agorot', f.allocated_signed_agorot,
        'open_signed_agorot',      f.open_signed_agorot,
        'open_abs_agorot',         f.open_abs_agorot,
        'fx_currency_code',        f.fx_currency_code,
        'line_fx_signed_minor',    f.line_fx_signed_minor,
        'open_fx_signed_minor',    f.open_fx_signed_minor
      ) ORDER BY f.posting_date, f.entry_no, f.line_no), '[]'::jsonb),
      COUNT(*)::integer,
      COALESCE(SUM(f.open_signed_agorot), 0)::bigint
    INTO v_items, v_count, v_total_open
    FROM filtered f;
  END IF;

  RETURN jsonb_build_object(
    'items',                    v_items,
    'count',                    v_count,
    'total_open_signed_agorot', v_total_open
  );
END;
$function$;

ALTER FUNCTION ledger.gw_open_items_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_open_items_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_open_items_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 10. Extended ledger.gw_report_aging(jsonb)
--     Adds due_date, days_overdue per row, and overdue_only filter.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_report_aging(p_payload jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c              ledger.request_context;
  v_payload      jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_party_kind   text := UPPER(COALESCE(NULLIF(btrim(v_payload->>'party_kind'), ''), 'CUSTOMER'));
  v_basis        text := UPPER(COALESCE(NULLIF(btrim(v_payload->>'basis'), ''), 'DUE_DATE'));
  v_as_of_date   date := COALESCE(
                   NULLIF(btrim(v_payload->>'as_of_date'), '')::date,
                   (now() AT TIME ZONE 'Asia/Jerusalem')::date
                 );
  v_party_id     uuid := NULLIF(btrim(v_payload->>'party_id'), '')::uuid;
  v_overdue_only boolean := COALESCE((v_payload->>'overdue_only')::boolean, false);
  v_rows         jsonb := '[]'::jsonb;
  v_totals       jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();

  IF v_party_kind NOT IN ('CUSTOMER', 'SUPPLIER') THEN
    RAISE EXCEPTION 'INVALID_PARTY_KIND: party_kind must be CUSTOMER or SUPPLIER' USING ERRCODE = 'L5400';
  END IF;
  IF v_basis NOT IN ('DUE_DATE', 'DOC_DATE') THEN
    RAISE EXCEPTION 'INVALID_AGING_BASIS: basis must be DUE_DATE or DOC_DATE' USING ERRCODE = 'L5400';
  END IF;

  WITH allocs_as_of AS (
    SELECT rl.journal_line_id,
           SUM(rl.allocated_signed_agorot)::bigint AS allocated_signed_agorot
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
     WHERE rl.tenant_id = c.tenant_id
       AND r.status = 'ACTIVE'
       AND r.recon_layer = 'INTERNAL'
       AND r.recon_date <= v_as_of_date
     GROUP BY rl.journal_line_id
  ),
  open_lines AS (
    SELECT ga.id AS account_id,
           ga.account_no::text AS account_no,
           ga.account_name::text AS account_name,
           COALESCE(cu.id, su.id) AS party_id,
           COALESCE(cu.customer_no::text, su.supplier_no::text, ga.account_no::text) AS party_no,
           COALESCE(cu.legal_name::text, su.legal_name::text, ga.account_name::text) AS party_name,
           COALESCE(d.due_date, jl.line_value_date, je.value_date, je.posting_date) AS due_date,
           (
             CASE v_party_kind
               WHEN 'CUSTOMER' THEN
                 (CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
                 - COALESCE(aa.allocated_signed_agorot, 0::bigint)
               ELSE
                 -(
                   (CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
                   - COALESCE(aa.allocated_signed_agorot, 0::bigint)
                 )
             END
           )::bigint AS open_agorot,
           (
             v_as_of_date - CASE v_basis
               WHEN 'DUE_DATE' THEN COALESCE(d.due_date, jl.line_value_date, je.value_date, je.posting_date)
               WHEN 'DOC_DATE' THEN COALESCE(d.doc_date, je.doc_date, je.posting_date)
             END
           )::integer AS age_days
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
      LEFT JOIN allocs_as_of aa
        ON aa.journal_line_id = jl.id
      LEFT JOIN ledger.documents d
        ON d.tenant_id = je.tenant_id AND d.id = je.source_doc_id
      LEFT JOIN ledger.customers cu
        ON v_party_kind = 'CUSTOMER' AND cu.tenant_id = ga.tenant_id AND cu.gl_account_id = ga.id
      LEFT JOIN ledger.suppliers su
        ON v_party_kind = 'SUPPLIER' AND su.tenant_id = ga.tenant_id AND su.gl_account_id = ga.id
     WHERE jl.tenant_id = c.tenant_id
       AND je.status = 'POSTED'
       AND je.posting_date <= v_as_of_date
       AND ga.subledger_kind = v_party_kind
       AND (v_party_id IS NULL OR COALESCE(cu.id, su.id) = v_party_id)
       AND (
         (CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
         - COALESCE(aa.allocated_signed_agorot, 0::bigint)
       ) <> 0
  ),
  filtered_lines AS (
    SELECT *
      FROM open_lines
     WHERE (NOT v_overdue_only OR age_days > 0)
  ),
  grouped AS (
    SELECT ol.account_id,
           ol.account_no,
           ol.party_id,
           ol.party_no,
           ol.party_name,
           MIN(ol.due_date) AS due_date,
           GREATEST(0, MAX(ol.age_days))::integer AS days_overdue,
           COUNT(*)::integer AS open_items_count,
           COALESCE(SUM(ol.open_agorot) FILTER (WHERE ol.age_days <= 0), 0)::bigint AS bucket_current,
           COALESCE(SUM(ol.open_agorot) FILTER (WHERE ol.age_days BETWEEN 1 AND 30), 0)::bigint AS bucket_1_30,
           COALESCE(SUM(ol.open_agorot) FILTER (WHERE ol.age_days BETWEEN 31 AND 60), 0)::bigint AS bucket_31_60,
           COALESCE(SUM(ol.open_agorot) FILTER (WHERE ol.age_days BETWEEN 61 AND 90), 0)::bigint AS bucket_61_90,
           COALESCE(SUM(ol.open_agorot) FILTER (WHERE ol.age_days > 90), 0)::bigint AS bucket_90_plus,
           SUM(ol.open_agorot)::bigint AS total_open_agorot
      FROM filtered_lines ol
     GROUP BY ol.account_id, ol.account_no, ol.party_id, ol.party_no, ol.party_name
  )
  SELECT COALESCE(
           jsonb_agg(
             jsonb_build_object(
               'party_id', g.party_id::text,
               'party_no', g.party_no,
               'party_name', g.party_name,
               'account_id', g.account_id::text,
               'account_no', g.account_no,
               'due_date', g.due_date,
               'days_overdue', g.days_overdue,
               'open_items_count', g.open_items_count,
               'current_agorot', g.bucket_current,
               '1_30_agorot', g.bucket_1_30,
               '31_60_agorot', g.bucket_31_60,
               '61_90_agorot', g.bucket_61_90,
               '90_plus_agorot', g.bucket_90_plus,
               'buckets', jsonb_build_object(
                 'current', g.bucket_current,
                 '1_30', g.bucket_1_30,
                 '31_60', g.bucket_31_60,
                 '61_90', g.bucket_61_90,
                 '90_plus', g.bucket_90_plus
               ),
               'total_open_agorot', g.total_open_agorot
             )
             ORDER BY g.total_open_agorot DESC, g.account_no ASC
           ),
           '[]'::jsonb
         ),
         jsonb_build_object(
           'open_items_count', COALESCE(SUM(g.open_items_count), 0)::integer,
           'current', COALESCE(SUM(g.bucket_current), 0)::bigint,
           '1_30', COALESCE(SUM(g.bucket_1_30), 0)::bigint,
           '31_60', COALESCE(SUM(g.bucket_31_60), 0)::bigint,
           '61_90', COALESCE(SUM(g.bucket_61_90), 0)::bigint,
           '90_plus', COALESCE(SUM(g.bucket_90_plus), 0)::bigint,
           'total_open_agorot', COALESCE(SUM(g.total_open_agorot), 0)::bigint
         )
    INTO v_rows, v_totals
    FROM grouped g;

  RETURN jsonb_build_object(
    'report_code', 'AGING',
    'party_kind', v_party_kind,
    'basis', v_basis,
    'as_of_date', v_as_of_date,
    'overdue_only', v_overdue_only,
    'rows', v_rows,
    'totals', v_totals
  );
END;
$function$;

ALTER FUNCTION ledger.gw_report_aging(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_aging(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_aging(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 11. Extended ledger.gw_doc_list(text,text,date,date,integer) — GET /v1/documents
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_list(
  p_doc_type text DEFAULT NULL::text,
  p_status text DEFAULT NULL::text,
  p_from date DEFAULT NULL::date,
  p_to date DEFAULT NULL::date,
  p_limit integer DEFAULT 50
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  v_lim   integer := LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
  v_today date := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
  v_arr   jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_json), '[]'::jsonb) INTO v_arr
    FROM (
      SELECT jsonb_build_object(
               'id', d.id::text,
               'doc_type', btrim(d.doc_type),
               'status', d.status,
               'doc_no', d.doc_no,
               'doc_date', d.doc_date,
               'posting_date', d.posting_date,
               'due_date', d.due_date,
               'payment_term_id', d.payment_term_id::text,
               'payment_terms_days', CASE
                 WHEN d.due_date IS NOT NULL THEN (d.due_date - d.doc_date)::integer
                 WHEN pt.id IS NOT NULL THEN pt.days_offset::integer
                 ELSE COALESCE(cu.payment_days, cu.credit_days)
               END,
               'payment_term_code', pt.term_code,
               'payment_term_name', COALESCE(
                 pt.term_name,
                 CASE
                   WHEN btrim(d.doc_type) IN ('320', '400') THEN 'מזומן'
                   WHEN d.due_date IS NOT NULL AND d.due_date = d.doc_date THEN 'מזומן'
                   WHEN d.due_date IS NOT NULL THEN 'שוטף+' || (d.due_date - d.doc_date)::text
                   WHEN COALESCE(cu.payment_days, cu.credit_days) = 0 THEN 'מזומן'
                   WHEN COALESCE(cu.payment_days, cu.credit_days) IS NOT NULL THEN 'שוטף+' || COALESCE(cu.payment_days, cu.credit_days)::text
                   ELSE NULL
                 END
               ),
               'days_overdue', CASE
                 WHEN d.due_date IS NOT NULL AND btrim(d.doc_type) NOT IN ('320', '400')
                 THEN GREATEST(0, (v_today - d.due_date))::integer
                 ELSE 0
               END,
               'customer_id', d.customer_id::text,
               'supplier_id', d.supplier_id::text,
               'currency_code', btrim(d.currency_code),
               'vat_amount_agorot', d.vat_amount_agorot,
               'total_inc_vat_agorot', d.total_inc_vat_agorot
             ) AS row_json
        FROM ledger.documents d
        LEFT JOIN ledger.customers cu
          ON cu.tenant_id = d.tenant_id AND cu.id = d.customer_id
        LEFT JOIN ledger.payment_terms pt
          ON pt.tenant_id = d.tenant_id AND pt.id = COALESCE(d.payment_term_id, cu.payment_term_id)
       WHERE d.tenant_id = c.tenant_id
         AND (p_doc_type IS NULL OR btrim(d.doc_type) = p_doc_type)
         AND (p_status IS NULL OR d.status = p_status)
         AND (p_from IS NULL OR d.doc_date >= p_from)
         AND (p_to IS NULL OR d.doc_date <= p_to)
       ORDER BY d.doc_date DESC, d.id DESC
       LIMIT v_lim
    ) s;
  RETURN jsonb_build_object('items', v_arr, 'count', jsonb_array_length(v_arr));
END;
$function$;

ALTER FUNCTION ledger.gw_doc_list(text,text,date,date,integer) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_list(text,text,date,date,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_list(text,text,date,date,integer)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
