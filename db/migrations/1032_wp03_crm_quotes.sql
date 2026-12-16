-- ============================================================================
-- 1032 — WP-03: Quotations Kept in the Kernel (C-25(b), Pack #5 CRM Slice)
--
-- Creates non-statutory `crm` schema (zero Core->Pack triggers or FKs from
-- `ledger` to `crm`) with:
--   * crm.crm_number_series   (non-statutory QUOTE series, default prefix 'QT-')
--   * crm.sales_territories   (with system 'UNASSIGNED' territory)
--   * crm.crm_quotes          (header with PG15+ ON DELETE SET NULL
--                              (converted_document_id) -> ledger.documents)
--   * crm.crm_quote_lines     (D110-compatible lines, frozen once status <> DRAFT)
--
-- Security & Compliance Invariants:
--   * All tenant tables enforce ENABLE + FORCE ROW LEVEL SECURITY with
--     policy `p_tenant_iso` (`tenant_id = ledger.current_tenant_id()`).
--   * All gateway functions are SECURITY DEFINER owned by `il_erp_guard`,
--     `REVOKE ALL FROM PUBLIC`, pinned `search_path`, and derive tenant +
--     human actor strictly from `ledger.l5_ctx()` after `ledger.l6_guard(...)`.
--   * C-25(b): Every quotation records human `owner_user_id` and every
--     conversion to a draft `100` order records human `created_by`.
--   * Zero-Trust Client Boundary: all line totals, subtotal, VAT estimate,
--     and total are calculated server-side in integer BIGINT minor/micros
--     units ONLY (zero floats).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- 1. Non-statutory `crm` schema & grants
-- ----------------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS crm;

REVOKE ALL ON SCHEMA crm FROM PUBLIC;
GRANT ALL ON SCHEMA crm TO il_erp_owner;
GRANT USAGE ON SCHEMA crm
  TO il_erp_guard, il_erp_gateway,
     il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
     il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 2. Tables in `crm` schema
-- ----------------------------------------------------------------------------

-- 2a. Non-statutory CRM number series (LEAD / QUOTE / CASE / DISPUTE)
CREATE TABLE crm.crm_number_series (
  tenant_id   UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  series_kind TEXT        NOT NULL CHECK (series_kind IN ('LEAD', 'QUOTE', 'CASE', 'DISPUTE')),
  prefix      VARCHAR(6)  NOT NULL CHECK (prefix ~ '^[A-Z]{1,4}-$'),
  last_value  BIGINT      NOT NULL DEFAULT 0 CHECK (last_value BETWEEN 0 AND 9999999999),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, series_kind)
);

-- 2b. Sales territories (with system UNASSIGNED territory per 07-pack-crm spec)
CREATE TABLE crm.sales_territories (
  id                       UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  territory_code           VARCHAR(20) NOT NULL,
  territory_name           VARCHAR(60) NOT NULL,
  is_system_unassigned     BOOLEAN     NOT NULL DEFAULT false,
  agent_dimension_id       UUID,
  agent_dimension_value_id UUID,
  default_owner_user_id    UUID,
  is_active                BOOLEAN     NOT NULL DEFAULT true,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, territory_code),
  CHECK ((agent_dimension_id IS NULL) = (agent_dimension_value_id IS NULL)),
  FOREIGN KEY (tenant_id, agent_dimension_id, agent_dimension_value_id)
    REFERENCES ledger.dimension_values(tenant_id, dimension_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, default_owner_user_id)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_st_unassigned
  ON crm.sales_territories (tenant_id)
  WHERE is_system_unassigned;

CREATE UNIQUE INDEX uq_st_agent_dim
  ON crm.sales_territories (tenant_id, agent_dimension_value_id)
  WHERE agent_dimension_value_id IS NOT NULL AND is_active;

-- 2c. Quotations header (non-statutory, convertible to draft `100` order)
CREATE TABLE crm.crm_quotes (
  id                         UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  quote_no                   VARCHAR(20) NOT NULL,
  customer_id                UUID        NOT NULL,
  shipping_address_id        UUID,
  territory_id               UUID        NOT NULL,
  currency_code              CHAR(3)     NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  indicative_fx_rate_micros  BIGINT      CHECK (indicative_fx_rate_micros IS NULL OR indicative_fx_rate_micros > 0),
  indicative_fx_rate_unit    INTEGER     NOT NULL DEFAULT 1 CHECK (indicative_fx_rate_unit IN (1, 100, 1000)),
  valid_until                DATE        NOT NULL,
  status                     TEXT        NOT NULL DEFAULT 'DRAFT'
                             CHECK (status IN ('DRAFT', 'SENT', 'ACCEPTED', 'CONVERTED', 'EXPIRED', 'REJECTED')),
  subtotal_ex_vat_tx_minor   BIGINT      NOT NULL DEFAULT 0 CHECK (subtotal_ex_vat_tx_minor >= 0),
  discount_tx_minor          BIGINT      NOT NULL DEFAULT 0
                             CHECK (discount_tx_minor >= 0 AND discount_tx_minor <= subtotal_ex_vat_tx_minor),
  vat_estimate_tx_minor      BIGINT      NOT NULL DEFAULT 0 CHECK (vat_estimate_tx_minor >= 0),
  total_inc_vat_tx_minor     BIGINT      NOT NULL DEFAULT 0,
  converted_document_id      UUID,
  created_via_channel        TEXT        NOT NULL DEFAULT 'CONSOLE'
                             CHECK (created_via_channel IN ('CONSOLE', 'REST', 'MCP', 'WORKER')),
  actor_agent_id             VARCHAR(64),
  owner_user_id              UUID        NOT NULL,
  notes                      TEXT,
  revision                   BIGINT      NOT NULL DEFAULT 0,
  created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, quote_no),
  CHECK (subtotal_ex_vat_tx_minor - discount_tx_minor + vat_estimate_tx_minor = total_inc_vat_tx_minor),
  CHECK (
    (status = 'CONVERTED' AND converted_document_id IS NOT NULL) OR
    (status <> 'CONVERTED' AND converted_document_id IS NULL)
  ),
  FOREIGN KEY (tenant_id, customer_id)
    REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customer_id, shipping_address_id)
    REFERENCES ledger.customer_addresses(tenant_id, customer_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, territory_id)
    REFERENCES crm.sales_territories(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, converted_document_id)
    REFERENCES ledger.documents(tenant_id, id) ON DELETE SET NULL (converted_document_id),
  FOREIGN KEY (tenant_id, owner_user_id)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_quote_doc
  ON crm.crm_quotes (tenant_id, converted_document_id)
  WHERE converted_document_id IS NOT NULL;

CREATE INDEX idx_crm_quotes_tenant_status
  ON crm.crm_quotes (tenant_id, status, created_at DESC);

CREATE INDEX idx_crm_quotes_tenant_customer
  ON crm.crm_quotes (tenant_id, customer_id, created_at DESC);

-- 2d. Quotation lines (D110-compatible, frozen when parent status <> 'DRAFT')
CREATE TABLE crm.crm_quote_lines (
  id                         UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                  UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  quote_id                   UUID        NOT NULL,
  territory_id               UUID        NOT NULL,
  line_no                    INTEGER     NOT NULL CHECK (line_no BETWEEN 1 AND 9999),
  item_id                    UUID,
  description                VARCHAR(30) NOT NULL,
  extended_notes             VARCHAR(120),
  trans_uom_desc             VARCHAR(20) NOT NULL DEFAULT 'יחידה',
  uom_factor_micros          BIGINT      NOT NULL DEFAULT 1000000 CHECK (uom_factor_micros > 0),
  quantity_scaled4           BIGINT      NOT NULL CHECK (quantity_scaled4 > 0),
  unit_price_ex_vat_tx_micros BIGINT     NOT NULL CHECK (unit_price_ex_vat_tx_micros >= 0),
  line_discount_tx_minor     BIGINT      NOT NULL DEFAULT 0 CHECK (line_discount_tx_minor >= 0),
  line_total_ex_vat_tx_minor BIGINT      NOT NULL CHECK (line_total_ex_vat_tx_minor >= 0),
  vat_rate_bps               INTEGER     NOT NULL DEFAULT 1800 CHECK (vat_rate_bps BETWEEN 0 AND 9999),
  created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, quote_id, line_no),
  FOREIGN KEY (tenant_id, quote_id)
    REFERENCES crm.crm_quotes(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, item_id)
    REFERENCES ledger.items(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, territory_id)
    REFERENCES crm.sales_territories(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_crm_quote_lines_quote
  ON crm.crm_quote_lines (tenant_id, quote_id, line_no);

-- ----------------------------------------------------------------------------
-- 3. RLS + Table Grants on all `crm` tables
-- ----------------------------------------------------------------------------
DO $$
DECLARE
  v_tbl text;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'crm_number_series',
    'sales_territories',
    'crm_quotes',
    'crm_quote_lines'
  ] LOOP
    EXECUTE format('ALTER TABLE crm.%I ENABLE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('ALTER TABLE crm.%I FORCE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format(
      'CREATE POLICY p_tenant_iso ON crm.%I FOR ALL '
      'USING (tenant_id = ledger.current_tenant_id()) '
      'WITH CHECK (tenant_id = ledger.current_tenant_id())',
      v_tbl
    );
    EXECUTE format('REVOKE ALL ON TABLE crm.%I FROM PUBLIC', v_tbl);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE crm.%I TO il_erp_guard', v_tbl);
  END LOOP;
END;
$$;

-- ----------------------------------------------------------------------------
-- 4. Triggers
-- ----------------------------------------------------------------------------

-- 4a. Force server-side `created_at := now()` on INSERT
CREATE OR REPLACE FUNCTION crm.tg_force_created_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
BEGIN
  NEW.created_at := now();
  RETURN NEW;
END;
$function$;

ALTER FUNCTION crm.tg_force_created_at() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.tg_force_created_at() FROM PUBLIC;

CREATE TRIGGER trg_crm_number_series_created_at
  BEFORE INSERT ON crm.crm_number_series
  FOR EACH ROW EXECUTE FUNCTION crm.tg_force_created_at();

CREATE TRIGGER trg_sales_territories_created_at
  BEFORE INSERT ON crm.sales_territories
  FOR EACH ROW EXECUTE FUNCTION crm.tg_force_created_at();

CREATE TRIGGER trg_crm_quotes_created_at
  BEFORE INSERT ON crm.crm_quotes
  FOR EACH ROW EXECUTE FUNCTION crm.tg_force_created_at();

CREATE TRIGGER trg_crm_quote_lines_created_at
  BEFORE INSERT ON crm.crm_quote_lines
  FOR EACH ROW EXECUTE FUNCTION crm.tg_force_created_at();

-- 4b. Revert `CONVERTED -> ACCEPTED` automatically if converted draft order is deleted
--     (triggered by PG15+ ON DELETE SET NULL (converted_document_id)), bump revision,
--     and preserve immutable `created_at`.
CREATE OR REPLACE FUNCTION crm.tg_crm_quotes_before_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
BEGIN
  IF OLD.status = 'CONVERTED'
     AND OLD.converted_document_id IS NOT NULL
     AND NEW.converted_document_id IS NULL
     AND NEW.status = 'CONVERTED' THEN
    NEW.status := 'ACCEPTED';
  END IF;

  NEW.created_at := OLD.created_at;
  NEW.revision := OLD.revision + 1;
  RETURN NEW;
END;
$function$;

ALTER FUNCTION crm.tg_crm_quotes_before_update() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.tg_crm_quotes_before_update() FROM PUBLIC;

CREATE TRIGGER trg_crm_quotes_before_update
  BEFORE UPDATE ON crm.crm_quotes
  FOR EACH ROW EXECUTE FUNCTION crm.tg_crm_quotes_before_update();

-- 4c. Freeze `crm_quote_lines` whenever parent `crm_quotes.status <> 'DRAFT'`
CREATE OR REPLACE FUNCTION crm.tg_crm_quote_lines_freeze()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  v_tenant_id uuid := COALESCE(NEW.tenant_id, OLD.tenant_id);
  v_quote_id  uuid := COALESCE(NEW.quote_id, OLD.quote_id);
  v_status    text;
BEGIN
  SELECT q.status INTO v_status
    FROM crm.crm_quotes q
   WHERE q.tenant_id = v_tenant_id AND q.id = v_quote_id;

  IF v_status IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: quotation %', v_quote_id USING ERRCODE = 'P0002';
  END IF;

  IF v_status <> 'DRAFT' THEN
    RAISE EXCEPTION 'QUOTE_LINES_FROZEN: cannot modify lines of quotation in status %', v_status
      USING ERRCODE = 'L5409';
  END IF;

  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$function$;

ALTER FUNCTION crm.tg_crm_quote_lines_freeze() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.tg_crm_quote_lines_freeze() FROM PUBLIC;

CREATE TRIGGER trg_crm_quote_lines_freeze
  BEFORE INSERT OR UPDATE OR DELETE ON crm.crm_quote_lines
  FOR EACH ROW EXECUTE FUNCTION crm.tg_crm_quote_lines_freeze();

-- ----------------------------------------------------------------------------
-- 5. Internal Helper Functions
-- ----------------------------------------------------------------------------

-- 5a. Ensure system UNASSIGNED territory exists for tenant
CREATE OR REPLACE FUNCTION crm.ensure_unassigned_territory(p_tenant_id uuid)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  v_id uuid;
BEGIN
  SELECT st.id INTO v_id
    FROM crm.sales_territories st
   WHERE st.tenant_id = p_tenant_id
     AND st.is_system_unassigned = true
   LIMIT 1;

  IF v_id IS NOT NULL THEN
    RETURN v_id;
  END IF;

  INSERT INTO crm.sales_territories (
    tenant_id, territory_code, territory_name, is_system_unassigned, is_active
  )
  VALUES (
    p_tenant_id, 'UNASSIGNED', 'ללא שיוך', true, true
  )
  ON CONFLICT DO NOTHING;

  SELECT st.id INTO v_id
    FROM crm.sales_territories st
   WHERE st.tenant_id = p_tenant_id
     AND st.is_system_unassigned = true
   LIMIT 1;

  RETURN v_id;
END;
$function$;

ALTER FUNCTION crm.ensure_unassigned_territory(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.ensure_unassigned_territory(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.ensure_unassigned_territory(uuid) TO il_erp_guard;

-- 5b. Allocate next non-statutory quote number with row-level SELECT ... FOR UPDATE
CREATE OR REPLACE FUNCTION crm.next_quote_no(p_tenant_id uuid)
RETURNS varchar(20)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  v_prefix text;
  v_next   bigint;
BEGIN
  INSERT INTO crm.crm_number_series (tenant_id, series_kind, prefix, last_value)
  VALUES (p_tenant_id, 'QUOTE', 'QT-', 0)
  ON CONFLICT (tenant_id, series_kind) DO NOTHING;

  SELECT s.prefix, s.last_value + 1
    INTO v_prefix, v_next
    FROM crm.crm_number_series s
   WHERE s.tenant_id = p_tenant_id
     AND s.series_kind = 'QUOTE'
   FOR UPDATE;

  UPDATE crm.crm_number_series
     SET last_value = v_next
   WHERE tenant_id = p_tenant_id
     AND series_kind = 'QUOTE';

  RETURN (v_prefix || lpad(v_next::text, 6, '0'))::varchar(20);
END;
$function$;

ALTER FUNCTION crm.next_quote_no(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.next_quote_no(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.next_quote_no(uuid) TO il_erp_guard;

-- 5c. Server-side integer BIGINT total & VAT estimate recalculation
CREATE OR REPLACE FUNCTION crm._recalc_quote_totals(p_tenant_id uuid, p_quote_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  v_q        crm.crm_quotes%ROWTYPE;
  v_subtotal bigint := 0;
  v_vat      bigint := 0;
  v_rem      bigint;
  v_n        integer;
  v_i        integer := 0;
  v_alloc    bigint;
  v_lvat     bigint;
  r          record;
BEGIN
  SELECT * INTO v_q
    FROM crm.crm_quotes q
   WHERE q.tenant_id = p_tenant_id AND q.id = p_quote_id
   FOR UPDATE;

  IF v_q.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: quotation %', p_quote_id USING ERRCODE = 'P0002';
  END IF;

  SELECT COALESCE(sum(l.line_total_ex_vat_tx_minor), 0)::bigint, count(*)::integer
    INTO v_subtotal, v_n
    FROM crm.crm_quote_lines l
   WHERE l.tenant_id = p_tenant_id AND l.quote_id = p_quote_id;

  IF v_q.discount_tx_minor > v_subtotal THEN
    RAISE EXCEPTION 'QUOTE_DISCOUNT_EXCEEDS_SUBTOTAL: discount % exceeds subtotal %',
      v_q.discount_tx_minor, v_subtotal
      USING ERRCODE = 'L5422';
  END IF;

  IF v_q.discount_tx_minor > 0 AND v_subtotal > 0 THEN
    v_rem := v_q.discount_tx_minor;
    FOR r IN
      SELECT l.line_total_ex_vat_tx_minor, l.vat_rate_bps
        FROM crm.crm_quote_lines l
       WHERE l.tenant_id = p_tenant_id AND l.quote_id = p_quote_id
       ORDER BY l.line_no
    LOOP
      v_i := v_i + 1;
      IF v_i = v_n THEN
        v_alloc := v_rem;
      ELSE
        v_alloc := ledger.round_half_up_div(
          (v_q.discount_tx_minor::numeric * r.line_total_ex_vat_tx_minor::numeric),
          v_subtotal::numeric
        );
        v_rem := v_rem - v_alloc;
      END IF;
      v_lvat := ledger.round_half_up_div(
        ((r.line_total_ex_vat_tx_minor - v_alloc)::numeric * r.vat_rate_bps::numeric),
        10000::numeric
      );
      v_vat := v_vat + v_lvat;
    END LOOP;
  ELSE
    SELECT COALESCE(
             sum(
               ledger.round_half_up_div(
                 (l.line_total_ex_vat_tx_minor::numeric * l.vat_rate_bps::numeric),
                 10000::numeric
               )
             ),
             0
           )::bigint
      INTO v_vat
      FROM crm.crm_quote_lines l
     WHERE l.tenant_id = p_tenant_id AND l.quote_id = p_quote_id;
  END IF;

  UPDATE crm.crm_quotes
     SET subtotal_ex_vat_tx_minor = v_subtotal,
         vat_estimate_tx_minor    = v_vat,
         total_inc_vat_tx_minor   = (v_subtotal - discount_tx_minor) + v_vat
   WHERE tenant_id = p_tenant_id AND id = p_quote_id;
END;
$function$;

ALTER FUNCTION crm._recalc_quote_totals(uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm._recalc_quote_totals(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm._recalc_quote_totals(uuid, uuid) TO il_erp_guard;

-- 5d. Serialize one quotation with lines, customer, territory & taxpayer snapshot
CREATE OR REPLACE FUNCTION crm._quote_to_jsonb(p_tenant_id uuid, p_quote_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  v_q      crm.crm_quotes%ROWTYPE;
  v_cust   record;
  v_terr   record;
  v_tenant record;
  v_lines  jsonb;
BEGIN
  SELECT * INTO v_q
    FROM crm.crm_quotes q
   WHERE q.tenant_id = p_tenant_id AND q.id = p_quote_id;

  IF v_q.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: quotation %', p_quote_id USING ERRCODE = 'P0002';
  END IF;

  SELECT c.legal_name, c.vat_id INTO v_cust
    FROM ledger.customers c
   WHERE c.tenant_id = p_tenant_id AND c.id = v_q.customer_id;

  SELECT st.territory_code, st.territory_name, st.is_system_unassigned INTO v_terr
    FROM crm.sales_territories st
   WHERE st.tenant_id = p_tenant_id AND st.id = v_q.territory_id;

  SELECT t.legal_name, t.vat_id INTO v_tenant
    FROM ledger.tenants t
   WHERE t.id = p_tenant_id;

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id',                          l.id::text,
        'line_no',                     l.line_no,
        'item_id',                     l.item_id::text,
        'description',                 l.description,
        'extended_notes',              l.extended_notes,
        'trans_uom_desc',              l.trans_uom_desc,
        'uom_factor_micros',           l.uom_factor_micros,
        'quantity_scaled4',            l.quantity_scaled4,
        'unit_price_ex_vat_tx_micros', l.unit_price_ex_vat_tx_micros,
        'line_discount_tx_minor',      l.line_discount_tx_minor,
        'line_total_ex_vat_tx_minor',  l.line_total_ex_vat_tx_minor,
        'vat_rate_bps',                l.vat_rate_bps
      )
      ORDER BY l.line_no
    ),
    '[]'::jsonb
  )
    INTO v_lines
    FROM crm.crm_quote_lines l
   WHERE l.tenant_id = p_tenant_id AND l.quote_id = v_q.id;

  RETURN jsonb_build_object(
    'id',                         v_q.id::text,
    'quote_no',                   v_q.quote_no,
    'customer_id',                v_q.customer_id::text,
    'customer_name',              v_cust.legal_name,
    'customer_vat_id',            v_cust.vat_id,
    'shipping_address_id',        v_q.shipping_address_id::text,
    'territory_id',               v_q.territory_id::text,
    'territory_code',             v_terr.territory_code,
    'territory_name',             v_terr.territory_name,
    'is_system_unassigned',       v_terr.is_system_unassigned,
    'currency_code',              btrim(v_q.currency_code),
    'indicative_fx_rate_micros',  v_q.indicative_fx_rate_micros,
    'indicative_fx_rate_unit',    v_q.indicative_fx_rate_unit,
    'valid_until',                v_q.valid_until,
    'status',                     v_q.status,
    'subtotal_ex_vat_tx_minor',   v_q.subtotal_ex_vat_tx_minor,
    'discount_tx_minor',          v_q.discount_tx_minor,
    'vat_estimate_tx_minor',      v_q.vat_estimate_tx_minor,
    'total_inc_vat_tx_minor',     v_q.total_inc_vat_tx_minor,
    'converted_document_id',      v_q.converted_document_id::text,
    'created_via_channel',        v_q.created_via_channel,
    'actor_agent_id',             v_q.actor_agent_id,
    'owner_user_id',              v_q.owner_user_id::text,
    'notes',                      v_q.notes,
    'revision',                   v_q.revision,
    'created_at',                 v_q.created_at,
    'taxpayer_name',              v_tenant.legal_name,
    'taxpayer_vat_id',            v_tenant.vat_id,
    'server_now',                 now(),
    'lines',                      v_lines
  );
END;
$function$;

ALTER FUNCTION crm._quote_to_jsonb(uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm._quote_to_jsonb(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm._quote_to_jsonb(uuid, uuid) TO il_erp_guard;

-- ----------------------------------------------------------------------------
-- 6. Gateway Functions (`crm.gw_*`)
-- ----------------------------------------------------------------------------

-- 6a. Create quotation (auto-ensures UNASSIGNED territory, allocates QT-xxxxxx,
--     computes integer totals server-side, records human owner_user_id per C-25(b))
CREATE OR REPLACE FUNCTION crm.gw_quote_create(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid;
  v_ship_id     uuid;
  v_terr_id     uuid;
  v_currency    char(3);
  v_fx_micros   bigint;
  v_fx_unit     integer;
  v_valid_until date;
  v_discount    bigint;
  v_quote_no    varchar(20);
  v_quote_id    uuid;
  v_line        jsonb;
  v_line_no     integer := 0;
  v_item_id     uuid;
  v_qty         bigint;
  v_unit_micros bigint;
  v_line_disc   bigint;
  v_line_net    bigint;
  v_vat_bps     integer;
  v_uom_factor  bigint;
BEGIN
  PERFORM ledger.l6_guard(
    'docs.draft_invoice',
    NULL,
    NULL,
    'QUOTE',
    NULL,
    NULLIF(p_payload ->> 'customer_id', '')::uuid
  );
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  IF v_customer_id IS NULL THEN
    RAISE EXCEPTION 'QUOTE_CUSTOMER_REQUIRED: customer_id is required' USING ERRCODE = 'L5400';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM ledger.customers cu WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
  END IF;

  v_ship_id := NULLIF(p_payload ->> 'shipping_address_id', '')::uuid;
  IF v_ship_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM ledger.customer_addresses ca
     WHERE ca.tenant_id = c.tenant_id AND ca.customer_id = v_customer_id AND ca.id = v_ship_id
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: shipping_address %', v_ship_id USING ERRCODE = 'P0002';
  END IF;

  v_terr_id := NULLIF(p_payload ->> 'territory_id', '')::uuid;
  IF v_terr_id IS NULL THEN
    v_terr_id := crm.ensure_unassigned_territory(c.tenant_id);
  ELSE
    IF NOT EXISTS (
      SELECT 1 FROM crm.sales_territories st
       WHERE st.tenant_id = c.tenant_id AND st.id = v_terr_id AND st.is_active
    ) THEN
      RAISE EXCEPTION 'NOT_FOUND: sales_territory %', v_terr_id USING ERRCODE = 'P0002';
    END IF;
  END IF;

  v_valid_until := NULLIF(p_payload ->> 'valid_until', '')::date;
  IF v_valid_until IS NULL THEN
    RAISE EXCEPTION 'QUOTE_VALID_UNTIL_REQUIRED: valid_until is required' USING ERRCODE = 'L5400';
  END IF;

  v_currency  := COALESCE(NULLIF(p_payload ->> 'currency_code', ''), 'ILS')::char(3);
  v_fx_micros := NULLIF(p_payload ->> 'indicative_fx_rate_micros', '')::bigint;
  v_fx_unit   := COALESCE(NULLIF(p_payload ->> 'indicative_fx_rate_unit', '')::integer, 1);
  v_discount  := COALESCE(NULLIF(p_payload ->> 'discount_tx_minor', '')::bigint, 0);

  IF v_discount < 0 THEN
    RAISE EXCEPTION 'QUOTE_INVALID_DISCOUNT: discount_tx_minor must be >= 0' USING ERRCODE = 'L5422';
  END IF;

  IF NOT (p_payload ? 'lines') OR jsonb_typeof(p_payload -> 'lines') <> 'array'
     OR jsonb_array_length(p_payload -> 'lines') = 0 THEN
    RAISE EXCEPTION 'QUOTE_LINES_REQUIRED: at least one line is required' USING ERRCODE = 'L5422';
  END IF;

  v_quote_no := crm.next_quote_no(c.tenant_id);

  -- Insert header with discount_tx_minor = 0 initially (recalc enforces discount <= subtotal)
  INSERT INTO crm.crm_quotes (
    tenant_id, quote_no, customer_id, shipping_address_id, territory_id,
    currency_code, indicative_fx_rate_micros, indicative_fx_rate_unit,
    valid_until, status,
    subtotal_ex_vat_tx_minor, discount_tx_minor, vat_estimate_tx_minor, total_inc_vat_tx_minor,
    created_via_channel, actor_agent_id, owner_user_id, notes
  )
  VALUES (
    c.tenant_id, v_quote_no, v_customer_id, v_ship_id, v_terr_id,
    v_currency, v_fx_micros, v_fx_unit,
    v_valid_until, 'DRAFT',
    0, 0, 0, 0,
    c.channel, c.actor_agent_id, c.actor_user_id, NULLIF(p_payload ->> 'notes', '')
  )
  RETURNING id INTO v_quote_id;

  FOR v_line IN SELECT value FROM jsonb_array_elements(p_payload -> 'lines') LOOP
    v_line_no := v_line_no + 1;
    v_item_id := NULLIF(v_line ->> 'item_id', '')::uuid;
    IF v_item_id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM ledger.items it WHERE it.tenant_id = c.tenant_id AND it.id = v_item_id
    ) THEN
      RAISE EXCEPTION 'NOT_FOUND: item %', v_item_id USING ERRCODE = 'P0002';
    END IF;

    v_qty         := (v_line ->> 'quantity_scaled4')::bigint;
    v_unit_micros := (v_line ->> 'unit_price_ex_vat_tx_micros')::bigint;
    v_line_disc   := COALESCE(NULLIF(v_line ->> 'line_discount_tx_minor', '')::bigint, 0);
    v_vat_bps     := COALESCE(NULLIF(v_line ->> 'vat_rate_bps', '')::integer, 1800);
    v_uom_factor  := COALESCE(NULLIF(v_line ->> 'uom_factor_micros', '')::bigint, 1000000);

    IF v_qty <= 0 OR v_unit_micros < 0 OR v_line_disc < 0 THEN
      RAISE EXCEPTION 'QUOTE_LINE_INVALID_AMOUNTS: quantity must be > 0 and price/discount >= 0'
        USING ERRCODE = 'L5422';
    END IF;

    -- Kernel calculates line net exclusively in integer minor units (10^-4 qty * 10^-4 price = 10^-8; /10^8 -> minor)
    v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_line_disc;
    IF v_line_net < 0 THEN
      RAISE EXCEPTION 'QUOTE_LINE_NEGATIVE_TOTAL: line % discount exceeds gross amount', v_line_no
        USING ERRCODE = 'L5422';
    END IF;

    INSERT INTO crm.crm_quote_lines (
      tenant_id, quote_id, territory_id, line_no,
      item_id, description, extended_notes,
      trans_uom_desc, uom_factor_micros,
      quantity_scaled4, unit_price_ex_vat_tx_micros,
      line_discount_tx_minor, line_total_ex_vat_tx_minor,
      vat_rate_bps
    )
    VALUES (
      c.tenant_id, v_quote_id, v_terr_id, v_line_no,
      v_item_id,
      v_line ->> 'description',
      NULLIF(v_line ->> 'extended_notes', ''),
      COALESCE(NULLIF(v_line ->> 'trans_uom_desc', ''), 'יחידה'),
      v_uom_factor,
      v_qty, v_unit_micros,
      v_line_disc, v_line_net,
      v_vat_bps
    );
  END LOOP;

  -- First calculate subtotal with discount=0 so applying header discount satisfies CHECK (discount <= subtotal)
  PERFORM crm._recalc_quote_totals(c.tenant_id, v_quote_id);

  IF v_discount > 0 THEN
    UPDATE crm.crm_quotes
       SET discount_tx_minor = v_discount,
           total_inc_vat_tx_minor = (subtotal_ex_vat_tx_minor - v_discount) + vat_estimate_tx_minor
     WHERE tenant_id = c.tenant_id AND id = v_quote_id;
    PERFORM crm._recalc_quote_totals(c.tenant_id, v_quote_id);
  END IF;

  RETURN crm._quote_to_jsonb(c.tenant_id, v_quote_id);
END;
$function$;

ALTER FUNCTION crm.gw_quote_create(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_quote_create(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_quote_create(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 6b. Get one quotation (tenant-isolated)
CREATE OR REPLACE FUNCTION crm.gw_quote_get(p_quote_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();
  RETURN crm._quote_to_jsonb(c.tenant_id, p_quote_id);
END;
$function$;

ALTER FUNCTION crm.gw_quote_get(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_quote_get(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_quote_get(uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 6c. List quotations (tenant-isolated with optional filters)
CREATE OR REPLACE FUNCTION crm.gw_quote_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c           ledger.request_context;
  v_status    text;
  v_cust_id   uuid;
  v_from      date;
  v_to        date;
  v_limit     integer;
  v_rows      jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  v_status  := NULLIF(p_filter ->> 'status', '');
  v_cust_id := NULLIF(p_filter ->> 'customer_id', '')::uuid;
  v_from    := NULLIF(p_filter ->> 'from', '')::date;
  v_to      := NULLIF(p_filter ->> 'to', '')::date;
  v_limit   := LEAST(GREATEST(COALESCE(NULLIF(p_filter ->> 'limit', '')::integer, 50), 1), 200);

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id',                       q.id::text,
        'quote_no',                 q.quote_no,
        'customer_id',              q.customer_id::text,
        'customer_name',            cu.legal_name,
        'territory_id',             q.territory_id::text,
        'currency_code',            btrim(q.currency_code),
        'valid_until',              q.valid_until,
        'status',                   q.status,
        'subtotal_ex_vat_tx_minor', q.subtotal_ex_vat_tx_minor,
        'discount_tx_minor',        q.discount_tx_minor,
        'vat_estimate_tx_minor',    q.vat_estimate_tx_minor,
        'total_inc_vat_tx_minor',   q.total_inc_vat_tx_minor,
        'converted_document_id',    q.converted_document_id::text,
        'owner_user_id',            q.owner_user_id::text,
        'created_via_channel',      q.created_via_channel,
        'revision',                 q.revision,
        'created_at',               q.created_at
      )
      ORDER BY q.created_at DESC, q.id DESC
    ),
    '[]'::jsonb
  )
    INTO v_rows
    FROM (
      SELECT *
        FROM crm.crm_quotes q0
       WHERE q0.tenant_id = c.tenant_id
         AND (v_status  IS NULL OR q0.status = v_status)
         AND (v_cust_id IS NULL OR q0.customer_id = v_cust_id)
         AND (v_from    IS NULL OR q0.valid_until >= v_from)
         AND (v_to      IS NULL OR q0.valid_until <= v_to)
       ORDER BY q0.created_at DESC, q0.id DESC
       LIMIT v_limit
    ) q
    JOIN ledger.customers cu
      ON cu.tenant_id = q.tenant_id AND cu.id = q.customer_id;

  RETURN jsonb_build_object('quotations', v_rows);
END;
$function$;

ALTER FUNCTION crm.gw_quote_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_quote_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_quote_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 6d. Transition quotation status (DRAFT -> SENT -> ACCEPTED / REJECTED / EXPIRED)
CREATE OR REPLACE FUNCTION crm.gw_quote_set_status(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c          ledger.request_context;
  v_quote_id uuid;
  v_target   text;
  v_q        crm.crm_quotes%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_quote_id := NULLIF(p_payload ->> 'quote_id', '')::uuid;
  v_target   := NULLIF(p_payload ->> 'status', '');

  IF v_quote_id IS NULL OR v_target IS NULL THEN
    RAISE EXCEPTION 'QUOTE_STATUS_PAYLOAD_INVALID: quote_id and status are required' USING ERRCODE = 'L5400';
  END IF;

  IF v_target = 'CONVERTED' THEN
    RAISE EXCEPTION 'QUOTE_USE_CONVERT_ENDPOINT: use convert-to-order to transition to CONVERTED'
      USING ERRCODE = 'L5409';
  END IF;

  IF v_target NOT IN ('DRAFT', 'SENT', 'ACCEPTED', 'EXPIRED', 'REJECTED') THEN
    RAISE EXCEPTION 'QUOTE_INVALID_STATUS: unsupported status %', v_target USING ERRCODE = 'L5400';
  END IF;

  SELECT * INTO v_q
    FROM crm.crm_quotes q
   WHERE q.tenant_id = c.tenant_id AND q.id = v_quote_id
   FOR UPDATE;

  IF v_q.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: quotation %', v_quote_id USING ERRCODE = 'P0002';
  END IF;

  IF v_q.status = v_target THEN
    RETURN crm._quote_to_jsonb(c.tenant_id, v_q.id);
  END IF;

  IF v_q.status = 'CONVERTED' THEN
    RAISE EXCEPTION 'QUOTE_ALREADY_CONVERTED: cannot change status of converted quotation'
      USING ERRCODE = 'L5409';
  END IF;

  IF v_q.status IN ('EXPIRED', 'REJECTED') THEN
    RAISE EXCEPTION 'QUOTE_TERMINAL_STATUS: cannot transition quotation from % to %', v_q.status, v_target
      USING ERRCODE = 'L5409';
  END IF;

  IF v_q.status = 'SENT' AND v_target = 'DRAFT' THEN
    RAISE EXCEPTION 'QUOTE_INVALID_TRANSITION: cannot revert SENT quotation back to DRAFT'
      USING ERRCODE = 'L5409';
  END IF;

  IF v_q.status = 'ACCEPTED' AND v_target IN ('DRAFT', 'SENT') THEN
    RAISE EXCEPTION 'QUOTE_INVALID_TRANSITION: cannot revert ACCEPTED quotation to %', v_target
      USING ERRCODE = 'L5409';
  END IF;

  UPDATE crm.crm_quotes
     SET status = v_target
   WHERE tenant_id = c.tenant_id AND id = v_q.id;

  RETURN crm._quote_to_jsonb(c.tenant_id, v_q.id);
END;
$function$;

ALTER FUNCTION crm.gw_quote_set_status(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_quote_set_status(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_quote_set_status(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 6e. Convert quotation -> draft `100` sales order in `ledger.documents`
CREATE OR REPLACE FUNCTION crm.gw_quote_convert_to_order(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c             ledger.request_context;
  v_quote_id    uuid;
  v_q           crm.crm_quotes%ROWTYPE;
  v_doc_date    date;
  v_series_id   uuid;
  v_vat_fp_id   uuid;
  v_doc_id      uuid;
  v_fx_micros   bigint;
  v_fx_unit     integer;
  v_fx_total    bigint;
  v_doc_disc    bigint;
  v_override_vr uuid;
  v_vat_rule_id uuid;
  v_bps         integer;
  v_unit_ils    bigint;
  v_disc_ils    bigint;
  v_net_ils     bigint;
  v_vat_ils     bigint;
  v_before_ils  bigint := 0;
  v_line_count  integer := 0;
  v_doc_row     ledger.documents%ROWTYPE;
  r             record;
BEGIN
  v_quote_id := NULLIF(p_payload ->> 'quote_id', '')::uuid;
  IF v_quote_id IS NULL THEN
    RAISE EXCEPTION 'QUOTE_ID_REQUIRED: quote_id is required' USING ERRCODE = 'L5400';
  END IF;

  PERFORM ledger.l6_guard(
    'docs.draft_invoice',
    NULLIF(p_payload ->> 'branch_id', '')::uuid,
    NULL,
    '100',
    NULL,
    (SELECT q0.customer_id FROM crm.crm_quotes q0
      WHERE q0.tenant_id = ledger.current_tenant_id() AND q0.id = v_quote_id)
  );
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  SELECT * INTO v_q
    FROM crm.crm_quotes q
   WHERE q.tenant_id = c.tenant_id AND q.id = v_quote_id
   FOR UPDATE;

  IF v_q.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: quotation %', v_quote_id USING ERRCODE = 'P0002';
  END IF;

  IF v_q.status = 'CONVERTED' OR v_q.converted_document_id IS NOT NULL THEN
    RAISE EXCEPTION 'QUOTE_ALREADY_CONVERTED: quotation % is already converted to document %',
      v_q.quote_no, v_q.converted_document_id
      USING ERRCODE = 'L5409';
  END IF;

  IF v_q.status NOT IN ('DRAFT', 'SENT', 'ACCEPTED') THEN
    RAISE EXCEPTION 'QUOTE_NOT_CONVERTIBLE: quotation % in status % cannot be converted',
      v_q.quote_no, v_q.status
      USING ERRCODE = 'L5409';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM crm.crm_quote_lines l WHERE l.tenant_id = c.tenant_id AND l.quote_id = v_q.id
  ) THEN
    RAISE EXCEPTION 'QUOTE_EMPTY: quotation % has no lines', v_q.quote_no USING ERRCODE = 'L5422';
  END IF;

  v_doc_date := COALESCE(
    NULLIF(p_payload ->> 'doc_date', '')::date,
    (now() AT TIME ZONE 'Asia/Jerusalem')::date
  );

  SELECT ds.id INTO v_series_id
    FROM ledger.document_series ds
   WHERE ds.tenant_id = c.tenant_id
     AND ds.doc_type = '100'
     AND ds.is_default = true
     AND ds.is_active = true
   LIMIT 1;

  SELECT fp.id INTO v_vat_fp_id
    FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = c.tenant_id
     AND fp.period_kind = 'REGULAR'
     AND v_doc_date BETWEEN fp.start_date AND fp.end_date
   LIMIT 1;

  v_fx_micros := COALESCE(NULLIF(p_payload ->> 'fx_rate_micros', '')::bigint, v_q.indicative_fx_rate_micros);
  v_fx_unit   := v_q.indicative_fx_rate_unit;

  IF btrim(v_q.currency_code) <> 'ILS' THEN
    IF v_fx_micros IS NULL OR v_fx_micros <= 0 THEN
      RAISE EXCEPTION 'FX_RATE_REQUIRED: non-ILS quotation requires fx_rate_micros to convert'
        USING ERRCODE = 'L5422';
    END IF;
    v_fx_total := v_q.total_inc_vat_tx_minor;
    v_doc_disc := ledger.round_half_up_div(
      (v_q.discount_tx_minor::numeric * v_fx_micros::numeric),
      (v_fx_unit::numeric * 1000000::numeric)
    );
  ELSE
    v_fx_total := NULL;
    v_doc_disc := v_q.discount_tx_minor;
  END IF;

  v_override_vr := NULLIF(p_payload ->> 'vat_rule_id', '')::uuid;

  -- Create draft `100` order in `ledger.documents` with human actor (C-25(b))
  INSERT INTO ledger.documents (
    tenant_id, doc_type, series_id, branch_id, status,
    customer_id, shipping_address_id,
    doc_date, posting_date, value_date, due_date, vat_period_id,
    currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
    doc_discount_agorot, notes, source_system, external_ref,
    created_by, created_via_api_key_id
  )
  VALUES (
    c.tenant_id, '100', v_series_id, NULLIF(p_payload ->> 'branch_id', '')::uuid, 'DRAFT',
    v_q.customer_id, v_q.shipping_address_id,
    v_doc_date, v_doc_date, v_doc_date, NULLIF(p_payload ->> 'due_date', '')::date, v_vat_fp_id,
    v_q.currency_code,
    CASE WHEN btrim(v_q.currency_code) = 'ILS' THEN NULL ELSE v_fx_micros END,
    v_fx_unit,
    v_fx_total,
    0,
    left(COALESCE(NULLIF(v_q.notes, ''), 'הומר מהצעת מחיר ' || v_q.quote_no), 100),
    'CRM_QUOTE',
    v_q.quote_no,
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END
  )
  RETURNING id INTO v_doc_id;

  FOR r IN
    SELECT *
      FROM crm.crm_quote_lines l
     WHERE l.tenant_id = c.tenant_id AND l.quote_id = v_q.id
     ORDER BY l.line_no
  LOOP
    v_line_count := v_line_count + 1;

    IF v_override_vr IS NOT NULL THEN
      SELECT vr.id, vr.statutory_rate_bps INTO v_vat_rule_id, v_bps
        FROM ledger.vat_rules vr
       WHERE vr.tenant_id = c.tenant_id AND vr.id = v_override_vr;
    ELSE
      SELECT vr.id, vr.statutory_rate_bps INTO v_vat_rule_id, v_bps
        FROM ledger.vat_rules vr
       WHERE vr.tenant_id = c.tenant_id
         AND vr.direction = 'OUTPUT'
         AND vr.statutory_rate_bps = r.vat_rate_bps
         AND v_doc_date >= vr.effective_from
         AND (vr.effective_to IS NULL OR v_doc_date <= vr.effective_to)
       ORDER BY vr.effective_from DESC, vr.id
       LIMIT 1;

      IF v_vat_rule_id IS NULL THEN
        SELECT vr.id, vr.statutory_rate_bps INTO v_vat_rule_id, v_bps
          FROM ledger.vat_rules vr
         WHERE vr.tenant_id = c.tenant_id
           AND vr.direction = 'OUTPUT'
           AND vr.statutory_rate_bps = r.vat_rate_bps
         ORDER BY vr.effective_from DESC, vr.id
         LIMIT 1;
      END IF;
    END IF;

    IF v_vat_rule_id IS NULL THEN
      RAISE EXCEPTION 'VAT_RULE_NOT_FOUND: no OUTPUT vat_rule for rate % bps', r.vat_rate_bps
        USING ERRCODE = 'L5422';
    END IF;

    IF btrim(v_q.currency_code) = 'ILS' THEN
      v_unit_ils := r.unit_price_ex_vat_tx_micros;
      v_disc_ils := r.line_discount_tx_minor;
      v_net_ils  := r.line_total_ex_vat_tx_minor;
    ELSE
      v_unit_ils := ledger.round_half_up_div(
        (r.unit_price_ex_vat_tx_micros::numeric * v_fx_micros::numeric),
        (v_fx_unit::numeric * 1000000::numeric)
      );
      v_disc_ils := ledger.round_half_up_div(
        (r.line_discount_tx_minor::numeric * v_fx_micros::numeric),
        (v_fx_unit::numeric * 1000000::numeric)
      );
      v_net_ils := ledger.round_half_up_div((r.quantity_scaled4::numeric * v_unit_ils::numeric), 100000000::numeric) - v_disc_ils;
    END IF;

    v_vat_ils := ledger.round_half_up_div((v_net_ils::numeric * v_bps::numeric), 10000::numeric);
    v_before_ils := v_before_ils + v_net_ils;

    INSERT INTO ledger.document_lines (
      tenant_id, document_id, line_no, transaction_type,
      item_id, description, extended_description,
      trans_uom_desc, uom_factor_micros,
      quantity_scaled4, unit_price_ex_vat_micros,
      line_discount_agorot, line_total_ex_vat_agorot,
      unit_price_fx_micros, line_discount_fx_minor, line_total_fx_minor,
      vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
    )
    VALUES (
      c.tenant_id, v_doc_id, r.line_no, '2',
      r.item_id, r.description, r.extended_notes,
      r.trans_uom_desc, r.uom_factor_micros,
      r.quantity_scaled4, v_unit_ils,
      v_disc_ils, v_net_ils,
      CASE WHEN btrim(v_q.currency_code) = 'ILS' THEN NULL ELSE r.unit_price_ex_vat_tx_micros END,
      CASE WHEN btrim(v_q.currency_code) = 'ILS' THEN 0 ELSE r.line_discount_tx_minor END,
      CASE WHEN btrim(v_q.currency_code) = 'ILS' THEN NULL ELSE r.line_total_ex_vat_tx_minor END,
      v_vat_rule_id, v_bps, v_vat_ils
    );
  END LOOP;

  IF v_doc_disc > 0 THEN
    UPDATE ledger.documents
       SET amount_before_discount_agorot = v_before_ils,
           doc_discount_agorot           = v_doc_disc,
           amount_after_discount_agorot  = v_before_ils - v_doc_disc,
           vat_amount_agorot             = 0,
           total_inc_vat_agorot          = v_before_ils - v_doc_disc
     WHERE tenant_id = c.tenant_id AND id = v_doc_id;
  END IF;

  PERFORM ledger._gw_recalc_draft_doc(c.tenant_id, v_doc_id);

  UPDATE crm.crm_quotes
     SET status = 'CONVERTED',
         converted_document_id = v_doc_id
   WHERE tenant_id = c.tenant_id AND id = v_q.id;

  SELECT * INTO v_doc_row
    FROM ledger.documents d
   WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id;

  RETURN jsonb_build_object(
    'quote_id',                      v_q.id::text,
    'quote_no',                      v_q.quote_no,
    'quote_status',                  'CONVERTED',
    'document_id',                   v_doc_row.id::text,
    'doc_type',                      btrim(v_doc_row.doc_type),
    'document_status',               v_doc_row.status,
    'actor_user_id',                 c.actor_user_id::text,
    'doc_date',                      v_doc_row.doc_date,
    'amount_before_discount_agorot', v_doc_row.amount_before_discount_agorot,
    'doc_discount_agorot',           v_doc_row.doc_discount_agorot,
    'amount_after_discount_agorot',  v_doc_row.amount_after_discount_agorot,
    'vat_amount_agorot',             v_doc_row.vat_amount_agorot,
    'total_inc_vat_agorot',          v_doc_row.total_inc_vat_agorot,
    'line_count',                    v_line_count
  );
END;
$function$;

ALTER FUNCTION crm.gw_quote_convert_to_order(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_quote_convert_to_order(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_quote_convert_to_order(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
