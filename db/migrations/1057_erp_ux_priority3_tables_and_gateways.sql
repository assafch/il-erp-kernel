-- ============================================================================
-- 1057 — Priority 3 operational tables & REST gateways for erp-ux:
--   1. ledger.sales_agents                          (GET/POST /v1/master/agents)
--   2. ledger.shipping_ports, import_containers     (GET/POST /v1/import/ports, /v1/import/containers)
--   3. ledger.purchase_requisitions (+ lines),
--      ledger.supplier_quotes (+ lines)             (GET/POST /v1/purchasing/requisitions, /v1/purchasing/supplier-quotes)
--   4. crm.leads, crm.opportunities                 (GET/POST /v1/crm/leads, /v1/crm/opportunities)
--
-- Security invariants:
--   - ENABLE + FORCE ROW LEVEL SECURITY + scalar sub-select (SELECT ledger.current_tenant_id())
--   - trg_00_*_zero_pan (ledger.tg_zero_pan_guard) on every new table
--   - Every gw_* function: SECURITY DEFINER, owned by il_erp_guard, REVOKE ALL FROM PUBLIC,
--     pinned search_path, c := ledger.l5_ctx() BEFORE payload validation, l6_guard enforced,
--     Israeli date (now() AT TIME ZONE 'Asia/Jerusalem')::date (zero CURRENT_DATE).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ============================================================================
-- 1. Sales Agents (AGENTS)
-- ============================================================================
CREATE TABLE IF NOT EXISTS ledger.sales_agents (
  id             uuid PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      uuid NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  agent_code     varchar(20) NOT NULL,
  name           varchar(80) NOT NULL,
  phone          varchar(25),
  email          varchar(120),
  commission_bps integer NOT NULL DEFAULT 0 CHECK (commission_bps >= 0 AND commission_bps <= 10000),
  is_active      boolean NOT NULL DEFAULT true,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, agent_code)
);

ALTER TABLE ledger.sales_agents OWNER TO il_erp_owner;
ALTER TABLE ledger.sales_agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.sales_agents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant_iso ON ledger.sales_agents;
CREATE POLICY p_tenant_iso ON ledger.sales_agents
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()));
DROP TRIGGER IF EXISTS trg_00_sales_agents_zero_pan ON ledger.sales_agents;
CREATE TRIGGER trg_00_sales_agents_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.sales_agents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
REVOKE ALL ON ledger.sales_agents FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ledger.sales_agents TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.gw_sales_agents_list(p_filter jsonb DEFAULT '{}'::jsonb)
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
        'id',             a.id::text,
        'agent_code',     a.agent_code,
        'name',           a.name,
        'phone',          a.phone,
        'email',          a.email,
        'commission_bps', a.commission_bps,
        'is_active',      a.is_active,
        'created_at',     a.created_at::text,
        'updated_at',     a.updated_at::text
      ) AS row_obj
        FROM ledger.sales_agents a
       WHERE a.tenant_id = c.tenant_id
         AND (v_is_active IS NULL OR a.is_active = v_is_active)
         AND (
           v_search IS NULL
           OR a.agent_code ILIKE '%' || v_search || '%'
           OR a.name ILIKE '%' || v_search || '%'
           OR COALESCE(a.email, '') ILIKE '%' || v_search || '%'
         )
       ORDER BY a.agent_code ASC, a.id ASC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object('items', v_rows, 'count', jsonb_array_length(v_rows), 'next_cursor', NULL);
END;
$function$;

ALTER FUNCTION ledger.gw_sales_agents_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_sales_agents_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_sales_agents_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_sales_agent_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_p        jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_id       uuid := NULLIF(btrim(v_p ->> 'id'), '')::uuid;
  v_code     text := NULLIF(btrim(v_p ->> 'agent_code'), '');
  v_name     text := NULLIF(btrim(v_p ->> 'name'), '');
  v_row      ledger.sales_agents%ROWTYPE;
  v_existing ledger.sales_agents%ROWTYPE;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.draft_invoice');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing FROM ledger.sales_agents WHERE tenant_id = c.tenant_id AND id = v_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: sales_agent % not found', v_id USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_code IS NOT NULL THEN
    SELECT * INTO v_existing FROM ledger.sales_agents WHERE tenant_id = c.tenant_id AND agent_code = v_code FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE ledger.sales_agents
       SET agent_code     = COALESCE(v_code, agent_code),
           name           = COALESCE(v_name, name),
           phone          = CASE WHEN v_p ? 'phone' THEN NULLIF(btrim(v_p ->> 'phone'), '') ELSE phone END,
           email          = CASE WHEN v_p ? 'email' THEN NULLIF(btrim(v_p ->> 'email'), '') ELSE email END,
           commission_bps = COALESCE((v_p ->> 'commission_bps')::integer, commission_bps),
           is_active      = COALESCE((v_p ->> 'is_active')::boolean, is_active),
           updated_at     = now()
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;
  ELSE
    IF v_code IS NULL OR v_name IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: agent_code and name are required' USING ERRCODE = 'L5400';
    END IF;
    INSERT INTO ledger.sales_agents (tenant_id, agent_code, name, phone, email, commission_bps, is_active)
    VALUES (
      c.tenant_id, v_code, v_name,
      NULLIF(btrim(v_p ->> 'phone'), ''),
      NULLIF(btrim(v_p ->> 'email'), ''),
      COALESCE((v_p ->> 'commission_bps')::integer, 0),
      COALESCE((v_p ->> 'is_active')::boolean, true)
    )
    RETURNING * INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'id',             v_row.id::text,
    'agent_code',     v_row.agent_code,
    'name',           v_row.name,
    'phone',          v_row.phone,
    'email',          v_row.email,
    'commission_bps', v_row.commission_bps,
    'is_active',      v_row.is_active
  );
END;
$function$;

ALTER FUNCTION ledger.gw_sales_agent_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_sales_agent_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_sales_agent_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ============================================================================
-- 2. Shipping Ports & Import Containers (PORTS, CONTAINERS)
-- ============================================================================
CREATE TABLE IF NOT EXISTS ledger.shipping_ports (
  id           uuid PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id    uuid NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  port_code    varchar(20) NOT NULL,
  port_name    varchar(80) NOT NULL,
  country_code char(2) NOT NULL DEFAULT 'IL',
  port_kind    text NOT NULL DEFAULT 'SEA' CHECK (port_kind IN ('SEA', 'AIR', 'LAND')),
  is_active    boolean NOT NULL DEFAULT true,
  created_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, port_code)
);

ALTER TABLE ledger.shipping_ports OWNER TO il_erp_owner;
ALTER TABLE ledger.shipping_ports ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.shipping_ports FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant_iso ON ledger.shipping_ports;
CREATE POLICY p_tenant_iso ON ledger.shipping_ports
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()));
DROP TRIGGER IF EXISTS trg_00_shipping_ports_zero_pan ON ledger.shipping_ports;
CREATE TRIGGER trg_00_shipping_ports_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.shipping_ports
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
REVOKE ALL ON ledger.shipping_ports FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ledger.shipping_ports TO il_erp_guard;

CREATE TABLE IF NOT EXISTS ledger.import_containers (
  id                     uuid PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              uuid NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  import_case_id         uuid NOT NULL,
  container_no           varchar(30) NOT NULL,
  container_size         varchar(20),
  seal_no                varchar(30),
  gross_weight_kg_scaled3 bigint CHECK (gross_weight_kg_scaled3 IS NULL OR gross_weight_kg_scaled3 >= 0),
  status                 text NOT NULL DEFAULT 'IN_TRANSIT' CHECK (status IN ('BOOKED', 'IN_TRANSIT', 'AT_PORT', 'RELEASED', 'RETURNED')),
  notes                  varchar(200),
  created_at             timestamptz NOT NULL DEFAULT now(),
  updated_at             timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, import_case_id, container_no),
  FOREIGN KEY (tenant_id, import_case_id) REFERENCES ledger.import_cases(tenant_id, id) ON DELETE RESTRICT
);

ALTER TABLE ledger.import_containers OWNER TO il_erp_owner;
ALTER TABLE ledger.import_containers ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.import_containers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant_iso ON ledger.import_containers;
CREATE POLICY p_tenant_iso ON ledger.import_containers
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()));
DROP TRIGGER IF EXISTS trg_00_import_containers_zero_pan ON ledger.import_containers;
CREATE TRIGGER trg_00_import_containers_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.import_containers
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();

INSERT INTO ledger._r4_pack_tables (table_name, pack_code, tier2_writable)
VALUES ('import_containers', 'PACK_IMPORT_LANDED_COST', true)
ON CONFLICT (table_name) DO NOTHING;
REVOKE ALL ON ledger.import_containers FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ledger.import_containers TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.gw_import_ports_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_f      jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_search text := NULLIF(btrim(v_f ->> 'search'), '');
  v_kind   text := NULLIF(upper(btrim(v_f ->> 'port_kind')), '');
  v_limit  int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_rows   jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',           p.id::text,
        'port_code',    p.port_code,
        'port_name',    p.port_name,
        'country_code', btrim(p.country_code),
        'port_kind',    p.port_kind,
        'is_active',    p.is_active,
        'created_at',   p.created_at::text
      ) AS row_obj
        FROM ledger.shipping_ports p
       WHERE p.tenant_id = c.tenant_id
         AND (v_kind IS NULL OR p.port_kind = v_kind)
         AND (
           v_search IS NULL
           OR p.port_code ILIKE '%' || v_search || '%'
           OR p.port_name ILIKE '%' || v_search || '%'
         )
       ORDER BY p.port_code ASC, p.id ASC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object('items', v_rows, 'count', jsonb_array_length(v_rows), 'next_cursor', NULL);
END;
$function$;

ALTER FUNCTION ledger.gw_import_ports_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_ports_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_ports_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_import_port_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_p        jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_id       uuid := NULLIF(btrim(v_p ->> 'id'), '')::uuid;
  v_code     text := NULLIF(upper(btrim(v_p ->> 'port_code')), '');
  v_name     text := NULLIF(btrim(v_p ->> 'port_name'), '');
  v_row      ledger.shipping_ports%ROWTYPE;
  v_existing ledger.shipping_ports%ROWTYPE;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.draft_invoice');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing FROM ledger.shipping_ports WHERE tenant_id = c.tenant_id AND id = v_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: shipping_port % not found', v_id USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_code IS NOT NULL THEN
    SELECT * INTO v_existing FROM ledger.shipping_ports WHERE tenant_id = c.tenant_id AND port_code = v_code FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE ledger.shipping_ports
       SET port_code    = COALESCE(v_code, port_code),
           port_name    = COALESCE(v_name, port_name),
           country_code = COALESCE(NULLIF(upper(btrim(v_p ->> 'country_code')), '')::char(2), country_code),
           port_kind    = COALESCE(NULLIF(upper(btrim(v_p ->> 'port_kind')), ''), port_kind),
           is_active    = COALESCE((v_p ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;
  ELSE
    IF v_code IS NULL OR v_name IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: port_code and port_name are required' USING ERRCODE = 'L5400';
    END IF;
    INSERT INTO ledger.shipping_ports (tenant_id, port_code, port_name, country_code, port_kind, is_active)
    VALUES (
      c.tenant_id, v_code, v_name,
      COALESCE(NULLIF(upper(btrim(v_p ->> 'country_code')), '')::char(2), 'IL'::char(2)),
      COALESCE(NULLIF(upper(btrim(v_p ->> 'port_kind')), ''), 'SEA'),
      COALESCE((v_p ->> 'is_active')::boolean, true)
    )
    RETURNING * INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'id',           v_row.id::text,
    'port_code',    v_row.port_code,
    'port_name',    v_row.port_name,
    'country_code', btrim(v_row.country_code),
    'port_kind',    v_row.port_kind,
    'is_active',    v_row.is_active
  );
END;
$function$;

ALTER FUNCTION ledger.gw_import_port_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_port_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_port_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.gw_import_containers_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c         ledger.request_context;
  v_f       jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_case_id uuid := NULLIF(btrim(v_f ->> 'import_case_id'), '')::uuid;
  v_status  text := NULLIF(upper(btrim(v_f ->> 'status')), '');
  v_search  text := NULLIF(btrim(v_f ->> 'search'), '');
  v_limit   int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_rows    jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                      ct.id::text,
        'import_case_id',          ct.import_case_id::text,
        'import_no',               ic.import_no,
        'container_no',            ct.container_no,
        'container_size',          ct.container_size,
        'seal_no',                 ct.seal_no,
        'gross_weight_kg_scaled3', ct.gross_weight_kg_scaled3,
        'status',                  ct.status,
        'notes',                   ct.notes,
        'created_at',              ct.created_at::text,
        'updated_at',              ct.updated_at::text
      ) AS row_obj
        FROM ledger.import_containers ct
        JOIN ledger.import_cases ic
          ON ic.tenant_id = ct.tenant_id AND ic.id = ct.import_case_id
       WHERE ct.tenant_id = c.tenant_id
         AND (v_case_id IS NULL OR ct.import_case_id = v_case_id)
         AND (v_status IS NULL OR ct.status = v_status)
         AND (
           v_search IS NULL
           OR ct.container_no ILIKE '%' || v_search || '%'
           OR ic.import_no ILIKE '%' || v_search || '%'
           OR COALESCE(ct.seal_no, '') ILIKE '%' || v_search || '%'
         )
       ORDER BY ct.created_at DESC, ct.container_no ASC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object('items', v_rows, 'count', jsonb_array_length(v_rows), 'next_cursor', NULL);
END;
$function$;

ALTER FUNCTION ledger.gw_import_containers_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_containers_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_containers_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_import_container_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_p        jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_id       uuid := NULLIF(btrim(v_p ->> 'id'), '')::uuid;
  v_case_id  uuid := NULLIF(btrim(v_p ->> 'import_case_id'), '')::uuid;
  v_cno      text := NULLIF(upper(btrim(v_p ->> 'container_no')), '');
  v_row      ledger.import_containers%ROWTYPE;
  v_existing ledger.import_containers%ROWTYPE;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.draft_invoice');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing FROM ledger.import_containers WHERE tenant_id = c.tenant_id AND id = v_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: import_container % not found', v_id USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_case_id IS NOT NULL AND v_cno IS NOT NULL THEN
    SELECT * INTO v_existing FROM ledger.import_containers
     WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id AND container_no = v_cno FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE ledger.import_containers
       SET container_no            = COALESCE(v_cno, container_no),
           container_size          = CASE WHEN v_p ? 'container_size' THEN NULLIF(btrim(v_p ->> 'container_size'), '') ELSE container_size END,
           seal_no                 = CASE WHEN v_p ? 'seal_no' THEN NULLIF(btrim(v_p ->> 'seal_no'), '') ELSE seal_no END,
           gross_weight_kg_scaled3 = CASE WHEN v_p ? 'gross_weight_kg_scaled3' THEN (v_p ->> 'gross_weight_kg_scaled3')::bigint ELSE gross_weight_kg_scaled3 END,
           status                  = COALESCE(NULLIF(upper(btrim(v_p ->> 'status')), ''), status),
           notes                   = CASE WHEN v_p ? 'notes' THEN NULLIF(btrim(v_p ->> 'notes'), '') ELSE notes END,
           updated_at              = now()
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;
  ELSE
    IF v_case_id IS NULL OR v_cno IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: import_case_id and container_no are required' USING ERRCODE = 'L5400';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ledger.import_cases WHERE tenant_id = c.tenant_id AND id = v_case_id) THEN
      RAISE EXCEPTION 'NOT_FOUND: import_case % not found', v_case_id USING ERRCODE = 'L5404';
    END IF;
    INSERT INTO ledger.import_containers (
      tenant_id, import_case_id, container_no, container_size, seal_no, gross_weight_kg_scaled3, status, notes
    ) VALUES (
      c.tenant_id, v_case_id, v_cno,
      NULLIF(btrim(v_p ->> 'container_size'), ''),
      NULLIF(btrim(v_p ->> 'seal_no'), ''),
      (v_p ->> 'gross_weight_kg_scaled3')::bigint,
      COALESCE(NULLIF(upper(btrim(v_p ->> 'status')), ''), 'IN_TRANSIT'),
      NULLIF(btrim(v_p ->> 'notes'), '')
    )
    RETURNING * INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'id',                      v_row.id::text,
    'import_case_id',          v_row.import_case_id::text,
    'container_no',            v_row.container_no,
    'container_size',          v_row.container_size,
    'seal_no',                 v_row.seal_no,
    'gross_weight_kg_scaled3', v_row.gross_weight_kg_scaled3,
    'status',                  v_row.status,
    'notes',                   v_row.notes
  );
END;
$function$;

ALTER FUNCTION ledger.gw_import_container_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_container_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_container_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ============================================================================
-- 3. Pre-Purchasing: Purchase Requisitions (PURDEMANDS) & Supplier Quotes (PPROF)
-- ============================================================================
CREATE TABLE IF NOT EXISTS ledger.purchase_requisitions (
  id              uuid PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id       uuid NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  req_no          varchar(30) NOT NULL,
  req_date        date NOT NULL,
  needed_by_date  date,
  requested_by    uuid,
  department_code varchar(20),
  status          text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'SUBMITTED', 'APPROVED', 'ORDERED', 'CANCELLED')),
  notes           varchar(500),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, req_no)
);

ALTER TABLE ledger.purchase_requisitions OWNER TO il_erp_owner;
ALTER TABLE ledger.purchase_requisitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.purchase_requisitions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant_iso ON ledger.purchase_requisitions;
CREATE POLICY p_tenant_iso ON ledger.purchase_requisitions
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()));
DROP TRIGGER IF EXISTS trg_00_purchase_requisitions_zero_pan ON ledger.purchase_requisitions;
CREATE TRIGGER trg_00_purchase_requisitions_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.purchase_requisitions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
REVOKE ALL ON ledger.purchase_requisitions FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ledger.purchase_requisitions TO il_erp_guard;

CREATE TABLE IF NOT EXISTS ledger.purchase_requisition_lines (
  id                          uuid PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   uuid NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  requisition_id              uuid NOT NULL,
  line_no                     integer NOT NULL CHECK (line_no >= 1),
  item_id                     uuid,
  description                 varchar(120) NOT NULL,
  qty_scaled4                 bigint NOT NULL CHECK (qty_scaled4 > 0),
  estimated_unit_price_micros bigint CHECK (estimated_unit_price_micros IS NULL OR estimated_unit_price_micros >= 0),
  currency_code               char(3) NOT NULL DEFAULT 'ILS',
  preferred_supplier_id       uuid,
  UNIQUE (tenant_id, requisition_id, line_no),
  FOREIGN KEY (tenant_id, requisition_id) REFERENCES ledger.purchase_requisitions(tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE ledger.purchase_requisition_lines OWNER TO il_erp_owner;
ALTER TABLE ledger.purchase_requisition_lines ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.purchase_requisition_lines FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant_iso ON ledger.purchase_requisition_lines;
CREATE POLICY p_tenant_iso ON ledger.purchase_requisition_lines
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()));
DROP TRIGGER IF EXISTS trg_00_purchase_requisition_lines_zero_pan ON ledger.purchase_requisition_lines;
CREATE TRIGGER trg_00_purchase_requisition_lines_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.purchase_requisition_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
REVOKE ALL ON ledger.purchase_requisition_lines FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.purchase_requisition_lines TO il_erp_guard;

CREATE TABLE IF NOT EXISTS ledger.supplier_quotes (
  id             uuid PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      uuid NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  quote_no       varchar(30) NOT NULL,
  supplier_id    uuid NOT NULL,
  requisition_id uuid,
  quote_date     date NOT NULL,
  valid_until    date,
  currency_code  char(3) NOT NULL DEFAULT 'ILS',
  status         text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'RECEIVED', 'SELECTED', 'REJECTED', 'EXPIRED')),
  notes          varchar(500),
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, quote_no),
  FOREIGN KEY (tenant_id, supplier_id) REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, requisition_id) REFERENCES ledger.purchase_requisitions(tenant_id, id) ON DELETE SET NULL
);

ALTER TABLE ledger.supplier_quotes OWNER TO il_erp_owner;
ALTER TABLE ledger.supplier_quotes ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.supplier_quotes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant_iso ON ledger.supplier_quotes;
CREATE POLICY p_tenant_iso ON ledger.supplier_quotes
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()));
DROP TRIGGER IF EXISTS trg_00_supplier_quotes_zero_pan ON ledger.supplier_quotes;
CREATE TRIGGER trg_00_supplier_quotes_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.supplier_quotes
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
REVOKE ALL ON ledger.supplier_quotes FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ledger.supplier_quotes TO il_erp_guard;

CREATE TABLE IF NOT EXISTS ledger.supplier_quote_lines (
  id                uuid PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         uuid NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  quote_id          uuid NOT NULL,
  line_no           integer NOT NULL CHECK (line_no >= 1),
  item_id           uuid,
  description       varchar(120) NOT NULL,
  qty_scaled4       bigint NOT NULL CHECK (qty_scaled4 > 0),
  unit_price_micros bigint NOT NULL CHECK (unit_price_micros >= 0),
  discount_bps      integer NOT NULL DEFAULT 0 CHECK (discount_bps >= 0 AND discount_bps <= 10000),
  lead_time_days    integer CHECK (lead_time_days IS NULL OR lead_time_days >= 0),
  UNIQUE (tenant_id, quote_id, line_no),
  FOREIGN KEY (tenant_id, quote_id) REFERENCES ledger.supplier_quotes(tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE ledger.supplier_quote_lines OWNER TO il_erp_owner;
ALTER TABLE ledger.supplier_quote_lines ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.supplier_quote_lines FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant_iso ON ledger.supplier_quote_lines;
CREATE POLICY p_tenant_iso ON ledger.supplier_quote_lines
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()));
DROP TRIGGER IF EXISTS trg_00_supplier_quote_lines_zero_pan ON ledger.supplier_quote_lines;
CREATE TRIGGER trg_00_supplier_quote_lines_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.supplier_quote_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
REVOKE ALL ON ledger.supplier_quote_lines FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.supplier_quote_lines TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.gw_purchase_requisitions_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_f      jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_status text := NULLIF(upper(btrim(v_f ->> 'status')), '');
  v_search text := NULLIF(btrim(v_f ->> 'search'), '');
  v_limit  int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_rows   jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',              r.id::text,
        'req_no',          r.req_no,
        'req_date',        r.req_date::text,
        'needed_by_date',  r.needed_by_date::text,
        'requested_by',    r.requested_by::text,
        'department_code', r.department_code,
        'status',          r.status,
        'notes',           r.notes,
        'created_at',      r.created_at::text,
        'lines',           COALESCE((
          SELECT jsonb_agg(jsonb_build_object(
            'id',                          l.id::text,
            'line_no',                     l.line_no,
            'item_id',                     l.item_id::text,
            'description',                 l.description,
            'qty_scaled4',                 l.qty_scaled4,
            'estimated_unit_price_micros', l.estimated_unit_price_micros,
            'currency_code',               btrim(l.currency_code),
            'preferred_supplier_id',       l.preferred_supplier_id::text
          ) ORDER BY l.line_no ASC)
            FROM ledger.purchase_requisition_lines l
           WHERE l.tenant_id = r.tenant_id AND l.requisition_id = r.id
        ), '[]'::jsonb)
      ) AS row_obj
        FROM ledger.purchase_requisitions r
       WHERE r.tenant_id = c.tenant_id
         AND (v_status IS NULL OR r.status = v_status)
         AND (v_search IS NULL OR r.req_no ILIKE '%' || v_search || '%' OR COALESCE(r.notes, '') ILIKE '%' || v_search || '%')
       ORDER BY r.req_date DESC, r.created_at DESC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object('items', v_rows, 'count', jsonb_array_length(v_rows), 'next_cursor', NULL);
END;
$function$;

ALTER FUNCTION ledger.gw_purchase_requisitions_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_purchase_requisitions_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_purchase_requisitions_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_purchase_requisition_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_p        jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_id       uuid := NULLIF(btrim(v_p ->> 'id'), '')::uuid;
  v_no       text := NULLIF(btrim(v_p ->> 'req_no'), '');
  v_today    date := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
  v_row      ledger.purchase_requisitions%ROWTYPE;
  v_existing ledger.purchase_requisitions%ROWTYPE;
  v_line     jsonb;
  v_idx      int := 0;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.draft_invoice');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing FROM ledger.purchase_requisitions WHERE tenant_id = c.tenant_id AND id = v_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: purchase_requisition % not found', v_id USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_no IS NOT NULL THEN
    SELECT * INTO v_existing FROM ledger.purchase_requisitions WHERE tenant_id = c.tenant_id AND req_no = v_no FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE ledger.purchase_requisitions
       SET req_date        = COALESCE(NULLIF(btrim(v_p ->> 'req_date'), '')::date, req_date),
           needed_by_date  = CASE WHEN v_p ? 'needed_by_date' THEN NULLIF(btrim(v_p ->> 'needed_by_date'), '')::date ELSE needed_by_date END,
           department_code = CASE WHEN v_p ? 'department_code' THEN NULLIF(btrim(v_p ->> 'department_code'), '') ELSE department_code END,
           status          = COALESCE(NULLIF(upper(btrim(v_p ->> 'status')), ''), status),
           notes           = CASE WHEN v_p ? 'notes' THEN NULLIF(btrim(v_p ->> 'notes'), '') ELSE notes END,
           updated_at      = now()
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;
  ELSE
    IF v_no IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: req_no is required' USING ERRCODE = 'L5400';
    END IF;
    INSERT INTO ledger.purchase_requisitions (
      tenant_id, req_no, req_date, needed_by_date, requested_by, department_code, status, notes
    ) VALUES (
      c.tenant_id, v_no,
      COALESCE(NULLIF(btrim(v_p ->> 'req_date'), '')::date, v_today),
      NULLIF(btrim(v_p ->> 'needed_by_date'), '')::date,
      c.actor_user_id,
      NULLIF(btrim(v_p ->> 'department_code'), ''),
      COALESCE(NULLIF(upper(btrim(v_p ->> 'status')), ''), 'DRAFT'),
      NULLIF(btrim(v_p ->> 'notes'), '')
    )
    RETURNING * INTO v_row;
  END IF;

  IF jsonb_typeof(v_p -> 'lines') = 'array' THEN
    DELETE FROM ledger.purchase_requisition_lines WHERE tenant_id = c.tenant_id AND requisition_id = v_row.id;
    FOR v_line IN SELECT * FROM jsonb_array_elements(v_p -> 'lines') LOOP
      v_idx := v_idx + 1;
      INSERT INTO ledger.purchase_requisition_lines (
        tenant_id, requisition_id, line_no, item_id, description, qty_scaled4,
        estimated_unit_price_micros, currency_code, preferred_supplier_id
      ) VALUES (
        c.tenant_id, v_row.id,
        COALESCE((v_line ->> 'line_no')::int, v_idx),
        NULLIF(btrim(v_line ->> 'item_id'), '')::uuid,
        COALESCE(NULLIF(btrim(v_line ->> 'description'), ''), 'פריט'),
        (v_line ->> 'qty_scaled4')::bigint,
        (v_line ->> 'estimated_unit_price_micros')::bigint,
        COALESCE(NULLIF(upper(btrim(v_line ->> 'currency_code')), '')::char(3), 'ILS'::char(3)),
        NULLIF(btrim(v_line ->> 'preferred_supplier_id'), '')::uuid
      );
    END LOOP;
  END IF;

  RETURN jsonb_build_object(
    'id',       v_row.id::text,
    'req_no',   v_row.req_no,
    'req_date', v_row.req_date::text,
    'status',   v_row.status
  );
END;
$function$;

ALTER FUNCTION ledger.gw_purchase_requisition_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_purchase_requisition_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_purchase_requisition_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.gw_supplier_quotes_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_f           jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_supplier_id uuid := NULLIF(btrim(v_f ->> 'supplier_id'), '')::uuid;
  v_status      text := NULLIF(upper(btrim(v_f ->> 'status')), '');
  v_search      text := NULLIF(btrim(v_f ->> 'search'), '');
  v_limit       int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_rows        jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',             q.id::text,
        'quote_no',       q.quote_no,
        'supplier_id',    q.supplier_id::text,
        'supplier_name',  s.legal_name,
        'requisition_id', q.requisition_id::text,
        'quote_date',     q.quote_date::text,
        'valid_until',    q.valid_until::text,
        'currency_code',  btrim(q.currency_code),
        'status',         q.status,
        'notes',          q.notes,
        'created_at',     q.created_at::text,
        'lines',          COALESCE((
          SELECT jsonb_agg(jsonb_build_object(
            'id',                l.id::text,
            'line_no',           l.line_no,
            'item_id',           l.item_id::text,
            'description',       l.description,
            'qty_scaled4',       l.qty_scaled4,
            'unit_price_micros', l.unit_price_micros,
            'discount_bps',      l.discount_bps,
            'lead_time_days',    l.lead_time_days
          ) ORDER BY l.line_no ASC)
            FROM ledger.supplier_quote_lines l
           WHERE l.tenant_id = q.tenant_id AND l.quote_id = q.id
        ), '[]'::jsonb)
      ) AS row_obj
        FROM ledger.supplier_quotes q
        JOIN ledger.suppliers s
          ON s.tenant_id = q.tenant_id AND s.id = q.supplier_id
       WHERE q.tenant_id = c.tenant_id
         AND (v_supplier_id IS NULL OR q.supplier_id = v_supplier_id)
         AND (v_status IS NULL OR q.status = v_status)
         AND (v_search IS NULL OR q.quote_no ILIKE '%' || v_search || '%' OR s.legal_name ILIKE '%' || v_search || '%')
       ORDER BY q.quote_date DESC, q.created_at DESC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object('items', v_rows, 'count', jsonb_array_length(v_rows), 'next_cursor', NULL);
END;
$function$;

ALTER FUNCTION ledger.gw_supplier_quotes_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_supplier_quotes_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_supplier_quotes_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_supplier_quote_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_p           jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_id          uuid := NULLIF(btrim(v_p ->> 'id'), '')::uuid;
  v_no          text := NULLIF(btrim(v_p ->> 'quote_no'), '');
  v_supplier_id uuid := NULLIF(btrim(v_p ->> 'supplier_id'), '')::uuid;
  v_today       date := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
  v_row         ledger.supplier_quotes%ROWTYPE;
  v_existing    ledger.supplier_quotes%ROWTYPE;
  v_line        jsonb;
  v_idx         int := 0;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.draft_invoice');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing FROM ledger.supplier_quotes WHERE tenant_id = c.tenant_id AND id = v_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: supplier_quote % not found', v_id USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_no IS NOT NULL THEN
    SELECT * INTO v_existing FROM ledger.supplier_quotes WHERE tenant_id = c.tenant_id AND quote_no = v_no FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE ledger.supplier_quotes
       SET quote_date    = COALESCE(NULLIF(btrim(v_p ->> 'quote_date'), '')::date, quote_date),
           valid_until   = CASE WHEN v_p ? 'valid_until' THEN NULLIF(btrim(v_p ->> 'valid_until'), '')::date ELSE valid_until END,
           currency_code = COALESCE(NULLIF(upper(btrim(v_p ->> 'currency_code')), '')::char(3), currency_code),
           status        = COALESCE(NULLIF(upper(btrim(v_p ->> 'status')), ''), status),
           notes         = CASE WHEN v_p ? 'notes' THEN NULLIF(btrim(v_p ->> 'notes'), '') ELSE notes END,
           updated_at    = now()
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;
  ELSE
    IF v_no IS NULL OR v_supplier_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: quote_no and supplier_id are required' USING ERRCODE = 'L5400';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ledger.suppliers WHERE tenant_id = c.tenant_id AND id = v_supplier_id) THEN
      RAISE EXCEPTION 'NOT_FOUND: supplier % not found', v_supplier_id USING ERRCODE = 'L5404';
    END IF;
    INSERT INTO ledger.supplier_quotes (
      tenant_id, quote_no, supplier_id, requisition_id, quote_date, valid_until, currency_code, status, notes
    ) VALUES (
      c.tenant_id, v_no, v_supplier_id,
      NULLIF(btrim(v_p ->> 'requisition_id'), '')::uuid,
      COALESCE(NULLIF(btrim(v_p ->> 'quote_date'), '')::date, v_today),
      NULLIF(btrim(v_p ->> 'valid_until'), '')::date,
      COALESCE(NULLIF(upper(btrim(v_p ->> 'currency_code')), '')::char(3), 'ILS'::char(3)),
      COALESCE(NULLIF(upper(btrim(v_p ->> 'status')), ''), 'DRAFT'),
      NULLIF(btrim(v_p ->> 'notes'), '')
    )
    RETURNING * INTO v_row;
  END IF;

  IF jsonb_typeof(v_p -> 'lines') = 'array' THEN
    DELETE FROM ledger.supplier_quote_lines WHERE tenant_id = c.tenant_id AND quote_id = v_row.id;
    FOR v_line IN SELECT * FROM jsonb_array_elements(v_p -> 'lines') LOOP
      v_idx := v_idx + 1;
      INSERT INTO ledger.supplier_quote_lines (
        tenant_id, quote_id, line_no, item_id, description, qty_scaled4, unit_price_micros, discount_bps, lead_time_days
      ) VALUES (
        c.tenant_id, v_row.id,
        COALESCE((v_line ->> 'line_no')::int, v_idx),
        NULLIF(btrim(v_line ->> 'item_id'), '')::uuid,
        COALESCE(NULLIF(btrim(v_line ->> 'description'), ''), 'פריט'),
        (v_line ->> 'qty_scaled4')::bigint,
        (v_line ->> 'unit_price_micros')::bigint,
        COALESCE((v_line ->> 'discount_bps')::integer, 0),
        (v_line ->> 'lead_time_days')::integer
      );
    END LOOP;
  END IF;

  RETURN jsonb_build_object(
    'id',          v_row.id::text,
    'quote_no',    v_row.quote_no,
    'supplier_id', v_row.supplier_id::text,
    'status',      v_row.status
  );
END;
$function$;

ALTER FUNCTION ledger.gw_supplier_quote_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_supplier_quote_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_supplier_quote_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ============================================================================
-- 4. CRM Sales: Leads (LEADS) & Opportunities (CUSTCAMPAIGNSA)
-- ============================================================================
CREATE TABLE IF NOT EXISTS crm.leads (
  id                    uuid PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id             uuid NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  lead_no               varchar(30) NOT NULL,
  company_name          varchar(100) NOT NULL,
  contact_name          varchar(80),
  phone                 varchar(25),
  email                 varchar(120),
  source                varchar(40),
  status                text NOT NULL DEFAULT 'NEW' CHECK (status IN ('NEW', 'CONTACTED', 'QUALIFIED', 'CONVERTED', 'DISQUALIFIED')),
  owner_user_id         uuid,
  territory_id          uuid,
  estimated_value_agorot bigint CHECK (estimated_value_agorot IS NULL OR estimated_value_agorot >= 0),
  notes                 varchar(500),
  converted_customer_id uuid,
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, lead_no)
);

ALTER TABLE crm.leads OWNER TO il_erp_owner;
ALTER TABLE crm.leads ENABLE ROW LEVEL SECURITY;
ALTER TABLE crm.leads FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant_iso ON crm.leads;
CREATE POLICY p_tenant_iso ON crm.leads
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()));
DROP TRIGGER IF EXISTS trg_00_crm_leads_zero_pan ON crm.leads;
CREATE TRIGGER trg_00_crm_leads_zero_pan
  BEFORE INSERT OR UPDATE ON crm.leads
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
REVOKE ALL ON crm.leads FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON crm.leads TO il_erp_guard;

CREATE TABLE IF NOT EXISTS crm.opportunities (
  id                    uuid PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id             uuid NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  opp_no                varchar(30) NOT NULL,
  title                 varchar(120) NOT NULL,
  customer_id           uuid,
  lead_id               uuid,
  quote_document_id     uuid,
  stage                 text NOT NULL DEFAULT 'DISCOVERY' CHECK (stage IN ('DISCOVERY', 'QUALIFICATION', 'PROPOSAL', 'NEGOTIATION', 'WON', 'LOST')),
  probability_pct       smallint NOT NULL DEFAULT 10 CHECK (probability_pct >= 0 AND probability_pct <= 100),
  expected_value_agorot bigint NOT NULL DEFAULT 0 CHECK (expected_value_agorot >= 0),
  currency_code         char(3) NOT NULL DEFAULT 'ILS',
  expected_close_date   date,
  owner_user_id         uuid,
  notes                 varchar(500),
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, opp_no),
  FOREIGN KEY (tenant_id, lead_id) REFERENCES crm.leads(tenant_id, id) ON DELETE SET NULL
);

ALTER TABLE crm.opportunities OWNER TO il_erp_owner;
ALTER TABLE crm.opportunities ENABLE ROW LEVEL SECURITY;
ALTER TABLE crm.opportunities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS p_tenant_iso ON crm.opportunities;
CREATE POLICY p_tenant_iso ON crm.opportunities
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()));
DROP TRIGGER IF EXISTS trg_00_crm_opportunities_zero_pan ON crm.opportunities;
CREATE TRIGGER trg_00_crm_opportunities_zero_pan
  BEFORE INSERT OR UPDATE ON crm.opportunities
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
REVOKE ALL ON crm.opportunities FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON crm.opportunities TO il_erp_guard;

CREATE OR REPLACE FUNCTION crm.gw_crm_leads_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'crm', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_f      jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_status text := NULLIF(upper(btrim(v_f ->> 'status')), '');
  v_search text := NULLIF(btrim(v_f ->> 'search'), '');
  v_limit  int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_rows   jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                     l.id::text,
        'lead_no',                l.lead_no,
        'company_name',           l.company_name,
        'contact_name',           l.contact_name,
        'phone',                  l.phone,
        'email',                  l.email,
        'source',                 l.source,
        'status',                 l.status,
        'owner_user_id',          l.owner_user_id::text,
        'territory_id',           l.territory_id::text,
        'estimated_value_agorot', l.estimated_value_agorot,
        'notes',                  l.notes,
        'converted_customer_id',  l.converted_customer_id::text,
        'created_at',             l.created_at::text,
        'updated_at',             l.updated_at::text
      ) AS row_obj
        FROM crm.leads l
       WHERE l.tenant_id = c.tenant_id
         AND (v_status IS NULL OR l.status = v_status)
         AND (
           v_search IS NULL
           OR l.lead_no ILIKE '%' || v_search || '%'
           OR l.company_name ILIKE '%' || v_search || '%'
           OR COALESCE(l.contact_name, '') ILIKE '%' || v_search || '%'
         )
       ORDER BY l.created_at DESC, l.lead_no ASC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object('items', v_rows, 'count', jsonb_array_length(v_rows), 'next_cursor', NULL);
END;
$function$;

ALTER FUNCTION crm.gw_crm_leads_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_leads_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_leads_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION crm.gw_crm_lead_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'crm', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_p        jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_id       uuid := NULLIF(btrim(v_p ->> 'id'), '')::uuid;
  v_no       text := NULLIF(btrim(v_p ->> 'lead_no'), '');
  v_company  text := NULLIF(btrim(v_p ->> 'company_name'), '');
  v_row      crm.leads%ROWTYPE;
  v_existing crm.leads%ROWTYPE;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.draft_invoice');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing FROM crm.leads WHERE tenant_id = c.tenant_id AND id = v_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: lead % not found', v_id USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_no IS NOT NULL THEN
    SELECT * INTO v_existing FROM crm.leads WHERE tenant_id = c.tenant_id AND lead_no = v_no FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE crm.leads
       SET company_name           = COALESCE(v_company, company_name),
           contact_name           = CASE WHEN v_p ? 'contact_name' THEN NULLIF(btrim(v_p ->> 'contact_name'), '') ELSE contact_name END,
           phone                  = CASE WHEN v_p ? 'phone' THEN NULLIF(btrim(v_p ->> 'phone'), '') ELSE phone END,
           email                  = CASE WHEN v_p ? 'email' THEN NULLIF(btrim(v_p ->> 'email'), '') ELSE email END,
           source                 = CASE WHEN v_p ? 'source' THEN NULLIF(btrim(v_p ->> 'source'), '') ELSE source END,
           status                 = COALESCE(NULLIF(upper(btrim(v_p ->> 'status')), ''), status),
           owner_user_id          = CASE WHEN v_p ? 'owner_user_id' THEN NULLIF(btrim(v_p ->> 'owner_user_id'), '')::uuid ELSE owner_user_id END,
           territory_id           = CASE WHEN v_p ? 'territory_id' THEN NULLIF(btrim(v_p ->> 'territory_id'), '')::uuid ELSE territory_id END,
           estimated_value_agorot = CASE WHEN v_p ? 'estimated_value_agorot' THEN (v_p ->> 'estimated_value_agorot')::bigint ELSE estimated_value_agorot END,
           notes                  = CASE WHEN v_p ? 'notes' THEN NULLIF(btrim(v_p ->> 'notes'), '') ELSE notes END,
           converted_customer_id  = CASE WHEN v_p ? 'converted_customer_id' THEN NULLIF(btrim(v_p ->> 'converted_customer_id'), '')::uuid ELSE converted_customer_id END,
           updated_at             = now()
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;
  ELSE
    IF v_no IS NULL OR v_company IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: lead_no and company_name are required' USING ERRCODE = 'L5400';
    END IF;
    INSERT INTO crm.leads (
      tenant_id, lead_no, company_name, contact_name, phone, email, source, status,
      owner_user_id, territory_id, estimated_value_agorot, notes, converted_customer_id
    ) VALUES (
      c.tenant_id, v_no, v_company,
      NULLIF(btrim(v_p ->> 'contact_name'), ''),
      NULLIF(btrim(v_p ->> 'phone'), ''),
      NULLIF(btrim(v_p ->> 'email'), ''),
      NULLIF(btrim(v_p ->> 'source'), ''),
      COALESCE(NULLIF(upper(btrim(v_p ->> 'status')), ''), 'NEW'),
      COALESCE(NULLIF(btrim(v_p ->> 'owner_user_id'), '')::uuid, c.actor_user_id),
      NULLIF(btrim(v_p ->> 'territory_id'), '')::uuid,
      (v_p ->> 'estimated_value_agorot')::bigint,
      NULLIF(btrim(v_p ->> 'notes'), ''),
      NULLIF(btrim(v_p ->> 'converted_customer_id'), '')::uuid
    )
    RETURNING * INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'id',                     v_row.id::text,
    'lead_no',                v_row.lead_no,
    'company_name',           v_row.company_name,
    'status',                 v_row.status,
    'estimated_value_agorot', v_row.estimated_value_agorot
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_lead_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_lead_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_lead_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

CREATE OR REPLACE FUNCTION crm.gw_crm_opportunities_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'crm', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_f           jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_customer_id uuid := NULLIF(btrim(v_f ->> 'customer_id'), '')::uuid;
  v_stage       text := NULLIF(upper(btrim(v_f ->> 'stage')), '');
  v_search      text := NULLIF(btrim(v_f ->> 'search'), '');
  v_limit       int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_rows        jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.read');

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                    o.id::text,
        'opp_no',                o.opp_no,
        'title',                 o.title,
        'customer_id',           o.customer_id::text,
        'lead_id',               o.lead_id::text,
        'quote_document_id',     o.quote_document_id::text,
        'stage',                 o.stage,
        'probability_pct',       o.probability_pct,
        'expected_value_agorot', o.expected_value_agorot,
        'currency_code',         btrim(o.currency_code),
        'expected_close_date',   o.expected_close_date::text,
        'owner_user_id',         o.owner_user_id::text,
        'notes',                 o.notes,
        'created_at',            o.created_at::text,
        'updated_at',            o.updated_at::text
      ) AS row_obj
        FROM crm.opportunities o
       WHERE o.tenant_id = c.tenant_id
         AND (v_customer_id IS NULL OR o.customer_id = v_customer_id)
         AND (v_stage IS NULL OR o.stage = v_stage)
         AND (
           v_search IS NULL
           OR o.opp_no ILIKE '%' || v_search || '%'
           OR o.title ILIKE '%' || v_search || '%'
         )
       ORDER BY o.created_at DESC, o.opp_no ASC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object('items', v_rows, 'count', jsonb_array_length(v_rows), 'next_cursor', NULL);
END;
$function$;

ALTER FUNCTION crm.gw_crm_opportunities_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_opportunities_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_opportunities_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION crm.gw_crm_opportunity_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'crm', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_p        jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_id       uuid := NULLIF(btrim(v_p ->> 'id'), '')::uuid;
  v_no       text := NULLIF(btrim(v_p ->> 'opp_no'), '');
  v_title    text := NULLIF(btrim(v_p ->> 'title'), '');
  v_row      crm.opportunities%ROWTYPE;
  v_existing crm.opportunities%ROWTYPE;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.draft_invoice');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing FROM crm.opportunities WHERE tenant_id = c.tenant_id AND id = v_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: opportunity % not found', v_id USING ERRCODE = 'L5404';
    END IF;
  ELSIF v_no IS NOT NULL THEN
    SELECT * INTO v_existing FROM crm.opportunities WHERE tenant_id = c.tenant_id AND opp_no = v_no FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE crm.opportunities
       SET title                 = COALESCE(v_title, title),
           customer_id           = CASE WHEN v_p ? 'customer_id' THEN NULLIF(btrim(v_p ->> 'customer_id'), '')::uuid ELSE customer_id END,
           lead_id               = CASE WHEN v_p ? 'lead_id' THEN NULLIF(btrim(v_p ->> 'lead_id'), '')::uuid ELSE lead_id END,
           quote_document_id     = CASE WHEN v_p ? 'quote_document_id' THEN NULLIF(btrim(v_p ->> 'quote_document_id'), '')::uuid ELSE quote_document_id END,
           stage                 = COALESCE(NULLIF(upper(btrim(v_p ->> 'stage')), ''), stage),
           probability_pct       = COALESCE((v_p ->> 'probability_pct')::smallint, probability_pct),
           expected_value_agorot = COALESCE((v_p ->> 'expected_value_agorot')::bigint, expected_value_agorot),
           currency_code         = COALESCE(NULLIF(upper(btrim(v_p ->> 'currency_code')), '')::char(3), currency_code),
           expected_close_date   = CASE WHEN v_p ? 'expected_close_date' THEN NULLIF(btrim(v_p ->> 'expected_close_date'), '')::date ELSE expected_close_date END,
           owner_user_id         = CASE WHEN v_p ? 'owner_user_id' THEN NULLIF(btrim(v_p ->> 'owner_user_id'), '')::uuid ELSE owner_user_id END,
           notes                 = CASE WHEN v_p ? 'notes' THEN NULLIF(btrim(v_p ->> 'notes'), '') ELSE notes END,
           updated_at            = now()
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;
  ELSE
    IF v_no IS NULL OR v_title IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: opp_no and title are required' USING ERRCODE = 'L5400';
    END IF;
    INSERT INTO crm.opportunities (
      tenant_id, opp_no, title, customer_id, lead_id, quote_document_id, stage,
      probability_pct, expected_value_agorot, currency_code, expected_close_date, owner_user_id, notes
    ) VALUES (
      c.tenant_id, v_no, v_title,
      NULLIF(btrim(v_p ->> 'customer_id'), '')::uuid,
      NULLIF(btrim(v_p ->> 'lead_id'), '')::uuid,
      NULLIF(btrim(v_p ->> 'quote_document_id'), '')::uuid,
      COALESCE(NULLIF(upper(btrim(v_p ->> 'stage')), ''), 'DISCOVERY'),
      COALESCE((v_p ->> 'probability_pct')::smallint, 10),
      COALESCE((v_p ->> 'expected_value_agorot')::bigint, 0),
      COALESCE(NULLIF(upper(btrim(v_p ->> 'currency_code')), '')::char(3), 'ILS'::char(3)),
      NULLIF(btrim(v_p ->> 'expected_close_date'), '')::date,
      COALESCE(NULLIF(btrim(v_p ->> 'owner_user_id'), '')::uuid, c.actor_user_id),
      NULLIF(btrim(v_p ->> 'notes'), '')
    )
    RETURNING * INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'id',                    v_row.id::text,
    'opp_no',                v_row.opp_no,
    'title',                 v_row.title,
    'stage',                 v_row.stage,
    'expected_value_agorot', v_row.expected_value_agorot
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_opportunity_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_opportunity_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_opportunity_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
