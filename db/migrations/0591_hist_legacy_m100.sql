-- ============================================================================
-- 0591 — History: the legacy M100 records (inventory items, spec 01 §4.7) of each loaded tax year.
--
-- A legacy 1.31 file holds one M100 record per item: the item master and the item's period totals (opening quantity,
-- quantity in, quantity out, unit costs). The kernel has no stock movements for a legacy year (the loader imports the
-- documents, not a stock ledger), so the re-export of a loaded year wrote 0 M100 records.
--
-- 1. ledger.legacy_m100_records: the M100 records of one tax year, as the legacy file states them (raw values,
--    signs included). Tenant table: UNIQUE (tenant_id, id), composite FKs ON DELETE RESTRICT, ENABLE + FORCE RLS
--    (p_tenant_iso), BEFORE TRUNCATE block, append-only (ledger.tg_l5i_append_only: INSERT only as il_erp_guard,
--    UPDATE / DELETE refused), no PUBLIC grants.
-- 2. ledger.import_legacy_m100(...): the only writer. SECURITY DEFINER, owner il_erp_guard, pinned search_path.
--    Same gate as ledger.import_document (0401): l6_guard_irreversible('ledger.migration_import'), the tenant context,
--    the migration window open, the import batch of the tenant. One call per tax year: a second call for the same
--    year is refused. No pack and no approval token are needed (as for the other history imports).
-- 3. ledger.v_legacy_export_m100(p_from, p_to): the rows of the tax year of p_from when p_from and p_to fall in the
--    same calendar year, else none. SECURITY DEFINER, owner il_erp_guard, l6_guard('ledger.read'), filtered on
--    ledger.current_tenant_id(). EXECUTE: the roles that may run ledger.v_gl_export_b110.
--    The 1.31 exporter (src/ring1/open-format-131.ts) emits these rows when the caller passes no inventoryItems.
-- Lock order: the new table takes the rank of ledger.import_batches' children (written after its import batch, in
-- the batch's transaction; no other lock is taken).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE TABLE ledger.legacy_m100_records (
  id                      UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  import_batch_id         UUID        NOT NULL,
  tax_year                INTEGER     NOT NULL CHECK (tax_year BETWEEN 1990 AND 2100),
  record_seq              INTEGER     NOT NULL CHECK (record_seq > 0),
  source_date_from        DATE        NOT NULL,
  source_date_to          DATE        NOT NULL,
  universal_barcode       VARCHAR(20),
  supplier_sku            VARCHAR(20),
  internal_sku            VARCHAR(20) NOT NULL CHECK (length(btrim(internal_sku)) > 0),
  item_name               VARCHAR(50),
  category_code           VARCHAR(10),
  category_desc           VARCHAR(30),
  uom_name                VARCHAR(20),
  opening_qty_scaled2     BIGINT      NOT NULL,
  in_qty_scaled2          BIGINT      NOT NULL,
  out_qty_scaled2         BIGINT      NOT NULL,
  unit_cost_agorot        BIGINT      NOT NULL CHECK (unit_cost_agorot >= 0),
  bonded_unit_cost_agorot BIGINT      NOT NULL CHECK (bonded_unit_cost_agorot >= 0),
  created_by              UUID        NOT NULL,
  created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, tax_year, record_seq),
  UNIQUE (tenant_id, tax_year, internal_sku),
  CHECK (source_date_from <= source_date_to),
  FOREIGN KEY (tenant_id, import_batch_id) REFERENCES ledger.import_batches(tenant_id, id) ON DELETE RESTRICT
);
ALTER TABLE ledger.legacy_m100_records OWNER TO il_erp_owner;
COMMENT ON TABLE ledger.legacy_m100_records IS
  'Legacy 1.31 M100 records of a loaded tax year (raw values); written only by ledger.import_legacy_m100, read by ledger.v_legacy_export_m100.';

ALTER TABLE ledger.legacy_m100_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.legacy_m100_records FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.legacy_m100_records FOR ALL
  USING (tenant_id = ledger.current_tenant_id()) WITH CHECK (tenant_id = ledger.current_tenant_id());
CREATE TRIGGER trg_legacy_m100_records_no_truncate BEFORE TRUNCATE ON ledger.legacy_m100_records
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.legacy_m100_records ENABLE ALWAYS TRIGGER trg_legacy_m100_records_no_truncate;
CREATE TRIGGER trg_legacy_m100_records_append_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.legacy_m100_records
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_append_only();
REVOKE ALL ON ledger.legacy_m100_records FROM PUBLIC;
GRANT SELECT, INSERT ON ledger.legacy_m100_records TO il_erp_guard;
GRANT SELECT ON ledger.legacy_m100_records TO il_erp_cpa_auditor;

-- ---------------------------------------------------------------- writer
CREATE FUNCTION ledger.import_legacy_m100(
  p_tenant_id uuid, p_import_batch_id uuid, p_tax_year integer, p_date_from date, p_date_to date, p_rows jsonb,
  p_actor_user_id uuid
)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_sealed     TIMESTAMPTZ;
  v_n          INTEGER;
BEGIN
  PERFORM ledger.l6_guard_irreversible('IMPORT_LEGACY_M100', 'ledger.migration_import');
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: import_legacy_m100 forbidden after %', v_sealed USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.import_batches WHERE tenant_id = p_tenant_id AND id = p_import_batch_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'import_batch % not found', p_import_batch_id USING ERRCODE = 'P0002'; END IF;

  IF p_date_from IS NULL OR p_date_to IS NULL OR extract(year FROM p_date_from)::int <> p_tax_year
     OR extract(year FROM p_date_to)::int <> p_tax_year THEN
    RAISE EXCEPTION 'LEGACY_M100_BAD_RANGE: % .. % is not inside tax year %', p_date_from, p_date_to, p_tax_year
      USING ERRCODE = '22023';
  END IF;

  PERFORM 1 FROM ledger.legacy_m100_records WHERE tenant_id = p_tenant_id AND tax_year = p_tax_year LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'LEGACY_M100_ALREADY_LOADED: tax year % already has legacy M100 records', p_tax_year
      USING ERRCODE = '23505';
  END IF;

  IF p_rows IS NULL OR jsonb_typeof(p_rows) <> 'array' OR jsonb_array_length(p_rows) = 0 THEN
    RETURN 0;
  END IF;

  INSERT INTO ledger.legacy_m100_records (
    tenant_id, import_batch_id, tax_year, record_seq, source_date_from, source_date_to,
    universal_barcode, supplier_sku, internal_sku, item_name, category_code, category_desc, uom_name,
    opening_qty_scaled2, in_qty_scaled2, out_qty_scaled2, unit_cost_agorot, bonded_unit_cost_agorot, created_by
  )
  SELECT
    p_tenant_id, p_import_batch_id, p_tax_year, x.seq::int, p_date_from, p_date_to,
    NULLIF(x.e->>'universal_barcode', ''),
    NULLIF(x.e->>'supplier_sku', ''),
    x.e->>'internal_sku',
    NULLIF(x.e->>'item_name', ''),
    NULLIF(x.e->>'category_code', ''),
    NULLIF(x.e->>'category_desc', ''),
    NULLIF(x.e->>'uom_name', ''),
    (x.e->>'opening_qty_scaled2')::bigint,
    (x.e->>'in_qty_scaled2')::bigint,
    (x.e->>'out_qty_scaled2')::bigint,
    (x.e->>'unit_cost_agorot')::bigint,
    COALESCE(NULLIF(x.e->>'bonded_unit_cost_agorot', '')::bigint, 0),
    p_actor_user_id
  FROM jsonb_array_elements(p_rows) WITH ORDINALITY AS x(e, seq);
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$function$;
ALTER FUNCTION ledger.import_legacy_m100(uuid, uuid, integer, date, date, jsonb, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.import_legacy_m100(uuid, uuid, integer, date, date, jsonb, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.import_legacy_m100(uuid, uuid, integer, date, date, jsonb, uuid) TO il_erp_tier3_post;

-- ---------------------------------------------------------------- reader (1.31 export)
CREATE FUNCTION ledger.v_legacy_export_m100(p_from date, p_to date)
 RETURNS TABLE(record_seq integer, universal_barcode character varying, supplier_sku character varying,
               internal_sku character varying, item_name character varying, category_code character varying,
               category_desc character varying, uom_name character varying, opening_qty_scaled2 bigint,
               in_qty_scaled2 bigint, out_qty_scaled2 bigint, unit_cost_agorot bigint, bonded_unit_cost_agorot bigint)
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  IF p_from IS NULL OR p_to IS NULL OR extract(year FROM p_from) <> extract(year FROM p_to) THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT r.record_seq, r.universal_barcode, r.supplier_sku, r.internal_sku, r.item_name, r.category_code,
           r.category_desc, r.uom_name, r.opening_qty_scaled2, r.in_qty_scaled2, r.out_qty_scaled2,
           r.unit_cost_agorot, r.bonded_unit_cost_agorot
      FROM ledger.legacy_m100_records r
     WHERE r.tenant_id = ledger.current_tenant_id()
       AND r.tax_year = extract(year FROM p_from)::int
     ORDER BY r.record_seq;
END;
$function$;
ALTER FUNCTION ledger.v_legacy_export_m100(date, date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.v_legacy_export_m100(date, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.v_legacy_export_m100(date, date) TO
  il_erp_owner, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor,
  il_erp_shaam_worker;
