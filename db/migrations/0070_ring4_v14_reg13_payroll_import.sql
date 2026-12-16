-- ============================================================================
-- 0070 — Ring 4 v1.4 regulatory appendix: REG-13 payroll import (spec §5.2 #1, §5.3 #45)
--
-- Owns: #69 payroll_import_templates guards, the PayrollColumnMapV1 validator, the 7 built-in
-- vendor templates (per-tenant seed RPC), the deterministic 5-format parser, the import/validation
-- RPC and the ONE hand-off hook to Pack D:
--
--   ledger.r4_payroll_import_handoff(p_tenant_id UUID, p_payload JSONB) RETURNS UUID
--
-- This migration ships the hook as a STUB that stages the validated payload in
-- ledger.r4r_payroll_import_staging (owned here). Pack D (payroll_batches #47 / #66 operations)
-- replaces the body to create the DRAFT batch + lines; the payload shape is the contract
-- (see COMMENT ON FUNCTION below — every #47 / #66 column is present).
--
-- Not owned here: post_payroll_batch(), trg_payroll_batch_lines_balance_and_header_reconcile (Pack D).
-- The importer applies the SAME side-aware rules before hand-off, so a payload it emits always
-- satisfies the #47 CHECK and the Pack D line trigger.
--
-- Bytes -> text is the gateway's job (XLSX OOXML/XXE/macro checks, CP862/1255 decoding): this
-- layer receives decoded text lines (CSV / TXT_FIXED / MOVEIN / FNC) or JSON rows (XLSX).
-- Money is BIGINT agorot; decimals are parsed as NUMERIC strings (never float).
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------------------
-- §1 staging table for the hand-off stub (not in _r4_pack_tables: Ring 4 base tests pin its row count)
-- ---------------------------------------------------------------------------
CREATE TABLE ledger.r4r_payroll_import_staging (
  id           UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id    UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  template_id  UUID NOT NULL,
  file_sha256  BYTEA NOT NULL CHECK (octet_length(file_sha256) = 32),
  payload      JSONB NOT NULL CHECK (payload->>'payload_version' = 'R4_PAYROLL_IMPORT_V1'),
  staged_by    UUID NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, file_sha256),
  FOREIGN KEY (tenant_id, template_id) REFERENCES ledger.payroll_import_templates(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, staged_by)   REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);
COMMENT ON TABLE ledger.r4r_payroll_import_staging IS
  'REG-13 stub sink of r4_payroll_import_handoff(): validated payroll payloads awaiting Pack D. Append-only.';
RESET ROLE;

ALTER TABLE ledger.r4r_payroll_import_staging ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.r4r_payroll_import_staging FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.r4r_payroll_import_staging
  USING (tenant_id = ledger.current_tenant_id())
  WITH CHECK (tenant_id = ledger.current_tenant_id() AND ledger.pack_enabled(tenant_id, 'PACK_FINANCE_OPS'));
CREATE TRIGGER trg_r4r_payroll_import_staging_no_truncate
  BEFORE TRUNCATE ON ledger.r4r_payroll_import_staging
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.r4r_payroll_import_staging ENABLE ALWAYS TRIGGER trg_r4r_payroll_import_staging_no_truncate;

CREATE FUNCTION ledger._r4r_tg_append_only()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  RAISE EXCEPTION 'R4_APPEND_ONLY: % rows are append-only (% refused)', TG_TABLE_NAME, TG_OP
    USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER trg_r4r_payroll_import_staging_append_only
  BEFORE UPDATE OR DELETE ON ledger.r4r_payroll_import_staging
  FOR EACH ROW EXECUTE FUNCTION ledger._r4r_tg_append_only();
ALTER TABLE ledger.r4r_payroll_import_staging ENABLE ALWAYS TRIGGER trg_r4r_payroll_import_staging_append_only;

REVOKE ALL ON ledger.r4r_payroll_import_staging FROM PUBLIC;
GRANT SELECT, INSERT ON ledger.r4r_payroll_import_staging TO il_erp_guard;
GRANT SELECT ON ledger.r4r_payroll_import_staging TO il_erp_tier3_post, il_erp_cpa_auditor;

-- ---------------------------------------------------------------------------
-- §2 PayrollColumnMapV1 validator (JSON Schema draft 2020-12 of spec §5.2 #1, hand-compiled)
--     returns the list of violations; empty array = valid.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4r_json_is_int(p jsonb, p_min numeric, p_max numeric)
RETURNS boolean
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT p IS NOT NULL AND jsonb_typeof(p) = 'number'
     AND (p #>> '{}')::numeric = trunc((p #>> '{}')::numeric)
     AND (p #>> '{}')::numeric BETWEEN p_min AND p_max;
$$;

CREATE FUNCTION ledger.r4_validate_payroll_column_map(p_map jsonb)
RETURNS text[]
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  e        text[] := '{}';
  k        text;
  v        jsonb;
  s        jsonb;
  sk       text;
  v_fmt    text;
  c_cols   CONSTANT text[] := ARRAY['component_key','gl_code_col','debit_col','credit_col','amount_col','side_col','dimension_col','description_col'];
  c_slices CONSTANT text[] := ARRAY['record_type','component_key','gl_code_col','debit_col','credit_col','amount_col','side_col','dimension_col','description_col','date_col'];
  c_req    CONSTANT text[] := ARRAY['schema_version','vendor','format','encoding','delimiter','header_rows','decimal_scale',
                                    'sign_convention','date_format','columns','fixed_width_slices','component_code_map'];
  c_comp   CONSTANT text[] := ARRAY['GROSS_WAGES','NET_WAGES','EMPLOYER_NI','EMPLOYEE_NI','EMPLOYEE_HEALTH','INCOME_TAX_102',
                                    'EMPLOYER_PENSION','EMPLOYEE_PENSION','EMPLOYER_SEVERANCE','EMPLOYEE_STUDY_FUND',
                                    'EMPLOYER_STUDY_FUND','EMPLOYEE_LOAN_3T','OTHER_DEDUCTION'];
  v_src    jsonb;   -- columns or slices, whichever the format reads
  v_sign   text;
BEGIN
  IF p_map IS NULL OR jsonb_typeof(p_map) <> 'object' THEN
    RETURN ARRAY['$: must be an object'];
  END IF;
  FOR k IN SELECT jsonb_object_keys(p_map) LOOP
    IF NOT k = ANY (c_req) THEN e := e || format('$.%s: additional property not allowed', k); END IF;
  END LOOP;
  FOREACH k IN ARRAY c_req LOOP
    IF NOT p_map ? k THEN e := e || format('$.%s: required', k); END IF;
  END LOOP;

  IF p_map->'schema_version' IS DISTINCT FROM '"1.0"'::jsonb THEN e := e || '$.schema_version: must be "1.0"'::text; END IF;
  IF NOT COALESCE(p_map->>'vendor' IN ('Hilan','Malam','Michpal','Synel','Har-Gal','Oketz','Shiklulit') AND jsonb_typeof(p_map->'vendor') = 'string', false) THEN
    e := e || '$.vendor: not in enum'::text; END IF;
  v_fmt := CASE WHEN jsonb_typeof(p_map->'format') = 'string' THEN p_map->>'format' END;
  IF v_fmt IS NULL OR v_fmt NOT IN ('CSV','TXT_FIXED','XLSX','MOVEIN','FNC') THEN e := e || '$.format: not in enum'::text; END IF;
  IF NOT COALESCE(p_map->>'encoding' IN ('UTF8','CP862_VISUAL','WINDOWS_1255','ISO_8859_8') AND jsonb_typeof(p_map->'encoding') = 'string', false) THEN
    e := e || '$.encoding: not in enum'::text; END IF;
  IF p_map ? 'delimiter' AND jsonb_typeof(p_map->'delimiter') <> 'null'
     AND NOT (jsonb_typeof(p_map->'delimiter') = 'string' AND length(p_map->>'delimiter') BETWEEN 1 AND 2) THEN
    e := e || '$.delimiter: string(1..2) or null'::text; END IF;
  IF NOT ledger._r4r_json_is_int(p_map->'header_rows', 0, 20) THEN e := e || '$.header_rows: integer 0..20'::text; END IF;
  IF NOT (ledger._r4r_json_is_int(p_map->'decimal_scale', 0, 2) AND (p_map->>'decimal_scale')::numeric IN (0, 2)) THEN
    e := e || '$.decimal_scale: 0 or 2'::text; END IF;
  v_sign := CASE WHEN jsonb_typeof(p_map->'sign_convention') = 'string' THEN p_map->>'sign_convention' END;
  IF v_sign IS NULL OR v_sign NOT IN ('SEPARATE_DEBIT_CREDIT','SIGNED_AMOUNT','SIDE_CODE_DC','SIDE_CODE_1_2') THEN
    e := e || '$.sign_convention: not in enum'::text; END IF;
  IF NOT COALESCE(p_map->>'date_format' IN ('YYYY-MM-DD','DD/MM/YYYY','DDMMYY','YYYYMMDD') AND jsonb_typeof(p_map->'date_format') = 'string', false) THEN
    e := e || '$.date_format: not in enum'::text; END IF;

  -- columns: object|null, closed set of keys, values string|integer|null
  IF p_map ? 'columns' AND jsonb_typeof(p_map->'columns') NOT IN ('object','null') THEN e := e || '$.columns: object or null'::text; END IF;
  IF jsonb_typeof(p_map->'columns') = 'object' THEN
    FOR k, v IN SELECT * FROM jsonb_each(p_map->'columns') LOOP
      IF NOT k = ANY (c_cols) THEN e := e || format('$.columns.%s: additional property not allowed', k); END IF;
      IF NOT (jsonb_typeof(v) IN ('string','null') OR ledger._r4r_json_is_int(v, -1e15, 1e15)) THEN
        e := e || format('$.columns.%s: string, integer or null', k); END IF;
    END LOOP;
  END IF;

  -- fixed_width_slices: object|null of {start 1..512, length 1..120} (closed)
  IF p_map ? 'fixed_width_slices' AND jsonb_typeof(p_map->'fixed_width_slices') NOT IN ('object','null') THEN
    e := e || '$.fixed_width_slices: object or null'::text; END IF;
  IF jsonb_typeof(p_map->'fixed_width_slices') = 'object' THEN
    FOR k, s IN SELECT * FROM jsonb_each(p_map->'fixed_width_slices') LOOP
      IF NOT k = ANY (c_slices) THEN e := e || format('$.fixed_width_slices.%s: additional property not allowed', k); END IF;
      IF jsonb_typeof(s) <> 'object' THEN
        e := e || format('$.fixed_width_slices.%s: must be an object', k);
      ELSE
        FOR sk IN SELECT jsonb_object_keys(s) LOOP
          IF sk NOT IN ('start','length') THEN e := e || format('$.fixed_width_slices.%s.%s: additional property not allowed', k, sk); END IF;
        END LOOP;
        IF NOT ledger._r4r_json_is_int(s->'start', 1, 512)  THEN e := e || format('$.fixed_width_slices.%s.start: integer 1..512', k); END IF;
        IF NOT ledger._r4r_json_is_int(s->'length', 1, 120) THEN e := e || format('$.fixed_width_slices.%s.length: integer 1..120', k); END IF;
      END IF;
    END LOOP;
  END IF;

  -- component_code_map: object, minProperties 1, values in the #66 enum
  IF jsonb_typeof(p_map->'component_code_map') IS DISTINCT FROM 'object' THEN
    e := e || '$.component_code_map: must be an object'::text;
  ELSE
    IF NOT EXISTS (SELECT 1 FROM jsonb_object_keys(p_map->'component_code_map')) THEN
      e := e || '$.component_code_map: minProperties 1'::text; END IF;
    FOR k, v IN SELECT * FROM jsonb_each(p_map->'component_code_map') LOOP
      IF jsonb_typeof(v) <> 'string' OR NOT (v #>> '{}') = ANY (c_comp) THEN
        e := e || format('$.component_code_map.%s: not a payroll_component', k); END IF;
    END LOOP;
  END IF;

  -- allOf (format-conditional shapes)
  IF v_fmt = 'CSV' THEN
    IF jsonb_typeof(p_map->'delimiter') IS DISTINCT FROM 'string' THEN e := e || 'CSV: delimiter must be a string'::text; END IF;
    IF jsonb_typeof(p_map->'columns') IS DISTINCT FROM 'object' THEN e := e || 'CSV: columns must be an object'::text; END IF;
    IF jsonb_typeof(p_map->'fixed_width_slices') IS DISTINCT FROM 'null' THEN e := e || 'CSV: fixed_width_slices must be null'::text; END IF;
  ELSIF v_fmt = 'XLSX' THEN
    IF jsonb_typeof(p_map->'delimiter') IS DISTINCT FROM 'null' THEN e := e || 'XLSX: delimiter must be null'::text; END IF;
    IF jsonb_typeof(p_map->'columns') IS DISTINCT FROM 'object' THEN e := e || 'XLSX: columns must be an object'::text; END IF;
    IF jsonb_typeof(p_map->'fixed_width_slices') IS DISTINCT FROM 'null' THEN e := e || 'XLSX: fixed_width_slices must be null'::text; END IF;
  ELSIF v_fmt IN ('TXT_FIXED','MOVEIN','FNC') THEN
    IF jsonb_typeof(p_map->'delimiter') IS DISTINCT FROM 'null' THEN e := e || format('%s: delimiter must be null', v_fmt); END IF;
    IF jsonb_typeof(p_map->'fixed_width_slices') IS DISTINCT FROM 'object' THEN e := e || format('%s: fixed_width_slices must be an object', v_fmt); END IF;
  END IF;

  -- semantic completeness (stricter than the schema: a template the parser cannot read is refused up front)
  IF cardinality(e) = 0 THEN
    v_src := CASE WHEN v_fmt IN ('CSV','XLSX') THEN p_map->'columns' ELSE p_map->'fixed_width_slices' END;
    IF COALESCE(jsonb_typeof(v_src->'component_key'), 'null') = 'null' THEN e := e || 'semantic: component_key is required'::text; END IF;
    IF v_sign = 'SEPARATE_DEBIT_CREDIT' AND (COALESCE(jsonb_typeof(v_src->'debit_col'),'null') = 'null' OR COALESCE(jsonb_typeof(v_src->'credit_col'),'null') = 'null') THEN
      e := e || 'semantic: SEPARATE_DEBIT_CREDIT needs debit_col and credit_col'::text; END IF;
    IF v_sign <> 'SEPARATE_DEBIT_CREDIT' AND COALESCE(jsonb_typeof(v_src->'amount_col'),'null') = 'null' THEN
      e := e || format('semantic: %s needs amount_col', v_sign); END IF;
    IF v_sign IN ('SIDE_CODE_DC','SIDE_CODE_1_2') AND COALESCE(jsonb_typeof(v_src->'side_col'),'null') = 'null' THEN
      e := e || format('semantic: %s needs side_col', v_sign); END IF;
    IF v_fmt IN ('MOVEIN','FNC') AND COALESCE(jsonb_typeof(v_src->'record_type'),'null') = 'null' THEN
      e := e || format('semantic: %s needs a record_type slice', v_fmt); END IF;
  END IF;
  RETURN e;
END;
$$;

-- template guard: column map valid, consistent with the row, GL fallback map well-formed
CREATE FUNCTION ledger.tg_r4r_payroll_template_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  e  text[];
  k  text;
  v  jsonb;
  sk text;
BEGIN
  e := ledger.r4_validate_payroll_column_map(NEW.column_map_jsonb);
  IF cardinality(e) > 0 THEN
    RAISE EXCEPTION 'PAYROLL_COLUMN_MAP_INVALID: %', array_to_string(e, '; ') USING ERRCODE = '23514';
  END IF;
  IF NEW.column_map_jsonb->>'vendor' <> NEW.vendor_name OR NEW.column_map_jsonb->>'format' <> NEW.file_format
     OR NEW.column_map_jsonb->>'encoding' <> NEW.encoding THEN
    RAISE EXCEPTION 'PAYROLL_COLUMN_MAP_INVALID: vendor/format/encoding of the column map (%/%/%) differ from the template row (%/%/%)',
      NEW.column_map_jsonb->>'vendor', NEW.column_map_jsonb->>'format', NEW.column_map_jsonb->>'encoding',
      NEW.vendor_name, NEW.file_format, NEW.encoding USING ERRCODE = '23514';
  END IF;
  FOR k, v IN SELECT * FROM jsonb_each(NEW.component_gl_map_jsonb) LOOP
    IF k NOT IN ('GROSS_WAGES','NET_WAGES','EMPLOYER_NI','EMPLOYEE_NI','EMPLOYEE_HEALTH','INCOME_TAX_102','EMPLOYER_PENSION',
                 'EMPLOYEE_PENSION','EMPLOYER_SEVERANCE','EMPLOYEE_STUDY_FUND','EMPLOYER_STUDY_FUND','EMPLOYEE_LOAN_3T','OTHER_DEDUCTION')
       OR jsonb_typeof(v) <> 'object' THEN
      RAISE EXCEPTION 'PAYROLL_GL_MAP_INVALID: component_gl_map_jsonb.% must be a payroll_component mapped to {"DEBIT":..,"CREDIT":..}', k
        USING ERRCODE = '23514';
    END IF;
    FOR sk IN SELECT jsonb_object_keys(v) LOOP
      IF sk NOT IN ('DEBIT','CREDIT') OR jsonb_typeof(v->sk) <> 'string' OR btrim(v->>sk) = '' THEN
        RAISE EXCEPTION 'PAYROLL_GL_MAP_INVALID: component_gl_map_jsonb.%.% must be a non-empty account_no', k, sk USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END LOOP;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_payroll_template_guard
  BEFORE INSERT OR UPDATE ON ledger.payroll_import_templates
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_payroll_template_guard();
ALTER TABLE ledger.payroll_import_templates ENABLE ALWAYS TRIGGER trg_r4r_payroll_template_guard;

-- ---------------------------------------------------------------------------
-- §3 the 7 built-in vendor templates (spec §5.2 #1 table) — public format specs, no company data
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4r_payroll_builtin_templates()
RETURNS TABLE (template_code text, vendor_name text, file_format text, encoding text, column_map jsonb)
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
  VALUES
  ('HILAN_FNC_V1','Hilan','FNC','WINDOWS_1255', jsonb_build_object(
    'schema_version','1.0','vendor','Hilan','format','FNC','encoding','WINDOWS_1255','delimiter',NULL,'header_rows',0,
    'decimal_scale',0,'sign_convention','SIDE_CODE_DC','date_format','YYYYMMDD','columns',NULL,
    'fixed_width_slices', '{"record_type":{"start":1,"length":1},"date_col":{"start":2,"length":8},"gl_code_col":{"start":10,"length":6},
      "component_key":{"start":16,"length":4},"side_col":{"start":20,"length":1},"amount_col":{"start":21,"length":12},
      "dimension_col":{"start":33,"length":6},"description_col":{"start":39,"length":30}}'::jsonb,
    'component_code_map','{"1001":"GROSS_WAGES","2001":"NET_WAGES","2002":"INCOME_TAX_102"}'::jsonb)),
  ('MALAM_TXT_FIXED_V1','Malam','TXT_FIXED','CP862_VISUAL', jsonb_build_object(
    'schema_version','1.0','vendor','Malam','format','TXT_FIXED','encoding','CP862_VISUAL','delimiter',NULL,'header_rows',0,
    'decimal_scale',0,'sign_convention','SIDE_CODE_1_2','date_format','DDMMYY','columns',NULL,
    'fixed_width_slices', '{"record_type":{"start":1,"length":1},"gl_code_col":{"start":2,"length":8},"component_key":{"start":10,"length":4},
      "side_col":{"start":14,"length":1},"amount_col":{"start":15,"length":11},"date_col":{"start":26,"length":6},
      "dimension_col":{"start":32,"length":6},"description_col":{"start":38,"length":24}}'::jsonb,
    'component_code_map','{"0100":"GROSS_WAGES","0200":"EMPLOYER_NI","0201":"EMPLOYER_NI","0500":"NET_WAGES","0510":"EMPLOYEE_NI"}'::jsonb)),
  ('MICHPAL_MOVEIN_V1','Michpal','MOVEIN','WINDOWS_1255', jsonb_build_object(
    'schema_version','1.0','vendor','Michpal','format','MOVEIN','encoding','WINDOWS_1255','delimiter',NULL,'header_rows',0,
    'decimal_scale',0,'sign_convention','SIDE_CODE_1_2','date_format','DDMMYY','columns',NULL,
    'fixed_width_slices', '{"record_type":{"start":1,"length":1},"date_col":{"start":2,"length":6},"gl_code_col":{"start":8,"length":8},
      "component_key":{"start":16,"length":4},"side_col":{"start":20,"length":1},"amount_col":{"start":21,"length":12},
      "dimension_col":{"start":33,"length":8},"description_col":{"start":41,"length":30}}'::jsonb,
    'component_code_map','{"0010":"GROSS_WAGES","0020":"EMPLOYER_PENSION","0021":"EMPLOYER_PENSION","0090":"NET_WAGES","0091":"EMPLOYEE_PENSION"}'::jsonb)),
  ('SYNEL_CSV_V1','Synel','CSV','UTF8', jsonb_build_object(
    'schema_version','1.0','vendor','Synel','format','CSV','encoding','UTF8','delimiter',',','header_rows',1,
    'decimal_scale',2,'sign_convention','SEPARATE_DEBIT_CREDIT','date_format','YYYY-MM-DD',
    'columns','{"component_key":"comp_code","gl_code_col":"gl_acct","debit_col":"debit_ils","credit_col":"credit_ils",
      "amount_col":null,"side_col":null,"dimension_col":"cost_center","description_col":"memo"}'::jsonb,
    'fixed_width_slices',NULL,
    'component_code_map','{"WAGE":"GROSS_WAGES","SEV_DR":"EMPLOYER_SEVERANCE","SEV_CR":"EMPLOYER_SEVERANCE","NET":"NET_WAGES","HLTH":"EMPLOYEE_HEALTH"}'::jsonb)),
  ('HARGAL_XLSX_V1','Har-Gal','XLSX','UTF8', jsonb_build_object(
    'schema_version','1.0','vendor','Har-Gal','format','XLSX','encoding','UTF8','delimiter',NULL,'header_rows',1,
    'decimal_scale',2,'sign_convention','SIGNED_AMOUNT','date_format','DD/MM/YYYY',
    'columns','{"component_key":1,"gl_code_col":2,"debit_col":null,"credit_col":null,"amount_col":3,"side_col":null,
      "dimension_col":4,"description_col":5}'::jsonb,
    'fixed_width_slices',NULL,
    'component_code_map','{"GROSS":"GROSS_WAGES","SF_ER_EXP":"EMPLOYER_STUDY_FUND","SF_ER_LIAB":"EMPLOYER_STUDY_FUND","SF_EE":"EMPLOYEE_STUDY_FUND","NET":"NET_WAGES"}'::jsonb)),
  ('OKETZ_CSV_V1','Oketz','CSV','UTF8', jsonb_build_object(
    'schema_version','1.0','vendor','Oketz','format','CSV','encoding','UTF8','delimiter',',','header_rows',1,
    'decimal_scale',2,'sign_convention','SEPARATE_DEBIT_CREDIT','date_format','DD/MM/YYYY',
    'columns','{"component_key":"component","gl_code_col":"account_no","debit_col":"debit","credit_col":"credit",
      "amount_col":null,"side_col":null,"dimension_col":"dept","description_col":"details"}'::jsonb,
    'fixed_width_slices',NULL,
    'component_code_map','{"GROSS_WAGES":"GROSS_WAGES","NET_WAGES":"NET_WAGES","INCOME_TAX_102":"INCOME_TAX_102","EMPLOYEE_LOAN_3T":"EMPLOYEE_LOAN_3T"}'::jsonb)),
  ('SHIKLULIT_CSV_V1','Shiklulit','CSV','UTF8', jsonb_build_object(
    'schema_version','1.0','vendor','Shiklulit','format','CSV','encoding','UTF8','delimiter',',','header_rows',1,
    'decimal_scale',2,'sign_convention','SEPARATE_DEBIT_CREDIT','date_format','DD/MM/YYYY',
    'columns','{"component_key":"item_code","gl_code_col":"gl_account","debit_col":"debit_amt","credit_col":"credit_amt",
      "amount_col":null,"side_col":null,"dimension_col":"branch_cc","description_col":"remarks"}'::jsonb,
    'fixed_width_slices',NULL,
    'component_code_map','{"SH_GROSS":"GROSS_WAGES","SH_NI_ER_DR":"EMPLOYER_NI","SH_NI_ER_CR":"EMPLOYER_NI","SH_PEN_ER_DR":"EMPLOYER_PENSION",
      "SH_PEN_ER_CR":"EMPLOYER_PENSION","SH_TAX102":"INCOME_TAX_102","SH_NI_EE":"EMPLOYEE_NI","SH_PEN_EE":"EMPLOYEE_PENSION","SH_NET":"NET_WAGES"}'::jsonb));
$$;

CREATE FUNCTION ledger.r4_seed_payroll_import_templates(p_tenant_id UUID)
RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_n INTEGER;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  INSERT INTO ledger.payroll_import_templates (tenant_id, template_code, vendor_name, file_format, encoding,
                                               column_map_jsonb, component_gl_map_jsonb)
  SELECT p_tenant_id, t.template_code, t.vendor_name, t.file_format, t.encoding, t.column_map, '{}'::jsonb
    FROM ledger._r4r_payroll_builtin_templates() t
  ON CONFLICT (tenant_id, template_code) DO NOTHING;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$$;

-- ---------------------------------------------------------------------------
-- §4 deterministic parser primitives
-- ---------------------------------------------------------------------------
-- strip BiDi marks / C0 controls / BOM, trim
CREATE FUNCTION ledger._r4r_clean(p text)
RETURNS text
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT btrim(regexp_replace(p, '[‎‏‪-‮⁦-⁩﻿\u0001-\u0008\u000b\u000c\u000e-\u001f\u007f]', '', 'g'));
$$;

-- CP862 "visual" (display-order) text -> logical order: reverse the line, then restore LTR runs
CREATE FUNCTION ledger._r4r_visual_to_logical(p text)
RETURNS text
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  r   text;
  out text := '';
  m   text[];
BEGIN
  IF p IS NULL OR p !~ '[א-ת]' THEN RETURN p; END IF;
  r := reverse(p);
  FOR m IN SELECT regexp_matches(r, '([0-9A-Za-z.,/:%+-]+|[^0-9A-Za-z.,/:%+-]+)', 'g') LOOP
    out := out || CASE WHEN m[1] ~ '^[0-9A-Za-z.,/:%+-]+$' THEN reverse(m[1]) ELSE m[1] END;
  END LOOP;
  RETURN out;
END;
$$;

-- RFC 4180 records (quoted fields may contain the delimiter, "" and line breaks); BOM stripped
CREATE FUNCTION ledger._r4r_csv_records(p_text text, p_delim text)
RETURNS SETOF text[]
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  s     text := regexp_replace(COALESCE(p_text, ''), '^﻿', '');
  n     int;
  i     int := 1;
  dl    int := length(p_delim);
  ch    text;
  cur   text := '';
  rec   text[] := '{}';
  inq   boolean := false;
  quoted boolean := false;
BEGIN
  n := length(s);
  WHILE i <= n LOOP
    ch := substr(s, i, 1);
    IF inq THEN
      IF ch = '"' THEN
        IF substr(s, i + 1, 1) = '"' THEN cur := cur || '"'; i := i + 2;
        ELSE inq := false; i := i + 1; END IF;
      ELSE
        cur := cur || ch; i := i + 1;
      END IF;
      CONTINUE;
    END IF;
    IF ch = '"' AND cur = '' AND NOT quoted THEN
      inq := true; quoted := true; i := i + 1;
    ELSIF substr(s, i, dl) = p_delim THEN
      rec := rec || cur; cur := ''; quoted := false; i := i + dl;
    ELSIF ch = E'\r' OR ch = E'\n' THEN
      rec := rec || cur;
      IF NOT (cardinality(rec) = 1 AND rec[1] = '' AND NOT quoted) THEN RETURN NEXT rec; END IF;
      rec := '{}'; cur := ''; quoted := false;
      i := i + CASE WHEN ch = E'\r' AND substr(s, i + 1, 1) = E'\n' THEN 2 ELSE 1 END;
    ELSIF quoted THEN
      RAISE EXCEPTION 'PAYROLL_CSV_MALFORMED: text after a closing quote at character %', i USING ERRCODE = '22023';
    ELSE
      cur := cur || ch; i := i + 1;
    END IF;
  END LOOP;
  IF inq THEN
    RAISE EXCEPTION 'PAYROLL_CSV_MALFORMED: unterminated quoted field' USING ERRCODE = '22023';
  END IF;
  rec := rec || cur;
  IF NOT (cardinality(rec) = 1 AND rec[1] = '' AND NOT quoted) THEN RETURN NEXT rec; END IF;
END;
$$;

-- decimal string -> agorot. p_implied: fixed-width digits without a point are already agorot.
CREATE FUNCTION ledger._r4r_parse_amount(p_raw text, p_scale int, p_implied boolean, p_row int)
RETURNS bigint
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  s text := replace(ledger._r4r_clean(p_raw), ' ', '');
  v numeric;
  neg boolean;
BEGIN
  IF s IS NULL OR s = '' THEN RETURN 0; END IF;
  IF s !~ '^[+-]?[0-9]{1,15}(\.[0-9]{1,6})?$' THEN
    RAISE EXCEPTION 'PAYROLL_AMOUNT_INVALID: row %: amount "%" is not a plain decimal', p_row, s USING ERRCODE = '22023';
  END IF;
  IF p_implied AND position('.' IN s) = 0 THEN
    RETURN s::bigint;
  END IF;
  v := s::numeric;
  IF p_scale = 0 THEN
    IF v <> trunc(v) THEN
      RAISE EXCEPTION 'PAYROLL_AMOUNT_INVALID: row %: decimal_scale 0 means whole agorot, got "%"', p_row, s USING ERRCODE = '22023';
    END IF;
    RETURN v::bigint;
  END IF;
  neg := v < 0;
  v := floor(abs(v) * 100 + 0.5);          -- ROUND_HALF_UP on exact NUMERIC
  RETURN (CASE WHEN neg THEN -v ELSE v END)::bigint;
END;
$$;

CREATE FUNCTION ledger._r4r_parse_date(p_raw text, p_fmt text, p_row int)
RETURNS date
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  s text := ledger._r4r_clean(p_raw);
  d date;
BEGIN
  IF s IS NULL OR s = '' THEN RETURN NULL; END IF;
  BEGIN
    d := CASE p_fmt
           WHEN 'YYYY-MM-DD' THEN CASE WHEN s ~ '^\d{4}-\d{2}-\d{2}$' THEN to_date(s, 'YYYY-MM-DD') END
           WHEN 'DD/MM/YYYY' THEN CASE WHEN s ~ '^\d{2}/\d{2}/\d{4}$' THEN to_date(s, 'DD/MM/YYYY') END
           WHEN 'DDMMYY'     THEN CASE WHEN s ~ '^\d{6}$' THEN make_date(2000 + substr(s,5,2)::int, substr(s,3,2)::int, substr(s,1,2)::int) END
           WHEN 'YYYYMMDD'   THEN CASE WHEN s ~ '^\d{8}$' THEN make_date(substr(s,1,4)::int, substr(s,5,2)::int, substr(s,7,2)::int) END
         END;
  EXCEPTION WHEN others THEN d := NULL;
  END;
  IF d IS NULL OR to_char(d, CASE p_fmt WHEN 'YYYY-MM-DD' THEN 'YYYY-MM-DD' WHEN 'DD/MM/YYYY' THEN 'DD/MM/YYYY'
                                        WHEN 'DDMMYY' THEN 'DDMMYY' ELSE 'YYYYMMDD' END) <> s THEN
    RAISE EXCEPTION 'PAYROLL_DATE_INVALID: row %: "%" is not a valid % date', p_row, s, p_fmt USING ERRCODE = '22023';
  END IF;
  RETURN d;
END;
$$;

-- one parsed movement per source record (zero-amount records are dropped)
CREATE FUNCTION ledger._r4r_payroll_parse(p_map jsonb, p_text text, p_rows jsonb)
RETURNS TABLE (row_no int, component_key text, gl_code text, side text, amount_agorot bigint,
               dimension_code text, description text, line_date date)
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_fmt    text := p_map->>'format';
  v_scale  int  := (p_map->>'decimal_scale')::int;
  v_sign   text := p_map->>'sign_convention';
  v_hdr    int  := (p_map->>'header_rows')::int;
  v_visual boolean := p_map->>'encoding' = 'CP862_VISUAL';
  v_cols   jsonb := p_map->'columns';
  v_sl     jsonb := p_map->'fixed_width_slices';
  v_names  text[];
  v_rec    text[];
  v_line   text;
  v_lines  text[];
  v_i      int := 0;
  v_minlen int;
  v_rtype  text;
  f        jsonb;          -- field-name -> raw value for the current record
  k        text;
  ref      jsonb;
  idx      int;
  v_dr     bigint;
  v_cr     bigint;
  v_amt    bigint;
  v_side   text;
  v_cell   jsonb;
BEGIN
  IF v_fmt IN ('CSV','XLSX') THEN
    IF v_fmt = 'CSV' THEN
      IF p_text IS NULL THEN RAISE EXCEPTION 'PAYROLL_FILE_EMPTY: CSV template needs p_file_text' USING ERRCODE = '22023'; END IF;
    ELSIF jsonb_typeof(p_rows) IS DISTINCT FROM 'array' THEN
      RAISE EXCEPTION 'PAYROLL_FILE_EMPTY: XLSX template needs p_xlsx_rows (JSON array of row arrays)' USING ERRCODE = '22023';
    END IF;
    IF v_fmt = 'CSV' THEN
      SELECT COALESCE(jsonb_agg(to_jsonb(t.r) ORDER BY t.ord), '[]'::jsonb) INTO v_cell
        FROM ledger._r4r_csv_records(p_text, p_map->>'delimiter') WITH ORDINALITY AS t(r, ord);
    ELSE
      v_cell := p_rows;
    END IF;
    FOR v_rec IN
      SELECT ARRAY(SELECT CASE WHEN jsonb_typeof(e.c) IN ('array','object') THEN
                                 '#VALUE!'   -- nested values are not cells
                               WHEN jsonb_typeof(e.c) = 'null' THEN NULL ELSE e.c #>> '{}' END
                     FROM jsonb_array_elements(CASE WHEN jsonb_typeof(x.row_j) = 'array' THEN x.row_j ELSE '["#VALUE!"]'::jsonb END)
                          WITH ORDINALITY AS e(c, o) ORDER BY e.o)
        FROM jsonb_array_elements(v_cell) WITH ORDINALITY AS x(row_j, ord)
       ORDER BY x.ord
    LOOP
      v_i := v_i + 1;
      IF v_i <= v_hdr THEN
        IF v_i = 1 THEN v_names := (SELECT array_agg(lower(ledger._r4r_clean(n)) ORDER BY o) FROM unnest(v_rec) WITH ORDINALITY u(n, o)); END IF;
        CONTINUE;
      END IF;
      IF v_fmt = 'XLSX' AND EXISTS (SELECT 1 FROM unnest(v_rec) c WHERE c ~ '^#(REF!|VALUE!|N/A|DIV/0!|NAME\?|NULL!|NUM!)$') THEN
        RAISE EXCEPTION 'PAYROLL_XLSX_ERROR_CELL: row % contains a spreadsheet error cell', v_i USING ERRCODE = '22023';
      END IF;
      IF NOT EXISTS (SELECT 1 FROM unnest(v_rec) c WHERE c IS NOT NULL AND ledger._r4r_clean(c) <> '') THEN CONTINUE; END IF;
      f := '{}'::jsonb;
      FOR k, ref IN SELECT * FROM jsonb_each(v_cols) LOOP
        CONTINUE WHEN jsonb_typeof(ref) = 'null';
        IF jsonb_typeof(ref) = 'number' THEN
          idx := (ref #>> '{}')::int;
        ELSE
          idx := array_position(v_names, lower(ref #>> '{}'));
          IF idx IS NULL THEN
            RAISE EXCEPTION 'PAYROLL_COLUMN_MISSING: header has no column "%" (for %)', ref #>> '{}', k USING ERRCODE = '22023';
          END IF;
        END IF;
        IF idx < 1 OR idx > cardinality(v_rec) THEN
          RAISE EXCEPTION 'PAYROLL_COLUMN_MISSING: row % has no column % (for %)', v_i, idx, k USING ERRCODE = '22023';
        END IF;
        f := f || jsonb_build_object(k, v_rec[idx]);
      END LOOP;
      -- summary / blank-key rows are skipped (XLSX totals rows); a CSV row must carry a key
      IF COALESCE(ledger._r4r_clean(f->>'component_key'), '') = '' THEN
        IF v_fmt = 'XLSX' THEN CONTINUE; END IF;
        RAISE EXCEPTION 'PAYROLL_COMPONENT_KEY_MISSING: row % has no component key', v_i USING ERRCODE = '22023';
      END IF;
      row_no := v_i;
      component_key := ledger._r4r_clean(f->>'component_key');
      gl_code := NULLIF(ledger._r4r_clean(f->>'gl_code_col'), '');
      dimension_code := NULLIF(ledger._r4r_clean(f->>'dimension_col'), '');
      description := NULLIF(ledger._r4r_clean(f->>'description_col'), '');
      IF v_visual THEN description := ledger._r4r_visual_to_logical(description); END IF;
      line_date := NULL;
      IF v_sign = 'SEPARATE_DEBIT_CREDIT' THEN
        v_dr := ledger._r4r_parse_amount(f->>'debit_col', v_scale, false, v_i);
        v_cr := ledger._r4r_parse_amount(f->>'credit_col', v_scale, false, v_i);
        IF v_dr < 0 OR v_cr < 0 THEN
          RAISE EXCEPTION 'PAYROLL_AMOUNT_INVALID: row %: debit/credit columns are unsigned', v_i USING ERRCODE = '22023';
        END IF;
        IF v_dr > 0 AND v_cr > 0 THEN
          RAISE EXCEPTION 'PAYROLL_IMPORT_BOTH_SIDES: row % has both a debit and a credit amount', v_i USING ERRCODE = '22023';
        END IF;
        CONTINUE WHEN v_dr = 0 AND v_cr = 0;
        side := CASE WHEN v_dr > 0 THEN 'DEBIT' ELSE 'CREDIT' END;
        amount_agorot := GREATEST(v_dr, v_cr);
      ELSE  -- SIGNED_AMOUNT (CSV/XLSX side codes are parsed exactly like fixed-width ones)
        v_amt := ledger._r4r_parse_amount(f->>'amount_col', v_scale, false, v_i);
        IF v_sign = 'SIGNED_AMOUNT' THEN
          CONTINUE WHEN v_amt = 0;
          side := CASE WHEN v_amt > 0 THEN 'DEBIT' ELSE 'CREDIT' END;
          amount_agorot := abs(v_amt);
        ELSE
          v_side := ledger._r4r_clean(f->>'side_col');
          side := CASE WHEN v_sign = 'SIDE_CODE_DC' THEN CASE upper(v_side) WHEN 'D' THEN 'DEBIT' WHEN 'C' THEN 'CREDIT' END
                       ELSE CASE v_side WHEN '1' THEN 'DEBIT' WHEN '2' THEN 'CREDIT' END END;
          IF side IS NULL THEN
            RAISE EXCEPTION 'PAYROLL_SIDE_CODE_INVALID: row %: side code "%" is not valid for %', v_i, v_side, v_sign USING ERRCODE = '22023';
          END IF;
          IF v_amt < 0 THEN
            RAISE EXCEPTION 'PAYROLL_AMOUNT_INVALID: row %: side-coded amounts are unsigned', v_i USING ERRCODE = '22023';
          END IF;
          CONTINUE WHEN v_amt = 0;
          amount_agorot := v_amt;
        END IF;
      END IF;
      RETURN NEXT;
    END LOOP;
    RETURN;
  END IF;

  -- fixed width: TXT_FIXED / MOVEIN ('2' movement records) / FNC ('D' detail records)
  IF p_text IS NULL THEN RAISE EXCEPTION 'PAYROLL_FILE_EMPTY: % template needs p_file_text', v_fmt USING ERRCODE = '22023'; END IF;
  -- the free-text description may be right-trimmed by the vendor, so it does not count towards the minimum length
  SELECT max((s->>'start')::int + (s->>'length')::int - 1) INTO v_minlen
    FROM jsonb_each(v_sl) e(k2, s) WHERE e.k2 <> 'description_col';
  v_lines := regexp_split_to_array(regexp_replace(p_text, '^﻿', ''), E'\r?\n');
  FOREACH v_line IN ARRAY v_lines LOOP
    v_i := v_i + 1;
    CONTINUE WHEN v_i <= v_hdr;
    CONTINUE WHEN btrim(v_line) = '';
    IF v_sl ? 'record_type' THEN
      v_rtype := substr(v_line, (v_sl->'record_type'->>'start')::int, (v_sl->'record_type'->>'length')::int);
      CONTINUE WHEN v_fmt = 'MOVEIN' AND v_rtype <> '2';
      CONTINUE WHEN v_fmt = 'FNC' AND v_rtype <> 'D';
    END IF;
    IF length(v_line) < v_minlen THEN
      RAISE EXCEPTION 'PAYROLL_FIXED_LINE_TOO_SHORT: line % has % characters, slices need %', v_i, length(v_line), v_minlen
        USING ERRCODE = '22023';
    END IF;
    f := '{}'::jsonb;
    FOR k, ref IN SELECT * FROM jsonb_each(v_sl) LOOP
      f := f || jsonb_build_object(k, substr(v_line, (ref->>'start')::int, (ref->>'length')::int));
    END LOOP;
    row_no := v_i;
    component_key := ledger._r4r_clean(f->>'component_key');
    IF COALESCE(component_key, '') = '' THEN
      RAISE EXCEPTION 'PAYROLL_COMPONENT_KEY_MISSING: line % has no component key', v_i USING ERRCODE = '22023';
    END IF;
    gl_code := NULLIF(ledger._r4r_clean(f->>'gl_code_col'), '');
    dimension_code := NULLIF(ledger._r4r_clean(f->>'dimension_col'), '');
    description := NULLIF(ledger._r4r_clean(f->>'description_col'), '');
    IF v_visual THEN description := ledger._r4r_visual_to_logical(description); END IF;
    line_date := CASE WHEN f ? 'date_col' THEN ledger._r4r_parse_date(f->>'date_col', p_map->>'date_format', v_i) END;
    IF v_sign = 'SEPARATE_DEBIT_CREDIT' THEN
      v_dr := ledger._r4r_parse_amount(f->>'debit_col', v_scale, true, v_i);
      v_cr := ledger._r4r_parse_amount(f->>'credit_col', v_scale, true, v_i);
      IF v_dr > 0 AND v_cr > 0 THEN
        RAISE EXCEPTION 'PAYROLL_IMPORT_BOTH_SIDES: line % has both a debit and a credit amount', v_i USING ERRCODE = '22023';
      END IF;
      CONTINUE WHEN v_dr = 0 AND v_cr = 0;
      side := CASE WHEN v_dr > 0 THEN 'DEBIT' ELSE 'CREDIT' END;
      amount_agorot := GREATEST(v_dr, v_cr);
    ELSE
      v_amt := ledger._r4r_parse_amount(f->>'amount_col', v_scale, true, v_i);
      IF v_sign = 'SIGNED_AMOUNT' THEN
        CONTINUE WHEN v_amt = 0;
        side := CASE WHEN v_amt > 0 THEN 'DEBIT' ELSE 'CREDIT' END;
        amount_agorot := abs(v_amt);
      ELSE
        v_side := ledger._r4r_clean(f->>'side_col');
        side := CASE WHEN v_sign = 'SIDE_CODE_DC' THEN CASE upper(v_side) WHEN 'D' THEN 'DEBIT' WHEN 'C' THEN 'CREDIT' END
                     ELSE CASE v_side WHEN '1' THEN 'DEBIT' WHEN '2' THEN 'CREDIT' END END;
        IF side IS NULL THEN
          RAISE EXCEPTION 'PAYROLL_SIDE_CODE_INVALID: line %: side code "%" is not valid for %', v_i, v_side, v_sign USING ERRCODE = '22023';
        END IF;
        IF v_amt < 0 THEN
          RAISE EXCEPTION 'PAYROLL_AMOUNT_INVALID: line %: side-coded amounts are unsigned', v_i USING ERRCODE = '22023';
        END IF;
        CONTINUE WHEN v_amt = 0;
        amount_agorot := v_amt;
      END IF;
    END IF;
    RETURN NEXT;
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------------------
-- §5 the hand-off hook (STUB) — Pack D replaces the body; signature and payload are the contract
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_payroll_import_handoff(p_tenant_id UUID, p_payload JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_id UUID;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  INSERT INTO ledger.r4r_payroll_import_staging (tenant_id, template_id, file_sha256, payload, staged_by)
  VALUES (p_tenant_id, (p_payload->>'template_id')::uuid, decode(p_payload->>'file_sha256_hex', 'hex'), p_payload,
          (p_payload->'batch'->>'created_by')::uuid)
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;
COMMENT ON FUNCTION ledger.r4_payroll_import_handoff(UUID, JSONB) IS
$c$REG-13 -> Pack D hand-off (STUB: stages into r4r_payroll_import_staging and returns the staging id).
Pack D replaces the body to create the DRAFT #47 batch + #66 lines and returns the payroll_batches.id.
Called only by r4_import_payroll_file() after full validation; payload (payload_version "R4_PAYROLL_IMPORT_V1"):
{
  "payload_version": "R4_PAYROLL_IMPORT_V1",
  "template_id": uuid, "template_code": text, "vendor": text, "file_format": text,
  "file_sha256_hex": 64 hex chars,
  "batch": {            -- 1:1 with payroll_batches (#47) insertable columns; status DRAFT implied
    "fiscal_period_id": uuid, "payroll_year": int, "payroll_month": int, "batch_kind": text, "batch_seq": int,
    "source_payroll_system": text (= vendor), "employee_count": int,
    "gross_wages_agorot", "employer_ni_agorot", "employee_ni_agorot", "employee_health_agorot",
    "employee_income_tax_102_agorot", "employer_pension_agorot", "employee_pension_agorot",
    "employer_severance_agorot", "employee_study_fund_agorot", "employer_study_fund_agorot",
    "employee_loan_3t_agorot", "other_deductions_agorot": bigint (agorot),
    "other_deductions_gl_account_id": uuid|null, "net_wages_payable_agorot": bigint, "created_by": uuid
  },
  "lines": [ {          -- 1:1 with payroll_batch_lines (#66) insertable columns + source trace
    "line_seq": int (1..n), "payroll_component": text, "gl_account_id": uuid, "dimension_value_id": uuid|null,
    "employee_loan_id": uuid|null (set iff EMPLOYEE_LOAN_3T), "side": "DEBIT"|"CREDIT", "amount_agorot": bigint > 0,
    "description": text(<=60)|null,
    "source_row_no": int, "source_component_key": text, "source_gl_code": text|null, "source_dimension_code": text|null
  } ],
  "totals": { "debit_agorot": bigint, "credit_agorot": bigint, "line_count": int }
}
Guaranteed before the call: #47 CHECK (gross - employee deductions = net), SUM(DEBIT) = SUM(CREDIT), and the
side-aware #66 rules of trg_payroll_batch_lines_balance_and_header_reconcile.$c$;

-- ---------------------------------------------------------------------------
-- §6 import / validation RPC
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_import_payroll_file(
  p_tenant_id     UUID,
  p_template_code TEXT,
  p_header        JSONB,           -- {fiscal_period_id, payroll_year, payroll_month, batch_kind?, batch_seq?,
                                   --  employee_count, file_sha256_hex, employee_loan_id_by_gl_account?}
  p_file_text     TEXT  DEFAULT NULL,
  p_xlsx_rows     JSONB DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor  UUID;
  v_tpl    ledger.payroll_import_templates%ROWTYPE;
  v_map    jsonb;
  v_err    text[];
  v_sha    bytea;
  v_year   int;
  v_month  int;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  r        RECORD;
  v_comp   text;
  v_gl     uuid;
  v_glno   text;
  v_dim    uuid;
  v_loan   uuid;
  v_lines  jsonb := '[]'::jsonb;
  v_seq    int := 0;
  v_dr     jsonb := '{}'::jsonb;   -- component -> debit sum
  v_cr     jsonb := '{}'::jsonb;   -- component -> credit sum
  v_tdr    bigint := 0;
  v_tcr    bigint := 0;
  c        text;
  d        bigint;
  cr       bigint;
  v_other  bigint;
  v_other_gl uuid;
  v_batch  jsonb;
  v_n      int;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);

  SELECT * INTO v_tpl FROM ledger.payroll_import_templates
   WHERE tenant_id = p_tenant_id AND template_code = p_template_code;
  IF NOT FOUND OR NOT v_tpl.is_active THEN
    RAISE EXCEPTION 'PAYROLL_TEMPLATE_UNKNOWN: no active template % for this tenant', p_template_code USING ERRCODE = '22023';
  END IF;
  v_map := v_tpl.column_map_jsonb;
  v_err := ledger.r4_validate_payroll_column_map(v_map);       -- defence in depth (the row trigger already validated)
  IF cardinality(v_err) > 0 THEN
    RAISE EXCEPTION 'PAYROLL_COLUMN_MAP_INVALID: %', array_to_string(v_err, '; ') USING ERRCODE = '23514';
  END IF;

  -- header
  IF COALESCE(p_header->>'file_sha256_hex', '') !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'PAYROLL_FILE_SHA256_REQUIRED: file_sha256_hex must be 64 hex characters' USING ERRCODE = '22023';
  END IF;
  v_sha := decode(p_header->>'file_sha256_hex', 'hex');
  v_year := (p_header->>'payroll_year')::int;
  v_month := (p_header->>'payroll_month')::int;
  IF v_year IS NULL OR v_month IS NULL OR v_month NOT BETWEEN 1 AND 12
     OR COALESCE((p_header->>'employee_count')::int, -1) < 0 THEN
    RAISE EXCEPTION 'PAYROLL_HEADER_INVALID: payroll_year, payroll_month (1..12) and employee_count (>= 0) are required'
      USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = (p_header->>'fiscal_period_id')::uuid;
  IF NOT FOUND OR v_fp.period_kind <> 'REGULAR' OR make_date(v_year, v_month, 1) NOT BETWEEN v_fp.start_date AND v_fp.end_date THEN
    RAISE EXCEPTION 'PAYROLL_PERIOD_MISMATCH: fiscal period does not cover %-%', v_year, lpad(v_month::text, 2, '0')
      USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.payroll_batches b WHERE b.tenant_id = p_tenant_id AND b.file_sha256 = v_sha AND b.status <> 'REVERSED')
     OR EXISTS (SELECT 1 FROM ledger.r4r_payroll_import_staging s WHERE s.tenant_id = p_tenant_id AND s.file_sha256 = v_sha) THEN
    RAISE EXCEPTION 'PAYROLL_IMPORT_DUPLICATE_FILE: this file (sha256 %) was already imported', p_header->>'file_sha256_hex'
      USING ERRCODE = '23505';
  END IF;

  -- parse + map + resolve
  FOR r IN SELECT * FROM ledger._r4r_payroll_parse(v_map, p_file_text, p_xlsx_rows) ORDER BY row_no LOOP
    v_comp := v_map->'component_code_map'->>r.component_key;
    IF v_comp IS NULL THEN
      RAISE EXCEPTION 'PAYROLL_UNKNOWN_COMPONENT_KEY: row %: key "%" is not in the template component_code_map', r.row_no, r.component_key
        USING ERRCODE = '23514';
    END IF;
    IF r.line_date IS NOT NULL AND date_trunc('month', r.line_date) <> make_date(v_year, v_month, 1) THEN
      RAISE EXCEPTION 'PAYROLL_LINE_DATE_OUT_OF_PERIOD: row % is dated %, outside %-%', r.row_no, r.line_date, v_year, lpad(v_month::text, 2, '0')
        USING ERRCODE = '23514';
    END IF;
    -- GL: the file's account code first (leading zeros ignored), else the template's component_gl_map_jsonb
    v_glno := COALESCE(r.gl_code, v_tpl.component_gl_map_jsonb->v_comp->>r.side);
    IF v_glno IS NULL THEN
      RAISE EXCEPTION 'PAYROLL_GL_UNRESOLVED: row %: no account code in the file and no % fallback for % in the template', r.row_no, r.side, v_comp
        USING ERRCODE = '23514';
    END IF;
    SELECT count(*), min(a.id::text)::uuid INTO v_n, v_gl FROM ledger.gl_accounts a
     WHERE a.tenant_id = p_tenant_id AND a.is_active
       AND NULLIF(ltrim(a.account_no, '0'), '') IS NOT DISTINCT FROM NULLIF(ltrim(v_glno, '0'), '');
    IF v_n <> 1 THEN
      RAISE EXCEPTION 'PAYROLL_GL_UNRESOLVED: row %: account code "%" matches % active accounts', r.row_no, v_glno, v_n
        USING ERRCODE = '23514';
    END IF;
    v_dim := NULL;
    IF r.dimension_code IS NOT NULL THEN
      SELECT CASE WHEN count(*) = 1 THEN min(dv.id::text)::uuid END INTO v_dim FROM ledger.dimension_values dv
       WHERE dv.tenant_id = p_tenant_id AND dv.is_active AND dv.value_code = r.dimension_code;
    END IF;
    v_loan := NULL;
    IF v_comp = 'EMPLOYEE_LOAN_3T' THEN
      v_loan := NULLIF(p_header->'employee_loan_id_by_gl_account'->>v_glno, '')::uuid;
      IF v_loan IS NULL THEN
        SELECT CASE WHEN count(*) = 1 THEN min(l.id::text)::uuid END INTO v_loan FROM ledger.loans l
         WHERE l.tenant_id = p_tenant_id AND l.principal_gl_account_id = v_gl AND l.status = 'ACTIVE'
           AND l.loan_kind = 'EMPLOYEE_LOAN_3T';
      ELSIF NOT EXISTS (SELECT 1 FROM ledger.loans l WHERE l.tenant_id = p_tenant_id AND l.id = v_loan AND l.principal_gl_account_id = v_gl
                        AND l.loan_kind = 'EMPLOYEE_LOAN_3T' AND l.status = 'ACTIVE') THEN
        RAISE EXCEPTION 'PAYROLL_LOAN_3T_UNRESOLVED: row %: loan % is not this tenant''s loan on account %', r.row_no, v_loan, v_glno
          USING ERRCODE = '23514';
      END IF;
      IF v_loan IS NULL THEN
        RAISE EXCEPTION 'PAYROLL_LOAN_3T_UNRESOLVED: row %: no single active employee loan on account %', r.row_no, v_glno
          USING ERRCODE = '23514';
      END IF;
    END IF;
    v_seq := v_seq + 1;
    v_lines := v_lines || jsonb_build_object(
      'line_seq', v_seq, 'payroll_component', v_comp, 'gl_account_id', v_gl, 'dimension_value_id', v_dim,
      'employee_loan_id', v_loan, 'side', r.side, 'amount_agorot', r.amount_agorot,
      'description', left(r.description, 60), 'source_row_no', r.row_no, 'source_component_key', r.component_key,
      'source_gl_code', r.gl_code, 'source_dimension_code', r.dimension_code);
    IF r.side = 'DEBIT' THEN
      v_dr := jsonb_set(v_dr, ARRAY[v_comp], to_jsonb(COALESCE((v_dr->>v_comp)::bigint, 0) + r.amount_agorot));
      v_tdr := v_tdr + r.amount_agorot;
    ELSE
      v_cr := jsonb_set(v_cr, ARRAY[v_comp], to_jsonb(COALESCE((v_cr->>v_comp)::bigint, 0) + r.amount_agorot));
      v_tcr := v_tcr + r.amount_agorot;
    END IF;
    IF v_comp = 'OTHER_DEDUCTION' THEN
      IF v_other_gl IS NOT NULL AND v_other_gl <> v_gl THEN
        RAISE EXCEPTION 'PAYROLL_IMPORT_SIDE_INVALID: OTHER_DEDUCTION lines must share one GL account (#47 has one other_deductions_gl_account_id)'
          USING ERRCODE = '23514';
      END IF;
      v_other_gl := v_gl;
    END IF;
  END LOOP;
  IF v_seq = 0 THEN
    RAISE EXCEPTION 'PAYROLL_FILE_EMPTY: no payroll movement in the file' USING ERRCODE = '22023';
  END IF;

  -- side-aware reconciliation (same rules as Pack D's trg_payroll_batch_lines_balance_and_header_reconcile)
  FOREACH c IN ARRAY ARRAY['GROSS_WAGES','NET_WAGES','EMPLOYER_NI','EMPLOYEE_NI','EMPLOYEE_HEALTH','INCOME_TAX_102','EMPLOYER_PENSION',
                           'EMPLOYEE_PENSION','EMPLOYER_SEVERANCE','EMPLOYEE_STUDY_FUND','EMPLOYER_STUDY_FUND','EMPLOYEE_LOAN_3T','OTHER_DEDUCTION'] LOOP
    d := COALESCE((v_dr->>c)::bigint, 0);
    cr := COALESCE((v_cr->>c)::bigint, 0);
    IF c = 'GROSS_WAGES' AND cr <> 0 THEN
      RAISE EXCEPTION 'PAYROLL_IMPORT_SIDE_INVALID: GROSS_WAGES is debit-only (credit % agorot)', cr USING ERRCODE = '23514';
    ELSIF c LIKE 'EMPLOYER\_%' AND d <> cr THEN
      RAISE EXCEPTION 'PAYROLL_IMPORT_EMPLOYER_SIDE_MISMATCH: % expense DR % <> liability CR % agorot', c, d, cr USING ERRCODE = '23514';
    ELSIF (c LIKE 'EMPLOYEE\_%' OR c IN ('INCOME_TAX_102','NET_WAGES')) AND d <> 0 THEN
      RAISE EXCEPTION 'PAYROLL_IMPORT_SIDE_INVALID: % is credit-only (debit % agorot)', c, d USING ERRCODE = '23514';
    ELSIF c = 'OTHER_DEDUCTION' AND d <> 0 AND cr <> 0 THEN
      RAISE EXCEPTION 'PAYROLL_IMPORT_SIDE_INVALID: OTHER_DEDUCTION must be all-credit (deduction) or all-debit (negative deduction)'
        USING ERRCODE = '23514';
    END IF;
  END LOOP;
  IF COALESCE((v_dr->>'GROSS_WAGES')::bigint, 0) = 0 THEN
    RAISE EXCEPTION 'PAYROLL_IMPORT_NO_GROSS: the file has no GROSS_WAGES debit' USING ERRCODE = '23514';
  END IF;
  IF v_tdr <> v_tcr THEN
    RAISE EXCEPTION 'PAYROLL_IMPORT_UNBALANCED: debits % <> credits % agorot', v_tdr, v_tcr USING ERRCODE = '23514';
  END IF;
  v_other := COALESCE((v_cr->>'OTHER_DEDUCTION')::bigint, 0) - COALESCE((v_dr->>'OTHER_DEDUCTION')::bigint, 0);

  v_batch := jsonb_build_object(
    'fiscal_period_id', v_fp.id, 'payroll_year', v_year, 'payroll_month', v_month,
    'batch_kind', COALESCE(p_header->>'batch_kind', 'REGULAR'), 'batch_seq', COALESCE((p_header->>'batch_seq')::int, 1),
    'source_payroll_system', v_tpl.vendor_name, 'employee_count', (p_header->>'employee_count')::int,
    'gross_wages_agorot',             COALESCE((v_dr->>'GROSS_WAGES')::bigint, 0),
    'employer_ni_agorot',             COALESCE((v_dr->>'EMPLOYER_NI')::bigint, 0),
    'employee_ni_agorot',             COALESCE((v_cr->>'EMPLOYEE_NI')::bigint, 0),
    'employee_health_agorot',         COALESCE((v_cr->>'EMPLOYEE_HEALTH')::bigint, 0),
    'employee_income_tax_102_agorot', COALESCE((v_cr->>'INCOME_TAX_102')::bigint, 0),
    'employer_pension_agorot',        COALESCE((v_dr->>'EMPLOYER_PENSION')::bigint, 0),
    'employee_pension_agorot',        COALESCE((v_cr->>'EMPLOYEE_PENSION')::bigint, 0),
    'employer_severance_agorot',      COALESCE((v_dr->>'EMPLOYER_SEVERANCE')::bigint, 0),
    'employee_study_fund_agorot',     COALESCE((v_cr->>'EMPLOYEE_STUDY_FUND')::bigint, 0),
    'employer_study_fund_agorot',     COALESCE((v_dr->>'EMPLOYER_STUDY_FUND')::bigint, 0),
    'employee_loan_3t_agorot',        COALESCE((v_cr->>'EMPLOYEE_LOAN_3T')::bigint, 0),
    'other_deductions_agorot',        v_other,
    'other_deductions_gl_account_id', CASE WHEN v_other <> 0 THEN v_other_gl END,
    'net_wages_payable_agorot',       COALESCE((v_cr->>'NET_WAGES')::bigint, 0),
    'created_by', v_actor);

  -- #47 CHECK, evaluated here so the hand-off can never carry an unbalanced header
  IF (v_batch->>'gross_wages_agorot')::bigint - (v_batch->>'employee_income_tax_102_agorot')::bigint
     - (v_batch->>'employee_ni_agorot')::bigint - (v_batch->>'employee_health_agorot')::bigint
     - (v_batch->>'employee_pension_agorot')::bigint - (v_batch->>'employee_study_fund_agorot')::bigint
     - (v_batch->>'employee_loan_3t_agorot')::bigint - v_other <> (v_batch->>'net_wages_payable_agorot')::bigint THEN
    RAISE EXCEPTION 'PAYROLL_IMPORT_HEADER_MISMATCH: gross - employee deductions <> net wages payable' USING ERRCODE = '23514';
  END IF;
  IF (v_batch->>'net_wages_payable_agorot')::bigint < 0 THEN
    RAISE EXCEPTION 'PAYROLL_IMPORT_HEADER_MISMATCH: net wages payable is negative' USING ERRCODE = '23514';
  END IF;

  RETURN ledger.r4_payroll_import_handoff(p_tenant_id, jsonb_build_object(
    'payload_version', 'R4_PAYROLL_IMPORT_V1',
    'template_id', v_tpl.id, 'template_code', v_tpl.template_code, 'vendor', v_tpl.vendor_name,
    'file_format', v_tpl.file_format, 'file_sha256_hex', lower(p_header->>'file_sha256_hex'),
    'batch', v_batch, 'lines', v_lines,
    'totals', jsonb_build_object('debit_agorot', v_tdr, 'credit_agorot', v_tcr, 'line_count', v_seq)));
END;
$$;

-- ---------------------------------------------------------------------------
-- §7 reconcile_payroll_statutory_due_dates (REG-13, read-only): 15/16/19 business-day due dates of the
--     two payroll obligations against Ring 3 statutory_tax_payments (WHT_102_SUPPLIER is never touched)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.reconcile_payroll_statutory_due_dates(p_tenant_id UUID, p_tax_year INTEGER, p_tax_month INTEGER)
RETURNS TABLE (tax_kind TEXT, statutory_payment_id UUID, due_day_rule SMALLINT, expected_due_date DATE,
               recorded_due_date DATE, reconcile_status TEXT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_code CHAR(6);
  k      TEXT;
  r      RECORD;
  v_found boolean;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_tax_month NOT BETWEEN 1 AND 12 OR p_tax_year NOT BETWEEN 2000 AND 2100 THEN
    RAISE EXCEPTION 'PAYROLL_HEADER_INVALID: tax year/month out of range' USING ERRCODE = '22023';
  END IF;
  v_code := lpad(p_tax_year::text, 4, '0') || lpad(p_tax_month::text, 2, '0');
  FOREACH k IN ARRAY ARRAY['WHT_102_PAYROLL','SOCIAL_SECURITY'] LOOP
    v_found := false;
    FOR r IN SELECT stp.id, stp.due_day_rule, stp.due_date FROM ledger.statutory_tax_payments stp
              WHERE stp.tenant_id = p_tenant_id AND stp.tax_kind = k AND stp.report_period_code = v_code ORDER BY stp.id LOOP
      v_found := true;
      tax_kind := k; statutory_payment_id := r.id; due_day_rule := r.due_day_rule; recorded_due_date := r.due_date;
      IF r.due_day_rule NOT IN (15, 16, 19) THEN
        expected_due_date := NULL; reconcile_status := 'RULE_NOT_PAYROLL';
      ELSE
        expected_due_date := ledger._r3_tax_due_date(p_tenant_id, v_code, r.due_day_rule);
        reconcile_status := CASE WHEN expected_due_date = r.due_date THEN 'MATCH' ELSE 'MISMATCH' END;
      END IF;
      RETURN NEXT;
    END LOOP;
    IF NOT v_found THEN
      tax_kind := k; statutory_payment_id := NULL; due_day_rule := 15; recorded_due_date := NULL;
      expected_due_date := ledger._r3_tax_due_date(p_tenant_id, v_code, 15::smallint);
      reconcile_status := 'MISSING';
      RETURN NEXT;
    END IF;
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------------------
-- §8 ownership + grants
-- ---------------------------------------------------------------------------
ALTER FUNCTION ledger._r4r_tg_append_only() OWNER TO il_erp_guard;
ALTER FUNCTION ledger._r4r_json_is_int(jsonb, numeric, numeric) OWNER TO il_erp_guard;
ALTER FUNCTION ledger.r4_validate_payroll_column_map(jsonb) OWNER TO il_erp_guard;
ALTER FUNCTION ledger.tg_r4r_payroll_template_guard() OWNER TO il_erp_guard;
ALTER FUNCTION ledger._r4r_payroll_builtin_templates() OWNER TO il_erp_guard;
ALTER FUNCTION ledger.r4_seed_payroll_import_templates(UUID) OWNER TO il_erp_guard;
ALTER FUNCTION ledger._r4r_clean(text) OWNER TO il_erp_guard;
ALTER FUNCTION ledger._r4r_visual_to_logical(text) OWNER TO il_erp_guard;
ALTER FUNCTION ledger._r4r_csv_records(text, text) OWNER TO il_erp_guard;
ALTER FUNCTION ledger._r4r_parse_amount(text, int, boolean, int) OWNER TO il_erp_guard;
ALTER FUNCTION ledger._r4r_parse_date(text, text, int) OWNER TO il_erp_guard;
ALTER FUNCTION ledger._r4r_payroll_parse(jsonb, text, jsonb) OWNER TO il_erp_guard;
ALTER FUNCTION ledger.r4_payroll_import_handoff(UUID, JSONB) OWNER TO il_erp_guard;
ALTER FUNCTION ledger.r4_import_payroll_file(UUID, TEXT, JSONB, TEXT, JSONB) OWNER TO il_erp_guard;
ALTER FUNCTION ledger.reconcile_payroll_statutory_due_dates(UUID, INTEGER, INTEGER) OWNER TO il_erp_guard;

REVOKE ALL ON FUNCTION ledger._r4r_tg_append_only(), ledger._r4r_json_is_int(jsonb, numeric, numeric),
  ledger.r4_validate_payroll_column_map(jsonb), ledger.tg_r4r_payroll_template_guard(),
  ledger._r4r_payroll_builtin_templates(), ledger.r4_seed_payroll_import_templates(UUID),
  ledger._r4r_clean(text), ledger._r4r_visual_to_logical(text), ledger._r4r_csv_records(text, text),
  ledger._r4r_parse_amount(text, int, boolean, int), ledger._r4r_parse_date(text, text, int),
  ledger._r4r_payroll_parse(jsonb, text, jsonb), ledger.r4_payroll_import_handoff(UUID, JSONB),
  ledger.r4_import_payroll_file(UUID, TEXT, JSONB, TEXT, JSONB),
  ledger.reconcile_payroll_statutory_due_dates(UUID, INTEGER, INTEGER) FROM PUBLIC;

-- trigger functions: every role that may write the guarded tables
GRANT EXECUTE ON FUNCTION ledger._r4r_tg_append_only(), ledger.tg_r4r_payroll_template_guard(),
  ledger.r4_validate_payroll_column_map(jsonb), ledger._r4r_json_is_int(jsonb, numeric, numeric)
  TO il_erp_guard, il_erp_owner, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.r4_seed_payroll_import_templates(UUID), ledger.r4_import_payroll_file(UUID, TEXT, JSONB, TEXT, JSONB),
  ledger.reconcile_payroll_statutory_due_dates(UUID, INTEGER, INTEGER) TO il_erp_tier3_post, il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger.reconcile_payroll_statutory_due_dates(UUID, INTEGER, INTEGER) TO il_erp_cpa_auditor;
GRANT EXECUTE ON FUNCTION ledger.r4_payroll_import_handoff(UUID, JSONB) TO il_erp_guard;

-- belt and braces (spec §1.2): no ledger function is executable by PUBLIC
DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT p.oid::regprocedure AS sig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND has_function_privilege('public', p.oid, 'EXECUTE') LOOP
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', r.sig);
  END LOOP;
END $$;
