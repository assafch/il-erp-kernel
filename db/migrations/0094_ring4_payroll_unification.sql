-- 0094_ring4_payroll_unification.sql
-- Ring 4 v1.4 REG-13: ONE payroll import path and ONE reconcile function (spec §5.2 #1, §5.3 #45).
--
--   import  : ledger.r4_import_payroll_file() (v1.4 PayrollColumnMapV1, journal-row files, 7 built-in vendors) is the only
--             importer. Its hand-off r4_payroll_import_handoff() was a stub that parked the payload in staging; it now
--             creates the DRAFT #47 payroll_batches row and its #66 lines through set_payroll_batch_lines() (so Pack D's
--             side-aware reconciliation runs), and keeps the raw payload in r4r_payroll_import_staging as the audit
--             trace, linked to the batch. It returns the payroll_batches id.
--             Pack D's column-per-component importer import_payroll_batch() and its template validator
--             (tg_r4d_payroll_template_validate, a contradicting PayrollColumnMapV1) are dropped. Their two checks that the
--             v1.4 guard lacked (pack-off INSERT refusal for every role; unknown GL account in component_gl_map_jsonb)
--             move into tg_r4r_payroll_template_guard.
--   dedupe  : a file is a duplicate while a non-REVERSED batch carries its sha256 (uq_payroll_sha256 backs it);
--             a reversed file may be re-imported, so staging is unique per batch, not per sha256.
--   seq     : batch_seq is taken from the header, else the next free sequence of (year, month, kind).
--   reconcile: reconcile_payroll_statutory_due_dates(uuid, int, int) (spec signature, read-only, auditor-readable) is the
--             one reconcile function. Pack D's writer of the same name (uuid, char(6), smallint), which ACCRUES the
--             statutory_tax_payments rows, is renamed accrue_payroll_statutory_due_dates() — same body, same grants.

RESET ROLE;  -- guard-owned functions are replaced as superuser; ownership and ACLs re-asserted below
SET search_path = pg_catalog, public, ledger;

-- 1 drop the duplicate Pack D import path ------------------------------------------------------------------------
DROP TRIGGER trg_r4d_payroll_template_validate ON ledger.payroll_import_templates;
DROP FUNCTION ledger.tg_r4d_payroll_template_validate();
DROP FUNCTION ledger.import_payroll_batch(uuid, text, smallint, smallint, text, smallint, text, uuid);
DROP FUNCTION ledger._r4d_payroll_amount(text, text, text);

-- 2 the surviving template guard ------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.tg_r4r_payroll_template_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  e  text[];
  k  text;
  v  jsonb;
  sk text;
BEGIN
  -- pack off: refuse a new row for every role, BYPASSRLS il_erp_guard included, before any validator runs
  -- (ported from Pack D's tg_r4d_payroll_template_validate, dropped in 0094)
  IF TG_OP = 'INSERT' AND NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_FINANCE_OPS') THEN
    RAISE EXCEPTION 'R4_PACK_DISABLED: new row violates row-level security policy for table "%" (PACK_FINANCE_OPS is not enabled)', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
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
      -- ported from Pack D: a fallback account must exist in this tenant's chart (leading zeros ignored, as the importer does)
      IF NOT EXISTS (SELECT 1 FROM ledger.gl_accounts a WHERE a.tenant_id = NEW.tenant_id
                        AND NULLIF(ltrim(a.account_no, '0'), '') IS NOT DISTINCT FROM NULLIF(ltrim(v->>sk, '0'), '')) THEN
        RAISE EXCEPTION 'PAYROLL_TEMPLATE_ACCOUNT_UNKNOWN: component_gl_map_jsonb.%.% names unknown account %', k, sk, v->>sk
          USING ERRCODE = '23503';
      END IF;
    END LOOP;
  END LOOP;
  RETURN NEW;
END;
$function$;

-- 3 staging becomes the audit trace of a real batch -----------------------------------------------------------------
ALTER TABLE ledger.r4r_payroll_import_staging ADD COLUMN payroll_batch_id UUID;
ALTER TABLE ledger.r4r_payroll_import_staging
  ADD CONSTRAINT r4r_payroll_import_staging_batch_fkey FOREIGN KEY (tenant_id, payroll_batch_id)
    REFERENCES ledger.payroll_batches (tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT r4r_payroll_import_staging_batch_required CHECK (payroll_batch_id IS NOT NULL) NOT VALID,
  DROP CONSTRAINT r4r_payroll_import_staging_tenant_id_file_sha256_key,
  ADD CONSTRAINT r4r_payroll_import_staging_tenant_batch_key UNIQUE (tenant_id, payroll_batch_id);
CREATE INDEX idx_r4r_payroll_import_staging_sha ON ledger.r4r_payroll_import_staging (tenant_id, file_sha256);
COMMENT ON TABLE ledger.r4r_payroll_import_staging IS
  'REG-13 audit trace of r4_import_payroll_file(): the validated, normalised payload of each imported file, one row per payroll_batches row it created. Append-only.';

CREATE OR REPLACE FUNCTION ledger.r4_payroll_import_handoff(p_tenant_id UUID, p_payload JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  b    JSONB := p_payload->'batch';
  v_id UUID;
  v_n  INTEGER;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  IF p_payload->>'payload_version' IS DISTINCT FROM 'R4_PAYROLL_IMPORT_V1' OR jsonb_typeof(b) IS DISTINCT FROM 'object'
     OR jsonb_typeof(p_payload->'lines') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'PAYROLL_HANDOFF_PAYLOAD_INVALID: expected an R4_PAYROLL_IMPORT_V1 payload with a batch object and a lines array'
      USING ERRCODE = '22023';
  END IF;
  INSERT INTO ledger.payroll_batches (tenant_id, fiscal_period_id, payroll_year, payroll_month, batch_kind, batch_seq, source_payroll_system,
    employee_count, gross_wages_agorot, employer_ni_agorot, employee_ni_agorot, employee_health_agorot, employee_income_tax_102_agorot,
    employer_pension_agorot, employee_pension_agorot, employer_severance_agorot, employee_study_fund_agorot, employer_study_fund_agorot,
    employee_loan_3t_agorot, other_deductions_agorot, other_deductions_gl_account_id, net_wages_payable_agorot, file_sha256, created_by)
  VALUES (p_tenant_id, (b->>'fiscal_period_id')::uuid, (b->>'payroll_year')::smallint, (b->>'payroll_month')::smallint, b->>'batch_kind',
    (b->>'batch_seq')::smallint, b->>'source_payroll_system', (b->>'employee_count')::int, (b->>'gross_wages_agorot')::bigint,
    (b->>'employer_ni_agorot')::bigint, (b->>'employee_ni_agorot')::bigint, (b->>'employee_health_agorot')::bigint,
    (b->>'employee_income_tax_102_agorot')::bigint, (b->>'employer_pension_agorot')::bigint, (b->>'employee_pension_agorot')::bigint,
    (b->>'employer_severance_agorot')::bigint, (b->>'employee_study_fund_agorot')::bigint, (b->>'employer_study_fund_agorot')::bigint,
    (b->>'employee_loan_3t_agorot')::bigint, (b->>'other_deductions_agorot')::bigint, (b->>'other_deductions_gl_account_id')::uuid,
    (b->>'net_wages_payable_agorot')::bigint, decode(p_payload->>'file_sha256_hex', 'hex'), (b->>'created_by')::uuid)
  RETURNING id INTO v_id;
  -- #66 lines through Pack D's own writer: routing + side-aware header reconciliation run here, not in a copy
  v_n := ledger.set_payroll_batch_lines(p_tenant_id, v_id, p_payload->'lines');
  INSERT INTO ledger.r4r_payroll_import_staging (tenant_id, template_id, file_sha256, payload, staged_by, payroll_batch_id)
  VALUES (p_tenant_id, (p_payload->>'template_id')::uuid, decode(p_payload->>'file_sha256_hex', 'hex'),
          p_payload || jsonb_build_object('payroll_batch_id', v_id, 'line_count_written', v_n), (b->>'created_by')::uuid, v_id);
  RETURN v_id;
END;
$$;
COMMENT ON FUNCTION ledger.r4_payroll_import_handoff(UUID, JSONB) IS
  'REG-13 hand-off: creates the DRAFT #47 batch + #66 lines (set_payroll_batch_lines) and the staging audit row; returns payroll_batches.id.';

-- 4 the one importer: dedupe on live batches, next free batch_seq --------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.r4_import_payroll_file(p_tenant_id uuid, p_template_code text, p_header jsonb, p_file_text text DEFAULT NULL::text, p_xlsx_rows jsonb DEFAULT NULL::jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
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
  -- every import now lands in #47, so a live (non-REVERSED) batch is the one duplicate test; a reversed file may be re-imported
  IF EXISTS (SELECT 1 FROM ledger.payroll_batches b WHERE b.tenant_id = p_tenant_id AND b.file_sha256 = v_sha AND b.status <> 'REVERSED') THEN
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
    'batch_kind', COALESCE(p_header->>'batch_kind', 'REGULAR'), 'batch_seq', COALESCE((p_header->>'batch_seq')::int,
                  (SELECT COALESCE(max(pb.batch_seq), 0) + 1 FROM ledger.payroll_batches pb
                    WHERE pb.tenant_id = p_tenant_id AND pb.payroll_year = v_year AND pb.payroll_month = v_month
                      AND pb.batch_kind = COALESCE(p_header->>'batch_kind', 'REGULAR'))),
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
$function$;

-- 5 one reconcile function -------------------------------------------------------------------------------------------
DROP FUNCTION ledger.reconcile_payroll_statutory_due_dates(uuid, character, smallint);
CREATE FUNCTION ledger.accrue_payroll_statutory_due_dates(p_tenant_id uuid, p_report_code character, p_due_day smallint)
 RETURNS TABLE(tax_kind text, amount_due_agorot bigint, due_date date)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_y     SMALLINT := substr(p_report_code, 1, 4)::smallint;
  v_m     SMALLINT := substr(p_report_code, 5, 2)::smallint;
  v_fp    ledger.fiscal_periods%ROWTYPE;
  v_tax   BIGINT;
  v_ss    BIGINT;
  v_due   DATE;
  v_k     RECORD;
  v_old   ledger.statutory_tax_payments%ROWTYPE;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_due_day IS NULL OR p_due_day NOT IN (15, 16, 19) THEN
    RAISE EXCEPTION 'R4D_PAYROLL_DUE_DAY: payroll withholding is due on the 15th, 16th or 19th (got %)', p_due_day USING ERRCODE = '22023';
  END IF;
  v_fp := ledger._r3_period(p_tenant_id, make_date(v_y, v_m, 1));
  PERFORM 1 FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND payroll_year = v_y AND payroll_month = v_m ORDER BY id FOR SHARE;
  SELECT COALESCE(sum(employee_income_tax_102_agorot), 0),
         COALESCE(sum(employer_ni_agorot + employee_ni_agorot + employee_health_agorot), 0) INTO v_tax, v_ss
    FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND payroll_year = v_y AND payroll_month = v_m AND status = 'POSTED';
  v_due := ledger._r3_tax_due_date(p_tenant_id, p_report_code, p_due_day);
  FOR v_k IN SELECT * FROM (VALUES ('WHT_102_PAYROLL', v_tax), ('SOCIAL_SECURITY', v_ss)) x(kind, amt) LOOP
    SELECT * INTO v_old FROM ledger.statutory_tax_payments s
     WHERE s.tenant_id = p_tenant_id AND s.tax_kind = v_k.kind AND s.report_period_code = p_report_code FOR UPDATE;
    IF v_old.id IS NULL THEN
      INSERT INTO ledger.statutory_tax_payments (tenant_id, tax_kind, report_period_code, fiscal_period_id, due_day_rule, due_date,
        amount_due_agorot, status, created_by)
      VALUES (p_tenant_id, v_k.kind, p_report_code, v_fp.id, p_due_day, v_due, v_k.amt, 'ACCRUED', v_actor);
    ELSIF v_old.status IN ('PAID_RECONCILED','CARRIED_FORWARD') THEN
      IF v_old.amount_due_agorot <> v_k.amt THEN
        RAISE EXCEPTION 'R4D_PAYROLL_STATUTORY_PAID: % % is % at % agorot; payroll now gives %', v_k.kind, p_report_code, v_old.status,
          v_old.amount_due_agorot, v_k.amt USING ERRCODE = '55000';
      END IF;
    ELSE
      UPDATE ledger.statutory_tax_payments s
         SET amount_due_agorot = v_k.amt, due_day_rule = p_due_day, due_date = v_due, status = 'ACCRUED', revision = s.revision + 1
       WHERE s.tenant_id = p_tenant_id AND s.id = v_old.id;
    END IF;
    tax_kind := v_k.kind; amount_due_agorot := v_k.amt; due_date := v_due;
    RETURN NEXT;
  END LOOP;
END;
$function$;

-- Pack D's state gate still named the dropped import_payroll_batch() in its refusal text; same body, current name
-- (CREATE OR REPLACE keeps its owner and ACL).
CREATE OR REPLACE FUNCTION ledger.tg_r4d_01_payroll_state_gate()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN COALESCE(NEW, OLD);
  END IF;
  IF TG_TABLE_NAME = 'payroll_batch_lines' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_STATE_RPC_ONLY: payroll lines are written by set_payroll_batch_lines() / r4_import_payroll_file()'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.status <> 'DRAFT' OR EXISTS (SELECT 1 FROM ledger.payroll_batch_lines l
                                          WHERE l.tenant_id = OLD.tenant_id AND l.payroll_batch_id = OLD.id) THEN
      RAISE EXCEPTION 'R4D_PAYROLL_STATE_RPC_ONLY: only an empty DRAFT batch may be deleted' USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW.status <> 'DRAFT' OR (TG_OP = 'UPDATE' AND OLD.status <> 'DRAFT')
     OR num_nonnulls(NEW.payroll_je_id, NEW.reversal_je_id, NEW.approval_token_id,
                     NEW.reversal_approval_token_id, NEW.posted_by, NEW.posted_at,
                     NEW.reversed_by, NEW.reversed_at) > 0 THEN
    RAISE EXCEPTION 'R4D_PAYROLL_STATE_RPC_ONLY: batches are posted / reversed only through post_payroll_batch() / reverse_payroll_batch()'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$function$;

-- ownership / privileges -------------------------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY['ledger.tg_r4r_payroll_template_guard()', 'ledger.r4_payroll_import_handoff(uuid,jsonb)',
                           'ledger.r4_import_payroll_file(uuid,text,jsonb,text,jsonb)',
                           'ledger.accrue_payroll_statutory_due_dates(uuid,character,smallint)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.accrue_payroll_statutory_due_dates(uuid,character,smallint) TO il_erp_tier3_post;
