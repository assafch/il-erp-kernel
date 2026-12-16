-- ============================================================================
-- 0612 — BH-25: two overlapping requests that call open_fiscal_year or create_document_series queue, not deadlock.
--
-- Defect: begin_request() INSERTs into ledger.request_context. Its foreign key to ledger.tenants takes FOR KEY SHARE
-- on the tenant row. Both writers then took FOR UPDATE on the same row ("Rank 1: one writer at a time per tenant").
-- FOR UPDATE conflicts with FOR KEY SHARE, so two overlapping requests of one tenant each waited for the other:
-- 40P01 deadlock instead of UNCHANGED (0550 / 0530 headers).
-- Fix: the tenant row lock is FOR NO KEY UPDATE. It does not conflict with FOR KEY SHARE (request_context and the other
-- foreign keys), and it still conflicts with itself, so the writers of one tenant still run one at a time: the second
-- request waits for the first, then reads its result (UNCHANGED for the same year / series). Neither writer changes a
-- key column of ledger.tenants. The same holds for two row locks taken after it:
--   - open_fiscal_year: the existing fiscal_years row (periods and journal entries hold KEY SHARE on it by foreign key);
--   - create_document_series: the default series rows it un-defaults (documents hold KEY SHARE on them).
-- The gap-free numbering locks (document_series_counters, sequence_counters) are not touched.
-- Same pattern, not changed here (other owners): _iam_record_mode_transition, iam_commit_access_review,
-- iam_commit_change_set, seal_migration, set_tenant_lifecycle_status.
-- Every CREATE OR REPLACE starts from pg_get_functiondef on a freshly migrated DB (0551 state); owner (il_erp_guard),
-- grants, SECURITY DEFINER and search_path stay.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.open_fiscal_year(p_tenant_id uuid, p_tax_year integer)
 RETURNS TABLE(fiscal_year_id uuid, outcome text, periods integer)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant uuid := ledger.current_tenant_id();
  v_actor      uuid;
  v_freq       text;
  v_fy         ledger.fiscal_years;
  v_last       ledger.fiscal_years;
  v_diff       integer;
  v_n          integer;
  v_id         uuid;
  v_vat        text[];
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');   -- 0550: WRITE (fiscal years are tenant setup)
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_tax_year IS NULL OR p_tax_year NOT BETWEEN 2000 AND 2100 THEN
    RAISE EXCEPTION 'FISCAL_YEAR_BAD_YEAR: % (2000..2100)', p_tax_year USING ERRCODE = '22023';
  END IF;

  -- Rank 1: one writer at a time per tenant (the next-year check reads all years of the tenant)
  SELECT t.vat_filing_frequency INTO v_freq FROM ledger.tenants t WHERE t.id = p_tenant_id FOR NO KEY UPDATE;   -- 0612 (BH-25)
  IF v_freq IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: tenant %', p_tenant_id USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_fy FROM ledger.fiscal_years y WHERE y.tenant_id = p_tenant_id AND y.tax_year = p_tax_year FOR NO KEY UPDATE;   -- 0612
  IF v_fy.id IS NOT NULL THEN
    -- the same year again: UNCHANGED only when it has exactly the 15 periods this writer creates
    WITH sk AS (
      SELECT k.kind, k.seq, k.code, k.vrp, k.s, k.e
        FROM (
          SELECT 'OPENING'::text kind, 0 seq, make_date(p_tax_year, 1, 1) s, make_date(p_tax_year, 1, 1) e, NULL::text vrp,
                 p_tax_year::text || '-00' code
          UNION ALL
          SELECT 'REGULAR', m, make_date(p_tax_year, m, 1), (make_date(p_tax_year, m, 1) + interval '1 month - 1 day')::date,
                 p_tax_year::text || lpad((CASE WHEN v_freq = 'BIMONTHLY' THEN m + m % 2 ELSE m END)::text, 2, '0'),
                 p_tax_year::text || '-' || lpad(m::text, 2, '0')
            FROM generate_series(1, 12) m
          UNION ALL
          SELECT 'ADJUSTMENT', 13, make_date(p_tax_year, 12, 31), make_date(p_tax_year, 12, 31), NULL, p_tax_year::text || '-13'
          UNION ALL
          SELECT 'CLOSING', 14, make_date(p_tax_year, 12, 31), make_date(p_tax_year, 12, 31), NULL, p_tax_year::text || '-14'
        ) k
    ), have AS (
      SELECT fp.period_kind kind, fp.period_seq::int seq, fp.period_code::text code, fp.vat_report_period::text vrp,
             fp.start_date s, fp.end_date e
        FROM ledger.fiscal_periods fp
       WHERE fp.tenant_id = p_tenant_id AND fp.fiscal_year_id = v_fy.id
    )
    SELECT (SELECT count(*) FROM (SELECT * FROM sk EXCEPT SELECT * FROM have) a)
         + (SELECT count(*) FROM (SELECT * FROM have EXCEPT SELECT * FROM sk) b)
         + (SELECT abs(count(*) - 15) FROM have)
      INTO v_diff;
    IF v_diff = 0 AND v_fy.start_date = make_date(p_tax_year, 1, 1) AND v_fy.end_date = make_date(p_tax_year, 12, 31) THEN
      fiscal_year_id := v_fy.id;
      outcome := 'UNCHANGED';
      periods := 15;
      RETURN NEXT;
      RETURN;
    END IF;
    RAISE EXCEPTION 'FISCAL_YEAR_SHAPE_MISMATCH: fiscal year % exists (% .. %) but its periods differ from the 15 periods of a % year (% rows differ); this writer does not repair a year',
      p_tax_year, v_fy.start_date, v_fy.end_date, v_freq, v_diff USING ERRCODE = '23514';
  END IF;

  -- a new year: only the next one after the latest year of the tenant (any year when the tenant has none)
  SELECT * INTO v_last FROM ledger.fiscal_years y WHERE y.tenant_id = p_tenant_id ORDER BY y.tax_year DESC LIMIT 1;
  IF v_last.id IS NOT NULL THEN
    IF p_tax_year > v_last.tax_year + 1 THEN
      RAISE EXCEPTION 'FISCAL_YEAR_GAP: the latest fiscal year is %; open % first', v_last.tax_year, v_last.tax_year + 1
        USING ERRCODE = '22023';
    END IF;
    IF p_tax_year < v_last.tax_year THEN
      RAISE EXCEPTION 'FISCAL_YEAR_NOT_NEXT: the latest fiscal year is %; only % can be opened', v_last.tax_year, v_last.tax_year + 1
        USING ERRCODE = '22023';
    END IF;
    IF v_last.end_date <> make_date(v_last.tax_year, 12, 31) THEN
      RAISE EXCEPTION 'FISCAL_YEAR_NOT_CALENDAR: fiscal year % ends % (not 31 Dec); % would not follow it day after day',
        v_last.tax_year, v_last.end_date, p_tax_year USING ERRCODE = '22023';
    END IF;
  END IF;

  INSERT INTO ledger.fiscal_years (tenant_id, tax_year, start_date, end_date, status)
  VALUES (p_tenant_id, p_tax_year, make_date(p_tax_year, 1, 1), make_date(p_tax_year, 12, 31), 'OPEN')
  RETURNING id INTO v_id;

  INSERT INTO ledger.fiscal_periods (tenant_id, fiscal_year_id, period_kind, period_seq, period_code, vat_report_period,
                                     start_date, end_date, gl_status)
  SELECT p_tenant_id, v_id, k.kind, k.seq, k.code, k.vrp, k.s, k.e, 'OPEN'
    FROM (
      SELECT 'OPENING'::text kind, 0 seq, p_tax_year::text || '-00' code, NULL::text vrp,
             make_date(p_tax_year, 1, 1) s, make_date(p_tax_year, 1, 1) e
      UNION ALL
      SELECT 'REGULAR', m, p_tax_year::text || '-' || lpad(m::text, 2, '0'),
             p_tax_year::text || lpad((CASE WHEN v_freq = 'BIMONTHLY' THEN m + m % 2 ELSE m END)::text, 2, '0'),
             make_date(p_tax_year, m, 1), (make_date(p_tax_year, m, 1) + interval '1 month - 1 day')::date
        FROM generate_series(1, 12) m
      UNION ALL
      SELECT 'ADJUSTMENT', 13, p_tax_year::text || '-13', NULL, make_date(p_tax_year, 12, 31), make_date(p_tax_year, 12, 31)
      UNION ALL
      SELECT 'CLOSING', 14, p_tax_year::text || '-14', NULL, make_date(p_tax_year, 12, 31), make_date(p_tax_year, 12, 31)
    ) k
   ORDER BY k.seq;
  GET DIAGNOSTICS v_n = ROW_COUNT;

  SELECT array_agg(DISTINCT fp.vat_report_period::text ORDER BY fp.vat_report_period::text) INTO v_vat
    FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = p_tenant_id AND fp.fiscal_year_id = v_id AND fp.vat_report_period IS NOT NULL;

  PERFORM ledger.append_audit_event(p_tenant_id, 'FISCAL_YEAR_OPENED', 'fiscal_years', v_id, v_actor, NULL, NULL,
    jsonb_build_object('tax_year', p_tax_year, 'start_date', make_date(p_tax_year, 1, 1), 'end_date', make_date(p_tax_year, 12, 31),
                       'periods', v_n, 'vat_filing_frequency', v_freq, 'vat_report_periods', to_jsonb(v_vat),
                       'previous_tax_year', v_last.tax_year));
  fiscal_year_id := v_id;
  outcome := 'INSERTED';
  periods := v_n;
  RETURN NEXT;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.create_document_series(p_tenant_id uuid, p_doc_type text, p_series_code text, p_prefix text, p_padding_width integer, p_continue_after bigint, p_make_default boolean, p_series_purpose text DEFAULT 'STANDARD'::text)
 RETURNS TABLE(series_id uuid, outcome text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant uuid := ledger.current_tenant_id();
  v_actor      uuid;
  v_prefix     text := COALESCE(p_prefix, '');
  v_start      bigint := COALESCE(p_continue_after, 0);
  v_purpose    text := COALESCE(p_series_purpose, 'STANDARD');
  v_sealed     timestamptz;
  v_pattern    text;
  v_max        numeric;
  v_evidence   boolean;
  s            ledger.document_series;
  o            ledger.document_series;
  v_id         uuid;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');   -- 0530: WRITE (document series are tenant settings)
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_doc_type IS NULL OR p_doc_type !~ '^[0-9]{3}$' THEN
    RAISE EXCEPTION 'SERIES_BAD_DOC_TYPE: %', p_doc_type USING ERRCODE = '22023';
  END IF;
  IF p_series_code IS NULL OR p_series_code !~ '^[A-Za-z0-9_-]{1,10}$' THEN
    RAISE EXCEPTION 'SERIES_BAD_CODE: %', p_series_code USING ERRCODE = '22023';
  END IF;
  IF v_prefix !~ '^[A-Za-z0-9]{0,5}$' THEN
    RAISE EXCEPTION 'SERIES_BAD_PREFIX: %', v_prefix USING ERRCODE = '22023';
  END IF;
  IF p_padding_width IS NULL OR p_padding_width NOT BETWEEN 4 AND 12 THEN
    RAISE EXCEPTION 'SERIES_BAD_PADDING: % (4..12)', p_padding_width USING ERRCODE = '22023';
  END IF;
  IF v_purpose NOT IN ('STANDARD', 'NON_SALE_DELIVERY', 'B2C_POS', 'CONSOLIDATED', 'MANUAL_BOOK_MIRROR') THEN
    RAISE EXCEPTION 'SERIES_BAD_PURPOSE: %', v_purpose USING ERRCODE = '22023';
  END IF;
  IF v_start < 0 THEN
    RAISE EXCEPTION 'SERIES_BAD_START: continue_after % < 0', v_start USING ERRCODE = '22023';
  END IF;
  IF (v_start + 1)::numeric >= power(10::numeric, p_padding_width) THEN
    RAISE EXCEPTION 'SERIES_PADDING_TOO_SMALL: number % does not fit % digits', v_start + 1, p_padding_width USING ERRCODE = '22023';
  END IF;

  -- one writer at a time per tenant: the checks below read all series and documents of the tenant
  PERFORM 1 FROM ledger.tenants t WHERE t.id = p_tenant_id FOR NO KEY UPDATE;   -- 0612 (BH-25)
  SELECT t.migration_sealed_at INTO v_sealed FROM ledger.tenants t WHERE t.id = p_tenant_id;

  -- same code: UNCHANGED when it is the same series, else refused
  SELECT * INTO s FROM ledger.document_series x
   WHERE x.tenant_id = p_tenant_id AND x.series_code = p_series_code AND x.fiscal_year_id IS NULL;
  IF s.id IS NOT NULL THEN
    IF s.doc_type = p_doc_type AND s.prefix = v_prefix AND s.padding_width = p_padding_width
       AND s.series_purpose = v_purpose AND s.numbering_starts_after = v_start AND s.is_active
       AND (NOT p_make_default OR s.is_default) THEN
      series_id := s.id;
      outcome := 'UNCHANGED';
      RETURN NEXT;
      RETURN;
    END IF;
    RAISE EXCEPTION 'SERIES_CODE_TAKEN: series code % is held by series % (doc type %, prefix "%", padding %, start %)',
      p_series_code, s.id, s.doc_type, s.prefix, s.padding_width, s.numbering_starts_after USING ERRCODE = '23505';
  END IF;

  IF v_start > 0 AND v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'SERIES_SEED_AFTER_SEAL: a series continues a legacy series only before the migration seal (sealed %); start at 1', v_sealed
      USING ERRCODE = '42501';
  END IF;

  -- two series overlap when one prefix starts with the other and the rest of the longer one is digits only
  SELECT * INTO o FROM ledger.document_series x
   WHERE x.tenant_id = p_tenant_id
     AND ((left(x.prefix, length(v_prefix)) = v_prefix AND substr(x.prefix, length(v_prefix) + 1) ~ '^[0-9]*$')
       OR (left(v_prefix, length(x.prefix)) = x.prefix AND substr(v_prefix, length(x.prefix) + 1) ~ '^[0-9]*$'))
   ORDER BY x.id LIMIT 1;
  IF o.id IS NOT NULL THEN
    RAISE EXCEPTION 'SERIES_PREFIX_OVERLAP: prefix "%" overlaps series % (doc type %, prefix "%")', v_prefix, o.series_code, o.doc_type, o.prefix
      USING ERRCODE = '23505';
  END IF;

  -- the number format of this series: prefix || exactly padding_width digits
  v_pattern := '^' || v_prefix || '[0-9]{' || p_padding_width || '}$';
  SELECT max(substr(d.doc_no, length(v_prefix) + 1)::numeric),
         bool_or(d.import_batch_id IS NOT NULL AND substr(d.doc_no, length(v_prefix) + 1)::numeric = v_start)
    INTO v_max, v_evidence
    FROM ledger.documents d
   WHERE d.tenant_id = p_tenant_id AND d.doc_no ~ v_pattern;
  IF v_max IS NOT NULL AND v_max > v_start THEN
    RAISE EXCEPTION 'SERIES_NUMBER_COLLISION: a document already holds number % in format "%" + % digits (series would start after %)',
      v_max, v_prefix, p_padding_width, v_start USING ERRCODE = '23505';
  END IF;
  IF v_start > 0 AND NOT COALESCE(v_evidence, false) THEN
    RAISE EXCEPTION 'SERIES_SEED_NO_EVIDENCE: no imported document holds number % in format "%" + % digits', v_start, v_prefix, p_padding_width
      USING ERRCODE = '22023';
  END IF;

  IF p_make_default THEN
    FOR o IN SELECT * FROM ledger.document_series x
              WHERE x.tenant_id = p_tenant_id AND x.doc_type = p_doc_type AND x.series_purpose = v_purpose
                AND x.fiscal_year_id IS NULL AND x.branch_id IS NULL AND x.is_default AND x.is_active
              FOR NO KEY UPDATE LOOP   -- 0612
      UPDATE ledger.document_series SET is_default = false WHERE tenant_id = p_tenant_id AND id = o.id;
      PERFORM ledger.append_audit_event(p_tenant_id, 'DOCUMENT_SERIES_DEFAULT_MOVED', 'document_series', o.id, v_actor, NULL, NULL,
        jsonb_build_object('doc_type', p_doc_type, 'from_series_code', o.series_code, 'to_series_code', p_series_code));
    END LOOP;
  END IF;

  INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width,
                                      last_number, numbering_starts_after, is_default, is_active)
  VALUES (p_tenant_id, p_doc_type, p_series_code, v_purpose, v_prefix, p_padding_width, v_start, v_start,
          COALESCE(p_make_default, false), true)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'DOCUMENT_SERIES_CREATED', 'document_series', v_id, v_actor, NULL, NULL,
    jsonb_build_object('doc_type', p_doc_type, 'series_code', p_series_code, 'series_purpose', v_purpose, 'prefix', v_prefix,
                       'padding_width', p_padding_width, 'numbering_starts_after', v_start,
                       'is_default', COALESCE(p_make_default, false)));
  series_id := v_id;
  outcome := 'INSERTED';
  RETURN NEXT;
END;
$function$;
