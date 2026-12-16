-- ============================================================================
-- 0550 — Fiscal year: one guarded writer for ledger.fiscal_years + ledger.fiscal_periods.
--
-- A live tenant needs fiscal year N+1 before the first document dated 1 January N+1. Until now only the history loader
-- and the test harnesses created fiscal years, with a raw INSERT (il_erp_tier3_post held DML on both tables).
--
-- ledger.open_fiscal_year(p_tenant_id, p_tax_year)
--   guard: ledger.l6_guard('ledger.tenant_settings') (WRITE, the same code as the other tier3 setup writers).
--   The actor is the bound TIER3_POST user (ledger._r3_actor).
--   One call creates, in one transaction:
--     - the fiscal_years row: tax_year, 1 Jan .. 31 Dec, status OPEN;
--     - 15 fiscal_periods, all gl_status OPEN, vat_status OPEN (the row shape of the history loader):
--         seq 0      OPENING     YYYY-00  1 Jan .. 1 Jan     no VAT report period
--         seq 1..12  REGULAR     YYYY-MM  the calendar month  vat_report_period by the tenant's vat_filing_frequency
--         seq 13     ADJUSTMENT  YYYY-13  31 Dec .. 31 Dec   no VAT report period (CPA adjustments)
--         seq 14     CLOSING     YYYY-14  31 Dec .. 31 Dec   no VAT report period (close_fiscal_year posts here)
--     - VAT report periods: there is no VAT period table; a VAT period is fiscal_periods.vat_report_period.
--         MONTHLY:   month m -> YYYYMM of m.
--         BIMONTHLY: months 2k-1 and 2k -> YYYYMM of month 2k (report 202602 = January + February; as tests/ring3).
--   It refuses when:
--     - the request tenant is not p_tenant_id (TENANT_CONTEXT_MISMATCH);
--     - p_tax_year is outside 2000..2100 (FISCAL_YEAR_BAD_YEAR);
--     - the tenant has fiscal years and p_tax_year is above the latest + 1 (FISCAL_YEAR_GAP: open the years between first);
--     - the tenant has fiscal years and p_tax_year is below the latest and does not exist (FISCAL_YEAR_NOT_NEXT:
--       only the next year is opened; earlier years come from the history load);
--     - the latest fiscal year does not end on 31 Dec of its tax year (FISCAL_YEAR_NOT_CALENDAR: the new year would
--       not follow it day after day).
--   A tenant with no fiscal year opens any first year (the history loader opens its first archive year this way).
--   The same year again answers UNCHANGED and writes nothing, when the year has exactly the 15 periods above (kind, seq,
--   code, dates and VAT report period; gl_status / vat_status are not compared: close and lock change them). A year
--   that exists with another shape is refused (FISCAL_YEAR_SHAPE_MISMATCH); this writer never repairs a year.
--   A new year writes the audit event FISCAL_YEAR_OPENED.
-- Migration 0551 revokes the direct DML of il_erp_tier3_post on fiscal_years / fiscal_periods, so this function is the
-- only way a runtime role creates a fiscal year. The period status writers (close_period, reopen_period, lock_vat_period,
-- close_fiscal_year) are SECURITY DEFINER (il_erp_guard) and unchanged.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.open_fiscal_year(p_tenant_id uuid, p_tax_year integer)
 RETURNS TABLE (fiscal_year_id uuid, outcome text, periods integer)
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
  SELECT t.vat_filing_frequency INTO v_freq FROM ledger.tenants t WHERE t.id = p_tenant_id FOR UPDATE;
  IF v_freq IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: tenant %', p_tenant_id USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_fy FROM ledger.fiscal_years y WHERE y.tenant_id = p_tenant_id AND y.tax_year = p_tax_year FOR UPDATE;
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
ALTER FUNCTION ledger.open_fiscal_year(uuid, integer) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.open_fiscal_year(uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.open_fiscal_year(uuid, integer) TO il_erp_tier3_post;
