-- ============================================================================
-- 0670 — BH-43: one CPA report output holds one fiscal period (compliance matrix C-05; ring 1 ledger spec §5).
--
-- The console report views number their rows, pages and the end marker per (tenant_id, period_from, period_to). Fiscal
-- period 13 (ADJUSTMENT) and period 14 (CLOSING) of a year have the same dates (31 December to 31 December), so the two
-- periods came out as one output: period 13 had row_no 1..N, rows_total 2N and no end marker; period 14 had rows N+1..2N
-- and the only marker. Each account showed twice in that one output.
--
-- Fix: the views that are built per fiscal period number per (tenant_id, period_from, period_to, period_code).
-- period_code is unique per tenant (fiscal_periods_tenant_id_period_code_key), so each fiscal period is its own output
-- with row_no 1..n, its own pages and its own end marker on its last row.
--   * v_trial_balance, v_account_ledger_report: all period kinds; periods 13 and 14 collide (the defect).
--   * v_pcn874_workpaper: one output per fiscal period of its GL / VAT facts. A posted line on a VAT account in period 13
--     (an ADJUSTING entry) and in period 14 (the history year-change bridge, entry_mode YEAR_END_CLOSE) gives the same
--     collision. Its output had no column that names the fiscal period (vat_report_period is NULL for 13 and 14), so
--     period_code is added at the END of its column list (the other columns keep their names, types and order).
--   * v_open_format_m100: REGULAR periods only; the exclusion constraint fiscal_periods_tenant_id_daterange_excl keeps
--     their dates apart, so the new key gives the same numbering. It takes the same rule so that every per-period view
--     has one output key.
-- The views cut per fiscal year, tax year, calendar month or as of today are not per fiscal period and stay as they are.
--
-- Built from pg_get_viewdef(oid) of the live views (0660), with search_path = pg_catalog. Only the window partitions
-- change (and, for v_pcn874_workpaper, the period_code column carried through its CTEs to its last column). The row
-- values, the row order inside an output (BH-02), the balances brought forward (BH-01), the end-marker text (BH-33) and
-- the six Annex E header columns stay as they are.
-- CREATE OR REPLACE VIEW keeps the owner (il_erp_owner) and the grants; security_invoker is stated again.
-- Guard: each expected text must occur in the live definition exactly as often as 0660 wrote it (a view that another
-- migration changed in between fails this migration instead of being overwritten); after the replace the live definition
-- must equal the expected one through the same parse and deparse, and the ACL, options, owner and columns must stay.
-- ============================================================================

RESET ROLE;
SET LOCAL search_path = pg_catalog;

CREATE TEMP TABLE bh43_views_before ON COMMIT DROP AS
SELECT c.oid, c.relname::text AS relname, c.relowner, c.relacl::text AS relacl, c.reloptions,
       pg_get_viewdef(c.oid) AS live_def, NULL::text AS expected_def,
       (SELECT array_agg(a.attname::text || ' ' || format_type(a.atttypid, a.atttypmod) ORDER BY a.attnum)
          FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped) AS cols
  FROM pg_class c
 WHERE c.relnamespace = 'ledger'::regnamespace AND c.relkind = 'v'
   AND c.relname IN ('v_trial_balance', 'v_account_ledger_report', 'v_open_format_m100', 'v_pcn874_workpaper');

DO $$
DECLARE
  r record;
  v_def text;
  -- [view, old text, new text, occurrences of the old text in the live definition]
  v_edits text[][] := ARRAY[
    ['v_trial_balance', 'PARTITION BY b.tenant_id, b.period_from, b.period_to', 'PARTITION BY b.tenant_id, b.period_from, b.period_to, b.period_code', '2'],
    ['v_account_ledger_report', 'PARTITION BY b.tenant_id, b.period_from, b.period_to', 'PARTITION BY b.tenant_id, b.period_from, b.period_to, b.period_code', '2'],
    ['v_open_format_m100', 'PARTITION BY b.tenant_id, b.period_from, b.period_to', 'PARTITION BY b.tenant_id, b.period_from, b.period_to, b.period_code', '2'],
    ['v_pcn874_workpaper', E'            (fp.vat_report_period)::text AS vat_report_period,\n',
       E'            (fp.vat_report_period)::text AS vat_report_period,\n            (fp.period_code)::text AS period_code,\n', '1'],
    ['v_pcn874_workpaper', E'            b.vat_report_period,\n', E'            b.vat_report_period,\n            b.period_code,\n', '1'],
    ['v_pcn874_workpaper', 'PARTITION BY b.tenant_id, b.period_from, b.period_to', 'PARTITION BY b.tenant_id, b.period_from, b.period_to, b.period_code', '2'],
    ['v_pcn874_workpaper', E'    n.gl_gate_status\n   FROM (numbered n', E'    n.gl_gate_status,\n    n.period_code\n   FROM (numbered n', '1']];
  i integer;
  v_n integer;
BEGIN
  IF (SELECT count(*) FROM bh43_views_before) <> 4 THEN
    RAISE EXCEPTION '0670: expected the 4 per-fiscal-period report views, found %', (SELECT array_agg(relname) FROM bh43_views_before);
  END IF;
  FOR r IN SELECT * FROM bh43_views_before ORDER BY relname LOOP
    v_def := r.live_def;
    -- the old partition (and nothing else in the old shape) must be there exactly as 0660 wrote it
    IF strpos(v_def, 'b.period_from, b.period_to, b.period_code') > 0 THEN
      RAISE EXCEPTION '0670: % already partitions by the fiscal period', r.relname;
    END IF;
    FOR i IN 1 .. array_length(v_edits, 1) LOOP
      CONTINUE WHEN v_edits[i][1] <> r.relname;
      v_n := (length(v_def) - length(replace(v_def, v_edits[i][2], ''))) / length(v_edits[i][2]);
      IF v_n <> v_edits[i][4]::integer THEN
        RAISE EXCEPTION '0670: % holds % times, not %: %', r.relname, v_n, v_edits[i][4], v_edits[i][2];
      END IF;
      v_def := replace(v_def, v_edits[i][2], v_edits[i][3]);
    END LOOP;
    IF v_def = r.live_def THEN
      RAISE EXCEPTION '0670: no edit for %', r.relname;
    END IF;
    UPDATE bh43_views_before SET expected_def = v_def WHERE oid = r.oid;
    EXECUTE format('CREATE OR REPLACE VIEW ledger.%I WITH (security_invoker = true) AS %s', r.relname, rtrim(v_def, E'; \n'));
  END LOOP;
END
$$;

-- the replace changed the partitions (and the pcn874 period_code column) only, and kept security_invoker, the owner,
-- the grants and every existing column
DO $$
DECLARE
  r record;
  v_expected text;
  v_cols text[];
BEGIN
  FOR r IN SELECT b.relname, b.expected_def, pg_get_viewdef(c.oid) AS live_def, b.relacl, c.relacl::text AS live_acl,
                  b.reloptions, c.reloptions AS live_options, b.relowner, c.relowner AS live_owner, b.cols,
                  (SELECT array_agg(a.attname::text || ' ' || format_type(a.atttypid, a.atttypmod) ORDER BY a.attnum)
                     FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped) AS live_cols,
                  has_table_privilege('public', c.oid, 'SELECT') AS pub
             FROM bh43_views_before b JOIN pg_class c ON c.oid = b.oid LOOP
    EXECUTE 'CREATE TEMP VIEW bh43_expected AS ' || rtrim(r.expected_def, E'; \n');
    v_expected := pg_get_viewdef('pg_temp.bh43_expected'::regclass);
    EXECUTE 'DROP VIEW pg_temp.bh43_expected';
    IF r.live_def IS DISTINCT FROM v_expected THEN
      RAISE EXCEPTION '0670: % differs from its expected definition', r.relname;
    END IF;
    v_cols := CASE WHEN r.relname = 'v_pcn874_workpaper' THEN r.cols || 'period_code text'::text ELSE r.cols END;
    IF r.live_cols IS DISTINCT FROM v_cols THEN
      RAISE EXCEPTION '0670: % changed its columns: %', r.relname, r.live_cols;
    END IF;
    IF r.live_acl IS DISTINCT FROM r.relacl OR r.live_options IS DISTINCT FROM r.reloptions OR r.live_owner <> r.relowner
       OR NOT ('security_invoker=true' = ANY (r.live_options)) OR pg_get_userbyid(r.live_owner) <> 'il_erp_owner' OR r.pub THEN
      RAISE EXCEPTION '0670: % lost security_invoker, its owner or its grants', r.relname;
    END IF;
  END LOOP;
END
$$;
