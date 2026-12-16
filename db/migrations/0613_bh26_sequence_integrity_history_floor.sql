-- ============================================================================
-- 0613 — BH-26: check_sequence_integrity counts imported (history) rows the same way on both sides of the comparison.
--
-- Defect: on a cut-over tenant the check reported ANOMALY_DETECTED for numbers that are complete:
--   - a document series that holds imported documents (the type-800 opening stock: the importer finalizes them, so they
--     hold kernel series numbers 1..n and carry import_batch_id): imported documents were left out of the actual count,
--     but the expected range started at numbering_starts_after + 1 (0), so 1..n counted as gaps;
--   - the tenant permanent record sequence: the same for imported documents that hold a permanent_record_seq;
--   - journal entry numbers: imported entries keep their legacy entry_no (import_journal_entry) and the JE counter
--     continues after the highest one. Imported entries were left out of the actual count, but the expected range
--     started at 1, so every number below the first live entry counted as a gap.
-- Rule: C-02 (gap-free numbering check); 0530 header (series continue the legacy numbers).
--
-- Fix: each of the three checks has a history floor = the highest number held by an imported row (import_batch_id set;
-- documents not DRAFT) in that sequence, below the first live number of the sequence; 0 when there is none. A row flagged
-- as imported but numbered above the first live number (e.g. a flagged row written after the seal) does not move the
-- floor: it stays out of the actual count, inside the expected range, and reads as a gap (fail closed). The expected range starts after
-- GREATEST(the declared start, the floor):
--   (a) series: GREATEST(numbering_starts_after, MAX(doc_no_numeric of the imported documents of the series)) + 1;
--   (b) permanent record seq: MAX(permanent_record_seq of the imported documents) + 1;
--   (c) journal entries: MAX(entry_no of the imported entries) + 1.
-- Imported rows stay out of the actual count and out of the gap sample (the sample of (b) left them in before).
-- The import window closes at the migration seal (the first live document or entry), so every live number is above the
-- floor. A live number at or below the floor is still counted and makes the check ANOMALY_DETECTED. A gap or a duplicate
-- in the live numbers is still reported, the first live number included (the range starts at floor + 1, not at the
-- first live number). A tenant with no imported rows has floor 0: the result is the same as before.
-- Starts from pg_get_functiondef on a freshly migrated DB (0551 state); owner (il_erp_guard), grants, SECURITY DEFINER
-- and search_path stay.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.check_sequence_integrity(p_tenant_id uuid)
 RETURNS TABLE(sequence_kind text, series_label text, expected_count bigint, actual_count bigint, gap_count bigint, duplicate_count bigint, min_number bigint, max_number bigint, status text, sample_anomalies bigint[])
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_prs_floor  BIGINT;
  v_je_floor   BIGINT;
BEGIN
  PERFORM ledger.l6_guard('reports.integrity_checks');   -- L6 phase 2 (S1): READ
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- 0613 (BH-26): the history floors of (b) and (c): the highest number an imported row holds below the first live
  -- number of the sequence (0: no history). An imported row numbered above the first live number does not move the
  -- floor: it stays out of the actual count, inside the expected range, so it reads as a gap (fail closed).
  SELECT COALESCE(MAX(d.permanent_record_seq), 0)::BIGINT INTO v_prs_floor
    FROM ledger.documents d
   WHERE d.tenant_id = p_tenant_id
     AND d.status <> 'DRAFT'
     AND d.permanent_record_seq IS NOT NULL
     AND d.import_batch_id IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM ledger.documents l
                      WHERE l.tenant_id = p_tenant_id
                        AND l.status <> 'DRAFT'
                        AND l.import_batch_id IS NULL
                        AND l.permanent_record_seq < d.permanent_record_seq);
  SELECT COALESCE(MAX(je.entry_no), 0)::BIGINT INTO v_je_floor
    FROM ledger.journal_entries je
   WHERE je.tenant_id = p_tenant_id
     AND je.entry_no IS NOT NULL
     AND je.import_batch_id IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM ledger.journal_entries l
                      WHERE l.tenant_id = p_tenant_id
                        AND l.status = 'POSTED'
                        AND l.import_batch_id IS NULL
                        AND l.entry_no < je.entry_no);

  -- (a) Every document_series: expected range = start + 1 .. GREATEST(MAX(issued), ds.last_number), where start =
  --     GREATEST(numbering_starts_after, the highest number of an imported document of the series)
  --     (0530: a series that continues a legacy series starts after the legacy last number, not at 1;
  --      0613: imported documents of the series, e.g. the type-800 opening stock, are history below the live range)
  RETURN QUERY
  WITH series_floor AS (
    SELECT d.series_id, MAX(d.doc_no_numeric)::BIGINT AS imported_max
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id
       AND d.series_id IS NOT NULL
       AND d.status <> 'DRAFT'
       AND d.doc_no_numeric IS NOT NULL
       AND d.import_batch_id IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM ledger.documents l
                        WHERE l.tenant_id = p_tenant_id
                          AND l.series_id = d.series_id
                          AND l.status <> 'DRAFT'
                          AND l.import_batch_id IS NULL
                          AND l.doc_no_numeric < d.doc_no_numeric)
     GROUP BY d.series_id
  ),
  series_nums AS (
    SELECT
      ds.id AS series_id,
      ds.doc_type || ':' || ds.series_code AS label,
      ds.last_number::BIGINT AS counter_last,
      GREATEST(ds.numbering_starts_after::BIGINT, COALESCE(sf.imported_max, 0))::BIGINT AS starts_after,
      d.doc_no_numeric AS num
    FROM ledger.document_series ds
    LEFT JOIN series_floor sf
      ON sf.series_id = ds.id
    LEFT JOIN ledger.documents d
      ON d.tenant_id = ds.tenant_id
     AND d.series_id = ds.id
     AND d.status <> 'DRAFT'
     AND d.doc_no_numeric IS NOT NULL
     AND d.import_batch_id IS NULL
    WHERE ds.tenant_id = p_tenant_id
  ),
  series_stats AS (
    SELECT
      series_id,
      label,
      MAX(counter_last)::BIGINT AS counter_last,
      MAX(starts_after)::BIGINT AS starts_after,
      COUNT(num)::BIGINT AS actual_cnt,
      COUNT(DISTINCT num)::BIGINT AS distinct_cnt,
      MIN(num)::BIGINT AS min_n,
      MAX(num)::BIGINT AS max_n,
      GREATEST(COALESCE(MAX(num), 0), MAX(counter_last))::BIGINT AS expected_max
    FROM series_nums
    GROUP BY series_id, label
  ),
  series_gaps AS (
    SELECT
      ss.series_id,
      CASE
        WHEN ss.expected_max <= ss.starts_after THEN ARRAY[]::BIGINT[]
        ELSE COALESCE((
          SELECT array_agg(m.g ORDER BY m.g)
            FROM (
              SELECT g
                FROM generate_series(ss.starts_after + 1, ss.expected_max) AS g
               WHERE NOT EXISTS (
                 SELECT 1 FROM series_nums sn WHERE sn.series_id = ss.series_id AND sn.num = g
               )
               ORDER BY g
               LIMIT 20
            ) m
        ), ARRAY[]::BIGINT[])
      END AS missing_arr
    FROM series_stats ss
  )
  SELECT
    'DOCUMENT_SERIES'::TEXT,
    ss.label,
    GREATEST(ss.expected_max - ss.starts_after, 0)::BIGINT,
    ss.actual_cnt,
    GREATEST(ss.expected_max - ss.starts_after - ss.distinct_cnt, 0)::BIGINT,
    (ss.actual_cnt - ss.distinct_cnt)::BIGINT,
    ss.min_n,
    ss.expected_max,
    CASE
      WHEN ss.expected_max <= ss.starts_after AND ss.actual_cnt = 0 THEN 'EMPTY_OK'
      WHEN ss.expected_max - ss.starts_after = ss.distinct_cnt AND ss.actual_cnt = ss.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    sg.missing_arr
  FROM series_stats ss
  JOIN series_gaps sg ON sg.series_id = ss.series_id

  UNION ALL

  -- (b) Tenant-wide Permanent Record Sequence (documents.permanent_record_seq: floor + 1 .. GREATEST(MAX, counter))
  SELECT
    'PERMANENT_RECORD_SEQ'::TEXT,
    'TENANT_PERMANENT_FILE'::TEXT,
    GREATEST(ps.expected_max - v_prs_floor, 0)::BIGINT,
    ps.actual_cnt,
    GREATEST(ps.expected_max - v_prs_floor - ps.distinct_cnt, 0)::BIGINT,
    (ps.actual_cnt - ps.distinct_cnt)::BIGINT,
    ps.min_n,
    ps.expected_max,
    CASE
      WHEN ps.expected_max <= v_prs_floor AND ps.actual_cnt = 0 THEN 'EMPTY_OK'
      WHEN ps.expected_max - v_prs_floor = ps.distinct_cnt AND ps.actual_cnt = ps.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    CASE
      WHEN ps.expected_max <= v_prs_floor THEN ARRAY[]::BIGINT[]
      ELSE COALESCE((
        SELECT array_agg(m.g ORDER BY m.g)
          FROM (
            SELECT g
              FROM generate_series(v_prs_floor + 1, ps.expected_max) AS g
             WHERE NOT EXISTS (
               SELECT 1 FROM ledger.documents d2
                WHERE d2.tenant_id = p_tenant_id
                  AND d2.status <> 'DRAFT'
                  AND d2.import_batch_id IS NULL
                  AND d2.permanent_record_seq = g
             )
             ORDER BY g
             LIMIT 20
          ) m
      ), ARRAY[]::BIGINT[])
    END
  FROM (
    SELECT
      COUNT(d.permanent_record_seq)::BIGINT AS actual_cnt,
      COUNT(DISTINCT d.permanent_record_seq)::BIGINT AS distinct_cnt,
      MIN(d.permanent_record_seq)::BIGINT AS min_n,
      GREATEST(
        COALESCE(MAX(d.permanent_record_seq), 0),
        COALESCE((SELECT c.last_seq FROM ledger.tenant_permanent_record_counters c WHERE c.tenant_id = p_tenant_id), 0)
      )::BIGINT AS expected_max
    FROM ledger.documents d
    WHERE d.tenant_id = p_tenant_id
      AND d.status <> 'DRAFT'
      AND d.permanent_record_seq IS NOT NULL
      AND d.import_batch_id IS NULL
  ) ps

  UNION ALL

  -- (c) Journal entries tenant-wide monotonic entry_no integrity (floor + 1 .. GREATEST(MAX(entry_no), sequence_counters['JE']))
  SELECT
    'JOURNAL_ENTRIES'::TEXT,
    'ALL'::TEXT,
    GREATEST(je_s.expected_max - v_je_floor, 0)::BIGINT,
    je_s.actual_cnt,
    GREATEST(je_s.expected_max - v_je_floor - je_s.distinct_cnt, 0)::BIGINT,
    (je_s.actual_cnt - je_s.distinct_cnt)::BIGINT,
    je_s.min_n,
    je_s.expected_max,
    CASE
      WHEN je_s.expected_max <= v_je_floor AND je_s.actual_cnt = 0 THEN 'EMPTY_OK'
      WHEN je_s.expected_max - v_je_floor = je_s.distinct_cnt AND je_s.actual_cnt = je_s.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    CASE
      WHEN je_s.expected_max <= v_je_floor THEN ARRAY[]::BIGINT[]
      ELSE COALESCE((
        SELECT array_agg(m.g ORDER BY m.g)
          FROM (
            SELECT g
              FROM generate_series(v_je_floor + 1, je_s.expected_max) AS g
             WHERE NOT EXISTS (
               SELECT 1 FROM ledger.journal_entries je2
                WHERE je2.tenant_id = p_tenant_id
                  AND je2.status = 'POSTED'
                  AND je2.import_batch_id IS NULL
                  AND je2.entry_no = g
             )
             ORDER BY g
             LIMIT 20
          ) m
      ), ARRAY[]::BIGINT[])
    END
  FROM (
    SELECT
      COUNT(je.entry_no)::BIGINT AS actual_cnt,
      COUNT(DISTINCT je.entry_no)::BIGINT AS distinct_cnt,
      MIN(je.entry_no)::BIGINT AS min_n,
      GREATEST(
        COALESCE(MAX(je.entry_no), 0),
        COALESCE((SELECT sc.last_value FROM ledger.sequence_counters sc WHERE sc.tenant_id = p_tenant_id AND sc.scope_key = 'JE'), 0)
      )::BIGINT AS expected_max
    FROM ledger.journal_entries je
    WHERE je.tenant_id = p_tenant_id
      AND je.status = 'POSTED'
      AND je.entry_no IS NOT NULL
      AND je.import_batch_id IS NULL
  ) je_s;
END;
$function$;
