-- ============================================================================
-- 0530 — Document series: one guarded writer for ledger.document_series.
--
-- A tenant built from a history load has no document series for its live documents (only the 800 series of the pack
-- step). finalize_document then stops with "No active document_series found". Until now only harnesses and local
-- drivers created series, with a raw INSERT.
--
-- New column document_series.numbering_starts_after (default 0, never changes after the INSERT):
--   the series issues numbers numbering_starts_after + 1, + 2, ... A series that continues a legacy series starts after
--   the legacy last number. The seq-guard trigger keeps last_number = numbering_starts_after at INSERT, and refuses any
--   change of numbering_starts_after.
--
-- ledger.create_document_series(tenant, doc_type, series_code, prefix, padding_width, continue_after, make_default,
--                               series_purpose DEFAULT 'STANDARD')
--   guard: ledger.l6_guard('ledger.tenant_settings'). The actor is the bound TIER3_POST user (ledger._r3_actor).
--   It refuses when:
--     - the request tenant is not p_tenant_id;
--     - doc_type is not 3 digits; series_code is not 1-10 of [A-Za-z0-9_-]; prefix is not 0-5 of [A-Za-z0-9];
--       padding_width is not 4..12; series_purpose is unknown; continue_after < 0;
--     - continue_after + 1 does not fit padding_width digits (lpad would cut the number);
--     - continue_after > 0 after the migration seal (SERIES_SEED_AFTER_SEAL): only a cut-over continues a legacy series.
--       After the seal every new series (for example the series of a new year) starts at 1;
--     - continue_after > 0 and no imported document (any doc type) has the number continue_after in this series format
--       (prefix || lpad(n, padding_width)) (SERIES_SEED_NO_EVIDENCE): the seed comes from the loaded history only;
--     - a document of the tenant (any doc type, imported or live) already holds a number above continue_after in this
--       series format (SERIES_NUMBER_COLLISION): the series would issue a doc_no that exists;
--     - another series of the tenant (any doc type) has the same prefix, or one prefix starts with the other and the rest
--       is digits only (SERIES_PREFIX_OVERLAP): the two series could issue the same doc_no;
--     - series_code is taken by a different series (SERIES_CODE_TAKEN).
--   The same series again (same code, doc type, prefix, padding, purpose and start) answers UNCHANGED and writes nothing.
--   make_default: the new series becomes the default of (doc_type, purpose); the old default stays active but is no
--   longer the default (audit DOCUMENT_SERIES_DEFAULT_MOVED). A new series writes the audit event DOCUMENT_SERIES_CREATED.
--   finalize_document picks the default series of the doc type when a draft names no series.
--
-- ledger.retire_document_series(tenant, series_id)
--   guard: ledger.l6_guard('ledger.tenant_settings'). Sets is_active = false and is_default = false. A retired series
--   issues no number again (finalize_document reads active series only). Audit DOCUMENT_SERIES_RETIRED. A retired
--   series answers UNCHANGED.
--
-- ledger.check_sequence_integrity: the DOCUMENT_SERIES rows expect numbering_starts_after + 1 .. last issued number.
-- Everything else in the function is unchanged (copied from 0303).
-- Migration 0531 revokes the direct DML of il_erp_tier3_post on document_series, so these are the only writers.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

ALTER TABLE ledger.document_series
  ADD COLUMN numbering_starts_after BIGINT NOT NULL DEFAULT 0 CHECK (numbering_starts_after >= 0);
ALTER TABLE ledger.document_series
  ADD CONSTRAINT document_series_last_ge_start CHECK (last_number >= numbering_starts_after);

-- seq guard: same rules as 0011, plus the start column (INSERT: last_number = numbering_starts_after; UPDATE: frozen)
CREATE OR REPLACE FUNCTION ledger.tg_document_series_seq_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.last_number <> 0 AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'DOC_SERIES_SEQ_INIT_FORBIDDEN: New document_series must start at last_number = 0 (got %, caller=%)',
        NEW.last_number, current_user
        USING ERRCODE = '42501';
    END IF;
    IF NEW.last_number <> NEW.numbering_starts_after THEN
      RAISE EXCEPTION 'DOC_SERIES_START_MISMATCH: a new document_series starts with last_number = numbering_starts_after (got % and %)',
        NEW.last_number, NEW.numbering_starts_after
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.last_number > OLD.numbering_starts_after THEN
      RAISE EXCEPTION 'DOC_SERIES_DELETE_FORBIDDEN: Cannot delete document_series with issued documents (last_number=%)',
        OLD.last_number
        USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW.numbering_starts_after IS DISTINCT FROM OLD.numbering_starts_after THEN
    RAISE EXCEPTION 'DOC_SERIES_START_FROZEN: document_series.numbering_starts_after never changes (old=%, new=%)',
      OLD.numbering_starts_after, NEW.numbering_starts_after
      USING ERRCODE = '42501';
  END IF;
  IF NEW.last_number IS DISTINCT FROM OLD.last_number THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'DOC_SERIES_SEQ_FORBIDDEN: document_series.last_number may only be incremented by finalize_document() (caller=%)', current_user
        USING ERRCODE = '42501';
    END IF;
    IF NEW.last_number <> OLD.last_number + 1 THEN
      RAISE EXCEPTION 'DOC_SERIES_SEQ_MONOTONIC: document_series.last_number must increment strictly by +1 (old=%, new=%)',
        OLD.last_number, NEW.last_number
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_document_series_seq_guard() OWNER TO il_erp_guard;

CREATE FUNCTION ledger.create_document_series(p_tenant_id uuid, p_doc_type text, p_series_code text, p_prefix text,
                                              p_padding_width integer, p_continue_after bigint, p_make_default boolean,
                                              p_series_purpose text DEFAULT 'STANDARD')
 RETURNS TABLE (series_id uuid, outcome text)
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
  PERFORM 1 FROM ledger.tenants t WHERE t.id = p_tenant_id FOR UPDATE;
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
              FOR UPDATE LOOP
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
ALTER FUNCTION ledger.create_document_series(uuid, text, text, text, integer, bigint, boolean, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.create_document_series(uuid, text, text, text, integer, bigint, boolean, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.create_document_series(uuid, text, text, text, integer, bigint, boolean, text) TO il_erp_tier3_post;

CREATE FUNCTION ledger.retire_document_series(p_tenant_id uuid, p_series_id uuid)
 RETURNS TABLE (series_id uuid, outcome text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant uuid := ledger.current_tenant_id();
  v_actor      uuid;
  s            ledger.document_series;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');   -- 0530: WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO s FROM ledger.document_series x WHERE x.tenant_id = p_tenant_id AND x.id = p_series_id FOR UPDATE;
  IF s.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document series %', p_series_id USING ERRCODE = 'P0002';
  END IF;
  series_id := s.id;
  IF NOT s.is_active THEN
    outcome := 'UNCHANGED';
    RETURN NEXT;
    RETURN;
  END IF;
  UPDATE ledger.document_series SET is_active = false, is_default = false WHERE tenant_id = p_tenant_id AND id = s.id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'DOCUMENT_SERIES_RETIRED', 'document_series', s.id, v_actor, NULL, NULL,
    jsonb_build_object('doc_type', s.doc_type, 'series_code', s.series_code, 'last_number', s.last_number));
  outcome := 'RETIRED';
  RETURN NEXT;
END;
$function$;
ALTER FUNCTION ledger.retire_document_series(uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.retire_document_series(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.retire_document_series(uuid, uuid) TO il_erp_tier3_post;

-- check_sequence_integrity (0303) with the series start; owner and grants are kept by CREATE OR REPLACE
CREATE OR REPLACE FUNCTION ledger.check_sequence_integrity(p_tenant_id uuid)
 RETURNS TABLE(sequence_kind text, series_label text, expected_count bigint, actual_count bigint, gap_count bigint, duplicate_count bigint, min_number bigint, max_number bigint, status text, sample_anomalies bigint[])
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
BEGIN
  PERFORM ledger.l6_guard('reports.integrity_checks');   -- L6 phase 2 (S1): READ
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- (a) Every document_series: expected range = numbering_starts_after + 1 .. GREATEST(MAX(issued), ds.last_number)
  --     (0530: a series that continues a legacy series starts after the legacy last number, not at 1)
  RETURN QUERY
  WITH series_nums AS (
    SELECT
      ds.id AS series_id,
      ds.doc_type || ':' || ds.series_code AS label,
      ds.last_number::BIGINT AS counter_last,
      ds.numbering_starts_after::BIGINT AS starts_after,
      d.doc_no_numeric AS num
    FROM ledger.document_series ds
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
    (ss.expected_max - ss.starts_after)::BIGINT,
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

  -- (b) Tenant-wide Permanent Record Sequence (documents.permanent_record_seq: 1..GREATEST(MAX, counter))
  SELECT
    'PERMANENT_RECORD_SEQ'::TEXT,
    'TENANT_PERMANENT_FILE'::TEXT,
    ps.expected_max,
    ps.actual_cnt,
    GREATEST(ps.expected_max - ps.distinct_cnt, 0)::BIGINT,
    (ps.actual_cnt - ps.distinct_cnt)::BIGINT,
    ps.min_n,
    ps.expected_max,
    CASE
      WHEN ps.expected_max = 0 THEN 'EMPTY_OK'
      WHEN ps.expected_max = ps.distinct_cnt AND ps.actual_cnt = ps.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    CASE
      WHEN ps.expected_max = 0 THEN ARRAY[]::BIGINT[]
      ELSE COALESCE((
        SELECT array_agg(m.g ORDER BY m.g)
          FROM (
            SELECT g
              FROM generate_series(1::BIGINT, ps.expected_max) AS g
             WHERE NOT EXISTS (
               SELECT 1 FROM ledger.documents d2
                WHERE d2.tenant_id = p_tenant_id
                  AND d2.status <> 'DRAFT'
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

  -- (c) Journal entries tenant-wide monotonic entry_no integrity (1..GREATEST(MAX(entry_no), sequence_counters['JE']))
  SELECT
    'JOURNAL_ENTRIES'::TEXT,
    'ALL'::TEXT,
    je_s.expected_max,
    je_s.actual_cnt,
    GREATEST(je_s.expected_max - je_s.distinct_cnt, 0)::BIGINT,
    (je_s.actual_cnt - je_s.distinct_cnt)::BIGINT,
    je_s.min_n,
    je_s.expected_max,
    CASE
      WHEN je_s.expected_max = 0 THEN 'EMPTY_OK'
      WHEN je_s.expected_max = je_s.distinct_cnt AND je_s.actual_cnt = je_s.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    CASE
      WHEN je_s.expected_max = 0 THEN ARRAY[]::BIGINT[]
      ELSE COALESCE((
        SELECT array_agg(m.g ORDER BY m.g)
          FROM (
            SELECT g
              FROM generate_series(1::BIGINT, je_s.expected_max) AS g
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
