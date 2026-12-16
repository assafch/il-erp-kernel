-- ============================================================================
-- 0203 — Layer 6 lane C (part 4): #13 siem_export_watermarks, exactly-once SIEM export by sequence, retention purge.
--        06-iam spec §1.3 #13, L6-ADJ-15, torture #34.
--
--   #13 siem_export_watermarks  platform, one row per stream (SIEM_PRIMARY, SOC_ARCHIVE, PII_ACCESS_ARCHIVE).
--                               Moved only by sec_siem_ack().
--   sec_siem_fetch(stream, limit)  the next batch after the watermark, in event_seq order (does not move anything).
--   sec_siem_ack(stream, expected_last_seq, through_seq, through_row_hash, event_count)
--       compare-and-set under a row lock on the watermark:
--         * expected_last_seq must still be the watermark (a second exporter that raced gets SIEM_WATERMARK_CONFLICT)
--         * the batch must be contiguous: event_count = the number of rows in (watermark, through_seq]
--           (event_seq can have gaps from failed inserts; the count proves the sink got every committed row)
--         * the chain must hold across the batch: each row_hash recomputes, each prev_hash = the previous row_hash,
--           and the first prev_hash = the stored watermark hash (unless the predecessor was purged)
--         * through_row_hash must be the stored row_hash of through_seq
--       Exactly-once by sequence: a sequence number is acknowledged once; a crash between the sink send and the ack
--       re-fetches the SAME batch, which the sink de-duplicates by (stream, from_seq, through_seq).
--       Correct only because _sec_insert_event() serialises inserts with the chain lock (0201): no lower event_seq can commit
--       after a higher one has been read.
--   PII_ACCESS_ARCHIVE reads pii_access_logs (lane E). Its row is seeded; its fetch is a seam (INTEGRATION NEEDED).
--   sec_purge_security_events(limit)  deletes rows past retain_until that every security_events stream has
--       acknowledged, skipping tenants with an open security incident.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;
SET LOCAL ROLE il_erp_owner;

CREATE TABLE ledger.siem_export_watermarks (
  stream_name     VARCHAR(40)  PRIMARY KEY CHECK (stream_name IN ('SIEM_PRIMARY','SOC_ARCHIVE','PII_ACCESS_ARCHIVE')),
  last_event_seq  BIGINT       NOT NULL CHECK (last_event_seq >= 0),
  last_row_hash   BYTEA        NOT NULL CHECK (octet_length(last_row_hash) = 32),
  exported_at     TIMESTAMPTZ  NOT NULL DEFAULT now()
);
ALTER TABLE ledger.siem_export_watermarks ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.siem_export_watermarks FORCE ROW LEVEL SECURITY;
CREATE POLICY p_platform_guard_only ON ledger.siem_export_watermarks FOR ALL USING (false) WITH CHECK (false);
CREATE TRIGGER trg_siem_export_watermarks_no_truncate BEFORE TRUNCATE ON ledger.siem_export_watermarks
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.siem_export_watermarks ENABLE ALWAYS TRIGGER trg_siem_export_watermarks_no_truncate;
REVOKE ALL ON ledger.siem_export_watermarks FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ledger.siem_export_watermarks TO il_erp_guard;

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

INSERT INTO ledger.siem_export_watermarks (stream_name, last_event_seq, last_row_hash)
VALUES ('SIEM_PRIMARY', 0, '\x0000000000000000000000000000000000000000000000000000000000000000'),
       ('SOC_ARCHIVE', 0, '\x0000000000000000000000000000000000000000000000000000000000000000'),
       ('PII_ACCESS_ARCHIVE', 0, '\x0000000000000000000000000000000000000000000000000000000000000000');

-- only sec_siem_ack moves a watermark (guard), never backwards; rows are never deleted
CREATE FUNCTION ledger.tg_sec_watermark_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'SEC_APPEND_ONLY: siem_export_watermarks rows are never deleted' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF current_user <> 'il_erp_guard' OR NEW.stream_name <> OLD.stream_name OR NEW.last_event_seq <= OLD.last_event_seq THEN
      RAISE EXCEPTION 'SIEM_WATERMARK_MONOTONIC: a watermark only moves forward, through sec_siem_ack()' USING ERRCODE = '42501';
    END IF;
    NEW.exported_at := now();
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_siem_wm_guard BEFORE UPDATE OR DELETE ON ledger.siem_export_watermarks
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_watermark_guard();
ALTER TABLE ledger.siem_export_watermarks ENABLE ALWAYS TRIGGER trg_siem_wm_guard;

-- ---------------------------------------------------------------- fetch
CREATE FUNCTION ledger.sec_siem_fetch(p_stream text, p_limit integer)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  w ledger.siem_export_watermarks;
  v_lim integer := LEAST(GREATEST(COALESCE(p_limit, 500), 1), 5000);
BEGIN
  SELECT * INTO w FROM ledger.siem_export_watermarks x WHERE x.stream_name = p_stream;
  IF w.stream_name IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: SIEM stream %', p_stream USING ERRCODE = 'P0002';
  END IF;
  IF p_stream = 'PII_ACCESS_ARCHIVE' THEN
    RAISE EXCEPTION 'SIEM_STREAM_NOT_SERVED: PII_ACCESS_ARCHIVE reads pii_access_logs (lane E integration)' USING ERRCODE = '0A000';
  END IF;
  RETURN jsonb_build_object(
    'stream', w.stream_name, 'from_seq', w.last_event_seq, 'from_row_hash', encode(w.last_row_hash, 'hex'),
    'events', COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
               'event_seq', e.event_seq, 'event_id', e.event_id::text, 'scope', e.scope, 'tenant_id', e.tenant_id::text,
               'global_identity_id', e.global_identity_id::text, 'actor_user_id', e.actor_user_id::text,
               'break_glass_id', e.break_glass_id::text, 'event_type', e.event_type, 'severity', e.severity,
               'occurrence_count', e.occurrence_count, 'ip_hash', encode(e.ip_hash, 'hex'),
               'ip_hash_key_version', e.ip_hash_key_version, 'country_code', e.country_code, 'details', e.details_jsonb,
               'prev_hash', encode(e.prev_hash, 'hex'), 'row_hash', encode(e.row_hash, 'hex'), 'created_at', e.created_at)
             ORDER BY e.event_seq)
        FROM (SELECT * FROM ledger.security_events x WHERE x.event_seq > w.last_event_seq ORDER BY x.event_seq LIMIT v_lim) e),
      '[]'::jsonb));
END;
$$;

-- ---------------------------------------------------------------- ack (compare-and-set)
CREATE FUNCTION ledger.sec_siem_ack(p_stream text, p_expected_last_seq bigint, p_through_seq bigint,
                                    p_through_row_hash bytea, p_event_count integer)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  w      ledger.siem_export_watermarks;
  e      ledger.security_events;
  v_prev bytea;
  v_n    integer := 0;
  v_first boolean := true;
BEGIN
  SELECT * INTO w FROM ledger.siem_export_watermarks x WHERE x.stream_name = p_stream FOR UPDATE;
  IF w.stream_name IS NULL OR p_stream = 'PII_ACCESS_ARCHIVE' THEN
    RAISE EXCEPTION 'NOT_FOUND: SIEM stream % (or not served)', p_stream USING ERRCODE = 'P0002';
  END IF;
  IF w.last_event_seq IS DISTINCT FROM p_expected_last_seq THEN
    RAISE EXCEPTION 'SIEM_WATERMARK_CONFLICT: stream % is at %, not % (another exporter acknowledged first)',
      p_stream, w.last_event_seq, p_expected_last_seq USING ERRCODE = 'L5409';
  END IF;
  IF p_through_seq IS NULL OR p_through_seq <= w.last_event_seq THEN
    RAISE EXCEPTION 'SIEM_ACK_RANGE: through_seq must be after the watermark %', w.last_event_seq USING ERRCODE = '22023';
  END IF;
  v_prev := w.last_row_hash;
  FOR e IN SELECT * FROM ledger.security_events x
            WHERE x.event_seq > w.last_event_seq AND x.event_seq <= p_through_seq ORDER BY x.event_seq LOOP
    v_n := v_n + 1;
    IF NOT ledger._l5_ct_equal(ledger._sec_event_hash(e), e.row_hash) THEN
      RAISE EXCEPTION 'SECURITY_EVENTS_CHAIN_BROKEN: row % does not hash to its row_hash', e.event_seq USING ERRCODE = 'XX001';
    END IF;
    -- the first row may follow a purged predecessor (or the genesis): then only rows inside the batch are linked
    IF NOT (v_first AND (w.last_event_seq = 0 OR NOT EXISTS (
              SELECT 1 FROM ledger.security_events p WHERE p.event_seq = w.last_event_seq))) THEN
      IF NOT ledger._l5_ct_equal(e.prev_hash, v_prev) THEN
        RAISE EXCEPTION 'SECURITY_EVENTS_CHAIN_BROKEN: row % does not link to its predecessor', e.event_seq USING ERRCODE = 'XX001';
      END IF;
    END IF;
    v_first := false;
    v_prev := e.row_hash;
  END LOOP;
  IF v_n <> COALESCE(p_event_count, -1) THEN
    RAISE EXCEPTION 'SIEM_ACK_NOT_CONTIGUOUS: % rows lie in (%, %], the exporter acknowledged %', v_n, w.last_event_seq,
      p_through_seq, p_event_count USING ERRCODE = 'L5409';
  END IF;
  IF v_n = 0 OR NOT ledger._l5_ct_equal(v_prev, p_through_row_hash) THEN
    RAISE EXCEPTION 'SIEM_ACK_HASH_MISMATCH: through_row_hash is not the stored hash of event %', p_through_seq
      USING ERRCODE = 'L5409';
  END IF;
  UPDATE ledger.siem_export_watermarks x SET last_event_seq = p_through_seq, last_row_hash = v_prev
   WHERE x.stream_name = p_stream;
  RETURN jsonb_build_object('stream', p_stream, 'last_event_seq', p_through_seq, 'acknowledged', v_n);
END;
$$;

CREATE FUNCTION ledger.sec_siem_status()
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT jsonb_build_object(
    'head_seq', (SELECT max(e.event_seq) FROM ledger.security_events e),
    'streams', (SELECT jsonb_agg(jsonb_build_object('stream', w.stream_name, 'last_event_seq', w.last_event_seq,
                                                    'exported_at', w.exported_at) ORDER BY w.stream_name)
                  FROM ledger.siem_export_watermarks w))
$$;

-- ---------------------------------------------------------------- retention purge (24 months + exported + no open incident)
CREATE FUNCTION ledger.sec_purge_security_events(p_limit integer)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_safe bigint;
  v_n    integer;
BEGIN
  SELECT min(w.last_event_seq) INTO v_safe FROM ledger.siem_export_watermarks w
   WHERE w.stream_name IN ('SIEM_PRIMARY','SOC_ARCHIVE');
  PERFORM set_config('ledger.sec_purge', 'on', true);
  WITH doomed AS (
    SELECT e.event_seq FROM ledger.security_events e
     WHERE e.retain_until < now() AND e.event_seq <= v_safe
       AND (e.tenant_id IS NULL OR NOT EXISTS (
             SELECT 1 FROM ledger.security_incidents i
              WHERE i.tenant_id = e.tenant_id AND i.status NOT IN ('RESOLVED','CLOSED')))
     ORDER BY e.event_seq
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 1000), 1), 10000))
  DELETE FROM ledger.security_events e USING doomed d WHERE e.event_seq = d.event_seq;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  PERFORM set_config('ledger.sec_purge', 'off', true);
  RETURN jsonb_build_object('purged', v_n, 'safe_through_seq', v_safe);
END;
$$;

-- ---------------------------------------------------------------- ownership + ACLs
DO $$
DECLARE
  f text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.tg_sec_watermark_guard()', 'ledger.sec_siem_fetch(text,integer)',
    'ledger.sec_siem_ack(text,bigint,bigint,bytea,integer)', 'ledger.sec_siem_status()',
    'ledger.sec_purge_security_events(integer)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION
  ledger.sec_siem_fetch(text,integer),
  ledger.sec_siem_ack(text,bigint,bigint,bytea,integer),
  ledger.sec_siem_status(),
  ledger.sec_purge_security_events(integer)
TO il_erp_siem_exporter;
