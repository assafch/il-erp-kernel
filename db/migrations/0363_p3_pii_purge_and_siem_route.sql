-- ============================================================================
-- 0363 — Layer 6 phase 2 lane P3 (part 4): lane C / lane E leftovers of the PII access-log archive.
--
--   privacy_purge_pii_access_logs(t)     REPLACED (pg_get_functiondef of main, then edited; owner il_erp_guard,
--                                        SECURITY DEFINER, VOLATILE, ACL unchanged). Retention purge deletes only
--                                        rows the archive exporter has acknowledged: chain_seq <= the tenant's
--                                        pii_access_archive_cursors.last_chain_seq (no cursor row = nothing exported
--                                        = nothing purged). Expired rows not yet exported stay and are counted in the
--                                        result as "skipped_unexported". Before 0363 the purge deleted them and the next
--                                        ack accepted the hole with a HIGH PII_ARCHIVE_GAP event; that path is now only a
--                                        tamper alarm.
--   sec_siem_fetch(stream, limit)        REPLACED (same rules). PII_ACCESS_ARCHIVE is SERVED: it returns lane E's
--                                        l6e_pii_archive_fetch(limit) (per-tenant hash chains and cursors) plus
--                                        "ack_with" naming the per-tenant ack function. Before 0363 it raised
--                                        SIEM_STREAM_NOT_SERVED.
--   sec_siem_ack(...)                    REPLACED (same rules). PII_ACCESS_ARCHIVE has per-tenant cursors, so the
--                                        single-watermark ack refuses it with SIEM_STREAM_ROUTED (0A000) naming
--                                        ledger.l6e_pii_archive_ack. Other streams unchanged.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.privacy_purge_pii_access_logs(p_tenant_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_n    bigint;
  v_cut  bigint;
  v_skip bigint;
BEGIN
  IF ledger.current_tenant_id() IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('l6e_pii:' || p_tenant_id::text));
  -- an incident that is not resolved freezes the whole log (evidence). Legal hold: no log-level hold exists yet (seam).
  IF EXISTS (SELECT 1 FROM ledger.security_incidents i WHERE i.tenant_id = p_tenant_id AND i.status <> 'RESOLVED') THEN
    RETURN jsonb_build_object('purged', 0, 'skipped', 'OPEN_SECURITY_INCIDENT');
  END IF;
  -- P3 (0363): only rows the archive exporter acknowledged (l6e_pii_archive_ack moved the cursor past them) are purged.
  -- The ack takes the same advisory lock, so the cursor cannot move during this purge.
  v_cut := COALESCE((SELECT k.last_chain_seq FROM ledger.pii_access_archive_cursors k WHERE k.tenant_id = p_tenant_id), 0);
  SELECT count(*) INTO v_skip FROM ledger.pii_access_logs l
   WHERE l.tenant_id = p_tenant_id AND l.retain_until < now() AND l.chain_seq > v_cut;
  PERFORM set_config('app.l6e_purge', 'on', true);
  DELETE FROM ledger.privacy_download_grants g
   WHERE g.tenant_id = p_tenant_id
     AND g.pii_access_log_id IN (SELECT l.id FROM ledger.pii_access_logs l
                                  WHERE l.tenant_id = p_tenant_id AND l.retain_until < now() AND l.chain_seq <= v_cut);
  DELETE FROM ledger.pii_access_log_subjects s
   WHERE s.tenant_id = p_tenant_id
     AND s.log_id IN (SELECT l.id FROM ledger.pii_access_logs l
                       WHERE l.tenant_id = p_tenant_id AND l.retain_until < now() AND l.chain_seq <= v_cut);
  DELETE FROM ledger.pii_access_logs l
   WHERE l.tenant_id = p_tenant_id AND l.retain_until < now() AND l.chain_seq <= v_cut;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  PERFORM set_config('app.l6e_purge', 'off', true);
  RETURN jsonb_build_object('purged', v_n, 'skipped_unexported', v_skip, 'archived_through_seq', v_cut);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.sec_siem_fetch(p_stream text, p_limit integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  w ledger.siem_export_watermarks;
  v_lim integer := LEAST(GREATEST(COALESCE(p_limit, 500), 1), 5000);
BEGIN
  SELECT * INTO w FROM ledger.siem_export_watermarks x WHERE x.stream_name = p_stream;
  IF w.stream_name IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: SIEM stream %', p_stream USING ERRCODE = 'P0002';
  END IF;
  IF p_stream = 'PII_ACCESS_ARCHIVE' THEN
    -- P3 (0363): served from lane E's per-tenant hash chains; each tenant's range is acked with l6e_pii_archive_ack
    RETURN ledger.l6e_pii_archive_fetch(v_lim)
        || jsonb_build_object('ack_with', 'ledger.l6e_pii_archive_ack(tenant_id, expected_last_seq, through_seq, through_row_hash, count)');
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
$function$;

CREATE OR REPLACE FUNCTION ledger.sec_siem_ack(p_stream text, p_expected_last_seq bigint, p_through_seq bigint, p_through_row_hash bytea, p_event_count integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  w      ledger.siem_export_watermarks;
  e      ledger.security_events;
  v_prev bytea;
  v_n    integer := 0;
  v_first boolean := true;
BEGIN
  SELECT * INTO w FROM ledger.siem_export_watermarks x WHERE x.stream_name = p_stream FOR UPDATE;
  IF p_stream = 'PII_ACCESS_ARCHIVE' THEN
    -- P3 (0363): per-tenant cursors, not one watermark
    RAISE EXCEPTION 'SIEM_STREAM_ROUTED: PII_ACCESS_ARCHIVE is acknowledged per tenant with ledger.l6e_pii_archive_ack'
      USING ERRCODE = '0A000';
  END IF;
  IF w.stream_name IS NULL THEN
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
$function$;

