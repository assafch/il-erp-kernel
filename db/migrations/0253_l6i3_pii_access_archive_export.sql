-- ============================================================================
-- 0253 — Layer 6 integration lane I3 (part 4): the PII_ACCESS_ARCHIVE stream (pii_access_logs -> SIEM / SOC archive).
--
-- Lane C seeds the stream name in siem_export_watermarks but sec_siem_fetch refuses it: one global bigint watermark
-- cannot follow pii_access_logs, whose chain_seq is PER TENANT. This lane adds a per-tenant cursor instead:
--
--   pii_access_archive_cursors        NEW tenant table: one row per tenant = the last exported chain_seq + its row_hash.
--                                     FORCE RLS, composite FK to tenants, BEFORE TRUNCATE blocked, no PUBLIC grants,
--                                     written only by the guard function below. No FK to pii_access_logs: the retention
--                                     purge deletes old log rows, and a cursor must outlive them.
--   l6e_pii_archive_fetch(limit)      NEW, il_erp_siem_exporter. Rows after each tenant's cursor, by (tenant, chain_seq).
--                                     Commit order is safe: chain_seq is assigned under the 'l6e_pii:<tenant>' lock,
--                                     which is held to COMMIT, so a lower chain_seq never commits after a higher one.
--                                     Exported fields: ids, codes, counts, hashes. NOT exported: the query filter and the
--                                     subject rows (they can name a person); the SIEM gets their SHA-256 only.
--   l6e_pii_archive_ack(...)          NEW, il_erp_siem_exporter. Compare-and-set per tenant (expected cursor). Re-verifies
--                                     the range: contiguous, every prev_hash links to the row before it, the first row
--                                     links to the stored cursor hash (zero hash on the first export), and the last
--                                     row_hash matches. Rows purged before export leave a gap: the ack accepts it and
--                                     writes a HIGH PII_ARCHIVE_GAP security event (never silent).
--
-- INTEGRATION NEEDED (lane E): privacy_purge_pii_access_logs should skip rows above the tenant's archive cursor.
-- Lock order: the ack takes the 'l6e_pii:<tenant>' advisory lock, then the cursor row (FOR UPDATE), then (gap only) the
-- security_events chain lock last, in the exporter's own short transaction.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE TABLE ledger.pii_access_archive_cursors (
  id              uuid        NOT NULL DEFAULT ledger.gen_uuid_v7(),
  tenant_id       uuid        NOT NULL,
  last_chain_seq  bigint      NOT NULL CHECK (last_chain_seq >= 0),
  last_row_hash   bytea       NOT NULL CHECK (octet_length(last_row_hash) = 32),
  exported_rows   bigint      NOT NULL DEFAULT 0 CHECK (exported_rows >= 0),
  exported_at     timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT pk_pii_access_archive_cursors PRIMARY KEY (id),
  CONSTRAINT uq_paac_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_paac_tenant UNIQUE (tenant_id),
  CONSTRAINT fk_paac_tenant FOREIGN KEY (tenant_id) REFERENCES ledger.tenants (id) ON DELETE RESTRICT
);
ALTER TABLE ledger.pii_access_archive_cursors OWNER TO il_erp_guard;
ALTER TABLE ledger.pii_access_archive_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.pii_access_archive_cursors FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.pii_access_archive_cursors FOR ALL
  USING (tenant_id = ledger.current_tenant_id()) WITH CHECK (tenant_id = ledger.current_tenant_id());
CREATE TRIGGER trg_pii_access_archive_cursors_no_truncate BEFORE TRUNCATE ON ledger.pii_access_archive_cursors
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.pii_access_archive_cursors ENABLE ALWAYS TRIGGER trg_pii_access_archive_cursors_no_truncate;
REVOKE ALL ON ledger.pii_access_archive_cursors FROM PUBLIC;

-- ---------------------------------------------------------------- fetch
CREATE FUNCTION ledger.l6e_pii_archive_fetch(p_limit integer DEFAULT 500)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_lim integer := LEAST(GREATEST(COALESCE(p_limit, 500), 1), 5000);
BEGIN
  RETURN jsonb_build_object(
    'stream', 'PII_ACCESS_ARCHIVE',
    'cursors', COALESCE((SELECT jsonb_object_agg(k.tenant_id::text, k.last_chain_seq) FROM ledger.pii_access_archive_cursors k),
                        '{}'::jsonb),
    'rows', COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
               'tenant_id', l.tenant_id::text, 'id', l.id::text, 'chain_seq', l.chain_seq,
               'prev_hash', encode(l.prev_hash, 'hex'), 'row_hash', encode(l.row_hash, 'hex'), 'created_at', l.created_at,
               'actor_user_id', l.actor_user_id::text, 'credential_kind', l.credential_kind,
               'break_glass_id', l.break_glass_id::text, 'request_id', l.request_id::text,
               'action_kind', l.action_kind, 'outcome', l.outcome, 'dataset_kind', l.dataset_kind,
               'endpoint_or_screen', l.endpoint_or_screen, 'target_resource_id', l.target_resource_id::text,
               'row_count', l.row_count, 'dlp_anomaly_flag', l.dlp_anomaly_flag,
               'query_filter_sha256', encode(l.query_filter_sha256, 'hex'), 'subjects_sha256', encode(l.subjects_sha256, 'hex'),
               'source_ip_hash', l.source_ip_hash, 'retain_until', l.retain_until)
             ORDER BY l.tenant_id, l.chain_seq)
        FROM (SELECT x.* FROM ledger.pii_access_logs x
                LEFT JOIN ledger.pii_access_archive_cursors k ON k.tenant_id = x.tenant_id
               WHERE x.chain_seq > COALESCE(k.last_chain_seq, 0)
               ORDER BY x.tenant_id, x.chain_seq
               LIMIT v_lim) l),
      '[]'::jsonb));
END;
$$;

-- ---------------------------------------------------------------- ack (compare-and-set per tenant)
CREATE FUNCTION ledger.l6e_pii_archive_ack(p_tenant_id uuid, p_expected_last_seq bigint, p_through_seq bigint,
  p_through_row_hash bytea, p_count integer)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  k        ledger.pii_access_archive_cursors;
  v_cur    bigint;
  v_n      integer;
  v_bad    integer;
  v_hash   bytea;
  v_first  bigint;
BEGIN
  IF p_tenant_id IS NULL OR p_expected_last_seq IS NULL OR p_through_seq IS NULL OR p_through_row_hash IS NULL
     OR p_count IS NULL OR p_through_seq <= p_expected_last_seq OR p_count < 1 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: tenant, expected/through sequence, row hash and a positive count are required'
      USING ERRCODE = '22023';
  END IF;
  PERFORM set_config('app.tenant_id', p_tenant_id::text, true);
  PERFORM pg_advisory_xact_lock(hashtext('l6e_pii:' || p_tenant_id::text));
  SELECT * INTO k FROM ledger.pii_access_archive_cursors x WHERE x.tenant_id = p_tenant_id FOR UPDATE;
  v_cur := COALESCE(k.last_chain_seq, 0);
  IF v_cur <> p_expected_last_seq THEN
    RAISE EXCEPTION 'SIEM_WATERMARK_CONFLICT: PII_ACCESS_ARCHIVE cursor of tenant % is %, expected %',
      p_tenant_id, v_cur, p_expected_last_seq USING ERRCODE = 'L5409';
  END IF;
  -- the acknowledged range: contiguous from its first row, every prev_hash links to the row before it, and the first
  -- row links to the stored cursor hash (the zero hash before the first export)
  SELECT min(l.chain_seq) INTO v_first FROM ledger.pii_access_logs l
   WHERE l.tenant_id = p_tenant_id AND l.chain_seq > v_cur AND l.chain_seq <= p_through_seq;
  SELECT count(*)::integer,
         count(*) FILTER (WHERE s.chain_seq > v_first AND s.prev_hash IS DISTINCT FROM s.prev_row)::integer
    INTO v_n, v_bad
    FROM (SELECT l.chain_seq, l.prev_hash, lag(l.row_hash) OVER (ORDER BY l.chain_seq) prev_row
            FROM ledger.pii_access_logs l
           WHERE l.tenant_id = p_tenant_id AND l.chain_seq > v_cur AND l.chain_seq <= p_through_seq) s;
  IF v_first = v_cur + 1 THEN
    SELECT CASE WHEN l.prev_hash = COALESCE(k.last_row_hash, decode(repeat('00', 32), 'hex')) THEN 0 ELSE 1 END + v_bad INTO v_bad
      FROM ledger.pii_access_logs l WHERE l.tenant_id = p_tenant_id AND l.chain_seq = v_first;
  END IF;
  SELECT l.row_hash INTO v_hash FROM ledger.pii_access_logs l WHERE l.tenant_id = p_tenant_id AND l.chain_seq = p_through_seq;
  IF v_first IS NULL OR v_hash IS NULL OR v_hash <> p_through_row_hash OR v_n <> p_count OR v_n <> (p_through_seq - v_first + 1)
     OR v_bad > 0 THEN
    RAISE EXCEPTION 'SIEM_ACK_MISMATCH: PII_ACCESS_ARCHIVE range %..% of tenant % does not verify (rows %, broken links %)',
      v_cur + 1, p_through_seq, p_tenant_id, v_n, v_bad USING ERRCODE = 'L5409';
  END IF;
  -- rows below the range were purged before export (retention ran first): accepted, but never silently
  IF v_first > v_cur + 1 THEN
    PERFORM ledger._sec_emit('TENANT', p_tenant_id, 'PII_ARCHIVE_GAP', 'HIGH',
              jsonb_build_object('stream', 'PII_ACCESS_ARCHIVE', 'from', v_cur + 1, 'to', v_first - 1,
                                 'count', v_first - v_cur - 1));
  END IF;
  IF k.id IS NULL THEN
    INSERT INTO ledger.pii_access_archive_cursors (tenant_id, last_chain_seq, last_row_hash, exported_rows)
    VALUES (p_tenant_id, p_through_seq, p_through_row_hash, v_n);
  ELSE
    UPDATE ledger.pii_access_archive_cursors x
       SET last_chain_seq = p_through_seq, last_row_hash = p_through_row_hash, exported_rows = x.exported_rows + v_n,
           exported_at = now()
     WHERE x.tenant_id = p_tenant_id AND x.id = k.id;
  END IF;
  RETURN jsonb_build_object('stream', 'PII_ACCESS_ARCHIVE', 'tenant_id', p_tenant_id::text, 'last_chain_seq', p_through_seq,
                            'acknowledged', v_n);
END;
$$;

DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger.l6e_pii_archive_fetch(integer)'::regprocedure,
      'ledger.l6e_pii_archive_ack(uuid,bigint,bigint,bytea,integer)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard, il_erp_siem_exporter', f);
  END LOOP;
END $$;
