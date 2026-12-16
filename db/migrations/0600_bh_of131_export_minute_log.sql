-- ============================================================================
-- 0600 — BH-18: Open Format 1.31 export log, so that two exports of one business in the same minute never share
--        the OPENFRMT folder / A000[1012].
--
-- Rule: 1.31 spec section 1.2 (research/03-gov-specs/01-open-format-1.31-spec.md, row MMDDhhmm): when two exports of
-- the same business run in the same minute, the second export moves one minute forward.
--
--   ledger.open_format_export_log   append-only, one row per reserved folder minute of a tenant.
--     export_minute_il is the Asia/Jerusalem wall-clock minute of the folder (YY + MMDDhhmm come from it, so a move
--     at 31 Dec 23:59 also moves YY). UNIQUE (tenant_id, export_minute_il): a minute is never handed out twice.
--   ledger.of131_reserve_export_minute(tenant, requested_at, period_from, period_to, primary_id_15)
--     SECURITY DEFINER (il_erp_guard). Takes a short per-tenant transaction advisory lock, picks the first free minute
--     at or after the requested minute, appends the row and returns the minute, MMDDhhmm and YY.
--     The row belongs to the caller's transaction: a caller that rolls back its export transaction gives the minute
--     back (nothing was handed out). src/ring1/open-format-131.ts calls it only with the real clock (see there for the
--     fixed-clock rule) and skips it when the session cannot write (no EXECUTE, READ ONLY transaction, no tenant).
--
-- Guard: l6_guard('docs.read'), the same code as the export reads (v_doc_export_c100): whoever may export may log.
-- EXECUTE: the same tiers that may read the export (tier1_ro .. tier3_post, cpa_auditor). Never PUBLIC.
-- Lock order: no row lock. One advisory lock 'of131_export_minute:<tenant>' at rank 36 (statutory exports group,
-- 00-skeleton-design §4), taken after the export reads and before any other write of the caller.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE TABLE ledger.open_format_export_log (
  id                UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  export_minute_il  TIMESTAMP    NOT NULL,
  requested_at      TIMESTAMPTZ  NOT NULL,
  period_from       DATE         NOT NULL,
  period_to         DATE         NOT NULL,
  primary_id_15     CHAR(15),
  logged_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CONSTRAINT uq_of131_export_minute UNIQUE (tenant_id, export_minute_il),
  CONSTRAINT ck_of131_export_minute_whole CHECK (export_minute_il = date_trunc('minute', export_minute_il)),
  CONSTRAINT ck_of131_export_period CHECK (period_to >= period_from),
  CONSTRAINT ck_of131_export_primary_id CHECK (primary_id_15 IS NULL OR primary_id_15 ~ '^[0-9]{15}$')
);
COMMENT ON TABLE ledger.open_format_export_log IS
  'BH-18: one row per Open Format 1.31 folder minute handed out (spec 1.31 section 1.2, MMDDhhmm collision rule). Append-only.';
COMMENT ON COLUMN ledger.open_format_export_log.export_minute_il IS
  'Asia/Jerusalem wall-clock minute of OPENFRMT\<VAT8>.<YY>\<MMDDhhmm>; may be later than requested_at when the minute was taken.';
ALTER TABLE ledger.open_format_export_log OWNER TO il_erp_owner;
ALTER TABLE ledger.open_format_export_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.open_format_export_log FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.open_format_export_log FOR ALL
  USING (tenant_id = ledger.current_tenant_id()) WITH CHECK (tenant_id = ledger.current_tenant_id());
CREATE TRIGGER trg_open_format_export_log_no_truncate BEFORE TRUNCATE ON ledger.open_format_export_log
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.open_format_export_log ENABLE ALWAYS TRIGGER trg_open_format_export_log_no_truncate;

CREATE FUNCTION ledger.tg_of131_export_log_append_only()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  RAISE EXCEPTION 'OF131_EXPORT_LOG_APPEND_ONLY: open_format_export_log rows are never changed or deleted (%)', TG_OP
    USING ERRCODE = '55000';
END;
$$;
ALTER FUNCTION ledger.tg_of131_export_log_append_only() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_of131_export_log_append_only() FROM PUBLIC;
CREATE TRIGGER trg_open_format_export_log_append_only BEFORE UPDATE OR DELETE ON ledger.open_format_export_log
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_of131_export_log_append_only();
ALTER TABLE ledger.open_format_export_log ENABLE ALWAYS TRIGGER trg_open_format_export_log_append_only;

REVOKE ALL ON ledger.open_format_export_log FROM PUBLIC;
GRANT SELECT, INSERT ON ledger.open_format_export_log TO il_erp_guard;
GRANT SELECT ON ledger.open_format_export_log TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post,
  il_erp_cpa_auditor;

CREATE FUNCTION ledger.of131_reserve_export_minute(
  p_tenant_id     uuid,
  p_requested_at  timestamptz,
  p_period_from   date,
  p_period_to     date,
  p_primary_id_15 text
)
RETURNS TABLE (export_minute_il timestamp, export_dir_timestamp text, export_yy text, moved_minutes integer)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_ctx       uuid := ledger.current_tenant_id();
  v_requested timestamp;
  v_minute    timestamp;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  IF v_ctx IS NULL OR v_ctx <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_requested_at IS NULL OR p_period_from IS NULL OR p_period_to IS NULL OR p_period_to < p_period_from THEN
    RAISE EXCEPTION 'OF131_EXPORT_LOG_INVALID: requested_at and a valid period are required' USING ERRCODE = '22023';
  END IF;

  -- one exporter of this tenant at a time picks a minute (short: held to the end of the caller's transaction)
  PERFORM pg_advisory_xact_lock(hashtextextended('of131_export_minute:' || p_tenant_id::text, 0));

  v_requested := date_trunc('minute', p_requested_at AT TIME ZONE 'Asia/Jerusalem');
  v_minute := v_requested;
  -- The insert is the arbiter. Under READ COMMITTED the EXISTS skip sees every committed minute. Under REPEATABLE READ
  -- / SERIALIZABLE the caller's snapshot can predate a minute committed while it waited on the lock: the unique index
  -- then raises 23505 and the loop moves one minute forward.
  LOOP
    WHILE EXISTS (SELECT 1 FROM ledger.open_format_export_log l
                   WHERE l.tenant_id = p_tenant_id AND l.export_minute_il = v_minute) LOOP
      v_minute := v_minute + interval '1 minute';
    END LOOP;
    BEGIN
      INSERT INTO ledger.open_format_export_log (tenant_id, export_minute_il, requested_at, period_from, period_to,
                                                 primary_id_15)
      VALUES (p_tenant_id, v_minute, p_requested_at, p_period_from, p_period_to, NULLIF(btrim(p_primary_id_15), ''));
      EXIT;
    EXCEPTION WHEN unique_violation THEN
      v_minute := v_minute + interval '1 minute';
    END;
  END LOOP;

  RETURN QUERY SELECT v_minute, to_char(v_minute, 'MMDDHH24MI'), to_char(v_minute, 'YY'),
                      (EXTRACT(EPOCH FROM (v_minute - v_requested)) / 60)::integer;
END;
$$;
ALTER FUNCTION ledger.of131_reserve_export_minute(uuid, timestamptz, date, date, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.of131_reserve_export_minute(uuid, timestamptz, date, date, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.of131_reserve_export_minute(uuid, timestamptz, date, date, text)
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
