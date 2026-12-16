-- ============================================================================
-- 0254 — Layer 6 integration lane I3 (part 5): the il_erp_cdr_worker role (spec) takes the attachment-scan worker
-- functions from il_erp_sig_verifier, and re-scans legacy "clean" AP files that have no CDR-clean derivative.
--
--   il_erp_cdr_worker                 NEW role (cluster-global, idempotent; NOLOGIN NOINHERIT NOBYPASSRLS, granted to
--                                     il_erp_gateway WITH INHERIT FALSE, SET TRUE like every lane C/D role). No table
--                                     grants: it works only through guard functions.
--   GRANT MOVES (sig_verifier -> cdr_worker): l6d_scan_job_lease, l6d_scan_job_complete, l6d_scan_job_expire_stale,
--                                     l6d_scan_job_enqueue (the worker's own grant; tier roles keep theirs).
--                                     il_erp_sig_verifier keeps its signature work and its KMS key lookups.
--   + cdr_worker: l6d_kms_key_for_encrypt / _for_decrypt / l6d_kms_attach_wrapped_dek (writes the clean derivative).
--   l6d_legacy_rescan_list(limit)     NEW, cdr_worker. Legacy rows (scan_status CLEAN_CDR_READY, clean_uri NULL) with
--                                     their source object. Read-only: l6d_attachment_servable already refuses them.
--   l6d_legacy_rescan_enqueue(...)    NEW, cdr_worker. In ONE transaction: moves the legacy row to QUARANTINED and queues
--                                     a scan job pinned to the object version and size the worker just read
--                                     (l6d_scan_job_enqueue re-checks the hash). A failure rolls both back, so the row
--                                     stays refused and is listed again on the next run.
--
-- Lock order: ap_inbox_files (24) before attachment_scan_jobs (43), as in 0213.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_cdr_worker') THEN
    CREATE ROLE il_erp_cdr_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  ALTER ROLE il_erp_cdr_worker NOLOGIN NOINHERIT NOBYPASSRLS;
  GRANT il_erp_cdr_worker TO il_erp_gateway WITH INHERIT FALSE, SET TRUE;
  GRANT USAGE ON SCHEMA ledger TO il_erp_cdr_worker;
END
$$;

-- ---------------------------------------------------------------- grant moves
REVOKE EXECUTE ON FUNCTION ledger.l6d_scan_job_lease(text,integer,integer) FROM il_erp_sig_verifier;
REVOKE EXECUTE ON FUNCTION ledger.l6d_scan_job_complete(uuid,text,jsonb) FROM il_erp_sig_verifier;
REVOKE EXECUTE ON FUNCTION ledger.l6d_scan_job_expire_stale() FROM il_erp_sig_verifier;
REVOKE EXECUTE ON FUNCTION ledger.l6d_scan_job_enqueue(text,uuid,text,text,bytea,bigint,date) FROM il_erp_sig_verifier;
GRANT EXECUTE ON FUNCTION ledger.l6d_scan_job_lease(text,integer,integer) TO il_erp_cdr_worker;
GRANT EXECUTE ON FUNCTION ledger.l6d_scan_job_complete(uuid,text,jsonb) TO il_erp_cdr_worker;
GRANT EXECUTE ON FUNCTION ledger.l6d_scan_job_expire_stale() TO il_erp_cdr_worker;
GRANT EXECUTE ON FUNCTION ledger.l6d_scan_job_enqueue(text,uuid,text,text,bytea,bigint,date) TO il_erp_cdr_worker;
GRANT EXECUTE ON FUNCTION ledger.l6d_kms_key_for_encrypt(uuid,text,text,smallint) TO il_erp_cdr_worker;
GRANT EXECUTE ON FUNCTION ledger.l6d_kms_key_for_decrypt(uuid,text,text,integer) TO il_erp_cdr_worker;
GRANT EXECUTE ON FUNCTION ledger.l6d_kms_attach_wrapped_dek(uuid,uuid,bytea,bytea) TO il_erp_cdr_worker;

-- ---------------------------------------------------------------- legacy "clean" rows without a clean derivative
CREATE FUNCTION ledger.l6d_legacy_rescan_list(p_limit integer DEFAULT 100)
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'tenant_id', x.tenant_id::text, 'ap_inbox_file_id', x.id::text,
           'source_uri', COALESCE(x.quarantine_uri, x.storage_uri), 'file_sha256', encode(x.file_sha256, 'hex'))
           ORDER BY x.tenant_id, x.id), '[]'::jsonb)
    FROM (SELECT * FROM ledger.ap_inbox_files f
           WHERE f.scan_status = 'CLEAN_CDR_READY' AND f.clean_uri IS NULL
           ORDER BY f.tenant_id, f.id
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) x
$$;

CREATE FUNCTION ledger.l6d_legacy_rescan_enqueue(p_tenant_id uuid, p_ap_inbox_file_id uuid, p_source_uri text,
  p_object_version_id text, p_file_size_bytes bigint)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_sha bytea;
BEGIN
  IF p_tenant_id IS NULL OR p_ap_inbox_file_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: tenant and file are required' USING ERRCODE = '22023';
  END IF;
  PERFORM set_config('app.tenant_id', p_tenant_id::text, true);
  -- lock order: ap_inbox_files (24) here, attachment_scan_jobs (43) inside l6d_scan_job_enqueue
  SELECT x.file_sha256 INTO v_sha FROM ledger.ap_inbox_files x
   WHERE x.tenant_id = p_tenant_id AND x.id = p_ap_inbox_file_id AND x.scan_status = 'CLEAN_CDR_READY' AND x.clean_uri IS NULL
     FOR UPDATE;
  IF v_sha IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: legacy AP inbox file % (CLEAN_CDR_READY without clean_uri)', p_ap_inbox_file_id
      USING ERRCODE = 'P0002';
  END IF;
  UPDATE ledger.ap_inbox_files x SET scan_status = 'QUARANTINED' WHERE x.tenant_id = p_tenant_id AND x.id = p_ap_inbox_file_id;
  RETURN ledger.l6d_scan_job_enqueue('AP_INBOX_FILE', p_ap_inbox_file_id, p_source_uri, p_object_version_id, v_sha,
                                     p_file_size_bytes, NULL);
END;
$$;

DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger.l6d_legacy_rescan_list(integer)'::regprocedure,
      'ledger.l6d_legacy_rescan_enqueue(uuid,uuid,text,text,bigint)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard, il_erp_cdr_worker', f);
  END LOOP;
END $$;
