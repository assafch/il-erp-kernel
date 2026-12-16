-- ============================================================================
-- 0213 — Layer 6 lane D (part 4): attachment malware scan / CDR job queue (06-iam spec §1.3 ג #32, §2.2, L6-ADJ-12).
--
--   attachment_scan_jobs (#32, new)   3-bucket pipeline record: quarantine object (version id + SHA-256 pinned at
--                                     enqueue), verified-original WORM copy, CDR-clean derivative.
--                                     + lease_owner, lease_expires_at, updated_at (lane D additions: the job lease).
--   ap_inbox_files.scan_status guard  only the scan functions (il_erp_guard) set anything but QUARANTINED.
--   l6d_scan_job_enqueue()            tenant context (gateway request or app.tenant_id): queue a quarantined object
--   l6d_scan_job_lease()              worker: lease up to N QUARANTINED jobs (SKIP LOCKED, <= 4 SCANNING per tenant)
--   l6d_scan_job_complete()           worker: CLEAN -> CLEAN_CDR_READY | INFECTED -> MALWARE_BLOCKED | FAILED -> retry
--                                     (max 3 attempts) then SCAN_FAILED. TOCTOU (object replaced), MIME outside the
--                                     allowlist, compression bombs and resource caps end in SCAN_FAILED.
--   l6d_scan_job_expire_stale()       worker: an expired lease on the 3rd attempt ends in SCAN_FAILED
--   l6d_attachment_servable()         the lane D read path to a file URI: CLEAN_CDR_READY files only; MALWARE_BLOCKED,
--                                     QUARANTINED, SCANNING and SCAN_FAILED files are never served (also the OCR gate).
--
-- Worker role: il_erp_sig_verifier (the existing attachment-verification worker) until the spec's il_erp_cdr_worker
-- login role exists (INTEGRATION NEEDED). customs_declarations.attachment_scan_job_id gets its FK at integration: the
-- Ring 4 fixtures still insert random job ids (INTEGRATION NEEDED).
-- Lock order: ap_inbox_files (24) before attachment_scan_jobs (43), always.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE TABLE ledger.attachment_scan_jobs (
  id                           uuid         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                    uuid         NOT NULL,
  environment                  text         NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  source_kind                  text         NOT NULL CHECK (source_kind IN ('AP_INBOX_FILE','CUSTOMS_DECLARATION','TENANT_LOGO',
                                                                          'SUPPORT_ATTACHMENT')),
  ap_inbox_file_id             uuid,
  quarantine_storage_uri       text         NOT NULL CHECK (quarantine_storage_uri ~ '^s3://[a-z0-9.-]+/.+'),
  quarantine_object_version_id varchar(120) NOT NULL CHECK (length(btrim(quarantine_object_version_id)) >= 1),
  original_worm_uri            text,
  retain_until                 date,
  original_signature_status    text         NOT NULL DEFAULT 'NOT_CHECKED'
                                            CHECK (original_signature_status IN ('NOT_CHECKED','NONE','VALID_PADES',
                                                                                 'INVALID_PADES','NON_PDF')),
  clean_storage_uri            text,
  original_sha256              bytea        NOT NULL CHECK (octet_length(original_sha256) = 32),
  cdr_clean_sha256             bytea        CHECK (cdr_clean_sha256 IS NULL OR octet_length(cdr_clean_sha256) = 32),
  detected_mime                varchar(80)  CHECK (detected_mime IS NULL OR detected_mime IN ('application/pdf','image/jpeg',
                                                    'image/png','image/tiff','image/heic','application/xml','text/xml')),
  file_size_bytes              bigint       NOT NULL CHECK (file_size_bytes > 0 AND file_size_bytes <= 26214400),
  expanded_bytes               bigint       CHECK (expanded_bytes IS NULL OR expanded_bytes >= 0),
  page_count                   integer      CHECK (page_count IS NULL OR page_count >= 0),
  max_image_pixels             bigint       CHECK (max_image_pixels IS NULL OR max_image_pixels >= 0),
  scan_status                  text         NOT NULL DEFAULT 'QUARANTINED'
                                            CHECK (scan_status IN ('QUARANTINED','SCANNING','CLEAN_CDR_READY','MALWARE_BLOCKED',
                                                                   'SCAN_FAILED')),
  engine_name                  varchar(40),
  engine_version               varchar(40),
  signatures_version           varchar(60),
  cdr_version                  varchar(40),
  attempt_count                smallint     NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 3),
  engine_verdict_jsonb         jsonb,
  scanned_at                   timestamptz,
  lease_owner                  varchar(80),
  lease_expires_at             timestamptz,
  updated_at                   timestamptz  NOT NULL DEFAULT now(),
  created_at                   timestamptz  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK ((source_kind = 'AP_INBOX_FILE') = (ap_inbox_file_id IS NOT NULL)),
  CHECK (scan_status IN ('QUARANTINED','SCANNING')
         OR (engine_name IS NOT NULL AND engine_version IS NOT NULL AND signatures_version IS NOT NULL)),
  CHECK (scan_status <> 'CLEAN_CDR_READY'
         OR (clean_storage_uri IS NOT NULL AND cdr_clean_sha256 IS NOT NULL AND scanned_at IS NOT NULL
             AND expanded_bytes <= 104857600 AND COALESCE(page_count, 0) <= 500 AND COALESCE(max_image_pixels, 0) <= 100000000
             AND (source_kind NOT IN ('AP_INBOX_FILE','CUSTOMS_DECLARATION') OR original_worm_uri IS NOT NULL))),
  CHECK (source_kind <> 'CUSTOMS_DECLARATION' OR retain_until IS NOT NULL),
  CHECK ((scan_status = 'SCANNING') = (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants (id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, ap_inbox_file_id) REFERENCES ledger.ap_inbox_files (tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_asj_live ON ledger.attachment_scan_jobs (tenant_id, ap_inbox_file_id)
  WHERE ap_inbox_file_id IS NOT NULL AND scan_status IN ('QUARANTINED','SCANNING','CLEAN_CDR_READY');
CREATE INDEX ix_asj_queue ON ledger.attachment_scan_jobs (scan_status, created_at) WHERE scan_status IN ('QUARANTINED','SCANNING');
COMMENT ON TABLE ledger.attachment_scan_jobs IS
  '0213 (L6 lane D, spec #32): malware scan + CDR job per quarantined attachment. Written only by the l6d_scan_job_* '
  'functions; a MALWARE_BLOCKED / SCAN_FAILED job is terminal and its file is never served.';

ALTER TABLE ledger.attachment_scan_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.attachment_scan_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.attachment_scan_jobs FOR ALL
  USING (tenant_id = ledger.current_tenant_id()) WITH CHECK (tenant_id = ledger.current_tenant_id());
ALTER TABLE ledger.attachment_scan_jobs OWNER TO il_erp_owner;
REVOKE ALL ON ledger.attachment_scan_jobs FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ledger.attachment_scan_jobs TO il_erp_guard;
CREATE TRIGGER trg_attachment_scan_jobs_no_truncate BEFORE TRUNCATE ON ledger.attachment_scan_jobs
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.attachment_scan_jobs ENABLE ALWAYS TRIGGER trg_attachment_scan_jobs_no_truncate;

-- ---------------------------------------------------------------- job row guard
CREATE FUNCTION ledger.tg_l6d_attachment_scan_jobs_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.retain_until IS NULL OR CURRENT_DATE <= OLD.retain_until THEN
      RAISE EXCEPTION 'SCAN_JOB_RETAINED: scan job evidence is kept until % (statutory WORM anchor)',
        COALESCE(OLD.retain_until::text, 'PERMANENT') USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;
  IF TG_OP = 'INSERT' THEN
    NEW.created_at := now();
    NEW.updated_at := now();
    IF NEW.scan_status <> 'QUARANTINED' OR NEW.attempt_count <> 0 OR NEW.scanned_at IS NOT NULL OR NEW.lease_owner IS NOT NULL
       OR NEW.clean_storage_uri IS NOT NULL OR NEW.cdr_clean_sha256 IS NOT NULL OR NEW.original_worm_uri IS NOT NULL THEN
      RAISE EXCEPTION 'SCAN_JOB_LIFECYCLE: a scan job starts QUARANTINED with no results' USING ERRCODE = '23514';
    END IF;
    IF NEW.source_kind = 'CUSTOMS_DECLARATION' AND NEW.retain_until < (CURRENT_DATE + INTERVAL '7 years')::date THEN
      RAISE EXCEPTION 'SCAN_JOB_RETAINED: customs evidence (BL/AWB, EUR.1) is retained for at least 7 years' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  -- UPDATE
  IF (NEW.tenant_id, NEW.environment, NEW.source_kind, NEW.quarantine_storage_uri, NEW.quarantine_object_version_id,
      NEW.original_sha256, NEW.file_size_bytes, NEW.created_at)
       IS DISTINCT FROM (OLD.tenant_id, OLD.environment, OLD.source_kind, OLD.quarantine_storage_uri,
                         OLD.quarantine_object_version_id, OLD.original_sha256, OLD.file_size_bytes, OLD.created_at)
     OR NEW.ap_inbox_file_id IS DISTINCT FROM OLD.ap_inbox_file_id THEN
    RAISE EXCEPTION 'SCAN_JOB_IMMUTABLE: the quarantined object a job scans never changes' USING ERRCODE = '42501';
  END IF;
  IF OLD.retain_until IS NOT NULL AND (NEW.retain_until IS NULL OR NEW.retain_until < OLD.retain_until) THEN
    RAISE EXCEPTION 'SCAN_JOB_RETAINED: retain_until cannot be shortened or cleared' USING ERRCODE = '42501';
  END IF;
  IF OLD.scan_status IN ('CLEAN_CDR_READY','MALWARE_BLOCKED','SCAN_FAILED') THEN
    IF NEW.scan_status <> OLD.scan_status OR NEW.clean_storage_uri IS DISTINCT FROM OLD.clean_storage_uri
       OR NEW.original_worm_uri IS DISTINCT FROM OLD.original_worm_uri OR NEW.cdr_clean_sha256 IS DISTINCT FROM OLD.cdr_clean_sha256 THEN
      RAISE EXCEPTION 'SCAN_JOB_TERMINAL: a % job never changes its outcome', OLD.scan_status USING ERRCODE = '42501';
    END IF;
  ELSIF NOT ((OLD.scan_status = 'QUARANTINED' AND NEW.scan_status IN ('QUARANTINED','SCANNING'))
          OR (OLD.scan_status = 'SCANNING' AND NEW.scan_status IN ('SCANNING','QUARANTINED','CLEAN_CDR_READY','MALWARE_BLOCKED',
                                                                   'SCAN_FAILED'))) THEN
    RAISE EXCEPTION 'SCAN_JOB_LIFECYCLE: % -> % is not allowed', OLD.scan_status, NEW.scan_status USING ERRCODE = '23514';
  END IF;
  IF NEW.attempt_count < OLD.attempt_count THEN
    RAISE EXCEPTION 'SCAN_JOB_LIFECYCLE: attempt_count never decreases' USING ERRCODE = '23514';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6d_attachment_scan_jobs_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.attachment_scan_jobs
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_attachment_scan_jobs_guard();
ALTER TABLE ledger.attachment_scan_jobs ENABLE ALWAYS TRIGGER trg_l6d_attachment_scan_jobs_guard;

-- ---------------------------------------------------------------- ap_inbox_files.scan_status: only the scan pipeline sets it
CREATE FUNCTION ledger.tg_l6d_ap_inbox_files_scan_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.scan_status <> 'QUARANTINED' AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'SCAN_STATUS_GUARDED: a new AP inbox file starts QUARANTINED (only the scan pipeline clears it)'
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW.scan_status IS DISTINCT FROM OLD.scan_status AND current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'SCAN_STATUS_GUARDED: scan_status is set only by the scan pipeline (caller=%)', current_user
      USING ERRCODE = '42501';
  ELSIF OLD.scan_status = 'MALWARE_BLOCKED' AND NEW.scan_status <> 'MALWARE_BLOCKED' THEN
    RAISE EXCEPTION 'SCAN_STATUS_GUARDED: a MALWARE_BLOCKED file stays blocked' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6d_ap_inbox_files_scan_guard
  BEFORE INSERT OR UPDATE ON ledger.ap_inbox_files
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_ap_inbox_files_scan_guard();
ALTER TABLE ledger.ap_inbox_files ENABLE ALWAYS TRIGGER trg_l6d_ap_inbox_files_scan_guard;

-- ---------------------------------------------------------------- enqueue (tenant context)
CREATE FUNCTION ledger.l6d_scan_job_enqueue(p_source_kind text, p_ap_inbox_file_id uuid, p_quarantine_storage_uri text,
                                            p_quarantine_object_version_id text, p_original_sha256 bytea,
                                            p_file_size_bytes bigint, p_retain_until date DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tenant uuid := ledger.current_tenant_id();
  v_env    text;
  f        ledger.ap_inbox_files;
  v_id     uuid;
  v_ret    date := p_retain_until;
BEGIN
  IF v_tenant IS NULL THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_REQUIRED: set the tenant before queueing a scan' USING ERRCODE = '42501';
  END IF;
  SELECT t.environment INTO v_env FROM ledger.tenants t WHERE t.id = v_tenant;
  IF p_source_kind = 'AP_INBOX_FILE' THEN
    -- lock order: ap_inbox_files (24) before attachment_scan_jobs (43)
    SELECT * INTO f FROM ledger.ap_inbox_files x WHERE x.tenant_id = v_tenant AND x.id = p_ap_inbox_file_id FOR SHARE;
    IF f.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: AP inbox file %', p_ap_inbox_file_id USING ERRCODE = 'P0002';
    END IF;
    IF f.scan_status <> 'QUARANTINED' THEN
      RAISE EXCEPTION 'SCAN_JOB_LIFECYCLE: file % is % (only a QUARANTINED file is queued)', f.id, f.scan_status
        USING ERRCODE = 'L5409';
    END IF;
    IF NOT ledger._l5_ct_equal(f.file_sha256, p_original_sha256) THEN
      RAISE EXCEPTION 'SCAN_HASH_MISMATCH: the quarantined object hash differs from the received file hash' USING ERRCODE = 'L5409';
    END IF;
    v_ret := GREATEST(COALESCE(v_ret, f.retain_until), f.retain_until);
  ELSIF p_ap_inbox_file_id IS NOT NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: ap_inbox_file_id is only for source_kind AP_INBOX_FILE' USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.attachment_scan_jobs (tenant_id, environment, source_kind, ap_inbox_file_id, quarantine_storage_uri,
         quarantine_object_version_id, original_sha256, file_size_bytes, retain_until)
  VALUES (v_tenant, v_env, p_source_kind, p_ap_inbox_file_id, p_quarantine_storage_uri, p_quarantine_object_version_id,
          p_original_sha256, p_file_size_bytes, v_ret)
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('scan_job_id', v_id::text, 'scan_status', 'QUARANTINED', 'source_kind', p_source_kind);
END;
$$;

-- ---------------------------------------------------------------- worker: lease
CREATE FUNCTION ledger.l6d_scan_job_lease(p_worker text, p_lease_seconds integer DEFAULT 120, p_limit integer DEFAULT 1)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  j     ledger.attachment_scan_jobs;
  v_out jsonb := '[]'::jsonb;
  v_n   integer := 0;
  v_cap integer := LEAST(GREATEST(COALESCE(p_limit, 1), 1), 50);
BEGIN
  IF p_worker IS NULL OR p_worker !~ '^[A-Za-z0-9._:-]{1,80}$' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: worker id' USING ERRCODE = '23514';
  END IF;
  FOR j IN
    SELECT * FROM ledger.attachment_scan_jobs x
     WHERE (x.scan_status = 'QUARANTINED' OR (x.scan_status = 'SCANNING' AND x.lease_expires_at <= now() AND x.attempt_count < 3))
       AND x.attempt_count < 3
     ORDER BY x.created_at
     FOR UPDATE SKIP LOCKED
  LOOP
    EXIT WHEN v_n >= v_cap;
    -- per-tenant concurrency cap (spec §2.2: <= 4 jobs in the sandbox per tenant)
    CONTINUE WHEN (SELECT count(*) FROM ledger.attachment_scan_jobs s
                    WHERE s.tenant_id = j.tenant_id AND s.scan_status = 'SCANNING' AND s.lease_expires_at > now()) >= 4;
    UPDATE ledger.attachment_scan_jobs x
       SET scan_status = 'SCANNING', attempt_count = x.attempt_count + 1, lease_owner = p_worker,
           lease_expires_at = now() + make_interval(secs => LEAST(GREATEST(COALESCE(p_lease_seconds, 120), 10), 900))
     WHERE x.id = j.id
     RETURNING * INTO j;
    v_out := v_out || jsonb_build_object('scan_job_id', j.id::text, 'tenant_id', j.tenant_id::text, 'environment', j.environment,
               'source_kind', j.source_kind, 'quarantine_storage_uri', j.quarantine_storage_uri,
               'quarantine_object_version_id', j.quarantine_object_version_id, 'original_sha256', encode(j.original_sha256, 'hex'),
               'file_size_bytes', j.file_size_bytes, 'attempt', j.attempt_count, 'lease_expires_at', j.lease_expires_at);
    v_n := v_n + 1;
  END LOOP;
  RETURN v_out;
END;
$$;

-- ---------------------------------------------------------------- worker: complete
-- p_result: { verdict: CLEAN|INFECTED|FAILED, engine_name, engine_version, signatures_version, cdr_version,
--             observed_object_version_id, observed_sha256 (hex), detected_mime, expanded_bytes, page_count, max_image_pixels,
--             original_signature_status, original_worm_uri, clean_storage_uri, cdr_clean_sha256 (hex), detail {...} }
CREATE FUNCTION ledger.l6d_scan_job_complete(p_job_id uuid, p_worker text, p_result jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  j        ledger.attachment_scan_jobs;
  v_tenant uuid;
  v_file   uuid;
  v_status text;
  v_reason text;
  v_mime   text := p_result ->> 'detected_mime';
  v_exp    bigint := (p_result ->> 'expanded_bytes')::bigint;
  v_pages  integer := (p_result ->> 'page_count')::integer;
  v_pix    bigint := (p_result ->> 'max_image_pixels')::bigint;
  v_sig    text := COALESCE(p_result ->> 'original_signature_status', 'NOT_CHECKED');
  v_obs    bytea;
  v_clean  bytea;
  v_engine text := COALESCE(NULLIF(p_result ->> 'engine_name', ''), 'unknown');
  v_ever   text := COALESCE(NULLIF(p_result ->> 'engine_version', ''), 'unknown');
  v_sigv   text := COALESCE(NULLIF(p_result ->> 'signatures_version', ''), 'unknown');
BEGIN
  IF p_result IS NULL OR jsonb_typeof(p_result) <> 'object' OR p_result ->> 'verdict' NOT IN ('CLEAN','INFECTED','FAILED') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: verdict must be CLEAN, INFECTED or FAILED' USING ERRCODE = '23514';
  END IF;
  BEGIN
    v_obs   := decode(p_result ->> 'observed_sha256', 'hex');
    v_clean := decode(p_result ->> 'cdr_clean_sha256', 'hex');
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: hashes are hex' USING ERRCODE = '23514';
  END;
  -- lock order: read the job without a lock, lock the AP file (24), then the job (43), then re-check
  SELECT x.tenant_id, x.ap_inbox_file_id INTO v_tenant, v_file FROM ledger.attachment_scan_jobs x WHERE x.id = p_job_id;
  IF v_tenant IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: scan job %', p_job_id USING ERRCODE = 'P0002';
  END IF;
  IF v_file IS NOT NULL THEN
    PERFORM 1 FROM ledger.ap_inbox_files f WHERE f.tenant_id = v_tenant AND f.id = v_file FOR UPDATE;
  END IF;
  SELECT * INTO j FROM ledger.attachment_scan_jobs x WHERE x.id = p_job_id FOR UPDATE;
  IF j.scan_status <> 'SCANNING' OR j.lease_owner IS DISTINCT FROM p_worker OR j.lease_expires_at <= now() THEN
    RAISE EXCEPTION 'SCAN_LEASE_LOST: job % is not leased by % (status %)', p_job_id, p_worker, j.scan_status USING ERRCODE = 'L5409';
  END IF;

  IF (p_result ->> 'observed_object_version_id') IS DISTINCT FROM j.quarantine_object_version_id
     OR v_obs IS NULL OR NOT ledger._l5_ct_equal(v_obs, j.original_sha256) THEN
    v_status := 'SCAN_FAILED'; v_reason := 'TOCTOU_OBJECT_REPLACED';          -- the quarantined object changed after upload
  ELSIF p_result ->> 'verdict' = 'INFECTED' THEN
    v_status := 'MALWARE_BLOCKED'; v_reason := 'ENGINE_DETECTION';
  ELSIF p_result ->> 'verdict' = 'FAILED' THEN
    v_status := CASE WHEN j.attempt_count >= 3 THEN 'SCAN_FAILED' ELSE 'QUARANTINED' END;
    v_reason := 'ENGINE_FAILED';
  ELSIF v_mime IS NULL OR v_mime NOT IN ('application/pdf','image/jpeg','image/png','image/tiff','image/heic','application/xml',
                                          'text/xml') THEN
    v_status := 'SCAN_FAILED'; v_reason := 'MIME_NOT_ALLOWED';
  ELSIF v_exp IS NULL OR v_exp > 104857600 OR v_exp > j.file_size_bytes * 100 THEN
    v_status := 'SCAN_FAILED'; v_reason := 'DECOMPRESSION_LIMIT';
  ELSIF COALESCE(v_pages, 0) > 500 OR COALESCE(v_pix, 0) > 100000000 THEN
    v_status := 'SCAN_FAILED'; v_reason := 'RESOURCE_LIMIT';
  ELSIF NULLIF(p_result ->> 'clean_storage_uri', '') IS NULL OR v_clean IS NULL OR octet_length(v_clean) <> 32
        OR (j.source_kind IN ('AP_INBOX_FILE','CUSTOMS_DECLARATION') AND NULLIF(p_result ->> 'original_worm_uri', '') IS NULL) THEN
    v_status := 'SCAN_FAILED'; v_reason := 'CDR_OUTPUT_MISSING';
  ELSE
    v_status := 'CLEAN_CDR_READY'; v_reason := NULL;
  END IF;

  IF v_status = 'QUARANTINED' THEN
    UPDATE ledger.attachment_scan_jobs x
       SET scan_status = 'QUARANTINED', lease_owner = NULL, lease_expires_at = NULL,
           engine_verdict_jsonb = jsonb_build_object('reason', v_reason, 'attempt', j.attempt_count, 'detail', p_result -> 'detail')
     WHERE x.id = j.id;
    RETURN jsonb_build_object('scan_job_id', j.id::text, 'scan_status', 'QUARANTINED', 'retry', true, 'attempt', j.attempt_count);
  END IF;

  UPDATE ledger.attachment_scan_jobs x
     SET scan_status = v_status, lease_owner = NULL, lease_expires_at = NULL, scanned_at = now(),
         engine_name = left(v_engine, 40), engine_version = left(v_ever, 40), signatures_version = left(v_sigv, 60),
         cdr_version = left(p_result ->> 'cdr_version', 40),
         detected_mime = CASE WHEN v_mime IN ('application/pdf','image/jpeg','image/png','image/tiff','image/heic',
                                               'application/xml','text/xml') THEN v_mime END,
         expanded_bytes = v_exp, page_count = v_pages, max_image_pixels = v_pix,
         original_signature_status = CASE WHEN v_status = 'CLEAN_CDR_READY' THEN v_sig ELSE x.original_signature_status END,
         original_worm_uri = CASE WHEN v_status = 'CLEAN_CDR_READY' THEN p_result ->> 'original_worm_uri' END,
         clean_storage_uri = CASE WHEN v_status = 'CLEAN_CDR_READY' THEN p_result ->> 'clean_storage_uri' END,
         cdr_clean_sha256 = CASE WHEN v_status = 'CLEAN_CDR_READY' THEN v_clean END,
         engine_verdict_jsonb = jsonb_build_object('verdict', p_result ->> 'verdict', 'reason', v_reason,
                                                   'reported_mime', v_mime, 'detail', p_result -> 'detail')
   WHERE x.id = j.id;

  IF v_file IS NOT NULL THEN
    UPDATE ledger.ap_inbox_files f
       SET scan_status = v_status,
           original_worm_uri = CASE WHEN v_status = 'CLEAN_CDR_READY' THEN COALESCE(f.original_worm_uri, p_result ->> 'original_worm_uri')
                                    ELSE f.original_worm_uri END,
           clean_uri = CASE WHEN v_status = 'CLEAN_CDR_READY' THEN p_result ->> 'clean_storage_uri' ELSE NULL END,
           evidence_retain_until = CASE WHEN v_status = 'CLEAN_CDR_READY' THEN GREATEST(f.evidence_retain_until, f.retain_until)
                                        ELSE f.evidence_retain_until END
     WHERE f.tenant_id = v_tenant AND f.id = v_file;
  END IF;
  RETURN jsonb_build_object('scan_job_id', j.id::text, 'scan_status', v_status, 'reason', v_reason);
END;
$$;

-- ---------------------------------------------------------------- worker: expired leases on the last attempt
CREATE FUNCTION ledger.l6d_scan_job_expire_stale()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  r     record;
  j     ledger.attachment_scan_jobs;
  v_n   integer := 0;
BEGIN
  FOR r IN SELECT x.id, x.tenant_id, x.ap_inbox_file_id FROM ledger.attachment_scan_jobs x
            WHERE x.scan_status = 'SCANNING' AND x.lease_expires_at <= now() AND x.attempt_count >= 3
            ORDER BY x.ap_inbox_file_id NULLS LAST, x.id LOOP   -- one transaction per row would be better; fixed order avoids deadlocks
    IF r.ap_inbox_file_id IS NOT NULL THEN
      PERFORM 1 FROM ledger.ap_inbox_files f WHERE f.tenant_id = r.tenant_id AND f.id = r.ap_inbox_file_id FOR UPDATE;
    END IF;
    SELECT * INTO j FROM ledger.attachment_scan_jobs x WHERE x.id = r.id FOR UPDATE SKIP LOCKED;
    CONTINUE WHEN j.id IS NULL OR j.scan_status <> 'SCANNING' OR j.lease_expires_at > now();
    UPDATE ledger.attachment_scan_jobs x
       SET scan_status = 'SCAN_FAILED', lease_owner = NULL, lease_expires_at = NULL, scanned_at = now(),
           engine_name = 'il-erp-cdr-orchestrator', engine_version = '1', signatures_version = 'NONE',
           engine_verdict_jsonb = jsonb_build_object('reason', 'LEASE_EXPIRED_MAX_ATTEMPTS', 'attempts', j.attempt_count)
     WHERE x.id = j.id;
    IF j.ap_inbox_file_id IS NOT NULL THEN
      UPDATE ledger.ap_inbox_files f SET scan_status = 'SCAN_FAILED' WHERE f.tenant_id = j.tenant_id AND f.id = j.ap_inbox_file_id;
    END IF;
    v_n := v_n + 1;
  END LOOP;
  RETURN jsonb_build_object('failed', v_n);
END;
$$;

-- ---------------------------------------------------------------- the lane D read path to an AP file URI (and the OCR gate)
CREATE FUNCTION ledger.l6d_attachment_servable(p_ap_inbox_file_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  f ledger.ap_inbox_files;
BEGIN
  SELECT * INTO f FROM ledger.ap_inbox_files x
   WHERE x.tenant_id = ledger.current_tenant_id() AND x.id = p_ap_inbox_file_id;
  IF f.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: AP inbox file %', p_ap_inbox_file_id USING ERRCODE = 'P0002';
  END IF;
  IF f.scan_status <> 'CLEAN_CDR_READY' OR f.clean_uri IS NULL THEN
    RAISE EXCEPTION 'ATTACHMENT_NOT_SERVABLE: file % is % (only a CDR-clean derivative is ever served or OCR-ed)', f.id,
      f.scan_status USING ERRCODE = 'L5409';
  END IF;
  RETURN jsonb_build_object('ap_inbox_file_id', f.id::text, 'scan_status', f.scan_status, 'clean_uri', f.clean_uri);
END;
$$;

DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger.tg_l6d_attachment_scan_jobs_guard()'::regprocedure,
      'ledger.tg_l6d_ap_inbox_files_scan_guard()'::regprocedure,
      'ledger.l6d_scan_job_enqueue(text,uuid,text,text,bytea,bigint,date)'::regprocedure,
      'ledger.l6d_scan_job_lease(text,integer,integer)'::regprocedure,
      'ledger.l6d_scan_job_complete(uuid,text,jsonb)'::regprocedure,
      'ledger.l6d_scan_job_expire_stale()'::regprocedure,
      'ledger.l6d_attachment_servable(uuid)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.l6d_scan_job_enqueue(text,uuid,text,text,bytea,bigint,date)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_sig_verifier;
GRANT EXECUTE ON FUNCTION ledger.l6d_scan_job_lease(text,integer,integer) TO il_erp_sig_verifier;
GRANT EXECUTE ON FUNCTION ledger.l6d_scan_job_complete(uuid,text,jsonb) TO il_erp_sig_verifier;
GRANT EXECUTE ON FUNCTION ledger.l6d_scan_job_expire_stale() TO il_erp_sig_verifier;
GRANT EXECUTE ON FUNCTION ledger.l6d_attachment_servable(uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
