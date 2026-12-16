-- ============================================================================
-- il-erp-kernel | Layer 5 infrastructure lane
-- Migration 0113: SECURITY DEFINER functions (owned by il_erp_guard, pinned
-- search_path, no PUBLIC EXECUTE — ownership/grants are set in 0114).
--
--   Vendor:        set_kernel_vendor_identity()
--   Backups (§25): backup_run_start(), backup_run_record_tenant_result(), backup_run_complete()
--   Notices:       append_tenant_statutory_notice()
--   Accessibility: upsert_tenant_accessibility_settings()
--   Webhooks:      webhook_registration_payload_sha256(), register_webhook_endpoint(),
--                  mark_webhook_challenge_verified(), set_webhook_endpoint_active(),
--                  rotate_webhook_endpoint_secret(), enqueue_webhook_event(),
--                  webhook_claim_deliveries(), webhook_mark_delivered(),
--                  webhook_mark_failed(), webhook_purge_expired()
--
-- Identity: tenant-facing functions never take an actor id from the caller; the
-- actor is the verified, bound TIER3_POST session (ledger._r3_actor). When the
-- Layer 5 core lands request_context, only ledger._l5i_actor() changes.
-- Nothing here emits webhook events from Ring 1-4 functions: enqueue_webhook_event()
-- is provided for the guards to call later.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ----------------------------------------------------------------------------
-- 0. Internal helper: the verified actor of this transaction (single seam)
-- ----------------------------------------------------------------------------
CREATE FUNCTION ledger._l5i_actor(p_tenant_id UUID)
RETURNS UUID
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  RETURN ledger._r3_actor(p_tenant_id);   -- raises 42501 when no verified TIER3_POST actor is bound
END;
$$;

-- ----------------------------------------------------------------------------
-- 1. #1 kernel_vendor_identity (il_erp_vendor_admin)
-- ----------------------------------------------------------------------------
CREATE FUNCTION ledger.set_kernel_vendor_identity(
  p_software_name             TEXT,
  p_software_name_131         TEXT,
  p_vendor_vat_id             TEXT,
  p_vendor_name               TEXT,
  p_vendor_name_131           TEXT,
  p_ita_cert_pdf_storage_uri  TEXT DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  INSERT INTO ledger.kernel_vendor_identity AS k (
    id, software_name, software_name_131, vendor_vat_id, vendor_name, vendor_name_131, ita_cert_pdf_storage_uri, updated_at
  ) VALUES (
    true, p_software_name, p_software_name_131, p_vendor_vat_id, p_vendor_name, p_vendor_name_131, p_ita_cert_pdf_storage_uri, now()
  )
  ON CONFLICT (id) DO UPDATE SET
    software_name            = EXCLUDED.software_name,
    software_name_131        = EXCLUDED.software_name_131,
    vendor_vat_id            = EXCLUDED.vendor_vat_id,
    vendor_name              = EXCLUDED.vendor_name,
    vendor_name_131          = EXCLUDED.vendor_name_131,
    ita_cert_pdf_storage_uri = EXCLUDED.ita_cert_pdf_storage_uri,
    updated_at               = now();
END;
$$;

-- ----------------------------------------------------------------------------
-- 2. #4 / #15 backup verification (il_erp_backup_verifier; cluster-level, no tenant GUC)
-- ----------------------------------------------------------------------------
CREATE FUNCTION ledger.backup_run_start(
  p_cluster_id                    TEXT,
  p_backup_kind                   TEXT,
  p_quarter_code                  TEXT,
  p_primary_region                TEXT,
  p_secondary_region              TEXT,
  p_physical_anchor_location_ref  TEXT,
  p_verifier_service_id           TEXT,
  p_triggered_by_user_id          UUID DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_id      UUID := ledger.gen_uuid_v7();
  v_today   DATE := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
  v_q       INT;
  v_y       INT;
  v_in_week BOOLEAN;
BEGIN
  IF p_quarter_code IS NOT NULL AND p_quarter_code ~ '^[0-9]{4}-Q[1-4]$' THEN
    v_y := substr(p_quarter_code, 1, 4)::int;
    v_q := substr(p_quarter_code, 7, 1)::int;
    -- §25(ו)(2): quarterly copies are made in the first week of the quarter (Asia/Jerusalem)
    v_in_week := EXTRACT(YEAR FROM v_today)::int = v_y
             AND EXTRACT(MONTH FROM v_today)::int = (v_q - 1) * 3 + 1
             AND EXTRACT(DAY FROM v_today)::int BETWEEN 1 AND 7;
  END IF;

  INSERT INTO ledger.backup_verification_runs (
    id, cluster_id, backup_kind, quarter_code, is_within_first_week_of_quarter,
    primary_region, secondary_region, physical_anchor_location_ref,
    status, verifier_service_id, triggered_by_user_id, started_at
  ) VALUES (
    v_id, p_cluster_id, p_backup_kind, p_quarter_code, v_in_week,
    p_primary_region, p_secondary_region, p_physical_anchor_location_ref,
    'RUNNING', p_verifier_service_id, p_triggered_by_user_id, clock_timestamp()
  );
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.backup_run_record_tenant_result(
  p_run_id                 UUID,
  p_tenant_id              UUID,
  p_row_counts             JSONB,
  p_audit_chain_head_hash  BYTEA,
  p_sampled_doc_id         UUID,
  p_sampled_doc_sha256     BYTEA,
  p_verified_ok            BOOLEAN
)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_run   ledger.backup_verification_runs%ROWTYPE;
  v_id    UUID := ledger.gen_uuid_v7();
  v_key   TEXT;
  v_val   JSONB;
  v_known BOOLEAN;
BEGIN
  SELECT * INTO v_run FROM ledger.backup_verification_runs WHERE id = p_run_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_BACKUP_RUN_UNKNOWN: run % does not exist', p_run_id USING ERRCODE = 'P0002';
  END IF;
  IF v_run.status <> 'RUNNING' THEN
    RAISE EXCEPTION 'L5I_BACKUP_RUN_SEALED: run % is %', p_run_id, v_run.status USING ERRCODE = '55000';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.tenants WHERE id = p_tenant_id) THEN
    RAISE EXCEPTION 'L5I_BACKUP_TENANT_UNKNOWN: tenant % does not exist', p_tenant_id USING ERRCODE = 'P0002';
  END IF;

  -- row counts: a non-empty object of non-negative integers
  IF p_row_counts IS NULL OR jsonb_typeof(p_row_counts) <> 'object' OR p_row_counts = '{}'::jsonb THEN
    RAISE EXCEPTION 'L5I_BACKUP_ROW_COUNTS_INVALID: row_counts must be a non-empty JSON object' USING ERRCODE = '23514';
  END IF;
  FOR v_key, v_val IN SELECT key, value FROM jsonb_each(p_row_counts) LOOP
    IF jsonb_typeof(v_val) <> 'number' OR (v_val #>> '{}') !~ '^[0-9]+$' THEN
      RAISE EXCEPTION 'L5I_BACKUP_ROW_COUNTS_INVALID: % must be a non-negative integer', v_key USING ERRCODE = '23514';
    END IF;
  END LOOP;
  -- a restore drill must prove the books were restored (#32)
  IF v_run.backup_kind = 'RESTORE_DRILL'
     AND NOT (p_row_counts ? 'documents' AND p_row_counts ? 'journal_entries') THEN
    RAISE EXCEPTION 'L5I_BACKUP_DRILL_EVIDENCE: RESTORE_DRILL row_counts must include documents and journal_entries'
      USING ERRCODE = '23514';
  END IF;

  -- a verified restore must carry an audit head that really exists in this tenant's live chain
  -- (append-only chains: a backup head is always an ancestor of today's head). A tenant with
  -- no audit rows yet carries the genesis digest used by src/compliance/quarterly-backup-verifier.ts.
  IF p_verified_ok THEN
    v_known := EXISTS (SELECT 1 FROM ledger.audit_events
                        WHERE tenant_id = p_tenant_id AND event_hash = p_audit_chain_head_hash)
            OR EXISTS (SELECT 1 FROM ledger.security_audit_log
                        WHERE tenant_id = p_tenant_id AND row_hash = p_audit_chain_head_hash)
            OR (NOT EXISTS (SELECT 1 FROM ledger.audit_events WHERE tenant_id = p_tenant_id)
                AND p_audit_chain_head_hash = digest(convert_to(p_tenant_id::text || ':GENESIS_AUDIT_CHAIN', 'UTF8'), 'sha256'));
    IF NOT v_known THEN
      RAISE EXCEPTION 'L5I_BACKUP_AUDIT_HEAD_UNKNOWN: restored audit head is not in tenant %''s live audit chain', p_tenant_id
        USING ERRCODE = '23514';
    END IF;
  END IF;

  INSERT INTO ledger.backup_verification_tenant_results (
    id, tenant_id, backup_run_id, row_counts_jsonb, audit_chain_head_hash,
    sampled_doc_id, sampled_doc_sha256, verified_ok, verified_at
  ) VALUES (
    v_id, p_tenant_id, p_run_id, p_row_counts, p_audit_chain_head_hash,
    p_sampled_doc_id, p_sampled_doc_sha256, p_verified_ok, clock_timestamp()
  );
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.backup_run_complete(
  p_run_id                          UUID,
  p_status                          TEXT,
  p_artifact_sha256                 BYTEA,
  p_worm_manifest_sha256            BYTEA,
  p_backup_storage_uri              TEXT,
  p_restore_verified                BOOLEAN,
  p_cloud_location_attestation_ref  TEXT DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_run     ledger.backup_verification_runs%ROWTYPE;
  v_results INT;
  v_bad     INT;
BEGIN
  IF p_status NOT IN ('VERIFIED','FAILED') THEN
    RAISE EXCEPTION 'L5I_BACKUP_RUN_STATE: a run completes as VERIFIED or FAILED (got %)', p_status USING ERRCODE = '23514';
  END IF;
  SELECT * INTO v_run FROM ledger.backup_verification_runs WHERE id = p_run_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_BACKUP_RUN_UNKNOWN: run % does not exist', p_run_id USING ERRCODE = 'P0002';
  END IF;
  IF v_run.status <> 'RUNNING' THEN
    RAISE EXCEPTION 'L5I_BACKUP_RUN_SEALED: run % is %', p_run_id, v_run.status USING ERRCODE = '42501';
  END IF;

  IF p_status = 'VERIFIED' THEN
    SELECT count(*), count(*) FILTER (WHERE NOT verified_ok) INTO v_results, v_bad
      FROM ledger.backup_verification_tenant_results WHERE backup_run_id = p_run_id;
    IF v_results = 0 OR v_bad > 0 THEN
      RAISE EXCEPTION 'L5I_BACKUP_NOT_VERIFIABLE: run % has % tenant results, % failed', p_run_id, v_results, v_bad
        USING ERRCODE = '23514';
    END IF;
  END IF;

  UPDATE ledger.backup_verification_runs
     SET status                         = p_status,
         artifact_sha256                = p_artifact_sha256,
         worm_manifest_sha256           = p_worm_manifest_sha256,
         backup_storage_uri             = p_backup_storage_uri,
         restore_verified               = COALESCE(p_restore_verified, false),
         cloud_location_attestation_ref = p_cloud_location_attestation_ref,
         completed_at                   = GREATEST(clock_timestamp(), started_at)
   WHERE id = p_run_id;
END;
$$;

-- ----------------------------------------------------------------------------
-- 3. #16 tenant_statutory_notices (append-only)
-- ----------------------------------------------------------------------------
CREATE FUNCTION ledger.append_tenant_statutory_notice(
  p_tenant_id              UUID,
  p_notice_kind            TEXT,
  p_sent_date              DATE,
  p_registered_mail_ref    TEXT,
  p_location_desc          TEXT,
  p_cloud_attestation_ref  TEXT DEFAULT NULL,
  p_valid_until            DATE DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID := ledger._l5i_actor(p_tenant_id);
  v_id    UUID := ledger.gen_uuid_v7();
BEGIN
  IF p_sent_date > (now() AT TIME ZONE 'Asia/Jerusalem')::date THEN
    RAISE EXCEPTION 'L5I_NOTICE_FUTURE_DATE: a notice cannot be recorded as sent on % (future)', p_sent_date
      USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.tenant_statutory_notices (
    id, tenant_id, notice_kind, sent_date, registered_mail_ref, location_desc,
    cloud_attestation_ref, valid_until, recorded_by
  ) VALUES (
    v_id, p_tenant_id, p_notice_kind, p_sent_date, p_registered_mail_ref, p_location_desc,
    p_cloud_attestation_ref, p_valid_until, v_actor
  );
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'STATUTORY_NOTICE_RECORDED', 'tenant_statutory_notices', v_id, v_actor, NULL, NULL,
    jsonb_build_object('notice_kind', p_notice_kind, 'sent_date', p_sent_date));
  RETURN v_id;
END;
$$;

-- ----------------------------------------------------------------------------
-- 4. #19 tenant_accessibility_settings (one row per tenant)
-- ----------------------------------------------------------------------------
CREATE FUNCTION ledger.upsert_tenant_accessibility_settings(
  p_tenant_id              UUID,
  p_coordinator_name       TEXT,
  p_coordinator_phone      TEXT,
  p_coordinator_email      TEXT,
  p_statement_updated_at   DATE,
  p_tested_assistive_tech  TEXT[],
  p_statement_body_he      TEXT,
  p_logo_alt_text_he       TEXT
)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID := ledger._l5i_actor(p_tenant_id);
BEGIN
  INSERT INTO ledger.tenant_accessibility_settings AS s (
    tenant_id, coordinator_name, coordinator_phone, coordinator_email, statement_updated_at,
    tested_assistive_tech, statement_body_he, logo_alt_text_he, updated_by, updated_at
  ) VALUES (
    p_tenant_id, p_coordinator_name, p_coordinator_phone, p_coordinator_email, p_statement_updated_at,
    COALESCE(p_tested_assistive_tech, ARRAY['NVDA','JAWS','VoiceOver','TalkBack']),
    p_statement_body_he, p_logo_alt_text_he, v_actor, now()
  )
  ON CONFLICT (tenant_id) DO UPDATE SET
    coordinator_name      = EXCLUDED.coordinator_name,
    coordinator_phone     = EXCLUDED.coordinator_phone,
    coordinator_email     = EXCLUDED.coordinator_email,
    statement_updated_at  = EXCLUDED.statement_updated_at,
    tested_assistive_tech = EXCLUDED.tested_assistive_tech,
    statement_body_he     = EXCLUDED.statement_body_he,
    logo_alt_text_he      = EXCLUDED.logo_alt_text_he,
    updated_by            = EXCLUDED.updated_by,
    updated_at            = now();
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'ACCESSIBILITY_SETTINGS_UPDATED', 'tenant_accessibility_settings', p_tenant_id, v_actor, NULL, NULL,
    jsonb_build_object('statement_updated_at', p_statement_updated_at));
END;
$$;

-- ----------------------------------------------------------------------------
-- 5. Webhooks (#10 / #11 / #12)
-- ----------------------------------------------------------------------------

-- Canonical bytes a MANAGE_WEBHOOK approval token signs over: the exact URL and the
-- sorted, de-duplicated event set. Pure; the Console calls it to build the preview.
CREATE FUNCTION ledger.webhook_registration_payload_sha256(p_endpoint_url TEXT, p_subscribed_events TEXT[])
RETURNS BYTEA
LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT digest(convert_to(
           'MANAGE_WEBHOOK' || chr(10) || p_endpoint_url || chr(10) ||
           COALESCE((SELECT string_agg(DISTINCT e, ',' ORDER BY e) FROM unnest(p_subscribed_events) e), ''),
           'UTF8'), 'sha256');
$$;

-- Register an endpoint (inactive until the challenge handshake passes) + its first secret.
-- Approval: one-shot token, tenant-scoped (target_id = tenant_id) and bound to the exact
-- URL + event set through payload_sha256. Action-type / DUAL / SOLO rules are Ring 3's
-- ledger._r3_consume_token() with action 'MANAGE_WEBHOOK'.
CREATE FUNCTION ledger.register_webhook_endpoint(
  p_tenant_id           UUID,
  p_endpoint_url        TEXT,
  p_subscribed_events   TEXT[],
  p_approval_token_id   UUID,
  p_primary_secret_enc  BYTEA,
  p_kms_key_version     INTEGER DEFAULT 1
)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor  UUID := ledger._l5i_actor(p_tenant_id);
  v_env    TEXT;
  v_events TEXT[];
  v_hash   BYTEA;
  v_id     UUID := ledger.gen_uuid_v7();
BEGIN
  SELECT array_agg(DISTINCT e ORDER BY e) INTO v_events FROM unnest(p_subscribed_events) e;
  IF v_events IS NULL THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_NO_EVENTS: subscribe to at least one event' USING ERRCODE = '23514';
  END IF;

  SELECT payload_sha256 INTO v_hash FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_TOKEN_REQUIRED: a MANAGE_WEBHOOK approval token of this tenant is required'
      USING ERRCODE = '42501';
  END IF;
  IF v_hash IS DISTINCT FROM ledger.webhook_registration_payload_sha256(p_endpoint_url, v_events) THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_TOKEN_PAYLOAD_MISMATCH: the approval was given for a different URL or event set'
      USING ERRCODE = '42501';
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'MANAGE_WEBHOOK', p_tenant_id, v_actor);

  SELECT environment INTO v_env FROM ledger.tenants WHERE id = p_tenant_id;

  INSERT INTO ledger.webhook_endpoints (
    id, tenant_id, environment, endpoint_url, subscribed_events, is_active, approval_token_id, created_by
  ) VALUES (
    v_id, p_tenant_id, v_env, p_endpoint_url, v_events, false, p_approval_token_id, v_actor
  );
  INSERT INTO ledger.webhook_endpoint_secrets (
    tenant_id, environment, endpoint_id, kms_key_version, primary_secret_enc
  ) VALUES (
    p_tenant_id, v_env, v_id, p_kms_key_version, p_primary_secret_enc
  );
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'WEBHOOK_ENDPOINT_REGISTERED', 'webhook_endpoints', v_id, v_actor, NULL, NULL,
    jsonb_build_object('endpoint_url', p_endpoint_url, 'subscribed_events', to_jsonb(v_events),
                       'approval_token_id', p_approval_token_id));
  RETURN v_id;
END;
$$;

-- The webhook worker reports a passed challenge-response handshake.
CREATE FUNCTION ledger.mark_webhook_challenge_verified(p_tenant_id UUID, p_endpoint_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  UPDATE ledger.webhook_endpoints
     SET challenge_verified_at = clock_timestamp()
   WHERE tenant_id = p_tenant_id AND id = p_endpoint_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_ENDPOINT_UNKNOWN: endpoint % not found', p_endpoint_id USING ERRCODE = 'P0002';
  END IF;
END;
$$;

CREATE FUNCTION ledger.set_webhook_endpoint_active(p_tenant_id UUID, p_endpoint_id UUID, p_active BOOLEAN)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID := ledger._l5i_actor(p_tenant_id);
  v_ok    TIMESTAMPTZ;
BEGIN
  SELECT challenge_verified_at INTO v_ok FROM ledger.webhook_endpoints
   WHERE tenant_id = p_tenant_id AND id = p_endpoint_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_ENDPOINT_UNKNOWN: endpoint % not found', p_endpoint_id USING ERRCODE = 'P0002';
  END IF;
  IF p_active AND v_ok IS NULL THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_CHALLENGE_PENDING: endpoint % has not passed the challenge handshake', p_endpoint_id
      USING ERRCODE = '55000';
  END IF;
  UPDATE ledger.webhook_endpoints SET is_active = p_active WHERE tenant_id = p_tenant_id AND id = p_endpoint_id;
  PERFORM ledger.append_audit_event(
    p_tenant_id, CASE WHEN p_active THEN 'WEBHOOK_ENDPOINT_ACTIVATED' ELSE 'WEBHOOK_ENDPOINT_DEACTIVATED' END,
    'webhook_endpoints', p_endpoint_id, v_actor, NULL, NULL, '{}'::jsonb);
END;
$$;

-- Two-secret rotation: the new secret becomes primary, the old primary stays valid as
-- secondary until secondary_grace_until (60 s .. 7 days). Both are encrypted under the
-- same KMS key version; KMS key rotation itself is a Layer 6 concern.
CREATE FUNCTION ledger.rotate_webhook_endpoint_secret(
  p_tenant_id         UUID,
  p_endpoint_id       UUID,
  p_new_secret_enc    BYTEA,
  p_kms_key_version   INTEGER,
  p_grace_seconds     INTEGER DEFAULT 86400
)
RETURNS TIMESTAMPTZ
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID := ledger._l5i_actor(p_tenant_id);
  v_sec   ledger.webhook_endpoint_secrets%ROWTYPE;
  v_until TIMESTAMPTZ;
BEGIN
  IF p_grace_seconds IS NULL OR p_grace_seconds NOT BETWEEN 60 AND 604800 THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_GRACE_RANGE: grace must be 60..604800 seconds' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_sec FROM ledger.webhook_endpoint_secrets
   WHERE tenant_id = p_tenant_id AND endpoint_id = p_endpoint_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_ENDPOINT_UNKNOWN: endpoint % not found', p_endpoint_id USING ERRCODE = 'P0002';
  END IF;
  IF p_kms_key_version IS DISTINCT FROM v_sec.kms_key_version THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_KMS_VERSION: new secret must use kms_key_version % (got %)', v_sec.kms_key_version, p_kms_key_version
      USING ERRCODE = '22023';
  END IF;
  IF p_new_secret_enc = v_sec.primary_secret_enc THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_SECRET_REUSE: the new secret equals the current one' USING ERRCODE = '22023';
  END IF;
  v_until := clock_timestamp() + make_interval(secs => p_grace_seconds);
  UPDATE ledger.webhook_endpoint_secrets
     SET secondary_secret_enc  = v_sec.primary_secret_enc,
         secondary_grace_until = v_until,
         primary_secret_enc    = p_new_secret_enc,
         rotated_at            = clock_timestamp()
   WHERE id = v_sec.id;
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'WEBHOOK_SECRET_ROTATED', 'webhook_endpoint_secrets', v_sec.id, v_actor, NULL, NULL,
    jsonb_build_object('endpoint_id', p_endpoint_id, 'secondary_grace_until', v_until));
  RETURN v_until;
END;
$$;

-- Transactional outbox: called (later) from inside il_erp_guard functions, in the same
-- transaction as the business change. Builds the thin DTO from typed arguments only — no
-- caller-supplied JSON, so no PII / IBAN can be smuggled into a webhook body.
CREATE FUNCTION ledger.enqueue_webhook_event(
  p_tenant_id    UUID,
  p_event_type   TEXT,
  p_resource_id  UUID,
  p_status       TEXT,
  p_occurred_at  TIMESTAMPTZ DEFAULT NULL,
  p_event_id     UUID DEFAULT NULL
)
RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_event_id UUID := COALESCE(p_event_id, ledger.gen_uuid_v7());
  v_at       TIMESTAMPTZ := COALESCE(p_occurred_at, now());
  v_n        INTEGER;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_event_type IS NULL OR NOT (p_event_type = ANY (ledger.webhook_event_types())) THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_EVENT_UNKNOWN: % is not a webhook event type', p_event_type USING ERRCODE = '22023';
  END IF;
  IF p_resource_id IS NULL OR p_status IS NULL OR p_status !~ '^[A-Z][A-Z0-9_]{0,39}$' THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_DTO_INVALID: resource_id and an UPPER_SNAKE status are required' USING ERRCODE = '22023';
  END IF;

  INSERT INTO ledger.webhook_deliveries (tenant_id, environment, endpoint_id, event_id, event_type, payload_jsonb)
  SELECT e.tenant_id, e.environment, e.id, v_event_id, p_event_type,
         jsonb_build_object(
           'event_id', v_event_id::text,
           'type', p_event_type,
           'resource_id', p_resource_id::text,
           'status', p_status,
           'occurred_at', to_char(v_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
    FROM ledger.webhook_endpoints e
   WHERE e.tenant_id = p_tenant_id
     AND e.is_active
     AND p_event_type = ANY (e.subscribed_events)
  ON CONFLICT (tenant_id, endpoint_id, event_id) DO NOTHING;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$$;

-- Lease a batch of due deliveries (cluster-wide; the worker has no tenant GUC).
-- FOR UPDATE SKIP LOCKED => concurrent claimers never receive the same row.
-- Expired PROCESSING leases are reclaimed; a row that already used its last attempt
-- under an expired lease goes to DEAD_LETTER instead.
-- The returned attempt_count is the fencing token for webhook_mark_delivered/failed().
CREATE FUNCTION ledger.webhook_claim_deliveries(
  p_batch_size     INTEGER DEFAULT 25,
  p_lease_seconds  INTEGER DEFAULT 60
)
RETURNS TABLE (
  delivery_id            UUID,
  tenant_id              UUID,
  environment            TEXT,
  endpoint_id            UUID,
  endpoint_url           TEXT,
  event_id               UUID,
  event_type             TEXT,
  payload_jsonb          JSONB,
  attempt_count          SMALLINT,
  locked_until           TIMESTAMPTZ,
  kms_key_version        INTEGER,
  primary_secret_enc     BYTEA,
  secondary_secret_enc   BYTEA
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
#variable_conflict use_column
BEGIN
  IF p_batch_size IS NULL OR p_batch_size NOT BETWEEN 1 AND 500 THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_BATCH_RANGE: batch size must be 1..500' USING ERRCODE = '22023';
  END IF;
  IF p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 5 AND 900 THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_LEASE_RANGE: lease must be 5..900 seconds' USING ERRCODE = '22023';
  END IF;

  UPDATE ledger.webhook_deliveries d
     SET status = 'DEAD_LETTER', locked_until = NULL, last_error = 'LEASE_EXPIRED_AFTER_LAST_ATTEMPT'
   WHERE d.status = 'PROCESSING' AND d.locked_until < clock_timestamp() AND d.attempt_count >= d.max_attempts;

  RETURN QUERY
  WITH due AS (
    SELECT d.id
      FROM ledger.webhook_deliveries d
      JOIN ledger.webhook_endpoints e
        ON e.tenant_id = d.tenant_id AND e.id = d.endpoint_id AND e.environment = d.environment
     WHERE e.is_active
       AND d.attempt_count < d.max_attempts
       AND (   (d.status IN ('PENDING','RETRYING') AND d.next_attempt_at <= clock_timestamp())
            OR (d.status = 'PROCESSING' AND d.locked_until < clock_timestamp()))
     ORDER BY d.next_attempt_at, d.id
     LIMIT p_batch_size
       FOR UPDATE OF d SKIP LOCKED
  ), leased AS (
    UPDATE ledger.webhook_deliveries d
       SET status        = 'PROCESSING',
           locked_until  = clock_timestamp() + make_interval(secs => p_lease_seconds),
           attempt_count = d.attempt_count + 1
      FROM due
     WHERE d.id = due.id
    RETURNING d.id, d.tenant_id, d.environment, d.endpoint_id, d.event_id, d.event_type, d.payload_jsonb,
              d.attempt_count, d.locked_until, d.next_attempt_at
  )
  SELECT l.id, l.tenant_id, l.environment, l.endpoint_id, e.endpoint_url, l.event_id, l.event_type::text,
         l.payload_jsonb, l.attempt_count, l.locked_until, s.kms_key_version, s.primary_secret_enc,
         CASE WHEN s.secondary_grace_until > clock_timestamp() THEN s.secondary_secret_enc END
    FROM leased l
    JOIN ledger.webhook_endpoints e
      ON e.tenant_id = l.tenant_id AND e.id = l.endpoint_id
    JOIN ledger.webhook_endpoint_secrets s
      ON s.tenant_id = l.tenant_id AND s.endpoint_id = l.endpoint_id
   ORDER BY l.next_attempt_at, l.id;
END;
$$;

CREATE FUNCTION ledger.webhook_mark_delivered(
  p_delivery_id    UUID,
  p_attempt_count  SMALLINT,
  p_http_status    INTEGER
)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF p_http_status IS NULL OR p_http_status NOT BETWEEN 200 AND 299 THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_NOT_2XX: only a 2xx response marks a delivery delivered (got %)', p_http_status
      USING ERRCODE = '22023';
  END IF;
  UPDATE ledger.webhook_deliveries
     SET status = 'DELIVERED', delivered_at = clock_timestamp(), locked_until = NULL,
         last_http_status = p_http_status, last_error = NULL
   WHERE id = p_delivery_id AND status = 'PROCESSING' AND attempt_count = p_attempt_count;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_LEASE_LOST: delivery % attempt % no longer holds the lease', p_delivery_id, p_attempt_count
      USING ERRCODE = '55000';
  END IF;
END;
$$;

-- Failure: RETRYING with exponential backoff (30 s * 2^(attempt-1), capped at 6 h), or
-- DEAD_LETTER once max_attempts is used up.
CREATE FUNCTION ledger.webhook_mark_failed(
  p_delivery_id    UUID,
  p_attempt_count  SMALLINT,
  p_http_status    INTEGER,
  p_error          TEXT
)
RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_d      ledger.webhook_deliveries%ROWTYPE;
  v_status TEXT;
  v_delay  INTERVAL;
BEGIN
  SELECT * INTO v_d FROM ledger.webhook_deliveries
   WHERE id = p_delivery_id AND status = 'PROCESSING' AND attempt_count = p_attempt_count
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_LEASE_LOST: delivery % attempt % no longer holds the lease', p_delivery_id, p_attempt_count
      USING ERRCODE = '55000';
  END IF;
  v_delay  := LEAST(make_interval(secs => 30 * power(2, GREATEST(v_d.attempt_count - 1, 0))), INTERVAL '6 hours');
  v_status := CASE WHEN v_d.attempt_count >= v_d.max_attempts THEN 'DEAD_LETTER' ELSE 'RETRYING' END;
  UPDATE ledger.webhook_deliveries
     SET status           = v_status,
         locked_until     = NULL,
         next_attempt_at  = CASE WHEN v_status = 'RETRYING' THEN clock_timestamp() + v_delay ELSE next_attempt_at END,
         last_http_status = CASE WHEN p_http_status BETWEEN 100 AND 599 THEN p_http_status END,
         last_error       = left(regexp_replace(COALESCE(p_error, 'UNKNOWN'), '[[:cntrl:]]', ' ', 'g'), 200)
   WHERE id = p_delivery_id;
  RETURN v_status;
END;
$$;

-- 30-day retention purge (thin events are never kept longer). Leased rows are left alone.
CREATE FUNCTION ledger.webhook_purge_expired(p_limit INTEGER DEFAULT 5000)
RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_n INTEGER;
BEGIN
  IF p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 100000 THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_PURGE_RANGE: limit must be 1..100000' USING ERRCODE = '22023';
  END IF;
  DELETE FROM ledger.webhook_deliveries d
   WHERE d.id IN (
     SELECT x.id FROM ledger.webhook_deliveries x
      WHERE x.retain_until < now()
        AND NOT (x.status = 'PROCESSING' AND x.locked_until > clock_timestamp())
      ORDER BY x.retain_until
      LIMIT p_limit
        FOR UPDATE SKIP LOCKED);
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$$;

RESET ROLE;
