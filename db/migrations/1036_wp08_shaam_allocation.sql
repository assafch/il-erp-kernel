-- ============================================================================
-- 1036 — WP-08 (`shaam-customer-allocation`):
--   SHAAM OAuth2 token storage under per-tenant lock (C-16), pending allocation
--   listing with 72-hour deadline tracking, outcome recording wrapper, human
--   refusal decisions (CONTINUE / CANCEL / RETRY / FURTHER_OBJECTION per C-17
--   & DECISIONS.md #5), pre-allocated emergency number pool loader, and
--   Section 40b outage declaration / eligibility reporting.
--
-- Functions exposed via `SHAAM_MODULE` (`src/layer5/shaam-routes.ts`):
--   1. ledger.gw_shaam_oauth_store_token(p_payload jsonb)        [console-only]
--   2. ledger.gw_shaam_list_pending(p_filter jsonb)              [read, MCP]
--   3. ledger.gw_shaam_record_outcome(p_payload jsonb)           [tier3 write]
--   4. ledger.gw_shaam_decision(p_payload jsonb)                 [tier3 write]
--   5. ledger.gw_shaam_emergency_numbers_load(p_payload jsonb)   [console-only]
--   6. ledger.gw_shaam_outage_report(p_payload jsonb)            [tier3 write]
--
-- Security & Compliance Invariants:
--   * Every function uses `gw_shaam_*` naming (preserving L5 contract #43),
--     is SECURITY DEFINER, owned by `il_erp_guard`, `REVOKE ALL FROM PUBLIC`,
--     with `SET search_path TO 'pg_catalog', 'public', 'ledger'`.
--   * Console-only functions enforce `ledger.l6a_console_ctx()` + `shaam.configure`
--     permission, refusing MCP, AGENT keys, and REST API keys with L5403.
--   * OAuth token store/rotate acquires the exact per-tenant advisory lock
--     (`SHAAM_OAUTH_REFRESH:<tenant_id>`) + `SELECT ... FOR UPDATE` on
--     `ledger.shaam_oauth_tokens` (C-16 single-use refresh-token safety), and
--     NEVER returns or audits raw token bytes.
--   * `DECISION_CANCEL` on a `PENDING_SHAAM` invoice sets `is_cancelled_1228=true`
--     (`status='CANCELLED_BEFORE_ISSUE'`) with ZERO journal entry and ZERO 330
--     credit memo (DECISIONS.md #5).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- 1. Store / rotate SHAAM OAuth2 token under per-tenant lock (console-only)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_shaam_oauth_store_token(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  s                  ledger.console_sessions;
  v_can_configure    boolean;
  v_tenant_env       text;
  v_expected_shaam   text;
  v_shaam_env        text;
  v_scope            text;
  v_access_b64       text;
  v_refresh_b64      text;
  v_access_enc       bytea;
  v_refresh_enc      bytea;
  v_access_exp       timestamptz;
  v_refresh_issued   timestamptz;
  v_refresh_exp      timestamptz;
  v_consented_on     timestamptz;
  v_kms_key_version  integer;
  v_existing         ledger.shaam_oauth_tokens%ROWTYPE;
  v_row              ledger.shaam_oauth_tokens%ROWTYPE;
  v_rotated          boolean := false;
  v_status           text;
BEGIN
  s := ledger.l6a_console_ctx();

  v_can_configure := COALESCE(
    (ledger.iam_evaluate_access(s.tenant_id, s.user_id, 'shaam.configure') ->> 'allowed')::boolean,
    false
  );
  IF NOT v_can_configure THEN
    RAISE EXCEPTION 'IAM_FORBIDDEN: storing SHAAM OAuth tokens requires the shaam.configure permission'
      USING ERRCODE = 'L5403';
  END IF;

  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  SELECT environment INTO v_tenant_env
    FROM ledger.tenants
   WHERE id = s.tenant_id
   FOR KEY SHARE;

  v_expected_shaam := CASE WHEN v_tenant_env = 'LIVE' THEN 'PRODUCTION' ELSE 'SANDBOX' END;
  v_shaam_env := upper(btrim(COALESCE(NULLIF(p_payload ->> 'shaam_env', ''), v_expected_shaam)));
  IF v_shaam_env NOT IN ('SANDBOX', 'PRODUCTION') THEN
    RAISE EXCEPTION 'SHAAM_INVALID_ENV: shaam_env must be SANDBOX or PRODUCTION' USING ERRCODE = 'L5422';
  END IF;
  IF v_shaam_env <> v_expected_shaam THEN
    RAISE EXCEPTION 'SHAAM_ENV_MISMATCH: tenant environment % requires shaam_env % (got %)',
      v_tenant_env, v_expected_shaam, v_shaam_env
      USING ERRCODE = 'L5422';
  END IF;

  v_scope := btrim(COALESCE(NULLIF(p_payload ->> 'scope', ''), 'invoices'));
  IF v_scope = '' OR length(v_scope) > 200 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: scope must be 1..200 non-blank characters' USING ERRCODE = 'L5422';
  END IF;

  v_access_b64  := NULLIF(btrim(COALESCE(p_payload ->> 'access_token_enc_b64', '')), '');
  v_refresh_b64 := NULLIF(btrim(COALESCE(p_payload ->> 'refresh_token_enc_b64', '')), '');
  IF v_access_b64 IS NULL OR v_refresh_b64 IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: access_token_enc_b64 and refresh_token_enc_b64 are required'
      USING ERRCODE = 'L5422';
  END IF;

  BEGIN
    v_access_enc  := decode(v_access_b64, 'base64');
    v_refresh_enc := decode(v_refresh_b64, 'base64');
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: access_token_enc_b64 and refresh_token_enc_b64 must be valid base64'
      USING ERRCODE = 'L5422';
  END;

  IF octet_length(v_access_enc) = 0 OR octet_length(v_refresh_enc) = 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: encrypted token bytes must not be empty' USING ERRCODE = 'L5422';
  END IF;

  IF NULLIF(btrim(COALESCE(p_payload ->> 'access_token_expires_at', '')), '') IS NULL
     OR NULLIF(btrim(COALESCE(p_payload ->> 'refresh_token_expires_at', '')), '') IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: access_token_expires_at and refresh_token_expires_at are required'
      USING ERRCODE = 'L5422';
  END IF;

  v_access_exp     := (p_payload ->> 'access_token_expires_at')::timestamptz;
  v_refresh_exp    := (p_payload ->> 'refresh_token_expires_at')::timestamptz;
  v_refresh_issued := COALESCE(NULLIF(p_payload ->> 'refresh_token_issued_at', '')::timestamptz, now());
  v_consented_on   := COALESCE(NULLIF(p_payload ->> 'consented_on', '')::timestamptz, now());

  IF v_refresh_exp <= now() THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: refresh_token_expires_at must be in the future'
      USING ERRCODE = 'L5422';
  END IF;

  IF p_payload ? 'kms_key_version' AND p_payload ->> 'kms_key_version' IS NOT NULL THEN
    v_kms_key_version := (p_payload ->> 'kms_key_version')::integer;
  ELSE
    SELECT max(k.key_version) INTO v_kms_key_version
      FROM ledger.tenant_kms_keys k
     WHERE k.tenant_id = s.tenant_id
       AND k.environment = v_tenant_env
       AND k.key_purpose = 'OAUTH_SECRETS'
       AND k.status = 'ACTIVE';
    v_kms_key_version := COALESCE(v_kms_key_version, 1);
  END IF;

  v_status := CASE
    WHEN v_refresh_exp <= now() + INTERVAL '14 days' THEN 'EXPIRING'
    ELSE 'ACTIVE'
  END;

  -- C-16: per-tenant refresh/store serialization lock (matches ShaamOAuthTokenVault lock key)
  PERFORM pg_advisory_xact_lock(hashtextextended('SHAAM_OAUTH_REFRESH:' || s.tenant_id::text, 0));

  SELECT * INTO v_existing
    FROM ledger.shaam_oauth_tokens
   WHERE tenant_id = s.tenant_id
     AND shaam_env = v_shaam_env
     AND scope = v_scope
   FOR UPDATE;

  IF FOUND THEN
    v_rotated := true;
    UPDATE ledger.shaam_oauth_tokens
       SET kms_key_version                = v_kms_key_version,
           token_version                  = token_version + 1,
           access_token_enc               = v_access_enc,
           access_token_expires_at        = v_access_exp,
           refresh_token_enc              = v_refresh_enc,
           refresh_token_issued_at        = v_refresh_issued,
           refresh_token_expires_at       = v_refresh_exp,
           consented_on                   = v_consented_on,
           alert_day75_sent_at            = NULL,
           alert_day76_sent_at            = NULL,
           alert_day83_sent_at            = NULL,
           alert_day88_sent_at            = NULL,
           refresh_in_flight_at           = NULL,
           refresh_in_flight_token_sha256 = NULL,
           refresh_in_flight_backend_pid  = NULL,
           status                         = v_status,
           updated_at                     = now()
     WHERE id = v_existing.id
       AND tenant_id = s.tenant_id
    RETURNING * INTO v_row;
  ELSE
    INSERT INTO ledger.shaam_oauth_tokens (
      tenant_id, shaam_env, scope, kms_key_version, token_version,
      access_token_enc, access_token_expires_at,
      refresh_token_enc, refresh_token_issued_at, refresh_token_expires_at,
      consented_on, status
    ) VALUES (
      s.tenant_id, v_shaam_env, v_scope, v_kms_key_version, 1,
      v_access_enc, v_access_exp,
      v_refresh_enc, v_refresh_issued, v_refresh_exp,
      v_consented_on, v_status
    )
    RETURNING * INTO v_row;
  END IF;

  PERFORM ledger.append_audit_event(
    s.tenant_id,
    'SHAAM_OAUTH_TOKEN_STORED',
    'shaam_oauth_tokens',
    v_row.id,
    s.user_id,
    NULL,
    NULL,
    jsonb_build_object(
      'shaam_env',                v_row.shaam_env,
      'scope',                    v_row.scope,
      'kms_key_version',          v_row.kms_key_version,
      'token_version',            v_row.token_version,
      'rotated',                  v_rotated,
      'status',                   v_row.status,
      'access_token_expires_at',  v_row.access_token_expires_at,
      'refresh_token_expires_at', v_row.refresh_token_expires_at
    )
  );

  RETURN jsonb_build_object(
    'id',                       v_row.id,
    'shaam_env',                v_row.shaam_env,
    'environment',              v_row.environment,
    'scope',                    v_row.scope,
    'kms_key_version',          v_row.kms_key_version,
    'token_version',            v_row.token_version,
    'status',                   v_row.status,
    'access_token_expires_at',  v_row.access_token_expires_at,
    'refresh_token_issued_at',  v_row.refresh_token_issued_at,
    'refresh_token_expires_at', v_row.refresh_token_expires_at,
    'consented_on',             v_row.consented_on,
    'rotated',                  v_rotated,
    'updated_at',               v_row.updated_at
  );
END;
$function$;

ALTER FUNCTION ledger.gw_shaam_oauth_store_token(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_shaam_oauth_store_token(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_shaam_oauth_store_token(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 2. List pending SHAAM allocations with 72-hour deadline & retry count
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_shaam_list_pending(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_filter      jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_alloc_stat  text;
  v_limit       integer;
  v_items       jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  v_alloc_stat := NULLIF(btrim(COALESCE(v_filter ->> 'allocation_status', '')), '');
  IF v_alloc_stat IS NOT NULL AND v_alloc_stat NOT IN (
    'QUEUED', 'IN_FLIGHT', 'REFUSED_460', 'REFUSED_461', 'ERROR_RETRYABLE'
  ) THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unsupported allocation_status filter %', v_alloc_stat
      USING ERRCODE = 'L5422';
  END IF;

  v_limit := COALESCE(NULLIF(v_filter ->> 'limit', '')::integer, 50);
  IF v_limit < 1 OR v_limit > 200 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: limit must be between 1 and 200' USING ERRCODE = 'L5422';
  END IF;

  WITH pending_docs AS (
    SELECT
      d.id AS document_id,
      d.doc_type,
      d.doc_no,
      d.doc_date,
      d.status AS doc_status,
      d.customer_id,
      d.snapshot_name,
      d.snapshot_vat_id,
      d.amount_after_discount_agorot,
      d.vat_amount_agorot,
      d.total_inc_vat_agorot,
      d.issue_timestamp,
      COALESCE(d.pending_deadline_at, d.issue_timestamp + INTERVAL '72 hours') AS deadline_at,
      la.id AS latest_allocation_id,
      la.shaam_invoice_id,
      la.attempt_no AS latest_attempt_no,
      la.request_kind,
      la.status AS latest_status,
      la.transport_outcome AS latest_transport_outcome,
      la.shaam_error_code AS latest_error_code,
      la.shaam_error_msg AS latest_error_msg,
      la.locked_until,
      la.created_at AS last_attempt_at,
      COALESCE(agg.attempt_count, 0) AS attempt_count,
      COALESCE(agg.retry_count, 0) AS retry_count
    FROM ledger.documents d
    LEFT JOIN LATERAL (
      SELECT a.*
        FROM ledger.shaam_allocations a
       WHERE a.tenant_id = d.tenant_id
         AND a.document_id = d.id
       ORDER BY a.attempt_no DESC
       LIMIT 1
    ) la ON true
    LEFT JOIN LATERAL (
      SELECT
        count(*)::integer AS attempt_count,
        GREATEST(count(*) - 1, 0)::integer AS retry_count
      FROM ledger.shaam_allocations a2
      WHERE a2.tenant_id = d.tenant_id
        AND a2.document_id = d.id
    ) agg ON true
    WHERE d.tenant_id = c.tenant_id
      AND d.status = 'PENDING_SHAAM'
      AND (v_alloc_stat IS NULL OR la.status = v_alloc_stat)
    ORDER BY COALESCE(d.pending_deadline_at, d.issue_timestamp + INTERVAL '72 hours') ASC NULLS LAST, d.id ASC
    LIMIT v_limit
  )
  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'document_id',                  p.document_id,
        'doc_type',                     p.doc_type,
        'doc_no',                       p.doc_no,
        'doc_date',                     p.doc_date,
        'status',                       p.doc_status,
        'customer_id',                  p.customer_id,
        'snapshot_name',                p.snapshot_name,
        'snapshot_vat_id',              p.snapshot_vat_id,
        'amount_after_discount_agorot', p.amount_after_discount_agorot,
        'vat_amount_agorot',            p.vat_amount_agorot,
        'total_inc_vat_agorot',         p.total_inc_vat_agorot,
        'issue_timestamp',              p.issue_timestamp,
        'pending_deadline_at',          p.deadline_at,
        'seconds_remaining',            CASE
                                          WHEN p.deadline_at IS NULL THEN NULL
                                          ELSE FLOOR(EXTRACT(EPOCH FROM (p.deadline_at - now())))::bigint
                                        END,
        'deadline_breached',            COALESCE(p.deadline_at <= now(), false),
        'shaam_invoice_id',             p.shaam_invoice_id,
        'latest_allocation_id',         p.latest_allocation_id,
        'latest_attempt_no',            p.latest_attempt_no,
        'request_kind',                 p.request_kind,
        'latest_status',                p.latest_status,
        'latest_transport_outcome',     p.latest_transport_outcome,
        'latest_error_code',            p.latest_error_code,
        'latest_error_msg',             p.latest_error_msg,
        'locked_until',                 p.locked_until,
        'attempt_count',                p.attempt_count,
        'retry_count',                  p.retry_count,
        'last_attempt_at',              p.last_attempt_at
      )
      ORDER BY p.deadline_at ASC NULLS LAST, p.document_id ASC
    ),
    '[]'::jsonb
  )
    INTO v_items
    FROM pending_docs p;

  RETURN jsonb_build_object(
    'items', v_items,
    'count', jsonb_array_length(v_items)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_shaam_list_pending(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_shaam_list_pending(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_shaam_list_pending(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 3. Record SHAAM outcome (manual portal or worker outcome wrapper)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_shaam_record_outcome(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_doc_id          uuid;
  v_raw_outcome     text;
  v_outcome         text;
  v_transport       text;
  v_alloc_no        varchar(30);
  v_error_code      varchar(10);
  v_error_msg       text;
  v_resp_payload    jsonb;
  v_token_id        uuid;
  v_res             RECORD;
BEGIN
  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  v_doc_id := NULLIF(btrim(COALESCE(p_payload ->> 'document_id', '')), '')::uuid;
  IF v_doc_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: document_id is required' USING ERRCODE = 'L5422';
  END IF;

  v_raw_outcome := upper(btrim(COALESCE(p_payload ->> 'outcome_status', '')));
  v_error_code  := NULLIF(btrim(COALESCE(p_payload ->> 'error_code', '')), '');
  v_error_msg   := NULLIF(btrim(COALESCE(p_payload ->> 'error_msg', '')), '');
  v_alloc_no    := NULLIF(btrim(COALESCE(p_payload ->> 'allocation_number', '')), '');
  v_resp_payload := CASE
    WHEN p_payload ? 'response_payload' AND jsonb_typeof(p_payload -> 'response_payload') <> 'null'
      THEN p_payload -> 'response_payload'
    ELSE NULL
  END;
  v_token_id := NULLIF(btrim(COALESCE(p_payload ->> 'approval_token_id', '')), '')::uuid;

  v_outcome := CASE v_raw_outcome
    WHEN 'APPROVED'         THEN 'APPROVED'
    WHEN 'REJECTED'         THEN CASE WHEN v_error_code = '461' THEN 'REFUSED_461' ELSE 'REFUSED_460' END
    WHEN 'REFUSED_460'      THEN 'REFUSED_460'
    WHEN 'REFUSED_461'      THEN 'REFUSED_461'
    WHEN 'ERROR_RETRYABLE'  THEN 'ERROR_RETRYABLE'
    WHEN 'OUTAGE_EMERGENCY' THEN 'EMERGENCY_USED'
    WHEN 'EMERGENCY_USED'   THEN 'EMERGENCY_USED'
    WHEN 'OUTAGE_40B'       THEN 'OUTAGE_40B'
    ELSE NULL
  END;

  IF v_outcome IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unsupported outcome_status % (use APPROVED, REJECTED, REFUSED_460, REFUSED_461, ERROR_RETRYABLE, OUTAGE_EMERGENCY, EMERGENCY_USED, or OUTAGE_40B; use /v1/shaam/decisions for human refusal decisions)',
      COALESCE(v_raw_outcome, 'NULL')
      USING ERRCODE = 'L5422';
  END IF;

  v_transport := upper(btrim(COALESCE(
    NULLIF(p_payload ->> 'transport_outcome', ''),
    CASE
      WHEN v_outcome IN ('EMERGENCY_USED', 'OUTAGE_40B') THEN 'NOT_SENT'
      ELSE 'RESPONDED'
    END
  )));
  IF v_transport NOT IN ('NOT_SENT', 'SENT_NO_RESPONSE', 'RESPONDED') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: invalid transport_outcome %', v_transport USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_res
    FROM ledger.record_shaam_outcome(
      c.tenant_id,
      v_doc_id,
      v_outcome,
      v_transport,
      c.actor_user_id,
      v_alloc_no,
      v_error_code,
      v_error_msg,
      v_resp_payload,
      v_token_id
    );

  RETURN jsonb_build_object(
    'document_id',      v_doc_id,
    'outcome_status',   v_outcome,
    'new_doc_status',   v_res.new_doc_status,
    'journal_entry_no', v_res.journal_entry_no,
    'allocation_no_9',  v_res.allocation_no_9
  );
END;
$function$;

ALTER FUNCTION ledger.gw_shaam_record_outcome(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_shaam_record_outcome(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_shaam_record_outcome(jsonb)
  TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 4. Record human refusal decision (CONTINUE / CANCEL / RETRY / FURTHER_OBJECTION)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_shaam_decision(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c               ledger.request_context;
  v_doc_id        uuid;
  v_raw_decision  text;
  v_decision      text;
  v_outcome       text;
  v_transport     text;
  v_token_id      uuid;
  v_reason        text;
  v_resp_payload  jsonb;
  v_doc           ledger.documents%ROWTYPE;
  v_last_alloc    ledger.shaam_allocations%ROWTYPE;
  v_next_attempt  integer;
  v_res           RECORD;
  v_is_1228       boolean;
  v_legend        text;
BEGIN
  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  v_doc_id := NULLIF(btrim(COALESCE(p_payload ->> 'document_id', '')), '')::uuid;
  IF v_doc_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: document_id is required' USING ERRCODE = 'L5422';
  END IF;

  v_raw_decision := upper(btrim(COALESCE(p_payload ->> 'decision', '')));
  v_decision := CASE v_raw_decision
    WHEN 'CONTINUE'                   THEN 'CONTINUE'
    WHEN 'DECISION_CONTINUE'          THEN 'CONTINUE'
    WHEN 'CANCEL'                     THEN 'CANCEL'
    WHEN 'DECISION_CANCEL'            THEN 'CANCEL'
    WHEN 'RETRY'                      THEN 'RETRY'
    WHEN 'FURTHER_OBJECTION'          THEN 'FURTHER_OBJECTION'
    WHEN 'DECISION_FURTHER_OBJECTION' THEN 'FURTHER_OBJECTION'
    ELSE NULL
  END;

  IF v_decision IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: decision must be CONTINUE, CANCEL, RETRY, or FURTHER_OBJECTION (got %)',
      COALESCE(v_raw_decision, 'NULL')
      USING ERRCODE = 'L5422';
  END IF;

  v_reason := NULLIF(btrim(COALESCE(p_payload ->> 'reason', '')), '');
  v_resp_payload := CASE
    WHEN p_payload ? 'response_payload' AND jsonb_typeof(p_payload -> 'response_payload') <> 'null'
      THEN p_payload -> 'response_payload'
    ELSE NULL
  END;

  IF v_decision = 'RETRY' THEN
    PERFORM ledger.l6_guard(
      'docs.finalize_invoice',
      (SELECT d.branch_id FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id),
      (SELECT array_agg(DISTINCT z.w ORDER BY z.w) FROM (
         SELECT l.warehouse_id AS w FROM ledger.document_lines l WHERE l.tenant_id = c.tenant_id AND l.document_id = v_doc_id
         UNION
         SELECT l.to_warehouse_id FROM ledger.document_lines l WHERE l.tenant_id = c.tenant_id AND l.document_id = v_doc_id
       ) z WHERE z.w IS NOT NULL),
      (SELECT d.doc_type::text FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id),
      (SELECT d.total_inc_vat_agorot FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id),
      (SELECT COALESCE(d.customer_id, d.supplier_id) FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id)
    );

    SELECT * INTO v_doc
      FROM ledger.documents
     WHERE tenant_id = c.tenant_id AND id = v_doc_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: document %', v_doc_id USING ERRCODE = 'P0002';
    END IF;
    IF v_doc.status <> 'PENDING_SHAAM' THEN
      RAISE EXCEPTION 'SHAAM_RETRY_INVALID_STATUS: cannot requeue document % in status %', v_doc.doc_no, v_doc.status
        USING ERRCODE = 'L5409';
    END IF;

    SELECT * INTO v_last_alloc
      FROM ledger.shaam_allocations
     WHERE tenant_id = c.tenant_id AND document_id = v_doc_id
     ORDER BY attempt_no DESC
     LIMIT 1
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: no shaam_allocations row for document %', v_doc_id USING ERRCODE = 'P0002';
    END IF;

    v_next_attempt := v_last_alloc.attempt_no + 1;
    INSERT INTO ledger.shaam_allocations (
      tenant_id, shaam_invoice_id, attempt_no, document_id,
      request_kind, transport_outcome, status, payload_sha256,
      actor_user_id, decision_taken_by, decision_taken_at,
      request_payload, response_payload
    ) VALUES (
      c.tenant_id, v_last_alloc.shaam_invoice_id, v_next_attempt, v_doc_id,
      v_last_alloc.request_kind, 'NOT_SENT', 'QUEUED', v_last_alloc.payload_sha256,
      c.actor_user_id, c.actor_user_id, now(),
      v_last_alloc.request_payload, v_resp_payload
    );

    PERFORM ledger.append_audit_event(
      c.tenant_id,
      'SHAAM_DECISION_RETRY',
      'documents',
      v_doc_id,
      c.actor_user_id,
      NULL,
      CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
      jsonb_build_object(
        'doc_no',      v_doc.doc_no,
        'attempt_no',  v_next_attempt,
        'prev_status', v_last_alloc.status,
        'reason',      v_reason
      )
    );

    RETURN jsonb_build_object(
      'document_id',                 v_doc_id,
      'decision',                    'RETRY',
      'outcome_status',              'QUEUED',
      'new_doc_status',              'PENDING_SHAAM',
      'attempt_no',                  v_next_attempt,
      'journal_entry_no',            NULL,
      'is_cancelled_1228',           false,
      'mandatory_print_legend_code', v_doc.mandatory_print_legend_code
    );
  END IF;

  -- Human refusal decision routed through ledger.record_shaam_outcome (enforces SHAAM_DECISION approval token & C-17)
  v_outcome := CASE v_decision
    WHEN 'CONTINUE'          THEN 'DECISION_CONTINUE'
    WHEN 'CANCEL'            THEN 'DECISION_CANCEL'
    WHEN 'FURTHER_OBJECTION' THEN 'DECISION_FURTHER_OBJECTION'
  END;

  v_token_id := NULLIF(btrim(COALESCE(p_payload ->> 'approval_token_id', '')), '')::uuid;
  v_transport := upper(btrim(COALESCE(NULLIF(p_payload ->> 'transport_outcome', ''), 'RESPONDED')));
  IF v_transport NOT IN ('NOT_SENT', 'SENT_NO_RESPONSE', 'RESPONDED') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: invalid transport_outcome %', v_transport USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_res
    FROM ledger.record_shaam_outcome(
      c.tenant_id,
      v_doc_id,
      v_outcome,
      v_transport,
      c.actor_user_id,
      NULL,
      NULL,
      v_reason,
      v_resp_payload,
      v_token_id
    );

  SELECT d.is_cancelled_1228, d.mandatory_print_legend_code
    INTO v_is_1228, v_legend
    FROM ledger.documents d
   WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id;

  RETURN jsonb_build_object(
    'document_id',                 v_doc_id,
    'decision',                    v_decision,
    'outcome_status',              v_outcome,
    'new_doc_status',              v_res.new_doc_status,
    'journal_entry_no',            v_res.journal_entry_no,
    'is_cancelled_1228',           COALESCE(v_is_1228, false),
    'mandatory_print_legend_code', v_legend
  );
END;
$function$;

ALTER FUNCTION ledger.gw_shaam_decision(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_shaam_decision(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_shaam_decision(jsonb)
  TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 5. Load pre-allocated SHAAM emergency numbers (console-only)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_shaam_emergency_numbers_load(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  s                   ledger.console_sessions;
  v_can_configure     boolean;
  v_tenant_env        text;
  v_expected_shaam    text;
  v_shaam_env         text;
  v_default_exp       timestamptz;
  v_item              jsonb;
  v_full              varchar(30);
  v_digits            text;
  v_num9              char(9);
  v_exp               timestamptz;
  v_inserted_id       uuid;
  v_inserted_count    integer := 0;
  v_skipped_count     integer := 0;
  v_available_count   integer := 0;
BEGIN
  s := ledger.l6a_console_ctx();

  v_can_configure := COALESCE(
    (ledger.iam_evaluate_access(s.tenant_id, s.user_id, 'shaam.configure') ->> 'allowed')::boolean,
    false
  );
  IF NOT v_can_configure THEN
    RAISE EXCEPTION 'IAM_FORBIDDEN: loading SHAAM emergency numbers requires the shaam.configure permission'
      USING ERRCODE = 'L5403';
  END IF;

  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  IF NOT (p_payload ? 'numbers') OR jsonb_typeof(p_payload -> 'numbers') <> 'array'
     OR jsonb_array_length(p_payload -> 'numbers') = 0
     OR jsonb_array_length(p_payload -> 'numbers') > 1000 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: numbers must be a non-empty JSON array (1..1000 items)'
      USING ERRCODE = 'L5422';
  END IF;

  SELECT environment INTO v_tenant_env
    FROM ledger.tenants
   WHERE id = s.tenant_id
   FOR KEY SHARE;

  v_expected_shaam := CASE WHEN v_tenant_env = 'LIVE' THEN 'PRODUCTION' ELSE 'SANDBOX' END;
  v_shaam_env := upper(btrim(COALESCE(NULLIF(p_payload ->> 'shaam_env', ''), v_expected_shaam)));
  IF v_shaam_env <> v_expected_shaam THEN
    RAISE EXCEPTION 'SHAAM_ENV_MISMATCH: tenant environment % requires shaam_env % (got %)',
      v_tenant_env, v_expected_shaam, v_shaam_env
      USING ERRCODE = 'L5422';
  END IF;

  v_default_exp := NULLIF(btrim(COALESCE(p_payload ->> 'expires_at', '')), '')::timestamptz;

  FOR v_item IN SELECT value FROM jsonb_array_elements(p_payload -> 'numbers')
  LOOP
    IF jsonb_typeof(v_item) = 'string' THEN
      v_full := btrim(v_item #>> '{}');
      v_exp  := v_default_exp;
    ELSIF jsonb_typeof(v_item) = 'object' THEN
      v_full := btrim(COALESCE(v_item ->> 'emergency_number_full', v_item ->> 'number', ''));
      v_exp  := COALESCE(NULLIF(btrim(COALESCE(v_item ->> 'expires_at', '')), '')::timestamptz, v_default_exp);
    ELSE
      RAISE EXCEPTION 'VALIDATION_FAILED: each emergency number entry must be a string or object'
        USING ERRCODE = 'L5422';
    END IF;

    IF v_full = '' OR length(v_full) > 30 THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: emergency number must be 1..30 characters' USING ERRCODE = 'L5422';
    END IF;

    v_digits := regexp_replace(v_full, '\D', '', 'g');
    IF length(v_digits) < 9 OR v_digits ~ '^0+$' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: emergency number "%" must contain at least 9 non-zero digits', v_full
        USING ERRCODE = 'L5422';
    END IF;
    v_num9 := right(v_digits, 9);

    v_inserted_id := NULL;
    INSERT INTO ledger.shaam_emergency_numbers (
      tenant_id, shaam_env, emergency_number_full, emergency_number_9, expires_at, status
    ) VALUES (
      s.tenant_id, v_shaam_env, v_full, v_num9, v_exp, 'AVAILABLE'
    )
    ON CONFLICT (tenant_id, shaam_env, emergency_number_full) DO NOTHING
    RETURNING id INTO v_inserted_id;

    IF v_inserted_id IS NOT NULL THEN
      v_inserted_count := v_inserted_count + 1;
    ELSE
      v_skipped_count := v_skipped_count + 1;
    END IF;
  END LOOP;

  SELECT count(*)::integer INTO v_available_count
    FROM ledger.shaam_emergency_numbers
   WHERE tenant_id = s.tenant_id
     AND shaam_env = v_shaam_env
     AND status = 'AVAILABLE'
     AND (expires_at IS NULL OR expires_at > now());

  PERFORM ledger.append_audit_event(
    s.tenant_id,
    'SHAAM_EMERGENCY_NUMBERS_LOADED',
    'shaam_emergency_numbers',
    s.tenant_id,
    s.user_id,
    NULL,
    NULL,
    jsonb_build_object(
      'shaam_env',          v_shaam_env,
      'inserted_count',     v_inserted_count,
      'skipped_duplicates', v_skipped_count,
      'available_count',    v_available_count
    )
  );

  RETURN jsonb_build_object(
    'shaam_env',          v_shaam_env,
    'inserted_count',     v_inserted_count,
    'skipped_duplicates', v_skipped_count,
    'available_count',    v_available_count
  );
END;
$function$;

ALTER FUNCTION ledger.gw_shaam_emergency_numbers_load(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_shaam_emergency_numbers_load(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_shaam_emergency_numbers_load(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 6. Declare, resolve, or query Section 40b SHAAM outage windows
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_shaam_outage_report(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                      ledger.request_context;
  v_action               text;
  v_row                  ledger.shaam_outage_declarations%ROWTYPE;
  v_outage_id            uuid;
  v_declared_at          timestamptz;
  v_started_at           timestamptz;
  v_resolved_at          timestamptz;
  v_window_kind          text;
  v_duration_minutes     integer;
  v_ita_ref              text;
  v_error_sample         text;
  v_evidence_ref         text;
  v_has_active_outage    boolean;
  v_available_emerg      integer;
  v_outages              jsonb;
  v_tenant_env           text;
  v_shaam_env            text;
BEGIN
  PERFORM ledger.l6_guard('shaam.configure');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  v_action := upper(btrim(COALESCE(NULLIF(p_payload ->> 'action', ''), 'DECLARE')));
  IF v_action NOT IN ('DECLARE', 'RESOLVE', 'STATUS') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: action must be DECLARE, RESOLVE, or STATUS (got %)', v_action
      USING ERRCODE = 'L5422';
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = c.tenant_id FOR KEY SHARE;
  v_shaam_env := CASE WHEN v_tenant_env = 'LIVE' THEN 'PRODUCTION' ELSE 'SANDBOX' END;

  IF v_action = 'DECLARE' THEN
    v_window_kind      := upper(btrim(COALESCE(NULLIF(p_payload ->> 'outage_window_kind', ''), 'OFFICIAL_ITA_DECLARATION')));
    v_declared_at      := COALESCE(NULLIF(btrim(COALESCE(p_payload ->> 'declared_at', '')), '')::timestamptz, now());
    v_started_at       := COALESCE(NULLIF(btrim(COALESCE(p_payload ->> 'started_at', '')), '')::timestamptz, v_declared_at);
    v_resolved_at      := NULLIF(btrim(COALESCE(p_payload ->> 'resolved_at', '')), '')::timestamptz;
    v_duration_minutes := NULLIF(btrim(COALESCE(p_payload ->> 'duration_minutes', '')), '')::integer;
    v_ita_ref          := btrim(COALESCE(p_payload ->> 'ita_announcement_ref', ''));
    v_error_sample     := NULLIF(btrim(COALESCE(p_payload ->> 'error_id_sample', '')), '');
    v_evidence_ref     := btrim(COALESCE(p_payload ->> 'verified_outage_evidence_ref', ''));

    IF v_ita_ref = '' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: ita_announcement_ref is required' USING ERRCODE = 'L5422';
    END IF;

    INSERT INTO ledger.shaam_outage_declarations (
      tenant_id, declared_at, started_at, resolved_at,
      outage_window_kind, duration_minutes,
      ita_announcement_ref, error_id_sample, verified_outage_evidence_ref,
      declared_by
    ) VALUES (
      c.tenant_id, v_declared_at, v_started_at, v_resolved_at,
      v_window_kind, v_duration_minutes,
      v_ita_ref, v_error_sample, v_evidence_ref,
      c.actor_user_id
    )
    RETURNING * INTO v_row;

    PERFORM ledger.append_audit_event(
      c.tenant_id,
      'SHAAM_OUTAGE_DECLARED',
      'shaam_outage_declarations',
      v_row.id,
      c.actor_user_id,
      NULL,
      CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
      jsonb_build_object(
        'outage_window_kind',   v_row.outage_window_kind,
        'started_at',           v_row.started_at,
        'resolved_at',          v_row.resolved_at,
        'duration_minutes',     v_row.duration_minutes,
        'ita_announcement_ref', v_row.ita_announcement_ref
      )
    );
  ELSIF v_action = 'RESOLVE' THEN
    v_outage_id   := NULLIF(btrim(COALESCE(p_payload ->> 'outage_id', '')), '')::uuid;
    v_resolved_at := COALESCE(NULLIF(btrim(COALESCE(p_payload ->> 'resolved_at', '')), '')::timestamptz, now());
    IF v_outage_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: outage_id is required for RESOLVE' USING ERRCODE = 'L5422';
    END IF;

    UPDATE ledger.shaam_outage_declarations
       SET resolved_at = v_resolved_at
     WHERE tenant_id = c.tenant_id
       AND id = v_outage_id
    RETURNING * INTO v_row;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: shaam_outage_declarations %', v_outage_id USING ERRCODE = 'P0002';
    END IF;

    PERFORM ledger.append_audit_event(
      c.tenant_id,
      'SHAAM_OUTAGE_RESOLVED',
      'shaam_outage_declarations',
      v_row.id,
      c.actor_user_id,
      NULL,
      CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
      jsonb_build_object('resolved_at', v_row.resolved_at, 'duration_minutes', v_row.duration_minutes)
    );
  END IF;

  SELECT EXISTS (
    SELECT 1
      FROM ledger.shaam_outage_declarations od
     WHERE od.tenant_id = c.tenant_id
       AND od.started_at <= now()
       AND (
         (od.resolved_at IS NOT NULL AND od.resolved_at >= now())
         OR (od.resolved_at IS NULL AND od.started_at >= (now() - INTERVAL '48 hours'))
       )
  ) INTO v_has_active_outage;

  SELECT count(*)::integer INTO v_available_emerg
    FROM ledger.shaam_emergency_numbers
   WHERE tenant_id = c.tenant_id
     AND shaam_env = v_shaam_env
     AND status = 'AVAILABLE'
     AND (expires_at IS NULL OR expires_at > now());

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id',                           od.id,
        'outage_window_kind',           od.outage_window_kind,
        'declared_at',                  od.declared_at,
        'started_at',                   od.started_at,
        'resolved_at',                  od.resolved_at,
        'duration_minutes',             od.duration_minutes,
        'ita_announcement_ref',         od.ita_announcement_ref,
        'error_id_sample',              od.error_id_sample,
        'verified_outage_evidence_ref', od.verified_outage_evidence_ref,
        'declared_by',                  od.declared_by
      )
      ORDER BY od.started_at DESC, od.id DESC
    ),
    '[]'::jsonb
  )
    INTO v_outages
    FROM (
      SELECT *
        FROM ledger.shaam_outage_declarations
       WHERE tenant_id = c.tenant_id
       ORDER BY started_at DESC, id DESC
       LIMIT 20
    ) od;

  RETURN jsonb_build_object(
    'action',                      v_action,
    'outage',                      CASE
                                     WHEN v_row.id IS NULL THEN NULL
                                     ELSE jsonb_build_object(
                                       'id',                           v_row.id,
                                       'outage_window_kind',           v_row.outage_window_kind,
                                       'declared_at',                  v_row.declared_at,
                                       'started_at',                   v_row.started_at,
                                       'resolved_at',                  v_row.resolved_at,
                                       'duration_minutes',             v_row.duration_minutes,
                                       'ita_announcement_ref',         v_row.ita_announcement_ref,
                                       'error_id_sample',              v_row.error_id_sample,
                                       'verified_outage_evidence_ref', v_row.verified_outage_evidence_ref
                                     )
                                   END,
    'has_active_outage',           v_has_active_outage,
    'emergency_eligible',          (v_has_active_outage AND v_available_emerg > 0),
    'available_emergency_numbers', v_available_emerg,
    'outages',                     v_outages
  );
END;
$function$;

ALTER FUNCTION ledger.gw_shaam_outage_report(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_shaam_outage_report(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_shaam_outage_report(jsonb)
  TO il_erp_tier3_post;
