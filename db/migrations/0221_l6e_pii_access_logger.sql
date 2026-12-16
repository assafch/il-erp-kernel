-- ============================================================================
-- 0221 — Layer 6 lane E, part 2: the PII access logger (#33/#34), its guards, the watchdog (§5.2.2), anchors, purge.
--
--   _l6e_role_allows(permission, role)  IMMUTABLE permission -> users.role map. SEAM: lane B's
--                                       assert_permission_and_scope() replaces this one body at integration.
--   _l6e_require(permission, dataset, endpoint)  fail-closed check for the request's actor; a refusal raises
--                                       L5403 PERMISSION_DENIED (the DENY row it writes first is rolled back with the
--                                       request: durable DENY rows need lane C's autonomous il_erp_security_writer).
--   _l6e_log_pii_access(...)            writes one #33 row + its #34 subjects under a per-tenant advisory lock:
--                                       HMAC-SHA256 chain (prev_hash -> row_hash), DLP check against
--                                       dlp_alert_policies (resource_component = endpoint), security_incidents on a
--                                       breach, 42501 DLP_POLICY_AUTO_BLOCKED when the policy says so.
--   _l6e_pii_row_hash(row, key)         the ONE canonical row hash (writer and watchdog use the same function).
--   privacy_audit_watchdog(tenant)      chain + subject digests + WORM anchors + controls (triggers enabled, FORCE RLS)
--                                       + the 0011 security_audit_log links; any failure opens a CRITICAL incident
--                                       'AUDIT_LOG_TAMPER_OR_DISABLED' and returns ok=false.
--   privacy_record_pii_log_anchor(...)  the daily WORM job records the current head (il_erp_security_officer).
--   privacy_purge_pii_access_logs(...)  il_erp_retention_worker only; skips everything while a security incident is open.
--   Triggers: #33/#34/anchors append-only (UPDATE always refused; DELETE only inside the purge, after retain_until);
--             dpo_id must be this tenant's or the platform's officer; processing_restricted_at is one-way and
--             written only by il_erp_guard (DSAR functions).
-- Lock order: tenants (1) -> users (2) are only read; the advisory lock 'l6e_pii:<tenant>' is taken last, after any
--             business-row lock of the calling read function (new rank: after core_domain_events (55)).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- permission seam
CREATE FUNCTION ledger._l6e_role_allows(p_permission text, p_role text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT CASE p_permission
    WHEN 'payroll.read'           THEN p_role IN ('OWNER','BOOKKEEPER')
    WHEN 'suppliers.bank_read'    THEN p_role IN ('OWNER','BOOKKEEPER')
    WHEN 'customers.id_read'      THEN p_role IN ('OWNER','BOOKKEEPER')
    WHEN 'treasury.cashflow_read' THEN p_role IN ('OWNER','BOOKKEEPER','CPA_AUDITOR')
    WHEN 'attachments.download'   THEN p_role IN ('OWNER','BOOKKEEPER','OPERATOR')
    WHEN 'security.read'          THEN p_role IN ('OWNER')
    WHEN 'privacy.read'           THEN p_role IN ('OWNER','BOOKKEEPER','CPA_AUDITOR')
    WHEN 'privacy.manage'         THEN p_role IN ('OWNER')
    WHEN 'privacy.dsar_manage'    THEN p_role IN ('OWNER','BOOKKEEPER')
    ELSE false
  END
$$;

-- ---------------------------------------------------------------- canonical row hash
CREATE FUNCTION ledger._l6e_pii_row_hash(r ledger.pii_access_logs, p_key bytea)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, public
AS $$
  SELECT public.hmac(r.prev_hash || convert_to(concat_ws('|',
           r.id::text, r.tenant_id::text, r.chain_seq::text, COALESCE(r.actor_user_id::text, ''),
           r.credential_kind, COALESCE(r.api_key_id::text, ''), COALESCE(r.console_session_id::text, ''),
           COALESCE(r.break_glass_id::text, ''), COALESCE(r.request_id::text, ''),
           r.action_kind, r.outcome, r.dataset_kind, r.endpoint_or_screen, COALESCE(r.target_resource_id::text, ''),
           r.row_count::text, COALESCE(encode(r.query_filter_sha256, 'hex'), ''), COALESCE(r.query_purpose, ''),
           r.source_ip_hash, COALESCE(r.ip_hash_key_version::text, ''), encode(r.subjects_sha256, 'hex'),
           r.dlp_anomaly_flag::text,
           to_char(r.retain_until AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
           to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')), 'UTF8'),
         p_key, 'sha256')
$$;

-- subjects digest: sorted 'KIND:uuid' lines (empty set -> sha256 of the empty string)
CREATE FUNCTION ledger._l6e_subjects_sha256(p_kinds text[], p_ids uuid[])
RETURNS bytea
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, public
AS $$
  SELECT public.digest(convert_to(COALESCE((
           SELECT string_agg(k || ':' || i::text, E'\n' ORDER BY k, i::text)
             FROM (SELECT DISTINCT u.k, u.i FROM unnest(p_kinds, p_ids) AS u(k, i)) d), ''), 'UTF8'), 'sha256')
$$;

-- ---------------------------------------------------------------- the logger
CREATE FUNCTION ledger._l6e_log_pii_access(
  p_dataset_kind  text,
  p_action_kind   text,
  p_outcome       text,
  p_endpoint      text,
  p_target        uuid,
  p_row_count     integer,
  p_subject_kinds text[],
  p_subject_ids   uuid[],
  p_filter        jsonb,
  p_purpose       text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c          ledger.request_context := ledger.l5_ctx();
  cj         jsonb;
  r          ledger.pii_access_logs;
  v_key      bytea;
  v_ip_raw   text;
  v_now      timestamptz := now();
  v_kinds    text[] := COALESCE(p_subject_kinds, '{}');
  v_ids      uuid[] := COALESCE(p_subject_ids, '{}');
  v_nsub     integer;
  v_filter   jsonb := p_filter;
  v_prev     RECORD;
  -- DLP (dlp_alert_policies, same defaults as 0011 log_security_access)
  v_pol      RECORD;
  v_max_q    integer := 500;
  v_max_24h  integer := 2000;
  v_max_pct  numeric(5,2) := 100.00;
  v_block    boolean := false;
  v_channel  text := 'SECURITY_EVENTS';
  v_eff      integer;
  v_rolling  bigint := 0;
  v_total    bigint;
  v_dlp      boolean := false;
BEGIN
  IF cardinality(v_kinds) <> cardinality(v_ids) THEN
    RAISE EXCEPTION 'PII_LOG_SUBJECTS_MISMATCH: kinds and ids differ in length' USING ERRCODE = '22023';
  END IF;
  cj := to_jsonb(c);
  v_key := ledger._security_audit_hmac_key(c.tenant_id);

  SELECT count(*)::integer INTO v_nsub FROM (SELECT DISTINCT u.k, u.i FROM unnest(v_kinds, v_ids) u(k, i)) d;
  -- more than 10,000 subjects: the filter is the trace (spec #34), the subject rows are not written
  IF v_nsub > 10000 THEN
    IF v_filter IS NULL THEN
      v_filter := jsonb_build_object('endpoint', p_endpoint, 'subject_count', v_nsub);
    END IF;
    v_kinds := '{}'; v_ids := '{}';
  END IF;

  r.id                 := ledger.gen_uuid_v7();
  r.tenant_id          := c.tenant_id;
  r.actor_user_id      := c.actor_user_id;
  r.credential_kind    := c.credential_kind;
  r.api_key_id         := CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END;
  r.console_session_id := CASE WHEN c.credential_kind = 'CONSOLE_SESSION' THEN c.credential_id END;
  r.break_glass_id     := CASE WHEN c.credential_kind = 'BREAK_GLASS' THEN NULLIF(cj ->> 'break_glass_id', '')::uuid END;
  r.request_id         := c.request_id;
  r.action_kind        := p_action_kind;
  r.outcome            := p_outcome;
  r.dataset_kind       := p_dataset_kind;
  r.endpoint_or_screen := left(p_endpoint, 80);
  r.target_resource_id := p_target;
  r.row_count          := GREATEST(COALESCE(p_row_count, 0), 0);
  r.query_filter_jsonb := v_filter;
  r.query_filter_sha256 := CASE WHEN v_filter IS NULL THEN NULL
                                ELSE public.digest(convert_to(v_filter::text, 'UTF8'), 'sha256') END;
  r.query_purpose      := left(p_purpose, 80);
  r.subjects_sha256    := ledger._l6e_subjects_sha256(v_kinds, v_ids);
  r.created_at         := v_now;
  r.retain_until       := v_now + INTERVAL '24 months';

  -- source IP: never stored in clear. HMAC-SHA256 with the tenant's guard key (key version 1).
  IF c.credential_kind = 'WORKER' THEN
    r.source_ip_hash := 'WORKER_INTERNAL';
  ELSIF c.credential_kind = 'CONSOLE_SESSION' THEN
    SELECT encode(public.hmac(cs.ip_hash, v_key, 'sha256'), 'hex') INTO r.source_ip_hash
      FROM ledger.console_sessions cs WHERE cs.tenant_id = c.tenant_id AND cs.id = c.credential_id;
    r.ip_hash_key_version := 1;
  ELSE
    v_ip_raw := NULLIF(cj ->> 'client_ip', '');   -- request_context.client_ip arrives with lane C
    IF v_ip_raw IS NOT NULL THEN
      r.source_ip_hash := encode(public.hmac(public.digest(v_ip_raw, 'sha256'), v_key, 'sha256'), 'hex');
      r.ip_hash_key_version := 1;
    ELSIF c.credential_kind = 'API_KEY' THEN
      r.source_ip_hash := 'IP_NOT_CAPTURED';
    ELSE
      RAISE EXCEPTION 'PII_LOG_CLIENT_IP_REQUIRED: % requests must carry a client IP', c.credential_kind USING ERRCODE = '42501';
    END IF;
  END IF;

  -- one writer per tenant chain at a time
  PERFORM pg_advisory_xact_lock(hashtext('l6e_pii:' || c.tenant_id::text));

  -- DLP (reads, exports and downloads that are allowed)
  IF p_action_kind IN ('READ','EXPORT','DOWNLOAD') THEN
    SELECT * INTO v_pol FROM ledger.dlp_alert_policies d
     WHERE d.tenant_id = c.tenant_id AND d.resource_component = r.endpoint_or_screen AND d.is_active;
    IF FOUND THEN
      v_max_q := v_pol.max_rows_per_query; v_max_24h := v_pol.max_rows_rolling_24h; v_max_pct := v_pol.max_pct_of_table_24h;
      v_block := v_pol.auto_block_on_breach; v_channel := v_pol.alert_channel;
      v_total := CASE p_dataset_kind
                   WHEN 'SUPPLIER_BANK'    THEN (SELECT count(*) FROM ledger.suppliers s WHERE s.tenant_id = c.tenant_id)
                   WHEN 'CUSTOMER_ID_VAT'  THEN (SELECT count(*) FROM ledger.customers s WHERE s.tenant_id = c.tenant_id)
                   WHEN 'CUSTOMER_CONTACT' THEN (SELECT count(*) FROM ledger.customers s WHERE s.tenant_id = c.tenant_id)
                   WHEN 'PAYROLL'          THEN (SELECT count(*) FROM ledger.payroll_batch_lines s WHERE s.tenant_id = c.tenant_id)
                   WHEN 'CHECKS'           THEN (SELECT count(*) FROM ledger.checks s WHERE s.tenant_id = c.tenant_id)
                 END;
    END IF;
    v_eff := GREATEST(r.row_count, v_nsub);
    SELECT COALESCE(sum(l.row_count), 0) INTO v_rolling FROM ledger.pii_access_logs l
     WHERE l.tenant_id = c.tenant_id AND l.actor_user_id IS NOT DISTINCT FROM c.actor_user_id
       AND l.endpoint_or_screen = r.endpoint_or_screen AND l.outcome = 'ALLOW'
       AND l.action_kind IN ('READ','EXPORT','DOWNLOAD') AND l.created_at >= v_now - INTERVAL '24 hours';
    v_dlp := v_eff > v_max_q
          OR v_rolling + v_eff > v_max_24h
          OR (v_total IS NOT NULL AND v_total > 0 AND ((v_rolling + v_eff)::numeric / v_total::numeric) * 100.0 > v_max_pct);
    IF v_dlp AND v_block AND p_outcome = 'ALLOW' THEN
      RAISE EXCEPTION 'DLP_POLICY_AUTO_BLOCKED: % rows on % breach the DLP policy (rolling 24h %, max/query %, max/24h %, max %% %)',
        v_eff, r.endpoint_or_screen, v_rolling + v_eff, v_max_q, v_max_24h, v_max_pct USING ERRCODE = '42501';
    END IF;
  END IF;
  r.dlp_anomaly_flag := v_dlp;

  SELECT l.chain_seq, l.row_hash INTO v_prev FROM ledger.pii_access_logs l
   WHERE l.tenant_id = c.tenant_id ORDER BY l.chain_seq DESC LIMIT 1;
  IF FOUND THEN
    r.chain_seq := v_prev.chain_seq + 1; r.prev_hash := v_prev.row_hash;
  ELSE
    r.chain_seq := 1; r.prev_hash := decode(repeat('00', 32), 'hex');
  END IF;
  r.row_hash := ledger._l6e_pii_row_hash(r, v_key);

  INSERT INTO ledger.pii_access_logs SELECT (r).*;
  INSERT INTO ledger.pii_access_log_subjects (tenant_id, log_id, subject_kind, subject_id)
  SELECT DISTINCT c.tenant_id, r.id, u.k, u.i FROM unnest(v_kinds, v_ids) AS u(k, i);

  IF v_dlp THEN
    INSERT INTO ledger.security_incidents (tenant_id, incident_kind, severity, status, actor_id, resource_component, summary)
    VALUES (c.tenant_id, 'DLP_ANOMALY_BREACH', CASE WHEN v_block THEN 'CRITICAL' ELSE 'HIGH' END, 'OPEN', c.actor_user_id,
            r.endpoint_or_screen,
            format('DLP_ANOMALY_ALERT pii_access_logs %s: %s rows on %s (%s, outcome %s, channel %s)',
                   r.id, v_eff, r.endpoint_or_screen, p_dataset_kind, p_outcome, v_channel));
  END IF;
  RETURN r.id;
END;
$$;

-- ---------------------------------------------------------------- fail-closed permission check for read functions
CREATE FUNCTION ledger._l6e_require(p_permission text, p_dataset_kind text, p_endpoint text, p_target uuid DEFAULT NULL)
RETURNS ledger.request_context
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c      ledger.request_context := ledger.l5_ctx();
  v_role text;
BEGIN
  SELECT u.role INTO v_role FROM ledger.users u
   WHERE u.tenant_id = c.tenant_id AND u.id = c.actor_user_id AND u.is_active;
  IF v_role IS NULL OR NOT ledger._l6e_role_allows(p_permission, v_role) THEN
    IF p_dataset_kind IS NOT NULL THEN
      PERFORM ledger._l6e_log_pii_access(p_dataset_kind, 'READ', 'DENY', p_endpoint, p_target, 0, NULL, NULL, NULL,
                                         'denied: ' || p_permission);
    END IF;
    RAISE EXCEPTION 'PERMISSION_DENIED: % is required', p_permission USING ERRCODE = 'L5403';
  END IF;
  RETURN c;
END;
$$;

-- ---------------------------------------------------------------- append-only guards
CREATE FUNCTION ledger._l6e_tg_pii_log_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'PII_ACCESS_LOG_APPEND_ONLY: % rows are never updated', TG_TABLE_NAME USING ERRCODE = '42501';
  END IF;
  -- DELETE: only the retention purge, only after retain_until
  IF current_setting('app.l6e_purge', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'PII_ACCESS_LOG_APPEND_ONLY: % rows are deleted only by privacy_purge_pii_access_logs()', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;
  IF TG_TABLE_NAME = 'pii_access_logs' AND (OLD.retain_until >= now() OR current_user <> 'il_erp_guard') THEN
    RAISE EXCEPTION 'PII_ACCESS_LOG_RETENTION: row % is retained until %', OLD.id, OLD.retain_until USING ERRCODE = '42501';
  END IF;
  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_l6e_pii_logs_append_only BEFORE UPDATE OR DELETE ON ledger.pii_access_logs
  FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_pii_log_guard();
CREATE TRIGGER trg_l6e_pii_subjects_append_only BEFORE UPDATE OR DELETE ON ledger.pii_access_log_subjects
  FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_pii_log_guard();
ALTER TABLE ledger.pii_access_logs ENABLE ALWAYS TRIGGER trg_l6e_pii_logs_append_only;
ALTER TABLE ledger.pii_access_log_subjects ENABLE ALWAYS TRIGGER trg_l6e_pii_subjects_append_only;

CREATE FUNCTION ledger._l6e_tg_immutable()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  RAISE EXCEPTION 'L6E_APPEND_ONLY: % rows are append-only (% refused)', TG_TABLE_NAME, TG_OP USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER trg_l6e_anchors_immutable BEFORE UPDATE OR DELETE ON ledger.pii_access_log_anchors
  FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_immutable();
ALTER TABLE ledger.pii_access_log_anchors ENABLE ALWAYS TRIGGER trg_l6e_anchors_immutable;
CREATE TRIGGER trg_l6e_anon_log_immutable BEFORE UPDATE OR DELETE ON ledger.privacy_anonymization_log
  FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_immutable();
ALTER TABLE ledger.privacy_anonymization_log ENABLE ALWAYS TRIGGER trg_l6e_anon_log_immutable;
-- versioned registries: a new version is a new row
CREATE TRIGGER trg_l6e_dbdef_immutable BEFORE UPDATE OR DELETE ON ledger.privacy_database_definitions
  FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_immutable();
CREATE TRIGGER trg_l6e_collection_notice_immutable BEFORE UPDATE OR DELETE ON ledger.privacy_collection_notices
  FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_immutable();

-- ---------------------------------------------------------------- dpo_id: this tenant's or the platform's officer, active
CREATE FUNCTION ledger._l6e_tg_dpo_scope()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE o RECORD;
BEGIN
  IF NEW.dpo_id IS NULL THEN RETURN NEW; END IF;
  IF TG_OP = 'UPDATE' AND NEW.dpo_id IS NOT DISTINCT FROM OLD.dpo_id THEN RETURN NEW; END IF;
  SELECT p.tenant_id, p.ended_at INTO o FROM ledger.privacy_officers p WHERE p.id = NEW.dpo_id;
  IF NOT FOUND OR (o.tenant_id IS NOT NULL AND o.tenant_id <> NEW.tenant_id) THEN
    RAISE EXCEPTION 'DPO_NOT_FOUND: privacy officer % is not this tenant''s or the platform''s', NEW.dpo_id USING ERRCODE = 'L5422';
  END IF;
  IF o.ended_at IS NOT NULL AND o.ended_at < current_date THEN
    RAISE EXCEPTION 'DPO_ENDED: privacy officer % ended on %', NEW.dpo_id, o.ended_at USING ERRCODE = 'L5409';
  END IF;
  RETURN NEW;
END;
$$;
DO $$
DECLARE v_tbl text;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY['privacy_dsar_requests','ppa_database_notices','privacy_database_definitions','privacy_minimization_reviews'] LOOP
    EXECUTE format('CREATE TRIGGER trg_l6e_%s_dpo BEFORE INSERT OR UPDATE OF dpo_id ON ledger.%I
                      FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_dpo_scope()', v_tbl, v_tbl);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------- processing_restricted_at: one-way, DSAR functions only
CREATE FUNCTION ledger._l6e_tg_processing_restricted()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.processing_restricted_at IS NOT NULL AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'PROCESSING_RESTRICTION_DSAR_ONLY: set through a DSAR (privacy_dsar_restrict)' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.processing_restricted_at IS DISTINCT FROM OLD.processing_restricted_at THEN
    IF OLD.processing_restricted_at IS NOT NULL THEN
      RAISE EXCEPTION 'PROCESSING_RESTRICTION_ONE_WAY: % % is restricted since %', TG_TABLE_NAME, OLD.id, OLD.processing_restricted_at
        USING ERRCODE = '42501';
    END IF;
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'PROCESSING_RESTRICTION_DSAR_ONLY: set through a DSAR (privacy_dsar_restrict)' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6e_customers_processing_restricted BEFORE INSERT OR UPDATE OF processing_restricted_at ON ledger.customers
  FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_processing_restricted();
CREATE TRIGGER trg_l6e_suppliers_processing_restricted BEFORE INSERT OR UPDATE OF processing_restricted_at ON ledger.suppliers
  FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_processing_restricted();

-- ---------------------------------------------------------------- WORM anchor (daily archive job)
CREATE FUNCTION ledger.privacy_record_pii_log_anchor(p_tenant_id uuid, p_external_worm_ref text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_head RECORD;
  v_seq  bigint;
  v_id   uuid;
BEGIN
  IF ledger.current_tenant_id() IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('l6e_pii:' || p_tenant_id::text));
  SELECT l.chain_seq, l.row_hash INTO v_head FROM ledger.pii_access_logs l
   WHERE l.tenant_id = p_tenant_id ORDER BY l.chain_seq DESC LIMIT 1;
  SELECT COALESCE(max(a.anchor_seq), 0) + 1 INTO v_seq FROM ledger.pii_access_log_anchors a WHERE a.tenant_id = p_tenant_id;
  INSERT INTO ledger.pii_access_log_anchors (tenant_id, anchor_seq, head_chain_seq, head_row_hash, external_worm_ref)
  VALUES (p_tenant_id, v_seq, COALESCE(v_head.chain_seq, 0), COALESCE(v_head.row_hash, decode(repeat('00', 32), 'hex')),
          p_external_worm_ref)
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('anchor_id', v_id, 'anchor_seq', v_seq, 'head_chain_seq', COALESCE(v_head.chain_seq, 0));
END;
$$;

-- ---------------------------------------------------------------- watchdog (§5.2.2)
CREATE FUNCTION ledger.privacy_audit_watchdog(p_tenant_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_key      bytea;
  v_find     text[] := '{}';
  r          ledger.pii_access_logs;
  v_prev     bytea;
  v_prev_seq bigint;
  v_first    boolean := true;
  v_rows     bigint := 0;
  v_min_seq  bigint;
  v_max_seq  bigint;
  v_sub      bytea;
  a          RECORD;
  s          RECORD;
  v_inc      uuid;
  v_tbl      text;
BEGIN
  IF ledger.current_tenant_id() IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_key := ledger._security_audit_hmac_key(p_tenant_id);

  -- (b) chain continuity and row hashes of pii_access_logs (+ their subject digests)
  FOR r IN SELECT * FROM ledger.pii_access_logs l WHERE l.tenant_id = p_tenant_id ORDER BY l.chain_seq LOOP
    v_rows := v_rows + 1;
    IF v_first THEN
      v_min_seq := r.chain_seq;
      IF r.chain_seq = 1 AND r.prev_hash <> decode(repeat('00', 32), 'hex') THEN
        v_find := v_find || format('pii_access_logs seq 1: genesis prev_hash is not zero');
      END IF;
      v_first := false;
    ELSE
      IF r.chain_seq <> v_prev_seq + 1 THEN
        v_find := v_find || format('pii_access_logs gap: seq %s follows %s', r.chain_seq, v_prev_seq);
      END IF;
      IF r.prev_hash <> v_prev THEN
        v_find := v_find || format('pii_access_logs seq %s: prev_hash does not match seq %s', r.chain_seq, v_prev_seq);
      END IF;
    END IF;
    IF ledger._l6e_pii_row_hash(r, v_key) <> r.row_hash THEN
      v_find := v_find || format('pii_access_logs seq %s: row_hash does not verify', r.chain_seq);
    END IF;
    SELECT ledger._l6e_subjects_sha256(COALESCE(array_agg(x.subject_kind), '{}'), COALESCE(array_agg(x.subject_id), '{}'))
      INTO v_sub FROM ledger.pii_access_log_subjects x WHERE x.tenant_id = p_tenant_id AND x.log_id = r.id;
    IF v_sub <> r.subjects_sha256 THEN
      v_find := v_find || format('pii_access_logs seq %s: subject rows do not match subjects_sha256', r.chain_seq);
    END IF;
    v_prev := r.row_hash; v_prev_seq := r.chain_seq;
  END LOOP;
  v_max_seq := v_prev_seq;

  -- (c) external WORM anchors: the anchored head must still be there, and nothing may be missing after it
  FOR a IN SELECT * FROM ledger.pii_access_log_anchors x WHERE x.tenant_id = p_tenant_id ORDER BY x.anchor_seq LOOP
    IF a.head_chain_seq = 0 THEN CONTINUE; END IF;
    IF v_max_seq IS NULL OR a.head_chain_seq > v_max_seq THEN
      v_find := v_find || format('anchor %s: head seq %s is beyond the stored head %s (tail truncated)',
                                 a.anchor_seq, a.head_chain_seq, COALESCE(v_max_seq, 0));
    ELSIF a.head_chain_seq >= v_min_seq AND NOT EXISTS (
            SELECT 1 FROM ledger.pii_access_logs l
             WHERE l.tenant_id = p_tenant_id AND l.chain_seq = a.head_chain_seq AND l.row_hash = a.head_row_hash) THEN
      v_find := v_find || format('anchor %s: stored row seq %s does not match the WORM head hash', a.anchor_seq, a.head_chain_seq);
    END IF;
  END LOOP;

  -- (a) logging is switched on: append-only triggers enabled ALWAYS, FORCE RLS on, logger present
  FOR s IN SELECT x.tbl, x.trg FROM (VALUES ('pii_access_logs','trg_l6e_pii_logs_append_only'),
                                            ('pii_access_log_subjects','trg_l6e_pii_subjects_append_only'),
                                            ('pii_access_log_anchors','trg_l6e_anchors_immutable')) x(tbl, trg) LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = ('ledger.' || s.tbl)::regclass
                    AND t.tgname = s.trg AND t.tgenabled = 'A') THEN
      v_find := v_find || format('control: trigger %s on %s is missing or not ENABLE ALWAYS', s.trg, s.tbl);
    END IF;
  END LOOP;
  FOREACH v_tbl IN ARRAY ARRAY['pii_access_logs','pii_access_log_subjects','security_audit_log'] LOOP
    IF NOT (SELECT c.relrowsecurity AND c.relforcerowsecurity FROM pg_class c WHERE c.oid = ('ledger.' || v_tbl)::regclass) THEN
      v_find := v_find || format('control: FORCE RLS is off on %s', v_tbl);
    END IF;
  END LOOP;
  IF to_regprocedure('ledger._l6e_log_pii_access(text,text,text,text,uuid,integer,text[],uuid[],jsonb,text)') IS NULL THEN
    v_find := v_find || 'control: the PII logger function is missing'::text;
  END IF;

  -- the 0011 security_audit_log chain: contiguous seq and prev_hash links
  v_first := true; v_prev := NULL; v_prev_seq := NULL;
  FOR s IN SELECT x.chain_seq, x.prev_hash, x.row_hash FROM ledger.security_audit_log x
            WHERE x.tenant_id = p_tenant_id ORDER BY x.chain_seq LOOP
    IF NOT v_first AND (s.chain_seq <> v_prev_seq + 1 OR s.prev_hash <> v_prev) THEN
      v_find := v_find || format('security_audit_log seq %s: link to seq %s is broken', s.chain_seq, v_prev_seq);
    END IF;
    v_first := false; v_prev := s.row_hash; v_prev_seq := s.chain_seq;
  END LOOP;

  IF cardinality(v_find) > 0 THEN
    INSERT INTO ledger.security_incidents (tenant_id, incident_kind, severity, status, resource_component, summary)
    VALUES (p_tenant_id, 'UNAUTHORIZED_ACCESS', 'CRITICAL', 'OPEN', 'pii_access_logs',
            left('AUDIT_LOG_TAMPER_OR_DISABLED: ' || array_to_string(v_find, '; '), 4000))
    RETURNING id INTO v_inc;
    RETURN jsonb_build_object('ok', false, 'alert', 'AUDIT_LOG_TAMPER_OR_DISABLED', 'findings', to_jsonb(v_find),
                              'incident_id', v_inc, 'rows_checked', v_rows);
  END IF;
  RETURN jsonb_build_object('ok', true, 'rows_checked', v_rows, 'head_chain_seq', COALESCE(v_max_seq, 0));
END;
$$;

-- ---------------------------------------------------------------- retention purge (il_erp_retention_worker)
CREATE FUNCTION ledger.privacy_purge_pii_access_logs(p_tenant_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_n bigint;
BEGIN
  IF ledger.current_tenant_id() IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('l6e_pii:' || p_tenant_id::text));
  -- an incident that is not resolved freezes the whole log (evidence). Legal hold: no log-level hold exists yet (seam).
  IF EXISTS (SELECT 1 FROM ledger.security_incidents i WHERE i.tenant_id = p_tenant_id AND i.status <> 'RESOLVED') THEN
    RETURN jsonb_build_object('purged', 0, 'skipped', 'OPEN_SECURITY_INCIDENT');
  END IF;
  PERFORM set_config('app.l6e_purge', 'on', true);
  DELETE FROM ledger.privacy_download_grants g
   WHERE g.tenant_id = p_tenant_id
     AND g.pii_access_log_id IN (SELECT l.id FROM ledger.pii_access_logs l WHERE l.tenant_id = p_tenant_id AND l.retain_until < now());
  DELETE FROM ledger.pii_access_log_subjects s
   WHERE s.tenant_id = p_tenant_id
     AND s.log_id IN (SELECT l.id FROM ledger.pii_access_logs l WHERE l.tenant_id = p_tenant_id AND l.retain_until < now());
  DELETE FROM ledger.pii_access_logs l WHERE l.tenant_id = p_tenant_id AND l.retain_until < now();
  GET DIAGNOSTICS v_n = ROW_COUNT;
  PERFORM set_config('app.l6e_purge', 'off', true);
  RETURN jsonb_build_object('purged', v_n);
END;
$$;
