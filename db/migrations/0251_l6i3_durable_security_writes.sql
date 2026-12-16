-- ============================================================================
-- 0251 — Layer 6 integration lane I3 (part 2): durable security records when the request transaction rolls back.
--
-- PostgreSQL has no autonomous transactions (and dblink to the network is not allowed), so nothing written inside a
-- refused request survives its ROLLBACK: not a staged outbox row, not a DENY row, not an incident. The durable path is
-- lane C's existing pattern: the TS layer catches the refusal, then writes on its OWN connection, in a short
-- transaction, as il_erp_security_writer (src/layer6/c-security/durable-refusals.ts).
--
--   _l6e_log_pii_access_ctx(c, ...)   NEW. Lane E's logger body (pg_get_functiondef of main, then edited) with the
--                                     request context as a parameter instead of l5_ctx(), so the writer can record a row
--                                     for a request whose request_context row rolled back. Same HMAC chain
--                                     (_l6e_pii_row_hash), same 'l6e_pii:<tenant>' advisory lock, same DLP rules.
--                                     + p_dlp_blocked: the durable record of an auto-blocked read keeps the flag and the
--                                       CRITICAL incident. + DETAIL (jsonb text) on DLP_POLICY_AUTO_BLOCKED: what the
--                                       writer needs. PG DETAIL never reaches clients (src/layer5/errors.ts reads message).
--   _l6e_log_pii_access(...)          REPLACED (owner il_erp_guard, SECURITY DEFINER, VOLATILE, grants kept): a thin
--                                     wrapper, _l6e_log_pii_access_ctx(l5_ctx(), ..., false). Behaviour is unchanged.
--   l6e_record_refusal(...)           NEW, il_erp_security_writer. Validates the credential against the tenant, then
--                                     writes the durable pii_access_logs DENY row (+ DLP flag and CRITICAL incident for
--                                     an auto-block) and one chained security_events row (PII_READ_REFUSED /
--                                     DLP_AUTO_BLOCKED). Kinds come from the refusal DETAIL of _l6e_require (0252) and of
--                                     the logger above.
--   l6a_emit_security_event(...)      REPLACED (lane A seam -> lane C): stages the event in security_event_outbox
--                                     (_sec_stage, no chain lock inside a request). It commits with the state change it
--                                     describes (e.g. the MFA_CLONE_DETECTED factor revoke). The returned jsonb keeps its
--                                     keys; 'delivered' is now true and 'staged_seq' names the outbox row. A caller that
--                                     rolls back loses the staged row with everything else: it passes the returned jsonb
--                                     to reRecordLaneASecurityEvent() (src/layer6/c-security/durable-refusals.ts), which
--                                     writes it with sec_record_event as il_erp_security_writer. The only caller today,
--                                     l6a_apply_sign_count (0182), COMMITs the revoke with the event, so it needs no
--                                     re-record; lane A's TS call sites are INTEGRATION NEEDED if one ever rolls back.
--
-- Lock order: the writer takes the 'l6e_pii:<tenant>' advisory lock, then (incident) security_incidents, then the
-- security_events chain lock last, in its own short transaction (never inside a request).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- the logger with an explicit context
CREATE FUNCTION ledger._l6e_log_pii_access_ctx(c ledger.request_context, p_dataset_kind text, p_action_kind text,
  p_outcome text, p_endpoint text, p_target uuid, p_row_count integer, p_subject_kinds text[], p_subject_ids uuid[],
  p_filter jsonb, p_purpose text, p_dlp_blocked boolean)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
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
    -- I3: the durable record of an auto-blocked read (written after the refused request rolled back) keeps the flag
    -- and the CRITICAL incident even if the policy or the rolling window moved in between
    IF p_dlp_blocked THEN
      v_dlp := true; v_block := true;
    END IF;
    IF v_dlp AND v_block AND p_outcome = 'ALLOW' THEN
      -- I3: DETAIL carries what the security writer needs to record the refusal after the rollback (never shown to clients)
      RAISE EXCEPTION 'DLP_POLICY_AUTO_BLOCKED: % rows on % breach the DLP policy (rolling 24h %, max/query %, max/24h %, max %% %)',
        v_eff, r.endpoint_or_screen, v_rolling + v_eff, v_max_q, v_max_24h, v_max_pct
        USING ERRCODE = '42501',
              DETAIL = jsonb_build_object('l6_durable', 'DLP_AUTO_BLOCKED', 'dataset_kind', p_dataset_kind,
                                          'action_kind', p_action_kind, 'endpoint', r.endpoint_or_screen,
                                          'target', p_target, 'row_count', v_eff)::text;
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

-- ---------------------------------------------------------------- lane E entry point: unchanged behaviour
CREATE OR REPLACE FUNCTION ledger._l6e_log_pii_access(p_dataset_kind text, p_action_kind text, p_outcome text, p_endpoint text,
  p_target uuid, p_row_count integer, p_subject_kinds text[], p_subject_ids uuid[], p_filter jsonb, p_purpose text)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  RETURN ledger._l6e_log_pii_access_ctx(ledger.l5_ctx(), p_dataset_kind, p_action_kind, p_outcome, p_endpoint, p_target,
                                        p_row_count, p_subject_kinds, p_subject_ids, p_filter, p_purpose, false);
END;
$$;

-- ---------------------------------------------------------------- durable writer (il_erp_security_writer, own transaction)
-- p_refusal is the DETAIL jsonb of the refusal:
--   {"l6_durable":"PII_READ_REFUSED","permission":..,"dataset_kind":..,"endpoint":..,"target":..}        (_l6e_require)
--   {"l6_durable":"DLP_AUTO_BLOCKED","dataset_kind":..,"action_kind":..,"endpoint":..,"target":..,"row_count":n} (logger)
CREATE FUNCTION ledger.l6e_record_refusal(
  p_tenant_id       uuid,
  p_actor_user_id   uuid,
  p_credential_kind text,
  p_credential_id   uuid,
  p_break_glass_id  uuid,
  p_request_id      uuid,
  p_client_ip       inet,
  p_refusal         jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c        ledger.request_context;
  v_kind   text := p_refusal ->> 'l6_durable';
  v_ds     text := p_refusal ->> 'dataset_kind';
  v_ep     text := left(p_refusal ->> 'endpoint', 80);
  v_target uuid;
  v_rows   integer;
  v_log    uuid;
  v_inc    boolean := false;
  v_ev     ledger.security_events;
  v_env    text;
BEGIN
  IF v_kind IS NULL OR v_kind NOT IN ('PII_READ_REFUSED','DLP_AUTO_BLOCKED') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unknown refusal kind %', v_kind USING ERRCODE = '22023';
  END IF;
  IF p_request_id IS NULL OR v_ds IS NULL OR v_ep IS NULL OR length(btrim(v_ep)) = 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: request_id, dataset_kind and endpoint are required' USING ERRCODE = '22023';
  END IF;
  BEGIN
    v_target := NULLIF(p_refusal ->> 'target', '')::uuid;
    v_rows   := GREATEST(COALESCE((p_refusal ->> 'row_count')::integer, 0), 0);
  EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: target / row_count are malformed' USING ERRCODE = '22023';
  END;
  SELECT t.environment INTO v_env FROM ledger.tenants t WHERE t.id = p_tenant_id;
  IF v_env IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: tenant %', p_tenant_id USING ERRCODE = 'P0002';
  END IF;

  -- the credential must be this tenant's (the writer is trusted, but a record never names another tenant's actor)
  CASE p_credential_kind
    WHEN 'CONSOLE_SESSION' THEN
      IF NOT EXISTS (SELECT 1 FROM ledger.console_sessions s WHERE s.tenant_id = p_tenant_id AND s.id = p_credential_id
                        AND s.user_id = p_actor_user_id) THEN
        RAISE EXCEPTION 'CREDENTIAL_MISMATCH: console session % is not this tenant''s user''s', p_credential_id USING ERRCODE = '42501';
      END IF;
    WHEN 'API_KEY' THEN
      IF NOT EXISTS (SELECT 1 FROM ledger.api_keys k WHERE k.tenant_id = p_tenant_id AND k.id = p_credential_id
                        AND k.actor_user_id = p_actor_user_id) THEN
        RAISE EXCEPTION 'CREDENTIAL_MISMATCH: API key % is not this tenant''s user''s', p_credential_id USING ERRCODE = '42501';
      END IF;
    WHEN 'BREAK_GLASS' THEN
      IF p_actor_user_id IS NOT NULL OR NOT EXISTS (SELECT 1 FROM ledger.break_glass_access_logs b
                                                     WHERE b.id = p_break_glass_id AND b.target_tenant_id = p_tenant_id) THEN
        RAISE EXCEPTION 'CREDENTIAL_MISMATCH: break-glass grant % does not target this tenant', p_break_glass_id USING ERRCODE = '42501';
      END IF;
    WHEN 'WORKER' THEN
      IF p_actor_user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = p_tenant_id
                                                        AND u.id = p_actor_user_id) THEN
        RAISE EXCEPTION 'CREDENTIAL_MISMATCH: actor % is not this tenant''s user', p_actor_user_id USING ERRCODE = '42501';
      END IF;
    ELSE
      RAISE EXCEPTION 'VALIDATION_FAILED: credential kind %', p_credential_kind USING ERRCODE = '22023';
  END CASE;

  PERFORM set_config('app.tenant_id', p_tenant_id::text, true);
  c.xid             := pg_current_xact_id();
  c.tenant_id       := p_tenant_id;
  c.environment     := v_env;
  c.actor_user_id   := p_actor_user_id;
  c.credential_kind := p_credential_kind;
  c.credential_id   := CASE WHEN p_credential_kind = 'BREAK_GLASS' THEN p_break_glass_id ELSE p_credential_id END;
  c.request_id      := p_request_id;
  c.client_ip       := p_client_ip;
  c.break_glass_id  := CASE WHEN p_credential_kind = 'BREAK_GLASS' THEN p_break_glass_id END;
  c.channel         := 'REST';
  c.effective_tier  := 'TIER1_READ';

  IF v_kind = 'PII_READ_REFUSED' THEN
    v_log := ledger._l6e_log_pii_access_ctx(c, v_ds, 'READ', 'DENY', v_ep, v_target, 0, NULL, NULL, NULL,
                                            left('denied: ' || COALESCE(p_refusal ->> 'permission', 'unknown'), 80), false);
    v_ev := ledger._sec_emit('TENANT', p_tenant_id, 'PII_READ_REFUSED', 'WARN',
              jsonb_build_object('request_id', p_request_id, 'dataset', v_ds, 'route', v_ep,
                                 'credential_kind', p_credential_kind, 'break_glass_id', p_break_glass_id,
                                 'code', 'PERMISSION_DENIED'),
              p_client_ip, p_actor_user_id, NULL, p_break_glass_id, NULL, 1);
  ELSE
    v_log := ledger._l6e_log_pii_access_ctx(c, v_ds, COALESCE(p_refusal ->> 'action_kind', 'READ'), 'DENY', v_ep, v_target,
                                            v_rows, NULL, NULL, NULL, 'DLP auto-block', true);
    v_inc := true;
    v_ev := ledger._sec_emit('TENANT', p_tenant_id, 'DLP_AUTO_BLOCKED', 'CRITICAL',
              jsonb_build_object('request_id', p_request_id, 'dataset', v_ds, 'route', v_ep, 'count', v_rows,
                                 'credential_kind', p_credential_kind, 'break_glass_id', p_break_glass_id,
                                 'code', 'DLP_POLICY_AUTO_BLOCKED'),
              p_client_ip, p_actor_user_id, NULL, p_break_glass_id, NULL, 1);
  END IF;
  RETURN jsonb_build_object('pii_access_log_id', v_log::text, 'event_id', v_ev.event_id::text, 'event_seq', v_ev.event_seq,
                            'incident_opened', v_inc);
END;
$$;

-- ---------------------------------------------------------------- lane A seam -> lane C outbox
CREATE OR REPLACE FUNCTION ledger.l6a_emit_security_event(p_tenant_id uuid, p_event_type text, p_severity text, p_details jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_seq bigint;
BEGIN
  -- staged with the state change it describes (no chain lock inside a request); sec_drain_security_events() chains it
  v_seq := ledger._sec_stage(CASE WHEN p_tenant_id IS NULL THEN 'PLATFORM' ELSE 'TENANT' END, p_tenant_id, p_event_type,
                             p_severity, p_details);
  RETURN jsonb_build_object('event_type', p_event_type, 'severity', p_severity, 'tenant_id', p_tenant_id, 'details', p_details,
                            'delivered', true, 'delivery', 'STAGED', 'staged_seq', v_seq);
END;
$$;

-- ---------------------------------------------------------------- ownership + ACLs
DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._l6e_log_pii_access_ctx(ledger.request_context,text,text,text,text,uuid,integer,text[],uuid[],jsonb,text,boolean)'::regprocedure,
      'ledger.l6e_record_refusal(uuid,uuid,text,uuid,uuid,uuid,inet,jsonb)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.l6e_record_refusal(uuid,uuid,text,uuid,uuid,uuid,inet,jsonb) TO il_erp_security_writer;
