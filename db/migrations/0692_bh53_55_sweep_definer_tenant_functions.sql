-- ============================================================================
-- 0692 — BH-53/54/55 sweep: every other gateway-reachable definer function that read the tenant from the raw setting
--        with no context guard takes it from ledger._l6_definer_tenant_id() (0691).
--
-- The class: SECURITY DEFINER in schema ledger, EXECUTE for a gateway-reachable role (il_erp_tier1_ro, tier2_draft,
-- tier2_issue, tier3_post, cpa_auditor, preview, gateway, or PUBLIC), reads current_tenant_id() or app.tenant_id, and
-- calls none of l5_ctx / l6_guard / l6_guard_irreversible. Each one was tested in both shapes (a request of tenant A with
-- app.tenant_id re-pointed to B; the gateway login with no context and a self-set app.tenant_id = B):
--   append_audit_event          WROTE an audit event (and moved the hash chain head) of tenant B         -> fixed here
--   resolve_statutory_vat_rule  returned tenant B's statutory VAT rule                                    -> fixed here
--   assert_no_unregistered_856  told tenant B's count of unregistered suppliers (its error text)          -> fixed here
--   l6d_attachment_servable     returned the clean URI of tenant B's AP inbox file                        -> fixed here
--   l6d_scan_job_enqueue        WROTE a scan job of tenant B                                              -> fixed here
--   privacy_retention_until     returned the retention date of a tenant B party                           -> fixed here
--   retention_blocks_erasure    returned the erasure block of a tenant B party                            -> fixed here
--   claim/complete_idempotency_key, effective_wht_rate                                                    -> 0691
--   privacy_dsar_export / privacy_dsar_restrict: safe. Both branches (found / not found) reach _l6e_require -> l5_ctx
--     before any read or write, with the same refusal: no data, no existence oracle. Not changed.
--   bind_authenticated_session (needs the tenant's API key), log_security_access (needs a session bound to the same
--     tenant), cpa_report_gate (compares with the context; no context on the gateway gives false), l5_ctx and l6_guard
--     (the guards; l6_guard fixed in 0690), sec_begin_break_glass_session and privacy_redeem_download_grant (a token names
--     the tenant; they write the setting, they do not trust it), _l6_gateway_tenant_id (0640 helper): safe, not changed.
-- tests/bughunt/bh-53-54-55-definer-tenant.test.ts pins this list: a new function of the class fails the catalog test.
--
-- Each body reads the helper once (into a variable, or once in the select list of a SQL function); nothing else changes.
-- Non-gateway sessions and the worker / console roles keep the setting (present behaviour); the internal callers
-- (the ~90 callers of append_audit_event, v_form_856_*, l6d_legacy_rescan_enqueue as il_erp_cdr_worker) run inside the
-- caller's request, bound session, worker role or admin login and keep working.
-- Kept: signatures, owner il_erp_guard, SECURITY DEFINER, volatility, language, search_path and grants (CREATE OR REPLACE;
-- started from pg_get_functiondef() on a DB with all migrations through 0660).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.append_audit_event(p_tenant_id uuid, p_event_type text, p_entity_table text, p_entity_id uuid, p_actor_user_id uuid, p_break_glass_id uuid DEFAULT NULL::uuid, p_api_key_id uuid DEFAULT NULL::uuid, p_payload jsonb DEFAULT '{}'::jsonb)
 RETURNS TABLE(event_id uuid, event_seq bigint, event_hash bytea)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger._l6_definer_tenant_id();   -- 0691: the authenticated tenant on the gateway login
  v_prev_seq   BIGINT;
  v_prev_hash  BYTEA;
  v_new_seq    BIGINT;
  v_new_hash   BYTEA;
  v_event_id   UUID := ledger.gen_uuid_v7();
  v_canon      TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: app.tenant_id does not match p_tenant_id'
      USING ERRCODE = '42501';
  END IF;

  -- Rank 54: lock audit_chain_heads FOR UPDATE to linearize parallel transactions
  SELECT ach.last_seq, ach.last_hash
    INTO v_prev_seq, v_prev_hash
    FROM ledger.audit_chain_heads ach
   WHERE ach.tenant_id = p_tenant_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'audit_chain_heads missing for tenant %', p_tenant_id
      USING ERRCODE = 'P0002';
  END IF;

  v_new_seq := v_prev_seq + 1;
  v_canon   := encode(v_prev_hash, 'hex') || '|' ||
               p_tenant_id::text || '|' ||
               v_new_seq::text || '|' ||
               p_event_type || '|' ||
               p_entity_table || '|' ||
               p_entity_id::text || '|' ||
               COALESCE(p_actor_user_id::text, '') || '|' ||
               COALESCE(p_break_glass_id::text, '') || '|' ||
               COALESCE(p_payload::text, '{}');

  v_new_hash := digest(convert_to(v_canon, 'UTF8'), 'sha256');

  UPDATE ledger.audit_chain_heads
     SET last_seq = v_new_seq, last_hash = v_new_hash
   WHERE tenant_id = p_tenant_id;

  INSERT INTO ledger.audit_events (
    id, tenant_id, event_seq, prev_hash, event_hash,
    event_type, entity_table, entity_id,
    actor_user_id, break_glass_id, api_key_id, payload
  ) VALUES (
    v_event_id, p_tenant_id, v_new_seq, v_prev_hash, v_new_hash,
    p_event_type, p_entity_table, p_entity_id,
    p_actor_user_id, p_break_glass_id, p_api_key_id, COALESCE(p_payload, '{}'::jsonb)
  );

  RETURN QUERY SELECT v_event_id, v_new_seq, v_new_hash;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.resolve_statutory_vat_rule(p_tenant_id uuid, p_direction text, p_tax_point_date date)
 RETURNS TABLE(vat_rule_id uuid, rule_code character varying, statutory_rate_bps integer, effective_from date, effective_to date)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger._l6_definer_tenant_id();   -- 0691: the authenticated tenant on the gateway login
  v_code       TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_code := CASE WHEN p_direction = 'OUTPUT' THEN 'IL_STATUTORY_OUT_STD'
                 WHEN p_direction = 'INPUT'  THEN 'IL_STATUTORY_IN_STD'
                 ELSE NULL END;
  IF v_code IS NULL THEN
    RAISE EXCEPTION 'Invalid VAT direction % (expected OUTPUT or INPUT)', p_direction USING ERRCODE = '22023';
  END IF;

  RETURN QUERY
  SELECT vr.id, vr.rule_code, vr.statutory_rate_bps, vr.effective_from, vr.effective_to
    FROM ledger.vat_rules vr
   WHERE vr.tenant_id = p_tenant_id
     AND vr.rule_code = v_code
     AND p_tax_point_date >= vr.effective_from
     AND (vr.effective_to IS NULL OR p_tax_point_date <= vr.effective_to)
   ORDER BY vr.effective_from DESC
   LIMIT 1;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.assert_no_unregistered_856(p_tax_year smallint)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_n      integer;
  v_tenant uuid := ledger._l6_definer_tenant_id();   -- 0692: the authenticated tenant on the gateway login
BEGIN
  SELECT count(DISTINCT w.supplier_id) INTO v_n
    FROM ledger.withholding_tax_ledger w
    JOIN ledger.suppliers s ON s.tenant_id = w.tenant_id AND s.id = w.supplier_id
   WHERE w.tenant_id = v_tenant AND w.tax_year = p_tax_year AND s.vat_registration_status = 'UNREGISTERED';
  IF v_n > 0 THEN
    RAISE EXCEPTION 'FORM856_UNREGISTERED_SUPPLIERS: % suppliers with withholding rows in % have no VAT registration; classify them (set_supplier_vat_registration) before Form 856', v_n, p_tax_year
      USING ERRCODE = '22023';
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l6d_attachment_servable(p_ap_inbox_file_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  f        ledger.ap_inbox_files;
  v_tenant uuid := ledger._l6_definer_tenant_id();   -- 0692: the authenticated tenant on the gateway login
BEGIN
  SELECT * INTO f FROM ledger.ap_inbox_files x
   WHERE x.tenant_id = v_tenant AND x.id = p_ap_inbox_file_id;
  IF f.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: AP inbox file %', p_ap_inbox_file_id USING ERRCODE = 'P0002';
  END IF;
  -- I3: a legacy "clean" row without a CDR-clean derivative is not clean; fail closed, the cdr worker re-scans it
  IF f.scan_status = 'CLEAN_CDR_READY' AND f.clean_uri IS NULL THEN
    RAISE EXCEPTION 'ATTACHMENT_RESCAN_REQUIRED: file % has no CDR-clean derivative; it is re-queued for scanning', f.id
      USING ERRCODE = 'L5409';
  END IF;
  IF f.scan_status <> 'CLEAN_CDR_READY' OR f.clean_uri IS NULL THEN
    RAISE EXCEPTION 'ATTACHMENT_NOT_SERVABLE: file % is % (only a CDR-clean derivative is ever served or OCR-ed)', f.id,
      f.scan_status USING ERRCODE = 'L5409';
  END IF;
  RETURN jsonb_build_object('ap_inbox_file_id', f.id::text, 'scan_status', f.scan_status, 'clean_uri', f.clean_uri);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l6d_scan_job_enqueue(p_source_kind text, p_ap_inbox_file_id uuid, p_quarantine_storage_uri text, p_quarantine_object_version_id text, p_original_sha256 bytea, p_file_size_bytes bigint, p_retain_until date DEFAULT NULL::date)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_tenant uuid := ledger._l6_definer_tenant_id();   -- 0692: the authenticated tenant on the gateway login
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
$function$;

CREATE OR REPLACE FUNCTION ledger.privacy_retention_until(p_party_kind text, p_party_id uuid)
 RETURNS date
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
  SELECT (ledger._l6e_retention_facts(ledger._l6_definer_tenant_id(), p_party_kind, p_party_id)->>'retain_until')::date
$function$;

CREATE OR REPLACE FUNCTION ledger.retention_blocks_erasure(p_party_kind text, p_party_id uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
  SELECT (ledger._l6e_retention_facts(ledger._l6_definer_tenant_id(), p_party_kind, p_party_id)->>'blocks_erasure')::boolean
$function$;
