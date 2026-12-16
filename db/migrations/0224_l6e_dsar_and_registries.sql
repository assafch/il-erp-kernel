-- ============================================================================
-- 0224 — Layer 6 lane E, part 5: Core DSAR (§5.2.4, PRIV-12), privacy officers (#11, PRIV-03) and the
--        Amendment 13 / 2017-regulation registries (#38–#43, PRIV-01/08/09/11).
--
--   _l6e_dsar_due_interval()            THE one place for the DSAR answer deadline (see "unsure" in the lane report)
--   _l6e_retention_facts(tenant,kind,id) GREATEST(FY_end + 7y, filing + 6y) per touched fiscal year + direct retain_until
--                                        dates + legal hold (L6-ADJ-17, L6-R2-29)
--   retention_blocks_erasure(kind,id) / privacy_retention_until(kind,id)
--   privacy_officer_appoint / _end / _list,  privacy_platform_officer_appoint (security officer only)
--   privacy_dsar_open / _transition / _list / _export / _restrict,  export_dsar_bundle,  anonymize_non_statutory_pii
--   privacy_dbdef_publish                  #39 new version, subprocessor snapshot, annual review date
--   privacy_minimization_review_run / _advance          #40
--   privacy_subprocessor_register / _record_report / _deactivate   #41
--   privacy_audit_cycle_record / _set_findings / _signoff / _due_alerts   #42 (60/30/7-day buckets)
--   privacy_collection_notice_publish      #43 new version per channel
--   privacy_ppa_count_subjects / _record_notice / _mark, trigger tg_ppa_database_notices_due_date   #38
--   privacy_compliance_overview            one read for the console dashboard
--
-- Permission checks: ledger._l6e_require() (fail closed on the active user's role). Lock order: the advisory locks
-- 'l6e_dsar:<tenant>' and 'l6e_reg:<tenant>' are taken first in their functions and are rank 56 (after
-- core_domain_events 55); the PII log lock 'l6e_pii:<tenant>' (0221) follows them.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- constants and small helpers
CREATE FUNCTION ledger._l6e_dsar_due_interval()
RETURNS interval
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog
AS $$ SELECT INTERVAL '30 days' $$;
COMMENT ON FUNCTION ledger._l6e_dsar_due_interval() IS
  'DSAR answer deadline. The spec gives no day count; 30 days follows the 1981 privacy (inspection) regulations. '
  'Change it only here.';

CREATE FUNCTION ledger._l6e_subject_dataset(p_subject_kind text)
RETURNS text
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT CASE p_subject_kind WHEN 'CUSTOMER' THEN 'CUSTOMER_CONTACT' WHEN 'SUPPLIER' THEN 'SUPPLIER_BANK'
                             WHEN 'USER' THEN 'USER_DIRECTORY' WHEN 'EMPLOYEE' THEN 'PAYROLL' END
$$;

CREATE FUNCTION ledger._l6e_parse_subject_ref(p_subject_ref jsonb, OUT kind text, OUT id uuid)
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog
AS $$
BEGIN
  IF p_subject_ref IS NULL OR jsonb_typeof(p_subject_ref) <> 'object'
     OR NOT (p_subject_ref ? 'kind') OR NOT (p_subject_ref ? 'id')
     OR p_subject_ref->>'kind' NOT IN ('CUSTOMER','SUPPLIER','USER','EMPLOYEE')
     OR p_subject_ref->>'id' !~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: subject_ref must be {"kind": CUSTOMER|SUPPLIER|USER|EMPLOYEE, "id": uuid}'
      USING ERRCODE = 'L5422';
  END IF;
  kind := p_subject_ref->>'kind';
  id   := (p_subject_ref->>'id')::uuid;
END;
$$;

-- ---------------------------------------------------------------- retention (L6-ADJ-17 / L6-R2-29)
CREATE FUNCTION ledger._l6e_retention_facts(p_tenant_id uuid, p_party_kind text, p_party_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_years_until date;
  v_direct      date;
  v_hold        boolean := false;
  v_until       date;
  v_last_act    date;
BEGIN
  IF p_party_kind NOT IN ('CUSTOMER','SUPPLIER','USER','EMPLOYEE') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: party kind %', p_party_kind USING ERRCODE = 'L5422';
  END IF;
  IF p_party_kind IN ('USER','EMPLOYEE') THEN
    -- payroll and user records are not modelled per person in the core: keep them (fail closed)
    RETURN jsonb_build_object('retain_until', NULL, 'legal_hold', false, 'blocks_erasure', true,
                              'reason', 'PERSON_RECORDS_NOT_MODELLED_FAIL_CLOSED');
  END IF;

  WITH acts(d) AS (
    SELECT d.doc_date FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.doc_date IS NOT NULL
       AND ((p_party_kind = 'CUSTOMER' AND d.customer_id = p_party_id) OR (p_party_kind = 'SUPPLIER' AND d.supplier_id = p_party_id))
    UNION
    SELECT k.due_date FROM ledger.checks k
     WHERE k.tenant_id = p_tenant_id AND k.due_date IS NOT NULL
       AND ((p_party_kind = 'CUSTOMER' AND k.customer_id = p_party_id) OR (p_party_kind = 'SUPPLIER' AND k.supplier_id = p_party_id))
    UNION
    SELECT (i.created_at AT TIME ZONE 'Asia/Jerusalem')::date FROM ledger.ap_inbox_invoices i
     WHERE p_party_kind = 'SUPPLIER' AND i.tenant_id = p_tenant_id AND i.supplier_id = p_party_id
  ), yrs AS (
    SELECT DISTINCT COALESCE(fy.end_date, make_date(extract(year FROM a.d)::integer, 12, 31)) AS fy_end,
                    COALESCE(fy.tax_year, extract(year FROM a.d)::smallint)                  AS tax_year
      FROM acts a
      LEFT JOIN ledger.fiscal_years fy ON fy.tenant_id = p_tenant_id AND a.d BETWEEN fy.start_date AND fy.end_date
  )
  SELECT max(GREATEST((y.fy_end + INTERVAL '7 years')::date,
                      COALESCE((SELECT ((max(f.filed_at) AT TIME ZONE 'Asia/Jerusalem')::date + INTERVAL '6 years')::date
                                  FROM ledger.annual_tax_return_filings f
                                 WHERE f.tenant_id = p_tenant_id AND f.tax_year = y.tax_year AND f.filed_at IS NOT NULL),
                               '-infinity'::date))),
         (SELECT max(a.d) FROM acts a)
    INTO v_years_until, v_last_act
    FROM yrs y;

  IF p_party_kind = 'CUSTOMER' THEN
    SELECT max(e.retention_until) INTO v_direct FROM ledger.customer_esign_consents e
     WHERE e.tenant_id = p_tenant_id AND e.customer_id = p_party_id;
  ELSE
    SELECT max((f.retain_until AT TIME ZONE 'Asia/Jerusalem')::date), COALESCE(bool_or(f.legal_hold), false)
      INTO v_direct, v_hold
      FROM ledger.ap_inbox_invoices i
      JOIN ledger.ap_inbox_files f ON f.tenant_id = i.tenant_id AND f.id = i.file_id
     WHERE i.tenant_id = p_tenant_id AND i.supplier_id = p_party_id;
  END IF;

  v_until := NULLIF(GREATEST(COALESCE(v_years_until, '-infinity'::date), COALESCE(v_direct, '-infinity'::date)), '-infinity'::date);
  RETURN jsonb_build_object(
    'retain_until',   v_until,
    'last_activity',  v_last_act,
    'legal_hold',     v_hold,
    'blocks_erasure', (v_hold OR (v_until IS NOT NULL AND v_until > (now() AT TIME ZONE 'Asia/Jerusalem')::date)),
    'reason', CASE WHEN v_hold THEN 'LEGAL_HOLD'
                   WHEN v_until IS NOT NULL AND v_until > (now() AT TIME ZONE 'Asia/Jerusalem')::date THEN 'STATUTORY_RETENTION_7Y_6Y'
                   ELSE 'NONE' END);
END;
$$;

CREATE FUNCTION ledger.retention_blocks_erasure(p_party_kind text, p_party_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT (ledger._l6e_retention_facts(ledger.current_tenant_id(), p_party_kind, p_party_id)->>'blocks_erasure')::boolean
$$;

CREATE FUNCTION ledger.privacy_retention_until(p_party_kind text, p_party_id uuid)
RETURNS date
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT (ledger._l6e_retention_facts(ledger.current_tenant_id(), p_party_kind, p_party_id)->>'retain_until')::date
$$;

-- ---------------------------------------------------------------- privacy officers (#11)
CREATE FUNCTION ledger.privacy_officer_appoint(p_full_name text, p_email text, p_phone text, p_is_external boolean,
                                               p_linked_user_id uuid DEFAULT NULL, p_appointed_at date DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/officers');
  o ledger.privacy_officers;
BEGIN
  INSERT INTO ledger.privacy_officers (tenant_id, linked_user_id, full_name, email, phone, is_external, appointed_at)
  VALUES (c.tenant_id, p_linked_user_id, p_full_name, p_email, p_phone, p_is_external,
          COALESCE(p_appointed_at, (now() AT TIME ZONE 'Asia/Jerusalem')::date))
  RETURNING * INTO o;
  RETURN to_jsonb(o);
END;
$$;

-- Platform DPO (tenant_id NULL): visible to every tenant. Platform operators only (il_erp_security_officer).
CREATE FUNCTION ledger.privacy_platform_officer_appoint(p_full_name text, p_email text, p_phone text, p_appointed_at date)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE o ledger.privacy_officers;
BEGIN
  PERFORM set_config('app.l6e_platform_write', 'on', true);
  INSERT INTO ledger.privacy_officers (tenant_id, linked_user_id, full_name, email, phone, is_external, appointed_at)
  VALUES (NULL, NULL, p_full_name, p_email, p_phone, true, p_appointed_at)
  RETURNING * INTO o;
  PERFORM set_config('app.l6e_platform_write', 'off', true);
  RETURN to_jsonb(o);
END;
$$;

CREATE FUNCTION ledger.privacy_officer_end(p_officer_id uuid, p_ended_at date DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/officers/{id}/end');
  o ledger.privacy_officers;
BEGIN
  UPDATE ledger.privacy_officers p
     SET ended_at = COALESCE(p_ended_at, (now() AT TIME ZONE 'Asia/Jerusalem')::date)
   WHERE p.tenant_id = c.tenant_id AND p.id = p_officer_id AND p.ended_at IS NULL
  RETURNING * INTO o;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: active tenant privacy officer %', p_officer_id USING ERRCODE = 'P0002';
  END IF;
  RETURN to_jsonb(o);
END;
$$;

CREATE FUNCTION ledger.privacy_officer_list()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.read', NULL, 'GET /v1/privacy/officers');
BEGIN
  RETURN (SELECT COALESCE(jsonb_agg(to_jsonb(p) || jsonb_build_object('scope', CASE WHEN p.tenant_id IS NULL THEN 'PLATFORM' ELSE 'TENANT' END)
                                    ORDER BY p.tenant_id NULLS LAST, p.appointed_at), '[]'::jsonb)
            FROM ledger.privacy_officers p
           WHERE p.tenant_id IS NULL OR p.tenant_id = c.tenant_id);
END;
$$;

-- ---------------------------------------------------------------- DSAR (#35)
CREATE FUNCTION ledger.privacy_dsar_open(p_request_kind text, p_subject_kind text, p_subject_id uuid,
                                         p_received_at timestamptz DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c     ledger.request_context := ledger._l6e_require('privacy.dsar_manage', NULL, 'POST /v1/privacy/dsar');
  v_rcv timestamptz := COALESCE(p_received_at, now());
  v_n   integer;
  r     ledger.privacy_dsar_requests;
BEGIN
  IF v_rcv > now() + INTERVAL '5 minutes' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: received_at is in the future' USING ERRCODE = 'L5422';
  END IF;
  IF (p_subject_kind = 'CUSTOMER' AND NOT EXISTS (SELECT 1 FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = p_subject_id))
     OR (p_subject_kind = 'SUPPLIER' AND NOT EXISTS (SELECT 1 FROM ledger.suppliers x WHERE x.tenant_id = c.tenant_id AND x.id = p_subject_id))
     OR (p_subject_kind = 'USER' AND NOT EXISTS (SELECT 1 FROM ledger.users x WHERE x.tenant_id = c.tenant_id AND x.id = p_subject_id)) THEN
    RAISE EXCEPTION 'NOT_FOUND: % %', p_subject_kind, p_subject_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('l6e_dsar:' || c.tenant_id::text));
  SELECT count(*)::integer + 1 INTO v_n FROM ledger.privacy_dsar_requests d
   WHERE d.tenant_id = c.tenant_id
     AND d.request_no LIKE 'DSAR-' || to_char(v_rcv AT TIME ZONE 'Asia/Jerusalem', 'YYYY') || '-%';
  INSERT INTO ledger.privacy_dsar_requests (tenant_id, request_no, request_kind, subject_kind, subject_id, received_at,
                                            statutory_due_at, handled_by)
  VALUES (c.tenant_id, 'DSAR-' || to_char(v_rcv AT TIME ZONE 'Asia/Jerusalem', 'YYYY') || '-' || lpad(v_n::text, 5, '0'),
          p_request_kind, p_subject_kind, p_subject_id, v_rcv, v_rcv + ledger._l6e_dsar_due_interval(), c.actor_user_id)
  RETURNING * INTO r;
  RETURN to_jsonb(r) - 'response_bundle_sha256';
END;
$$;

CREATE FUNCTION ledger.privacy_dsar_transition(p_request_id uuid, p_to_status text, p_dpo_id uuid DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.dsar_manage', NULL, 'POST /v1/privacy/dsar/{id}/transition', p_request_id);
  r ledger.privacy_dsar_requests;
BEGIN
  SELECT * INTO r FROM ledger.privacy_dsar_requests d WHERE d.tenant_id = c.tenant_id AND d.id = p_request_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: DSAR %', p_request_id USING ERRCODE = 'P0002';
  END IF;
  IF r.status NOT IN ('OPEN','IN_REVIEW') THEN
    RAISE EXCEPTION 'DSAR_CLOSED: % is %', r.request_no, r.status USING ERRCODE = 'L5409';
  END IF;
  IF p_to_status = 'IN_REVIEW' AND r.status = 'OPEN' THEN
    UPDATE ledger.privacy_dsar_requests d SET status = 'IN_REVIEW', dpo_id = COALESCE(p_dpo_id, d.dpo_id)
     WHERE d.tenant_id = r.tenant_id AND d.id = r.id RETURNING * INTO r;
  ELSIF p_to_status IN ('REJECTED','FULFILLED') THEN
    IF p_to_status = 'FULFILLED' AND r.request_kind = 'ERASURE_OR_RESTRICTION' THEN
      RAISE EXCEPTION 'DSAR_USE_RESTRICT: erasure requests close through privacy_dsar_restrict()' USING ERRCODE = 'L5409';
    END IF;
    IF p_to_status = 'FULFILLED' AND r.request_kind = 'INSPECTION_13' AND r.response_bundle_sha256 IS NULL THEN
      RAISE EXCEPTION 'DSAR_BUNDLE_REQUIRED: export the bundle (export_dsar_bundle) before closing %', r.request_no
        USING ERRCODE = 'L5409';
    END IF;
    IF COALESCE(p_dpo_id, r.dpo_id) IS NULL THEN
      RAISE EXCEPTION 'DPO_REQUIRED: a privacy officer must close %', r.request_no USING ERRCODE = 'L5409';
    END IF;
    UPDATE ledger.privacy_dsar_requests d SET status = p_to_status, dpo_id = COALESCE(p_dpo_id, d.dpo_id), closed_at = now()
     WHERE d.tenant_id = r.tenant_id AND d.id = r.id RETURNING * INTO r;
  ELSE
    RAISE EXCEPTION 'DSAR_BAD_TRANSITION: % -> %', r.status, p_to_status USING ERRCODE = 'L5409';
  END IF;
  RETURN to_jsonb(r) - 'response_bundle_sha256'
         || jsonb_build_object('response_bundle_sha256', encode(r.response_bundle_sha256, 'hex'));
END;
$$;

CREATE FUNCTION ledger.privacy_dsar_list(p_status text DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.read', NULL, 'GET /v1/privacy/dsar');
BEGIN
  RETURN (SELECT COALESCE(jsonb_agg((to_jsonb(d) - 'response_bundle_sha256')
                                    || jsonb_build_object('response_bundle_sha256', encode(d.response_bundle_sha256, 'hex'),
                                                          'overdue', d.status IN ('OPEN','IN_REVIEW') AND d.statutory_due_at < now())
                                    ORDER BY d.statutory_due_at), '[]'::jsonb)
            FROM ledger.privacy_dsar_requests d
           WHERE d.tenant_id = c.tenant_id AND (p_status IS NULL OR d.status = p_status));
END;
$$;

-- export_dsar_bundle(tenant, subject_ref [, dsar_request_id]): §5.2.4. The bundle carries no storage URIs.
CREATE FUNCTION ledger.export_dsar_bundle(p_tenant_id uuid, p_subject_ref jsonb, p_dsar_request_id uuid DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  s      RECORD := ledger._l6e_parse_subject_ref(p_subject_ref);
  c      ledger.request_context := ledger._l6e_require('privacy.dsar_manage', ledger._l6e_subject_dataset(s.kind),
                                                       'GET /v1/privacy/dsar/bundle', s.id);
  v_b    jsonb;
  v_n    integer := 0;
  v_sha  bytea;
  r      ledger.privacy_dsar_requests;
BEGIN
  IF p_tenant_id IS DISTINCT FROM c.tenant_id THEN
    RAISE EXCEPTION 'TENANT_MISMATCH: the bundle is exported for the caller''s tenant only' USING ERRCODE = 'L5403';
  END IF;
  IF s.kind = 'EMPLOYEE' THEN
    RAISE EXCEPTION 'UNSUPPORTED_SUBJECT_KIND: EMPLOYEE has no person record in the core' USING ERRCODE = 'L5422';
  END IF;
  IF p_dsar_request_id IS NOT NULL THEN
    SELECT * INTO r FROM ledger.privacy_dsar_requests d WHERE d.tenant_id = c.tenant_id AND d.id = p_dsar_request_id FOR UPDATE;
    IF NOT FOUND OR r.subject_kind <> s.kind OR r.subject_id <> s.id THEN
      RAISE EXCEPTION 'DSAR_SUBJECT_MISMATCH: request % is not for this subject', p_dsar_request_id USING ERRCODE = 'L5409';
    END IF;
    IF r.status NOT IN ('OPEN','IN_REVIEW') THEN
      RAISE EXCEPTION 'DSAR_CLOSED: % is %', r.request_no, r.status USING ERRCODE = 'L5409';
    END IF;
  END IF;

  IF s.kind = 'CUSTOMER' THEN
    SELECT jsonb_build_object(
      'customer', (SELECT to_jsonb(x) - 'tenant_id' FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = s.id),
      'addresses', (SELECT COALESCE(jsonb_agg(to_jsonb(a) - 'tenant_id' ORDER BY a.id), '[]') FROM ledger.customer_addresses a
                     WHERE a.tenant_id = c.tenant_id AND a.customer_id = s.id),
      'esign_consents', (SELECT COALESCE(jsonb_agg(to_jsonb(e) - 'tenant_id' - 'consent_proof_sha256' ORDER BY e.effective_at), '[]')
                           FROM ledger.customer_esign_consents e WHERE e.tenant_id = c.tenant_id AND e.customer_id = s.id),
      'documents', (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', d.id, 'doc_type', d.doc_type, 'doc_no', d.doc_no,
                                    'doc_date', d.doc_date, 'status', d.status, 'total_inc_vat_agorot', d.total_inc_vat_agorot)
                                    ORDER BY d.doc_date, d.id), '[]')
                      FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.customer_id = s.id),
      'checks', (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', k.id, 'direction', k.direction, 'check_no', k.check_no_norm,
                                 'due_date', k.due_date, 'amount_minor', k.amount_minor, 'currency_code', k.currency_code,
                                 'status', k.status) ORDER BY k.due_date, k.id), '[]')
                   FROM ledger.checks k WHERE k.tenant_id = c.tenant_id AND k.customer_id = s.id))
      INTO v_b;
    IF v_b->'customer' IS NULL OR v_b->'customer' = 'null'::jsonb THEN
      RAISE EXCEPTION 'NOT_FOUND: customer %', s.id USING ERRCODE = 'P0002';
    END IF;
  ELSIF s.kind = 'SUPPLIER' THEN
    SELECT jsonb_build_object(
      'supplier', (SELECT to_jsonb(x) - 'tenant_id' FROM ledger.suppliers x WHERE x.tenant_id = c.tenant_id AND x.id = s.id),
      'documents', (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', d.id, 'doc_type', d.doc_type, 'doc_no', d.doc_no,
                                    'supplier_doc_no', d.supplier_doc_no, 'doc_date', d.doc_date, 'status', d.status,
                                    'total_inc_vat_agorot', d.total_inc_vat_agorot) ORDER BY d.doc_date, d.id), '[]')
                      FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.supplier_id = s.id),
      'checks', (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', k.id, 'direction', k.direction, 'check_no', k.check_no_norm,
                                 'due_date', k.due_date, 'amount_minor', k.amount_minor, 'currency_code', k.currency_code,
                                 'status', k.status) ORDER BY k.due_date, k.id), '[]')
                   FROM ledger.checks k WHERE k.tenant_id = c.tenant_id AND k.supplier_id = s.id),
      'ap_inbox_files', (SELECT COALESCE(jsonb_agg(DISTINCT jsonb_build_object('id', f.id, 'created_at', f.created_at,
                                         'file_sha256', encode(f.file_sha256, 'hex'), 'retain_until', f.retain_until,
                                         'legal_hold', f.legal_hold)), '[]')
                           FROM ledger.ap_inbox_invoices i JOIN ledger.ap_inbox_files f ON f.tenant_id = i.tenant_id AND f.id = i.file_id
                          WHERE i.tenant_id = c.tenant_id AND i.supplier_id = s.id))
      INTO v_b;
    IF v_b->'supplier' IS NULL OR v_b->'supplier' = 'null'::jsonb THEN
      RAISE EXCEPTION 'NOT_FOUND: supplier %', s.id USING ERRCODE = 'P0002';
    END IF;
  ELSE  -- USER
    SELECT jsonb_build_object('user', (SELECT to_jsonb(x) - 'tenant_id' FROM ledger.users x WHERE x.tenant_id = c.tenant_id AND x.id = s.id))
      INTO v_b;
    IF v_b->'user' IS NULL OR v_b->'user' = 'null'::jsonb THEN
      RAISE EXCEPTION 'NOT_FOUND: user %', s.id USING ERRCODE = 'P0002';
    END IF;
  END IF;

  SELECT 1 + COALESCE(sum(jsonb_array_length(v.value)), 0)::integer INTO v_n
    FROM jsonb_each(v_b) v WHERE jsonb_typeof(v.value) = 'array';
  v_b := jsonb_build_object('subject', jsonb_build_object('kind', s.kind, 'id', s.id), 'generated_at', now(),
                            'format', 'il-erp-dsar-bundle/1', 'data', v_b,
                            'retention', ledger._l6e_retention_facts(c.tenant_id, s.kind, s.id));
  v_sha := public.digest(convert_to(v_b::text, 'UTF8'), 'sha256');
  PERFORM ledger._l6e_log_pii_access(ledger._l6e_subject_dataset(s.kind), 'EXPORT', 'ALLOW', 'GET /v1/privacy/dsar/bundle', s.id,
                                     v_n, ARRAY[s.kind], ARRAY[s.id], NULL, 'DSAR section 13');
  IF p_dsar_request_id IS NOT NULL THEN
    UPDATE ledger.privacy_dsar_requests d SET response_bundle_sha256 = v_sha
     WHERE d.tenant_id = c.tenant_id AND d.id = p_dsar_request_id;
  END IF;
  RETURN v_b || jsonb_build_object('bundle_sha256', encode(v_sha, 'hex'));
END;
$$;

-- anonymize_non_statutory_pii(tenant, subject_ref, dsar_request_id): clears contact data, sets processing_restricted_at,
-- never touches documents / journal entries / checks / statutory identifiers. Closes the DSAR:
--   retention blocks erasure -> RESTRICTED_BY_TAX_RETENTION (retention_override_until = retain_until), else FULFILLED.
CREATE FUNCTION ledger.anonymize_non_statutory_pii(p_tenant_id uuid, p_subject_ref jsonb, p_dsar_request_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  s       RECORD := ledger._l6e_parse_subject_ref(p_subject_ref);
  c       ledger.request_context := ledger._l6e_require('privacy.dsar_manage', ledger._l6e_subject_dataset(s.kind),
                                                        'POST /v1/privacy/dsar/{id}/restrict', s.id);
  r       ledger.privacy_dsar_requests;
  f       jsonb;
  v_block boolean;
  v_until date;
  v_clear text[] := '{}';
  v_old   RECORD;
BEGIN
  IF p_tenant_id IS DISTINCT FROM c.tenant_id THEN
    RAISE EXCEPTION 'TENANT_MISMATCH: anonymization runs for the caller''s tenant only' USING ERRCODE = 'L5403';
  END IF;
  IF s.kind NOT IN ('CUSTOMER','SUPPLIER') THEN
    RAISE EXCEPTION 'UNSUPPORTED_SUBJECT_KIND: % records are kept (payroll / access records)', s.kind USING ERRCODE = 'L5422';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('l6e_dsar:' || c.tenant_id::text));
  SELECT * INTO r FROM ledger.privacy_dsar_requests d WHERE d.tenant_id = c.tenant_id AND d.id = p_dsar_request_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: DSAR %', p_dsar_request_id USING ERRCODE = 'P0002';
  END IF;
  IF r.request_kind <> 'ERASURE_OR_RESTRICTION' OR r.subject_kind <> s.kind OR r.subject_id <> s.id THEN
    RAISE EXCEPTION 'DSAR_SUBJECT_MISMATCH: request % is not an erasure request for this subject', r.request_no USING ERRCODE = 'L5409';
  END IF;
  IF r.status NOT IN ('OPEN','IN_REVIEW') THEN
    RAISE EXCEPTION 'DSAR_CLOSED: % is %', r.request_no, r.status USING ERRCODE = 'L5409';
  END IF;
  IF r.dpo_id IS NULL THEN
    RAISE EXCEPTION 'DPO_REQUIRED: assign a privacy officer (transition to IN_REVIEW) before %', r.request_no USING ERRCODE = 'L5409';
  END IF;

  f := ledger._l6e_retention_facts(c.tenant_id, s.kind, s.id);
  v_block := (f->>'blocks_erasure')::boolean;
  v_until := (f->>'retain_until')::date;

  IF s.kind = 'CUSTOMER' THEN
    SELECT x.phone, x.email INTO v_old FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = s.id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: customer %', s.id USING ERRCODE = 'P0002';
    END IF;
    IF v_old.phone IS NOT NULL THEN v_clear := array_append(v_clear, 'customers.phone'::text); END IF;
    IF v_old.email IS NOT NULL THEN v_clear := array_append(v_clear, 'customers.email'::text); END IF;
    IF v_old.phone IS NOT NULL OR v_old.email IS NOT NULL THEN
      UPDATE ledger.customers x SET phone = NULL, email = NULL WHERE x.tenant_id = c.tenant_id AND x.id = s.id;
    END IF;
    UPDATE ledger.customers x SET processing_restricted_at = now()
     WHERE x.tenant_id = c.tenant_id AND x.id = s.id AND x.processing_restricted_at IS NULL;
  ELSE
    -- supplier: the address and ids feed Form 856 and the bank details feed open payables -> nothing is cleared, processing is restricted
    PERFORM 1 FROM ledger.suppliers x WHERE x.tenant_id = c.tenant_id AND x.id = s.id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: supplier %', s.id USING ERRCODE = 'P0002';
    END IF;
    UPDATE ledger.suppliers x SET processing_restricted_at = now()
     WHERE x.tenant_id = c.tenant_id AND x.id = s.id AND x.processing_restricted_at IS NULL;
  END IF;

  INSERT INTO ledger.privacy_anonymization_log (tenant_id, subject_kind, subject_id, dsar_request_id, cleared_fields, retention_blocked)
  VALUES (c.tenant_id, s.kind, s.id, r.id, v_clear, v_block);

  UPDATE ledger.privacy_dsar_requests d
     SET status = CASE WHEN v_block THEN 'RESTRICTED_BY_TAX_RETENTION' ELSE 'FULFILLED' END,
         retention_override_until = CASE WHEN v_block THEN COALESCE(v_until, (now() AT TIME ZONE 'Asia/Jerusalem')::date) END,
         closed_at = now()
   WHERE d.tenant_id = c.tenant_id AND d.id = r.id
  RETURNING * INTO r;

  PERFORM ledger._l6e_log_pii_access(ledger._l6e_subject_dataset(s.kind), 'UPDATE', 'ALLOW', 'POST /v1/privacy/dsar/{id}/restrict',
                                     s.id, 1, ARRAY[s.kind], ARRAY[s.id], NULL, 'DSAR section 14 erasure/restriction');
  RETURN jsonb_build_object('request_id', r.id, 'request_no', r.request_no, 'status', r.status,
                            'retention_override_until', r.retention_override_until, 'cleared_fields', to_jsonb(v_clear),
                            'retention', f);
END;
$$;

CREATE FUNCTION ledger.privacy_dsar_restrict(p_request_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  SELECT d.tenant_id, d.subject_kind, d.subject_id INTO r FROM ledger.privacy_dsar_requests d
   WHERE d.tenant_id = ledger.current_tenant_id() AND d.id = p_request_id;
  IF NOT FOUND THEN
    PERFORM ledger._l6e_require('privacy.dsar_manage', NULL, 'POST /v1/privacy/dsar/{id}/restrict', p_request_id);
    RAISE EXCEPTION 'NOT_FOUND: DSAR %', p_request_id USING ERRCODE = 'P0002';
  END IF;
  RETURN ledger.anonymize_non_statutory_pii(r.tenant_id, jsonb_build_object('kind', r.subject_kind, 'id', r.subject_id), p_request_id);
END;
$$;

-- console wrapper: export the bundle for a request (tenant from the request context) and record its SHA-256 on it
CREATE FUNCTION ledger.privacy_dsar_export(p_request_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  SELECT d.tenant_id, d.subject_kind, d.subject_id INTO r FROM ledger.privacy_dsar_requests d
   WHERE d.tenant_id = ledger.current_tenant_id() AND d.id = p_request_id;
  IF NOT FOUND THEN
    PERFORM ledger._l6e_require('privacy.dsar_manage', NULL, 'POST /v1/privacy/dsar/{id}/export', p_request_id);
    RAISE EXCEPTION 'NOT_FOUND: DSAR %', p_request_id USING ERRCODE = 'P0002';
  END IF;
  RETURN ledger.export_dsar_bundle(r.tenant_id, jsonb_build_object('kind', r.subject_kind, 'id', r.subject_id), p_request_id);
END;
$$;

-- ---------------------------------------------------------------- #39 database definitions (regulation 2)
CREATE FUNCTION ledger.privacy_dbdef_publish(p_security_level text, p_purposes_he text, p_data_categories text[],
                                             p_sensitive_categories text[], p_legal_bases_he text, p_retention_policy jsonb,
                                             p_risk_summary_he text, p_dpo_id uuid, p_effective_from date, p_pdf_storage_uri text)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c     ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/database-definitions');
  v_ver integer;
  d     ledger.privacy_database_definitions;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('l6e_reg:' || c.tenant_id::text));
  SELECT COALESCE(max(x.version_no), 0) + 1 INTO v_ver FROM ledger.privacy_database_definitions x WHERE x.tenant_id = c.tenant_id;
  INSERT INTO ledger.privacy_database_definitions (tenant_id, version_no, security_level, purposes_he, data_categories,
      sensitive_categories, legal_bases_he, subprocessors_snapshot_jsonb, retention_policy_jsonb, risk_summary_he, approved_by,
      dpo_id, effective_from, next_annual_review_due_at, pdf_storage_uri)
  VALUES (c.tenant_id, v_ver, p_security_level, p_purposes_he, p_data_categories, COALESCE(p_sensitive_categories, '{}'),
      p_legal_bases_he,
      (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', s.id, 'vendor_name', s.vendor_name, 'service_purpose_he', s.service_purpose_he,
                                 'hosting_country_code', s.hosting_country_code, 'dpa_valid_until', s.dpa_valid_until) ORDER BY s.vendor_name), '[]')
         FROM ledger.dpa_subprocessors s WHERE s.tenant_id = c.tenant_id AND s.is_active),
      p_retention_policy, p_risk_summary_he, c.actor_user_id, p_dpo_id, p_effective_from,
      (p_effective_from + INTERVAL '1 year')::date, p_pdf_storage_uri)
  RETURNING * INTO d;
  RETURN to_jsonb(d);
END;
$$;

-- ---------------------------------------------------------------- #40 annual minimization review (regulation 2(c))
CREATE FUNCTION ledger.privacy_minimization_review_run(p_review_year smallint)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c      ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/minimization-reviews');
  v_cust uuid[];
  v_supp uuid[];
  v_user uuid[];
  v_esig uuid[];
  v_file uuid[];
  v_chk  uuid[];
  v_f    jsonb;
  v_n    integer;
  m      ledger.privacy_minimization_reviews;
  v_today date := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('l6e_reg:' || c.tenant_id::text));
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_cust FROM ledger.customers x
   WHERE x.tenant_id = c.tenant_id AND NOT x.is_active AND x.processing_restricted_at IS NULL
     AND (x.phone IS NOT NULL OR x.email IS NOT NULL)
     AND NOT (ledger._l6e_retention_facts(c.tenant_id, 'CUSTOMER', x.id)->>'blocks_erasure')::boolean;
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_supp FROM ledger.suppliers x
   WHERE x.tenant_id = c.tenant_id AND NOT x.is_active AND x.processing_restricted_at IS NULL
     AND (x.bank_account IS NOT NULL OR x.iban IS NOT NULL)
     AND NOT (ledger._l6e_retention_facts(c.tenant_id, 'SUPPLIER', x.id)->>'blocks_erasure')::boolean;
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_user FROM ledger.users x
   WHERE x.tenant_id = c.tenant_id AND NOT x.is_active AND NOT x.is_system AND x.national_id IS NOT NULL;
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_esig FROM ledger.customer_esign_consents x
   WHERE x.tenant_id = c.tenant_id AND x.retention_until < v_today;
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_file FROM ledger.ap_inbox_files x
   WHERE x.tenant_id = c.tenant_id AND x.retain_until < now() AND NOT COALESCE(x.legal_hold, false);
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_chk FROM ledger.checks x
   WHERE x.tenant_id = c.tenant_id AND (make_date(extract(year FROM x.due_date)::integer, 12, 31) + INTERVAL '7 years')::date < v_today;

  v_n := cardinality(v_cust) + cardinality(v_supp) + cardinality(v_user) + cardinality(v_esig) + cardinality(v_file) + cardinality(v_chk);
  v_f := jsonb_build_object(
    'customers_inactive_with_contact', jsonb_build_object('count', cardinality(v_cust), 'ids', to_jsonb(v_cust[1:20])),
    'suppliers_inactive_with_bank',    jsonb_build_object('count', cardinality(v_supp), 'ids', to_jsonb(v_supp[1:20])),
    'users_inactive_with_national_id', jsonb_build_object('count', cardinality(v_user), 'ids', to_jsonb(v_user[1:20])),
    'esign_consents_past_retention',   jsonb_build_object('count', cardinality(v_esig), 'ids', to_jsonb(v_esig[1:20])),
    'ap_inbox_files_past_retention',   jsonb_build_object('count', cardinality(v_file), 'ids', to_jsonb(v_file[1:20])),
    'checks_past_retention',           jsonb_build_object('count', cardinality(v_chk),  'ids', to_jsonb(v_chk[1:20])),
    'scanned_at', now());

  SELECT * INTO m FROM ledger.privacy_minimization_reviews x
   WHERE x.tenant_id = c.tenant_id AND x.review_year = p_review_year FOR UPDATE;
  IF FOUND THEN
    IF m.remediation_status = 'SIGNED_OFF' THEN
      RAISE EXCEPTION 'REVIEW_SIGNED_OFF: the % review is signed off', p_review_year USING ERRCODE = 'L5409';
    END IF;
    UPDATE ledger.privacy_minimization_reviews x SET excess_records_found = v_n, findings_jsonb = v_f, remediation_status = 'OPEN'
     WHERE x.tenant_id = m.tenant_id AND x.id = m.id RETURNING * INTO m;
  ELSE
    INSERT INTO ledger.privacy_minimization_reviews (tenant_id, review_year, excess_records_found, findings_jsonb)
    VALUES (c.tenant_id, p_review_year, v_n, v_f) RETURNING * INTO m;
  END IF;
  RETURN to_jsonb(m);
END;
$$;

CREATE FUNCTION ledger.privacy_minimization_review_advance(p_review_id uuid, p_to_status text, p_dpo_id uuid DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/minimization-reviews/{id}/advance', p_review_id);
  m ledger.privacy_minimization_reviews;
BEGIN
  SELECT * INTO m FROM ledger.privacy_minimization_reviews x WHERE x.tenant_id = c.tenant_id AND x.id = p_review_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: minimization review %', p_review_id USING ERRCODE = 'P0002';
  END IF;
  IF m.remediation_status = 'SIGNED_OFF' OR p_to_status NOT IN ('REMEDIATED','SIGNED_OFF')
     OR (p_to_status = 'REMEDIATED' AND m.remediation_status <> 'OPEN') THEN
    RAISE EXCEPTION 'REVIEW_BAD_TRANSITION: % -> %', m.remediation_status, p_to_status USING ERRCODE = 'L5409';
  END IF;
  UPDATE ledger.privacy_minimization_reviews x
     SET remediation_status = p_to_status,
         dpo_id        = COALESCE(p_dpo_id, x.dpo_id),
         reviewed_by   = c.actor_user_id,
         signed_off_at = CASE WHEN p_to_status = 'SIGNED_OFF' THEN now() END
   WHERE x.tenant_id = m.tenant_id AND x.id = m.id RETURNING * INTO m;
  RETURN to_jsonb(m);
END;
$$;

-- ---------------------------------------------------------------- #41 sub-processors (regulation 15)
CREATE FUNCTION ledger.privacy_subprocessor_register(p_vendor_name text, p_service_purpose_he text, p_hosting_country_code text,
                                                     p_dpa_signed_at date, p_dpa_valid_until date, p_dpa_file_attachment_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/subprocessors');
  s ledger.dpa_subprocessors;
BEGIN
  INSERT INTO ledger.dpa_subprocessors (tenant_id, vendor_name, service_purpose_he, hosting_country_code, dpa_signed_at,
                                        dpa_valid_until, dpa_file_attachment_id)
  VALUES (c.tenant_id, p_vendor_name, p_service_purpose_he, upper(p_hosting_country_code), p_dpa_signed_at, p_dpa_valid_until,
          p_dpa_file_attachment_id)
  RETURNING * INTO s;
  RETURN to_jsonb(s);
END;
$$;

CREATE FUNCTION ledger.privacy_subprocessor_record_report(p_subprocessor_id uuid, p_received_at date)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/subprocessors/{id}/report', p_subprocessor_id);
  s ledger.dpa_subprocessors;
BEGIN
  UPDATE ledger.dpa_subprocessors x SET annual_compliance_report_received_at = p_received_at
   WHERE x.tenant_id = c.tenant_id AND x.id = p_subprocessor_id AND x.is_active
  RETURNING * INTO s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: active sub-processor %', p_subprocessor_id USING ERRCODE = 'P0002';
  END IF;
  RETURN to_jsonb(s);
END;
$$;

CREATE FUNCTION ledger.privacy_subprocessor_deactivate(p_subprocessor_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/subprocessors/{id}/deactivate', p_subprocessor_id);
  s ledger.dpa_subprocessors;
BEGIN
  UPDATE ledger.dpa_subprocessors x SET is_active = false
   WHERE x.tenant_id = c.tenant_id AND x.id = p_subprocessor_id AND x.is_active
  RETURNING * INTO s;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: active sub-processor %', p_subprocessor_id USING ERRCODE = 'P0002';
  END IF;
  RETURN to_jsonb(s);
END;
$$;

-- ---------------------------------------------------------------- #42 audit cycles (regulation 16)
CREATE FUNCTION ledger.privacy_audit_cycle_record(p_cycle_kind text, p_auditor_firm_name text, p_completed_at date,
                                                  p_report_attachment_id uuid, p_open_critical_findings integer DEFAULT 0,
                                                  p_next_due_at date DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/audit-cycles');
  a ledger.security_audit_cycles;
BEGIN
  INSERT INTO ledger.security_audit_cycles (tenant_id, cycle_kind, auditor_firm_name, completed_at, next_due_at,
                                            report_attachment_id, open_critical_findings)
  VALUES (c.tenant_id, p_cycle_kind, p_auditor_firm_name, p_completed_at,
          COALESCE(p_next_due_at, (p_completed_at + CASE WHEN p_cycle_kind = 'PERIODIC_AUDIT_24M' THEN INTERVAL '24 months'
                                                         ELSE INTERVAL '18 months' END)::date),
          p_report_attachment_id, COALESCE(p_open_critical_findings, 0))
  RETURNING * INTO a;
  RETURN to_jsonb(a);
END;
$$;

CREATE FUNCTION ledger.privacy_audit_cycle_set_findings(p_cycle_id uuid, p_open_critical_findings integer)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/audit-cycles/{id}/findings', p_cycle_id);
  a ledger.security_audit_cycles;
BEGIN
  UPDATE ledger.security_audit_cycles x SET open_critical_findings = p_open_critical_findings
   WHERE x.tenant_id = c.tenant_id AND x.id = p_cycle_id AND x.remediation_signed_off_at IS NULL
  RETURNING * INTO a;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: open audit cycle %', p_cycle_id USING ERRCODE = 'P0002';
  END IF;
  RETURN to_jsonb(a);
END;
$$;

CREATE FUNCTION ledger.privacy_audit_cycle_signoff(p_cycle_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/audit-cycles/{id}/signoff', p_cycle_id);
  a ledger.security_audit_cycles;
BEGIN
  SELECT * INTO a FROM ledger.security_audit_cycles x WHERE x.tenant_id = c.tenant_id AND x.id = p_cycle_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: audit cycle %', p_cycle_id USING ERRCODE = 'P0002';
  END IF;
  IF a.open_critical_findings > 0 THEN
    RAISE EXCEPTION 'CRITICAL_FINDINGS_OPEN: % critical findings are still open', a.open_critical_findings USING ERRCODE = 'L5409';
  END IF;
  IF a.remediation_signed_off_at IS NOT NULL THEN
    RAISE EXCEPTION 'ALREADY_SIGNED_OFF: audit cycle % signed off at %', a.id, a.remediation_signed_off_at USING ERRCODE = 'L5409';
  END IF;
  UPDATE ledger.security_audit_cycles x SET remediation_signed_off_at = now()
   WHERE x.tenant_id = a.tenant_id AND x.id = a.id RETURNING * INTO a;
  RETURN to_jsonb(a);
END;
$$;

-- Due alerts: per cycle kind, the latest cycle and its bucket (OVERDUE / DUE_7D / DUE_30D / DUE_60D / OK / MISSING).
CREATE FUNCTION ledger._l6e_audit_cycle_alerts(p_tenant_id uuid, p_as_of date)
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'cycle_kind', k.kind, 'cycle_id', l.id, 'completed_at', l.completed_at, 'next_due_at', l.next_due_at,
           'days_left', l.next_due_at - p_as_of,
           'alert', CASE WHEN l.id IS NULL THEN 'MISSING'
                         WHEN l.next_due_at < p_as_of THEN 'OVERDUE'
                         WHEN l.next_due_at - p_as_of <= 7 THEN 'DUE_7D'
                         WHEN l.next_due_at - p_as_of <= 30 THEN 'DUE_30D'
                         WHEN l.next_due_at - p_as_of <= 60 THEN 'DUE_60D'
                         ELSE 'OK' END) ORDER BY k.kind), '[]'::jsonb)
    FROM unnest(ARRAY['PERIODIC_AUDIT_24M','RISK_ASSESSMENT_18M','PENETRATION_TEST_18M']) AS k(kind)
    LEFT JOIN LATERAL (SELECT a.* FROM ledger.security_audit_cycles a
                        WHERE a.tenant_id = p_tenant_id AND a.cycle_kind = k.kind
                        ORDER BY a.completed_at DESC, a.created_at DESC LIMIT 1) l ON true
$$;

CREATE FUNCTION ledger.privacy_audit_cycle_due_alerts(p_as_of date DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.read', NULL, 'GET /v1/privacy/audit-cycles/alerts');
BEGIN
  RETURN ledger._l6e_audit_cycle_alerts(c.tenant_id, COALESCE(p_as_of, (now() AT TIME ZONE 'Asia/Jerusalem')::date));
END;
$$;

-- ---------------------------------------------------------------- #43 collection notices (section 11)
CREATE FUNCTION ledger.privacy_collection_notice_publish(p_channel_code text, p_is_mandatory_or_voluntary_he text,
                                                         p_purpose_and_recipients_he text, p_rights_notice_he text,
                                                         p_effective_from timestamptz DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c     ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/collection-notices');
  v_ver integer;
  n     ledger.privacy_collection_notices;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('l6e_reg:' || c.tenant_id::text));
  SELECT COALESCE(max(x.version_no), 0) + 1 INTO v_ver FROM ledger.privacy_collection_notices x
   WHERE x.tenant_id = c.tenant_id AND x.channel_code = p_channel_code;
  INSERT INTO ledger.privacy_collection_notices (tenant_id, channel_code, version_no, is_mandatory_or_voluntary_he,
                                                 purpose_and_recipients_he, rights_notice_he, effective_from)
  VALUES (c.tenant_id, p_channel_code, v_ver, p_is_mandatory_or_voluntary_he, p_purpose_and_recipients_he, p_rights_notice_he,
          COALESCE(p_effective_from, now()))
  RETURNING * INTO n;
  RETURN to_jsonb(n);
END;
$$;

-- ---------------------------------------------------------------- #38 PPA notices (section 8A, Amendment 13)
-- statutory_due_date = Jerusalem date of threshold_crossed_at + 30, always recomputed: a late detection (triggered_at
-- later than threshold_crossed_at) never moves the deadline. threshold_crossed_at must match the counting snapshot.
CREATE FUNCTION ledger.tg_ppa_database_notices_due_date()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.threshold_crossed_at IS DISTINCT FROM OLD.threshold_crossed_at THEN
    RAISE EXCEPTION 'PPA_THRESHOLD_ANCHOR_IMMUTABLE: threshold_crossed_at is fixed at %', OLD.threshold_crossed_at
      USING ERRCODE = '23514';
  END IF;
  IF (NEW.counting_snapshot_jsonb->>'threshold_crossed_at')::timestamptz IS DISTINCT FROM NEW.threshold_crossed_at THEN
    RAISE EXCEPTION 'PPA_THRESHOLD_ANCHOR_MISMATCH: counting snapshot says %, row says %',
      NEW.counting_snapshot_jsonb->>'threshold_crossed_at', NEW.threshold_crossed_at USING ERRCODE = '23514';
  END IF;
  NEW.statutory_due_date := ((NEW.threshold_crossed_at AT TIME ZONE 'Asia/Jerusalem')::date + 30);
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_ppa_database_notices_due_date BEFORE INSERT OR UPDATE ON ledger.ppa_database_notices
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_ppa_database_notices_due_date();
ALTER TABLE ledger.ppa_database_notices ENABLE ALWAYS TRIGGER trg_ppa_database_notices_due_date;

-- Canonical natural-person count (#48 c). Natural persons = B2C_PRIVATE and TOURIST customers (crm_* and
-- identity_alias_map do not exist in the core yet). Records merge only on a VERIFIED key: a valid Israeli id
-- (check digit), a passport number, or an e-sign consented e-mail. Phone numbers never merge. Anonymized records
-- (privacy_anonymization_log) are excluded.
CREATE FUNCTION ledger._l6e_ppa_count(p_tenant_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  WITH recs AS (
    SELECT x.id, x.customer_kind, x.vat_id, x.passport_no_for_tourist, x.email
      FROM ledger.customers x
     WHERE x.tenant_id = p_tenant_id AND x.customer_kind IN ('B2C_PRIVATE','TOURIST')
       AND NOT EXISTS (SELECT 1 FROM ledger.privacy_anonymization_log a
                        WHERE a.tenant_id = p_tenant_id AND a.subject_kind = 'CUSTOMER' AND a.subject_id = x.id)
  ), verified_emails AS (
    SELECT DISTINCT lower(btrim(e.consented_email)) AS em FROM ledger.customer_esign_consents e
     WHERE e.tenant_id = p_tenant_id AND e.consented_email IS NOT NULL
  ), keys AS (
    SELECT r.id, 'ID:' || lpad(btrim(r.vat_id), 9, '0') AS k FROM recs r
     WHERE r.customer_kind = 'B2C_PRIVATE' AND ledger.is_valid_il_id(r.vat_id::text)
    UNION
    SELECT r.id, 'PASSPORT:' || upper(btrim(r.passport_no_for_tourist)) FROM recs r
     WHERE r.customer_kind = 'TOURIST' AND length(btrim(COALESCE(r.passport_no_for_tourist, ''))) >= 5
    UNION
    SELECT e.customer_id, 'EMAIL:' || lower(btrim(e.consented_email)) FROM ledger.customer_esign_consents e
      JOIN recs r ON r.id = e.customer_id
     WHERE e.tenant_id = p_tenant_id AND e.consented_email IS NOT NULL
    UNION
    SELECT r.id, 'EMAIL:' || lower(btrim(r.email)) FROM recs r
     WHERE r.email IS NOT NULL AND lower(btrim(r.email)) IN (SELECT em FROM verified_emails)
  ), edges AS (
    SELECT a.id AS a, b.id AS b FROM keys a JOIN keys b ON a.k = b.k
    UNION SELECT r.id, r.id FROM recs r
  ), reach AS (
    WITH RECURSIVE w(src, dst) AS (
      SELECT e.a, e.b FROM edges e
      UNION
      SELECT w.src, e.b FROM w JOIN edges e ON e.a = w.dst
    ) SELECT src, min(dst::text) AS comp FROM w GROUP BY src
  )
  SELECT jsonb_build_object(
    'natural_persons',         (SELECT count(DISTINCT comp) FROM reach),
    'records',                 (SELECT count(*) FROM recs),
    'records_with_verified_key', (SELECT count(DISTINCT id) FROM keys),
    'unverified_records',      (SELECT count(*) FROM recs r WHERE NOT EXISTS (SELECT 1 FROM keys k WHERE k.id = r.id)),
    'anonymized_excluded',     (SELECT count(*) FROM ledger.privacy_anonymization_log a
                                 WHERE a.tenant_id = p_tenant_id AND a.subject_kind = 'CUSTOMER'),
    'method', 'components over verified keys (IL id check digit, passport, e-sign consented e-mail); phone never merges',
    'counted_at', now())
$$;

CREATE FUNCTION ledger.privacy_ppa_count_subjects()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.read', NULL, 'GET /v1/privacy/ppa/subject-count');
BEGIN
  RETURN ledger._l6e_ppa_count(c.tenant_id);
END;
$$;

CREATE FUNCTION ledger.privacy_ppa_record_notice(p_notice_kind text, p_subject_count bigint, p_threshold_crossed_at timestamptz,
                                                 p_counting_snapshot jsonb, p_controller_details jsonb,
                                                 p_dpo_id uuid DEFAULT NULL, p_db_definition_doc_id uuid DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/ppa-notices');
  n ledger.ppa_database_notices;
BEGIN
  IF p_counting_snapshot IS NULL OR jsonb_typeof(p_counting_snapshot) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: counting_snapshot must be an object' USING ERRCODE = 'L5422';
  END IF;
  INSERT INTO ledger.ppa_database_notices (tenant_id, notice_kind, threshold_crossed_at, subject_count, statutory_due_date,
                                           counting_snapshot_jsonb, controller_details_jsonb, dpo_id, db_definition_doc_id)
  VALUES (c.tenant_id, p_notice_kind, p_threshold_crossed_at, p_subject_count, NULL,
          p_counting_snapshot || jsonb_build_object('threshold_crossed_at', p_threshold_crossed_at),
          COALESCE(p_controller_details, '{}'::jsonb), p_dpo_id, p_db_definition_doc_id)
  RETURNING * INTO n;
  RETURN to_jsonb(n);
END;
$$;

CREATE FUNCTION ledger.privacy_ppa_mark(p_notice_id uuid, p_to_status text, p_ppa_receipt_ref text DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/ppa-notices/{id}/mark', p_notice_id);
  n ledger.ppa_database_notices;
BEGIN
  SELECT * INTO n FROM ledger.ppa_database_notices x WHERE x.tenant_id = c.tenant_id AND x.id = p_notice_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: PPA notice %', p_notice_id USING ERRCODE = 'P0002';
  END IF;
  IF NOT ((n.status = 'PENDING_SUBMISSION' AND p_to_status = 'SUBMITTED') OR (n.status = 'SUBMITTED' AND p_to_status = 'ACKNOWLEDGED')) THEN
    RAISE EXCEPTION 'PPA_BAD_TRANSITION: % -> %', n.status, p_to_status USING ERRCODE = 'L5409';
  END IF;
  UPDATE ledger.ppa_database_notices x
     SET status = p_to_status,
         submitted_at = COALESCE(x.submitted_at, now()),
         ppa_receipt_ref = COALESCE(p_ppa_receipt_ref, x.ppa_receipt_ref)
   WHERE x.tenant_id = n.tenant_id AND x.id = n.id RETURNING * INTO n;
  RETURN to_jsonb(n);
END;
$$;

-- ---------------------------------------------------------------- console overview
CREATE FUNCTION ledger.privacy_compliance_overview()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c       ledger.request_context := ledger._l6e_require('privacy.read', NULL, 'GET /v1/privacy/overview');
  v_today date := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
BEGIN
  RETURN jsonb_build_object(
    'as_of', v_today,
    'officers_active', (SELECT count(*) FROM ledger.privacy_officers p
                         WHERE (p.tenant_id IS NULL OR p.tenant_id = c.tenant_id) AND (p.ended_at IS NULL OR p.ended_at >= v_today)),
    'database_definition', (SELECT jsonb_build_object('version_no', d.version_no, 'security_level', d.security_level,
                                     'next_annual_review_due_at', d.next_annual_review_due_at,
                                     'review_overdue', d.next_annual_review_due_at < v_today)
                              FROM ledger.privacy_database_definitions d WHERE d.tenant_id = c.tenant_id
                             ORDER BY d.version_no DESC LIMIT 1),
    'minimization_review_this_year', (SELECT jsonb_build_object('id', m.id, 'status', m.remediation_status,
                                               'excess_records_found', m.excess_records_found)
                                        FROM ledger.privacy_minimization_reviews m
                                       WHERE m.tenant_id = c.tenant_id AND m.review_year = extract(year FROM v_today)::smallint),
    'subprocessors_attention', (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', s.id, 'vendor_name', s.vendor_name,
                                          'dpa_expired', s.dpa_valid_until IS NOT NULL AND s.dpa_valid_until < v_today,
                                          'annual_report_missing', COALESCE(s.annual_compliance_report_received_at, s.dpa_signed_at)
                                                                     < v_today - 365)), '[]')
                                  FROM ledger.dpa_subprocessors s
                                 WHERE s.tenant_id = c.tenant_id AND s.is_active
                                   AND ((s.dpa_valid_until IS NOT NULL AND s.dpa_valid_until < v_today)
                                        OR COALESCE(s.annual_compliance_report_received_at, s.dpa_signed_at) < v_today - 365)),
    'audit_cycles', ledger._l6e_audit_cycle_alerts(c.tenant_id, v_today),
    'dsar_open', (SELECT count(*) FROM ledger.privacy_dsar_requests d WHERE d.tenant_id = c.tenant_id AND d.status IN ('OPEN','IN_REVIEW')),
    'dsar_overdue', (SELECT count(*) FROM ledger.privacy_dsar_requests d
                      WHERE d.tenant_id = c.tenant_id AND d.status IN ('OPEN','IN_REVIEW') AND d.statutory_due_at < now()),
    'ppa_notices_pending', (SELECT COALESCE(jsonb_agg(jsonb_build_object('id', n.id, 'notice_kind', n.notice_kind,
                                      'statutory_due_date', n.statutory_due_date, 'overdue', n.statutory_due_date < v_today)), '[]')
                              FROM ledger.ppa_database_notices n WHERE n.tenant_id = c.tenant_id AND n.status = 'PENDING_SUBMISSION'),
    'collection_notice_channels', (SELECT count(DISTINCT x.channel_code) FROM ledger.privacy_collection_notices x
                                    WHERE x.tenant_id = c.tenant_id));
END;
$$;
