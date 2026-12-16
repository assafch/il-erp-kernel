-- ============================================================================
-- 0362 — Layer 6 phase 2 lane P3 (part 3), owner decision 2: a tenant with no privacy officer of its own uses the
-- platform privacy officer for NOTICES ONLY. Steps that need a DPO (incident DPO_REVIEWED, the 0361 break-glass PII
-- grant) need the tenant's own officer. The tenant gets a warning: a DPO_MISSING security event and a compliance
-- status on lane C's compliance controls.
--
--   _sec_incident_transition(i, p)       REPLACED (pg_get_functiondef of main, then edited; owner, STABLE,
--                                        SECURITY DEFINER, ACL unchanged). DPO_REVIEWED:
--                                        - dpo_id omitted -> the tenant's own active officer (l6e_tenant_privacy_officer);
--                                          none -> DPO_MISSING (L5422);
--                                        - dpo_id given -> it must be an officer of THIS tenant; the platform DPO or
--                                          another tenant's officer -> DPO_TENANT_OFFICER_REQUIRED (L5422).
--                                        The 0250 FK + _l6e_tg_dpo_scope still check existence and activity.
--   _sec_incident_insert(...)            REPLACED (same rules). + stages DPO_MISSING (WARN) when the tenant has no own
--                                        officer at incident open.
--   sec_break_glass_record_notification  REPLACED (same rules). + stages DPO_MISSING (WARN) on the target tenant when
--                                        the PRIVACY_OFFICER notice goes to the platform DPO (decision 2: notices only).
--   sec_console_compliance_controls(fw)  REPLACED (same rules). + per control "tenant_status" (PRIV-03A / PRIV-03B:
--                                        DPO_MISSING or OK; other controls null) and a top-level "warnings" array.
--                                        Read-time only: compliance_controls stays a global, superuser-written catalog.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger._sec_incident_transition(i ledger.security_incidents, p jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  k     text := p ->> 'kind';
  v_to  text := p ->> 'to';
  v_ts  timestamptz;
  out   jsonb;
  v_dpo uuid;
BEGIN
  IF p IS NULL OR jsonb_typeof(p) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: transition must be a JSON object' USING ERRCODE = 'L5422';
  END IF;
  IF i.status IN ('CLOSED','RESOLVED') THEN
    RAISE EXCEPTION 'INCIDENT_TERMINAL: incident % is %', i.incident_no, i.status USING ERRCODE = 'L5409';
  END IF;
  IF k = 'STATUS' THEN
    IF v_to IS NULL OR v_to NOT IN ('INVESTIGATING','CONTAINED','REPORTED_TO_PPA','CLOSED') OR v_to = i.status THEN
      RAISE EXCEPTION 'INCIDENT_TRANSITION_INVALID: status % -> %', i.status, v_to USING ERRCODE = 'L5422';
    END IF;
    IF (i.status = 'CONTAINED' AND v_to = 'INVESTIGATING') OR (i.status = 'REPORTED_TO_PPA' AND v_to IN ('INVESTIGATING','CONTAINED')) THEN
      RAISE EXCEPTION 'INCIDENT_TRANSITION_INVALID: status % cannot go back to %', i.status, v_to USING ERRCODE = 'L5422';
    END IF;
    out := jsonb_build_object('kind', k, 'to', v_to);
    IF v_to = 'CONTAINED' THEN
      v_ts := (p ->> 'contained_at')::timestamptz;
      IF v_ts IS NULL OR v_ts > clock_timestamp() OR v_ts < i.detected_at - INTERVAL '1 year' THEN
        RAISE EXCEPTION 'VALIDATION_FAILED: CONTAINED needs a past contained_at' USING ERRCODE = 'L5422';
      END IF;
      out := out || jsonb_build_object('contained_at', v_ts);
    END IF;
    IF v_to = 'REPORTED_TO_PPA' AND (i.ppa_notified_at IS NULL OR i.ppa_reference_no IS NULL) THEN
      RAISE EXCEPTION 'INCIDENT_PPA_NOT_REPORTED: record PPA_REPORTED first' USING ERRCODE = 'L5422';
    END IF;
    IF v_to = 'CLOSED' THEN
      IF i.contained_at IS NULL OR i.dpo_id IS NULL OR (i.severity = 'SEVERE_PPA_REPORTABLE' AND i.ppa_notified_at IS NULL) THEN
        RAISE EXCEPTION 'INCIDENT_CLOSE_REQUIREMENTS: closing needs contained_at, a DPO review and (if severe) the PPA report'
          USING ERRCODE = 'L5422';
      END IF;
      IF length(btrim(COALESCE(p ->> 'remediation_summary', ''))) < 10 THEN
        RAISE EXCEPTION 'VALIDATION_FAILED: CLOSED needs a remediation_summary (>= 10 chars)' USING ERRCODE = 'L5422';
      END IF;
      out := out || jsonb_build_object('remediation_summary', btrim(p ->> 'remediation_summary'));
    END IF;
  ELSIF k = 'SEVERITY' THEN
    IF ledger._sec_severity_rank(v_to) IS NULL OR v_to = i.severity THEN
      RAISE EXCEPTION 'INCIDENT_TRANSITION_INVALID: severity % -> %', i.severity, v_to USING ERRCODE = 'L5422';
    END IF;
    -- Reg. 11: a severe unauthorized view of a MEDIUM/HIGH database is downgraded only after a DPO review
    IF i.incident_category = 'UNAUTHORIZED_VIEW_WITHOUT_COPY' AND i.database_security_level IN ('MEDIUM','HIGH')
       AND i.severity = 'SEVERE_PPA_REPORTABLE' AND v_to <> 'SEVERE_PPA_REPORTABLE' AND i.dpo_id IS NULL THEN
      RAISE EXCEPTION 'INCIDENT_PPA_REVIEW_REQUIRED: downgrading an unauthorized view needs a DPO review first' USING ERRCODE = 'L5422';
    END IF;
    out := jsonb_build_object('kind', k, 'to', v_to);
  ELSIF k = 'PPA_REPORTED' THEN
    v_ts := (p ->> 'ppa_notified_at')::timestamptz;
    IF v_ts IS NULL OR v_ts > clock_timestamp() OR length(btrim(COALESCE(p ->> 'ppa_reference_no', ''))) < 3
       OR length(p ->> 'ppa_reference_no') > 60 THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: PPA_REPORTED needs ppa_reference_no and a past ppa_notified_at' USING ERRCODE = 'L5422';
    END IF;
    out := jsonb_build_object('kind', k, 'ppa_reference_no', btrim(p ->> 'ppa_reference_no'), 'ppa_notified_at', v_ts,
                              'ppa_ordered_subject_notice', COALESCE((p ->> 'ppa_ordered_subject_notice')::boolean, false));
  ELSIF k IN ('SUBJECTS_NOTIFIED','CONTROLLER_NOTIFIED') THEN
    v_ts := (p ->> 'at')::timestamptz;
    IF v_ts IS NULL OR v_ts > clock_timestamp() THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: % needs a past "at"', k USING ERRCODE = 'L5422';
    END IF;
    out := jsonb_build_object('kind', k, 'at', v_ts);
  ELSIF k = 'DPO_REVIEWED' THEN
    -- P3 (0362), owner decision 2: a DPO review is the tenant's OWN privacy officer; the platform DPO gets notices only
    IF (p ->> 'dpo_id') IS NULL THEN
      v_dpo := ledger.l6e_tenant_privacy_officer(i.tenant_id);
      IF v_dpo IS NULL THEN
        RAISE EXCEPTION 'DPO_MISSING: this tenant has no active privacy officer of its own; DPO_REVIEWED needs one'
          USING ERRCODE = 'L5422';
      END IF;
    ELSE
      IF (p ->> 'dpo_id') !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' THEN
        RAISE EXCEPTION 'VALIDATION_FAILED: dpo_id must be a privacy officer id' USING ERRCODE = 'L5422';
      END IF;
      v_dpo := (p ->> 'dpo_id')::uuid;
      IF NOT EXISTS (SELECT 1 FROM ledger.privacy_officers o WHERE o.id = v_dpo AND o.tenant_id = i.tenant_id) THEN
        RAISE EXCEPTION 'DPO_TENANT_OFFICER_REQUIRED: DPO_REVIEWED needs this tenant''s own privacy officer, not the platform DPO'
          USING ERRCODE = 'L5422';
      END IF;
    END IF;
    out := jsonb_build_object('kind', k, 'dpo_id', v_dpo::text);
  ELSE
    RAISE EXCEPTION 'VALIDATION_FAILED: unknown transition kind %', k USING ERRCODE = 'L5422';
  END IF;
  RETURN out;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._sec_incident_insert(p_tenant_id uuid, p_created_by uuid, p_created_by_system text, p_category text, p_severity text, p_db_level text, p_title text, p_occurred_at timestamp with time zone, p_detected_at timestamp with time zone, p_affected_datasets text[], p_subject_categories text[], p_estimated_affected_subjects integer, p_subject_user_id uuid, p_source_security_event_id uuid)
 RETURNS ledger.security_incidents
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  i ledger.security_incidents;
BEGIN
  IF p_category IS NULL OR p_title IS NULL OR length(btrim(p_title)) < 5 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: category and a title (>= 5 chars) are required' USING ERRCODE = 'L5422';
  END IF;
  IF p_source_security_event_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM ledger.security_events e WHERE e.event_id = p_source_security_event_id AND e.tenant_id = p_tenant_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: security event %', p_source_security_event_id USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO ledger.security_incidents (tenant_id, incident_kind, severity, status, actor_id, summary, incident_category,
         database_security_level, title, occurred_at, detected_at, affected_datasets, subject_categories,
         estimated_affected_subjects, created_by, created_by_system)
  VALUES (p_tenant_id,
          CASE p_category WHEN 'UNAUTHORIZED_VIEW_WITHOUT_COPY' THEN 'UNAUTHORIZED_VIEW_WITHOUT_COPY' ELSE p_category END,
          COALESCE(p_severity, 'MEDIUM'), 'OPEN', p_subject_user_id, btrim(p_title), p_category,
          COALESCE(p_db_level, 'MEDIUM'), btrim(p_title), p_occurred_at, p_detected_at, COALESCE(p_affected_datasets, '{}'),
          COALESCE(p_subject_categories, '{}'), p_estimated_affected_subjects, p_created_by, p_created_by_system)
  RETURNING * INTO i;
  INSERT INTO ledger.security_incident_events (tenant_id, incident_id, event_kind, new_value, actor_user_id, source_security_event_id)
  VALUES (i.tenant_id, i.id, 'OPENED', i.status || '/' || i.severity, p_created_by, p_source_security_event_id);
  PERFORM ledger._sec_stage('TENANT', i.tenant_id, 'INCIDENT_OPENED', CASE WHEN i.severity = 'SEVERE_PPA_REPORTABLE' THEN 'CRITICAL' ELSE 'HIGH' END,
                           jsonb_build_object('incident_id', i.id, 'incident_no', i.incident_no, 'category', i.incident_category,
                                              'severity', i.severity, 'source', COALESCE(p_created_by_system, 'USER')),
                           NULL, p_created_by);
  -- P3 (0362), owner decision 2: warn the tenant that its incident has no own privacy officer to review it
  IF ledger.l6e_tenant_privacy_officer(i.tenant_id) IS NULL THEN
    PERFORM ledger._sec_stage('TENANT', i.tenant_id, 'DPO_MISSING', 'WARN',
                             jsonb_build_object('incident_id', i.id, 'incident_no', i.incident_no, 'code', 'DPO_MISSING',
                                                'reason', 'NO_TENANT_PRIVACY_OFFICER', 'source', 'INCIDENT_OPENED'),
                             NULL, p_created_by);
  END IF;
  RETURN i;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.sec_break_glass_record_notification(p_break_glass_id uuid, p_channel text, p_recipient_role text, p_recipient_ref text, p_delivery_status text, p_provider_message_id text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  b    ledger.break_glass_access_logs;
  v_id uuid;
BEGIN
  SELECT * INTO b FROM ledger.break_glass_access_logs x WHERE x.id = p_break_glass_id;
  IF b.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: break-glass grant %', p_break_glass_id USING ERRCODE = 'P0002';
  END IF;
  IF p_recipient_role = 'TENANT_OWNER' AND NOT EXISTS (
       SELECT 1 FROM ledger.users u
        WHERE u.tenant_id = b.target_tenant_id AND u.id::text = p_recipient_ref
          AND u.role = 'OWNER' AND u.is_active AND NOT u.is_system) THEN
    RAISE EXCEPTION 'BREAK_GLASS_RECIPIENT_INVALID: TENANT_OWNER recipient must be an active OWNER user id of the target tenant'
      USING ERRCODE = '22023';
  END IF;
  -- a SOC copy of a tenant grant is allowed as an extra recipient; it never replaces the owner / privacy officer
  INSERT INTO ledger.break_glass_notifications (break_glass_id, channel, recipient_role, recipient_ref, delivery_status,
                                                provider_message_id)
  VALUES (b.id, p_channel, p_recipient_role, p_recipient_ref, p_delivery_status, p_provider_message_id)
  RETURNING id INTO v_id;
  -- P3 (0362), owner decision 2: the platform DPO takes the notice for a tenant with no own officer; warn the tenant
  IF p_recipient_role = 'PRIVACY_OFFICER' AND b.target_tenant_id IS NOT NULL
     AND p_recipient_ref ~ '^PRIVACY_OFFICER:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
     AND EXISTS (SELECT 1 FROM ledger.privacy_officers o
                  WHERE o.id = substr(p_recipient_ref, 17)::uuid AND o.tenant_id IS NULL) THEN
    PERFORM ledger._sec_stage('TENANT', b.target_tenant_id, 'DPO_MISSING', 'WARN',
                             jsonb_build_object('break_glass_id', b.id, 'code', 'DPO_MISSING',
                                                'reason', 'PLATFORM_DPO_NOTICE_ONLY', 'source', 'BREAK_GLASS_NOTICE'),
                             NULL, NULL, NULL, b.id);
  END IF;
  RETURN jsonb_build_object('notification_id', v_id::text, 'notified_roles', to_jsonb(ledger._sec_bg_notified_roles(b.id)));
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.sec_console_compliance_controls(p_framework text)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context := ledger._sec_require_owner_console();
  v_dpo_missing boolean;
  v_controls jsonb;
BEGIN
  -- P3 (0362), owner decision 2: read-time tenant status for the DPO controls (the catalog itself stays global)
  v_dpo_missing := ledger.l6e_tenant_privacy_officer(c.tenant_id) IS NULL;
  v_controls := COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
             'control_id', x.control_id, 'legal_framework', x.legal_framework, 'legal_ref', x.legal_ref,
             'verification_status', x.verification_status, 'clause_summary_he', x.clause_summary_he,
             'control_owner', x.control_owner, 'mapped_tables', to_jsonb(x.mapped_tables),
             'torture_test_ids', to_jsonb(x.torture_test_ids),
             'tenant_status', CASE WHEN x.control_id IN ('PRIV-03A','PRIV-03B')
                                   THEN CASE WHEN v_dpo_missing THEN 'DPO_MISSING' ELSE 'OK' END END) ORDER BY x.control_id)
      FROM ledger.compliance_controls x
     WHERE p_framework IS NULL OR x.legal_framework = p_framework), '[]'::jsonb);
  RETURN jsonb_build_object('controls', v_controls,
    'warnings', CASE WHEN v_dpo_missing THEN jsonb_build_array(jsonb_build_object(
                  'code', 'DPO_MISSING', 'control_ids', jsonb_build_array('PRIV-03A','PRIV-03B'),
                  'message_he', 'לא מונה ממונה הגנת פרטיות לארגון. ממונה הפלטפורמה מקבל הודעות בלבד; סקירת אירועי אבטחה ואישור גישת חירום למידע רגיש דורשים ממונה של הארגון.'))
                ELSE '[]'::jsonb END);
END;
$function$;


-- ---------------------------------------------------------------- _l6e_tg_dpo_scope (replaces 0221)
-- P3 (0362), owner decision 2: the platform DPO serves notices only. A DPO step
-- (DSAR transition, database definition, minimization sign-off, incident review)
-- needs the tenant's own officer. ppa_database_notices still accepts the platform DPO.
CREATE OR REPLACE FUNCTION ledger._l6e_tg_dpo_scope()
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
  IF o.tenant_id IS NULL AND TG_TABLE_NAME <> 'ppa_database_notices' THEN
    RAISE EXCEPTION 'DPO_TENANT_OFFICER_REQUIRED: the platform DPO handles notices only; % needs the tenant''s own privacy officer', TG_TABLE_NAME
      USING ERRCODE = 'L5422';
  END IF;
  IF o.ended_at IS NOT NULL AND o.ended_at < current_date THEN
    RAISE EXCEPTION 'DPO_ENDED: privacy officer % ended on %', NEW.dpo_id, o.ended_at USING ERRCODE = 'L5409';
  END IF;
  RETURN NEW;
END;
$$;
