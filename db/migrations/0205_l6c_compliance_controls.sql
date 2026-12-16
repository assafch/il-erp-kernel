-- ============================================================================
-- 0205 — Layer 6 lane C (part 6): #4 compliance_controls (global catalog) + console reads for the catalog and
--        for security_events. 06-iam spec §1.3 #4, §3 (PRIV-01..PRIV-12), L6-ADJ-20.
--
--   compliance_controls  global, read-only after this migration (no tenant_id: one catalog for every tenant).
--     Seed = the spec §3 matrix rows PRIV-01..PRIV-12 only. No ISO / PCI / SI 5568 rows: the spec names those
--     frameworks in the CHECK but gives no rows, and this lane invents no controls.
--     A spec row with two statuses, two owners or two legal frameworks becomes two rows (suffix A / B), because
--     each column holds exactly one value. Nothing is collapsed and nothing is dropped.
--     torture_test_ids = the "(#NN)" list the spec prints in that row.
--   Writes: none at runtime. No role has INSERT / UPDATE / DELETE; the guard trigger also refuses every write from a
--     non-superuser role, so a later grant cannot open it by mistake. TRUNCATE is blocked.
--   sec_console_compliance_controls()     OWNER console read (seam: lane B security.read)
--   sec_console_security_events(...)      OWNER console read of the tenant's own security_events (keyset by event_seq)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

SET LOCAL ROLE il_erp_owner;
CREATE TABLE ledger.compliance_controls (
  control_id           VARCHAR(40)  PRIMARY KEY CHECK (control_id ~ '^[A-Z]{2,8}-[0-9]{2}[A-Z]?$'),
  legal_framework      TEXT         NOT NULL CHECK (legal_framework IN ('PRIVACY_LAW_AMENDMENT_13','DATA_SECURITY_REGS_2017',
                                      'ITA_BOOKKEEPING_1973','ISO_9001','ISO_27001','PCI_DSS_SAQ_A','SI_5568_ACCESSIBILITY')),
  legal_ref            VARCHAR(80)  NOT NULL CHECK (length(btrim(legal_ref)) >= 3),
  verification_status  TEXT         NOT NULL CHECK (verification_status IN ('STATUTORY_VERIFIED','ORG_LEGAL_SIGNOFF_PENDING')),
  clause_summary_he    TEXT         NOT NULL CHECK (length(btrim(clause_summary_he)) >= 10),
  control_owner        TEXT         NOT NULL CHECK (control_owner IN ('KERNEL_DB','PLATFORM_OPS','TENANT_OWNER','EXTERNAL_DPO','SHARED')),
  mapped_tables        TEXT[]       NOT NULL,
  torture_test_ids     INTEGER[]    NOT NULL CHECK (1 <= ALL (torture_test_ids) AND 51 >= ALL (torture_test_ids)),
  -- v1.4: an organisational sign-off is owned by the tenant / external DPO, never by the kernel
  CONSTRAINT ck_cc_signoff_owner CHECK (verification_status <> 'ORG_LEGAL_SIGNOFF_PENDING'
                                        OR control_owner IN ('TENANT_OWNER','EXTERNAL_DPO','PLATFORM_OPS'))
);
ALTER TABLE ledger.compliance_controls ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.compliance_controls FORCE ROW LEVEL SECURITY;
CREATE POLICY p_catalog_read ON ledger.compliance_controls FOR SELECT USING (true);
CREATE TRIGGER trg_compliance_controls_no_truncate BEFORE TRUNCATE ON ledger.compliance_controls
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.compliance_controls ENABLE ALWAYS TRIGGER trg_compliance_controls_no_truncate;
REVOKE ALL ON ledger.compliance_controls FROM PUBLIC;
GRANT SELECT ON ledger.compliance_controls TO il_erp_guard, il_erp_security_officer, il_erp_cpa_auditor;
RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.tg_sec_compliance_controls_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NOT (SELECT r.rolsuper FROM pg_roles r WHERE r.rolname = current_user) THEN
    RAISE EXCEPTION 'COMPLIANCE_CATALOG_READ_ONLY: compliance_controls changes only through a migration' USING ERRCODE = '42501';
  END IF;
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
ALTER FUNCTION ledger.tg_sec_compliance_controls_guard() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_sec_compliance_controls_guard() FROM PUBLIC;
CREATE TRIGGER trg_cc_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.compliance_controls
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_compliance_controls_guard();
ALTER TABLE ledger.compliance_controls ENABLE ALWAYS TRIGGER trg_cc_guard;

INSERT INTO ledger.compliance_controls
  (control_id, legal_framework, legal_ref, verification_status, clause_summary_he, control_owner, mapped_tables, torture_test_ids)
VALUES
  ('PRIV-01', 'DATA_SECURITY_REGS_2017', 'תקנה 2', 'STATUTORY_VERIFIED',
   'מסמך הגדרות מאגר, סיווג רמת אבטחה (BASIC/MEDIUM/HIGH) וסקירת צמצום מידע שנתית (תקנה 2(ג)).',
   'KERNEL_DB', '{tenants,privacy_database_definitions,privacy_minimization_reviews}', '{49}'),
  ('PRIV-02A', 'DATA_SECURITY_REGS_2017', 'תקנה 4', 'ORG_LEGAL_SIGNOFF_PENDING',
   'נוהל אבטחת מידע כתוב — תוכן הנוהל הארגוני של הלקוח.',
   'TENANT_OWNER', '{compliance_controls}', '{}'),
  ('PRIV-02B', 'DATA_SECURITY_REGS_2017', 'תקנה 4 + תקנה 5', 'STATUTORY_VERIFIED',
   'אבטחה פיזית וסביבתית של מערכות המאגר: ענן il-central-1/me-west1, בידוד VPC/IMDS.',
   'PLATFORM_OPS', '{}', '{25,30}'),
  ('PRIV-03A', 'PRIVACY_LAW_AMENDMENT_13', 'סעיף 17ב1 לחוק', 'STATUTORY_VERIFIED',
   'ממונה הגנת פרטיות (DPO): מנגנון ליבה, אי-תלות ומעורבות חובה באירועים ו-DSAR.',
   'KERNEL_DB', '{privacy_officers,tenants,security_incidents,privacy_dsar_requests}', '{36}'),
  ('PRIV-03B', 'PRIVACY_LAW_AMENDMENT_13', 'סעיף 17ב1 לחוק', 'ORG_LEGAL_SIGNOFF_PENDING',
   'כתב מינוי ממונה הגנת פרטיות של הלקוח.',
   'EXTERNAL_DPO', '{privacy_officers}', '{}'),
  ('PRIV-04', 'DATA_SECURITY_REGS_2017', 'תקנה 5 + תקנה 7 + תקנה 8', 'STATUTORY_VERIFIED',
   'הרשאות מינימום, זיהוי ואימות רב-שלבי (MFA), נעילת Brute-Force, Kill-Switch ובקרת הרשאות תקופתית.',
   'KERNEL_DB', '{oidc_issuers,global_identities,permission_catalog,tenant_roles,iam_change_sets,user_scope_limits,user_mfa_factors,identity_auth_locks,user_offboardings,access_review_attestations}',
   '{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,41}'),
  ('PRIV-05A', 'DATA_SECURITY_REGS_2017', 'תקנה 9 + תקנה 13', 'STATUTORY_VERIFIED',
   'אבטחת תקשורת, הצפנת KMS (AAD v1), רשימות IP, צינור CDR ו-Zero Public Attachment URLs (TTL <= 120s) — בליבה.',
   'KERNEL_DB', '{tenant_kms_keys,tenant_ip_allowlists,attachment_scan_jobs}', '{25,26,27,28,29,30,31,32,51}'),
  ('PRIV-05B', 'DATA_SECURITY_REGS_2017', 'תקנה 9 + תקנה 13', 'STATUTORY_VERIFIED',
   'TLS 1.3 ו-S3 Block Public Access — בתשתית הפלטפורמה.',
   'PLATFORM_OPS', '{}', '{25,26,27,28,29,30,31,32,51}'),
  ('PRIV-06', 'DATA_SECURITY_REGS_2017', 'תקנה 10 + תקנה 17', 'STATUTORY_VERIFIED',
   'תיעוד אוטומטי ל-24 חודשים לפחות (6 שדות חובה, שרשרת Hash, ארכוב WORM, Watchdog), DLP ובידוד payroll_batch_lines.',
   'KERNEL_DB', '{security_audit_log,security_events,siem_export_watermarks,pii_access_logs,pii_access_log_subjects,dlp_alert_policies}',
   '{1,5,6,33,34,46,47}'),
  ('PRIV-07A', 'DATA_SECURITY_REGS_2017', 'תקנה 11', 'STATUTORY_VERIFIED',
   'ניהול אירועי אבטחה חמורים (כולל UNAUTHORIZED_VIEW_WITHOUT_COPY) ותיעוד Append-Only — בליבה.',
   'KERNEL_DB', '{security_incidents,security_incident_events}', '{36,48}'),
  ('PRIV-07B', 'DATA_SECURITY_REGS_2017', 'תקנה 11', 'STATUTORY_VERIFIED',
   'דיווח מיידי לרשות להגנת הפרטיות ולבעל המאגר: report_due_at, ppa_notified_at, controller_notified_at.',
   'SHARED', '{security_incidents,security_incident_events}', '{36,48}'),
  ('PRIV-08A', 'DATA_SECURITY_REGS_2017', 'תקנה 15', 'STATUTORY_VERIFIED',
   'מרשם מעבדי משנה ובקרת Break-Glass דו-מפעילית עם הודעת Out-of-Band.',
   'KERNEL_DB', '{dpa_subprocessors,platform_operators,break_glass_access_logs,break_glass_revocations,break_glass_notifications,security_incidents}',
   '{35,49}'),
  ('PRIV-08B', 'DATA_SECURITY_REGS_2017', 'תקנה 15', 'ORG_LEGAL_SIGNOFF_PENDING',
   'חתימת הסכם DPA מסחרי מול מעבדי המשנה.',
   'PLATFORM_OPS', '{dpa_subprocessors}', '{}'),
  ('PRIV-09A', 'DATA_SECURITY_REGS_2017', 'תקנה 16', 'STATUTORY_VERIFIED',
   'מנוע מעקב ואכיפת מחזור: ביקורת 24 חודשים (MEDIUM), סקר סיכונים ומבדק חדירה 18 חודשים (HIGH), התרעות 60/30/7 ימים.',
   'KERNEL_DB', '{security_audit_cycles}', '{49}'),
  ('PRIV-09B', 'DATA_SECURITY_REGS_2017', 'תקנה 16', 'STATUTORY_VERIFIED',
   'ביצוע הביקורת, סקר הסיכונים ומבדק החדירה בפועל.',
   'PLATFORM_OPS', '{security_audit_cycles}', '{49}'),
  ('PRIV-10A', 'DATA_SECURITY_REGS_2017', 'תקנה 17', 'STATUTORY_VERIFIED',
   'גיבוי ושחזור מאומתים דו-עננית בישראל (il-central-1 + me-west1) ושמירת לוגי אבטחה 24 חודשים לפחות.',
   'PLATFORM_OPS', '{backup_verification_runs,quarterly_backup_verifications,tenant_kms_keys}', '{6,26}'),
  ('PRIV-10B', 'ITA_BOOKKEEPING_1973', 'סעיף 25(ו)(2) להוראות 1973', 'STATUTORY_VERIFIED',
   'גיבוי ספרים ממוחשבים ושחזורם לפי הוראות ניהול פנקסים.',
   'PLATFORM_OPS', '{backup_verification_runs,quarterly_backup_verifications}', '{6,26}'),
  ('PRIV-11', 'PRIVACY_LAW_AMENDMENT_13', 'סעיף 8א + סעיף 11 לחוק', 'STATUTORY_VERIFIED',
   'הודעת מאגר רגיש מעל 100,000 תוך 30 יום, רישום דיוור ישיר מעל 10,000, והודעת גילוי נאות בזמן איסוף.',
   'KERNEL_DB', '{ppa_database_notices,privacy_collection_notices}', '{48,49}'),
  ('PRIV-12A', 'PRIVACY_LAW_AMENDMENT_13', 'סעיפים 13–14 לחוק', 'STATUTORY_VERIFIED',
   'זכות עיון, תיקון ומחיקה או הגבלת עיבוד (Core DSAR).',
   'KERNEL_DB', '{privacy_dsar_requests}', '{37,50}'),
  ('PRIV-12B', 'ITA_BOOKKEEPING_1973', 'סעיף 25 להוראות 1973', 'STATUTORY_VERIFIED',
   'שימור קשיח של ספרים GREATEST(FY_end+7y, filing+6y) מול בקשת מחיקה.',
   'KERNEL_DB', '{privacy_dsar_requests}', '{37,50}');

-- ---------------------------------------------------------------- console reads
CREATE FUNCTION ledger.sec_console_compliance_controls(p_framework text)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._sec_require_owner_console();
BEGIN
  RETURN jsonb_build_object('controls', COALESCE((
    SELECT jsonb_agg(jsonb_build_object(
             'control_id', x.control_id, 'legal_framework', x.legal_framework, 'legal_ref', x.legal_ref,
             'verification_status', x.verification_status, 'clause_summary_he', x.clause_summary_he,
             'control_owner', x.control_owner, 'mapped_tables', to_jsonb(x.mapped_tables),
             'torture_test_ids', to_jsonb(x.torture_test_ids)) ORDER BY x.control_id)
      FROM ledger.compliance_controls x
     WHERE p_framework IS NULL OR x.legal_framework = p_framework), '[]'::jsonb));
END;
$$;

-- keyset page of the tenant's own security events, newest first; ip_hash and the hash chain stay internal
CREATE FUNCTION ledger.sec_console_security_events(p_before_seq bigint, p_limit integer, p_event_type text)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._sec_require_owner_console();
  v_limit integer := LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
  v_rows jsonb;
BEGIN
  SELECT COALESCE(jsonb_agg(r ORDER BY (r ->> 'event_seq')::bigint DESC), '[]'::jsonb) INTO v_rows
    FROM (SELECT jsonb_build_object('event_seq', e.event_seq, 'event_id', e.event_id::text, 'event_type', e.event_type,
                                    'severity', e.severity, 'occurrence_count', e.occurrence_count,
                                    'actor_user_id', e.actor_user_id::text, 'break_glass_id', e.break_glass_id::text,
                                    'country_code', e.country_code, 'details', e.details_jsonb, 'created_at', e.created_at) r
            FROM ledger.security_events e
           WHERE e.tenant_id = c.tenant_id
             AND (p_before_seq IS NULL OR e.event_seq < p_before_seq)
             AND (p_event_type IS NULL OR e.event_type = p_event_type)
           ORDER BY e.event_seq DESC
           LIMIT v_limit) s;
  RETURN jsonb_build_object('events', v_rows,
    'next_before_seq', CASE WHEN jsonb_array_length(v_rows) = v_limit THEN (v_rows -> (v_limit - 1) ->> 'event_seq')::bigint END);
END;
$$;

DO $$
DECLARE
  f text;
BEGIN
  FOREACH f IN ARRAY ARRAY['ledger.sec_console_compliance_controls(text)',
                           'ledger.sec_console_security_events(bigint,integer,text)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post', f);
  END LOOP;
END
$$;
