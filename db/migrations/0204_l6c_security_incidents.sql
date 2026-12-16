-- ============================================================================
-- 0204 — Layer 6 lane C (part 5): #14 security_incidents (additive extension of 0011) + #15 security_incident_events
--        + the DECLARE_SECURITY_INCIDENT approval recipe (0175 header). 06-iam spec §1.3 #14 #15, §1.5 item 1,
--        L6-ADJ-16, Reg. 11 (2017), torture #36 #48(d).
--
--   security_incidents (0011, owned by this lane per the ownership map; ADDITIVE only)
--     + the spec #14 columns (scope, incident_no, incident_category, database_security_level, title, occurred_at,
--       detected_at, contained_at, affected_datasets, subject_categories, estimated_affected_subjects, report_due_at,
--       ppa_*, subjects_notified_at, controller_notified_at, dpo_id, remediation_summary, closing_approval_token_id,
--       expected_action_type_gen, created_by, created_by_system) and revision (the approval resolver's revision).
--     status / severity / incident_kind CHECKs: superset rebuilds (0175 pattern, every old value kept):
--       status + REPORTED_TO_PPA, CLOSED; severity + SEVERE_PPA_REPORTABLE; incident_kind + the new categories.
--     BEFORE INSERT fill keeps the 0011 DLP path (log_security_access) working unchanged: incident_no,
--       created_by_system = DETECTOR, category from incident_kind, title from summary.
--     PLATFORM scope: DEFERRED. tenant_id is NOT NULL since 0011 and rule 2 forbids relaxing it, so scope is always
--       TENANT here (ck_si_scope_tenant). Platform incidents need an integration decision.
--     dpo_id: seam (REFERENCES privacy_officers(id), lane E, at integration).
--   #15 security_incident_events  append-only history. Every row except OPENED / EVIDENCE_ADDED needs a
--     DECLARE_SECURITY_INCIDENT token consumed in this transaction, approved by an active OWNER who is not the
--     incident's subject (actor_id) — checked by a trigger, independent of the commit function.
--   Functions (no l5_/preview_/commit_/mint_ names):
--     sec_incident_open(...)                console / REST: no token (spec §1.5)
--     sec_incident_open_by_system(...)      DETECTOR / VENDOR_SOC (il_erp_security_writer, no request context)
--     sec_resolve_incident(uuid,uuid)       registry resolver
--     sec_incident_transition_preview(...)  il_erp_preview -> approval_preview_open('DECLARE_SECURITY_INCIDENT', ...)
--     sec_incident_transition_commit(...)   tier role -> require_human_approval(type, id, token, payload sha)
--     sec_console_incident_add_evidence / _list / _get
--   Registry row: DECLARE_SECURITY_INCIDENT, console_only = true, allowed_approver_roles = {OWNER}.
--
-- Lock order: security_incidents is rank 43 (00-skeleton §4, after tenant_ip_allowlists). The commit locks the
-- incident row, then (inside require_human_approval) approval_tokens (rank 50), then appends #15 and security_events
-- (append-only, never locked; chain advisory lock last).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- superset CHECK rebuilds (never drop a value)
DO $$
DECLARE
  spec record;
  v_def  text;
  v_vals text[];
  v_old  text[];
  v_new  text;
BEGIN
  FOR spec IN SELECT * FROM (VALUES
      ('security_incidents_status_check', 'status', ARRAY['REPORTED_TO_PPA','CLOSED']),
      ('security_incidents_severity_check', 'severity', ARRAY['SEVERE_PPA_REPORTABLE']),
      ('security_incidents_incident_kind_check', 'incident_kind',
        ARRAY['UNAUTHORIZED_VIEW_WITHOUT_COPY','UNAUTHORIZED_MODIFICATION','MALWARE_RANSOMWARE','MISDIRECTED_DISCLOSURE','OTHER'])
    ) AS s(conname, col, additions) LOOP
    SELECT pg_get_constraintdef(oid) INTO v_def FROM pg_constraint
     WHERE conrelid = 'ledger.security_incidents'::regclass AND conname = spec.conname;
    SELECT array_agg(m[1] ORDER BY ord) INTO v_vals
      FROM regexp_matches(v_def, '''([A-Z0-9_]+)''', 'g') WITH ORDINALITY AS x(m, ord);
    IF v_vals IS NULL OR cardinality(v_vals) < 3 THEN
      RAISE EXCEPTION '0204: could not read % (%)', spec.conname, v_def;
    END IF;
    v_old := v_vals;
    FOREACH v_new IN ARRAY spec.additions LOOP
      IF NOT v_new = ANY (v_vals) THEN v_vals := v_vals || v_new; END IF;
    END LOOP;
    IF NOT (v_old <@ v_vals) THEN
      RAISE EXCEPTION '0204: the rebuilt % would drop values', spec.conname;
    END IF;
    EXECUTE format('ALTER TABLE ledger.security_incidents DROP CONSTRAINT %I', spec.conname);
    EXECUTE format('ALTER TABLE ledger.security_incidents ADD CONSTRAINT %I CHECK (%I = ANY (%L::text[]))',
                   spec.conname, spec.col, v_vals);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------- additive columns (#14)
ALTER TABLE ledger.security_incidents
  ADD COLUMN scope                       TEXT         NOT NULL DEFAULT 'TENANT' CHECK (scope IN ('TENANT','PLATFORM')),
  ADD COLUMN incident_no                 VARCHAR(20),
  ADD COLUMN incident_category           TEXT         CHECK (incident_category IS NULL OR incident_category IN
                                           ('UNAUTHORIZED_VIEW_WITHOUT_COPY','DATA_EXFILTRATION','UNAUTHORIZED_MODIFICATION',
                                            'MALWARE_RANSOMWARE','MISDIRECTED_DISCLOSURE','OTHER')),
  ADD COLUMN database_security_level     TEXT         NOT NULL DEFAULT 'MEDIUM' CHECK (database_security_level IN ('BASIC','MEDIUM','HIGH')),
  ADD COLUMN title                       VARCHAR(100),
  ADD COLUMN occurred_at                 TIMESTAMPTZ,
  ADD COLUMN detected_at                 TIMESTAMPTZ  NOT NULL DEFAULT now(),
  ADD COLUMN contained_at                TIMESTAMPTZ,
  ADD COLUMN affected_datasets           TEXT[]       NOT NULL DEFAULT '{}',
  ADD COLUMN subject_categories          TEXT[]       NOT NULL DEFAULT '{}',
  ADD COLUMN estimated_affected_subjects INTEGER      CHECK (estimated_affected_subjects IS NULL OR estimated_affected_subjects >= 0),
  ADD COLUMN report_due_at               TIMESTAMPTZ,
  ADD COLUMN ppa_notified_at             TIMESTAMPTZ,
  ADD COLUMN ppa_reference_no            VARCHAR(60),
  ADD COLUMN ppa_ordered_subject_notice  BOOLEAN,
  ADD COLUMN subjects_notified_at        TIMESTAMPTZ,
  ADD COLUMN controller_notified_at      TIMESTAMPTZ,
  ADD COLUMN dpo_id                      UUID,         -- seam: REFERENCES privacy_officers(id) (lane E) at integration
  ADD COLUMN remediation_summary         TEXT,
  ADD COLUMN closing_approval_token_id   UUID,
  ADD COLUMN expected_action_type_gen    TEXT GENERATED ALWAYS AS ('DECLARE_SECURITY_INCIDENT') STORED,
  ADD COLUMN created_by                  UUID,
  ADD COLUMN created_by_system           TEXT         CHECK (created_by_system IS NULL OR created_by_system IN ('DETECTOR','VENDOR_SOC')),
  ADD COLUMN revision                    BIGINT       NOT NULL DEFAULT 0;

-- backfill rows written before 0204 (DLP detector rows from 0011) so the new constraints hold for every row
UPDATE ledger.security_incidents i
   SET incident_no = 'SI-' || to_char(i.opened_at AT TIME ZONE 'Asia/Jerusalem', 'YYYY') || '-' ||
                     lpad(x.n::text, 6, '0'),
       created_by_system = 'DETECTOR',
       detected_at = i.opened_at,
       title = left(i.summary, 100),
       incident_category = CASE i.incident_kind WHEN 'DLP_ANOMALY_BREACH' THEN 'DATA_EXFILTRATION'
                                                WHEN 'DATA_EXFILTRATION' THEN 'DATA_EXFILTRATION' ELSE 'OTHER' END
  FROM (SELECT y.id, row_number() OVER (PARTITION BY y.tenant_id ORDER BY y.opened_at, y.id) n
          FROM ledger.security_incidents y) x
 WHERE x.id = i.id;

ALTER TABLE ledger.security_incidents
  ADD CONSTRAINT ck_si_scope_tenant CHECK ((scope = 'TENANT') = (tenant_id IS NOT NULL)),
  ADD CONSTRAINT ck_si_incident_no CHECK (incident_no IS NOT NULL AND incident_no ~ '^SI-[0-9]{4}-[0-9]{6,}$'),
  ADD CONSTRAINT ck_si_title CHECK (title IS NOT NULL AND length(btrim(title)) >= 5),
  ADD CONSTRAINT ck_si_category CHECK (incident_category IS NOT NULL),
  ADD CONSTRAINT ck_si_creator CHECK (num_nonnulls(created_by, created_by_system) = 1),
  ADD CONSTRAINT ck_si_ppa_reported CHECK (status <> 'REPORTED_TO_PPA' OR (ppa_notified_at IS NOT NULL AND ppa_reference_no IS NOT NULL)),
  ADD CONSTRAINT ck_si_closed CHECK (status <> 'CLOSED' OR (contained_at IS NOT NULL AND dpo_id IS NOT NULL
                                     AND (severity <> 'SEVERE_PPA_REPORTABLE' OR ppa_notified_at IS NOT NULL))),
  ADD CONSTRAINT ck_si_platform_controller CHECK (scope <> 'PLATFORM' OR status IN ('OPEN','CONTAINED') OR controller_notified_at IS NOT NULL),
  ADD CONSTRAINT fk_si_created_by FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_si_closing_token FOREIGN KEY (tenant_id, closing_approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT;
CREATE UNIQUE INDEX uq_si_no ON ledger.security_incidents (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), incident_no);
CREATE UNIQUE INDEX uq_si_token ON ledger.security_incidents (tenant_id, closing_approval_token_id) WHERE closing_approval_token_id IS NOT NULL;

-- ---------------------------------------------------------------- #15 security_incident_events
SET LOCAL ROLE il_erp_owner;
CREATE TABLE ledger.security_incident_events (
  id                        UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  incident_id               UUID         NOT NULL,
  event_kind                TEXT         NOT NULL CHECK (event_kind IN ('OPENED','SEVERITY_CHANGED','STATUS_CHANGED','EVIDENCE_ADDED',
                                                                         'DPO_REVIEWED','PPA_REPORTED','SUBJECTS_NOTIFIED','CONTROLLER_NOTIFIED')),
  old_value                 TEXT,
  new_value                 TEXT,
  actor_user_id             UUID,
  platform_operator_id      UUID,        -- seam: REFERENCES platform_operators(id) (lane A) at integration
  co_approving_operator_id  UUID,        -- seam: REFERENCES platform_operators(id) (lane A) at integration
  approval_token_id         UUID,
  expected_action_type_gen  TEXT         GENERATED ALWAYS AS ('DECLARE_SECURITY_INCIDENT') STORED,
  source_security_event_id  UUID         REFERENCES ledger.security_events(event_id) ON DELETE RESTRICT,
  created_at                TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CONSTRAINT ck_sie_co_operator CHECK (co_approving_operator_id IS NULL
                                       OR (platform_operator_id IS NOT NULL AND co_approving_operator_id <> platform_operator_id)),
  CONSTRAINT fk_sie_incident FOREIGN KEY (tenant_id, incident_id) REFERENCES ledger.security_incidents(tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT fk_sie_actor FOREIGN KEY (tenant_id, actor_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT fk_sie_token FOREIGN KEY (tenant_id, approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_sie_token ON ledger.security_incident_events (tenant_id, approval_token_id) WHERE approval_token_id IS NOT NULL;
CREATE INDEX idx_sie_incident ON ledger.security_incident_events (tenant_id, incident_id, created_at);
ALTER TABLE ledger.security_incident_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.security_incident_events FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.security_incident_events FOR ALL
  USING (tenant_id = ledger.current_tenant_id()) WITH CHECK (tenant_id = ledger.current_tenant_id());
CREATE TRIGGER trg_security_incident_events_no_truncate BEFORE TRUNCATE ON ledger.security_incident_events
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.security_incident_events ENABLE ALWAYS TRIGGER trg_security_incident_events_no_truncate;
REVOKE ALL ON ledger.security_incident_events FROM PUBLIC;
GRANT SELECT, INSERT ON ledger.security_incident_events TO il_erp_guard;
GRANT SELECT ON ledger.security_incident_events TO il_erp_security_officer;
RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- helpers
CREATE FUNCTION ledger._sec_severity_rank(p text)
RETURNS integer
LANGUAGE sql
IMMUTABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT CASE p WHEN 'LOW' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'HIGH' THEN 3 WHEN 'CRITICAL' THEN 4
                WHEN 'SEVERE_PPA_REPORTABLE' THEN 5 END
$$;

-- ---------------------------------------------------------------- security_incidents triggers
-- INSERT: server time, incident number, legacy (0011 DLP) fill, Reg. 11 severity floor
CREATE FUNCTION ledger.tg_sec_incident_before_insert()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_n bigint;
BEGIN
  NEW.opened_at := now();
  NEW.revision := 0;
  NEW.scope := COALESCE(NEW.scope, 'TENANT');
  IF NEW.created_by IS NULL AND NEW.created_by_system IS NULL THEN
    NEW.created_by_system := 'DETECTOR';   -- the 0011 DLP path (log_security_access) is an automatic detector
  END IF;
  IF NEW.incident_category IS NULL THEN
    NEW.incident_category := CASE NEW.incident_kind
      WHEN 'DLP_ANOMALY_BREACH' THEN 'DATA_EXFILTRATION' WHEN 'DATA_EXFILTRATION' THEN 'DATA_EXFILTRATION'
      WHEN 'UNAUTHORIZED_VIEW_WITHOUT_COPY' THEN 'UNAUTHORIZED_VIEW_WITHOUT_COPY'
      WHEN 'UNAUTHORIZED_MODIFICATION' THEN 'UNAUTHORIZED_MODIFICATION' WHEN 'MALWARE_RANSOMWARE' THEN 'MALWARE_RANSOMWARE'
      WHEN 'MISDIRECTED_DISCLOSURE' THEN 'MISDIRECTED_DISCLOSURE' ELSE 'OTHER' END;
  END IF;
  NEW.title := COALESCE(NEW.title, left(NEW.summary, 100));
  NEW.detected_at := LEAST(COALESCE(NEW.detected_at, now()), now());
  IF NEW.occurred_at IS NOT NULL AND NEW.occurred_at > NEW.detected_at THEN
    RAISE EXCEPTION 'INCIDENT_TIMELINE: occurred_at is after detected_at' USING ERRCODE = 'L5422';
  END IF;
  -- Reg. 11: an unauthorized view (even without a copy) of a MEDIUM / HIGH database is a severe, reportable event
  IF NEW.incident_category = 'UNAUTHORIZED_VIEW_WITHOUT_COPY' AND NEW.database_security_level IN ('MEDIUM','HIGH') THEN
    NEW.severity := 'SEVERE_PPA_REPORTABLE';
  END IF;
  IF NEW.severity = 'SEVERE_PPA_REPORTABLE' THEN
    NEW.report_due_at := COALESCE(NEW.report_due_at, NEW.detected_at);   -- "immediately" (Reg. 11): due on detection
  END IF;
  IF NEW.incident_no IS NULL THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('ledger.security_incidents.incident_no:' || NEW.tenant_id::text, 7262016200004));
    SELECT COALESCE(max(substring(i.incident_no FROM '([0-9]+)$')::bigint), 0) + 1 INTO v_n
      FROM ledger.security_incidents i
     WHERE i.tenant_id = NEW.tenant_id
       AND i.incident_no LIKE 'SI-' || to_char(now() AT TIME ZONE 'Asia/Jerusalem', 'YYYY') || '-%';
    NEW.incident_no := 'SI-' || to_char(now() AT TIME ZONE 'Asia/Jerusalem', 'YYYY') || '-' || lpad(v_n::text, 6, '0');
  END IF;
  RETURN NEW;
END;
$$;

-- UPDATE: only inside sec_incident_transition_commit (it sets ledger.sec_incident_tx to the incident id for its own
-- transaction); identity columns never change; CLOSED / RESOLVED are terminal; revision bumps on every update
CREATE FUNCTION ledger.tg_sec_incident_before_update()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' OR current_setting('ledger.sec_incident_tx', true) IS DISTINCT FROM OLD.id::text THEN
    RAISE EXCEPTION 'INCIDENT_GUARDED_WRITE: security incidents change only through an approved transition' USING ERRCODE = '42501';
  END IF;
  IF OLD.status IN ('CLOSED','RESOLVED') THEN
    RAISE EXCEPTION 'INCIDENT_TERMINAL: incident % is %', OLD.incident_no, OLD.status USING ERRCODE = '42501';
  END IF;
  IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.incident_no IS DISTINCT FROM OLD.incident_no
     OR NEW.created_by IS DISTINCT FROM OLD.created_by OR NEW.created_by_system IS DISTINCT FROM OLD.created_by_system
     OR NEW.opened_at <> OLD.opened_at OR NEW.detected_at <> OLD.detected_at OR NEW.scope <> OLD.scope
     OR NEW.actor_id IS DISTINCT FROM OLD.actor_id OR NEW.audit_log_id IS DISTINCT FROM OLD.audit_log_id THEN
    RAISE EXCEPTION 'INCIDENT_IMMUTABLE: identity / origin columns of an incident never change' USING ERRCODE = '42501';
  END IF;
  NEW.revision := OLD.revision + 1;
  RETURN NEW;
END;
$$;

CREATE FUNCTION ledger.tg_sec_incident_no_delete()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  -- every runtime role is refused (il_erp_guard included, although 0011 granted it DELETE). A superuser is outside
  -- this guard: it can disable any trigger anyway, and the 0011-era tamper tests delete inside a rolled-back block.
  IF NOT COALESCE((SELECT r.rolsuper FROM pg_roles r WHERE r.rolname = current_user), false) THEN
    RAISE EXCEPTION 'INCIDENT_APPEND_ONLY: security incidents are never deleted' USING ERRCODE = '42501';
  END IF;
  RETURN OLD;
END;
$$;

CREATE TRIGGER trg_si_before_insert BEFORE INSERT ON ledger.security_incidents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_incident_before_insert();
CREATE TRIGGER trg_si_before_update BEFORE UPDATE ON ledger.security_incidents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_incident_before_update();
CREATE TRIGGER trg_si_no_delete BEFORE DELETE ON ledger.security_incidents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_incident_no_delete();
ALTER TABLE ledger.security_incidents ENABLE ALWAYS TRIGGER trg_si_before_insert;
ALTER TABLE ledger.security_incidents ENABLE ALWAYS TRIGGER trg_si_before_update;
ALTER TABLE ledger.security_incidents ENABLE ALWAYS TRIGGER trg_si_no_delete;

-- ---------------------------------------------------------------- #15 triggers: append-only, server time, token rule
CREATE FUNCTION ledger.tg_sec_incident_event_validate()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  t   ledger.approval_tokens;
  i   ledger.security_incidents;
  ok  boolean;
BEGIN
  NEW.created_at := now();
  IF NEW.event_kind IN ('OPENED','EVIDENCE_ADDED') THEN
    RETURN NEW;
  END IF;
  -- every other change: a DECLARE_SECURITY_INCIDENT token for THIS incident, consumed in THIS transaction,
  -- approved by an active OWNER who is not the incident's subject (spec #15 trigger: "OWNER not under investigation")
  IF NEW.approval_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: % on an incident needs a DECLARE_SECURITY_INCIDENT token', NEW.event_kind
      USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = NEW.tenant_id AND x.id = NEW.approval_token_id;
  SELECT * INTO i FROM ledger.security_incidents x WHERE x.tenant_id = NEW.tenant_id AND x.id = NEW.incident_id;
  IF t.id IS NULL OR t.action_type <> 'DECLARE_SECURITY_INCIDENT' OR t.target_id IS DISTINCT FROM NEW.incident_id
     OR t.consumed_in_xid IS DISTINCT FROM pg_current_xact_id() THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: the token must approve this incident and be consumed in this transaction'
      USING ERRCODE = 'L5403';
  END IF;
  SELECT (u.role = 'OWNER' AND u.is_active AND NOT u.is_system) INTO ok
    FROM ledger.users u WHERE u.tenant_id = t.tenant_id AND u.id = t.approved_by;
  IF NOT COALESCE(ok, false) THEN
    RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: incident changes are approved by an active OWNER' USING ERRCODE = 'L5403';
  END IF;
  IF t.approved_by = i.actor_id THEN
    RAISE EXCEPTION 'APPROVAL_APPROVER_UNDER_INVESTIGATION: the approver is the subject of incident %', i.incident_no
      USING ERRCODE = 'L5403';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_sie_append_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.security_incident_events
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_append_only();
CREATE TRIGGER trg_sie_validate BEFORE INSERT ON ledger.security_incident_events
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_sec_incident_event_validate();
ALTER TABLE ledger.security_incident_events ENABLE ALWAYS TRIGGER trg_sie_append_only;
ALTER TABLE ledger.security_incident_events ENABLE ALWAYS TRIGGER trg_sie_validate;

-- ---------------------------------------------------------------- resolver (0175 recipe, exact shape)
CREATE FUNCTION ledger.sec_resolve_incident(p_tenant_id uuid, p_target_id uuid, OUT target_revision bigint, OUT created_by uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, ledger AS $$
BEGIN
  SELECT x.revision, x.created_by INTO target_revision, created_by
    FROM ledger.security_incidents x WHERE x.tenant_id = p_tenant_id AND x.id = p_target_id;
  IF NOT FOUND THEN   -- missing OR another tenant's row: the same answer (404 at the gateway)
    RAISE EXCEPTION 'NOT_FOUND: security incident %', p_target_id USING ERRCODE = 'P0002';
  END IF;
END $$;
ALTER FUNCTION ledger.sec_resolve_incident(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.sec_resolve_incident(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.sec_resolve_incident(uuid,uuid) TO il_erp_guard;

INSERT INTO ledger.approval_action_registry (action_type, resolver, console_only, allowed_approver_roles, registered_in_migration)
VALUES ('DECLARE_SECURITY_INCIDENT', 'ledger.sec_resolve_incident(uuid,uuid)', true, '{OWNER}', '0204_l6c_security_incidents.sql');

-- ---------------------------------------------------------------- transition model
-- One transition = one #15 event = one token. Input (JSON object), normalised to a canonical form:
--   {"kind":"STATUS","to":"INVESTIGATING"|"CONTAINED"|"REPORTED_TO_PPA"|"CLOSED",
--    "contained_at": ts (required for CONTAINED), "remediation_summary": text (required for CLOSED)}
--   {"kind":"SEVERITY","to":"LOW"|"MEDIUM"|"HIGH"|"CRITICAL"|"SEVERE_PPA_REPORTABLE"}
--   {"kind":"PPA_REPORTED","ppa_reference_no":text,"ppa_notified_at":ts,"ppa_ordered_subject_notice":bool}
--   {"kind":"SUBJECTS_NOTIFIED","at":ts}   {"kind":"CONTROLLER_NOTIFIED","at":ts}   {"kind":"DPO_REVIEWED","dpo_id":uuid}
-- Timestamps come from the caller (not now()) so the approved payload and the committed change are byte-identical.
CREATE FUNCTION ledger._sec_incident_transition(i ledger.security_incidents, p jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  k     text := p ->> 'kind';
  v_to  text := p ->> 'to';
  v_ts  timestamptz;
  out   jsonb;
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
    IF (p ->> 'dpo_id') IS NULL OR (p ->> 'dpo_id') !~ '^[0-9a-fA-F-]{36}$' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: DPO_REVIEWED needs dpo_id (privacy officer id)' USING ERRCODE = 'L5422';
    END IF;
    -- seam: lane E's privacy_officers row is checked by FK at integration
    out := jsonb_build_object('kind', k, 'dpo_id', lower(p ->> 'dpo_id'));
  ELSE
    RAISE EXCEPTION 'VALIDATION_FAILED: unknown transition kind %', k USING ERRCODE = 'L5422';
  END IF;
  RETURN out;
END;
$$;

CREATE FUNCTION ledger._sec_incident_payload(i ledger.security_incidents, p_transition jsonb)
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT jsonb_build_object(
    'kind', 'SECURITY_INCIDENT_TRANSITION', 'action_type', 'DECLARE_SECURITY_INCIDENT',
    'incident_id', i.id::text, 'incident_no', i.incident_no, 'revision', i.revision,
    'current', jsonb_build_object('status', i.status, 'severity', i.severity, 'category', i.incident_category,
                                  'database_security_level', i.database_security_level, 'title', i.title,
                                  'contained_at', i.contained_at, 'dpo_id', i.dpo_id, 'ppa_notified_at', i.ppa_notified_at),
    'transition', ledger._sec_incident_transition(i, p_transition))
$$;

-- ---------------------------------------------------------------- open (no token)
CREATE FUNCTION ledger._sec_incident_insert(
  p_tenant_id uuid, p_created_by uuid, p_created_by_system text, p_category text, p_severity text, p_db_level text,
  p_title text, p_occurred_at timestamptz, p_detected_at timestamptz, p_affected_datasets text[], p_subject_categories text[],
  p_estimated_affected_subjects integer, p_subject_user_id uuid, p_source_security_event_id uuid)
RETURNS ledger.security_incidents
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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
  RETURN i;
END;
$$;

CREATE FUNCTION ledger._sec_incident_json(i ledger.security_incidents)
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT jsonb_build_object(
    'incident_id', i.id::text, 'incident_no', i.incident_no, 'scope', i.scope, 'category', i.incident_category,
    'incident_kind', i.incident_kind, 'severity', i.severity, 'status', i.status,
    'database_security_level', i.database_security_level, 'title', i.title, 'occurred_at', i.occurred_at,
    'detected_at', i.detected_at, 'contained_at', i.contained_at, 'affected_datasets', to_jsonb(i.affected_datasets),
    'subject_categories', to_jsonb(i.subject_categories), 'estimated_affected_subjects', i.estimated_affected_subjects,
    'report_due_at', i.report_due_at, 'ppa_notified_at', i.ppa_notified_at, 'ppa_reference_no', i.ppa_reference_no,
    'subjects_notified_at', i.subjects_notified_at, 'controller_notified_at', i.controller_notified_at,
    'dpo_id', i.dpo_id::text, 'created_by', i.created_by::text, 'created_by_system', i.created_by_system,
    'subject_user_id', i.actor_id::text, 'revision', i.revision, 'opened_at', i.opened_at)
$$;

CREATE FUNCTION ledger.sec_incident_open(
  p_category text, p_severity text, p_database_security_level text, p_title text, p_occurred_at timestamptz,
  p_detected_at timestamptz, p_affected_datasets text[], p_subject_categories text[], p_estimated_affected_subjects integer,
  p_subject_user_id uuid, p_source_security_event_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger.l5_ctx();
  i ledger.security_incidents;
BEGIN
  IF c.credential_kind = 'BREAK_GLASS' OR c.actor_user_id IS NULL THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: incidents are opened by a tenant user or a detector' USING ERRCODE = '42501';
  END IF;
  i := ledger._sec_incident_insert(c.tenant_id, c.actor_user_id, NULL, p_category, p_severity, p_database_security_level,
                                   p_title, p_occurred_at, p_detected_at, p_affected_datasets, p_subject_categories,
                                   p_estimated_affected_subjects, p_subject_user_id, p_source_security_event_id);
  RETURN ledger._sec_incident_json(i);
END;
$$;

CREATE FUNCTION ledger.sec_incident_open_by_system(
  p_tenant_id uuid, p_system text, p_category text, p_severity text, p_database_security_level text, p_title text,
  p_detected_at timestamptz, p_affected_datasets text[], p_subject_user_id uuid, p_source_security_event_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  i ledger.security_incidents;
BEGIN
  IF p_system IS NULL OR p_system NOT IN ('DETECTOR','VENDOR_SOC') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: system opener is DETECTOR or VENDOR_SOC' USING ERRCODE = 'L5422';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.tenants t WHERE t.id = p_tenant_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: tenant %', p_tenant_id USING ERRCODE = 'P0002';
  END IF;
  i := ledger._sec_incident_insert(p_tenant_id, NULL, p_system, p_category, p_severity, p_database_security_level, p_title,
                                   NULL, p_detected_at, p_affected_datasets, NULL, NULL, p_subject_user_id,
                                   p_source_security_event_id);
  RETURN ledger._sec_incident_json(i);
END;
$$;

-- ---------------------------------------------------------------- preview / commit (registry recipe)
CREATE FUNCTION ledger.sec_incident_transition_preview(p_incident_id uuid, p_transition jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger.l5_ctx();
  i ledger.security_incidents;
BEGIN
  SELECT * INTO i FROM ledger.security_incidents x WHERE x.tenant_id = c.tenant_id AND x.id = p_incident_id;
  IF i.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: security incident %', p_incident_id USING ERRCODE = 'P0002';
  END IF;
  RETURN ledger.approval_preview_open('DECLARE_SECURITY_INCIDENT', i.id, ledger._sec_incident_payload(i, p_transition));
END;
$$;

CREATE FUNCTION ledger.sec_incident_transition_commit(p_incident_id uuid, p_transition jsonb, p_approval_token_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c      ledger.request_context := ledger.l5_ctx();
  i      ledger.security_incidents;
  v_pl   jsonb;
  v_tr   jsonb;
  v_kind text;
  v_ek   text;
  v_old  text;
  v_new  text;
  v_appr uuid;
BEGIN
  SELECT * INTO i FROM ledger.security_incidents x WHERE x.tenant_id = c.tenant_id AND x.id = p_incident_id FOR UPDATE;
  IF i.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: security incident %', p_incident_id USING ERRCODE = 'P0002';
  END IF;
  v_pl := ledger._sec_incident_payload(i, p_transition);
  PERFORM ledger.require_human_approval('DECLARE_SECURITY_INCIDENT', i.id, p_approval_token_id, ledger.jcs_sha256(v_pl), i.revision);
  SELECT t.approved_by INTO v_appr FROM ledger.approval_tokens t WHERE t.tenant_id = c.tenant_id AND t.id = p_approval_token_id;
  IF v_appr = i.actor_id THEN
    RAISE EXCEPTION 'APPROVAL_APPROVER_UNDER_INVESTIGATION: the approver is the subject of incident %', i.incident_no
      USING ERRCODE = 'L5403';
  END IF;

  v_tr := v_pl -> 'transition';
  v_kind := v_tr ->> 'kind';
  PERFORM set_config('ledger.sec_incident_tx', i.id::text, true);
  IF v_kind = 'STATUS' THEN
    v_ek := 'STATUS_CHANGED'; v_old := i.status; v_new := v_tr ->> 'to';
    UPDATE ledger.security_incidents x
       SET status = v_new,
           contained_at = CASE WHEN v_new = 'CONTAINED' THEN (v_tr ->> 'contained_at')::timestamptz ELSE x.contained_at END,
           remediation_summary = CASE WHEN v_new = 'CLOSED' THEN v_tr ->> 'remediation_summary' ELSE x.remediation_summary END,
           closing_approval_token_id = CASE WHEN v_new = 'CLOSED' THEN p_approval_token_id ELSE x.closing_approval_token_id END
     WHERE x.tenant_id = i.tenant_id AND x.id = i.id;
  ELSIF v_kind = 'SEVERITY' THEN
    v_ek := 'SEVERITY_CHANGED'; v_old := i.severity; v_new := v_tr ->> 'to';
    UPDATE ledger.security_incidents x
       SET severity = v_new,
           report_due_at = CASE WHEN v_new = 'SEVERE_PPA_REPORTABLE' THEN COALESCE(x.report_due_at, now()) ELSE x.report_due_at END
     WHERE x.tenant_id = i.tenant_id AND x.id = i.id;
  ELSIF v_kind = 'PPA_REPORTED' THEN
    v_ek := 'PPA_REPORTED'; v_old := i.ppa_reference_no; v_new := v_tr ->> 'ppa_reference_no';
    UPDATE ledger.security_incidents x
       SET ppa_reference_no = v_new, ppa_notified_at = (v_tr ->> 'ppa_notified_at')::timestamptz,
           ppa_ordered_subject_notice = (v_tr ->> 'ppa_ordered_subject_notice')::boolean
     WHERE x.tenant_id = i.tenant_id AND x.id = i.id;
  ELSIF v_kind = 'SUBJECTS_NOTIFIED' THEN
    v_ek := 'SUBJECTS_NOTIFIED'; v_old := i.subjects_notified_at::text; v_new := v_tr ->> 'at';
    UPDATE ledger.security_incidents x SET subjects_notified_at = (v_tr ->> 'at')::timestamptz
     WHERE x.tenant_id = i.tenant_id AND x.id = i.id;
  ELSIF v_kind = 'CONTROLLER_NOTIFIED' THEN
    v_ek := 'CONTROLLER_NOTIFIED'; v_old := i.controller_notified_at::text; v_new := v_tr ->> 'at';
    UPDATE ledger.security_incidents x SET controller_notified_at = (v_tr ->> 'at')::timestamptz
     WHERE x.tenant_id = i.tenant_id AND x.id = i.id;
  ELSE   -- DPO_REVIEWED
    v_ek := 'DPO_REVIEWED'; v_old := i.dpo_id::text; v_new := v_tr ->> 'dpo_id';
    UPDATE ledger.security_incidents x SET dpo_id = (v_tr ->> 'dpo_id')::uuid
     WHERE x.tenant_id = i.tenant_id AND x.id = i.id;
  END IF;
  PERFORM set_config('ledger.sec_incident_tx', '', true);

  INSERT INTO ledger.security_incident_events (tenant_id, incident_id, event_kind, old_value, new_value, actor_user_id,
                                               approval_token_id)
  VALUES (i.tenant_id, i.id, v_ek, v_old, v_new, c.actor_user_id, p_approval_token_id);
  PERFORM ledger._sec_stage('TENANT', i.tenant_id, 'INCIDENT_TRANSITION', 'HIGH',
                           jsonb_build_object('incident_id', i.id, 'incident_no', i.incident_no, 'event_kind', v_ek,
                                              'from', v_old, 'to', v_new),
                           c.client_ip, c.actor_user_id);
  SELECT * INTO i FROM ledger.security_incidents x WHERE x.tenant_id = c.tenant_id AND x.id = p_incident_id;
  RETURN ledger._sec_incident_json(i) || jsonb_build_object('approval_token_id', p_approval_token_id::text, 'event_kind', v_ek);
END;
$$;

-- ---------------------------------------------------------------- console reads + evidence (OWNER)
CREATE FUNCTION ledger.sec_console_incident_list(p_status text)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._sec_require_owner_console();
BEGIN
  RETURN jsonb_build_object('incidents', COALESCE((
    SELECT jsonb_agg(ledger._sec_incident_json(i) ORDER BY i.opened_at DESC)
      FROM ledger.security_incidents i
     WHERE i.tenant_id = c.tenant_id AND (p_status IS NULL OR i.status = p_status)), '[]'::jsonb));
END;
$$;

CREATE FUNCTION ledger.sec_console_incident_get(p_incident_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._sec_require_owner_console();
  i ledger.security_incidents;
BEGIN
  SELECT * INTO i FROM ledger.security_incidents x WHERE x.tenant_id = c.tenant_id AND x.id = p_incident_id;
  IF i.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: security incident %', p_incident_id USING ERRCODE = 'P0002';
  END IF;
  RETURN ledger._sec_incident_json(i) || jsonb_build_object('events', COALESCE((
    SELECT jsonb_agg(jsonb_build_object('event_kind', e.event_kind, 'old_value', e.old_value, 'new_value', e.new_value,
                                        'actor_user_id', e.actor_user_id::text, 'approval_token_id', e.approval_token_id::text,
                                        'source_security_event_id', e.source_security_event_id::text, 'created_at', e.created_at)
                     ORDER BY e.created_at, e.id)
      FROM ledger.security_incident_events e WHERE e.tenant_id = i.tenant_id AND e.incident_id = i.id), '[]'::jsonb));
END;
$$;

CREATE FUNCTION ledger.sec_console_incident_add_evidence(p_incident_id uuid, p_source_security_event_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._sec_require_owner_console();
  i ledger.security_incidents;
  v uuid;
BEGIN
  SELECT * INTO i FROM ledger.security_incidents x WHERE x.tenant_id = c.tenant_id AND x.id = p_incident_id;
  IF i.id IS NULL OR NOT EXISTS (SELECT 1 FROM ledger.security_events e
                                  WHERE e.event_id = p_source_security_event_id AND e.tenant_id = c.tenant_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: incident % or security event %', p_incident_id, p_source_security_event_id USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO ledger.security_incident_events (tenant_id, incident_id, event_kind, actor_user_id, source_security_event_id)
  VALUES (i.tenant_id, i.id, 'EVIDENCE_ADDED', c.actor_user_id, p_source_security_event_id)
  RETURNING id INTO v;
  RETURN jsonb_build_object('incident_id', i.id::text, 'event_id', v::text, 'event_kind', 'EVIDENCE_ADDED');
END;
$$;

-- ---------------------------------------------------------------- ownership + ACLs
DO $$
DECLARE
  f text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._sec_severity_rank(text)', 'ledger.tg_sec_incident_before_insert()', 'ledger.tg_sec_incident_before_update()',
    'ledger.tg_sec_incident_no_delete()', 'ledger.tg_sec_incident_event_validate()',
    'ledger._sec_incident_transition(ledger.security_incidents,jsonb)', 'ledger._sec_incident_payload(ledger.security_incidents,jsonb)',
    'ledger._sec_incident_insert(uuid,uuid,text,text,text,text,text,timestamptz,timestamptz,text[],text[],integer,uuid,uuid)',
    'ledger._sec_incident_json(ledger.security_incidents)',
    'ledger.sec_incident_open(text,text,text,text,timestamptz,timestamptz,text[],text[],integer,uuid,uuid)',
    'ledger.sec_incident_open_by_system(uuid,text,text,text,text,text,timestamptz,text[],uuid,uuid)',
    'ledger.sec_incident_transition_preview(uuid,jsonb)', 'ledger.sec_incident_transition_commit(uuid,jsonb,uuid)',
    'ledger.sec_console_incident_list(text)', 'ledger.sec_console_incident_get(uuid)',
    'ledger.sec_console_incident_add_evidence(uuid,uuid)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION
  ledger.sec_incident_open(text,text,text,text,timestamptz,timestamptz,text[],text[],integer,uuid,uuid),
  ledger.sec_console_incident_list(text), ledger.sec_console_incident_get(uuid),
  ledger.sec_console_incident_add_evidence(uuid,uuid)
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.sec_incident_transition_preview(uuid,jsonb) TO il_erp_preview;
GRANT EXECUTE ON FUNCTION ledger.sec_incident_transition_commit(uuid,jsonb,uuid) TO il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.sec_incident_open_by_system(uuid,text,text,text,text,text,timestamptz,text[],uuid,uuid)
  TO il_erp_security_writer;
