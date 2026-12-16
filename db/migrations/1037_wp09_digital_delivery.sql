-- ============================================================================
-- 1037 — WP-09: Document Digital Delivery (C-09, C-10, C-11)
--
-- Builds the statutory digital delivery gate, mail delivery outbox, and
-- gateway RPCs for customer e-sign consent & signed digital PDF dispatch:
--
--   1. Table `ledger.digital_delivery_jobs` (ENABLE + FORCE RLS, p_tenant_iso)
--      Mail delivery outbox for signed digital originals.
--
--   2. Single Statutory Gate `ledger.can_deliver_digital(p_tenant_id, p_doc_id)`
--      (research/05-schema/05-api-mcp-audit-console-spec.md:157):
--        - Document exists, belongs to tenant, and is FINALIZED (never DRAFT).
--        - Tenant esign_mode is not PRINT_ONLY.
--        - C-11 (s.18b(b)): Tenant has recorded assessing-officer notice
--          (`tenants.esign_ita_notice_sent_at IS NOT NULL`).
--        - C-12 / s.18b(a)(2),(4): Delivery notes 200/205 and invoices marked
--          `serves_as_delivery_note` without paper companion require active
--          s.3(b)(1) ITA exemption.
--        - C-11 (s.18b(c)): Customer has active un-revoked e-sign consent
--          (latest row in `ledger.customer_esign_consents` is `GRANTED`).
--        - C-09: Tenant has its own active per-taxpayer signing certificate/key
--          in `ledger.tenant_signing_profiles` (`cert_subject_vat_id = tenant.vat_id`,
--          valid now, matching signature level — no shared platform key).
--        - C-10 (s.18b(d)): Under `SECURE_ONLY` mode, blocks any document with
--          CASH (`'1'`), negotiable cheque (`'2'` without `is_non_negotiable_check`),
--          vouchers (`'5'`,`'6'`), promissory note (`'7'`), or other (`'9'`),
--          returning `reason_code = 'CASH_OR_NEGOTIABLE_CHEQUE_REQUIRES_CERTIFIED_SIGNATURE'`.
--
--   3. Gateway SECURITY DEFINER functions (owned by `il_erp_guard`, pinned
--      `search_path`, `REVOKE ALL FROM PUBLIC`, `l6_guard` preserved):
--        - `ledger.gw_esign_consent_record(p_payload jsonb)`
--        - `ledger.gw_esign_consent_list(p_filter jsonb)`
--        - `ledger.gw_doc_can_deliver_digital(p_doc_id uuid)`
--        - `ledger.gw_doc_queue_digital_delivery(p_payload jsonb)`
--        - `ledger.complete_digital_delivery_job(p_job_id, p_status, p_pdf_sha256, p_last_error)`
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- 1. Outbox Table: ledger.digital_delivery_jobs
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ledger.digital_delivery_jobs (
  id              UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id       UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  document_id     UUID        NOT NULL,
  recipient_email TEXT        NOT NULL CHECK (length(btrim(recipient_email)) >= 3 AND position('@' IN recipient_email) > 1),
  signature_mode  TEXT        NOT NULL CHECK (signature_mode IN ('DIGITAL_CERTIFIED', 'DIGITAL_SECURE')),
  pdf_sha256      TEXT        CHECK (pdf_sha256 IS NULL OR pdf_sha256 ~ '^[0-9a-f]{64}$'),
  status          TEXT        NOT NULL DEFAULT 'QUEUED'
                              CHECK (status IN ('QUEUED', 'SENT', 'FAILED', 'CANCELLED')),
  attempts        INTEGER     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  last_error      TEXT,
  created_by      UUID        NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  sent_at         TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, document_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)  REFERENCES ledger.users(tenant_id, id)     ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_digital_delivery_jobs_tenant_doc
  ON ledger.digital_delivery_jobs (tenant_id, document_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_digital_delivery_jobs_tenant_status
  ON ledger.digital_delivery_jobs (tenant_id, status, created_at ASC);

ALTER TABLE ledger.digital_delivery_jobs OWNER TO il_erp_owner;
ALTER TABLE ledger.digital_delivery_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.digital_delivery_jobs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS p_tenant_iso ON ledger.digital_delivery_jobs;
CREATE POLICY p_tenant_iso ON ledger.digital_delivery_jobs
  USING (tenant_id = ledger.current_tenant_id())
  WITH CHECK (tenant_id = ledger.current_tenant_id());

REVOKE ALL ON TABLE ledger.digital_delivery_jobs FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE ledger.digital_delivery_jobs TO il_erp_guard;
GRANT SELECT ON TABLE ledger.digital_delivery_jobs
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 2. Single Statutory Gate: ledger.can_deliver_digital(p_tenant_id, p_doc_id)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.can_deliver_digital(
  p_tenant_id uuid,
  p_doc_id    uuid
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant     uuid := ledger.current_tenant_id();
  v_doc            ledger.documents%ROWTYPE;
  v_tenant         ledger.tenants%ROWTYPE;
  v_delivery_mode  text;
  v_req_sig_level  text;
  v_prof           ledger.tenant_signing_profiles%ROWTYPE;
  v_latest_cons    ledger.customer_esign_consents%ROWTYPE;
  v_bad_pay_cnt    integer := 0;
  v_already_issued boolean := false;
BEGIN
  IF v_ctx_tenant IS NOT NULL AND v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: tenant_id does not match request context'
      USING ERRCODE = '42501';
  END IF;

  -- 1. Document exists, belongs to tenant, and is FINALIZED (never DRAFT)
  SELECT * INTO v_doc
    FROM ledger.documents d
   WHERE d.tenant_id = p_tenant_id
     AND d.id = p_doc_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object(
      'allowed',        false,
      'reason_code',    'DOCUMENT_NOT_FOUND',
      'signature_mode', NULL,
      'document_id',    p_doc_id
    );
  END IF;

  IF v_doc.status <> 'FINALIZED' THEN
    RETURN jsonb_build_object(
      'allowed',        false,
      'reason_code',    'DOCUMENT_NOT_FINALIZED',
      'signature_mode', NULL,
      'document_id',    v_doc.id,
      'doc_type',       btrim(v_doc.doc_type),
      'doc_status',     v_doc.status
    );
  END IF;

  SELECT * INTO v_tenant
    FROM ledger.tenants t
   WHERE t.id = p_tenant_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object(
      'allowed',        false,
      'reason_code',    'TENANT_NOT_FOUND',
      'signature_mode', NULL,
      'document_id',    v_doc.id
    );
  END IF;

  -- Check tenant esign_mode
  IF v_tenant.esign_mode = 'PRINT_ONLY' THEN
    RETURN jsonb_build_object(
      'allowed',           false,
      'reason_code',       'ESIGN_MODE_PRINT_ONLY',
      'signature_mode',    NULL,
      'tenant_esign_mode', v_tenant.esign_mode,
      'document_id',       v_doc.id,
      'doc_type',          btrim(v_doc.doc_type)
    );
  END IF;

  IF v_tenant.esign_mode = 'CERTIFIED' THEN
    v_delivery_mode := 'DIGITAL_CERTIFIED';
    v_req_sig_level := 'CERTIFIED_PADES';
  ELSIF v_tenant.esign_mode = 'SECURE_ONLY' THEN
    v_delivery_mode := 'DIGITAL_SECURE';
    v_req_sig_level := 'SECURE_PADES';
  ELSE
    RETURN jsonb_build_object(
      'allowed',           false,
      'reason_code',       'ESIGN_MODE_UNSUPPORTED',
      'signature_mode',    NULL,
      'tenant_esign_mode', v_tenant.esign_mode,
      'document_id',       v_doc.id
    );
  END IF;

  -- 2a. C-11 (s.18b(b)): Assessing-officer notice recorded on tenant
  IF v_tenant.esign_ita_notice_sent_at IS NULL THEN
    RETURN jsonb_build_object(
      'allowed',           false,
      'reason_code',       'ESIGN_18B_B_MISSING_NOTICE',
      'signature_mode',    v_delivery_mode,
      'tenant_esign_mode', v_tenant.esign_mode,
      'document_id',       v_doc.id,
      'doc_type',          btrim(v_doc.doc_type)
    );
  END IF;

  -- Delivery note 200/205 & serves_as_delivery_note (s.18b(a)(2),(4) / C-12)
  IF btrim(v_doc.doc_type) IN ('200', '205') THEN
    IF v_tenant.delivery_note_exemption_ref IS NULL
       OR v_tenant.delivery_note_exemption_valid_until IS NULL
       OR v_tenant.delivery_note_exemption_valid_until < v_doc.doc_date THEN
      RETURN jsonb_build_object(
        'allowed',           false,
        'reason_code',       'DELIVERY_NOTE_DIGITAL_FORBIDDEN',
        'signature_mode',    v_delivery_mode,
        'tenant_esign_mode', v_tenant.esign_mode,
        'document_id',       v_doc.id,
        'doc_type',          btrim(v_doc.doc_type)
      );
    END IF;
  END IF;

  IF v_doc.serves_as_delivery_note = true AND COALESCE(btrim(v_doc.paper_delivery_companion_ref), '') = '' THEN
    IF v_tenant.delivery_note_exemption_ref IS NULL
       OR v_tenant.delivery_note_exemption_valid_until IS NULL
       OR v_tenant.delivery_note_exemption_valid_until < v_doc.doc_date THEN
      RETURN jsonb_build_object(
        'allowed',           false,
        'reason_code',       'ESIGN_18B_A2_DELIVERY_INVOICE_FORBIDDEN',
        'signature_mode',    v_delivery_mode,
        'tenant_esign_mode', v_tenant.esign_mode,
        'document_id',       v_doc.id,
        'doc_type',          btrim(v_doc.doc_type)
      );
    END IF;
  END IF;

  -- 2b. C-11 (s.18b(c)): Active documented customer e-sign consent (not revoked)
  IF v_doc.customer_id IS NOT NULL THEN
    SELECT * INTO v_latest_cons
      FROM ledger.customer_esign_consents cec
     WHERE cec.tenant_id = p_tenant_id
       AND cec.customer_id = v_doc.customer_id
     ORDER BY cec.effective_at DESC, cec.id DESC
     LIMIT 1;

    IF NOT FOUND THEN
      RETURN jsonb_build_object(
        'allowed',           false,
        'reason_code',       'CUSTOMER_ESIGN_CONSENT_MISSING',
        'signature_mode',    v_delivery_mode,
        'tenant_esign_mode', v_tenant.esign_mode,
        'document_id',       v_doc.id,
        'doc_type',          btrim(v_doc.doc_type),
        'customer_id',       v_doc.customer_id
      );
    END IF;

    IF v_latest_cons.event_kind <> 'GRANTED' THEN
      RETURN jsonb_build_object(
        'allowed',           false,
        'reason_code',       'CUSTOMER_ESIGN_CONSENT_REVOKED',
        'signature_mode',    v_delivery_mode,
        'tenant_esign_mode', v_tenant.esign_mode,
        'document_id',       v_doc.id,
        'doc_type',          btrim(v_doc.doc_type),
        'customer_id',       v_doc.customer_id
      );
    END IF;
  END IF;

  -- 3. C-09: Active per-taxpayer signing certificate/key (no shared platform key)
  SELECT * INTO v_prof
    FROM ledger.tenant_signing_profiles tsp
   WHERE tsp.tenant_id = p_tenant_id
     AND tsp.signature_level = v_req_sig_level
     AND tsp.is_active = true
     AND tsp.cert_subject_vat_id = v_tenant.vat_id
     AND now() >= tsp.valid_from
     AND now() <= tsp.valid_to
   ORDER BY tsp.valid_to DESC, tsp.id DESC
   LIMIT 1;

  IF NOT FOUND THEN
    RETURN jsonb_build_object(
      'allowed',           false,
      'reason_code',       'TENANT_SIGNING_PROFILE_MISSING',
      'signature_mode',    v_delivery_mode,
      'tenant_esign_mode', v_tenant.esign_mode,
      'required_level',    v_req_sig_level,
      'document_id',       v_doc.id,
      'doc_type',          btrim(v_doc.doc_type)
    );
  END IF;

  -- 4. C-10 (s.18b(d)): Under SECURE_ONLY, block CASH ('1'), negotiable checks ('2' without
  --    is_non_negotiable_check=true), vouchers ('5','6'), promissory notes ('7'), other ('9').
  IF v_tenant.esign_mode = 'SECURE_ONLY' THEN
    SELECT COUNT(*)::integer INTO v_bad_pay_cnt
      FROM ledger.document_payments dp
     WHERE dp.tenant_id = p_tenant_id
       AND dp.document_id = p_doc_id
       AND NOT (
         dp.payment_method IN ('3', '4', '8') OR
         (
           dp.payment_method = '2'
           AND COALESCE(dp.is_non_negotiable_check, false) = true
           AND (
             dp.check_id IS NULL OR EXISTS (
               SELECT 1
                 FROM ledger.checks ch
                WHERE ch.tenant_id = dp.tenant_id
                  AND ch.id = dp.check_id
                  AND ch.is_non_negotiable = true
             )
           )
         )
       );

    IF v_bad_pay_cnt > 0 THEN
      RETURN jsonb_build_object(
        'allowed',               false,
        'reason_code',           'CASH_OR_NEGOTIABLE_CHEQUE_REQUIRES_CERTIFIED_SIGNATURE',
        'signature_mode',        v_delivery_mode,
        'tenant_esign_mode',     v_tenant.esign_mode,
        'document_id',           v_doc.id,
        'doc_type',              btrim(v_doc.doc_type),
        'blocked_payment_count', v_bad_pay_cnt
      );
    END IF;
  END IF;

  SELECT EXISTS (
    SELECT 1
      FROM ledger.document_signatures ds
     WHERE ds.tenant_id = p_tenant_id
       AND ds.document_id = p_doc_id
  ) INTO v_already_issued;

  RETURN jsonb_build_object(
    'allowed',                 true,
    'reason_code',             NULL,
    'signature_mode',          v_delivery_mode,
    'tenant_esign_mode',       v_tenant.esign_mode,
    'document_id',             v_doc.id,
    'doc_type',                btrim(v_doc.doc_type),
    'doc_no',                  v_doc.doc_no,
    'customer_id',             v_doc.customer_id,
    'signing_profile_id',      v_prof.id,
    'cert_serial_number',      v_prof.cert_serial_number,
    'cert_subject_vat_id',     btrim(v_prof.cert_subject_vat_id),
    'customer_consent_id',     v_latest_cons.id,
    'consented_email',         v_latest_cons.consented_email,
    'already_issued_original', v_already_issued
  );
END;
$function$;

ALTER FUNCTION ledger.can_deliver_digital(uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.can_deliver_digital(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.can_deliver_digital(uuid, uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 3. Gateway RPC: ledger.gw_esign_consent_record(p_payload jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_esign_consent_record(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                ledger.request_context;
  v_customer_id    uuid;
  v_event_kind     text;
  v_consent_method text;
  v_email          text;
  v_evidence_ref   text;
  v_effective_at   timestamptz;
  v_row            ledger.customer_esign_consents%ROWTYPE;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  IF v_customer_id IS NULL THEN
    RAISE EXCEPTION 'CUSTOMER_ID_REQUIRED: customer_id is required'
      USING ERRCODE = 'L5400';
  END IF;

  PERFORM ledger.l6_guard('docs.draft_invoice', NULL, NULL, NULL, NULL, v_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF NOT EXISTS (
    SELECT 1 FROM ledger.customers cu
     WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id
  ) THEN
    RAISE EXCEPTION 'CUSTOMER_NOT_FOUND: customer not found in tenant'
      USING ERRCODE = 'L5404';
  END IF;

  v_event_kind := UPPER(COALESCE(NULLIF(btrim(p_payload ->> 'event_kind'), ''), 'GRANTED'));
  IF v_event_kind NOT IN ('GRANTED', 'REVOKED') THEN
    RAISE EXCEPTION 'INVALID_EVENT_KIND: event_kind must be GRANTED or REVOKED'
      USING ERRCODE = 'L5400';
  END IF;

  v_consent_method := UPPER(COALESCE(
    NULLIF(btrim(p_payload ->> 'consent_method'), ''),
    CASE WHEN v_event_kind = 'REVOKED' THEN 'REVOCATION_REQUEST' ELSE 'EMAIL_OPT_IN' END
  ));
  IF v_consent_method NOT IN ('EMAIL_OPT_IN', 'PORTAL_CLICK', 'SIGNED_CONTRACT', 'WRITTEN', 'REVOCATION_REQUEST') THEN
    RAISE EXCEPTION 'INVALID_CONSENT_METHOD: unsupported consent_method %', v_consent_method
      USING ERRCODE = 'L5400';
  END IF;

  v_email := btrim(COALESCE(p_payload ->> 'consented_email', ''));
  IF length(v_email) < 3 OR position('@' IN v_email) <= 1 THEN
    RAISE EXCEPTION 'INVALID_CONSENTED_EMAIL: a valid consented_email is required'
      USING ERRCODE = 'L5400';
  END IF;

  v_evidence_ref := btrim(COALESCE(p_payload ->> 'evidence_ref', ''));
  IF length(v_evidence_ref) = 0 THEN
    RAISE EXCEPTION 'EVIDENCE_REF_REQUIRED: evidence_ref is required for C-11 consent audit trail'
      USING ERRCODE = 'L5400';
  END IF;

  v_effective_at := COALESCE(NULLIF(p_payload ->> 'effective_at', '')::timestamptz, now());

  INSERT INTO ledger.customer_esign_consents (
    tenant_id, customer_id, event_kind, consent_method,
    consented_email, evidence_ref, effective_at, recorded_by
  ) VALUES (
    c.tenant_id, v_customer_id, v_event_kind, v_consent_method,
    v_email, v_evidence_ref, v_effective_at, c.actor_user_id
  )
  RETURNING * INTO v_row;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    CASE WHEN v_event_kind = 'GRANTED' THEN 'CUSTOMER_ESIGN_CONSENT_GRANTED' ELSE 'CUSTOMER_ESIGN_CONSENT_REVOKED' END,
    'customer_esign_consents',
    v_row.id,
    c.actor_user_id,
    NULL,
    NULL,
    jsonb_build_object(
      'customer_id',     v_row.customer_id,
      'event_kind',      v_row.event_kind,
      'consent_method',  v_row.consent_method,
      'consented_email', v_row.consented_email,
      'evidence_ref',    v_row.evidence_ref,
      'effective_at',    v_row.effective_at
    )
  );

  RETURN jsonb_build_object(
    'consent_id',      v_row.id,
    'customer_id',     v_row.customer_id,
    'event_kind',      v_row.event_kind,
    'consent_method',  v_row.consent_method,
    'consented_email', v_row.consented_email,
    'evidence_ref',    v_row.evidence_ref,
    'effective_at',    v_row.effective_at,
    'recorded_by',     v_row.recorded_by
  );
END;
$function$;

ALTER FUNCTION ledger.gw_esign_consent_record(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_esign_consent_record(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_esign_consent_record(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 4. Gateway RPC: ledger.gw_esign_consent_list(p_filter jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_esign_consent_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid;
  v_limit       integer;
  v_rows        jsonb;
  v_latest      text;
BEGIN
  v_customer_id := NULLIF(COALESCE(p_filter, '{}'::jsonb) ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('docs.read', NULL, NULL, NULL, NULL, v_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR');

  v_limit := LEAST(GREATEST(COALESCE(NULLIF(COALESCE(p_filter, '{}'::jsonb) ->> 'limit', '')::integer, 100), 1), 500);

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'consent_id',      q.id,
        'customer_id',     q.customer_id,
        'event_kind',      q.event_kind,
        'consent_method',  q.consent_method,
        'consented_email', q.consented_email,
        'evidence_ref',    q.evidence_ref,
        'effective_at',    q.effective_at,
        'recorded_by',     q.recorded_by
      )
      ORDER BY q.effective_at DESC, q.id DESC
    ),
    '[]'::jsonb
  )
    INTO v_rows
    FROM (
      SELECT cec.*
        FROM ledger.customer_esign_consents cec
       WHERE cec.tenant_id = c.tenant_id
         AND (v_customer_id IS NULL OR cec.customer_id = v_customer_id)
       ORDER BY cec.effective_at DESC, cec.id DESC
       LIMIT v_limit
    ) q;

  IF v_customer_id IS NOT NULL THEN
    SELECT cec.event_kind INTO v_latest
      FROM ledger.customer_esign_consents cec
     WHERE cec.tenant_id = c.tenant_id
       AND cec.customer_id = v_customer_id
     ORDER BY cec.effective_at DESC, cec.id DESC
     LIMIT 1;
  END IF;

  RETURN jsonb_build_object(
    'customer_id',   v_customer_id,
    'latest_status', v_latest,
    'consents',      v_rows
  );
END;
$function$;

ALTER FUNCTION ledger.gw_esign_consent_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_esign_consent_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_esign_consent_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 5. Gateway RPC: ledger.gw_doc_can_deliver_digital(p_doc_id uuid)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_can_deliver_digital(p_doc_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid;
BEGIN
  IF p_doc_id IS NULL THEN
    RAISE EXCEPTION 'DOCUMENT_ID_REQUIRED: document_id is required'
      USING ERRCODE = 'L5400';
  END IF;

  c := ledger.l5_ctx();
  SELECT d.customer_id INTO v_customer_id
    FROM ledger.documents d
   WHERE d.tenant_id = c.tenant_id AND d.id = p_doc_id;

  PERFORM ledger.l6_guard('docs.read', NULL, NULL, NULL, NULL, v_customer_id);
  PERFORM ledger._l5_require_tier(c, 'TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR');

  RETURN ledger.can_deliver_digital(c.tenant_id, p_doc_id);
END;
$function$;

ALTER FUNCTION ledger.gw_doc_can_deliver_digital(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_can_deliver_digital(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_can_deliver_digital(uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 6. Gateway RPC: ledger.gw_doc_queue_digital_delivery(p_payload jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_queue_digital_delivery(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_doc_id          uuid;
  v_customer_id     uuid;
  v_gate            jsonb;
  v_reason_code     text;
  v_signature_mode  text;
  v_recipient_email text;
  v_pdf_sha256      text;
  v_job             ledger.digital_delivery_jobs%ROWTYPE;
BEGIN
  v_doc_id := NULLIF(p_payload ->> 'document_id', '')::uuid;
  IF v_doc_id IS NULL THEN
    RAISE EXCEPTION 'DOCUMENT_ID_REQUIRED: document_id is required'
      USING ERRCODE = 'L5400';
  END IF;

  c := ledger.l5_ctx();
  SELECT d.customer_id INTO v_customer_id
    FROM ledger.documents d
   WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id;

  PERFORM ledger.l6_guard('docs.delivery', NULL, NULL, NULL, NULL, v_customer_id);
  PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

  v_gate := ledger.can_deliver_digital(c.tenant_id, v_doc_id);
  IF NOT COALESCE((v_gate ->> 'allowed')::boolean, false) THEN
    v_reason_code := COALESCE(v_gate ->> 'reason_code', 'DIGITAL_DELIVERY_BLOCKED');
    IF v_reason_code = 'DOCUMENT_NOT_FOUND' THEN
      RAISE EXCEPTION 'DOCUMENT_NOT_FOUND: document not found'
        USING ERRCODE = 'L5404';
    ELSIF v_reason_code = 'DOCUMENT_NOT_FINALIZED' THEN
      RAISE EXCEPTION 'DOCUMENT_NOT_FINALIZED: only FINALIZED documents can be delivered digitally'
        USING ERRCODE = 'L5409';
    ELSE
      RAISE EXCEPTION '%: digital delivery blocked by statutory gate', v_reason_code
        USING ERRCODE = 'L5422';
    END IF;
  END IF;

  v_signature_mode := v_gate ->> 'signature_mode';
  v_recipient_email := btrim(COALESCE(
    NULLIF(btrim(p_payload ->> 'recipient_email'), ''),
    v_gate ->> 'consented_email',
    ''
  ));
  IF length(v_recipient_email) < 3 OR position('@' IN v_recipient_email) <= 1 THEN
    RAISE EXCEPTION 'RECIPIENT_EMAIL_REQUIRED: valid recipient_email is required'
      USING ERRCODE = 'L5400';
  END IF;

  v_pdf_sha256 := NULLIF(lower(btrim(COALESCE(p_payload ->> 'pdf_sha256', ''))), '');
  IF v_pdf_sha256 IS NOT NULL AND v_pdf_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'INVALID_PDF_SHA256: pdf_sha256 must be a 64-character lowercase hex digest'
      USING ERRCODE = 'L5400';
  END IF;

  INSERT INTO ledger.digital_delivery_jobs (
    tenant_id, document_id, recipient_email, signature_mode,
    pdf_sha256, status, attempts, created_by
  ) VALUES (
    c.tenant_id, v_doc_id, v_recipient_email, v_signature_mode,
    v_pdf_sha256, 'QUEUED', 0, c.actor_user_id
  )
  RETURNING * INTO v_job;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    'DIGITAL_DELIVERY_QUEUED',
    'digital_delivery_jobs',
    v_job.id,
    c.actor_user_id,
    NULL,
    NULL,
    jsonb_build_object(
      'document_id',     v_job.document_id,
      'recipient_email', v_job.recipient_email,
      'signature_mode',  v_job.signature_mode,
      'status',          v_job.status
    )
  );

  RETURN jsonb_build_object(
    'job_id',                  v_job.id,
    'document_id',             v_job.document_id,
    'doc_type',                v_gate ->> 'doc_type',
    'doc_no',                  v_gate ->> 'doc_no',
    'recipient_email',         v_job.recipient_email,
    'signature_mode',          v_job.signature_mode,
    'pdf_sha256',              v_job.pdf_sha256,
    'status',                  v_job.status,
    'attempts',                v_job.attempts,
    'created_by',              v_job.created_by,
    'created_at',              v_job.created_at,
    'sent_at',                 v_job.sent_at,
    'signing_profile_id',      v_gate ->> 'signing_profile_id',
    'cert_serial_number',      v_gate ->> 'cert_serial_number',
    'cert_subject_vat_id',     v_gate ->> 'cert_subject_vat_id',
    'customer_consent_id',     v_gate ->> 'customer_consent_id',
    'already_issued_original', COALESCE((v_gate ->> 'already_issued_original')::boolean, false)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_queue_digital_delivery(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_queue_digital_delivery(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_queue_digital_delivery(jsonb)
  TO il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 7. Internal Job Completion Helper (for digital-delivery-service.ts)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.complete_digital_delivery_job(
  p_job_id     uuid,
  p_status     text,
  p_pdf_sha256 text DEFAULT NULL,
  p_last_error text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_job ledger.digital_delivery_jobs%ROWTYPE;
  v_sha text;
BEGIN
  IF p_job_id IS NULL THEN
    RAISE EXCEPTION 'JOB_ID_REQUIRED: job_id is required'
      USING ERRCODE = 'L5400';
  END IF;

  IF p_status NOT IN ('SENT', 'FAILED', 'CANCELLED') THEN
    RAISE EXCEPTION 'INVALID_JOB_STATUS: status must be SENT, FAILED, or CANCELLED'
      USING ERRCODE = 'L5400';
  END IF;

  c := ledger.l5_ctx();
  PERFORM ledger.l6_guard('docs.delivery');
  PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

  v_sha := NULLIF(lower(btrim(COALESCE(p_pdf_sha256, ''))), '');
  IF v_sha IS NOT NULL AND v_sha !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'INVALID_PDF_SHA256: pdf_sha256 must be a 64-character lowercase hex digest'
      USING ERRCODE = 'L5400';
  END IF;

  UPDATE ledger.digital_delivery_jobs j
     SET status     = p_status,
         attempts   = j.attempts + CASE WHEN p_status IN ('SENT', 'FAILED') THEN 1 ELSE 0 END,
         pdf_sha256 = COALESCE(v_sha, j.pdf_sha256),
         last_error = CASE WHEN p_status = 'SENT' THEN NULL ELSE p_last_error END,
         sent_at    = CASE WHEN p_status = 'SENT' THEN now() ELSE j.sent_at END
   WHERE j.tenant_id = c.tenant_id
     AND j.id = p_job_id
  RETURNING * INTO v_job;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'DELIVERY_JOB_NOT_FOUND: digital delivery job not found'
      USING ERRCODE = 'L5404';
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    'DIGITAL_DELIVERY_' || p_status,
    'digital_delivery_jobs',
    v_job.id,
    c.actor_user_id,
    NULL,
    NULL,
    jsonb_build_object(
      'document_id',     v_job.document_id,
      'recipient_email', v_job.recipient_email,
      'signature_mode',  v_job.signature_mode,
      'status',          v_job.status,
      'attempts',        v_job.attempts,
      'pdf_sha256',      v_job.pdf_sha256,
      'last_error',      v_job.last_error
    )
  );

  RETURN jsonb_build_object(
    'job_id',          v_job.id,
    'document_id',     v_job.document_id,
    'recipient_email', v_job.recipient_email,
    'signature_mode',  v_job.signature_mode,
    'pdf_sha256',      v_job.pdf_sha256,
    'status',          v_job.status,
    'attempts',        v_job.attempts,
    'last_error',      v_job.last_error,
    'created_at',      v_job.created_at,
    'sent_at',         v_job.sent_at
  );
END;
$function$;

ALTER FUNCTION ledger.complete_digital_delivery_job(uuid, text, text, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.complete_digital_delivery_job(uuid, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.complete_digital_delivery_job(uuid, text, text, text)
  TO il_erp_tier2_issue, il_erp_tier3_post;
