-- 0302  Layer 6 phase 2, lane S1: permission guards on Ring 2 documents: originals, signatures, delivery, orders, AP disputes, retention.
--
-- Each body is pg_get_functiondef() of a fresh full migrate of main (0001-0299) with ONE added line, the first statement:
--   READ / WRITE:   PERFORM ledger.l6_guard(code, scope...)
--   IRREVERSIBLE:   PERFORM ledger.l6_guard_irreversible(action, code, scope...)   (also refused in a break-glass session)
-- (LANGUAGE sql bodies get the same call as a leading SELECT.) CREATE OR REPLACE keeps the owner, the grants, SECURITY
-- DEFINER / INVOKER, the volatility and the search_path. Classification: tests/layer6-s1/SWEEP.md.

CREATE OR REPLACE FUNCTION ledger.authorize_paper_destruction(p_tenant_id uuid, p_scanned_archive_id uuid, p_annual_return_filing_id uuid, p_form_856_export_id uuid, p_no_tax_offense_4y boolean, p_no_pending_books_disqual boolean, p_actor_user_id uuid, p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant       UUID := ledger.current_tenant_id();
  v_tenant_env       TEXT;
  v_session_actor    UUID;
  v_actor_role       TEXT;
  v_actor_active     BOOLEAN;
  v_expected_payload BYTEA;
  v_scan             ledger.scanned_document_archives%ROWTYPE;
  v_doc_status       TEXT;
  v_doc_date         DATE;
  v_s131             ledger.annual_tax_return_filings%ROWTYPE;
  v_e856             ledger.statutory_exports%ROWTYPE;
  v_tok              RECORD;
  v_auth_id          UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard_irreversible('AUTHORIZE_PAPER_DESTRUCTION', 'docs.paper_destruction');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id;

  IF NOT COALESCE(p_no_tax_offense_4y, false) OR NOT COALESCE(p_no_pending_books_disqual, false) THEN
    RAISE EXCEPTION 'ANNEX_F_PRECONDITION_FAILED: Paper destruction requires 4-year clean tax-offense & no pending books-disqualification attestations'
      USING ERRCODE = '42501';
  END IF;

  SELECT role, is_active INTO v_actor_role, v_actor_active
    FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id;
  IF NOT FOUND OR NOT v_actor_active OR v_actor_role NOT IN ('OWNER', 'BOOKKEEPER') THEN
    RAISE EXCEPTION 'ANNEX_F_DESTRUCTION_ACTOR_UNAUTHORIZED: Paper destruction approver must be an active OWNER or BOOKKEEPER'
      USING ERRCODE = '42501';
  END IF;

  IF v_tenant_env = 'LIVE' THEN
    v_session_actor := ledger.current_verified_session_actor(p_tenant_id);
    IF v_session_actor IS NULL OR v_session_actor <> p_actor_user_id THEN
      RAISE EXCEPTION 'ANNEX_F_DESTRUCTION_SESSION_ACTOR_MISMATCH: LIVE paper destruction requires guard-verified session actor matching p_actor_user_id (%)' , p_actor_user_id
        USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT * INTO v_scan
    FROM ledger.scanned_document_archives
   WHERE tenant_id = p_tenant_id AND id = p_scanned_archive_id
   FOR UPDATE;
  IF NOT FOUND OR v_scan.status <> 'VERIFIED_DUAL_SIGNED' THEN
    RAISE EXCEPTION 'ANNEX_F_SCAN_NOT_DUAL_SIGNED: Scanned archive must be VERIFIED_DUAL_SIGNED before paper destruction'
      USING ERRCODE = '23514';
  END IF;

  SELECT status, doc_date INTO v_doc_status, v_doc_date FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = v_scan.linked_document_id;
  IF v_doc_status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'ANNEX_F_DOC_NOT_BOOKED: Linked document must be FINALIZED before paper destruction' USING ERRCODE = '23514';
  END IF;
  IF EXTRACT(YEAR FROM v_doc_date)::smallint <> v_scan.tax_year THEN
    RAISE EXCEPTION 'ANNEX_F_TAX_YEAR_MISMATCH: Archive tax_year (%) disagrees with document year (%)',
      v_scan.tax_year, EXTRACT(YEAR FROM v_doc_date)::smallint USING ERRCODE = '23514';
  END IF;

  -- REAL Section 131 Annual Return Filing (1301/1214) for the EXACT SAME tax_year!
  SELECT * INTO v_s131 FROM ledger.annual_tax_return_filings
   WHERE tenant_id = p_tenant_id AND id = p_annual_return_filing_id;
  IF NOT FOUND OR v_s131.filing_status <> 'FILED' OR v_s131.tax_year <> v_scan.tax_year THEN
    RAISE EXCEPTION 'ANNEX_F_MISSING_FILED_S131_SAME_YEAR: Tax year % requires a FILED s.131 annual tax return (1301/1214) for the same tax year (got year=%)',
      v_scan.tax_year, COALESCE(v_s131.tax_year::text, 'NONE') USING ERRCODE = '23514';
  END IF;

  -- Form 856 transmitted/accepted covering the FULL EXACT SAME tax_year (Jan 1 .. Dec 31)!
  SELECT * INTO v_e856 FROM ledger.statutory_exports
   WHERE tenant_id = p_tenant_id AND id = p_form_856_export_id;
  IF NOT FOUND OR v_e856.export_type <> 'FORM_856'
     OR v_e856.transmission_status NOT IN ('TRANSMITTED','ACCEPTED')
     OR v_e856.period_from <> make_date(v_scan.tax_year, 1, 1)
     OR v_e856.period_to   <> make_date(v_scan.tax_year, 12, 31) THEN
    RAISE EXCEPTION 'ANNEX_F_MISSING_FILED_856_SAME_YEAR: Tax year % requires transmitted/accepted Form 856 covering the FULL tax year (%..%) (got %..%)',
      v_scan.tax_year,
      make_date(v_scan.tax_year, 1, 1),
      make_date(v_scan.tax_year, 12, 31),
      COALESCE(v_e856.period_from::text, 'NONE'),
      COALESCE(v_e856.period_to::text, 'NONE')
      USING ERRCODE = '23514';
  END IF;

  v_expected_payload := digest(
    convert_to(
      lower(p_scanned_archive_id::text) || '|' ||
      lower(p_annual_return_filing_id::text) || '|' ||
      lower(p_form_856_export_id::text) || '|' ||
      p_no_tax_offense_4y::text || '|' ||
      p_no_pending_books_disqual::text,
      'UTF8'
    ),
    'sha256'
  );

  SELECT action_type, target_id, payload_sha256, approved_by, consumed_at, expires_at INTO v_tok
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;
  IF NOT FOUND OR v_tok.action_type <> 'AUTHORIZE_PAPER_DESTRUCTION'
     OR v_tok.target_id IS NULL OR v_tok.target_id <> p_scanned_archive_id
     OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'Invalid AUTHORIZE_PAPER_DESTRUCTION approval token (must be target-bound to scanned archive %)', p_scanned_archive_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.approved_by <> p_actor_user_id THEN
    RAISE EXCEPTION 'ANNEX_F_DESTRUCTION_ACTOR_MISMATCH: approval_token.approved_by (%) does not match p_actor_user_id (%)',
      v_tok.approved_by, p_actor_user_id
      USING ERRCODE = '42501';
  END IF;
  IF v_tok.payload_sha256 IS NULL OR v_tok.payload_sha256 <> v_expected_payload THEN
    RAISE EXCEPTION 'ANNEX_F_DESTRUCTION_TOKEN_PAYLOAD_MISMATCH: approval_token.payload_sha256 must commit to (archive_id|s131_id|e856_id|no_tax_offense_4y|no_pending_books_disqual)'
      USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.approval_tokens SET consumed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;

  INSERT INTO ledger.paper_destruction_authorizations (
    id, tenant_id, scanned_archive_id, tax_year, annual_return_filing_id, form_856_export_id,
    no_tax_offense_4y_attested, no_pending_books_disqual_attested, approval_token_id, approved_by
  ) VALUES (
    v_auth_id, p_tenant_id, p_scanned_archive_id, v_scan.tax_year, p_annual_return_filing_id, p_form_856_export_id,
    true, true, p_approval_token_id, v_tok.approved_by
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'PAPER_DESTRUCTION_AUTHORIZED', 'paper_destruction_authorizations', v_auth_id,
    v_tok.approved_by, NULL, NULL,
    jsonb_build_object('scanned_archive_id', p_scanned_archive_id, 'tax_year', v_scan.tax_year, 'annual_return_id', p_annual_return_filing_id, 'form_856_export_id', p_form_856_export_id)
  );

  RETURN v_auth_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.claim_document_original(p_tenant_id uuid, p_doc_id uuid, p_delivery_mode text, p_signing_profile_id uuid, p_customer_consent_id uuid, p_delivered_to_email text, p_actor_user_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_sig_id     UUID := ledger.gen_uuid_v7();
  v_doc        RECORD;
  v_sig_level  TEXT := NULL;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLAIM_DOCUMENT_ORIGINAL', 'docs.issue_original');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT id, customer_id INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Document not found' USING ERRCODE = 'P0002'; END IF;

  IF p_delivery_mode = 'DIGITAL_CERTIFIED' THEN v_sig_level := 'CERTIFIED_PADES';
  ELSIF p_delivery_mode = 'DIGITAL_SECURE' THEN v_sig_level := 'SECURE_PADES';
  END IF;

  INSERT INTO ledger.document_signatures (
    id, tenant_id, document_id, customer_id, signing_status,
    signing_profile_id, signature_level_snapshot, delivery_mode,
    customer_consent_id, delivered_to_email, original_issued_by
  ) VALUES (
    v_sig_id, p_tenant_id, p_doc_id, v_doc.customer_id,
    CASE WHEN p_delivery_mode = 'PAPER_ORIGINAL_ONLY' THEN 'PAPER_ISSUED' ELSE 'CLAIMING' END,
    p_signing_profile_id, v_sig_level, p_delivery_mode,
    p_customer_consent_id, p_delivered_to_email, p_actor_user_id
  );

  RETURN v_sig_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.claim_or_read_document_original(p_tenant_id uuid, p_document_id uuid, p_actor_id uuid, p_delivery_mode text DEFAULT 'PAPER_ORIGINAL_ONLY'::text, p_signing_profile_id uuid DEFAULT NULL::uuid, p_customer_consent_id uuid DEFAULT NULL::uuid, p_pdf_sha256 bytea DEFAULT NULL::bytea, p_pdf_storage_uri text DEFAULT NULL::text)
 RETURNS TABLE(claimed_original boolean, signature_id uuid, original_issued_at timestamp with time zone, label_he text, claim_mac_hex text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_doc        ledger.documents%ROWTYPE;
  v_existing   ledger.document_signatures%ROWTYPE;
  v_sig_id     UUID := ledger.gen_uuid_v7();
  v_now        TIMESTAMPTZ := now();
  v_sig_level  TEXT;
  v_claim_key  BYTEA;
  v_claim_mac  TEXT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLAIM_DOCUMENT_ORIGINAL', 'docs.issue_original');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_doc
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id AND id = p_document_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_document_id USING ERRCODE = 'P0002';
  END IF;
  IF v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'CLAIM_ORIGINAL_REQUIRES_FINALIZED: Document % has status %', p_document_id, v_doc.status
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_existing
    FROM ledger.document_signatures
   WHERE tenant_id = p_tenant_id AND document_id = p_document_id;

  IF FOUND THEN
    RETURN QUERY SELECT false, v_existing.id, v_existing.original_issued_at, 'העתק'::text, NULL::text;
    RETURN;
  END IF;

  IF p_delivery_mode IN ('DIGITAL_CERTIFIED','DIGITAL_SECURE') THEN
    IF p_pdf_sha256 IS NULL OR octet_length(p_pdf_sha256) <> 32 OR length(btrim(COALESCE(p_pdf_storage_uri, ''))) < 5 THEN
      RAISE EXCEPTION 'ESIGN_DIGITAL_ARTIFACT_REQUIRED: Digital delivery mode % requires 32-byte p_pdf_sha256 and non-empty p_pdf_storage_uri',
        p_delivery_mode
        USING ERRCODE = '23514';
    END IF;
  END IF;

  v_sig_level := CASE
    WHEN p_delivery_mode = 'DIGITAL_CERTIFIED' THEN 'CERTIFIED_PADES'
    WHEN p_delivery_mode = 'DIGITAL_SECURE'    THEN 'SECURE_PADES'
    ELSE NULL
  END;

  INSERT INTO ledger.document_signatures (
    id, tenant_id, document_id, customer_id, signing_status,
    signing_profile_id, signature_level_snapshot, delivery_mode,
    pdf_original_sha256, pdf_storage_uri, customer_consent_id,
    original_issued_at, original_issued_by
  ) VALUES (
    v_sig_id, p_tenant_id, p_document_id, v_doc.customer_id,
    CASE WHEN p_delivery_mode = 'PAPER_ORIGINAL_ONLY' THEN 'PAPER_ISSUED' ELSE 'SIGNED' END,
    p_signing_profile_id, v_sig_level, p_delivery_mode,
    p_pdf_sha256, p_pdf_storage_uri, p_customer_consent_id,
    v_now, p_actor_id
  );

  v_claim_key := ledger._get_or_create_guard_key(p_tenant_id, 'ORIGINAL_CLAIM_CAPABILITY');
  v_claim_mac := encode(
    hmac(
      convert_to(
        p_tenant_id::text || '|' || p_document_id::text || '|' || v_sig_id::text || '|' ||
        to_char(v_now AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|מקור',
        'UTF8'
      ),
      v_claim_key,
      'sha256'
    ),
    'hex'
  );

  RETURN QUERY SELECT true, v_sig_id, v_now, 'מקור'::text, v_claim_mac;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.close_order_line_balance(p_tenant_id uuid, p_document_line_id uuid, p_closed_qty_scaled4 bigint, p_reason character varying, p_actor_user_id uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(closure_id uuid, remaining_qty_scaled4 bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant     UUID := ledger.current_tenant_id();
  v_line           ledger.document_lines%ROWTYPE;
  v_doc            ledger.documents%ROWTYPE;
  v_used_qty       BIGINT;
  v_already_closed BIGINT;
  v_available      BIGINT;
  v_tok            RECORD;
  v_closure_id     UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLOSE_ORDER_LINE_BALANCE', 'docs.close_order_balance');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_closed_qty_scaled4 IS NULL OR p_closed_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'closed_qty_scaled4 must be positive' USING ERRCODE = '23514';
  END IF;

  -- Pre-read line to acquire canonical locks: 1.tenants -> 2.users -> 26.documents -> 27.document_lines -> 50.approval_tokens
  SELECT * INTO v_line
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND id = p_document_line_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document line % not found', p_document_line_id USING ERRCODE = 'P0002';
  END IF;

  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id AND lifecycle_status = 'ACTIVE' FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'TENANT_NOT_ACTIVE' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_doc
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id AND id = v_line.document_id
   FOR UPDATE;

  IF v_doc.doc_type NOT IN ('100', '500') OR v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'CLOSE_ORDER_BALANCE_INVALID: Only FINALIZED orders (100/500) support balance closure (got % / %)',
      v_doc.doc_type, v_doc.status
      USING ERRCODE = '23514';
  END IF;

  -- Lock document_line (Rank 27) to serialize concurrent fulfillment / closure races!
  SELECT * INTO v_line
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND id = p_document_line_id
   FOR UPDATE;

  IF v_line.quantity_scaled4 <= 0 THEN
    RAISE EXCEPTION 'Cannot close balance on non-positive order line' USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(SUM(ABS(dll.linked_qty_scaled4)), 0)::BIGINT
    INTO v_used_qty
    FROM ledger.document_line_links dll
    JOIN ledger.documents td ON td.tenant_id = dll.tenant_id AND td.id = dll.target_doc_id
   WHERE dll.tenant_id = p_tenant_id
     AND dll.source_line_id = p_document_line_id
     AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RETURN_AGAINST')
     AND td.status IN ('FINALIZED', 'PENDING_SHAAM');

  SELECT COALESCE(SUM(closed_qty_scaled4), 0)::BIGINT
    INTO v_already_closed
    FROM ledger.document_line_balance_closures
   WHERE tenant_id = p_tenant_id
     AND document_line_id = p_document_line_id;

  v_available := v_line.quantity_scaled4 - v_used_qty - v_already_closed;
  IF p_closed_qty_scaled4 > v_available THEN
    RAISE EXCEPTION 'OVER_CLOSE_ORDER_BALANCE: Requested close % exceeds remaining unfulfilled qty % (ordered=%, fulfilled=%, already_closed=%)',
      p_closed_qty_scaled4, v_available, v_line.quantity_scaled4, v_used_qty, v_already_closed
      USING ERRCODE = '23514';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'CLOSE_ORDER_BALANCE' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid CLOSE_ORDER_BALANCE approval token' USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  INSERT INTO ledger.document_line_balance_closures (
    id, tenant_id, document_id, document_line_id, closed_qty_scaled4, reason, approval_token_id, closed_by
  ) VALUES (
    v_closure_id, p_tenant_id, v_doc.id, p_document_line_id, p_closed_qty_scaled4, p_reason, p_approval_token_id, p_actor_user_id
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'ORDER_LINE_BALANCE_CLOSED', 'document_line_balance_closures', v_closure_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object(
      'doc_type', v_doc.doc_type,
      'doc_no', v_doc.doc_no,
      'document_line_id', p_document_line_id,
      'closed_qty_scaled4', p_closed_qty_scaled4,
      'remaining_qty_scaled4', v_available - p_closed_qty_scaled4,
      'reason', p_reason
    )
  );

  RETURN QUERY SELECT v_closure_id, (v_available - p_closed_qty_scaled4)::BIGINT;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.complete_document_signature(p_tenant_id uuid, p_signature_id uuid, p_new_status text, p_pdf_sha256 bytea, p_pdf_uri text, p_tsa_token bytea, p_actor_user_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
BEGIN
  PERFORM ledger.l6_guard_irreversible('COMPLETE_DOCUMENT_SIGNATURE', 'docs.sign');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_new_status NOT IN ('SIGNED', 'CLAIM_FAILED') THEN
    RAISE EXCEPTION 'Invalid signature completion status %', p_new_status USING ERRCODE = '22023';
  END IF;

  UPDATE ledger.document_signatures
     SET signing_status      = p_new_status,
         pdf_original_sha256 = p_pdf_sha256,
         pdf_storage_uri     = p_pdf_uri,
         tsa_timestamp_token = p_tsa_token
   WHERE tenant_id = p_tenant_id AND id = p_signature_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'DOCUMENT_SIGNATURE_' || p_new_status, 'document_signatures', p_signature_id,
    p_actor_user_id, NULL, NULL, jsonb_build_object('pdf_uri', p_pdf_uri)
  );
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.confirm_document_delivery_signature(p_tenant_id uuid, p_doc_id uuid, p_signer_name character varying, p_ack_ref character varying, p_actor_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_doc        ledger.documents%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.delivery');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF COALESCE(btrim(p_signer_name), '') = '' AND COALESCE(btrim(p_ack_ref), '') = '' THEN
    RAISE EXCEPTION 'RECIPIENT_SIGNER_REQUIRED: Must provide recipient_signer_name or electronic ack ref'
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id FOR UPDATE;
  IF NOT FOUND OR v_doc.status <> 'FINALIZED' OR v_doc.doc_type NOT IN ('200','205','400','405') THEN
    RAISE EXCEPTION 'DELIVERY_SIGN_INVALID_DOC: Expected FINALIZED 200/205/400/405 (got % / %)',
      COALESCE(v_doc.doc_type, 'NULL'), COALESCE(v_doc.status, 'NULL')
      USING ERRCODE = '23514';
  END IF;
  IF v_doc.recipient_signed_at IS NOT NULL THEN
    RAISE EXCEPTION 'DELIVERY_SIGNATURE_ALREADY_CAPTURED: Recipient signature is write-once'
      USING ERRCODE = '42501';
  END IF;

  UPDATE ledger.documents
     SET recipient_signer_name = COALESCE(NULLIF(btrim(p_signer_name), ''), recipient_signer_name),
         recipient_ack_ref     = COALESCE(NULLIF(btrim(p_ack_ref), ''), recipient_ack_ref),
         recipient_signed_at   = now()
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'DOC_RECIPIENT_SIGNED', 'documents', p_doc_id, p_actor_id, NULL, NULL,
    jsonb_build_object('signer_name', p_signer_name, 'ack_ref', p_ack_ref)
  );
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.open_ap_dispute(p_tenant_id uuid, p_dispute_no character varying, p_supplier_document_id uuid, p_supplier_document_line_id uuid, p_dispute_kind text, p_disputed_amount_agorot bigint, p_summary text, p_actor_user_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_doc           ledger.documents%ROWTYPE;
  v_open_disputed BIGINT;
  v_id            UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard('docs.ap_dispute');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id AND lifecycle_status = 'ACTIVE' FOR KEY SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'TENANT_NOT_ACTIVE' USING ERRCODE = '42501'; END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501'; END IF;

  SELECT * INTO v_doc
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id AND id = p_supplier_document_id
   FOR UPDATE;

  IF NOT FOUND OR v_doc.doc_type <> '700' OR v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'AP_DISPUTE_INVALID_DOC: Only FINALIZED supplier 700 invoices may be disputed'
      USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(SUM(disputed_amount_agorot), 0)::BIGINT
    INTO v_open_disputed
    FROM ledger.ap_disputes
   WHERE tenant_id = p_tenant_id
     AND supplier_document_id = p_supplier_document_id
     AND status IN ('OPEN', 'UNDER_REVIEW');

  IF (v_open_disputed + p_disputed_amount_agorot) > ABS(v_doc.total_inc_vat_agorot) THEN
    RAISE EXCEPTION 'AP_DISPUTE_EXCEEDS_INVOICE: Active disputes % + new % exceeds invoice total %',
      v_open_disputed, p_disputed_amount_agorot, ABS(v_doc.total_inc_vat_agorot)
      USING ERRCODE = '23514';
  END IF;

  INSERT INTO ledger.ap_disputes (
    id, tenant_id, dispute_no, supplier_id, supplier_document_id, supplier_document_line_id,
    dispute_kind, disputed_amount_agorot, status, summary, opened_by
  ) VALUES (
    v_id, p_tenant_id, p_dispute_no, v_doc.supplier_id, p_supplier_document_id, p_supplier_document_line_id,
    p_dispute_kind, p_disputed_amount_agorot, 'OPEN', p_summary, p_actor_user_id
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'AP_DISPUTE_OPENED', 'ap_disputes', v_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object(
      'dispute_no', p_dispute_no,
      'supplier_document_id', p_supplier_document_id,
      'disputed_amount_agorot', p_disputed_amount_agorot
    )
  );

  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.record_delivery_paper_print(p_tenant_id uuid, p_doc_id uuid, p_actor_user_id uuid)
 RETURNS timestamp with time zone
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_ts         TIMESTAMPTZ := now();
BEGIN
  PERFORM ledger.l6_guard('docs.delivery');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  UPDATE ledger.documents
     SET delivery_paper_printed_at = v_ts
   WHERE tenant_id = p_tenant_id AND id = p_doc_id AND status = 'FINALIZED' AND delivery_paper_printed_at IS NULL;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not FINALIZED or delivery_paper_printed_at already stamped', p_doc_id
      USING ERRCODE = '23514';
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'DELIVERY_PAPER_PRINTED', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('printed_at', v_ts)
  );

  RETURN v_ts;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.resolve_ap_dispute(p_tenant_id uuid, p_dispute_id uuid, p_new_status text, p_resolution_credit_doc_id uuid, p_actor_user_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_disp       ledger.ap_disputes%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.ap_dispute_resolve');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id AND lifecycle_status = 'ACTIVE' FOR KEY SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'TENANT_NOT_ACTIVE' USING ERRCODE = '42501'; END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501'; END IF;

  SELECT * INTO v_disp
    FROM ledger.ap_disputes
   WHERE tenant_id = p_tenant_id AND id = p_dispute_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'AP dispute % not found', p_dispute_id USING ERRCODE = 'P0002';
  END IF;
  IF v_disp.status NOT IN ('OPEN', 'UNDER_REVIEW') THEN
    RAISE EXCEPTION 'AP dispute % is already terminal (%)', p_dispute_id, v_disp.status USING ERRCODE = '23514';
  END IF;

  IF p_new_status = 'RESOLVED_CREDITED' THEN
    PERFORM 1
      FROM ledger.documents
     WHERE tenant_id = p_tenant_id
       AND id = p_resolution_credit_doc_id
       AND doc_type = '710'
       AND supplier_id = v_disp.supplier_id
       AND status = 'FINALIZED';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'RESOLVED_CREDITED requires a FINALIZED 710 supplier credit for the same supplier'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  UPDATE ledger.ap_disputes
     SET status                   = p_new_status,
         resolution_credit_doc_id = CASE WHEN p_new_status = 'RESOLVED_CREDITED' THEN p_resolution_credit_doc_id ELSE NULL END,
         resolved_by              = p_actor_user_id,
         resolved_at              = now()
   WHERE tenant_id = p_tenant_id AND id = p_dispute_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'AP_DISPUTE_RESOLVED', 'ap_disputes', p_dispute_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object(
      'dispute_no', v_disp.dispute_no,
      'new_status', p_new_status,
      'resolution_credit_doc_id', p_resolution_credit_doc_id
    )
  );
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.set_record_legal_hold(p_tenant_id uuid, p_table_name text, p_record_id uuid, p_legal_hold boolean, p_actor_id uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_tok        RECORD;
BEGIN
  PERFORM ledger.l6_guard('docs.legal_hold');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_table_name NOT IN ('ap_inbox_files', 'statutory_exports') THEN
    RAISE EXCEPTION 'RETENTION_UNSUPPORTED_TABLE: %', p_table_name USING ERRCODE = '22023';
  END IF;

  IF p_legal_hold = false THEN
    IF p_approval_token_id IS NULL THEN
      RAISE EXCEPTION 'RETENTION_LEGAL_HOLD_TOKEN_REQUIRED: Lifting legal_hold requires a target-bound LIFT_LEGAL_HOLD approval token'
        USING ERRCODE = '42501';
    END IF;
    SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'LIFT_LEGAL_HOLD'
       OR v_tok.target_id IS NULL OR v_tok.target_id <> p_record_id
       OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'INVALID_LIFT_LEGAL_HOLD_TOKEN: Approval token % is invalid, wrong target, expired, or consumed', p_approval_token_id
        USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  IF p_table_name = 'ap_inbox_files' THEN
    UPDATE ledger.ap_inbox_files SET legal_hold = p_legal_hold
     WHERE tenant_id = p_tenant_id AND id = p_record_id;
  ELSE
    UPDATE ledger.statutory_exports SET legal_hold = p_legal_hold
     WHERE tenant_id = p_tenant_id AND id = p_record_id;
  END IF;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Record % not found in %', p_record_id, p_table_name USING ERRCODE = 'P0002';
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    CASE WHEN p_legal_hold THEN 'LEGAL_HOLD_SET' ELSE 'LEGAL_HOLD_LIFTED' END,
    p_table_name,
    p_record_id,
    p_actor_id,
    NULL,
    NULL,
    jsonb_build_object('legal_hold', p_legal_hold, 'approval_token_id', p_approval_token_id)
  );
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_doc_export_c100(p_from date, p_to date)
 RETURNS TABLE(tenant_id uuid, document_id uuid, header_line_link_id integer, doc_type_131 character, doc_no character varying, issue_date_il date, issue_time_il character, counterparty_name character varying, street character varying, house_no character varying, city character varying, zip character varying, country character varying, country_code character, phone character varying, counterparty_vat_id character, value_date date, fx_total_minor bigint, fx_currency_code character, fx_minor_units smallint, amount_before_discount_agorot bigint, doc_discount_agorot bigint, amount_after_discount_agorot bigint, vat_amount_agorot bigint, total_inc_vat_agorot bigint, withholding_tax_agorot bigint, counterparty_account_key character varying, reconciliation_field character varying, is_cancelled_1228 boolean, doc_date date, branch_code character varying, operator_username character varying)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('docs.read');   -- L6 phase 2 (S1): READ
  SELECT
    d.tenant_id,
    d.id AS document_id,
    ROW_NUMBER() OVER (ORDER BY d.doc_date, d.doc_type, d.doc_no, d.id)::INTEGER AS header_line_link_id,
    (CASE WHEN d.doc_type = '332' THEN '300' WHEN d.doc_type = '331' THEN '330' ELSE d.doc_type END)::CHAR(3) AS doc_type_131,
    d.doc_no,
    (d.issue_timestamp AT TIME ZONE 'Asia/Jerusalem')::date AS issue_date_il,
    to_char(d.issue_timestamp AT TIME ZONE 'Asia/Jerusalem', 'HH24MI')::CHAR(4) AS issue_time_il,
    d.snapshot_name AS counterparty_name,
    d.snapshot_street AS street,
    d.snapshot_house_no AS house_no,
    d.snapshot_city AS city,
    d.snapshot_zip AS zip,
    d.snapshot_country AS country,
    d.snapshot_country_code AS country_code,
    d.snapshot_phone AS phone,
    d.snapshot_vat_id AS counterparty_vat_id,
    d.value_date,
    CASE WHEN d.currency_code <> 'ILS' THEN d.fx_total_minor ELSE NULL END AS fx_total_minor,
    CASE WHEN d.currency_code <> 'ILS' THEN d.currency_code  ELSE NULL END AS fx_currency_code,
    cur.minor_units AS fx_minor_units,
    d.amount_before_discount_agorot,
    d.doc_discount_agorot,
    d.amount_after_discount_agorot,
    d.vat_amount_agorot,
    d.total_inc_vat_agorot,
    d.withholding_tax_agorot,
    d.snapshot_account_key AS counterparty_account_key,
    d.legacy_recon_field AS reconciliation_field,
    d.is_cancelled_1228,
    d.doc_date,
    b.branch_code,
    u.username AS operator_username
  FROM ledger.documents d
  LEFT JOIN ledger.currencies cur ON cur.code = d.currency_code
  LEFT JOIN ledger.branches b     ON b.tenant_id = d.tenant_id AND b.id = d.branch_id
  JOIN ledger.users u             ON u.tenant_id = d.tenant_id AND u.id = COALESCE(d.finalized_by, d.created_by)
  WHERE d.status IN ('FINALIZED', 'CANCELLED_BEFORE_ISSUE', 'VOIDED_ORDER')
    AND d.doc_date BETWEEN p_from AND p_to
  ORDER BY d.doc_date, d.doc_type, d.doc_no, d.id;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_doc_export_d110(p_from date, p_to date)
 RETURNS TABLE(tenant_id uuid, document_id uuid, header_line_link_id integer, doc_type_131 character, doc_no character varying, line_no integer, base_doc_type_131 character, base_doc_no character varying, base_doc_branch_code character varying, transaction_type character, internal_sku character varying, description character varying, manufacturer_name character varying, serial_number character varying, trans_uom_desc character varying, quantity_scaled4 bigint, unit_price_ex_vat_micros bigint, line_discount_agorot bigint, line_total_ex_vat_agorot bigint, vat_rate_bps_snapshot integer, branch_code character varying, doc_date date)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('docs.read');   -- L6 phase 2 (S1): READ
  WITH hdr AS (
    SELECT * FROM ledger.v_doc_export_c100(p_from, p_to)
  )
  SELECT
    dl.tenant_id,
    dl.document_id,
    h.header_line_link_id,
    h.doc_type_131,
    h.doc_no,
    dl.line_no,
    (CASE WHEN sd.doc_type = '332' THEN '300' WHEN sd.doc_type = '331' THEN '330' ELSE sd.doc_type END)::CHAR(3) AS base_doc_type_131,
    sd.doc_no AS base_doc_no,
    sb.branch_code AS base_doc_branch_code,
    dl.transaction_type,
    dl.sku_snapshot AS internal_sku,
    dl.description,
    dl.manufacturer_name,
    dl.serial_number,
    dl.trans_uom_desc,
    dl.quantity_scaled4,
    dl.unit_price_ex_vat_micros,
    dl.line_discount_agorot,
    dl.line_total_ex_vat_agorot,
    dl.vat_rate_bps_snapshot,
    h.branch_code,
    h.doc_date
  FROM hdr h
  JOIN ledger.document_lines dl
    ON dl.tenant_id = h.tenant_id AND dl.document_id = h.document_id
  LEFT JOIN ledger.document_line_links dll
    ON dll.tenant_id = dl.tenant_id AND dll.target_line_id = dl.id AND dll.is_primary_base_doc = true
  LEFT JOIN ledger.documents sd
    ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
  LEFT JOIN ledger.branches sb
    ON sb.tenant_id = sd.tenant_id AND sb.id = sd.branch_id
  ORDER BY h.header_line_link_id, dl.line_no;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_doc_export_d120(p_from date, p_to date)
 RETURNS TABLE(tenant_id uuid, document_id uuid, header_line_link_id integer, doc_type_131 character, doc_no character varying, payment_line_no integer, payment_method character, bank_code integer, bank_branch integer, bank_account_norm character varying, check_no_norm character varying, due_date date, amount_agorot bigint, acquirer_code character, card_brand_name character varying, credit_tx_type character, branch_code character varying, doc_date date)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('docs.read');   -- L6 phase 2 (S1): READ
  WITH hdr AS (
    SELECT * FROM ledger.v_doc_export_c100(p_from, p_to)
  )
  SELECT
    dp.tenant_id,
    dp.document_id,
    h.header_line_link_id,
    h.doc_type_131,
    h.doc_no,
    dp.payment_line_no,
    dp.payment_method,
    dp.bank_code,
    dp.bank_branch,
    dp.bank_account_norm,
    dp.check_no_norm,
    dp.due_date,
    dp.amount_agorot,
    dp.acquirer_code,
    dp.card_brand_name,
    dp.credit_tx_type,
    h.branch_code,
    h.doc_date
  FROM hdr h
  JOIN ledger.document_payments dp
    ON dp.tenant_id = h.tenant_id AND dp.document_id = h.document_id
  ORDER BY h.header_line_link_id, dp.payment_line_no;
$function$;

CREATE OR REPLACE FUNCTION ledger.verify_original_claim_mac(p_tenant_id uuid, p_document_id uuid, p_signature_id uuid, p_original_issued_at timestamp with time zone, p_claim_mac_hex text)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_claim_key  BYTEA;
  v_exp_mac    TEXT;
  v_sig_exists BOOLEAN;
BEGIN
  PERFORM ledger.l6_guard('docs.read');   -- L6 phase 2 (S1): READ
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_claim_mac_hex IS NULL OR p_claim_mac_hex !~ '^[0-9a-fA-F]{64}$' THEN
    RETURN false;
  END IF;

  SELECT EXISTS (
    SELECT 1 FROM ledger.document_signatures ds
     WHERE ds.tenant_id = p_tenant_id
       AND ds.id = p_signature_id
       AND ds.document_id = p_document_id
       AND ds.original_issued_at = p_original_issued_at
  ) INTO v_sig_exists;
  IF NOT v_sig_exists THEN
    RETURN false;
  END IF;

  SELECT key_bytes INTO v_claim_key
    FROM ledger._guard_internal_keys
   WHERE tenant_id = p_tenant_id AND key_purpose = 'ORIGINAL_CLAIM_CAPABILITY';
  IF NOT FOUND THEN
    RETURN false;
  END IF;

  v_exp_mac := encode(
    hmac(
      convert_to(
        p_tenant_id::text || '|' || p_document_id::text || '|' || p_signature_id::text || '|' ||
        to_char(p_original_issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|מקור',
        'UTF8'
      ),
      v_claim_key,
      'sha256'
    ),
    'hex'
  );
  RETURN lower(p_claim_mac_hex) = v_exp_mac;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.void_order(p_tenant_id uuid, p_doc_id uuid, p_actor_user_id uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_doc        RECORD;
  v_used_cnt   BIGINT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('VOID_ORDER', 'docs.void_order');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_doc_id USING ERRCODE = 'P0002';
  END IF;

  IF v_doc.doc_type NOT IN ('100', '500') THEN
    RAISE EXCEPTION 'VOID_ORDER_INVALID_TYPE: Only orders (100/500) may be voided; got %', v_doc.doc_type
      USING ERRCODE = '23514';
  END IF;

  IF v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'Only FINALIZED orders may be voided (current status=%)', v_doc.status
      USING ERRCODE = '23514';
  END IF;

  SELECT COUNT(*) INTO v_used_cnt
    FROM ledger.document_line_links dll
    JOIN ledger.documents td ON td.tenant_id = dll.tenant_id AND td.id = dll.target_doc_id
   WHERE dll.tenant_id = p_tenant_id
     AND dll.source_doc_id = p_doc_id
     AND td.status IN ('FINALIZED', 'PENDING_SHAAM');

  IF v_used_cnt > 0 THEN
    RAISE EXCEPTION 'VOID_ORDER_ALREADY_FULFILLED: Order % has % active downstream document link(s)', p_doc_id, v_used_cnt
      USING ERRCODE = '23514';
  END IF;

  UPDATE ledger.documents SET status = 'VOIDED_ORDER'
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'ORDER_VOIDED', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('doc_type', v_doc.doc_type, 'doc_no', v_doc.doc_no)
  );
END;
$function$;
