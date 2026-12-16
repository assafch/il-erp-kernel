-- ============================================================================
-- 1045 — WP-17 (supplier-invoice-intake-and-verification):
--   1. Schema & Guardrails:
--      - Allow 'CANCELLED_AFTER_VERIFY' in ap_inbox_invoices.shaam_verify_status
--      - Add optional documents.ap_inbox_invoice_id link back to ap_inbox_invoices
--      - Add deduplication index on (tenant_id, supplier_vat_id, doc_no, doc_date)
--      - Add trigger ledger.tg_ap_inbox_verified_match_guard() blocking any
--        unverified transition to VERIFIED_MATCH without non-empty proof payload,
--        verified_at, and confirmation_number.
--   2. Gateway Functions (all SECURITY DEFINER, owned by il_erp_guard,
--      REVOKE ALL FROM PUBLIC, pinned search_path, l6_guard first statement,
--      integer BIGINT agorot ONLY — ZERO floats):
--      - ledger.gw_ap_inbox_ingest(jsonb)
--      - ledger.gw_ap_inbox_list(jsonb)
--      - ledger.gw_ap_inbox_verify_shaam(jsonb)
--      - ledger.gw_ap_inbox_convert_to_draft(jsonb)
--   3. Worker Functions (for il_erp_shaam_worker & il_erp_tier3_post):
--      - ledger.worker_ap_inbox_ingest(uuid, jsonb)
--      - ledger.worker_ap_inbox_record_verify(uuid, uuid, text, text, jsonb, text)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ============================================================================
-- PART 1: Schema Extensions & Verification Proof Guard Trigger
-- ============================================================================

-- 1a. Expand shaam_verify_status CHECK constraint to include CANCELLED_AFTER_VERIFY
DO $$
DECLARE
  v_con text;
BEGIN
  FOR v_con IN
    SELECT conname
      FROM pg_constraint
     WHERE conrelid = 'ledger.ap_inbox_invoices'::regclass
       AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%shaam_verify_status%'
  LOOP
    EXECUTE format('ALTER TABLE ledger.ap_inbox_invoices DROP CONSTRAINT %I', v_con);
  END LOOP;

  ALTER TABLE ledger.ap_inbox_invoices
    ADD CONSTRAINT chk_ap_inbox_shaam_verify_status
    CHECK (shaam_verify_status IN (
      'UNCHECKED',
      'UNDER_THRESHOLD',
      'VERIFIED_MATCH',
      'MISMATCH',
      'NOT_FOUND',
      'API_ERROR',
      'CANCELLED_AFTER_VERIFY'
    ));
END
$$;

-- 1b. Optional link from ledger.documents back to ledger.ap_inbox_invoices
ALTER TABLE ledger.documents
  ADD COLUMN IF NOT EXISTS ap_inbox_invoice_id UUID;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.documents'::regclass
       AND conname = 'fk_documents_ap_inbox_invoice'
  ) THEN
    ALTER TABLE ledger.documents
      ADD CONSTRAINT fk_documents_ap_inbox_invoice
      FOREIGN KEY (tenant_id, ap_inbox_invoice_id)
      REFERENCES ledger.ap_inbox_invoices(tenant_id, id)
      ON DELETE RESTRICT;
  END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_documents_ap_inbox_invoice_id
  ON ledger.documents (tenant_id, ap_inbox_invoice_id)
  WHERE ap_inbox_invoice_id IS NOT NULL;

-- 1c. Deduplication index on (tenant_id, supplier_vat_id, normalized doc_no, doc_date)
CREATE INDEX IF NOT EXISTS idx_ap_inbox_dedup_key
  ON ledger.ap_inbox_invoices (
    tenant_id,
    supplier_vat_id_extracted,
    upper(btrim(supplier_doc_no_extracted)),
    doc_date_extracted
  )
  WHERE supplier_vat_id_extracted IS NOT NULL
    AND supplier_doc_no_extracted IS NOT NULL
    AND doc_date_extracted IS NOT NULL;

-- 1d. Guard trigger: VERIFIED_MATCH can ONLY be set with non-empty verification proof,
--     shaam_verified_at, confirmation number, and worker/reviewer provenance.
CREATE OR REPLACE FUNCTION ledger.tg_ap_inbox_verified_match_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_has_provenance boolean;
BEGIN
  IF NEW.shaam_verify_status = 'VERIFIED_MATCH' THEN
    IF TG_OP = 'UPDATE' AND (
         OLD.shaam_verify_status IS DISTINCT FROM 'VERIFIED_MATCH'
         OR NEW.shaam_verify_payload IS DISTINCT FROM OLD.shaam_verify_payload
         OR NEW.shaam_verified_at IS DISTINCT FROM OLD.shaam_verified_at
         OR NEW.shaam_confirmation_number_full IS DISTINCT FROM OLD.shaam_confirmation_number_full
       ) THEN
      IF NEW.shaam_confirmation_number_full IS NULL OR length(btrim(NEW.shaam_confirmation_number_full)) < 9 THEN
        RAISE EXCEPTION 'AP_VERIFY_PROOF_REQUIRED: VERIFIED_MATCH requires a valid confirmation number (>= 9 chars)'
          USING ERRCODE = '23514';
      END IF;
      IF NEW.shaam_verified_at IS NULL THEN
        RAISE EXCEPTION 'AP_VERIFY_PROOF_REQUIRED: VERIFIED_MATCH requires shaam_verified_at timestamp'
          USING ERRCODE = '23514';
      END IF;
      IF NEW.shaam_verify_payload IS NULL
         OR jsonb_typeof(NEW.shaam_verify_payload) <> 'object'
         OR NEW.shaam_verify_payload = '{}'::jsonb THEN
        RAISE EXCEPTION 'AP_VERIFY_PROOF_REQUIRED: VERIFIED_MATCH requires a non-empty verification proof payload'
          USING ERRCODE = '23514';
      END IF;
      v_has_provenance :=
        NEW.reviewed_by IS NOT NULL
        OR NULLIF(btrim(COALESCE(NEW.shaam_verify_payload ->> 'verified_by', NEW.shaam_verify_payload ->> 'source', '')), '') IS NOT NULL;
      IF NOT v_has_provenance THEN
        RAISE EXCEPTION 'AP_VERIFY_PROOF_REQUIRED: VERIFIED_MATCH requires worker or manual reviewer provenance'
          USING ERRCODE = '23514';
      END IF;
    ELSIF TG_OP = 'INSERT' AND NEW.shaam_verify_payload IS NOT NULL THEN
      IF jsonb_typeof(NEW.shaam_verify_payload) <> 'object' OR NEW.shaam_verify_payload = '{}'::jsonb THEN
        RAISE EXCEPTION 'AP_VERIFY_PROOF_REQUIRED: VERIFIED_MATCH requires a non-empty verification proof payload'
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

ALTER FUNCTION ledger.tg_ap_inbox_verified_match_guard() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_ap_inbox_verified_match_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_10_ap_inbox_verified_match_guard ON ledger.ap_inbox_invoices;
CREATE TRIGGER trg_10_ap_inbox_verified_match_guard
  BEFORE INSERT OR UPDATE ON ledger.ap_inbox_invoices
  FOR EACH ROW
  EXECUTE FUNCTION ledger.tg_ap_inbox_verified_match_guard();

-- Ensure il_erp_shaam_worker can read ap_inbox_invoices (under RLS) for sync/verify/recheck
GRANT SELECT ON ledger.ap_inbox_invoices TO il_erp_shaam_worker;

-- ============================================================================
-- PART 2: Internal Ingest & Verification Core Helpers (owned by il_erp_guard)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger._ap_inbox_ingest_core(
  p_tenant_id uuid,
  p_payload   jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_source_channel    text;
  v_file_id           uuid;
  v_recipient_vat     text;
  v_supplier_id       uuid;
  v_supplier_vat      text;
  v_doc_no            text;
  v_doc_date          date;
  v_net               bigint;
  v_vat               bigint;
  v_total             bigint;
  v_alloc_no          text;
  v_extracted_lines   jsonb;
  v_tenant_vat        text;
  v_existing          ledger.ap_inbox_invoices%ROWTYPE;
  v_inserted          ledger.ap_inbox_invoices%ROWTYPE;
BEGIN
  v_source_channel := COALESCE(NULLIF(upper(btrim(p_payload ->> 'source_channel')), ''), 'MANUAL_UPLOAD');
  IF v_source_channel NOT IN ('EMAIL', 'WHATSAPP', 'MANUAL_UPLOAD', 'SHAAM_MULTI_PULL') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unsupported source_channel %', v_source_channel
      USING ERRCODE = 'L5422';
  END IF;

  v_file_id := NULLIF(btrim(COALESCE(p_payload ->> 'file_id', '')), '')::uuid;
  IF v_file_id IS NOT NULL THEN
    IF NOT EXISTS (
      SELECT 1 FROM ledger.ap_inbox_files f
       WHERE f.tenant_id = p_tenant_id AND f.id = v_file_id
    ) THEN
      RAISE EXCEPTION 'NOT_FOUND: ap_inbox_file %', v_file_id USING ERRCODE = 'P0002';
    END IF;
  END IF;

  SELECT t.vat_id INTO v_tenant_vat FROM ledger.tenants t WHERE t.id = p_tenant_id;
  IF v_tenant_vat IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: tenant %', p_tenant_id USING ERRCODE = 'P0002';
  END IF;

  v_recipient_vat := COALESCE(
    NULLIF(btrim(COALESCE(p_payload ->> 'recipient_vat_id', p_payload ->> 'recipient_vat_id_extracted', '')), ''),
    v_tenant_vat
  );
  IF v_recipient_vat !~ '^\d{9}$' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: recipient_vat_id must be a 9-digit VAT ID' USING ERRCODE = 'L5422';
  END IF;

  v_supplier_vat := NULLIF(btrim(COALESCE(p_payload ->> 'supplier_vat_id', p_payload ->> 'supplier_vat_id_extracted', '')), '');
  IF v_supplier_vat IS NULL OR v_supplier_vat !~ '^\d{9}$' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: supplier_vat_id must be a 9-digit VAT ID' USING ERRCODE = 'L5422';
  END IF;

  v_supplier_id := NULLIF(btrim(COALESCE(p_payload ->> 'supplier_id', '')), '')::uuid;
  IF v_supplier_id IS NOT NULL THEN
    IF NOT EXISTS (
      SELECT 1 FROM ledger.suppliers s
       WHERE s.tenant_id = p_tenant_id AND s.id = v_supplier_id
    ) THEN
      RAISE EXCEPTION 'NOT_FOUND: supplier %', v_supplier_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    SELECT s.id INTO v_supplier_id
      FROM ledger.suppliers s
     WHERE s.tenant_id = p_tenant_id AND s.vat_id = v_supplier_vat
     ORDER BY s.id
     LIMIT 1;
  END IF;

  v_doc_no := NULLIF(btrim(COALESCE(p_payload ->> 'invoice_number', p_payload ->> 'supplier_doc_no', p_payload ->> 'supplier_doc_no_extracted', '')), '');
  IF v_doc_no IS NULL OR length(v_doc_no) > 20 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: invoice_number is required (max 20 chars)' USING ERRCODE = 'L5422';
  END IF;

  v_doc_date := NULLIF(btrim(COALESCE(p_payload ->> 'invoice_date', p_payload ->> 'doc_date', p_payload ->> 'doc_date_extracted', '')), '')::date;
  IF v_doc_date IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: invoice_date is required' USING ERRCODE = 'L5422';
  END IF;

  v_net := NULLIF(btrim(COALESCE(p_payload ->> 'net_agorot', p_payload ->> 'net_agorot_extracted', '')), '')::bigint;
  v_vat := NULLIF(btrim(COALESCE(p_payload ->> 'vat_agorot', p_payload ->> 'vat_agorot_extracted', '')), '')::bigint;
  IF v_net IS NULL OR v_net < 0 OR v_vat IS NULL OR v_vat < 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: net_agorot and vat_agorot must be non-negative integer agorot'
      USING ERRCODE = 'L5422';
  END IF;

  v_total := COALESCE(
    NULLIF(btrim(COALESCE(p_payload ->> 'total_agorot', p_payload ->> 'total_agorot_extracted', '')), '')::bigint,
    v_net + v_vat
  );
  IF v_total <> v_net + v_vat THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: total_agorot (%) must equal net_agorot + vat_agorot (%)',
      v_total, (v_net + v_vat)
      USING ERRCODE = 'L5422';
  END IF;

  v_alloc_no := NULLIF(btrim(COALESCE(
    p_payload ->> 'allocation_number',
    p_payload ->> 'shaam_confirmation_number_full',
    ''
  )), '');
  IF v_alloc_no IS NOT NULL AND length(v_alloc_no) > 30 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: allocation_number must be at most 30 chars' USING ERRCODE = 'L5422';
  END IF;

  v_extracted_lines := p_payload -> 'extracted_lines';
  IF v_extracted_lines IS NOT NULL AND jsonb_typeof(v_extracted_lines) = 'null' THEN
    v_extracted_lines := NULL;
  END IF;
  IF v_extracted_lines IS NOT NULL AND jsonb_typeof(v_extracted_lines) <> 'array' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: extracted_lines must be a JSON array' USING ERRCODE = 'L5422';
  END IF;

  -- 1. Deduplicate by (tenant_id, shaam_confirmation_number_full) first when allocation number present
  IF v_alloc_no IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.ap_inbox_invoices i
     WHERE i.tenant_id = p_tenant_id
       AND i.shaam_confirmation_number_full = v_alloc_no
     FOR UPDATE;
  END IF;

  -- 2. Deduplicate by (tenant_id, supplier_vat_id, normalized invoice_number, invoice_date)
  IF v_existing.id IS NULL THEN
    SELECT * INTO v_existing
      FROM ledger.ap_inbox_invoices i
     WHERE i.tenant_id = p_tenant_id
       AND i.supplier_vat_id_extracted = v_supplier_vat
       AND upper(btrim(i.supplier_doc_no_extracted)) = upper(v_doc_no)
       AND i.doc_date_extracted = v_doc_date
     ORDER BY i.created_at ASC, i.id ASC
     LIMIT 1
     FOR UPDATE;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    -- Enrich missing file_id, supplier_id, or allocation number without overwriting verified status
    UPDATE ledger.ap_inbox_invoices i
       SET file_id = COALESCE(i.file_id, v_file_id),
           supplier_id = COALESCE(i.supplier_id, v_supplier_id),
           shaam_confirmation_number_full = COALESCE(i.shaam_confirmation_number_full, v_alloc_no)
     WHERE i.tenant_id = p_tenant_id
       AND i.id = v_existing.id
    RETURNING * INTO v_existing;

    RETURN jsonb_build_object(
      'id', v_existing.id::text,
      'deduplicated', true,
      'source_channel', v_existing.source_channel,
      'supplier_id', v_existing.supplier_id::text,
      'supplier_vat_id', v_existing.supplier_vat_id_extracted,
      'recipient_vat_id', v_existing.recipient_vat_id_extracted,
      'invoice_number', v_existing.supplier_doc_no_extracted,
      'invoice_date', v_existing.doc_date_extracted,
      'net_agorot', v_existing.net_agorot_extracted,
      'vat_agorot', v_existing.vat_agorot_extracted,
      'total_agorot', v_existing.total_agorot_extracted,
      'allocation_number', v_existing.shaam_confirmation_number_full,
      'verify_status', v_existing.shaam_verify_status,
      'status', v_existing.status
    );
  END IF;

  -- Never allow ingest to bypass verification: always start UNCHECKED
  INSERT INTO ledger.ap_inbox_invoices (
    tenant_id, file_id, source_channel, recipient_vat_id_extracted,
    supplier_id, supplier_vat_id_extracted, supplier_doc_no_extracted,
    doc_date_extracted, net_agorot_extracted, vat_agorot_extracted,
    total_agorot_extracted, shaam_confirmation_number_full,
    shaam_verify_status, status, extracted_lines_jsonb
  )
  VALUES (
    p_tenant_id, v_file_id, v_source_channel, v_recipient_vat,
    v_supplier_id, v_supplier_vat, v_doc_no,
    v_doc_date, v_net, v_vat,
    v_total, v_alloc_no,
    'UNCHECKED', 'INBOX', v_extracted_lines
  )
  RETURNING * INTO v_inserted;

  RETURN jsonb_build_object(
    'id', v_inserted.id::text,
    'deduplicated', false,
    'source_channel', v_inserted.source_channel,
    'supplier_id', v_inserted.supplier_id::text,
    'supplier_vat_id', v_inserted.supplier_vat_id_extracted,
    'recipient_vat_id', v_inserted.recipient_vat_id_extracted,
    'invoice_number', v_inserted.supplier_doc_no_extracted,
    'invoice_date', v_inserted.doc_date_extracted,
    'net_agorot', v_inserted.net_agorot_extracted,
    'vat_agorot', v_inserted.vat_agorot_extracted,
    'total_agorot', v_inserted.total_agorot_extracted,
    'allocation_number', v_inserted.shaam_confirmation_number_full,
    'verify_status', v_inserted.shaam_verify_status,
    'status', v_inserted.status
  );
END;
$function$;

ALTER FUNCTION ledger._ap_inbox_ingest_core(uuid, jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._ap_inbox_ingest_core(uuid, jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger._ap_inbox_verify_core(
  p_tenant_id         uuid,
  p_inbox_id          uuid,
  p_verify_status     text,
  p_allocation_number text,
  p_proof             jsonb,
  p_verified_at       timestamptz,
  p_reviewer_user_id  uuid,
  p_source_actor      text,
  p_reason            text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_row        ledger.ap_inbox_invoices%ROWTYPE;
  v_status     text;
  v_alloc      text;
  v_proof      jsonb;
  v_ver_at     timestamptz;
  v_new_inbox  text;
  v_updated    ledger.ap_inbox_invoices%ROWTYPE;
BEGIN
  v_status := NULLIF(upper(btrim(COALESCE(p_verify_status, ''))), '');
  IF v_status IS NULL OR v_status NOT IN (
    'VERIFIED_MATCH', 'MISMATCH', 'NOT_FOUND', 'UNDER_THRESHOLD', 'API_ERROR', 'CANCELLED_AFTER_VERIFY'
  ) THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: invalid verify_status %', COALESCE(v_status, '<null>')
      USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_row
    FROM ledger.ap_inbox_invoices i
   WHERE i.tenant_id = p_tenant_id AND i.id = p_inbox_id
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: ap_inbox_invoice %', p_inbox_id USING ERRCODE = 'P0002';
  END IF;

  v_alloc := COALESCE(
    NULLIF(btrim(COALESCE(p_allocation_number, '')), ''),
    v_row.shaam_confirmation_number_full
  );

  v_proof := p_proof;
  IF v_proof IS NOT NULL AND jsonb_typeof(v_proof) = 'null' THEN
    v_proof := NULL;
  END IF;

  IF v_status = 'VERIFIED_MATCH' THEN
    IF v_proof IS NULL OR jsonb_typeof(v_proof) <> 'object' OR v_proof = '{}'::jsonb THEN
      RAISE EXCEPTION 'AP_VERIFY_PROOF_REQUIRED: VERIFIED_MATCH requires a non-empty verification proof payload'
        USING ERRCODE = 'L5422';
    END IF;
    IF v_alloc IS NULL OR length(btrim(v_alloc)) < 9 THEN
      RAISE EXCEPTION 'AP_VERIFY_ALLOCATION_REQUIRED: VERIFIED_MATCH requires a valid allocation/confirmation number'
        USING ERRCODE = 'L5422';
    END IF;
    v_ver_at := COALESCE(p_verified_at, now());
    v_proof := v_proof || jsonb_build_object(
      'verified_by', COALESCE(NULLIF(btrim(v_proof ->> 'verified_by'), ''), p_source_actor),
      'verified_at', v_ver_at
    );
    IF p_reviewer_user_id IS NOT NULL THEN
      v_proof := v_proof || jsonb_build_object('reviewer_user_id', p_reviewer_user_id::text);
    END IF;
    v_new_inbox := CASE WHEN v_row.status = 'INBOX' THEN 'READY_TO_BOOK' ELSE v_row.status END;

    UPDATE ledger.ap_inbox_invoices i
       SET shaam_confirmation_number_full = v_alloc,
           shaam_verify_status = 'VERIFIED_MATCH',
           shaam_verified_at = v_ver_at,
           shaam_verify_payload = v_proof,
           reviewed_by = COALESCE(p_reviewer_user_id, i.reviewed_by),
           status = v_new_inbox
     WHERE i.tenant_id = p_tenant_id AND i.id = p_inbox_id
    RETURNING * INTO v_updated;

  ELSIF v_status = 'CANCELLED_AFTER_VERIFY' THEN
    v_proof := COALESCE(v_row.shaam_verify_payload, '{}'::jsonb)
      || COALESCE(v_proof, '{}'::jsonb)
      || jsonb_build_object(
           'cancelled_detected_at', now(),
           'cancelled_detected_by', p_source_actor,
           'previous_verify_status', v_row.shaam_verify_status,
           'cancel_reason', COALESCE(NULLIF(btrim(COALESCE(p_reason, '')), ''), 'Allocation cancelled by supplier in SHAAM')
         );
    v_new_inbox := CASE
      WHEN v_row.status IN ('INBOX', 'READY_TO_BOOK') THEN 'NEEDS_REVIEW'
      ELSE v_row.status
    END;

    UPDATE ledger.ap_inbox_invoices i
       SET shaam_confirmation_number_full = COALESCE(v_alloc, i.shaam_confirmation_number_full),
           shaam_verify_status = 'CANCELLED_AFTER_VERIFY',
           shaam_verify_payload = v_proof,
           reviewed_by = COALESCE(p_reviewer_user_id, i.reviewed_by),
           status = v_new_inbox
     WHERE i.tenant_id = p_tenant_id AND i.id = p_inbox_id
    RETURNING * INTO v_updated;

  ELSE
    -- MISMATCH, NOT_FOUND, API_ERROR, UNDER_THRESHOLD
    v_proof := COALESCE(v_proof, '{}'::jsonb) || jsonb_build_object(
      'checked_by', p_source_actor,
      'checked_at', now()
    );
    IF NULLIF(btrim(COALESCE(p_reason, '')), '') IS NOT NULL THEN
      v_proof := v_proof || jsonb_build_object('reason', btrim(p_reason));
    END IF;
    v_new_inbox := CASE
      WHEN v_status IN ('MISMATCH', 'NOT_FOUND') AND v_row.status IN ('INBOX', 'READY_TO_BOOK') THEN 'NEEDS_REVIEW'
      ELSE v_row.status
    END;

    UPDATE ledger.ap_inbox_invoices i
       SET shaam_confirmation_number_full = COALESCE(v_alloc, i.shaam_confirmation_number_full),
           shaam_verify_status = v_status,
           shaam_verify_payload = v_proof,
           reviewed_by = COALESCE(p_reviewer_user_id, i.reviewed_by),
           status = v_new_inbox
     WHERE i.tenant_id = p_tenant_id AND i.id = p_inbox_id
    RETURNING * INTO v_updated;
  END IF;

  RETURN jsonb_build_object(
    'id', v_updated.id::text,
    'allocation_number', v_updated.shaam_confirmation_number_full,
    'verify_status', v_updated.shaam_verify_status,
    'verified_at', v_updated.shaam_verified_at,
    'verify_proof', v_updated.shaam_verify_payload,
    'status', v_updated.status,
    'reviewed_by', v_updated.reviewed_by::text
  );
END;
$function$;

ALTER FUNCTION ledger._ap_inbox_verify_core(uuid, uuid, text, text, jsonb, timestamptz, uuid, text, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._ap_inbox_verify_core(uuid, uuid, text, text, jsonb, timestamptz, uuid, text, text) FROM PUBLIC;

-- ============================================================================
-- PART 3: Worker Entrypoints (il_erp_shaam_worker & il_erp_tier3_post)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.worker_ap_inbox_ingest(
  p_tenant_id uuid,
  p_payload   jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  IF NULLIF(current_setting('app.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: app.tenant_id must match p_tenant_id'
      USING ERRCODE = '42501';
  END IF;
  RETURN ledger._ap_inbox_ingest_core(p_tenant_id, p_payload);
END;
$function$;

ALTER FUNCTION ledger.worker_ap_inbox_ingest(uuid, jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.worker_ap_inbox_ingest(uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.worker_ap_inbox_ingest(uuid, jsonb) TO il_erp_shaam_worker, il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.worker_ap_inbox_record_verify(
  p_tenant_id         uuid,
  p_inbox_id          uuid,
  p_verify_status     text,
  p_allocation_number text DEFAULT NULL,
  p_proof             jsonb DEFAULT NULL,
  p_reason            text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  IF NULLIF(current_setting('app.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: app.tenant_id must match p_tenant_id'
      USING ERRCODE = '42501';
  END IF;
  RETURN ledger._ap_inbox_verify_core(
    p_tenant_id,
    p_inbox_id,
    p_verify_status,
    p_allocation_number,
    p_proof,
    CASE WHEN upper(btrim(COALESCE(p_verify_status, ''))) = 'VERIFIED_MATCH' THEN now() ELSE NULL END,
    NULL,
    'SHAAM_WORKER',
    p_reason
  );
END;
$function$;

ALTER FUNCTION ledger.worker_ap_inbox_record_verify(uuid, uuid, text, text, jsonb, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.worker_ap_inbox_record_verify(uuid, uuid, text, text, jsonb, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.worker_ap_inbox_record_verify(uuid, uuid, text, text, jsonb, text) TO il_erp_shaam_worker, il_erp_tier3_post;

-- ============================================================================
-- PART 4: Layer 5 Gateway Functions (SECURITY DEFINER, owned by il_erp_guard)
-- ============================================================================

-- 4.1 ledger.gw_ap_inbox_ingest(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_ap_inbox_ingest(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice', p_doc_type => '700');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  RETURN ledger._ap_inbox_ingest_core(c.tenant_id, COALESCE(p_payload, '{}'::jsonb));
END;
$function$;

ALTER FUNCTION ledger.gw_ap_inbox_ingest(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_ap_inbox_ingest(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_ap_inbox_ingest(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 4.2 ledger.gw_ap_inbox_list(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_ap_inbox_list(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c              ledger.request_context;
  v_verify       text;
  v_status       text;
  v_supplier_id  uuid;
  v_from_date    date;
  v_to_date      date;
  v_limit        integer;
  v_items        jsonb;
BEGIN
  v_supplier_id := NULLIF(btrim(COALESCE(p_payload ->> 'supplier_id', '')), '')::uuid;
  PERFORM ledger.l6_guard('docs.read', p_counterparty_id => v_supplier_id);
  c := ledger.l5_ctx();

  v_verify    := NULLIF(upper(btrim(COALESCE(p_payload ->> 'verify_status', ''))), '');
  v_status    := NULLIF(upper(btrim(COALESCE(p_payload ->> 'status', ''))), '');
  v_from_date := NULLIF(btrim(COALESCE(p_payload ->> 'from_date', '')), '')::date;
  v_to_date   := NULLIF(btrim(COALESCE(p_payload ->> 'to_date', '')), '')::date;
  v_limit     := LEAST(GREATEST(COALESCE(NULLIF(btrim(COALESCE(p_payload ->> 'limit', '')), '')::integer, 50), 1), 200);

  SELECT COALESCE(jsonb_agg(row_obj ORDER BY created_at DESC, id ASC), '[]'::jsonb)
    INTO v_items
    FROM (
      SELECT
        i.created_at,
        i.id,
        jsonb_build_object(
          'id', i.id::text,
          'source_channel', i.source_channel,
          'file_id', i.file_id::text,
          'recipient_vat_id', i.recipient_vat_id_extracted,
          'supplier_id', i.supplier_id::text,
          'supplier_vat_id', i.supplier_vat_id_extracted,
          'invoice_number', i.supplier_doc_no_extracted,
          'invoice_date', i.doc_date_extracted,
          'net_agorot', i.net_agorot_extracted,
          'vat_agorot', i.vat_agorot_extracted,
          'total_agorot', i.total_agorot_extracted,
          'allocation_number', i.shaam_confirmation_number_full,
          'verify_status', i.shaam_verify_status,
          'verified_at', i.shaam_verified_at,
          'verify_proof', i.shaam_verify_payload,
          'status', i.status,
          'proposed_document_id', i.proposed_document_id::text,
          'booked_document_id', i.booked_document_id::text,
          'reviewed_by', i.reviewed_by::text,
          'created_at', i.created_at
        ) AS row_obj
      FROM ledger.ap_inbox_invoices i
      WHERE i.tenant_id = c.tenant_id
        AND (v_verify IS NULL OR i.shaam_verify_status = v_verify)
        AND (v_status IS NULL OR i.status = v_status)
        AND (v_supplier_id IS NULL OR i.supplier_id = v_supplier_id)
        AND (v_from_date IS NULL OR i.doc_date_extracted >= v_from_date)
        AND (v_to_date IS NULL OR i.doc_date_extracted <= v_to_date)
      ORDER BY i.created_at DESC, i.id ASC
      LIMIT v_limit
    ) q;

  RETURN jsonb_build_object(
    'items', v_items,
    'count', jsonb_array_length(v_items)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_ap_inbox_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_ap_inbox_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_ap_inbox_list(jsonb) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 4.3 ledger.gw_ap_inbox_verify_shaam(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_ap_inbox_verify_shaam(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_inbox_id    uuid;
  v_status      text;
  v_alloc       text;
  v_proof       jsonb;
  v_verified_at timestamptz;
  v_reason      text;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice', p_doc_type => '700');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

  v_inbox_id := NULLIF(btrim(COALESCE(p_payload ->> 'inbox_id', p_payload ->> 'id', '')), '')::uuid;
  IF v_inbox_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: inbox_id is required' USING ERRCODE = 'L5422';
  END IF;

  v_status := p_payload ->> 'verify_status';
  v_alloc  := COALESCE(p_payload ->> 'allocation_number', p_payload ->> 'shaam_confirmation_number_full');
  v_proof  := COALESCE(p_payload -> 'proof', p_payload -> 'shaam_verify_proof', p_payload -> 'shaam_verify_payload');
  v_verified_at := NULLIF(btrim(COALESCE(p_payload ->> 'verified_at', '')), '')::timestamptz;
  v_reason := COALESCE(p_payload ->> 'reason', p_payload ->> 'note');

  RETURN ledger._ap_inbox_verify_core(
    c.tenant_id,
    v_inbox_id,
    v_status,
    v_alloc,
    v_proof,
    v_verified_at,
    c.actor_user_id,
    'MANUAL_REVIEWER',
    v_reason
  );
END;
$function$;

ALTER FUNCTION ledger.gw_ap_inbox_verify_shaam(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_ap_inbox_verify_shaam(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_ap_inbox_verify_shaam(jsonb) TO il_erp_tier2_issue, il_erp_tier3_post;

-- 4.4 ledger.gw_ap_inbox_convert_to_draft(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_ap_inbox_convert_to_draft(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_inbox_id        uuid;
  v_row             ledger.ap_inbox_invoices%ROWTYPE;
  v_supplier_id     uuid;
  v_vat_rule_id     uuid;
  v_vat_bps         integer;
  v_series_id       uuid;
  v_period_id       uuid;
  v_doc_date        date;
  v_posting_date    date;
  v_value_date      date;
  v_net             bigint;
  v_vat             bigint;
  v_total           bigint;
  v_desc            text;
  v_gl_override_id  uuid;
  v_doc_id          uuid;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice', p_doc_type => '700');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_inbox_id := NULLIF(btrim(COALESCE(p_payload ->> 'inbox_id', p_payload ->> 'id', '')), '')::uuid;
  IF v_inbox_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: inbox_id is required' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_row
    FROM ledger.ap_inbox_invoices i
   WHERE i.tenant_id = c.tenant_id AND i.id = v_inbox_id
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: ap_inbox_invoice %', v_inbox_id USING ERRCODE = 'P0002';
  END IF;

  IF v_row.shaam_verify_status = 'CANCELLED_AFTER_VERIFY' THEN
    RAISE EXCEPTION 'AP_ALLOCATION_CANCELLED: cannot convert inbox invoice % whose SHAAM allocation was cancelled', v_inbox_id
      USING ERRCODE = 'L5422';
  END IF;

  IF v_row.status IN ('REJECTED_PERSONAL', 'DUPLICATE') THEN
    RAISE EXCEPTION 'AP_INBOX_NOT_CONVERTIBLE: inbox invoice % has status %', v_inbox_id, v_row.status
      USING ERRCODE = 'L5422';
  END IF;

  -- Idempotent return if already converted
  IF v_row.proposed_document_id IS NOT NULL THEN
    RETURN jsonb_build_object(
      'inbox_id', v_row.id::text,
      'document_id', v_row.proposed_document_id::text,
      'doc_type', '700',
      'status', 'DRAFT',
      'supplier_id', v_row.supplier_id::text,
      'allocation_number', v_row.shaam_confirmation_number_full,
      'net_agorot', v_row.net_agorot_extracted,
      'vat_agorot', v_row.vat_agorot_extracted,
      'total_agorot', v_row.total_agorot_extracted,
      'verify_status', v_row.shaam_verify_status,
      'already_converted', true
    );
  END IF;

  v_supplier_id := COALESCE(
    NULLIF(btrim(COALESCE(p_payload ->> 'supplier_id', '')), '')::uuid,
    v_row.supplier_id
  );
  IF v_supplier_id IS NULL AND v_row.supplier_vat_id_extracted IS NOT NULL THEN
    SELECT s.id INTO v_supplier_id
      FROM ledger.suppliers s
     WHERE s.tenant_id = c.tenant_id AND s.vat_id = v_row.supplier_vat_id_extracted
     ORDER BY s.id
     LIMIT 1;
  END IF;
  IF v_supplier_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: supplier_id is required (no supplier found for VAT ID %)',
      COALESCE(v_row.supplier_vat_id_extracted, '<null>')
      USING ERRCODE = 'L5422';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM ledger.suppliers s
     WHERE s.tenant_id = c.tenant_id AND s.id = v_supplier_id
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: supplier %', v_supplier_id USING ERRCODE = 'P0002';
  END IF;

  v_doc_date     := v_row.doc_date_extracted;
  v_posting_date := COALESCE(NULLIF(btrim(COALESCE(p_payload ->> 'posting_date', '')), '')::date, v_doc_date);
  v_value_date   := COALESCE(NULLIF(btrim(COALESCE(p_payload ->> 'value_date', '')), '')::date, v_doc_date);
  v_net          := v_row.net_agorot_extracted;
  v_vat          := v_row.vat_agorot_extracted;
  v_total        := COALESCE(v_row.total_agorot_extracted, v_net + v_vat);

  IF v_doc_date IS NULL OR v_net IS NULL OR v_vat IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: inbox invoice % is missing doc_date, net_agorot, or vat_agorot', v_inbox_id
      USING ERRCODE = 'L5422';
  END IF;

  SELECT ds.id INTO v_series_id
    FROM ledger.document_series ds
   WHERE ds.tenant_id = c.tenant_id AND ds.doc_type = '700' AND ds.is_default = true AND ds.is_active = true
   ORDER BY ds.id
   LIMIT 1;

  SELECT fp.id INTO v_period_id
    FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = c.tenant_id
     AND fp.period_kind = 'REGULAR'
     AND v_posting_date BETWEEN fp.start_date AND fp.end_date
   ORDER BY fp.start_date
   LIMIT 1;

  IF v_series_id IS NULL OR v_period_id IS NULL THEN
    RAISE EXCEPTION 'AP_SETUP_MISSING: no default 700 series or REGULAR fiscal period for %', v_posting_date
      USING ERRCODE = 'L5422';
  END IF;

  v_vat_rule_id := NULLIF(btrim(COALESCE(p_payload ->> 'vat_rule_id', '')), '')::uuid;
  IF v_vat_rule_id IS NOT NULL THEN
    SELECT vr.statutory_rate_bps INTO v_vat_bps
      FROM ledger.vat_rules vr
     WHERE vr.tenant_id = c.tenant_id AND vr.id = v_vat_rule_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'NOT_FOUND: vat_rule %', v_vat_rule_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    -- Pick active full-deduction local INPUT VAT rule (excluding customs 'R')
    SELECT vr.id, vr.statutory_rate_bps
      INTO v_vat_rule_id, v_vat_bps
      FROM ledger.vat_rules vr
     WHERE vr.tenant_id = c.tenant_id
       AND vr.direction = 'INPUT'
       AND COALESCE(vr.pcn874_tx_type, '') <> 'R'
       AND vr.effective_from <= v_doc_date
       AND (vr.effective_to IS NULL OR vr.effective_to >= v_doc_date)
       AND (
         (v_vat > 0 AND vr.statutory_rate_bps > 0 AND vr.deductible_num = vr.deductible_den)
         OR (v_vat = 0 AND vr.statutory_rate_bps = 0)
       )
     ORDER BY (CASE WHEN vr.pcn874_tx_type = 'T' THEN 0 ELSE 1 END), vr.effective_from DESC, vr.id ASC
     LIMIT 1;

    IF v_vat_rule_id IS NULL THEN
      RAISE EXCEPTION 'AP_SETUP_MISSING: no matching INPUT vat_rule for date %', v_doc_date
        USING ERRCODE = 'L5422';
    END IF;
  END IF;

  v_desc := COALESCE(
    NULLIF(btrim(COALESCE(p_payload ->> 'description', '')), ''),
    'חשבונית ספק ' || COALESCE(v_row.supplier_doc_no_extracted, '')
  );
  v_gl_override_id := NULLIF(btrim(COALESCE(p_payload ->> 'gl_account_override_id', '')), '')::uuid;

  INSERT INTO ledger.documents (
    tenant_id, doc_type, series_id, status,
    supplier_id, supplier_doc_no, supplier_allocation_number_full, ap_inbox_invoice_id,
    doc_date, posting_date, value_date, vat_period_id,
    currency_code, fx_rate_unit,
    amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
    amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
    withholding_tax_agorot,
    created_by, created_via_api_key_id
  )
  VALUES (
    c.tenant_id, '700', v_series_id, 'DRAFT',
    v_supplier_id, v_row.supplier_doc_no_extracted, v_row.shaam_confirmation_number_full, v_row.id,
    v_doc_date, v_posting_date, v_value_date, v_period_id,
    'ILS', 1,
    v_net, 0, 0,
    v_net, v_vat, v_total,
    0,
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END
  )
  RETURNING id INTO v_doc_id;

  INSERT INTO ledger.document_lines (
    tenant_id, document_id, line_no, transaction_type,
    description, quantity_scaled4, unit_price_ex_vat_micros,
    line_discount_agorot, line_total_ex_vat_agorot,
    vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
    gl_account_override_id, is_financial_credit_only, line_doc_discount_alloc_agorot
  )
  VALUES (
    c.tenant_id, v_doc_id, 1, '2',
    v_desc, 10000, v_net * 10000,
    0, v_net,
    v_vat_rule_id, v_vat_bps, v_vat,
    v_gl_override_id, false, 0
  );

  UPDATE ledger.ap_inbox_invoices i
     SET supplier_id = v_supplier_id,
         proposed_document_id = v_doc_id,
         status = CASE WHEN i.status = 'INBOX' THEN 'READY_TO_BOOK' ELSE i.status END
   WHERE i.tenant_id = c.tenant_id AND i.id = v_row.id;

  RETURN jsonb_build_object(
    'inbox_id', v_row.id::text,
    'document_id', v_doc_id::text,
    'doc_type', '700',
    'status', 'DRAFT',
    'supplier_id', v_supplier_id::text,
    'allocation_number', v_row.shaam_confirmation_number_full,
    'net_agorot', v_net,
    'vat_agorot', v_vat,
    'total_agorot', v_total,
    'verify_status', v_row.shaam_verify_status,
    'already_converted', false
  );
END;
$function$;

ALTER FUNCTION ledger.gw_ap_inbox_convert_to_draft(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_ap_inbox_convert_to_draft(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_ap_inbox_convert_to_draft(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
