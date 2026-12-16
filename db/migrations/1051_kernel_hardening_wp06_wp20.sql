-- ============================================================================
-- 1051 — Kernel hardening for WP-06..WP-20 (BH-23/40, BH-53/66, BH-93, BH-128, R3):
--   1. digital_delivery_jobs.p_tenant_iso uses scalar sub-select (SELECT ledger.current_tenant_id()).
--   2. Revoke gateway role il_erp_tier3_post from worker_ap_inbox_ingest / worker_ap_inbox_record_verify.
--   3. ledger.can_deliver_digital uses ledger._l6_definer_tenant_id() and refuses NULL/mismatch.
--   4. 8 gw_* functions call ledger.l5_ctx() BEFORE payload validation (BH-66).
--   5. 7 gw_* functions use Israeli date (now() AT TIME ZONE 'Asia/Jerusalem')::date instead of CURRENT_DATE (BH-128).
--   6. Attach trg_00_*_zero_pan (ledger.tg_zero_pan_guard) to 8 WP-06..WP-20 tables (BH-93).
--   7. tg_r3_token_mint_by_approver allows Ring 3 bound-actor mint for APPROVE_RECON_RULE (consistent with APPROVE_PAYMENT_RUN).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- 1. RLS scalar sub-select on ledger.digital_delivery_jobs
DROP POLICY IF EXISTS p_tenant_iso ON ledger.digital_delivery_jobs;
CREATE POLICY p_tenant_iso ON ledger.digital_delivery_jobs
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()));

-- 2. Worker-only privilege boundary on worker_ap_inbox_*
REVOKE EXECUTE ON FUNCTION ledger.worker_ap_inbox_ingest(uuid, jsonb) FROM il_erp_tier3_post;
REVOKE EXECUTE ON FUNCTION ledger.worker_ap_inbox_record_verify(uuid, uuid, text, text, jsonb, text) FROM il_erp_tier3_post;

-- 3. ledger.can_deliver_digital definer tenant guard
CREATE OR REPLACE FUNCTION ledger.can_deliver_digital(p_tenant_id uuid, p_doc_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant     uuid := ledger._l6_definer_tenant_id();
  v_doc            ledger.documents%ROWTYPE;
  v_tenant         ledger.tenants%ROWTYPE;
  v_delivery_mode  text;
  v_req_sig_level  text;
  v_prof           ledger.tenant_signing_profiles%ROWTYPE;
  v_latest_cons    ledger.customer_esign_consents%ROWTYPE;
  v_bad_pay_cnt    integer := 0;
  v_already_issued boolean := false;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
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

-- 4. BH-66 context guard first: ledger.gw_assembly_complete(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_assembly_complete(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_id     uuid;
  v_tok_id uuid;
  v_qty    bigint;
  v_cost   bigint;
  wa       ledger.warehouse_assemblies%ROWTYPE;
BEGIN
  c := ledger.l5_ctx();
  v_id     := NULLIF(p_payload ->> 'assembly_id', '')::uuid;
  v_tok_id := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;
  IF v_id IS NULL OR v_tok_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: assembly_id and approval_token_id are required' USING ERRCODE = 'L5400';
  END IF;
  PERFORM ledger.l6_guard('inventory.post_stock', NULL,
    (SELECT array_agg(x.warehouse_id) FROM ledger.warehouse_assemblies x
      WHERE x.tenant_id = ledger.current_tenant_id() AND x.id = v_id AND x.warehouse_id IS NOT NULL));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  SELECT * INTO wa FROM ledger.warehouse_assemblies x
   WHERE x.tenant_id = c.tenant_id AND x.id = v_id;
  IF wa.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: warehouse assembly %', v_id USING ERRCODE = 'P0002';
  END IF;
  v_qty := COALESCE((p_payload ->> 'actual_qty_scaled4')::bigint, wa.planned_qty_scaled4);

  PERFORM ledger._posting_token_payload_assert(
    c.tenant_id, v_tok_id, 'COMPLETE_ASSEMBLY', wa.id,
    ledger._posting_approval_payload(c.tenant_id, 'COMPLETE_ASSEMBLY', wa.id,
      jsonb_build_object('actual_qty_scaled4', v_qty))
  );

  v_cost := ledger.complete_warehouse_assembly(c.tenant_id, wa.id, v_qty, v_tok_id);

  SELECT * INTO wa FROM ledger.warehouse_assemblies x WHERE x.tenant_id = c.tenant_id AND x.id = v_id;
  RETURN jsonb_build_object(
    'assembly_id', wa.id::text,
    'assembly_no', wa.assembly_no,
    'status', wa.status,
    'actual_qty_scaled4', wa.actual_qty_scaled4,
    'total_components_cost_agorot', v_cost,
    'assembly_je_id', wa.assembly_je_id::text,
    'completed_at', wa.completed_at
  );
END;
$function$;

-- 4. BH-66 context guard first: ledger.gw_assembly_complete_preview(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_assembly_complete_preview(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_id     uuid;
  v_qty    bigint;
  wa       ledger.warehouse_assemblies%ROWTYPE;
  v_pl     jsonb;
BEGIN
  c := ledger.l5_ctx();
  v_id := NULLIF(p_payload ->> 'assembly_id', '')::uuid;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: assembly_id is required' USING ERRCODE = 'L5400';
  END IF;
  PERFORM ledger.l6_guard('inventory.post_stock', NULL,
    (SELECT array_agg(x.warehouse_id) FROM ledger.warehouse_assemblies x
      WHERE x.tenant_id = ledger.current_tenant_id() AND x.id = v_id AND x.warehouse_id IS NOT NULL));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  SELECT * INTO wa FROM ledger.warehouse_assemblies x
   WHERE x.tenant_id = c.tenant_id AND x.id = v_id;
  IF wa.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: warehouse assembly %', v_id USING ERRCODE = 'P0002';
  END IF;
  IF wa.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_STATE: assembly % is %, preview needs DRAFT', wa.assembly_no, wa.status USING ERRCODE = 'L5409';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.warehouse_assembly_lines al
                  WHERE al.tenant_id = c.tenant_id AND al.assembly_id = wa.id) THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_NO_LINES: assembly % has no components', wa.assembly_no USING ERRCODE = 'L5422';
  END IF;

  v_qty := COALESCE((p_payload ->> 'actual_qty_scaled4')::bigint, wa.planned_qty_scaled4);
  IF v_qty IS NULL OR v_qty <= 0 THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_QTY: actual_qty_scaled4 must be positive' USING ERRCODE = 'L5422';
  END IF;

  v_pl := ledger._posting_approval_payload(
    c.tenant_id, 'COMPLETE_ASSEMBLY', wa.id, jsonb_build_object('actual_qty_scaled4', v_qty)
  );
  RETURN ledger._posting_approval_preview_open(
    'COMPLETE_ASSEMBLY', wa.id, v_pl, 0,
    jsonb_build_object(
      'assembly_no', wa.assembly_no,
      'assembly_date', wa.assembly_date,
      'planned_qty_scaled4', wa.planned_qty_scaled4,
      'actual_qty_scaled4', v_qty
    )
  );
END;
$function$;

-- 4. BH-66 context guard first: ledger.gw_import_action_post(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_import_action_post(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_action      TEXT;
  v_case_id     UUID;
  v_tok_id      UUID;
  v_target_id   UUID;
  v_posting_dt  DATE;
  v_ack_bonded  BOOLEAN;
  v_bqty        BIGINT;
  v_bval        BIGINT;
  v_je_id       UUID;
  v_status      TEXT;
BEGIN
  c := ledger.l5_ctx();
  v_action  := ledger._wp19_normalize_action(p_payload ->> 'action_type');
  v_case_id := NULLIF(p_payload ->> 'import_case_id', '')::uuid;
  v_tok_id  := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;

  IF v_action IS NULL OR v_case_id IS NULL OR v_tok_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: action_type, import_case_id, and approval_token_id are required'
      USING ERRCODE = 'L5400';
  END IF;

  IF v_action = 'POST_IMPORT_VAT' THEN
    PERFORM ledger.l6_guard('customs.post_declaration');
  ELSIF v_action = 'RELEASE_BONDED_WAREHOUSE' THEN
    PERFORM ledger.l6_guard('customs.release_bonded');
  ELSE
    PERFORM ledger.l6_guard('import.post_landed_cost');
  END IF;

  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  v_posting_dt := COALESCE(
    NULLIF(p_payload ->> 'posting_date', '')::date,
    (now() AT TIME ZONE 'Asia/Jerusalem')::date
  );

  IF v_action = 'POST_IMPORT_VAT' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'declaration_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: declaration_id is required for POST_IMPORT_VAT' USING ERRCODE = 'L5400';
    END IF;
    v_je_id := ledger.post_import_vat_declaration(
      c.tenant_id, v_target_id, v_tok_id, NULLIF(p_payload ->> 'posting_date', '')::date
    );
    SELECT status INTO v_status FROM ledger.customs_declarations
     WHERE tenant_id = c.tenant_id AND id = v_target_id;

  ELSIF v_action = 'POST_ESTIMATED_LANDED_COST' THEN
    v_target_id := v_case_id;
    PERFORM ledger._posting_token_payload_assert(
      c.tenant_id, v_tok_id, v_action, v_target_id,
      ledger._posting_approval_payload(c.tenant_id, v_action, v_target_id, jsonb_build_object('posting_date', v_posting_dt))
    );
    v_je_id := ledger.post_estimated_landed_cost(c.tenant_id, v_case_id, v_tok_id, v_posting_dt);
    SELECT status INTO v_status FROM ledger.import_cases WHERE tenant_id = c.tenant_id AND id = v_case_id;

  ELSIF v_action = 'RELEASE_BONDED_WAREHOUSE' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'bonded_release_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: bonded_release_id is required for RELEASE_BONDED_WAREHOUSE' USING ERRCODE = 'L5400';
    END IF;
    PERFORM ledger._posting_token_payload_assert(
      c.tenant_id, v_tok_id, v_action, v_target_id,
      ledger._posting_approval_payload(c.tenant_id, v_action, v_target_id, NULL)
    );
    v_je_id := ledger.release_from_bonded_warehouse(c.tenant_id, v_target_id, v_tok_id);
    SELECT status INTO v_status FROM ledger.bonded_warehouse_releases
     WHERE tenant_id = c.tenant_id AND id = v_target_id;

  ELSIF v_action = 'CLOSE_IMPORT_CASE' THEN
    v_target_id  := v_case_id;
    v_ack_bonded := COALESCE((p_payload ->> 'acknowledge_remaining_bonded')::boolean, false);
    SELECT b.remaining_qty_scaled4, b.remaining_value_agorot
      INTO v_bqty, v_bval
      FROM ledger._wp19_case_bonded_remaining(c.tenant_id, v_case_id) b;
    IF v_bqty > 0 AND NOT v_ack_bonded THEN
      RAISE EXCEPTION 'IMPORT_CASE_BONDED_STOCK_REMAINING: import case % still has % scaled4 units (% agorot) in BONDED pool; pass acknowledge_remaining_bonded=true to close',
        v_case_id, v_bqty, v_bval USING ERRCODE = 'L5409';
    END IF;
    PERFORM ledger._posting_token_payload_assert(
      c.tenant_id, v_tok_id, v_action, v_target_id,
      ledger._posting_approval_payload(
        c.tenant_id, v_action, v_target_id,
        jsonb_build_object('posting_date', v_posting_dt, 'acknowledge_remaining_bonded', v_ack_bonded)
      )
    );
    v_je_id := ledger.close_import_case_landed_cost(c.tenant_id, v_case_id, v_tok_id, v_posting_dt);
    SELECT status INTO v_status FROM ledger.import_cases WHERE tenant_id = c.tenant_id AND id = v_case_id;

  ELSIF v_action = 'POST_SUPPLEMENTARY_IMPORT_COST' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'cost_line_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: cost_line_id is required for POST_SUPPLEMENTARY_IMPORT_COST' USING ERRCODE = 'L5400';
    END IF;
    PERFORM ledger._posting_token_payload_assert(
      c.tenant_id, v_tok_id, v_action, v_target_id,
      ledger._posting_approval_payload(c.tenant_id, v_action, v_target_id, jsonb_build_object('posting_date', v_posting_dt))
    );
    v_je_id := ledger.post_supplementary_import_cost(c.tenant_id, v_target_id, v_tok_id, v_posting_dt);
    SELECT status INTO v_status FROM ledger.import_cases WHERE tenant_id = c.tenant_id AND id = v_case_id;
  END IF;

  RETURN jsonb_build_object(
    'action_type', v_action,
    'import_case_id', v_case_id::text,
    'target_id', v_target_id::text,
    'journal_entry_id', v_je_id::text,
    'status', v_status
  );
END;
$function$;

-- 4. BH-66 context guard first: ledger.gw_import_action_preview(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_import_action_preview(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_action      TEXT;
  v_case_id     UUID;
  v_target_id   UUID;
  v_posting_dt  DATE;
  v_ack_bonded  BOOLEAN;
  v_case        ledger.import_cases%ROWTYPE;
  v_rel         ledger.bonded_warehouse_releases%ROWTYPE;
  v_decl        ledger.customs_declarations%ROWTYPE;
  v_cl          ledger.import_case_cost_lines%ROWTYPE;
  v_bqty        BIGINT;
  v_bval        BIGINT;
  v_amt         BIGINT;
  v_cnt         INTEGER;
  v_pl          JSONB;
  v_info        JSONB;
BEGIN
  c := ledger.l5_ctx();
  v_action  := ledger._wp19_normalize_action(p_payload ->> 'action_type');
  v_case_id := NULLIF(p_payload ->> 'import_case_id', '')::uuid;

  IF v_action IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unsupported action_type %', COALESCE(p_payload ->> 'action_type', 'NULL')
      USING ERRCODE = 'L5400';
  END IF;
  IF v_case_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: import_case_id is required' USING ERRCODE = 'L5400';
  END IF;

  IF v_action = 'POST_IMPORT_VAT' THEN
    PERFORM ledger.l6_guard('customs.post_declaration');
  ELSIF v_action = 'RELEASE_BONDED_WAREHOUSE' THEN
    PERFORM ledger.l6_guard('customs.release_bonded');
  ELSE
    PERFORM ledger.l6_guard('import.post_landed_cost');
  END IF;

  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  SELECT * INTO v_case FROM ledger.import_cases WHERE tenant_id = c.tenant_id AND id = v_case_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', v_case_id USING ERRCODE = 'P0002';
  END IF;

  v_posting_dt := COALESCE(
    NULLIF(p_payload ->> 'posting_date', '')::date,
    (now() AT TIME ZONE 'Asia/Jerusalem')::date
  );

  IF v_action = 'POST_IMPORT_VAT' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'declaration_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: declaration_id is required for POST_IMPORT_VAT' USING ERRCODE = 'L5400';
    END IF;
    SELECT * INTO v_decl FROM ledger.customs_declarations
     WHERE tenant_id = c.tenant_id AND id = v_target_id;
    IF NOT FOUND OR v_decl.import_case_id <> v_case_id THEN
      RAISE EXCEPTION 'NOT_FOUND: customs declaration % in case %', v_target_id, v_case_id USING ERRCODE = 'P0002';
    END IF;
    RETURN ledger.import_vat_approval_preview(v_target_id, NULLIF(p_payload ->> 'posting_date', '')::date);

  ELSIF v_action = 'POST_ESTIMATED_LANDED_COST' THEN
    IF ledger._r4b_is_closed(v_case.status) THEN
      RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', v_case.id, v_case.status USING ERRCODE = 'L5409';
    END IF;
    SELECT count(*)::integer, COALESCE(sum(amount_ex_vat_agorot), 0)::bigint
      INTO v_cnt, v_amt
      FROM ledger.import_case_cost_lines
     WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id
       AND cost_stage = 'ESTIMATED_ACCRUAL' AND accrual_je_id IS NULL;
    IF v_cnt = 0 THEN
      RAISE EXCEPTION 'IMPORT_NO_ESTIMATES_TO_POST: case % has no unposted estimates', v_case_id USING ERRCODE = 'L5409';
    END IF;
    v_pl := ledger._posting_approval_payload(
      c.tenant_id, v_action, v_case_id, jsonb_build_object('posting_date', v_posting_dt)
    );
    RETURN ledger._posting_approval_preview_open(
      v_action, v_case_id, v_pl, abs(v_amt),
      jsonb_build_object('import_no', v_case.import_no, 'posting_date', v_posting_dt,
                         'line_count', v_cnt, 'total_estimated_agorot', v_amt)
    );

  ELSIF v_action = 'RELEASE_BONDED_WAREHOUSE' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'bonded_release_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: bonded_release_id is required for RELEASE_BONDED_WAREHOUSE' USING ERRCODE = 'L5400';
    END IF;
    SELECT * INTO v_rel FROM ledger.bonded_warehouse_releases
     WHERE tenant_id = c.tenant_id AND id = v_target_id;
    IF NOT FOUND OR v_rel.import_case_id <> v_case_id THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_NOT_FOUND: %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF v_rel.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_NOT_DRAFT: release % is %', v_rel.release_no, v_rel.status USING ERRCODE = 'L5409';
    END IF;
    IF ledger._r4b_is_closed(v_case.status) THEN
      RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', v_case.id, v_case.status USING ERRCODE = 'L5409';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM ledger.customs_declarations d
       WHERE d.tenant_id = c.tenant_id AND d.bonded_release_id = v_rel.id AND d.status <> 'CANCELLED'
    ) THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_DECL_MISSING: release % has no EX_BOND_RELEASE declaration', v_rel.id
        USING ERRCODE = 'L5409';
    END IF;
    SELECT count(*)::integer INTO v_cnt FROM ledger.bonded_warehouse_release_lines
     WHERE tenant_id = c.tenant_id AND bonded_release_id = v_rel.id;
    IF v_cnt = 0 THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_NO_LINES: release % has no lines', v_rel.id USING ERRCODE = 'L5422';
    END IF;
    v_amt := v_rel.duty_paid_agorot + v_rel.purchase_tax_paid_agorot + v_rel.other_release_costs_agorot;
    v_pl  := ledger._posting_approval_payload(c.tenant_id, v_action, v_rel.id, NULL);
    RETURN ledger._posting_approval_preview_open(
      v_action, v_rel.id, v_pl, v_amt,
      jsonb_build_object('import_no', v_case.import_no, 'release_no', v_rel.release_no,
                         'release_date', v_rel.release_date, 'line_count', v_cnt,
                         'total_release_costs_agorot', v_amt)
    );

  ELSIF v_action = 'CLOSE_IMPORT_CASE' THEN
    IF ledger._r4b_is_closed(v_case.status) THEN
      RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is already %', v_case.id, v_case.status USING ERRCODE = 'L5409';
    END IF;
    IF v_case.status NOT IN ('CLEARED_PROVISIONAL', 'BONDED_STORED') THEN
      RAISE EXCEPTION 'IMPORT_CASE_NOT_CLOSABLE: case % is %', v_case.id, v_case.status USING ERRCODE = 'L5409';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.customs_declarations WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id AND status = 'DRAFT') THEN
      RAISE EXCEPTION 'IMPORT_CASE_DECL_DRAFT: case % has unposted customs declarations', v_case_id USING ERRCODE = 'L5409';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.bonded_warehouse_releases WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id AND status = 'DRAFT') THEN
      RAISE EXCEPTION 'IMPORT_CASE_RELEASE_DRAFT: case % has unreleased bonded releases', v_case_id USING ERRCODE = 'L5409';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.import_case_cost_lines WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id
                  AND cost_stage = 'ESTIMATED_ACCRUAL' AND accrual_je_id IS NULL) THEN
      RAISE EXCEPTION 'IMPORT_CASE_ESTIMATES_UNPOSTED: post the estimates of case % first', v_case_id USING ERRCODE = 'L5409';
    END IF;

    v_ack_bonded := COALESCE((p_payload ->> 'acknowledge_remaining_bonded')::boolean, false);
    SELECT b.remaining_qty_scaled4, b.remaining_value_agorot
      INTO v_bqty, v_bval
      FROM ledger._wp19_case_bonded_remaining(c.tenant_id, v_case_id) b;
    IF v_bqty > 0 AND NOT v_ack_bonded THEN
      RAISE EXCEPTION 'IMPORT_CASE_BONDED_STOCK_REMAINING: import case % still has % scaled4 units (% agorot) in BONDED pool; release bonded stock or pass acknowledge_remaining_bonded=true',
        v_case.import_no, v_bqty, v_bval USING ERRCODE = 'L5409';
    END IF;

    SELECT COALESCE(sum(abs(amount_ex_vat_agorot)), 0)::bigint INTO v_amt
      FROM ledger.import_case_cost_lines
     WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id
       AND cost_stage IN ('ESTIMATED_ACCRUAL', 'ACTUAL_INVOICED');

    v_pl := ledger._posting_approval_payload(
      c.tenant_id, v_action, v_case_id,
      jsonb_build_object('posting_date', v_posting_dt, 'acknowledge_remaining_bonded', v_ack_bonded)
    );
    v_info := jsonb_build_object(
      'import_no', v_case.import_no,
      'posting_date', v_posting_dt,
      'bonded_remaining_qty_scaled4', v_bqty,
      'bonded_remaining_value_agorot', v_bval,
      'acknowledge_remaining_bonded', v_ack_bonded
    );
    IF v_bqty > 0 THEN
      v_info := v_info || jsonb_build_object('warning', 'BONDED_STOCK_REMAINING_ACKNOWLEDGED');
    END IF;
    RETURN ledger._posting_approval_preview_open(v_action, v_case_id, v_pl, v_amt, v_info);

  ELSIF v_action = 'POST_SUPPLEMENTARY_IMPORT_COST' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'cost_line_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: cost_line_id is required for POST_SUPPLEMENTARY_IMPORT_COST' USING ERRCODE = 'L5400';
    END IF;
    SELECT * INTO v_cl FROM ledger.import_case_cost_lines
     WHERE tenant_id = c.tenant_id AND id = v_target_id;
    IF NOT FOUND OR v_cl.import_case_id <> v_case_id THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_NOT_FOUND: %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF v_case.status NOT IN ('CLOSED_FINAL', 'CLOSED_SUPPLEMENTED') THEN
      RAISE EXCEPTION 'IMPORT_COST_SUPPLEMENTARY_NEEDS_CLOSED_CASE: case % is %', v_case.id, v_case.status USING ERRCODE = 'L5409';
    END IF;
    IF v_cl.cost_stage <> 'SUPPLEMENTARY_ACTUAL' THEN
      RAISE EXCEPTION 'IMPORT_COST_NOT_SUPPLEMENTARY: cost line % is %', v_cl.id, v_cl.cost_stage USING ERRCODE = 'L5409';
    END IF;
    IF v_cl.accrual_je_id IS NOT NULL THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_ALREADY_POSTED: cost line % is already posted', v_cl.id USING ERRCODE = 'L5409';
    END IF;
    v_pl := ledger._posting_approval_payload(
      c.tenant_id, v_action, v_cl.id, jsonb_build_object('posting_date', v_posting_dt)
    );
    RETURN ledger._posting_approval_preview_open(
      v_action, v_cl.id, v_pl, abs(v_cl.amount_ex_vat_agorot),
      jsonb_build_object('import_no', v_case.import_no, 'cost_line_id', v_cl.id::text,
                         'posting_date', v_posting_dt, 'amount_ex_vat_agorot', v_cl.amount_ex_vat_agorot)
    );
  END IF;

  RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', v_action USING ERRCODE = 'L5422';
END;
$function$;

-- 4. BH-66 context guard first: ledger.gw_payment_run_submit(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_payment_run_submit(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_run_id   uuid := NULLIF(p_payload ->> 'payment_run_id', '')::uuid;
  v_run      ledger.payment_runs%ROWTYPE;
  v_item_cnt integer;
BEGIN
  c := ledger.l5_ctx();
  IF v_run_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payment_run_id is required' USING ERRCODE = 'L5400';
  END IF;

  PERFORM ledger.l6_guard(
    'payments.prepare_run',
    NULL, NULL, 'PAYMENT_RUN', NULL,
    (SELECT CASE WHEN count(DISTINCT i.supplier_id) = 1 THEN (array_agg(i.supplier_id))[1] END
       FROM ledger.payment_run_items i
      WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = v_run_id)
  );
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  PERFORM ledger.submit_payment_run(c.tenant_id, v_run_id);

  SELECT * INTO v_run
    FROM ledger.payment_runs
   WHERE tenant_id = c.tenant_id AND id = v_run_id;

  SELECT COUNT(*)::int INTO v_item_cnt
    FROM ledger.payment_run_items
   WHERE tenant_id = c.tenant_id AND payment_run_id = v_run_id;

  RETURN jsonb_build_object(
    'payment_run_id',           v_run.id::text,
    'status',                   v_run.status,
    'approval_mode',            v_run.approval_mode,
    'total_gross_agorot',       v_run.total_gross_agorot,
    'total_wht_agorot',         v_run.total_wht_agorot,
    'total_net_payable_agorot', v_run.total_net_payable_agorot,
    'item_count',               v_item_cnt
  );
END;
$function$;

-- 4. BH-66 context guard first: ledger.gw_preview_daily_action(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_preview_daily_action(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_raw_act   text;
  v_act       text;
  v_target_id uuid;
  v_params    jsonb;
  v_doc       ledger.documents%ROWTYPE;
  v_je        ledger.journal_entries%ROWTYPE;
  v_sup       ledger.suppliers%ROWTYPE;
  v_dr        bigint;
  v_cr        bigint;
  v_pl        jsonb;
BEGIN
  c := ledger.l5_ctx();
  v_raw_act   := NULLIF(btrim(p_payload ->> 'action_type'), '');
  v_target_id := NULLIF(p_payload ->> 'target_id', '')::uuid;
  v_params    := COALESCE(p_payload -> 'params', '{}'::jsonb);

  -- Normalize friendly aliases to canonical DB approval_tokens.action_type values
  v_act := CASE v_raw_act
    WHEN 'POST_JOURNAL'                 THEN 'POST_ENTRY'
    WHEN 'CLOSE_ORDER'                  THEN 'CLOSE_ORDER_BALANCE'
    WHEN 'OVERRIDE_UNVERIFIED_SUPPLIER' THEN 'OVERRIDE_AP_UNVERIFIED'
    WHEN 'OVERRIDE_CASH_LAW'            THEN 'OVERRIDE_CASH_UNLINKED'
    ELSE v_raw_act
  END;

  IF v_act IS NULL OR v_act NOT IN (
    'FINALIZE_DOCUMENT', 'POST_ENTRY', 'VOID_ORDER', 'CLOSE_ORDER_BALANCE', 'REVERSE_JOURNAL',
    'OVERRIDE_INV_TIMING_14D', 'OVERRIDE_AP_UNVERIFIED', 'OVERRIDE_WHT_RATE',
    'OVERRIDE_CASH_UNLINKED', 'OVERRIDE_CASH_DEAL_KIND'
  ) THEN
    RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', COALESCE(v_raw_act, 'NULL') USING ERRCODE = 'L5422';
  END IF;

  IF v_target_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: target_id is required' USING ERRCODE = 'L5422';
  END IF;

  -- Permission & tier checks per canonical action type
  IF v_act IN ('FINALIZE_DOCUMENT', 'OVERRIDE_INV_TIMING_14D', 'OVERRIDE_AP_UNVERIFIED',
               'OVERRIDE_CASH_UNLINKED', 'OVERRIDE_CASH_DEAL_KIND') THEN
    PERFORM ledger.l6_guard('docs.finalize_invoice',
      (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      NULL,
      (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id));
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

    SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_target_id;
    IF v_doc.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF v_doc.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', v_target_id, v_doc.status USING ERRCODE = 'L5409';
    END IF;
    v_pl := ledger._posting_approval_payload(c.tenant_id, v_act, v_doc.id, v_params);
    RETURN ledger._posting_approval_preview_open(
      v_act, v_doc.id, v_pl, v_doc.total_inc_vat_agorot,
      jsonb_build_object('doc_type', btrim(v_doc.doc_type), 'total_inc_vat_agorot', v_doc.total_inc_vat_agorot)
    );

  ELSIF v_act = 'VOID_ORDER' THEN
    PERFORM ledger.l6_guard('docs.void_order',
      (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      NULL,
      (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id));
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

    SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_target_id;
    IF v_doc.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF btrim(v_doc.doc_type) NOT IN ('100', '500') THEN
      RAISE EXCEPTION 'VOID_ORDER_INVALID_TYPE: Only orders (100/500) may be voided; got %', btrim(v_doc.doc_type) USING ERRCODE = 'L5422';
    END IF;
    IF v_doc.status <> 'FINALIZED' THEN
      RAISE EXCEPTION 'VOID_ORDER_NOT_FINALIZED: order % is %', v_target_id, v_doc.status USING ERRCODE = 'L5409';
    END IF;
    v_pl := ledger._posting_approval_payload(c.tenant_id, 'VOID_ORDER', v_doc.id, NULL);
    RETURN ledger._posting_approval_preview_open(
      'VOID_ORDER', v_doc.id, v_pl, v_doc.total_inc_vat_agorot,
      jsonb_build_object('doc_type', btrim(v_doc.doc_type), 'doc_no', v_doc.doc_no, 'total_inc_vat_agorot', v_doc.total_inc_vat_agorot)
    );

  ELSIF v_act = 'CLOSE_ORDER_BALANCE' THEN
    PERFORM ledger.l6_guard('docs.close_order_balance',
      (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      NULL,
      (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id));
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

    SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_target_id;
    IF v_doc.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF btrim(v_doc.doc_type) NOT IN ('100', '500') OR v_doc.status <> 'FINALIZED' THEN
      RAISE EXCEPTION 'CLOSE_ORDER_BALANCE_INVALID: Only FINALIZED orders (100/500) support balance closure (got % / %)',
        btrim(v_doc.doc_type), v_doc.status USING ERRCODE = 'L5409';
    END IF;
    v_pl := ledger._posting_approval_payload(c.tenant_id, 'CLOSE_ORDER_BALANCE', v_doc.id, v_params);
    RETURN ledger._posting_approval_preview_open(
      'CLOSE_ORDER_BALANCE', v_doc.id, v_pl, v_doc.total_inc_vat_agorot,
      jsonb_build_object('doc_type', btrim(v_doc.doc_type), 'doc_no', v_doc.doc_no)
    );

  ELSIF v_act = 'POST_ENTRY' THEN
    PERFORM ledger.l6_guard('ledger.post_je');
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

    SELECT * INTO v_je FROM ledger.journal_entries je WHERE je.tenant_id = c.tenant_id AND je.id = v_target_id;
    IF v_je.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: journal entry %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF v_je.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'JOURNAL_NOT_DRAFT: journal entry % is %', v_target_id, v_je.status USING ERRCODE = 'L5409';
    END IF;
    SELECT COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'DEBIT'), 0)::bigint,
           COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'CREDIT'), 0)::bigint
      INTO v_dr, v_cr
      FROM ledger.journal_lines jl
     WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je.id;
    IF v_dr <> v_cr OR v_dr = 0 THEN
      RAISE EXCEPTION 'JOURNAL_UNBALANCED: debit % <> credit % (or zero)', v_dr, v_cr USING ERRCODE = 'L5422';
    END IF;
    v_pl := ledger._posting_approval_payload(c.tenant_id, 'POST_ENTRY', v_je.id, NULL);
    RETURN ledger._posting_approval_preview_open(
      'POST_ENTRY', v_je.id, v_pl, abs(v_dr),
      jsonb_build_object('posting_date', v_je.posting_date, 'total_debit_agorot', v_dr, 'total_credit_agorot', v_cr)
    );

  ELSIF v_act = 'REVERSE_JOURNAL' THEN
    PERFORM ledger.l6_guard('ledger.post_je');
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

    SELECT * INTO v_je FROM ledger.journal_entries je WHERE je.tenant_id = c.tenant_id AND je.id = v_target_id;
    IF v_je.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: journal entry %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF v_je.status <> 'POSTED' THEN
      RAISE EXCEPTION 'JOURNAL_NOT_POSTED: journal entry % is %', v_target_id, v_je.status USING ERRCODE = 'L5409';
    END IF;
    SELECT COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'DEBIT'), 0)::bigint INTO v_dr
      FROM ledger.journal_lines jl
     WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je.id;
    v_pl := ledger._posting_approval_payload(c.tenant_id, 'REVERSE_JOURNAL', v_je.id, v_params);
    RETURN ledger._posting_approval_preview_open(
      'REVERSE_JOURNAL', v_je.id, v_pl, abs(v_dr),
      jsonb_build_object('entry_no', v_je.entry_no, 'orig_posting_date', v_je.posting_date)
    );

  ELSIF v_act = 'OVERRIDE_WHT_RATE' THEN
    PERFORM ledger.l6_guard('ledger.withholding_tax');
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

    SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_target_id;
    IF v_doc.id IS NOT NULL THEN
      IF v_doc.status <> 'DRAFT' THEN
        RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', v_target_id, v_doc.status USING ERRCODE = 'L5409';
      END IF;
      v_pl := ledger._posting_approval_payload(c.tenant_id, 'OVERRIDE_WHT_RATE', v_doc.id, v_params);
      RETURN ledger._posting_approval_preview_open(
        'OVERRIDE_WHT_RATE', v_doc.id, v_pl, v_doc.total_inc_vat_agorot,
        jsonb_build_object('target_kind', 'DOCUMENT', 'doc_type', btrim(v_doc.doc_type))
      );
    ELSE
      SELECT * INTO v_sup FROM ledger.suppliers s WHERE s.tenant_id = c.tenant_id AND s.id = v_target_id;
      IF v_sup.id IS NULL THEN
        RAISE EXCEPTION 'NOT_FOUND: document or supplier %', v_target_id USING ERRCODE = 'P0002';
      END IF;
      v_pl := ledger._posting_approval_payload(c.tenant_id, 'OVERRIDE_WHT_RATE', v_sup.id, v_params);
      RETURN ledger._posting_approval_preview_open(
        'OVERRIDE_WHT_RATE', v_sup.id, v_pl, NULL,
        jsonb_build_object('target_kind', 'SUPPLIER', 'supplier_vat_id', v_sup.vat_id)
      );
    END IF;
  END IF;

  RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', v_act USING ERRCODE = 'L5422';
END;
$function$;

-- 4. BH-66 context guard first: ledger.gw_stock_count_post(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_stock_count_post(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_id     uuid;
  v_tok_id uuid;
  v_je_id  uuid;
  v_sc     ledger.stock_counts%ROWTYPE;
BEGIN
  c := ledger.l5_ctx();
  v_id     := NULLIF(p_payload ->> 'stock_count_id', '')::uuid;
  v_tok_id := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;
  IF v_id IS NULL OR v_tok_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: stock_count_id and approval_token_id are required' USING ERRCODE = 'L5400';
  END IF;
  PERFORM ledger.l6_guard('inventory.post_stock', NULL,
    (SELECT array_agg(sc.warehouse_id) FROM ledger.stock_counts sc
      WHERE sc.tenant_id = ledger.current_tenant_id() AND sc.id = v_id AND sc.warehouse_id IS NOT NULL));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_je_id := ledger.post_stock_count(c.tenant_id, v_id, v_tok_id);

  SELECT * INTO v_sc FROM ledger.stock_counts WHERE tenant_id = c.tenant_id AND id = v_id;
  RETURN jsonb_build_object(
    'stock_count_id', v_sc.id::text,
    'count_no', v_sc.count_no,
    'status', v_sc.status,
    'cutoff_movement_seq', v_sc.cutoff_movement_seq,
    'doc_840_id', v_sc.doc_840_id::text,
    'adjustment_je_id', COALESCE(v_je_id, v_sc.adjustment_je_id)::text,
    'signed_at', v_sc.signed_at
  );
END;
$function$;

-- 4. BH-66 context guard first: ledger.gw_stock_count_preview(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_stock_count_preview(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_id  uuid;
BEGIN
  c := ledger.l5_ctx();
  v_id := NULLIF(p_payload ->> 'stock_count_id', '')::uuid;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: stock_count_id is required' USING ERRCODE = 'L5400';
  END IF;
  PERFORM ledger.l6_guard('inventory.post_stock', NULL,
    (SELECT array_agg(sc.warehouse_id) FROM ledger.stock_counts sc
      WHERE sc.tenant_id = ledger.current_tenant_id() AND sc.id = v_id AND sc.warehouse_id IS NOT NULL));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  RETURN ledger.stock_count_approval_preview(v_id);
END;
$function$;

-- 5. BH-128 Israeli date: ledger.gw_customer_family_discount_upsert(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_customer_family_discount_upsert(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_id              uuid;
  v_customer_id     uuid;
  v_family_id       uuid;
  v_discount_bps    integer;
  v_eff_from        date;
  v_eff_to          date;
  v_is_active       boolean;
  v_existing_id     uuid;
  v_row             ledger.customer_family_discounts%ROWTYPE;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('docs.draft_invoice', NULL, NULL, NULL, NULL, v_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_id           := NULLIF(p_payload ->> 'id', '')::uuid;
  v_family_id    := NULLIF(p_payload ->> 'family_id', '')::uuid;
  v_discount_bps := NULLIF(p_payload ->> 'discount_bps', '')::integer;
  v_eff_from     := COALESCE(NULLIF(p_payload ->> 'effective_from', '')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
  v_eff_to       := NULLIF(p_payload ->> 'effective_to', '')::date;
  v_is_active    := COALESCE((p_payload ->> 'is_active')::boolean, true);

  IF v_id IS NOT NULL THEN
    UPDATE ledger.customer_family_discounts
       SET discount_bps   = COALESCE(v_discount_bps, discount_bps),
           effective_from = COALESCE(NULLIF(p_payload ->> 'effective_from', '')::date, effective_from),
           effective_to   = CASE WHEN p_payload ? 'effective_to' THEN v_eff_to ELSE effective_to END,
           is_active      = COALESCE((p_payload ->> 'is_active')::boolean, is_active)
     WHERE tenant_id = c.tenant_id AND id = v_id
    RETURNING * INTO v_row;
    IF v_row.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: customer_family_discount %', v_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    IF v_customer_id IS NULL OR v_family_id IS NULL OR v_discount_bps IS NULL THEN
      RAISE EXCEPTION 'FAMILY_DISCOUNT_FIELDS_REQUIRED: customer_id, family_id, and discount_bps are required'
        USING ERRCODE = 'L5400';
    END IF;
    IF v_discount_bps < 0 OR v_discount_bps > 10000 THEN
      RAISE EXCEPTION 'INVALID_DISCOUNT_BPS: discount_bps must be between 0 and 10000'
        USING ERRCODE = 'L5400';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ledger.customers cu WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id) THEN
      RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ledger.item_families f WHERE f.tenant_id = c.tenant_id AND f.id = v_family_id) THEN
      RAISE EXCEPTION 'NOT_FOUND: item_family %', v_family_id USING ERRCODE = 'P0002';
    END IF;

    SELECT d.id INTO v_existing_id
      FROM ledger.customer_family_discounts d
     WHERE d.tenant_id = c.tenant_id
       AND d.customer_id = v_customer_id
       AND d.family_id = v_family_id
       AND d.effective_from = v_eff_from
     ORDER BY d.id
     LIMIT 1
     FOR UPDATE;

    IF v_existing_id IS NOT NULL THEN
      UPDATE ledger.customer_family_discounts
         SET discount_bps = v_discount_bps,
             effective_to = v_eff_to,
             is_active    = v_is_active
       WHERE tenant_id = c.tenant_id AND id = v_existing_id
      RETURNING * INTO v_row;
    ELSE
      INSERT INTO ledger.customer_family_discounts (
        tenant_id, customer_id, family_id, discount_bps, effective_from, effective_to, is_active
      )
      VALUES (
        c.tenant_id, v_customer_id, v_family_id, v_discount_bps, v_eff_from, v_eff_to, v_is_active
      )
      RETURNING * INTO v_row;
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'id', v_row.id::text,
    'customer_id', v_row.customer_id::text,
    'family_id', v_row.family_id::text,
    'discount_bps', v_row.discount_bps,
    'effective_from', v_row.effective_from,
    'effective_to', v_row.effective_to,
    'is_active', v_row.is_active
  );
END;
$function$;

-- 5. BH-128 Israeli date: ledger.gw_fx_open_balances(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_fx_open_balances(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_as_of      date;
  v_ccy        char(3);
  v_account_id uuid;
  v_party_kind text;
  v_rows       jsonb;
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  c := ledger.l5_ctx();

  v_as_of := COALESCE(NULLIF(p_payload ->> 'as_of_date', '')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
  v_ccy := NULLIF(UPPER(btrim(p_payload ->> 'currency_code')), '')::char(3);
  v_account_id := NULLIF(p_payload ->> 'account_id', '')::uuid;
  v_party_kind := NULLIF(UPPER(btrim(p_payload ->> 'party_kind')), '');

  WITH gl AS (
    SELECT jl.account_id, jl.fx_currency_code AS ccy,
           CASE jl.side WHEN 'DEBIT' THEN COALESCE(jl.fx_amount_minor, 0) ELSE -COALESCE(jl.fx_amount_minor, 0) END AS fx_amt,
           CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END AS base_amt
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
       AND ga.account_class IN ('ASSET', 'LIABILITY')
       AND ga.subledger_kind NOT IN ('CUSTOMER', 'SUPPLIER')
     WHERE jl.tenant_id = c.tenant_id
       AND jl.fx_currency_code IS NOT NULL
       AND btrim(jl.fx_currency_code) <> 'ILS'
       AND je.posting_date <= v_as_of
  ), ap_docs AS (
    SELECT s.gl_account_id AS account_id, d.currency_code AS ccy, d.fx_total_minor, d.total_inc_vat_agorot,
           (SELECT COALESCE(sum(jl.base_amount_agorot + COALESCE((
                     SELECT sum(rl.allocated_signed_agorot)
                       FROM ledger.reconciliation_lines rl
                       JOIN ledger.reconciliations r
                         ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
                      WHERE rl.tenant_id = jl.tenant_id
                        AND rl.journal_line_id = jl.id
                        AND r.status = 'ACTIVE'
                        AND r.recon_layer = 'INTERNAL'
                        AND r.recon_date <= v_as_of), 0)), 0)
              FROM ledger.journal_entries je
              JOIN ledger.journal_lines jl
                ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
               AND jl.account_id = s.gl_account_id AND jl.side = 'CREDIT'
             WHERE je.tenant_id = d.tenant_id
               AND je.source_doc_id = d.id
               AND je.status = 'POSTED'
               AND je.entry_mode = 'SUPPLIER_INVOICE'
               AND je.posting_date <= v_as_of) AS open_base
      FROM ledger.documents d
      JOIN ledger.suppliers s ON s.tenant_id = d.tenant_id AND s.id = d.supplier_id
     WHERE d.tenant_id = c.tenant_id
       AND d.doc_type = '700'
       AND d.status = 'FINALIZED'
       AND btrim(d.currency_code) <> 'ILS'
       AND d.fx_total_minor IS NOT NULL
       AND d.doc_date <= v_as_of
  ), open_docs AS (
    SELECT x.account_id, x.ccy, x.fx_total_minor, x.line_signed,
           x.line_signed + COALESCE((
             SELECT sum(rl.allocated_signed_agorot)
               FROM ledger.reconciliation_lines rl
               JOIN ledger.reconciliations r
                 ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
              WHERE rl.tenant_id = c.tenant_id
                AND rl.journal_line_id = ANY (x.line_ids)
                AND r.status = 'ACTIVE'
                AND r.recon_layer = 'INTERNAL'
                AND r.recon_date <= v_as_of), 0) AS open_signed
      FROM (
        SELECT cp.gl_account_id AS account_id,
               d.currency_code AS ccy,
               abs(d.fx_total_minor) AS fx_total_minor,
               sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) AS line_signed,
               array_agg(jl.id) AS line_ids
          FROM ledger.documents d
          JOIN LATERAL (
            SELECT cu.gl_account_id FROM ledger.customers cu
             WHERE cu.tenant_id = d.tenant_id AND cu.id = d.customer_id AND d.doc_type <> '710'
            UNION ALL
            SELECT su.gl_account_id FROM ledger.suppliers su
             WHERE su.tenant_id = d.tenant_id AND su.id = d.supplier_id AND d.doc_type = '710'
          ) cp ON true
          JOIN ledger.journal_entries je
            ON je.tenant_id = d.tenant_id AND je.source_doc_id = d.id
           AND je.status = 'POSTED'
           AND je.entry_mode IN ('SALES_INVOICE', 'SALES_CREDIT', 'SUPPLIER_CREDIT')
           AND je.posting_date <= v_as_of
          JOIN ledger.journal_lines jl
            ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
           AND jl.account_id = cp.gl_account_id
         WHERE d.tenant_id = c.tenant_id
           AND d.status = 'FINALIZED'
           AND d.doc_type IN ('305', '310', '330', '331', '340', '345', '710')
           AND btrim(d.currency_code) <> 'ILS'
           AND d.fx_total_minor IS NOT NULL
           AND d.doc_date <= v_as_of
         GROUP BY cp.gl_account_id, d.id, d.currency_code, d.fx_total_minor
      ) x
  ), bal AS (
    SELECT account_id, ccy,
           sum(fx_amt)::bigint AS open_fx_minor,
           sum(base_amt)::bigint AS open_base_agorot
      FROM (
        SELECT account_id, ccy, fx_amt, base_amt FROM gl
        UNION ALL
        SELECT account_id, ccy,
               -ledger.round_half_up_div(fx_total_minor::numeric * open_base::numeric, total_inc_vat_agorot::numeric),
               -open_base
          FROM ap_docs
         WHERE open_base <> 0 AND total_inc_vat_agorot > 0
        UNION ALL
        SELECT account_id, ccy,
               ledger.round_half_up_div(fx_total_minor::numeric * open_signed::numeric, abs(line_signed)::numeric),
               open_signed
          FROM open_docs
         WHERE open_signed <> 0 AND line_signed <> 0
      ) u
     GROUP BY account_id, ccy
  ), enriched AS (
    SELECT b.account_id,
           ga.account_no,
           ga.account_name,
           CASE
             WHEN cust.id IS NOT NULL THEN 'CUSTOMER'
             WHEN supp.id IS NOT NULL THEN 'SUPPLIER'
             ELSE 'ACCOUNT'
           END AS party_kind,
           COALESCE(cust.id, supp.id) AS party_id,
           COALESCE(cust.legal_name, supp.legal_name, ga.account_name) AS party_name,
           b.ccy,
           b.open_fx_minor,
           b.open_base_agorot,
           lr.rate_micros AS latest_rate_micros,
           lr.rate_unit AS latest_rate_unit,
           lr.rate_date AS latest_rate_date
      FROM bal b
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = c.tenant_id AND ga.id = b.account_id
      LEFT JOIN ledger.customers cust
        ON cust.tenant_id = c.tenant_id AND cust.gl_account_id = b.account_id
      LEFT JOIN ledger.suppliers supp
        ON supp.tenant_id = c.tenant_id AND supp.gl_account_id = b.account_id
      LEFT JOIN LATERAL (
        SELECT r.rate_micros, r.rate_unit, r.rate_date
          FROM ledger.fx_rates r
         WHERE r.tenant_id = c.tenant_id
           AND r.from_currency = b.ccy
           AND r.to_currency = 'ILS'
           AND r.rate_date <= v_as_of
         ORDER BY r.rate_date DESC, CASE r.source WHEN 'BOI_OFFICIAL' THEN 0 ELSE 1 END ASC
         LIMIT 1
      ) lr ON true
     WHERE (b.open_fx_minor <> 0 OR b.open_base_agorot <> 0)
       AND (v_ccy IS NULL OR b.ccy = v_ccy)
       AND (v_account_id IS NULL OR b.account_id = v_account_id)
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'account_id', e.account_id::text,
           'account_no', e.account_no,
           'account_name', e.account_name,
           'party_kind', e.party_kind,
           'party_id', e.party_id::text,
           'party_name', e.party_name,
           'currency_code', btrim(e.ccy),
           'open_fx_minor', e.open_fx_minor,
           'open_base_agorot', e.open_base_agorot,
           'latest_rate_micros', e.latest_rate_micros,
           'latest_rate_unit', e.latest_rate_unit,
           'latest_rate_date', e.latest_rate_date
         ) ORDER BY e.account_no, e.ccy), '[]'::jsonb)
    INTO v_rows
    FROM enriched e
   WHERE v_party_kind IS NULL OR e.party_kind = v_party_kind;

  RETURN jsonb_build_object(
    'as_of_date', v_as_of,
    'balances', v_rows,
    'count', jsonb_array_length(v_rows)
  );
END;
$function$;

-- 5. BH-128 Israeli date: ledger.gw_inventory_m100_feed(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_inventory_m100_feed(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_fy_id    uuid;
  v_tax_year integer;
  v_start    date;
  v_end      date;
  v_rows     jsonb;
  v_cnt      integer;
  v_total    bigint;
BEGIN
  PERFORM ledger.l6_guard('inventory.read');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER1_RO', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_fy_id    := NULLIF(p_payload ->> 'fiscal_year_id', '')::uuid;
  v_tax_year := (p_payload ->> 'tax_year')::integer;
  v_start    := NULLIF(p_payload ->> 'date_from', '')::date;
  v_end      := NULLIF(p_payload ->> 'date_to', '')::date;

  IF v_fy_id IS NOT NULL THEN
    SELECT fy.start_date, fy.end_date, fy.tax_year INTO v_start, v_end, v_tax_year
      FROM ledger.fiscal_years fy
     WHERE fy.tenant_id = c.tenant_id AND fy.id = v_fy_id;
    IF v_end IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: fiscal year %', v_fy_id USING ERRCODE = 'P0002';
    END IF;
  ELSIF v_tax_year IS NOT NULL THEN
    SELECT fy.id, fy.start_date, fy.end_date INTO v_fy_id, v_start, v_end
      FROM ledger.fiscal_years fy
     WHERE fy.tenant_id = c.tenant_id AND fy.tax_year = v_tax_year;
    IF v_end IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: fiscal year %', v_tax_year USING ERRCODE = 'P0002';
    END IF;
  ELSIF v_start IS NOT NULL AND v_end IS NOT NULL THEN
    IF v_start > v_end THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: date_from must be <= date_to' USING ERRCODE = 'L5400';
    END IF;
  ELSE
    SELECT fy.id, fy.start_date, fy.end_date, fy.tax_year INTO v_fy_id, v_start, v_end, v_tax_year
      FROM ledger.fiscal_years fy
     WHERE fy.tenant_id = c.tenant_id
     ORDER BY ((now() AT TIME ZONE 'Asia/Jerusalem')::date BETWEEN fy.start_date AND fy.end_date) DESC, fy.end_date DESC
     LIMIT 1;
    IF v_end IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: no fiscal year configured for tenant' USING ERRCODE = 'P0002';
    END IF;
  END IF;

  WITH mv AS (
    SELECT m.item_id,
           COALESCE(sum(m.qty_delta_scaled4) FILTER (
             WHERE m.movement_date < v_start
                OR (m.movement_date = v_start AND m.movement_kind = 'OPENING_800')
           ), 0)::bigint AS opening_qty_scaled4,
           COALESCE(sum(m.qty_delta_scaled4) FILTER (
             WHERE m.movement_date BETWEEN v_start AND v_end
               AND m.qty_delta_scaled4 > 0
               AND NOT (m.movement_date = v_start AND m.movement_kind = 'OPENING_800')
           ), 0)::bigint AS total_in_qty_scaled4,
           COALESCE(sum(-m.qty_delta_scaled4) FILTER (
             WHERE m.movement_date BETWEEN v_start AND v_end
               AND m.qty_delta_scaled4 < 0
           ), 0)::bigint AS total_out_qty_scaled4
      FROM ledger.inventory_movements m
     WHERE m.tenant_id = c.tenant_id
       AND m.valuation_pool IN ('NON_BONDED', 'BONDED')
       AND m.movement_date <= v_end
     GROUP BY m.item_id
  ),
  val_raw AS (
    SELECT v.item_id, v.valuation_pool, v.qty_scaled4, v.total_value_agorot
      FROM ledger.inventory_valuation_asof(c.tenant_id, v_end) v
  ),
  val_agg AS (
    SELECT vr.item_id,
           COALESCE(sum(vr.total_value_agorot), 0)::bigint AS closing_value_agorot,
           COALESCE(max(CASE WHEN vr.valuation_pool = 'NON_BONDED' AND vr.qty_scaled4 > 0 AND vr.total_value_agorot > 0
                             THEN ledger._r4a_rdiv(vr.total_value_agorot::numeric * 10000, vr.qty_scaled4)
                             ELSE 0 END), 0)::bigint AS unit_cost_agorot,
           COALESCE(max(CASE WHEN vr.valuation_pool = 'BONDED' AND vr.qty_scaled4 > 0 AND vr.total_value_agorot > 0
                             THEN ledger._r4a_rdiv(vr.total_value_agorot::numeric * 10000, vr.qty_scaled4)
                             ELSE 0 END), 0)::bigint AS bonded_unit_cost_agorot
      FROM val_raw vr
     GROUP BY vr.item_id
  ),
  feed AS (
    SELECT i.id AS item_id,
           i.internal_sku AS catalog_sku,
           COALESCE(i.universal_barcode, '') AS universal_barcode,
           COALESCE(i.supplier_sku, '') AS supplier_sku,
           i.item_name,
           COALESCE(f.family_code, '') AS category_code,
           COALESCE(f.family_name, '') AS category_desc,
           i.base_uom AS uom_name,
           mv.opening_qty_scaled4,
           ledger._r4a_rdiv(mv.opening_qty_scaled4::numeric, 100) AS opening_qty_scaled2,
           mv.total_in_qty_scaled4,
           ledger._r4a_rdiv(mv.total_in_qty_scaled4::numeric, 100) AS total_in_qty_scaled2,
           mv.total_out_qty_scaled4,
           ledger._r4a_rdiv(mv.total_out_qty_scaled4::numeric, 100) AS total_out_qty_scaled2,
           (mv.opening_qty_scaled4 + mv.total_in_qty_scaled4 - mv.total_out_qty_scaled4)::bigint AS closing_qty_scaled4,
           ledger._r4a_rdiv((mv.opening_qty_scaled4 + mv.total_in_qty_scaled4 - mv.total_out_qty_scaled4)::numeric, 100) AS closing_qty_scaled2,
           COALESCE(va.unit_cost_agorot, 0)::bigint AS unit_cost_agorot,
           COALESCE(va.bonded_unit_cost_agorot, 0)::bigint AS bonded_unit_cost_agorot,
           COALESCE(va.closing_value_agorot, 0)::bigint AS closing_value_agorot
      FROM mv
      JOIN ledger.items i ON i.tenant_id = c.tenant_id AND i.id = mv.item_id
      LEFT JOIN ledger.item_families f ON f.tenant_id = i.tenant_id AND f.id = i.family_id
      LEFT JOIN val_agg va ON va.item_id = mv.item_id
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'item_id', item_id::text,
           'catalog_sku', catalog_sku,
           'universal_barcode', universal_barcode,
           'supplier_sku', supplier_sku,
           'item_name', item_name,
           'category_code', category_code,
           'category_desc', category_desc,
           'uom_name', uom_name,
           'opening_qty_scaled4', opening_qty_scaled4,
           'opening_qty_scaled2', opening_qty_scaled2,
           'total_in_qty_scaled4', total_in_qty_scaled4,
           'total_in_qty_scaled2', total_in_qty_scaled2,
           'total_out_qty_scaled4', total_out_qty_scaled4,
           'total_out_qty_scaled2', total_out_qty_scaled2,
           'closing_qty_scaled4', closing_qty_scaled4,
           'closing_qty_scaled2', closing_qty_scaled2,
           'unit_cost_agorot', unit_cost_agorot,
           'bonded_unit_cost_agorot', bonded_unit_cost_agorot,
           'closing_value_agorot', closing_value_agorot
         ) ORDER BY catalog_sku), '[]'::jsonb),
         count(*)::integer,
         COALESCE(sum(closing_value_agorot), 0)::bigint
    INTO v_rows, v_cnt, v_total
    FROM feed;

  RETURN jsonb_build_object(
    'fiscal_year_id', v_fy_id::text,
    'tax_year', v_tax_year,
    'date_from', v_start,
    'date_to', v_end,
    'item_count', v_cnt,
    'total_closing_value_agorot', v_total,
    'rows', v_rows
  );
END;
$function$;

-- 5. BH-128 Israeli date: ledger.gw_inventory_valuation_asof(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_inventory_valuation_asof(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c         ledger.request_context;
  v_as_of   date;
  v_item_id uuid;
  v_pool    text;
  v_rows    jsonb;
  v_total   bigint;
  v_cnt     integer;
BEGIN
  PERFORM ledger.l6_guard('inventory.read');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER1_RO', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_as_of   := COALESCE(NULLIF(p_payload ->> 'as_of', '')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
  v_item_id := NULLIF(p_payload ->> 'item_id', '')::uuid;
  v_pool    := NULLIF(p_payload ->> 'valuation_pool', '');

  WITH vals AS (
    SELECT v.item_id,
           i.internal_sku,
           i.item_name,
           i.base_uom,
           v.valuation_pool,
           v.qty_scaled4,
           v.unit_cost_micros,
           v.total_value_agorot
      FROM ledger.inventory_valuation_asof(c.tenant_id, v_as_of) v
      JOIN ledger.items i ON i.tenant_id = c.tenant_id AND i.id = v.item_id
     WHERE (v_item_id IS NULL OR v.item_id = v_item_id)
       AND (v_pool IS NULL OR v.valuation_pool = v_pool)
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'item_id', item_id::text,
           'internal_sku', internal_sku,
           'item_name', item_name,
           'uom_name', base_uom,
           'valuation_pool', valuation_pool,
           'qty_scaled4', qty_scaled4,
           'unit_cost_micros', unit_cost_micros,
           'total_value_agorot', total_value_agorot
         ) ORDER BY internal_sku, valuation_pool), '[]'::jsonb),
         COALESCE(sum(total_value_agorot), 0)::bigint,
         count(*)::integer
    INTO v_rows, v_total, v_cnt
    FROM vals;

  RETURN jsonb_build_object(
    'as_of', v_as_of,
    'item_count', v_cnt,
    'total_value_agorot', v_total,
    'rows', v_rows
  );
END;
$function$;

-- 5. BH-128 Israeli date: ledger.gw_master_vat_rule_upsert(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_master_vat_rule_upsert(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_id         uuid := NULLIF(p_payload ->> 'id', '')::uuid;
  v_code       text := NULLIF(btrim(p_payload ->> 'rule_code'), '');
  v_desc       text := NULLIF(btrim(p_payload ->> 'description'), '');
  v_dir        text := NULLIF(btrim(p_payload ->> 'direction'), '');
  v_eff_from   date := NULLIF(p_payload ->> 'effective_from', '')::date;
  v_eff_to     date := NULLIF(p_payload ->> 'effective_to', '')::date;
  v_existing   ledger.vat_rules%ROWTYPE;
  v_row        ledger.vat_rules%ROWTYPE;
  v_is_create  boolean := false;
  v_event_type text;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_existing
      FROM ledger.vat_rules
     WHERE tenant_id = c.tenant_id AND id = v_id
     FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'VAT_RULE_NOT_FOUND: vat_rule % does not exist in this tenant', v_id
        USING ERRCODE = 'L5404';
    END IF;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    -- trg_vat_rules_guard blocks modifying rate/fraction/direction/pcn874 after POSTED usage.
    UPDATE ledger.vat_rules
       SET rule_code              = COALESCE(v_code, rule_code),
           description            = COALESCE(v_desc, description),
           direction              = COALESCE(v_dir, direction),
           effective_from         = COALESCE(v_eff_from, effective_from),
           effective_to           = CASE WHEN p_payload ? 'effective_to' THEN v_eff_to ELSE effective_to END,
           statutory_rate_bps     = COALESCE((p_payload ->> 'statutory_rate_bps')::int, statutory_rate_bps),
           deductible_num         = COALESCE((p_payload ->> 'deductible_num')::smallint, deductible_num),
           deductible_den         = COALESCE((p_payload ->> 'deductible_den')::smallint, deductible_den),
           report_in_pcn874       = COALESCE((p_payload ->> 'report_in_pcn874')::boolean, report_in_pcn874),
           pcn874_tx_type         = CASE WHEN p_payload ? 'pcn874_tx_type' THEN NULLIF(btrim(p_payload ->> 'pcn874_tx_type'), '')::char(1) ELSE pcn874_tx_type END,
           default_input_category = CASE WHEN p_payload ? 'default_input_category' THEN NULLIF(btrim(p_payload ->> 'default_input_category'), '') ELSE default_input_category END
     WHERE tenant_id = c.tenant_id AND id = v_existing.id
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_VAT_RULE_UPDATED';
  ELSE
    v_is_create := true;
    IF v_code IS NULL OR v_desc IS NULL OR v_dir IS NULL OR NOT (p_payload ? 'statutory_rate_bps') THEN
      RAISE EXCEPTION 'VAT_RULE_FIELDS_REQUIRED: rule_code, description, direction, and statutory_rate_bps are required'
        USING ERRCODE = 'L5400';
    END IF;

    INSERT INTO ledger.vat_rules (
      tenant_id, rule_code, description, direction,
      effective_from, effective_to, statutory_rate_bps,
      deductible_num, deductible_den, report_in_pcn874,
      pcn874_tx_type, default_input_category
    ) VALUES (
      c.tenant_id, v_code, v_desc, v_dir,
      COALESCE(v_eff_from, (now() AT TIME ZONE 'Asia/Jerusalem')::date), v_eff_to,
      (p_payload ->> 'statutory_rate_bps')::int,
      COALESCE((p_payload ->> 'deductible_num')::smallint, 1),
      COALESCE((p_payload ->> 'deductible_den')::smallint, 1),
      COALESCE((p_payload ->> 'report_in_pcn874')::boolean, true),
      NULLIF(btrim(p_payload ->> 'pcn874_tx_type'), '')::char(1),
      NULLIF(btrim(p_payload ->> 'default_input_category'), '')
    )
    RETURNING * INTO v_row;

    v_event_type := 'MASTER_VAT_RULE_CREATED';
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    v_event_type,
    'vat_rules',
    v_row.id,
    c.actor_user_id,
    NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object(
      'rule_code',          v_row.rule_code,
      'direction',          v_row.direction,
      'statutory_rate_bps', v_row.statutory_rate_bps,
      'pcn874_tx_type',     NULLIF(btrim(v_row.pcn874_tx_type), ''),
      'created',            v_is_create
    )
  );

  RETURN jsonb_build_object(
    'id',                     v_row.id::text,
    'rule_code',              v_row.rule_code,
    'description',            v_row.description,
    'direction',              v_row.direction,
    'effective_from',         v_row.effective_from,
    'effective_to',           v_row.effective_to,
    'statutory_rate_bps',     v_row.statutory_rate_bps,
    'deductible_num',         v_row.deductible_num,
    'deductible_den',         v_row.deductible_den,
    'report_in_pcn874',       v_row.report_in_pcn874,
    'pcn874_tx_type',         NULLIF(btrim(v_row.pcn874_tx_type), ''),
    'default_input_category', v_row.default_input_category,
    'created',                v_is_create
  );
END;
$function$;

-- 5. BH-128 Israeli date: ledger.gw_price_list_upsert(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_price_list_upsert(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_id              uuid;
  v_code            text;
  v_name            text;
  v_kind            text;
  v_currency        char(3);
  v_inc_vat         boolean;
  v_eff_from        date;
  v_eff_to          date;
  v_is_active       boolean;
  v_is_b2c          boolean;
  v_row             ledger.price_lists%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_id        := NULLIF(p_payload ->> 'id', '')::uuid;
  v_code      := NULLIF(btrim(p_payload ->> 'price_list_code'), '');
  v_name      := NULLIF(btrim(p_payload ->> 'price_list_name'), '');
  v_kind      := COALESCE(NULLIF(p_payload ->> 'list_kind', ''), 'SALES');
  v_currency  := COALESCE(NULLIF(p_payload ->> 'currency_code', ''), 'ILS')::char(3);
  v_inc_vat   := COALESCE((p_payload ->> 'prices_include_vat')::boolean, false);
  v_eff_from  := COALESCE(NULLIF(p_payload ->> 'effective_from', '')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
  v_eff_to    := NULLIF(p_payload ->> 'effective_to', '')::date;
  v_is_active := COALESCE((p_payload ->> 'is_active')::boolean, true);
  v_is_b2c    := COALESCE((p_payload ->> 'is_b2c_consumer')::boolean, false);

  IF v_id IS NOT NULL THEN
    UPDATE ledger.price_lists
       SET price_list_code    = COALESCE(v_code, price_list_code),
           price_list_name    = COALESCE(v_name, price_list_name),
           list_kind          = COALESCE(NULLIF(p_payload ->> 'list_kind', ''), list_kind),
           currency_code      = COALESCE(NULLIF(p_payload ->> 'currency_code', '')::char(3), currency_code),
           prices_include_vat = COALESCE((p_payload ->> 'prices_include_vat')::boolean, prices_include_vat),
           effective_from     = COALESCE(NULLIF(p_payload ->> 'effective_from', '')::date, effective_from),
           effective_to       = CASE WHEN p_payload ? 'effective_to' THEN v_eff_to ELSE effective_to END,
           is_active          = COALESCE((p_payload ->> 'is_active')::boolean, is_active),
           is_b2c_consumer    = COALESCE((p_payload ->> 'is_b2c_consumer')::boolean, is_b2c_consumer)
     WHERE tenant_id = c.tenant_id AND id = v_id
    RETURNING * INTO v_row;
    IF v_row.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: price_list %', v_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    IF v_code IS NULL OR v_name IS NULL THEN
      RAISE EXCEPTION 'PRICE_LIST_FIELDS_REQUIRED: price_list_code and price_list_name are required'
        USING ERRCODE = 'L5400';
    END IF;
    INSERT INTO ledger.price_lists (
      tenant_id, price_list_code, price_list_name, list_kind, currency_code,
      prices_include_vat, effective_from, effective_to, is_active, is_b2c_consumer
    )
    VALUES (
      c.tenant_id, v_code, v_name, v_kind, v_currency,
      v_inc_vat, v_eff_from, v_eff_to, v_is_active, v_is_b2c
    )
    ON CONFLICT (tenant_id, price_list_code, effective_from) DO UPDATE
       SET price_list_name    = EXCLUDED.price_list_name,
           list_kind          = EXCLUDED.list_kind,
           currency_code      = EXCLUDED.currency_code,
           prices_include_vat = EXCLUDED.prices_include_vat,
           effective_to       = EXCLUDED.effective_to,
           is_active          = EXCLUDED.is_active,
           is_b2c_consumer    = EXCLUDED.is_b2c_consumer
    RETURNING * INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'id', v_row.id::text,
    'price_list_code', v_row.price_list_code,
    'price_list_name', v_row.price_list_name,
    'list_kind', v_row.list_kind,
    'currency_code', btrim(v_row.currency_code),
    'prices_include_vat', v_row.prices_include_vat,
    'effective_from', v_row.effective_from,
    'effective_to', v_row.effective_to,
    'is_active', v_row.is_active,
    'is_b2c_consumer', v_row.is_b2c_consumer
  );
END;
$function$;

-- 5. BH-128 Israeli date: ledger.gw_resolve_item_price(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_resolve_item_price(p_payload jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid;
  v_item_id     uuid;
  v_date        date;
  v_qty         bigint;
  v_uom         text;
  v_res         RECORD;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('pricing.read', NULL, NULL, NULL, NULL, v_customer_id);
  c := ledger.l5_ctx();

  v_item_id := NULLIF(p_payload ->> 'item_id', '')::uuid;
  v_date    := COALESCE(NULLIF(p_payload ->> 'date', '')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
  v_qty     := COALESCE(NULLIF(p_payload ->> 'quantity_scaled4', '')::bigint, 10000);
  v_uom     := NULLIF(btrim(p_payload ->> 'uom_name'), '');

  IF v_item_id IS NULL THEN
    RAISE EXCEPTION 'ITEM_ID_REQUIRED: item_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT * INTO v_res
    FROM ledger.resolve_item_price(c.tenant_id, v_customer_id, v_item_id, v_date, v_qty, v_uom);

  RETURN jsonb_build_object(
    'item_id', v_item_id::text,
    'customer_id', v_customer_id::text,
    'date', v_date,
    'quantity_scaled4', v_qty,
    'uom_name', v_uom,
    'list_price_micros', v_res.list_price_micros,
    'discount_bps', v_res.discount_bps,
    'unit_price_micros', v_res.unit_price_micros,
    'net_unit_price_micros', v_res.unit_price_micros,
    'price_source', v_res.price_source,
    'source_id', v_res.source_id::text,
    'price_list_id', v_res.price_list_id::text,
    'currency_code', CASE WHEN v_res.currency_code IS NOT NULL THEN btrim(v_res.currency_code) ELSE NULL END
  );
END;
$function$;

-- 6. BH-93 Zero-PAN triggers on WP-06..WP-20 tables
DROP TRIGGER IF EXISTS trg_00_bank_feed_batches_zero_pan ON ledger.bank_feed_batches;
CREATE TRIGGER trg_00_bank_feed_batches_zero_pan BEFORE INSERT OR UPDATE ON ledger.bank_feed_batches FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
DROP TRIGGER IF EXISTS trg_00_business_calendar_zero_pan ON ledger.business_calendar;
CREATE TRIGGER trg_00_business_calendar_zero_pan BEFORE INSERT OR UPDATE ON ledger.business_calendar FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
DROP TRIGGER IF EXISTS trg_00_digital_delivery_jobs_zero_pan ON ledger.digital_delivery_jobs;
CREATE TRIGGER trg_00_digital_delivery_jobs_zero_pan BEFORE INSERT OR UPDATE ON ledger.digital_delivery_jobs FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
DROP TRIGGER IF EXISTS trg_00_import_cases_zero_pan ON ledger.import_cases;
CREATE TRIGGER trg_00_import_cases_zero_pan BEFORE INSERT OR UPDATE ON ledger.import_cases FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
DROP TRIGGER IF EXISTS trg_00_import_cost_allocations_zero_pan ON ledger.import_cost_allocations;
CREATE TRIGGER trg_00_import_cost_allocations_zero_pan BEFORE INSERT OR UPDATE ON ledger.import_cost_allocations FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
DROP TRIGGER IF EXISTS trg_00_periodic_inventory_closings_zero_pan ON ledger.periodic_inventory_closings;
CREATE TRIGGER trg_00_periodic_inventory_closings_zero_pan BEFORE INSERT OR UPDATE ON ledger.periodic_inventory_closings FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
DROP TRIGGER IF EXISTS trg_00_shaam_oauth_tokens_zero_pan ON ledger.shaam_oauth_tokens;
CREATE TRIGGER trg_00_shaam_oauth_tokens_zero_pan BEFORE INSERT OR UPDATE ON ledger.shaam_oauth_tokens FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
DROP TRIGGER IF EXISTS trg_00_stock_count_reconciliations_zero_pan ON ledger.stock_count_reconciliations;
CREATE TRIGGER trg_00_stock_count_reconciliations_zero_pan BEFORE INSERT OR UPDATE ON ledger.stock_count_reconciliations FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();

-- 7. Ring 3 bound-actor compatibility for APPROVE_RECON_RULE
CREATE OR REPLACE FUNCTION ledger.tg_r3_token_mint_by_approver()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  IF NEW.action_type IN (
       'APPROVE_SUPPLIER_BANK_CHANGE',
       'APPROVE_FX_REVAL', 'VOID_FX_REVAL',
       'APPROVE_PAYMENT_RUN', 'APPROVE_MASAV_DEBIT_RUN',
       'MANUAL_BANK_MATCH_OVERRIDE',
       'APPROVE_RECON_RULE'
     ) AND NEW.approved_via_console_session_id IS NOT NULL THEN
    c := ledger.l5_current_context();
    IF current_user <> 'il_erp_guard' OR c.xid IS NULL OR c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION'
       OR c.credential_id IS DISTINCT FROM NEW.approved_via_console_session_id
       OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: % approval can only be minted by its approver''s own console session', NEW.action_type
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW.action_type IN ('APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE','APPROVE_PAYMENT_RUN',
       'DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN','SETTLE_PAYMENT_RUN','APPROVE_FX_REVAL',
       'VOID_FX_REVAL','OVERRIDE_RESTRICTED_ACCOUNT','MANUAL_BANK_MATCH_OVERRIDE',
       'LINK_NON_BUSINESS_BANK_ACCOUNT','DECIDE_FEED_OVERLAP','APPROVE_RECON_RULE','VOID_MASAV_BATCH',
       'REVERSE_WHT_CROSS_YEAR','CREATE_RECON','CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON',
       'POST_TAX_ADVANCE_ACCRUAL','APPROVE_DUPLICATE_SUPPLIER_VAT','SOLO_OWNER_STEPUP','APPROVE_MASAV_DEBIT_RUN')
     AND NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
    RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
      USING ERRCODE = '42501';
  END IF;
  IF NEW.action_type IN ('MANAGE_WEBHOOK','MATCH_AR_PAYMENT','POST_LOAN_DRAWDOWN') THEN
    c := ledger.l5_current_context();
    IF c.xid IS NOT NULL AND c.credential_kind = 'CONSOLE_SESSION' THEN
      IF NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
        RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Layer 5 approval token can only be minted by its approver''s own console session'
          USING ERRCODE = '42501';
      END IF;
    ELSIF NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  IF COALESCE(ledger._approval_action_registered(NEW.action_type), false) AND NEW.action_type <> 'APPROVE_RECON_RULE' THEN
    c := ledger.l5_current_context();
    IF c.xid IS NULL OR c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION' OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a registry-governed approval token can only be minted by its approver''s own console session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;
