-- ============================================================================
-- 0940 — BH-138: the allocation decision token (SHAAM_DECISION) is consumed with the approval rules of
-- ledger._r3_consume_token.                                                                         C-17, C-15
--
-- Defect. ledger._r2_record_shaam_outcome_core (record_shaam_outcome with DECISION_CANCEL / _CONTINUE /
-- _FURTHER_OBJECTION) and ledger.reissue_reverse_charge_action3 consumed the SHAAM_DECISION token with an inline SELECT
-- that checked only the action type, the target, the expiry and the single use. Migration 0880 gave this token a console
-- path (shaam_decision_approval_preview -> mint_approval_token), so on a tenant that is not in solo owner mode:
--   (1) the user who approved the decision in the console could run it himself (approver = actor);
--   (2) a token of an approver who was later deactivated could still be run.
-- The other approval paths of 0880 (import VAT, stock count, periodic close) refuse both, because they call
-- ledger._r3_consume_token (0240, solo exception 0440).
--
-- Fix. New helper ledger._shaam_decision_consume_token replaces the inline "UPDATE ... SET consumed_at" of both functions.
-- It calls ledger._r3_consume_token(tenant, token, 'SHAAM_DECISION', document, acting user) unchanged, so this path has
-- the same rules and codes (SQLSTATE 42501):
--   R3_SELF_APPROVAL      the approver is the acting user, except the solo owner's own SOLO_OWNER_STEPUP console approval
--   R3_APPROVER_INVALID   the approver is not an active, non-system OWNER / BOOKKEEPER
--   R3_SOLO_STEPUP_DENIED a SOLO_OWNER_STEPUP token on a DUAL tenant (the inline check refuses that action type first)
--   APPROVAL_PERMISSION_DENIED (L5403) the approver no longer holds a permission that approves SHAAM_DECISION
-- The acting user is the actor that ledger.l6_guard checked for this call: the authenticated actor of the gateway request,
-- else the actor of a session bound by bind_authenticated_session, else p_actor_user_id (admin login: worker, migrations).
-- So a client cannot pass another user's id as p_actor_user_id to run its own approval. The other 0880 paths take the
-- actor from the session too (ledger._r3_actor).
-- Kept as they were: the inline token check and its code INVALID_SHAAM_DECISION_TOKEN (it runs first, at the same place,
-- with the same FOR UPDATE lock); the payload check of 0880 in record_shaam_outcome (APPROVAL_PAYLOAD_MISMATCH) and the
-- refusal of a console decision token in the reverse-charge reissue; outcomes without a token (APPROVED, REFUSED_*,
-- EMERGENCY_USED, OUTAGE_40B) and the worker path (no token: the helper is not called); the print legend values.
-- Lock order: _r3_consume_token re-locks the token row already held (rank 50) and takes the users FOR SHARE (rank 2), as
-- in the other consumers of _r3_consume_token.
-- Not changed: ledger._r3_consume_token, ledger.mint_approval_token, the token insert gate, ledger.record_shaam_outcome,
-- ledger.shaam_decision_approval_preview.
--
-- Bodies of the two replaced functions: pg_get_functiondef on a DB migrated through 0912. CREATE OR REPLACE keeps owner,
-- grants, SECURITY DEFINER, volatility and search_path.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- the consume step of a decision token
CREATE FUNCTION ledger._shaam_decision_consume_token(p_tenant_id uuid, p_token_id uuid, p_doc_id uuid, p_actor_user_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
-- BH-138 (0940): consumes a SHAAM_DECISION token of document p_doc_id with ledger._r3_consume_token. Returns the approver.
-- The acting user is the one ledger.l6_guard checked: the request actor, else the bound session actor, else p_actor_user_id.
DECLARE
  c       ledger.request_context;
  v_actor uuid;
BEGIN
  c := ledger.l5_current_context();
  v_actor := COALESCE(CASE WHEN c.xid IS NOT NULL THEN c.actor_user_id
                           ELSE ledger.current_verified_session_actor(p_tenant_id) END,
                      p_actor_user_id);
  RETURN ledger._r3_consume_token(p_tenant_id, p_token_id, 'SHAAM_DECISION', p_doc_id, v_actor);
END;
$function$;

ALTER FUNCTION ledger._shaam_decision_consume_token(uuid,uuid,uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._shaam_decision_consume_token(uuid,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._shaam_decision_consume_token(uuid,uuid,uuid,uuid) TO il_erp_guard;

-- ---------------------------------------------------------------------------- record_shaam_outcome core
CREATE OR REPLACE FUNCTION ledger._r2_record_shaam_outcome_core(p_tenant_id uuid, p_doc_id uuid, p_outcome_status text, p_transport_outcome text, p_actor_user_id uuid, p_alloc_no character varying DEFAULT NULL::character varying, p_error_code character varying DEFAULT NULL::character varying, p_error_msg text DEFAULT NULL::text, p_response_payload jsonb DEFAULT NULL::jsonb, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(new_doc_status text, journal_entry_no bigint, allocation_no_9 character)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant     UUID := ledger.current_tenant_id();
  v_doc            ledger.documents%ROWTYPE;
  v_last_alloc     ledger.shaam_allocations%ROWTYPE;
  v_next_attempt   INT;
  v_alloc_full     VARCHAR(30) := p_alloc_no;
  v_alloc_digits   TEXT;
  v_alloc_9        CHAR(9) := NULL;
  v_emerg          ledger.shaam_emergency_numbers%ROWTYPE;
  v_outage_id      UUID := NULL;
  v_je_id          UUID;
  v_je_no          BIGINT := NULL;
  v_tenant_env     TEXT;
  v_shaam_env      TEXT;
  v_tok            RECORD;
  v_has_refusal    BOOLEAN := false;
  v_cn_id          UUID;
  v_s330           UUID;
  v_cn_res         RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- REG-09 Governance: SHAAM_DECISION approval token is MANDATORY for decision outcomes (and validated whenever supplied)!
  IF p_outcome_status IN ('DECISION_CANCEL','DECISION_CONTINUE','DECISION_FURTHER_OBJECTION')
     AND p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'SHAAM_DECISION_TOKEN_REQUIRED: Outcome % requires a valid document-bound SHAAM_DECISION approval token', p_outcome_status
      USING ERRCODE = '42501';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND
       OR v_tok.action_type <> 'SHAAM_DECISION'
       OR v_tok.target_id IS NULL
       OR v_tok.target_id <> p_doc_id
       OR v_tok.consumed_at IS NOT NULL
       OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'INVALID_SHAAM_DECISION_TOKEN: Approval token % is invalid, wrong/missing target_id, expired, or already consumed', p_approval_token_id
        USING ERRCODE = '42501';
    END IF;
    -- 0940 (BH-138): consume with the approval rules of _r3_consume_token (approver <> acting user unless the solo
    -- owner step-up, an active approver user who still holds an approving permission). The checks above keep their code.
    PERFORM ledger._shaam_decision_consume_token(p_tenant_id, p_approval_token_id, p_doc_id, p_actor_user_id);
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;
  v_shaam_env := CASE WHEN v_tenant_env = 'LIVE' THEN 'PRODUCTION' ELSE 'SANDBOX' END;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_doc_id USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_last_alloc
    FROM ledger.shaam_allocations
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
   ORDER BY attempt_no DESC
   LIMIT 1;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'No shaam_allocations queue record found for document %', p_doc_id USING ERRCODE = 'P0002';
  END IF;

  v_next_attempt := v_last_alloc.attempt_no + 1;

  -- REG-09 Sec 47(a2): DECISION_CONTINUE / DECISION_CANCEL require a prior SHAAM refusal (REFUSED_460 / REFUSED_461)!
  IF p_outcome_status IN ('DECISION_CONTINUE', 'DECISION_CANCEL') THEN
    SELECT EXISTS (
      SELECT 1 FROM ledger.shaam_allocations
       WHERE tenant_id = p_tenant_id
         AND document_id = p_doc_id
         AND status IN ('REFUSED_460', 'REFUSED_461')
    ) INTO v_has_refusal;
    IF NOT v_has_refusal THEN
      RAISE EXCEPTION 'SHAAM_DECISION_REQUIRES_REFUSAL: Outcome % requires a prior REFUSED_460 or REFUSED_461 SHAAM refusal for document %',
        p_outcome_status, p_doc_id
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- REG-09 Sec 40b: OUTAGE_40B MUST have a NON-STALE ACTIVE shaam_outage_declarations row covering issue_timestamp!
  IF p_outcome_status = 'OUTAGE_40B' THEN
    SELECT id INTO v_outage_id
      FROM ledger.shaam_outage_declarations
     WHERE tenant_id = p_tenant_id
       AND started_at <= COALESCE(v_doc.issue_timestamp, now())
       AND (
         (resolved_at IS NOT NULL AND resolved_at >= COALESCE(v_doc.issue_timestamp, now()))
         OR (resolved_at IS NULL AND started_at >= (now() - INTERVAL '48 hours'))
       )
     ORDER BY started_at DESC
     LIMIT 1
     FOR SHARE;

    IF v_outage_id IS NULL THEN
      RAISE EXCEPTION 'SHAAM_OUTAGE_40B_UNDECLARED: OUTAGE_40B requires an active non-stale shaam_outage_declarations row covering document timestamp'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_outcome_status = 'EMERGENCY_USED' THEN
    IF v_last_alloc.transport_outcome = 'SENT_NO_RESPONSE' OR p_transport_outcome = 'SENT_NO_RESPONSE' THEN
      RAISE EXCEPTION 'EMERGENCY_FORBIDDEN_AFTER_SENT_NO_RESPONSE: Must retry with identical shaam_invoice_id & payload_sha256 instead of consuming emergency pool'
        USING ERRCODE = '23514';
    END IF;

    SELECT * INTO v_emerg
      FROM ledger.shaam_emergency_numbers
     WHERE tenant_id = p_tenant_id
       AND shaam_env = v_shaam_env
       AND status = 'AVAILABLE'
       AND (expires_at IS NULL OR expires_at > now())
     ORDER BY fetched_at ASC, id ASC
     LIMIT 1
     FOR UPDATE SKIP LOCKED;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'EMERGENCY_POOL_EXHAUSTED: No available emergency numbers for %', v_shaam_env
        USING ERRCODE = 'P0002';
    END IF;

    UPDATE ledger.shaam_emergency_numbers
       SET status = 'RESERVED', document_id = p_doc_id, reserved_at = now()
     WHERE tenant_id = p_tenant_id AND id = v_emerg.id;

    v_alloc_full := v_emerg.emergency_number_full;
    v_alloc_9 := v_emerg.emergency_number_9;
  ELSE
    IF p_outcome_status = 'APPROVED' THEN
      v_alloc_digits := regexp_replace(COALESCE(v_alloc_full, ''), '\D', '', 'g');
      IF length(v_alloc_digits) < 9 OR v_alloc_digits ~ '^0+$' THEN
        RAISE EXCEPTION 'SHAAM_APPROVED_REQUIRES_ALLOCATION: APPROVED SHAAM outcome requires at least 9 non-zero digits in p_alloc_no (got %)',
          COALESCE(p_alloc_no, 'NULL')
          USING ERRCODE = '23514';
      END IF;
    END IF;
    IF v_alloc_full IS NOT NULL THEN
      v_alloc_9 := right(regexp_replace(v_alloc_full, '\D', '', 'g'), 9);
      v_alloc_9 := lpad(v_alloc_9, 9, '0');
    END IF;
  END IF;

  INSERT INTO ledger.shaam_allocations (
    tenant_id, shaam_invoice_id, attempt_no, document_id,
    request_kind, transport_outcome, status, payload_sha256,
    allocation_number_full, allocation_number_9,
    shaam_error_code, shaam_error_msg,
    actor_user_id, decision_taken_by, decision_approval_token_id,
    decision_taken_at, request_payload, response_payload
  ) VALUES (
    p_tenant_id, v_last_alloc.shaam_invoice_id, v_next_attempt, p_doc_id,
    CASE
      WHEN p_outcome_status = 'DECISION_CANCEL'            THEN 'DECISION_CANCEL'
      WHEN p_outcome_status = 'DECISION_CONTINUE'          THEN 'DECISION_CONTINUE'
      WHEN p_outcome_status = 'DECISION_FURTHER_OBJECTION' THEN 'DECISION_OBJECTION'
      ELSE v_last_alloc.request_kind
    END,
    p_transport_outcome, p_outcome_status, v_last_alloc.payload_sha256,
    v_alloc_full, v_alloc_9,
    p_error_code, p_error_msg,
    p_actor_user_id,
    CASE WHEN p_outcome_status LIKE 'DECISION_%' THEN p_actor_user_id ELSE NULL END,
    p_approval_token_id,
    CASE WHEN p_outcome_status LIKE 'DECISION_%' THEN now() ELSE NULL END,
    v_last_alloc.request_payload, p_response_payload
  );

  IF p_outcome_status = 'DECISION_CANCEL' THEN
    IF v_doc.status = 'PENDING_SHAAM' THEN
      UPDATE ledger.documents
         SET status = 'CANCELLED_BEFORE_ISSUE', is_cancelled_1228 = true
       WHERE tenant_id = p_tenant_id AND id = p_doc_id;

      PERFORM ledger.append_audit_event(
        p_tenant_id, 'DOC_CANCELLED_BEFORE_ISSUE', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
        jsonb_build_object('doc_no', v_doc.doc_no, 'reason', 'SHAAM_DECISION_CANCEL')
      );

      RETURN QUERY SELECT 'CANCELLED_BEFORE_ISSUE'::text, NULL::bigint, NULL::char(9);
      RETURN;
    ELSIF v_doc.status = 'FINALIZED' AND v_doc.mandatory_print_legend_code = 'OUTAGE_40B' THEN
      -- Post-OUTAGE_40B refusal cancellation: issue automatic offsetting 330 credit note (NEVER mutate immutable FINALIZED doc!)
      SELECT id INTO v_s330
        FROM ledger.document_series
       WHERE tenant_id = p_tenant_id AND doc_type = '330' AND is_active = true
       ORDER BY is_default DESC, id ASC LIMIT 1;
      IF v_s330 IS NULL THEN
        RAISE EXCEPTION 'No active document_series found for doc_type 330' USING ERRCODE = 'P0002';
      END IF;
      v_cn_id := ledger.gen_uuid_v7();
      INSERT INTO ledger.documents (
        id, tenant_id, doc_type, series_id, branch_id, status,
        customer_id, shipping_address_id, payment_term_id, original_document_id, credit_reason,
        doc_date, posting_date, value_date, vat_period_id, tax_point_date,
        currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
        amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
        amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
        notes, created_by
      ) VALUES (
        v_cn_id, p_tenant_id, '330', v_s330, v_doc.branch_id, 'DRAFT',
        v_doc.customer_id, v_doc.shipping_address_id, v_doc.payment_term_id, v_doc.id, 'SHAAM_OUTAGE_40B_DECISION_CANCEL',
        v_doc.doc_date, v_doc.posting_date, v_doc.value_date, v_doc.vat_period_id, v_doc.tax_point_date,
        v_doc.currency_code, v_doc.fx_rate_micros, v_doc.fx_rate_unit, v_doc.fx_total_minor,
        v_doc.amount_before_discount_agorot, v_doc.doc_discount_agorot, v_doc.rounding_adjustment_agorot,
        v_doc.amount_after_discount_agorot, v_doc.vat_amount_agorot, v_doc.total_inc_vat_agorot,
        left('זיכוי ביטול 40ב ' || COALESCE(v_doc.doc_no, ''), 100), p_actor_user_id
      );
      INSERT INTO ledger.document_lines (
        tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
        description, extended_description, trans_uom_desc, uom_factor_micros,
        quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
      )
      SELECT p_tenant_id, v_cn_id, dl.line_no, dl.transaction_type, dl.item_id, dl.sku_snapshot, dl.item_family_code,
             dl.description, dl.extended_description, dl.trans_uom_desc, dl.uom_factor_micros,
             dl.quantity_scaled4, dl.unit_price_ex_vat_micros, dl.line_discount_agorot, dl.line_total_ex_vat_agorot,
             dl.vat_rule_id, dl.vat_rate_bps_snapshot, dl.line_vat_agorot
        FROM ledger.document_lines dl
       WHERE dl.tenant_id = p_tenant_id AND dl.document_id = v_doc.id
       ORDER BY dl.line_no;
      SELECT * INTO v_cn_res FROM ledger.finalize_document(p_tenant_id, v_cn_id, p_actor_user_id, NULL, NULL, NULL);
      PERFORM ledger.append_audit_event(
        p_tenant_id, 'OUTAGE_40B_DECISION_CANCEL_CREDIT_NOTE', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
        jsonb_build_object('doc_no', v_doc.doc_no, 'credit_note_id', v_cn_id, 'credit_note_doc_no', v_cn_res.doc_no, 'credit_note_je_no', v_cn_res.journal_entry_no)
      );
      RETURN QUERY SELECT 'FINALIZED'::text, v_cn_res.journal_entry_no, NULL::char(9);
      RETURN;
    ELSE
      RAISE EXCEPTION 'SHAAM_DECISION_CANCEL_INVALID_STATUS: Cannot DECISION_CANCEL document in status % (legend=%)',
        v_doc.status, COALESCE(v_doc.mandatory_print_legend_code, 'NONE')
        USING ERRCODE = '23514';
    END IF;

  ELSIF p_outcome_status IN ('APPROVED', 'DECISION_CONTINUE', 'EMERGENCY_USED', 'OUTAGE_40B') THEN
    IF v_doc.status = 'PENDING_SHAAM' THEN
      UPDATE ledger.documents
         SET status = 'FINALIZED',
             mandatory_print_legend_code = CASE
               WHEN v_doc.doc_type = '332'                 THEN 'PROFORMA_332'
               WHEN p_outcome_status = 'DECISION_CONTINUE' THEN 'CONTINUE_NO_INPUT_VAT'
               WHEN p_outcome_status = 'OUTAGE_40B'        THEN 'OUTAGE_40B'
               ELSE mandatory_print_legend_code
             END
       WHERE tenant_id = p_tenant_id AND id = p_doc_id;

      -- Queue structured Sec 40b post-recovery transmission log row!
      IF p_outcome_status = 'OUTAGE_40B' THEN
        INSERT INTO ledger.shaam_outage_invoice_log (
          tenant_id, outage_declaration_id, document_id, doc_no,
          issued_during_outage_at, payload_snapshot, transmission_status
        ) VALUES (
          p_tenant_id, v_outage_id, p_doc_id, v_doc.doc_no,
          COALESCE(v_doc.issue_timestamp, now()), v_last_alloc.request_payload, 'QUEUED_FOR_RECOVERY'
        ) ON CONFLICT (tenant_id, document_id) DO NOTHING;
      END IF;

      v_je_no := ledger._post_document_to_gl(
        p_tenant_id, p_doc_id, p_actor_user_id, NULL, v_alloc_full, false
      );
      RETURN QUERY SELECT 'FINALIZED'::text, v_je_no, v_alloc_9;
      RETURN;

    ELSIF v_doc.status = 'FINALIZED' AND p_outcome_status = 'APPROVED' AND v_alloc_full IS NOT NULL THEN
      SELECT id, entry_no INTO v_je_id, v_je_no
        FROM ledger.journal_entries
       WHERE tenant_id = p_tenant_id AND source_doc_id = p_doc_id AND status = 'POSTED'
       LIMIT 1;

      IF v_je_id IS NOT NULL THEN
        PERFORM ledger.attach_late_allocation(p_tenant_id, v_je_id, v_alloc_full, p_actor_user_id);
      END IF;
      RETURN QUERY SELECT 'FINALIZED'::text, v_je_no, v_alloc_9;
      RETURN;

    ELSIF v_doc.status = 'FINALIZED' AND p_outcome_status = 'DECISION_CONTINUE' THEN
      SELECT entry_no INTO v_je_no
        FROM ledger.journal_entries
       WHERE tenant_id = p_tenant_id AND source_doc_id = p_doc_id AND status = 'POSTED'
       LIMIT 1;
      PERFORM ledger.append_audit_event(
        p_tenant_id, 'OUTAGE_40B_DECISION_CONTINUE', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
        jsonb_build_object('doc_no', v_doc.doc_no, 'journal_entry_no', v_je_no)
      );
      RETURN QUERY SELECT 'FINALIZED'::text, v_je_no, v_alloc_9;
      RETURN;
    END IF;
  END IF;

  RETURN QUERY SELECT v_doc.status::text, NULL::bigint, v_alloc_9;
END;
$function$;

-- ---------------------------------------------------------------------------- reverse-charge reissue (action 3)
CREATE OR REPLACE FUNCTION ledger.reissue_reverse_charge_action3(p_tenant_id uuid, p_pending_doc_id uuid, p_consent_ref text, p_zero_vat_rule_id uuid, p_actor_user_id uuid, p_special_alloc_no character varying DEFAULT NULL::character varying, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(new_doc_id uuid, new_doc_no character varying, new_je_no bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_orig          RECORD;
  v_orig_alloc    ledger.shaam_allocations%ROWTYPE;
  v_tok           RECORD;
  v_zero_rule     RECORD;
  v_series_305_id UUID;
  v_new_id        UUID := ledger.gen_uuid_v7();
  v_fin           RECORD;
  v_a3_payload    JSONB;
  v_next_att      INT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REISSUE_REVERSE_CHARGE_ACTION3', 'vat.reverse_charge');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_consent_ref IS NULL OR trim(p_consent_ref) = '' THEN
    RAISE EXCEPTION 'REVERSE_CHARGE_CONSENT_REQUIRED' USING ERRCODE = '23514';
  END IF;

  -- (2) Require document-bound, single-use SHAAM_DECISION approval token!
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'SHAAM_DECISION_TOKEN_REQUIRED: Reverse-charge action=3 requires a valid document-bound SHAAM_DECISION approval token'
      USING ERRCODE = '42501';
  END IF;
  -- 0880 (BH-104): a console SHAAM_DECISION token approves one outcome of shaam_decision_approval_preview (cancel,
  -- continue, further objection). This reissue is none of them, so such a token is refused here.
  PERFORM ledger._posting_token_payload_assert(p_tenant_id, p_approval_token_id, 'SHAAM_DECISION', p_pending_doc_id,
    ledger._posting_approval_payload(p_tenant_id, 'SHAAM_DECISION', p_pending_doc_id,
      jsonb_build_object('outcome', 'REVERSE_CHARGE_ACTION3')));

  SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;

  IF NOT FOUND
     OR v_tok.action_type <> 'SHAAM_DECISION'
     OR v_tok.target_id IS NULL
     OR v_tok.target_id <> p_pending_doc_id
     OR v_tok.consumed_at IS NOT NULL
     OR v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'INVALID_SHAAM_DECISION_TOKEN: Approval token % is invalid, wrong/missing target_id, expired, or already consumed', p_approval_token_id
      USING ERRCODE = '42501';
  END IF;

  -- (3) Require p_zero_vat_rule_id to be an OUTPUT VAT rule with statutory_rate_bps = 0!
  SELECT id, direction, statutory_rate_bps INTO v_zero_rule
    FROM ledger.vat_rules
   WHERE tenant_id = p_tenant_id AND id = p_zero_vat_rule_id;

  IF NOT FOUND OR v_zero_rule.direction <> 'OUTPUT' OR v_zero_rule.statutory_rate_bps <> 0 THEN
    RAISE EXCEPTION 'SHAAM_ACTION3_REQUIRES_ZERO_OUTPUT_VAT_RULE: p_zero_vat_rule_id % must be an OUTPUT vat_rule with statutory_rate_bps = 0', p_zero_vat_rule_id
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_orig FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_pending_doc_id FOR UPDATE;
  IF NOT FOUND
     OR v_orig.doc_type NOT IN ('305','310')
     OR NOT (v_orig.status = 'PENDING_SHAAM' OR (v_orig.status = 'FINALIZED' AND v_orig.mandatory_print_legend_code = 'OUTAGE_40B')) THEN
    RAISE EXCEPTION 'action=3 Reverse Charge requires a PENDING_SHAAM or OUTAGE_40B FINALIZED 305/310 document (got % / %)',
      COALESCE(v_orig.doc_type, 'NULL'), COALESCE(v_orig.status, 'NULL')
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_orig_alloc
    FROM ledger.shaam_allocations
   WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
   ORDER BY attempt_no DESC
   LIMIT 1;

  -- (1) Sec 47(a2) option 3 is strictly a response to an actual SHAAM refusal (REFUSED_460 / REFUSED_461)!
  IF v_orig_alloc.id IS NULL OR v_orig_alloc.status NOT IN ('REFUSED_460', 'REFUSED_461') THEN
    RAISE EXCEPTION 'SHAAM_ACTION3_REQUIRES_REFUSAL: Reverse-charge action=3 requires prior REFUSED_460 or REFUSED_461 SHAAM refusal (latest status=%)',
      COALESCE(v_orig_alloc.status, 'NONE')
      USING ERRCODE = '23514';
  END IF;

  -- (4) Resolve active default series for doc_type '305' (fixes refused 310 consolidated invoice FK mismatch!)
  SELECT id INTO v_series_305_id
    FROM ledger.document_series
   WHERE tenant_id = p_tenant_id
     AND doc_type = '305'
     AND is_active = true
   ORDER BY is_default DESC, id ASC
   LIMIT 1;

  IF v_series_305_id IS NULL THEN
    RAISE EXCEPTION 'No active document_series found for doc_type 305' USING ERRCODE = 'P0002';
  END IF;

  -- Consume SHAAM_DECISION token
  -- 0940 (BH-138): with the approval rules of _r3_consume_token, as record_shaam_outcome does
  PERFORM ledger._shaam_decision_consume_token(p_tenant_id, p_approval_token_id, p_pending_doc_id, p_actor_user_id);

  -- Step 1: Cancel original PENDING_SHAAM document (1228=1, 0 GL), OR for FINALIZED OUTAGE_40B issue an offsetting 330 credit note!
  IF v_orig.status = 'PENDING_SHAAM' THEN
    UPDATE ledger.documents
       SET status = 'CANCELLED_BEFORE_ISSUE', is_cancelled_1228 = true
     WHERE tenant_id = p_tenant_id AND id = p_pending_doc_id;
  ELSE
    DECLARE
      v_cn_id UUID := ledger.gen_uuid_v7();
      v_s330  UUID;
    BEGIN
      SELECT id INTO v_s330
        FROM ledger.document_series
       WHERE tenant_id = p_tenant_id AND doc_type = '330' AND is_active = true
       ORDER BY is_default DESC, id ASC LIMIT 1;
      INSERT INTO ledger.documents (
        id, tenant_id, doc_type, series_id, branch_id, status,
        customer_id, shipping_address_id, payment_term_id, original_document_id, credit_reason,
        doc_date, posting_date, value_date, vat_period_id, tax_point_date,
        currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
        amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
        amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
        notes, created_by
      ) VALUES (
        v_cn_id, p_tenant_id, '330', v_s330, v_orig.branch_id, 'DRAFT',
        v_orig.customer_id, v_orig.shipping_address_id, v_orig.payment_term_id, v_orig.id, 'SHAAM_OUTAGE_40B_REFUSAL_REISSUE',
        v_orig.doc_date, v_orig.posting_date, v_orig.value_date, v_orig.vat_period_id, v_orig.tax_point_date,
        v_orig.currency_code, v_orig.fx_rate_micros, v_orig.fx_rate_unit, v_orig.fx_total_minor,
        v_orig.amount_before_discount_agorot, v_orig.doc_discount_agorot, v_orig.rounding_adjustment_agorot,
        v_orig.amount_after_discount_agorot, v_orig.vat_amount_agorot, v_orig.total_inc_vat_agorot,
        left('זיכוי ביטול 40ב ' || COALESCE(v_orig.doc_no, ''), 100), p_actor_user_id
      );
      INSERT INTO ledger.document_lines (
        tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
        description, extended_description, trans_uom_desc, uom_factor_micros,
        quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
      )
      SELECT
        p_tenant_id, v_cn_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
        description, extended_description, trans_uom_desc, uom_factor_micros,
        quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
        FROM ledger.document_lines
       WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
       ORDER BY line_no;
      PERFORM ledger.finalize_document(p_tenant_id, v_cn_id, p_actor_user_id);
    END;
  END IF;

  -- Step 2: Create NEW 305 at 0% VAT with is_reverse_charge=true & reverse_charge_consent_ref
  INSERT INTO ledger.documents (
    id, tenant_id, doc_type, series_id, branch_id, status,
    customer_id, shipping_address_id, payment_term_id,
    doc_date, posting_date, value_date, vat_period_id, tax_point_date,
    currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
    amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
    amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
    is_reverse_charge, reverse_charge_consent_ref,
    mandatory_print_legend_code, supplier_allocation_number_full,
    notes, created_by
  ) VALUES (
    v_new_id, p_tenant_id, '305', v_series_305_id, v_orig.branch_id, 'DRAFT',
    v_orig.customer_id, v_orig.shipping_address_id, v_orig.payment_term_id,
    v_orig.doc_date, v_orig.posting_date, v_orig.value_date, v_orig.vat_period_id, v_orig.tax_point_date,
    v_orig.currency_code, v_orig.fx_rate_micros, v_orig.fx_rate_unit, v_orig.fx_total_minor,
    v_orig.amount_before_discount_agorot, v_orig.doc_discount_agorot, v_orig.rounding_adjustment_agorot,
    v_orig.amount_after_discount_agorot, 0, v_orig.amount_after_discount_agorot,
    true, p_consent_ref, 'REVERSE_CHARGE', p_special_alloc_no,
    left('היפוך חיוב ' || COALESCE(v_orig.doc_no, ''), 100), p_actor_user_id
  );

  INSERT INTO ledger.document_lines (
    tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
    description, extended_description, trans_uom_desc, uom_factor_micros,
    quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
    vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
  )
  SELECT
    p_tenant_id, v_new_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
    description, extended_description, trans_uom_desc, uom_factor_micros,
    quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
    p_zero_vat_rule_id, 0, 0
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
   ORDER BY line_no;

  INSERT INTO ledger.document_line_links (
    tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot
  ) VALUES (
    p_tenant_id, p_pending_doc_id, v_new_id, 'REVERSE_CHARGE_REISSUE', v_orig.amount_after_discount_agorot
  );

  -- Finalize new 0% reverse-charge 305 (seller PCN874 emits S with vat=0 — NEVER M!)
  SELECT * INTO v_fin FROM ledger.finalize_document(p_tenant_id, v_new_id, p_actor_user_id);

  -- Step 3: Insert REVERSE_CHARGE_A3 outbox entry into shaam_allocations referencing original shaam_invoice_id!
  v_next_att := v_orig_alloc.attempt_no + 1;
  v_a3_payload := jsonb_build_object(
    'action', 3,
    'original_shaam_invoice_id', v_orig_alloc.shaam_invoice_id,
    'replacement_doc_id', v_new_id,
    'replacement_doc_no', v_fin.doc_no,
    'reverse_charge_consent_ref', p_consent_ref,
    'special_allocation_number', p_special_alloc_no
  );
  INSERT INTO ledger.shaam_allocations (
    tenant_id, shaam_invoice_id, attempt_no, document_id,
    request_kind, transport_outcome, status, payload_sha256,
    allocation_number_full, actor_user_id, decision_taken_by, decision_approval_token_id,
    decision_taken_at, request_payload
  ) VALUES (
    p_tenant_id, v_orig_alloc.shaam_invoice_id, v_next_att, v_new_id,
    'REVERSE_CHARGE_A3', 'NOT_SENT', 'QUEUED',
    digest(convert_to(v_a3_payload::text, 'UTF8'), 'sha256'),
    p_special_alloc_no, p_actor_user_id, p_actor_user_id, p_approval_token_id,
    now(), v_a3_payload
  );

  RETURN QUERY SELECT v_new_id, v_fin.doc_no, v_fin.journal_entry_no;
END;
$function$;
