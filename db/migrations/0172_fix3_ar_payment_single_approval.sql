-- ============================================================================
-- 0172 — fix3: one human approval (MATCH_AR_PAYMENT) books the AR receipt AND its bank-fee entry.
--
--   preview_ar_payment_match   rebuilt from pg_get_functiondef: ONE preview, action MATCH_AR_PAYMENT, target = the match,
--                              target_revision = the draft receipt revision. Its payload (_l5_ar_payment_payload, unchanged)
--                              already covers the receipt, its payments and links, the allocations and the fee entry lines.
--   commit_ar_payment_match    rebuilt from pg_get_functiondef (same signature): consumes the one MATCH_AR_PAYMENT token
--                              (scope = match, revision = receipt revision, payload hash), then records guard-only bundle
--                              grants (0170 approval_bundle_grants) for exactly this receipt (FINALIZE_DOCUMENT) and this
--                              fee entry (POST_ENTRY) in this transaction, then finalizes and posts as before.
--                              p_fee_approval_token_id is kept for the signature; a non-NULL value is refused.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.preview_ar_payment_match(p_match_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  m        ledger.ar_payment_matches;
  d        ledger.documents;
  v_pl     jsonb;
  v_sha    bytea;
  v_id     uuid;
  v_exp    timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  SELECT * INTO m FROM ledger.ar_payment_matches x WHERE x.tenant_id = c.tenant_id AND x.id = p_match_id;
  IF m.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment match %', p_match_id USING ERRCODE = 'P0002';
  END IF;
  IF m.status <> 'READY_TO_COMMIT' OR m.proposed_document_id IS NULL THEN
    RAISE EXCEPTION 'AR_MATCH_NOT_READY: payment match is % (only READY_TO_COMMIT can be previewed)', m.status
      USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = m.proposed_document_id;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'AR_RECEIPT_NOT_DRAFT: proposed receipt is %', d.status USING ERRCODE = 'L5409';
  END IF;

  v_pl  := ledger._l5_ar_payment_payload(c.tenant_id, m.id);
  v_sha := ledger.jcs_sha256(v_pl);

  -- 0172: one bundle preview; older per-object previews of the same receipt / fee entry are superseded too
  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.status = 'PENDING'
     AND ((p.action_type = 'MATCH_AR_PAYMENT' AND p.target_id = m.id)
          OR (p.action_type = 'FINALIZE_DOCUMENT' AND p.target_id = d.id)
          OR (p.action_type = 'POST_ENTRY' AND p.target_id = m.fee_journal_entry_id));
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (c.tenant_id, c.environment, 'MATCH_AR_PAYMENT', m.id, d.revision, v_pl, v_sha, c.actor_user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', 'MATCH_AR_PAYMENT', 'target_id', m.id::text,
                            'target_revision', d.revision, 'document_id', d.id::text,
                            'fee_journal_entry_id', m.fee_journal_entry_id::text,
                            'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pl, 'expires_at', v_exp,
                            'approval', CASE WHEN m.fee_journal_entry_id IS NULL
                                             THEN 'a human must approve this preview (the receipt) in a console session'
                                             ELSE 'a human must approve this one preview (the receipt and the bank fee entry) in a console session' END);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.commit_ar_payment_match(p_match_id uuid, p_approval_token_id uuid, p_fee_approval_token_id uuid DEFAULT NULL::uuid, p_expected_total_agorot bigint DEFAULT NULL::bigint)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  m        ledger.ar_payment_matches;
  d        ledger.documents;
  cu       ledger.customers;
  t        ledger.bank_feed_transactions;
  v_sha    bytea;
  v_appr   uuid;
  v_api    uuid;
  v_date   date;
  v_lines  jsonb := '[]'::jsonb;
  v_gl     jsonb := '[]'::jsonb;
  v_rem    bigint;
  v_take   bigint;
  v_int    uuid;
  v_ext    uuid;
  v_rcpt_je uuid;
  a        jsonb;
  r        record;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: the payment match needs a human-approved MATCH_AR_PAYMENT token' USING ERRCODE = 'L5403';
  END IF;
  IF p_fee_approval_token_id IS NOT NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: fee_approval_token_id is no longer used; one MATCH_AR_PAYMENT approval covers the receipt and the fee entry'
      USING ERRCODE = 'L5422';
  END IF;
  -- Ring 3 reconciliation binds its actor through the API-key session bridge (begin_request); a console session is not bridged
  IF c.credential_kind <> 'API_KEY' THEN
    RAISE EXCEPTION 'AR_COMMIT_API_KEY_ONLY: the bank reconciliation step needs a TIER3 API-key request' USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO m FROM ledger.ar_payment_matches x WHERE x.tenant_id = c.tenant_id AND x.id = p_match_id FOR UPDATE;
  IF m.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment match %', p_match_id USING ERRCODE = 'P0002';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.approval_tokens k
              WHERE k.tenant_id = c.tenant_id AND k.id = p_approval_token_id AND k.consumed_at IS NOT NULL) THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REPLAYED: token was already used' USING ERRCODE = 'L5409';
  END IF;
  IF m.status <> 'READY_TO_COMMIT' OR m.proposed_document_id IS NULL THEN
    RAISE EXCEPTION 'AR_MATCH_NOT_READY: payment match is %', m.status USING ERRCODE = 'L5409';
  END IF;

  -- lock order: match -> Ring 4 prelock ranks -> receipt document (then the Ring 2 / Ring 3 functions take their own ranks)
  PERFORM ledger._r4a_doc_prelock(c.tenant_id, m.proposed_document_id, c.actor_user_id);
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = m.proposed_document_id FOR UPDATE;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'AR_RECEIPT_NOT_DRAFT: proposed receipt is %', d.status USING ERRCODE = 'L5409';
  END IF;
  IF p_expected_total_agorot IS NOT NULL AND p_expected_total_agorot <> d.total_inc_vat_agorot THEN
    RAISE EXCEPTION 'TOTAL_MISMATCH: expected_total_agorot % <> receipt total %', p_expected_total_agorot, d.total_inc_vat_agorot
      USING ERRCODE = 'L5422';
  END IF;

  -- 0172: one token, one payload hash over the receipt and the fee entry lines
  v_sha := ledger.jcs_sha256(ledger._l5_ar_payment_payload(c.tenant_id, m.id));
  PERFORM ledger._l5_consume_approval_token(p_approval_token_id, 'MATCH_AR_PAYMENT', m.id, d.revision, v_sha);
  -- the 0096 gates of exactly these two objects open for this transaction only (guard-only, append-only grants)
  INSERT INTO ledger.approval_bundle_grants (xid, tenant_id, approval_token_id, bundle_action_type, gated_action_type, target_id)
  VALUES (pg_current_xact_id(), c.tenant_id, p_approval_token_id, 'MATCH_AR_PAYMENT', 'FINALIZE_DOCUMENT', d.id);
  IF m.fee_journal_entry_id IS NOT NULL THEN
    INSERT INTO ledger.approval_bundle_grants (xid, tenant_id, approval_token_id, bundle_action_type, gated_action_type, target_id)
    VALUES (pg_current_xact_id(), c.tenant_id, p_approval_token_id, 'MATCH_AR_PAYMENT', 'POST_ENTRY', m.fee_journal_entry_id);
  END IF;

  v_api := CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END;
  PERFORM ledger.finalize_document(c.tenant_id, d.id, c.actor_user_id, v_api, p_approval_token_id, NULL);
  IF m.fee_journal_entry_id IS NOT NULL THEN
    PERFORM ledger.post_entry(c.tenant_id, m.fee_journal_entry_id, c.actor_user_id, v_api, NULL);
  END IF;

  SELECT * INTO cu FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = m.customer_id;
  SELECT * INTO t FROM ledger.bank_feed_transactions x WHERE x.tenant_id = c.tenant_id AND x.id = m.bank_feed_tx_id;
  v_date := COALESCE(t.value_date, t.booking_date, t.tx_date);
  SELECT je.id INTO v_rcpt_je FROM ledger.journal_entries je
   WHERE je.tenant_id = c.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED' AND je.entry_mode = 'RECEIPT';

  -- customer AR: each invoice's open debit (oldest line first) against the receipt's credit
  FOR a IN SELECT x FROM jsonb_array_elements(m.allocations_jsonb) x LOOP
    v_rem := (a ->> 'amount_agorot')::bigint;
    FOR r IN SELECT oi.journal_line_id, oi.open_signed_agorot
               FROM ledger.journal_entries je
               JOIN ledger.v_open_items oi ON oi.tenant_id = je.tenant_id AND oi.journal_entry_id = je.id
              WHERE je.tenant_id = c.tenant_id AND je.source_doc_id = (a ->> 'document_id')::uuid AND je.status = 'POSTED'
                AND oi.account_id = cu.gl_account_id AND oi.open_signed_agorot > 0
              ORDER BY je.entry_no, oi.line_no LOOP
      EXIT WHEN v_rem = 0;
      v_take := LEAST(v_rem, r.open_signed_agorot);
      v_lines := v_lines || jsonb_build_object('journal_line_id', r.journal_line_id::text, 'allocated_signed_agorot', v_take);
      v_rem := v_rem - v_take;
    END LOOP;
    IF v_rem <> 0 THEN
      RAISE EXCEPTION 'AR_INVOICE_NO_LONGER_OPEN: invoice % has % agorot less open than approved', a ->> 'doc_no', v_rem
        USING ERRCODE = 'L5409';
    END IF;
  END LOOP;
  SELECT v_lines || jsonb_agg(jsonb_build_object('journal_line_id', l.id::text, 'allocated_signed_agorot', -l.base_amount_agorot))
    INTO v_lines
    FROM ledger.journal_lines l
   WHERE l.tenant_id = c.tenant_id AND l.journal_entry_id = v_rcpt_je AND l.account_id = cu.gl_account_id AND l.side = 'CREDIT';
  SELECT x.reconciliation_id INTO v_int
    FROM ledger.create_reconciliation(c.tenant_id, cu.gl_account_id, v_date, v_lines, c.actor_user_id, NULL, v_api) x;

  -- bank: the receipt's bank debit (+) and the fee entry's bank credit (-) against the feed line (+)
  SELECT COALESCE(jsonb_agg(jsonb_build_object('journal_line_id', l.id::text,
                   'allocated_signed_agorot', CASE l.side WHEN 'DEBIT' THEN l.base_amount_agorot ELSE -l.base_amount_agorot END)
                   ORDER BY l.id), '[]'::jsonb)
    INTO v_gl
    FROM ledger.journal_lines l
   WHERE l.tenant_id = c.tenant_id AND l.account_id = m.bank_gl_account_id
     AND l.journal_entry_id IN (v_rcpt_je, m.fee_journal_entry_id);
  SELECT x.reconciliation_id INTO v_ext
    FROM ledger.create_external_reconciliation(c.tenant_id, 'EXTERNAL_BANK', m.bank_gl_account_id, v_date, v_gl,
           jsonb_build_array(jsonb_build_object('bank_feed_tx_id', t.id::text, 'allocated_signed_agorot', t.amount_minor)), NULL) x;

  SELECT k.approved_by INTO v_appr FROM ledger.approval_tokens k WHERE k.tenant_id = c.tenant_id AND k.id = p_approval_token_id;
  UPDATE ledger.ar_payment_matches x
     SET status = 'COMMITTED', internal_reconciliation_id = v_int, external_reconciliation_id = v_ext,
         reviewed_by = v_appr, committed_at = now()
   WHERE x.tenant_id = c.tenant_id AND x.id = m.id;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = d.id;
  RETURN jsonb_build_object('match_id', m.id::text, 'status', 'COMMITTED', 'document_id', d.id::text,
                            'document_status', d.status, 'doc_no', d.doc_no, 'receipt_total_agorot', d.total_inc_vat_agorot,
                            'fee_agorot', m.fee_agorot, 'fee_journal_entry_id', m.fee_journal_entry_id::text,
                            'internal_reconciliation_id', v_int::text, 'external_reconciliation_id', v_ext::text,
                            'approval_token_id', p_approval_token_id::text, 'approved_by', v_appr::text);
END;
$function$;
