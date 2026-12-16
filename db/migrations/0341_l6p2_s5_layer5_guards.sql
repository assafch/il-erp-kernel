-- ============================================================================
-- 0341 — Layer 6 phase 2, sweep lane S5 (Layer 5): permission guards on the S5 functions of
-- docs/layer6-phase2-manifest.tsv. Classification table: tests/layer6-s5/SWEEP.md.
--
-- Every body below is pg_get_functiondef() from a fresh full migrate of main (0001-0299), then edited by script:
--   + PERFORM ledger.l6_guard(...) / ledger.l6_guard_irreversible(...) as the first statement (0299 seam).
--   + 0113 functions (statutory notice, accessibility, 3 webhook functions): v_actor := _l5i_actor(...) moves from the
--     DECLARE block to the statement after the guard (it raises 42501 when no TIER3 actor is bound; the guard is first).
--   + cpa_report_gate: READ guard in predicate form (returns false; the 0131 views call it per query).
-- CREATE OR REPLACE keeps owner, ACL, SECURITY, volatility and search_path; tests/layer6-s5 compares pg_proc with main.
-- Commits that consume a human approval token pass NO amount: the requester's limit is judged at preview time
-- (0342 OWNER marking), so an OWNER-approved over-limit action is not refused again at commit.
-- INTERNAL (unchanged): l5_ctx, l5_current_context, authenticate_api_key, idem_acquire/complete/release, jcs, jcs_sha256,
--   _l5_require_tier, _l5_ar_norm, webhook_registration_payload_sha256, post_loan_drawdown (7-argument wrapper).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.l5_ap_inbox_get(p_inbox_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
  r jsonb;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();
  SELECT jsonb_build_object(
           'id', i.id::text, 'status', i.status, 'source_channel', i.source_channel,
           'supplier_id', i.supplier_id::text, 'supplier_vat_id', i.supplier_vat_id_extracted,
           'recipient_vat_id', i.recipient_vat_id_extracted, 'supplier_doc_no', i.supplier_doc_no_extracted,
           'doc_date', i.doc_date_extracted, 'net_agorot', i.net_agorot_extracted, 'vat_agorot', i.vat_agorot_extracted,
           'total_agorot', i.total_agorot_extracted, 'shaam_verify_status', i.shaam_verify_status,
           'proposed_document_id', i.proposed_document_id::text, 'booked_document_id', i.booked_document_id::text,
           'match_result', i.match_result_jsonb, 'created_at', i.created_at)
    INTO r
    FROM ledger.ap_inbox_invoices i WHERE i.tenant_id = c.tenant_id AND i.id = p_inbox_id;
  IF r IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: ap inbox invoice %', p_inbox_id USING ERRCODE = 'P0002';
  END IF;
  RETURN r;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l5_ap_inbox_list(p_status text DEFAULT NULL::text, p_limit integer DEFAULT 50)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();
  RETURN COALESCE((
    SELECT jsonb_agg(x ORDER BY x ->> 'created_at' DESC, x ->> 'id')
      FROM (SELECT jsonb_build_object('id', i.id::text, 'status', i.status, 'supplier_vat_id', i.supplier_vat_id_extracted,
                     'supplier_doc_no', i.supplier_doc_no_extracted, 'doc_date', i.doc_date_extracted,
                     'total_agorot', i.total_agorot_extracted, 'created_at', i.created_at) AS x
              FROM ledger.ap_inbox_invoices i
             WHERE i.tenant_id = c.tenant_id AND (p_status IS NULL OR i.status = p_status)
             ORDER BY i.created_at DESC, i.id
             LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)) q), '[]'::jsonb);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l5_grni_unbilled(p_supplier_id uuid DEFAULT NULL::uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('docs.read', p_counterparty_id => p_supplier_id);
  c := ledger.l5_ctx();
  RETURN COALESCE((
    SELECT jsonb_agg(jsonb_build_object('document_id', u.document_id::text, 'doc_no', u.doc_no, 'doc_date', u.doc_date,
                       'supplier_id', u.supplier_id::text, 'line_id', u.line_id::text, 'line_no', u.line_no,
                       'item_id', u.item_id::text, 'qty_scaled4', u.qty_scaled4,
                       'invoiced_qty_scaled4', u.invoiced_qty_scaled4, 'unbilled_value_agorot', u.unbilled_value_agorot)
                     ORDER BY u.doc_date, u.doc_no, u.line_no)
      FROM ledger.v_grni_unbilled_receipts u
     WHERE u.tenant_id = c.tenant_id AND u.doc_type = '600' AND u.qty_scaled4 - u.invoiced_qty_scaled4 > 0
       AND (p_supplier_id IS NULL OR u.supplier_id = p_supplier_id)), '[]'::jsonb);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l5_preview_get(p_preview_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
-- Definer so it can report the console-minted token without granting approval_tokens to tier roles; every row is
-- filtered by the request's own tenant (no RLS here, so that filter is the tenant barrier; #5 tests it). This is how
-- the agent learns the token id: it polls the preview it created until a human approves it in the console; any other
-- actor of the tenant sees the preview status but approval_token_id = null. The id alone is useless outside a TIER3 request of the same tenant, and the
-- commit still re-checks action, target, revision, payload hash, expiry and single use.
DECLARE
  c ledger.request_context;
  r jsonb;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('approvals.review');
  c := ledger.l5_ctx();
  SELECT jsonb_build_object('preview_id', p.id::text, 'action_type', p.action_type, 'target_id', p.target_id::text,
                            'target_revision', p.target_revision, 'status', p.status, 'expires_at', p.expires_at,
                            'payload_sha256', encode(p.payload_sha256, 'hex'), 'payload', p.payload_canonical,
                            'approval_token_id', t.id::text, 'approval_token_expires_at', t.expires_at)
    INTO r
    FROM ledger.approval_previews p
    LEFT JOIN LATERAL (
      SELECT tk.id, tk.expires_at FROM ledger.approval_tokens tk
       WHERE tk.tenant_id = p.tenant_id AND tk.preview_id = p.id AND tk.approved_via_console_session_id IS NOT NULL
         AND tk.consumed_at IS NULL AND tk.expires_at > now() AND p.status = 'APPROVED'
         AND p.requested_by = c.actor_user_id                  -- only the requester of the preview sees the token id
       ORDER BY tk.created_at DESC LIMIT 1) t ON true
   WHERE p.tenant_id = c.tenant_id AND p.id = p_preview_id;
  IF r IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: approval preview %', p_preview_id USING ERRCODE = 'P0002';
  END IF;
  RETURN r;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l5_ar_bank_credits_list(p_limit integer DEFAULT 50)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('ar.read');
  c := ledger.l5_ctx();
  RETURN COALESCE((
    SELECT jsonb_agg(x ORDER BY x ->> 'value_date', x ->> 'id')
      FROM (SELECT jsonb_build_object('id', t.id::text, 'bank_account_id', t.bank_account_id::text,
                     'value_date', COALESCE(t.value_date, t.booking_date, t.tx_date), 'amount_agorot', t.amount_minor,
                     'entry_reference', t.entry_reference, 'counterparty', t.counterparty_raw, 'description', t.description_raw,
                     'identified_customer_id', t.identified_customer_id::text, 'triage_status', t.triage_status,
                     'match_id', m.id::text, 'match_status', m.status) AS x
              FROM ledger.bank_feed_transactions t
              LEFT JOIN ledger.ar_payment_matches m
                ON m.tenant_id = t.tenant_id AND m.bank_feed_tx_id = t.id AND m.status <> 'SUPERSEDED'
             WHERE t.tenant_id = c.tenant_id AND t.direction = 'INFLOW' AND t.tx_status = 'BOOKED' AND NOT t.quarantined
               AND t.currency_code = 'ILS' AND t.bank_account_id IS NOT NULL
               AND t.triage_status IN ('OPEN','RULE_IDENTIFIED')
               AND (m.id IS NULL OR m.status <> 'COMMITTED')
             ORDER BY COALESCE(t.value_date, t.booking_date, t.tx_date), t.id
             LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)) q), '[]'::jsonb);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l5_ar_open_items(p_customer_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c  ledger.request_context;
  cu ledger.customers;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('ar.read', p_counterparty_id => p_customer_id);
  c := ledger.l5_ctx();
  SELECT * INTO cu FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = p_customer_id;
  IF cu.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', p_customer_id USING ERRCODE = 'P0002';
  END IF;
  RETURN COALESCE((
    SELECT jsonb_agg(jsonb_build_object('document_id', d.id::text, 'doc_type', d.doc_type::text, 'doc_no', d.doc_no,
                       'doc_date', d.doc_date, 'total_agorot', d.total_inc_vat_agorot, 'open_agorot', o.open_amt,
                       'pending_agorot', COALESCE(p.pend, 0))
                     ORDER BY d.doc_date, d.doc_no)
      FROM ledger.documents d
      JOIN LATERAL (
        SELECT sum(oi.open_signed_agorot)::bigint AS open_amt
          FROM ledger.journal_entries je
          JOIN ledger.v_open_items oi ON oi.tenant_id = je.tenant_id AND oi.journal_entry_id = je.id
         WHERE je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
           AND oi.account_id = cu.gl_account_id AND oi.open_signed_agorot > 0) o ON o.open_amt > 0
      LEFT JOIN LATERAL (
        SELECT sum((a ->> 'amount_agorot')::bigint)::bigint AS pend
          FROM ledger.ar_payment_matches m, jsonb_array_elements(m.allocations_jsonb) a
         WHERE m.tenant_id = d.tenant_id AND m.status = 'READY_TO_COMMIT' AND a ->> 'document_id' = d.id::text) p ON true
     WHERE d.tenant_id = c.tenant_id AND d.customer_id = cu.id AND d.doc_type IN ('305','310') AND d.status = 'FINALIZED'),
    '[]'::jsonb);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l5_ar_payment_match_get(p_match_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
  r jsonb;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('ar.read');
  c := ledger.l5_ctx();
  SELECT jsonb_build_object('match_id', m.id::text, 'status', m.status, 'bank_feed_tx_id', m.bank_feed_tx_id::text,
                            'customer_id', m.customer_id::text, 'bank_amount_agorot', m.bank_amount_agorot,
                            'receipt_amount_agorot', m.receipt_amount_agorot, 'fee_agorot', m.fee_agorot,
                            'allocations', m.allocations_jsonb, 'mismatches', m.mismatches_jsonb, 'evidence', m.evidence_jsonb,
                            'document_id', m.proposed_document_id::text, 'fee_journal_entry_id', m.fee_journal_entry_id::text,
                            'internal_reconciliation_id', m.internal_reconciliation_id::text,
                            'external_reconciliation_id', m.external_reconciliation_id::text,
                            'created_at', m.created_at, 'committed_at', m.committed_at)
    INTO r
    FROM ledger.ar_payment_matches m WHERE m.tenant_id = c.tenant_id AND m.id = p_match_id;
  IF r IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment match %', p_match_id USING ERRCODE = 'P0002';
  END IF;
  RETURN r;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l5_ap_inbox_match(p_inbox_id uuid, p_grn_document_id uuid, p_extracted_lines jsonb DEFAULT NULL::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  i          ledger.ap_inbox_invoices;
  g          ledger.documents;
  v_sup_vat  text;
  v_ten_vat  text;
  v_series   uuid;
  v_period   uuid;
  v_doc      uuid;
  v_line     uuid;
  v_mism     jsonb := '[]'::jsonb;
  v_lines    jsonb := '[]'::jsonb;
  v_net      bigint := 0;
  v_vat      bigint := 0;
  v_no       integer := 0;
  r          record;
  e          jsonb;
  v_q        bigint;
  v_amt      bigint;
  v_exp      bigint;
  v_lvat     bigint;
  v_status   text;
  v_result   jsonb;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('docs.draft_invoice', p_doc_type => '700');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  SELECT * INTO i FROM ledger.ap_inbox_invoices x WHERE x.tenant_id = c.tenant_id AND x.id = p_inbox_id FOR UPDATE;
  IF i.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: ap inbox invoice %', p_inbox_id USING ERRCODE = 'P0002';
  END IF;
  IF i.status NOT IN ('INBOX','NEEDS_REVIEW') OR i.proposed_document_id IS NOT NULL THEN
    RAISE EXCEPTION 'AP_INBOX_NOT_MATCHABLE: inbox invoice is % and %', i.status,
      CASE WHEN i.proposed_document_id IS NULL THEN 'has no draft' ELSE 'already has a proposed draft' END
      USING ERRCODE = 'L5409';
  END IF;
  IF i.doc_date_extracted IS NULL OR i.supplier_doc_no_extracted IS NULL THEN
    RAISE EXCEPTION 'AP_INBOX_FIELDS_MISSING: doc_date and supplier_doc_no must be extracted before matching'
      USING ERRCODE = 'L5422';
  END IF;
  IF p_extracted_lines IS NOT NULL AND jsonb_typeof(p_extracted_lines) <> 'array' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: extracted_lines must be an array' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO g FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = p_grn_document_id;
  IF g.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: goods receipt %', p_grn_document_id USING ERRCODE = 'P0002';
  END IF;
  IF g.doc_type <> '600' OR g.status <> 'FINALIZED' OR g.supplier_id IS NULL THEN
    RAISE EXCEPTION 'AP_GRN_INVALID: the base document must be a FINALIZED 600 with a supplier' USING ERRCODE = 'L5422';
  END IF;

  SELECT s.vat_id INTO v_sup_vat FROM ledger.suppliers s WHERE s.tenant_id = c.tenant_id AND s.id = g.supplier_id;
  SELECT t.vat_id INTO v_ten_vat FROM ledger.tenants t WHERE t.id = c.tenant_id;
  IF i.supplier_vat_id_extracted IS DISTINCT FROM v_sup_vat THEN
    v_mism := v_mism || jsonb_build_object('code','SUPPLIER_VAT_ID','expected',v_sup_vat,'actual',i.supplier_vat_id_extracted);
  END IF;
  IF i.recipient_vat_id_extracted IS NOT NULL AND i.recipient_vat_id_extracted IS DISTINCT FROM v_ten_vat THEN
    v_mism := v_mism || jsonb_build_object('code','RECIPIENT_VAT_ID','expected',v_ten_vat,'actual',i.recipient_vat_id_extracted);
  END IF;

  -- candidate lines: what is still unbilled on the 600 (Ring 4 GRNI view), at the 600's own price
  CREATE TEMP TABLE IF NOT EXISTS _l5_match_lines (
    grn_line_id uuid, grn_line_no integer, item_id uuid, description text, qty_remaining bigint, grn_qty bigint,
    grn_total bigint, vat_rule_id uuid, bps integer, warehouse_id uuid) ON COMMIT DROP;
  DELETE FROM _l5_match_lines;
  INSERT INTO _l5_match_lines
  SELECT gl.id, gl.line_no, gl.item_id, gl.description, (u.qty_scaled4 - u.invoiced_qty_scaled4)::bigint, gl.quantity_scaled4,
         gl.line_total_ex_vat_agorot, gl.vat_rule_id, gl.vat_rate_bps_snapshot, gl.warehouse_id
    FROM ledger.v_grni_unbilled_receipts u
    JOIN ledger.document_lines gl ON gl.tenant_id = u.tenant_id AND gl.id = u.line_id
   WHERE u.tenant_id = c.tenant_id AND u.document_id = g.id AND u.qty_scaled4 - u.invoiced_qty_scaled4 > 0;

  IF p_extracted_lines IS NULL THEN
    FOR r IN SELECT * FROM _l5_match_lines ORDER BY grn_line_no LOOP
      v_lines := v_lines || jsonb_build_object('grn_line_id', r.grn_line_id::text, 'qty', r.qty_remaining,
                   'amount', round(r.grn_total::numeric * r.qty_remaining / r.grn_qty)::bigint);
    END LOOP;
  ELSE
    FOR e IN SELECT x FROM jsonb_array_elements(p_extracted_lines) x LOOP
      IF jsonb_typeof(e -> 'grn_line_no') <> 'number' OR jsonb_typeof(e -> 'quantity_scaled4') <> 'number'
         OR jsonb_typeof(e -> 'line_total_ex_vat_agorot') <> 'number' THEN
        RAISE EXCEPTION 'VALIDATION_FAILED: each extracted line needs grn_line_no, quantity_scaled4, line_total_ex_vat_agorot'
          USING ERRCODE = 'L5422';
      END IF;
      v_q   := (e ->> 'quantity_scaled4')::bigint;
      v_amt := (e ->> 'line_total_ex_vat_agorot')::bigint;
      SELECT * INTO r FROM _l5_match_lines m WHERE m.grn_line_no = (e ->> 'grn_line_no')::integer;
      IF r.grn_line_id IS NULL OR v_q <= 0 THEN
        v_mism := v_mism || jsonb_build_object('code','LINE_NOT_ON_RECEIPT','grn_line_no',(e ->> 'grn_line_no')::integer);
        CONTINUE;
      END IF;
      IF v_q > r.qty_remaining THEN
        v_mism := v_mism || jsonb_build_object('code','QTY_EXCEEDS_RECEIVED','grn_line_no',r.grn_line_no,
                                               'expected',r.qty_remaining,'actual',v_q);
      END IF;
      v_exp := round(r.grn_total::numeric * v_q / r.grn_qty)::bigint;
      IF v_amt <> v_exp THEN
        v_mism := v_mism || jsonb_build_object('code','LINE_AMOUNT','grn_line_no',r.grn_line_no,'expected',v_exp,'actual',v_amt);
      END IF;
      v_lines := v_lines || jsonb_build_object('grn_line_id', r.grn_line_id::text, 'qty', v_q, 'amount', v_amt);
    END LOOP;
  END IF;
  IF jsonb_array_length(v_lines) = 0 THEN
    RAISE EXCEPTION 'AP_NOTHING_TO_BILL: no unbilled quantity on goods receipt %', g.id USING ERRCODE = 'L5422';
  END IF;

  SELECT s.id INTO v_series FROM ledger.document_series s
   WHERE s.tenant_id = c.tenant_id AND s.doc_type = '700' AND s.is_default ORDER BY s.id LIMIT 1;
  SELECT p.id INTO v_period FROM ledger.fiscal_periods p
   WHERE p.tenant_id = c.tenant_id AND p.period_kind = 'REGULAR'
     AND i.doc_date_extracted BETWEEN p.start_date AND p.end_date ORDER BY p.start_date LIMIT 1;
  IF v_series IS NULL OR v_period IS NULL THEN
    RAISE EXCEPTION 'AP_SETUP_MISSING: no default 700 series or no fiscal period for %', i.doc_date_extracted
      USING ERRCODE = 'L5422';
  END IF;

  -- header first with zero totals (lines follow); totals are rewritten below while the draft is still a DRAFT
  INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, supplier_id, supplier_doc_no, doc_date, posting_date,
         value_date, vat_period_id, currency_code, fx_rate_unit, amount_before_discount_agorot, doc_discount_agorot,
         rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
         withholding_tax_agorot, supplier_allocation_number_full, created_by, created_via_api_key_id)
  VALUES (c.tenant_id, '700', v_series, 'DRAFT', g.supplier_id, i.supplier_doc_no_extracted, i.doc_date_extracted,
          i.doc_date_extracted, i.doc_date_extracted, v_period, 'ILS', 1, 0, 0, 0, 0, 0, 0, 0,
          i.shaam_confirmation_number_full, c.actor_user_id,
          CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END)
  RETURNING id INTO v_doc;

  FOR e IN SELECT x FROM jsonb_array_elements(v_lines) x LOOP
    SELECT * INTO r FROM _l5_match_lines m WHERE m.grn_line_id = (e ->> 'grn_line_id')::uuid;
    v_q   := (e ->> 'qty')::bigint;
    v_amt := (e ->> 'amount')::bigint;
    v_lvat := round(v_amt::numeric * r.bps / 10000)::bigint;
    v_no := v_no + 1;
    INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, item_id, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot,
           line_vat_agorot, warehouse_id, is_financial_credit_only, line_doc_discount_alloc_agorot)
    VALUES (c.tenant_id, v_doc, v_no, '2', r.item_id, r.description, v_q, round(v_amt::numeric * 100000000 / v_q)::bigint,
            0, v_amt, r.vat_rule_id, r.bps, v_lvat, r.warehouse_id, false, 0)
    RETURNING id INTO v_line;
    INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id, link_kind,
           is_primary_base_doc, linked_qty_scaled4)
    -- the link never claims more than is still unbilled on the receipt (Ring 4 ck_stock_link_qty); an over-billed
    -- quantity stays on the 700 line and is already flagged QTY_EXCEEDS_RECEIVED, so the invoice is NEEDS_REVIEW
    VALUES (c.tenant_id, g.id, r.grn_line_id, v_doc, v_line, 'FULFILLMENT', true, LEAST(v_q, r.qty_remaining));
    v_net := v_net + v_amt;
    v_vat := v_vat + v_lvat;
  END LOOP;

  -- totals: one UPDATE on the draft (tier roles have no UPDATE on documents, so this goes through a guard helper)
  PERFORM ledger._l5_set_draft_totals(c.tenant_id, v_doc, v_net, v_vat);

  IF i.net_agorot_extracted IS DISTINCT FROM v_net THEN
    v_mism := v_mism || jsonb_build_object('code','NET_AMOUNT','expected',v_net,'actual',i.net_agorot_extracted);
  END IF;
  IF i.vat_agorot_extracted IS DISTINCT FROM v_vat THEN
    v_mism := v_mism || jsonb_build_object('code','VAT_AMOUNT','expected',v_vat,'actual',i.vat_agorot_extracted);
  END IF;
  IF i.total_agorot_extracted IS DISTINCT FROM v_net + v_vat THEN
    v_mism := v_mism || jsonb_build_object('code','TOTAL_AMOUNT','expected',v_net + v_vat,'actual',i.total_agorot_extracted);
  END IF;
  IF i.total_agorot_extracted IS DISTINCT FROM COALESCE(i.net_agorot_extracted, 0) + COALESCE(i.vat_agorot_extracted, 0) THEN
    v_mism := v_mism || jsonb_build_object('code','TOTAL_MISMATCH','expected',
                COALESCE(i.net_agorot_extracted, 0) + COALESCE(i.vat_agorot_extracted, 0),'actual',i.total_agorot_extracted);
  END IF;

  v_status := CASE WHEN jsonb_array_length(v_mism) = 0 THEN 'READY_TO_BOOK' ELSE 'NEEDS_REVIEW' END;
  v_result := jsonb_build_object('status', v_status, 'document_id', v_doc::text, 'grn_document_id', g.id::text,
                                 'net_agorot', v_net, 'vat_agorot', v_vat, 'total_agorot', v_net + v_vat,
                                 'line_count', v_no, 'mismatches', v_mism);
  UPDATE ledger.ap_inbox_invoices x
     SET supplier_id = g.supplier_id, proposed_document_id = v_doc, extracted_lines_jsonb = p_extracted_lines,
         match_result_jsonb = v_result, status = v_status
   WHERE x.tenant_id = c.tenant_id AND x.id = i.id;
  RETURN jsonb_build_object('inbox_id', i.id::text) || v_result;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._l5_set_draft_totals(p_tenant_id uuid, p_doc_id uuid, p_net bigint, p_vat bigint)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
  n integer;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement (helper: the same code as its caller l5_ap_inbox_match)
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  IF p_tenant_id <> c.tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.documents d
     SET amount_before_discount_agorot = p_net, amount_after_discount_agorot = p_net,
         vat_amount_agorot = p_vat, total_inc_vat_agorot = p_net + p_vat
   WHERE d.tenant_id = p_tenant_id AND d.id = p_doc_id AND d.status = 'DRAFT' AND d.created_by = c.actor_user_id;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN
    RAISE EXCEPTION 'AP_DOCUMENT_NOT_DRAFT: % is not a draft created by this actor', p_doc_id USING ERRCODE = 'L5409';
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l5_put_resource_metadata(p_resource_type text, p_resource_id uuid, p_metadata jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
  v_ok boolean;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  IF p_metadata IS NULL OR jsonb_typeof(p_metadata) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: metadata must be a JSON object' USING ERRCODE = 'L5422';
  END IF;
  IF octet_length(p_metadata::text) > 16384 THEN
    RAISE EXCEPTION 'PAYLOAD_TOO_LARGE: resource metadata is capped at 16KB' USING ERRCODE = 'L5413';
  END IF;
  v_ok := CASE p_resource_type
            WHEN 'document' THEN EXISTS (SELECT 1 FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_resource_id)
            WHEN 'ap_inbox_invoice' THEN EXISTS (SELECT 1 FROM ledger.ap_inbox_invoices i
                                                  WHERE i.tenant_id = c.tenant_id AND i.id = p_resource_id)
            ELSE NULL END;
  IF v_ok IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unsupported resource type %', p_resource_type USING ERRCODE = 'L5422';
  END IF;
  IF NOT v_ok THEN
    RAISE EXCEPTION 'NOT_FOUND: % %', p_resource_type, p_resource_id USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO ledger.resource_metadata AS m (tenant_id, resource_type, resource_id, metadata_jsonb, updated_by)
  VALUES (c.tenant_id, p_resource_type, p_resource_id, p_metadata, c.actor_user_id)
  ON CONFLICT (tenant_id, resource_type, resource_id)
  DO UPDATE SET metadata_jsonb = EXCLUDED.metadata_jsonb, updated_by = EXCLUDED.updated_by, updated_at = now();
  RETURN jsonb_build_object('resource_type', p_resource_type, 'resource_id', p_resource_id::text,
                            'bytes', octet_length(p_metadata::text));
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.l5_ar_payment_match(p_bank_feed_tx_id uuid, p_customer_id uuid DEFAULT NULL::uuid, p_proposal jsonb DEFAULT NULL::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  t          ledger.bank_feed_transactions;
  cu         ledger.customers;
  v_b        bigint;
  v_date     date;
  v_ref      text;
  v_payer    text;
  v_payer_k  text;
  v_tol      bigint := 0;
  v_fee_acct uuid;
  v_bank_gl  uuid;
  v_rule_gl  uuid;
  v_cust     uuid;
  v_ids_ref  uuid[];
  v_ids_name uuid[];
  v_all      uuid[];
  v_nsrc     integer := 0;
  v_refdocs  jsonb := '[]'::jsonb;
  v_mism     jsonb := '[]'::jsonb;
  v_alloc    jsonb := '[]'::jsonb;
  v_evid     jsonb;
  v_fee      bigint := 0;
  v_sum      bigint := 0;
  v_avail    bigint := 0;
  v_ids      uuid[];
  v_amts     bigint[];
  v_n        integer;
  v_mask     integer;
  v_k        integer;
  v_s        bigint;
  v_best     bigint;
  v_bestmask integer;
  v_ties     integer;
  v_rem      bigint;
  v_take     bigint;
  v_status   text;
  v_series   uuid;
  v_period   uuid;
  v_doc      uuid;
  v_match    uuid;
  v_fee_je   uuid;
  r          record;
  e          jsonb;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('ar.match_payment', p_doc_type => '400', p_counterparty_id => p_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  IF p_proposal IS NOT NULL AND jsonb_typeof(p_proposal) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: proposal must be an object' USING ERRCODE = 'L5422';
  END IF;
  IF p_proposal ? 'allocations' AND jsonb_typeof(p_proposal -> 'allocations') <> 'array' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: allocations must be an array' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO t FROM ledger.bank_feed_transactions x WHERE x.tenant_id = c.tenant_id AND x.id = p_bank_feed_tx_id;
  IF t.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: bank feed line %', p_bank_feed_tx_id USING ERRCODE = 'P0002';
  END IF;
  IF t.direction <> 'INFLOW' OR t.tx_status <> 'BOOKED' OR t.quarantined OR t.currency_code <> 'ILS'
     OR t.bank_account_id IS NULL OR t.amount_minor <= 0 OR t.overlap_status NOT IN ('UNIQUE_OK','CONFIRMED_DISTINCT') THEN
    RAISE EXCEPTION 'AR_BANK_LINE_NOT_MATCHABLE: only a booked, unquarantined ILS credit on a bank account can settle invoices'
      USING ERRCODE = 'L5422';
  END IF;
  IF t.triage_status IN ('RECONCILED','PARTIALLY_RECONCILED','IGNORED_DUPLICATE')
     OR EXISTS (SELECT 1 FROM ledger.external_recon_bank_lines eb
                  JOIN ledger.reconciliations rc ON rc.tenant_id = eb.tenant_id AND rc.id = eb.reconciliation_id
                 WHERE eb.tenant_id = c.tenant_id AND eb.bank_feed_tx_id = t.id AND rc.status = 'ACTIVE') THEN
    RAISE EXCEPTION 'AR_BANK_LINE_RECONCILED: bank line % is already reconciled', t.id USING ERRCODE = 'L5409';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.ar_payment_matches m
              WHERE m.tenant_id = c.tenant_id AND m.bank_feed_tx_id = t.id AND m.status IN ('READY_TO_COMMIT','COMMITTED')) THEN
    RAISE EXCEPTION 'AR_MATCH_EXISTS: bank line % already has a ready or committed match', t.id USING ERRCODE = 'L5409';
  END IF;
  IF p_customer_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = p_customer_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', p_customer_id USING ERRCODE = 'P0002';
  END IF;

  v_b    := t.amount_minor;
  v_date := COALESCE(t.value_date, t.booking_date, t.tx_date);
  v_ref  := concat_ws(' ', p_proposal ->> 'reference_hint', t.entry_reference, t.description_raw);
  v_payer := COALESCE(NULLIF(btrim(p_proposal ->> 'payer_name_hint'), ''), t.counterparty_raw);
  v_payer_k := ledger._l5_ar_norm(v_payer);
  SELECT s.fee_tolerance_agorot, s.fee_gl_account_id INTO v_tol, v_fee_acct
    FROM ledger.ar_payment_match_settings s WHERE s.tenant_id = c.tenant_id;
  v_tol := COALESCE(v_tol, 0);

  -- ---- customer signals
  -- (a) invoice numbers in the reference / bank text (any finalized customer invoice of the tenant)
  SELECT COALESCE(jsonb_agg(jsonb_build_object('document_id', d.id::text, 'doc_no', d.doc_no, 'customer_id', d.customer_id::text)
                            ORDER BY d.doc_no), '[]'::jsonb),
         array_agg(DISTINCT d.customer_id)
    INTO v_refdocs, v_ids_ref
    FROM ledger.documents d
   WHERE d.tenant_id = c.tenant_id AND d.doc_type IN ('305','310') AND d.status = 'FINALIZED' AND d.customer_id IS NOT NULL
     AND d.doc_no IS NOT NULL AND length(d.doc_no) >= 3 AND v_ref <> ''
     AND (v_ref ~ ('(^|[^0-9A-Za-z])' || regexp_replace(d.doc_no, '([^0-9A-Za-z])', '\\\1', 'g') || '($|[^0-9A-Za-z])')
          OR regexp_replace(d.doc_no, '[^0-9]', '', 'g') IN (SELECT x[1] FROM regexp_matches(v_ref, '([0-9]{3,})', 'g') AS x));
  -- (b) payer name (exact key, or the bank text contains the customer's name key)
  IF v_payer_k IS NOT NULL THEN
    SELECT array_agg(x.id ORDER BY x.id) INTO v_ids_name
      FROM ledger.customers x
     WHERE x.tenant_id = c.tenant_id AND x.is_active
       AND ledger._l5_ar_norm(x.legal_name) IS NOT NULL
       AND (ledger._l5_ar_norm(x.legal_name) = v_payer_k
            OR (length(ledger._l5_ar_norm(x.legal_name)) >= 4 AND strpos(v_payer_k, ledger._l5_ar_norm(x.legal_name)) > 0));
  END IF;
  v_nsrc := (p_customer_id IS NOT NULL)::int + (t.identified_customer_id IS NOT NULL)::int
          + (COALESCE(cardinality(v_ids_ref), 0) > 0)::int + (COALESCE(cardinality(v_ids_name), 0) > 0)::int;
  SELECT array_agg(DISTINCT u ORDER BY u) INTO v_all
    FROM unnest(array_remove(ARRAY[p_customer_id, t.identified_customer_id] || COALESCE(v_ids_ref, '{}') || COALESCE(v_ids_name, '{}'), NULL)) u;

  IF COALESCE(cardinality(v_all), 0) = 0 THEN
    v_mism := v_mism || jsonb_build_object('code', 'CUSTOMER_UNIDENTIFIED');
  ELSIF cardinality(v_all) = 1 THEN
    v_cust := v_all[1];
  ELSIF p_customer_id IS NOT NULL OR v_nsrc > 1 THEN
    v_cust := p_customer_id;
    v_mism := v_mism || jsonb_build_object('code', 'CUSTOMER_HINT_CONFLICT', 'candidates', to_jsonb(v_all::text[]));
  ELSE
    v_mism := v_mism || jsonb_build_object('code', 'CUSTOMER_AMBIGUOUS', 'candidates', to_jsonb(v_all::text[]));
  END IF;
  v_evid := jsonb_build_object('explicit_customer_id', p_customer_id::text, 'feed_customer_id', t.identified_customer_id::text,
                               'referenced_invoices', v_refdocs, 'name_customer_ids', to_jsonb(COALESCE(v_ids_name, '{}')::text[]),
                               'payer_name', v_payer, 'fee_tolerance_agorot', v_tol);

  -- ---- allocation (only for an unambiguous customer)
  IF jsonb_array_length(v_mism) = 0 THEN
    SELECT * INTO cu FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = v_cust;
    CREATE TEMP TABLE IF NOT EXISTS _l5_ar_cand (
      document_id uuid, doc_no text, doc_type text, doc_date date, open_agorot bigint, pending_agorot bigint,
      avail_agorot bigint, referenced boolean) ON COMMIT DROP;
    DELETE FROM _l5_ar_cand;
    INSERT INTO _l5_ar_cand
    SELECT d.id, d.doc_no, d.doc_type::text, d.doc_date, COALESCE(o.open_amt, 0), COALESCE(p.pend, 0),
           COALESCE(o.open_amt, 0) - COALESCE(p.pend, 0),
           EXISTS (SELECT 1 FROM jsonb_array_elements(v_refdocs) rd WHERE rd ->> 'document_id' = d.id::text)
      FROM ledger.documents d
      LEFT JOIN LATERAL (
        SELECT sum(oi.open_signed_agorot)::bigint AS open_amt
          FROM ledger.journal_entries je
          JOIN ledger.v_open_items oi ON oi.tenant_id = je.tenant_id AND oi.journal_entry_id = je.id
         WHERE je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
           AND oi.account_id = cu.gl_account_id AND oi.open_signed_agorot > 0) o ON true
      LEFT JOIN LATERAL (
        SELECT sum((a ->> 'amount_agorot')::bigint)::bigint AS pend
          FROM ledger.ar_payment_matches m, jsonb_array_elements(m.allocations_jsonb) a
         WHERE m.tenant_id = d.tenant_id AND m.status = 'READY_TO_COMMIT' AND a ->> 'document_id' = d.id::text) p ON true
     WHERE d.tenant_id = c.tenant_id AND d.customer_id = cu.id AND d.doc_type IN ('305','310') AND d.status = 'FINALIZED';

    -- a referenced invoice of this customer that has nothing open is flagged, never silently skipped
    FOR r IN SELECT * FROM _l5_ar_cand WHERE referenced AND avail_agorot <= 0 ORDER BY doc_date, doc_no LOOP
      v_mism := v_mism || jsonb_build_object('code', 'INVOICE_NOT_OPEN', 'document_id', r.document_id::text, 'doc_no', r.doc_no);
    END LOOP;

    IF jsonb_array_length(COALESCE(p_proposal -> 'allocations', '[]'::jsonb)) > 0 THEN
      -- explicit proposal from the agent: validated line by line
      FOR e IN SELECT x FROM jsonb_array_elements(p_proposal -> 'allocations') x LOOP
        IF jsonb_typeof(e) <> 'object' OR jsonb_typeof(e -> 'document_id') <> 'string' OR jsonb_typeof(e -> 'amount_agorot') <> 'number'
           OR (e ->> 'document_id') !~ '^[0-9a-fA-F-]{36}$' OR (e ->> 'amount_agorot') !~ '^[0-9]+$' THEN
          RAISE EXCEPTION 'VALIDATION_FAILED: each allocation needs document_id (uuid) and a positive integer amount_agorot'
            USING ERRCODE = 'L5422';
        END IF;
        IF (SELECT count(*) FROM jsonb_array_elements(p_proposal -> 'allocations') y WHERE y ->> 'document_id' = e ->> 'document_id') > 1 THEN
          RAISE EXCEPTION 'VALIDATION_FAILED: document % is allocated twice', e ->> 'document_id' USING ERRCODE = 'L5422';
        END IF;
        SELECT * INTO r FROM _l5_ar_cand x WHERE x.document_id = (e ->> 'document_id')::uuid;
        IF r.document_id IS NULL OR r.avail_agorot <= 0 THEN
          v_mism := v_mism || jsonb_build_object('code', 'INVOICE_NOT_OPEN', 'document_id', e ->> 'document_id');
          CONTINUE;
        END IF;
        IF (e ->> 'amount_agorot')::bigint <= 0 OR (e ->> 'amount_agorot')::bigint > r.avail_agorot THEN
          v_mism := v_mism || jsonb_build_object('code', 'ALLOCATION_EXCEEDS_OPEN', 'document_id', r.document_id::text,
                                                 'doc_no', r.doc_no, 'expected', r.avail_agorot, 'actual', (e ->> 'amount_agorot')::bigint);
          CONTINUE;
        END IF;
        v_alloc := v_alloc || jsonb_build_object('document_id', r.document_id::text, 'doc_no', r.doc_no, 'doc_type', r.doc_type,
                                                 'open_agorot', r.avail_agorot, 'amount_agorot', (e ->> 'amount_agorot')::bigint);
        v_sum := v_sum + (e ->> 'amount_agorot')::bigint;
      END LOOP;
      IF jsonb_array_length(v_mism) = 0 THEN
        IF v_sum < v_b THEN
          v_mism := v_mism || jsonb_build_object('code', 'UNAPPLIED_AMOUNT', 'expected', v_b, 'actual', v_sum);
        ELSIF v_sum - v_b > v_tol THEN
          v_mism := v_mism || jsonb_build_object('code', 'DIFFERENCE_OUTSIDE_TOLERANCE', 'difference', v_sum - v_b, 'tolerance', v_tol);
        ELSE
          v_fee := v_sum - v_b;
        END IF;
      END IF;
    ELSIF jsonb_array_length(v_mism) = 0 THEN
      -- automatic proposal: referenced invoices if the reference names any, else every open invoice of the customer
      SELECT array_agg(document_id ORDER BY doc_date, doc_no, document_id), array_agg(avail_agorot ORDER BY doc_date, doc_no, document_id),
             COALESCE(sum(avail_agorot), 0)
        INTO v_ids, v_amts, v_avail
        FROM _l5_ar_cand
       WHERE avail_agorot > 0 AND (referenced OR NOT EXISTS (SELECT 1 FROM _l5_ar_cand z WHERE z.referenced));
      v_n := COALESCE(cardinality(v_ids), 0);
      IF v_n = 0 THEN
        v_mism := v_mism || jsonb_build_object('code', 'UNAPPLIED_AMOUNT', 'expected', v_b, 'actual', 0);
      ELSIF v_b > v_avail THEN
        v_mism := v_mism || jsonb_build_object('code', 'UNAPPLIED_AMOUNT', 'expected', v_b, 'actual', v_avail);
      ELSE
        -- the invoice set whose total exceeds the payment by the least amount, within the fee tolerance; a tie is ambiguous
        IF v_n <= 12 THEN
          FOR v_mask IN 1 .. (1 << v_n) - 1 LOOP
            v_s := 0;
            FOR v_k IN 1 .. v_n LOOP
              IF (v_mask >> (v_k - 1)) & 1 = 1 THEN
                v_s := v_s + v_amts[v_k];
              END IF;
            END LOOP;
            IF v_s >= v_b AND v_s - v_b <= v_tol THEN
              IF v_best IS NULL OR v_s - v_b < v_best THEN
                v_best := v_s - v_b; v_bestmask := v_mask; v_ties := 1;
              ELSIF v_s - v_b = v_best THEN
                v_ties := v_ties + 1;
              END IF;
            END IF;
          END LOOP;
        END IF;
        IF v_best IS NOT NULL AND v_ties = 1 THEN
          FOR v_k IN 1 .. v_n LOOP
            IF (v_bestmask >> (v_k - 1)) & 1 = 1 THEN
              SELECT * INTO r FROM _l5_ar_cand x WHERE x.document_id = v_ids[v_k];
              v_alloc := v_alloc || jsonb_build_object('document_id', r.document_id::text, 'doc_no', r.doc_no, 'doc_type', r.doc_type,
                                                       'open_agorot', r.avail_agorot, 'amount_agorot', r.avail_agorot);
            END IF;
          END LOOP;
          v_fee := v_best;
        ELSIF v_best IS NOT NULL OR (v_n > 1 AND NOT EXISTS (SELECT 1 FROM _l5_ar_cand z WHERE z.referenced)) THEN
          v_mism := v_mism || jsonb_build_object('code', 'AMBIGUOUS_ALLOCATION', 'candidate_count', v_n,
                                                 'equal_best_sets', COALESCE(v_ties, 0));
        ELSE
          -- partial payment: one candidate, or the invoices the reference names, oldest first
          v_rem := v_b;
          FOR v_k IN 1 .. v_n LOOP
            EXIT WHEN v_rem = 0;
            SELECT * INTO r FROM _l5_ar_cand x WHERE x.document_id = v_ids[v_k];
            v_take := LEAST(v_rem, r.avail_agorot);
            v_alloc := v_alloc || jsonb_build_object('document_id', r.document_id::text, 'doc_no', r.doc_no, 'doc_type', r.doc_type,
                                                     'open_agorot', r.avail_agorot, 'amount_agorot', v_take);
            v_rem := v_rem - v_take;
          END LOOP;
        END IF;
      END IF;
    END IF;

    IF v_fee > 0 AND v_fee_acct IS NULL THEN
      v_mism := v_mism || jsonb_build_object('code', 'FEE_ACCOUNT_MISSING', 'fee_agorot', v_fee);
    END IF;
    -- the receipt debits the 400 BANK rule account; the feed line sits on its bank account's GL: they must be one account
    SELECT b.gl_account_id INTO v_bank_gl FROM ledger.bank_accounts b WHERE b.tenant_id = c.tenant_id AND b.id = t.bank_account_id;
    v_rule_gl := ledger._l5_ar_receipt_bank_gl(c.tenant_id, cu.tax_classification, v_date);
    IF v_bank_gl IS DISTINCT FROM v_rule_gl THEN
      v_mism := v_mism || jsonb_build_object('code', 'BANK_GL_MISMATCH', 'expected', v_rule_gl::text, 'actual', v_bank_gl::text);
    END IF;
  END IF;

  v_status := CASE WHEN jsonb_array_length(v_mism) = 0 THEN 'READY_TO_COMMIT' ELSE 'NEEDS_REVIEW' END;
  IF v_status = 'NEEDS_REVIEW' THEN
    v_alloc := '[]'::jsonb; v_fee := 0;
  END IF;

  -- ---- drafts (READY only): receipt 400, one bank-transfer payment, PAYMENT_AGAINST per invoice
  IF v_status = 'READY_TO_COMMIT' THEN
    SELECT s.id INTO v_series FROM ledger.document_series s
     WHERE s.tenant_id = c.tenant_id AND s.doc_type = '400' AND s.is_default ORDER BY s.id LIMIT 1;
    SELECT p.id INTO v_period FROM ledger.fiscal_periods p
     WHERE p.tenant_id = c.tenant_id AND p.period_kind = 'REGULAR' AND v_date BETWEEN p.start_date AND p.end_date
     ORDER BY p.start_date LIMIT 1;
    IF v_series IS NULL OR v_period IS NULL THEN
      RAISE EXCEPTION 'AR_SETUP_MISSING: no default 400 series or no fiscal period for %', v_date USING ERRCODE = 'L5422';
    END IF;
    v_sum := (SELECT COALESCE(sum((a ->> 'amount_agorot')::bigint), 0) FROM jsonb_array_elements(v_alloc) a);
    INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
           vat_period_id, currency_code, fx_rate_unit, amount_before_discount_agorot, doc_discount_agorot,
           rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
           withholding_tax_agorot, receipt_signer_exemption_kind, created_by, created_via_api_key_id)
    VALUES (c.tenant_id, '400', v_series, 'DRAFT', v_cust, v_date, v_date, v_date, v_period, 'ILS', 1, v_sum, 0, 0, v_sum, 0, v_sum,
            0, 'BANK_STANDING_ORDER', c.actor_user_id, CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END)
    RETURNING id INTO v_doc;
    INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, due_date, amount_agorot)
    VALUES (c.tenant_id, v_doc, 1, '4', v_date, v_sum);
    FOR e IN SELECT x FROM jsonb_array_elements(v_alloc) x LOOP
      INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot)
      VALUES (c.tenant_id, (e ->> 'document_id')::uuid, v_doc, 'PAYMENT_AGAINST', (e ->> 'amount_agorot')::bigint);
    END LOOP;
  END IF;

  UPDATE ledger.ar_payment_matches x SET status = 'SUPERSEDED'
   WHERE x.tenant_id = c.tenant_id AND x.bank_feed_tx_id = t.id AND x.status = 'NEEDS_REVIEW';
  INSERT INTO ledger.ar_payment_matches (tenant_id, bank_feed_tx_id, status, customer_id, bank_amount_agorot, receipt_amount_agorot,
         fee_agorot, fee_gl_account_id, bank_gl_account_id, allocations_jsonb, proposal_jsonb, evidence_jsonb, mismatches_jsonb,
         proposed_document_id, created_by, created_via_api_key_id)
  VALUES (c.tenant_id, t.id, v_status, v_cust, v_b, CASE WHEN v_status = 'READY_TO_COMMIT' THEN v_sum END, v_fee,
          CASE WHEN v_fee > 0 THEN v_fee_acct END, v_bank_gl, v_alloc, p_proposal, v_evid, v_mism, v_doc, c.actor_user_id,
          CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END)
  RETURNING id INTO v_match;
  IF v_status = 'READY_TO_COMMIT' AND v_fee > 0 THEN
    v_fee_je := ledger._l5_ar_draft_fee_entry(v_match);
  END IF;

  RETURN jsonb_build_object('match_id', v_match::text, 'status', v_status, 'bank_feed_tx_id', t.id::text,
                            'customer_id', v_cust::text, 'bank_amount_agorot', v_b,
                            'receipt_amount_agorot', CASE WHEN v_status = 'READY_TO_COMMIT' THEN v_sum END,
                            'fee_agorot', v_fee, 'allocations', v_alloc, 'mismatches', v_mism,
                            'document_id', v_doc::text, 'fee_journal_entry_id', v_fee_je::text, 'evidence', v_evid);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._l5_ar_receipt_bank_gl(p_tenant_id uuid, p_tax_class text, p_date date)
 RETURNS uuid
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement (helper: the same code as its caller l5_ar_payment_match)
  PERFORM ledger.l6_guard('ar.match_payment');
  c := ledger.l5_ctx();
  IF p_tenant_id <> c.tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  RETURN ledger._resolve_gl_rule(p_tenant_id, '400', p_tax_class, NULL, 'BANK', p_date);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._l5_ar_draft_fee_entry(p_match_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c    ledger.request_context;
  m    ledger.ar_payment_matches;
  t    ledger.bank_feed_transactions;
  fp   ledger.fiscal_periods;
  v_je uuid := ledger.gen_uuid_v7();
  v_dt date;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement (helper: the same code as its caller l5_ar_payment_match)
  PERFORM ledger.l6_guard('ar.match_payment');
  c := ledger.l5_ctx();
  SELECT * INTO m FROM ledger.ar_payment_matches x WHERE x.tenant_id = c.tenant_id AND x.id = p_match_id FOR UPDATE;
  IF m.id IS NULL OR m.status <> 'READY_TO_COMMIT' OR m.created_by <> c.actor_user_id OR m.fee_agorot <= 0
     OR m.fee_journal_entry_id IS NOT NULL OR m.fee_gl_account_id IS NULL OR m.bank_gl_account_id IS NULL THEN
    RAISE EXCEPTION 'AR_FEE_ENTRY_NOT_ALLOWED: match % has no pending fee of this actor', p_match_id USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO t FROM ledger.bank_feed_transactions x WHERE x.tenant_id = c.tenant_id AND x.id = m.bank_feed_tx_id;
  v_dt := COALESCE(t.value_date, t.booking_date, t.tx_date);
  SELECT * INTO fp FROM ledger.fiscal_periods p
   WHERE p.tenant_id = c.tenant_id AND p.period_kind = 'REGULAR' AND v_dt BETWEEN p.start_date AND p.end_date
   ORDER BY p.start_date LIMIT 1;
  IF fp.id IS NULL THEN
    RAISE EXCEPTION 'AR_SETUP_MISSING: no fiscal period for %', v_dt USING ERRCODE = 'L5422';
  END IF;
  INSERT INTO ledger.journal_entries (id, tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
         entry_type_label, posting_date, doc_date, value_date, description, source_system, external_ref, created_by,
         created_via_api_key_id)
  VALUES (v_je, c.tenant_id, fp.fiscal_year_id, fp.id, 'DRAFT', 'POSITIVE', 'BANK_FEE_INTEREST', 'BANK_FEE', v_dt, v_dt, v_dt,
          'Bank fee on customer payment', 'L5:AR_MATCH', m.id::text, c.actor_user_id,
          CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END);
  INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_memo)
  VALUES (c.tenant_id, v_je, 1, m.fee_gl_account_id, 'DEBIT', m.fee_agorot, 'Bank fee'),
         (c.tenant_id, v_je, 2, m.bank_gl_account_id, 'CREDIT', m.fee_agorot, 'Bank fee');
  UPDATE ledger.ar_payment_matches x SET fee_journal_entry_id = v_je WHERE x.tenant_id = c.tenant_id AND x.id = m.id;
  RETURN v_je;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.commit_ap_inbox_booking(p_inbox_id uuid, p_approval_token_id uuid, p_expected_total_agorot bigint DEFAULT NULL::bigint)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context;
  i      ledger.ap_inbox_invoices;
  d      ledger.documents;
  v_sha  bytea;
  v_appr uuid;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard_irreversible('FINALIZE_DOCUMENT', 'docs.finalize_invoice', p_doc_type => '700');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: booking needs a human-approved FINALIZE_DOCUMENT token' USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO i FROM ledger.ap_inbox_invoices x WHERE x.tenant_id = c.tenant_id AND x.id = p_inbox_id FOR UPDATE;
  IF i.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: ap inbox invoice %', p_inbox_id USING ERRCODE = 'P0002';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.approval_tokens t
              WHERE t.tenant_id = c.tenant_id AND t.id = p_approval_token_id AND t.consumed_at IS NOT NULL) THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REPLAYED: token was already used' USING ERRCODE = 'L5409';
  END IF;
  IF i.status <> 'READY_TO_BOOK' OR i.proposed_document_id IS NULL THEN
    RAISE EXCEPTION 'AP_INBOX_NOT_READY: inbox invoice is %', i.status USING ERRCODE = 'L5409';
  END IF;

  -- lock order: inbox -> Ring 4 prelock ranks (tenant, actor, periods, accounts, supplier, packs, items) -> document
  PERFORM ledger._r4a_doc_prelock(c.tenant_id, i.proposed_document_id, c.actor_user_id);
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = i.proposed_document_id FOR UPDATE;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'AP_DOCUMENT_NOT_DRAFT: proposed document is %', d.status USING ERRCODE = 'L5409';
  END IF;
  -- UI computation firewall: a client that shows a total must send it; one agora off is refused
  IF p_expected_total_agorot IS NOT NULL AND p_expected_total_agorot <> d.total_inc_vat_agorot THEN
    RAISE EXCEPTION 'TOTAL_MISMATCH: expected_total_agorot % <> document total %', p_expected_total_agorot, d.total_inc_vat_agorot
      USING ERRCODE = 'L5422';
  END IF;

  v_sha := ledger.jcs_sha256(ledger._l5_ap_booking_payload(c.tenant_id, i.id));
  PERFORM ledger._l5_consume_approval_token(p_approval_token_id, 'FINALIZE_DOCUMENT', d.id, d.revision, v_sha);

  PERFORM ledger.finalize_document(c.tenant_id, d.id, c.actor_user_id,
                                   CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END,
                                   p_approval_token_id, NULL);

  SELECT t.approved_by INTO v_appr FROM ledger.approval_tokens t WHERE t.tenant_id = c.tenant_id AND t.id = p_approval_token_id;
  UPDATE ledger.ap_inbox_invoices x SET status = 'BOOKED', booked_document_id = d.id, reviewed_by = v_appr
   WHERE x.tenant_id = c.tenant_id AND x.id = i.id;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = d.id;
  RETURN jsonb_build_object('inbox_id', i.id::text, 'status', 'BOOKED', 'document_id', d.id::text,
                            'document_status', d.status, 'doc_no', d.doc_no, 'approval_token_id', p_approval_token_id::text,
                            'approved_by', v_appr::text);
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
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard_irreversible('MATCH_AR_PAYMENT', 'ar.commit_payment_match', p_doc_type => '400');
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

CREATE OR REPLACE FUNCTION ledger.post_loan_drawdown(p_tenant_id uuid, p_loan_id uuid, p_value_date date, p_amount_minor bigint, p_fee_minor bigint, p_fx_rate_micros bigint, p_fx_rate_unit integer, p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor   UUID;
  v_loan    ledger.loans%ROWTYPE;
  v_bank_gl UUID;
  v_emp     BOOLEAN;
  v_fx      BOOLEAN;
  v_mu      SMALLINT;
  v_solo    BOOLEAN;
  v_sched   BIGINT;
  v_net     BIGINT;
  v_prn_b   BIGINT;
  v_bank_b  BIGINT;
  v_fee_b   BIGINT;
  v_fee_acc UUID;
  v_lines   JSONB := '[]'::jsonb;
  v_je      UUID;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard_irreversible('POST_LOAN_DRAWDOWN', 'finance.loans');
  -- 0171: no caller (agent, API key or person) posts a drawdown without a human console approval
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: a loan drawdown needs a human-approved POST_LOAN_DRAWDOWN token for loan %', p_loan_id
      USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = p_loan_id;
  IF v_loan.id IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_NOT_FOUND: %', p_loan_id USING ERRCODE = 'P0002';
  END IF;
  SELECT gl_account_id INTO v_bank_gl FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_loan.bank_account_id;
  IF v_bank_gl IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_NO_BANK: loan % has no bank account to receive the drawdown', v_loan.loan_no USING ERRCODE = '22023';
  END IF;
  v_emp := v_loan.loan_kind = 'EMPLOYEE_LOAN_3T';
  v_fx  := v_loan.currency_code <> 'ILS';
  IF p_value_date IS NULL OR p_amount_minor IS NULL OR p_fee_minor IS NULL OR p_amount_minor <= 0 OR p_fee_minor < 0
     OR p_fee_minor >= p_amount_minor THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_ARGS: value date, amount > 0 and 0 <= fee < amount are required' USING ERRCODE = '22023';
  END IF;
  IF v_emp AND p_fee_minor <> 0 THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_ARGS: an employee loan (3(ט)) carries no lender fee' USING ERRCODE = '22023';
  END IF;
  IF v_fx AND (p_fx_rate_micros IS NULL OR p_fx_rate_unit IS NULL OR p_fx_rate_micros <= 0 OR p_fx_rate_unit NOT IN (1, 100, 1000)) THEN
    RAISE EXCEPTION 'R4D_LOAN_FX_RATE_REQUIRED: a % drawdown needs the value-date rate and its unit (1/100/1000)', v_loan.currency_code
      USING ERRCODE = '22023';
  END IF;
  IF NOT v_fx AND (p_fx_rate_micros IS NOT NULL OR p_fx_rate_unit IS NOT NULL) THEN
    RAISE EXCEPTION 'R4D_LOAN_FX_RATE_UNEXPECTED: an ILS drawdown takes no rate' USING ERRCODE = '22023';
  END IF;
  v_fee_acc := COALESCE(v_loan.fee_gl_account_id, v_loan.interest_expense_gl_account_id);

  -- lock order: ranks 1-5 + 17 (r4_prelock), then the loan (rank 34), then its schedule, then the token (rank 50), then the JE
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[p_value_date],
    ARRAY(SELECT x FROM unnest(ARRAY[v_loan.principal_gl_account_id, v_bank_gl,
                                     CASE WHEN p_fee_minor > 0 THEN v_fee_acc END]) x WHERE x IS NOT NULL));
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = p_loan_id FOR NO KEY UPDATE;
  IF v_loan.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'R4D_LOAN_NOT_ACTIVE: loan % is %', v_loan.loan_no, v_loan.status USING ERRCODE = '55000';
  END IF;
  IF v_loan.origination_je_id IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_ALREADY_DRAWN: loan % was drawn by entry %; a further tranche is a new loan card',
      v_loan.loan_no, v_loan.origination_je_id USING ERRCODE = '55000';
  END IF;
  IF v_loan.opening_remaining_principal_minor IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_CUTOVER_NO_DRAWDOWN: loan % was loaded at cutover (opening balance); it was drawn before the books opened',
      v_loan.loan_no USING ERRCODE = '55000';
  END IF;
  IF p_amount_minor <> v_loan.principal_original_minor THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_AMOUNT: loan % is % %, the drawdown says %', v_loan.loan_no, v_loan.principal_original_minor,
      v_loan.currency_code, p_amount_minor USING ERRCODE = '23514';
  END IF;
  IF p_value_date < v_loan.start_date OR p_value_date >= v_loan.maturity_date THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_DATE: % is outside the loan term % .. %', p_value_date, v_loan.start_date, v_loan.maturity_date
      USING ERRCODE = '23514';
  END IF;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF NOT COALESCE(v_solo, false) AND v_actor = v_loan.created_by THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_SELF_APPROVAL: the author of loan % may not post its drawdown', v_loan.loan_no USING ERRCODE = '42501';
  END IF;
  -- the repayment schedule must exist and repay exactly what is drawn, every instalment after the value date
  PERFORM 1 FROM ledger.loan_amortization_lines
   WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id ORDER BY installment_no FOR UPDATE;
  IF EXISTS (SELECT 1 FROM ledger.loan_amortization_lines
              WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id AND status IN ('POSTED','RECONCILED')) THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_AFTER_REPAYMENT: loan % already has posted instalments', v_loan.loan_no USING ERRCODE = '55000';
  END IF;
  SELECT COALESCE(sum(principal_minor), 0) INTO v_sched FROM ledger.loan_amortization_lines
   WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id AND status = 'PLANNED';
  IF v_sched <> p_amount_minor THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_SCHEDULE_INCOMPLETE: the schedule of % repays % of the % drawn', v_loan.loan_no, v_sched, p_amount_minor
      USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.loan_amortization_lines
              WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id AND status = 'PLANNED' AND due_date <= p_value_date) THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_SCHEDULE_DATE: an instalment of % falls due on or before the drawdown date %', v_loan.loan_no, p_value_date
      USING ERRCODE = '23514';
  END IF;

  -- 0171: the human approved exactly this loan, at this revision, with this card, these arguments and this schedule
  PERFORM ledger._l5_consume_console_token(p_tenant_id, p_approval_token_id, 'POST_LOAN_DRAWDOWN', p_loan_id, v_loan.revision,
    ledger.jcs_sha256(ledger._r4d_drawdown_payload(p_tenant_id, p_loan_id, p_value_date, p_amount_minor, p_fee_minor,
                                                    p_fx_rate_micros, p_fx_rate_unit)),
    v_actor);

  v_net := p_amount_minor - p_fee_minor;
  IF v_fx THEN
    SELECT minor_units INTO v_mu FROM ledger.currencies WHERE code = v_loan.currency_code;
    v_prn_b  := ledger.convert_fx_to_base(p_amount_minor, p_fx_rate_micros, p_fx_rate_unit, v_mu, 2::smallint);
    v_bank_b := ledger.convert_fx_to_base(v_net, p_fx_rate_micros, p_fx_rate_unit, v_mu, 2::smallint);
  ELSE
    v_prn_b := p_amount_minor; v_bank_b := v_net;
  END IF;
  v_fee_b := v_prn_b - v_bank_b;                -- the fee line absorbs the conversion agora
  IF v_prn_b <= 0 OR v_bank_b <= 0 THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_ARGS: the drawdown converts to % agorot', v_prn_b USING ERRCODE = '22023';
  END IF;

  v_lines := v_lines || jsonb_strip_nulls(jsonb_build_object('account_id', v_bank_gl,
    'side', CASE WHEN v_emp THEN 'CREDIT' ELSE 'DEBIT' END, 'amount', v_bank_b,
    'memo', CASE WHEN v_emp THEN 'הלוואת עובד ' ELSE 'משיכת הלוואה ' END || v_loan.loan_no,
    'fx_currency_code', CASE WHEN v_fx THEN v_loan.currency_code END,
    'fx_amount_minor', CASE WHEN v_fx THEN v_net END,
    'fx_rate_micros', CASE WHEN v_fx THEN p_fx_rate_micros END));
  IF v_fee_b > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_fee_acc, 'side', 'DEBIT', 'amount', v_fee_b,
      'memo', 'עמלת העמדה ' || v_loan.loan_no);
  END IF;
  v_lines := v_lines || jsonb_strip_nulls(jsonb_build_object('account_id', v_loan.principal_gl_account_id,
    'side', CASE WHEN v_emp THEN 'DEBIT' ELSE 'CREDIT' END, 'amount', v_prn_b,
    'memo', 'קרן ' || v_loan.loan_no,
    'fx_currency_code', CASE WHEN v_fx THEN v_loan.currency_code END,
    'fx_amount_minor', CASE WHEN v_fx THEN p_amount_minor END,
    'fx_rate_micros', CASE WHEN v_fx THEN p_fx_rate_micros END));

  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'GENERAL', 'posting_date', p_value_date, 'actor_user_id', v_actor,
                       'description', 'משיכת הלוואה ' || v_loan.loan_no, 'lines', v_lines),
    'PACK_FINANCE_OPS', 'loans', 'LOANDRAW:' || p_loan_id::text);
  UPDATE ledger.loans SET origination_je_id = v_je, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_loan_id;
  RETURN v_je;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.register_webhook_endpoint(p_tenant_id uuid, p_endpoint_url text, p_subscribed_events text[], p_approval_token_id uuid, p_primary_secret_enc bytea, p_kms_key_version integer DEFAULT 1)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;   -- 0341: assigned after the permission guard
  v_env    TEXT;
  v_events TEXT[];
  v_hash   BYTEA;
  v_id     UUID := ledger.gen_uuid_v7();
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard_irreversible('MANAGE_WEBHOOK', 'webhooks.manage');
  v_actor := ledger._l5i_actor(p_tenant_id);
  SELECT array_agg(DISTINCT e ORDER BY e) INTO v_events FROM unnest(p_subscribed_events) e;
  IF v_events IS NULL THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_NO_EVENTS: subscribe to at least one event' USING ERRCODE = '23514';
  END IF;

  SELECT payload_sha256 INTO v_hash FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_TOKEN_REQUIRED: a MANAGE_WEBHOOK approval token of this tenant is required'
      USING ERRCODE = '42501';
  END IF;
  IF v_hash IS DISTINCT FROM ledger.webhook_registration_payload_sha256(p_endpoint_url, v_events) THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_TOKEN_PAYLOAD_MISMATCH: the approval was given for a different URL or event set'
      USING ERRCODE = '42501';
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'MANAGE_WEBHOOK', p_tenant_id, v_actor);

  SELECT environment INTO v_env FROM ledger.tenants WHERE id = p_tenant_id;

  INSERT INTO ledger.webhook_endpoints (
    id, tenant_id, environment, endpoint_url, subscribed_events, is_active, approval_token_id, created_by
  ) VALUES (
    v_id, p_tenant_id, v_env, p_endpoint_url, v_events, false, p_approval_token_id, v_actor
  );
  INSERT INTO ledger.webhook_endpoint_secrets (
    tenant_id, environment, endpoint_id, kms_key_version, primary_secret_enc
  ) VALUES (
    p_tenant_id, v_env, v_id, p_kms_key_version, p_primary_secret_enc
  );
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'WEBHOOK_ENDPOINT_REGISTERED', 'webhook_endpoints', v_id, v_actor, NULL, NULL,
    jsonb_build_object('endpoint_url', p_endpoint_url, 'subscribed_events', to_jsonb(v_events),
                       'approval_token_id', p_approval_token_id));
  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.set_webhook_endpoint_active(p_tenant_id uuid, p_endpoint_id uuid, p_active boolean)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;   -- 0341: assigned after the permission guard
  v_ok    TIMESTAMPTZ;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement (activation starts outbound deliveries: irreversible; deactivation is containment: write)
  IF p_active THEN
    PERFORM ledger.l6_guard_irreversible('ACTIVATE_WEBHOOK_ENDPOINT', 'webhooks.manage');
  ELSE
    PERFORM ledger.l6_guard('webhooks.manage');
  END IF;
  v_actor := ledger._l5i_actor(p_tenant_id);
  SELECT challenge_verified_at INTO v_ok FROM ledger.webhook_endpoints
   WHERE tenant_id = p_tenant_id AND id = p_endpoint_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_ENDPOINT_UNKNOWN: endpoint % not found', p_endpoint_id USING ERRCODE = 'P0002';
  END IF;
  IF p_active AND v_ok IS NULL THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_CHALLENGE_PENDING: endpoint % has not passed the challenge handshake', p_endpoint_id
      USING ERRCODE = '55000';
  END IF;
  UPDATE ledger.webhook_endpoints SET is_active = p_active WHERE tenant_id = p_tenant_id AND id = p_endpoint_id;
  PERFORM ledger.append_audit_event(
    p_tenant_id, CASE WHEN p_active THEN 'WEBHOOK_ENDPOINT_ACTIVATED' ELSE 'WEBHOOK_ENDPOINT_DEACTIVATED' END,
    'webhook_endpoints', p_endpoint_id, v_actor, NULL, NULL, '{}'::jsonb);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.rotate_webhook_endpoint_secret(p_tenant_id uuid, p_endpoint_id uuid, p_new_secret_enc bytea, p_kms_key_version integer, p_grace_seconds integer DEFAULT 86400)
 RETURNS timestamp with time zone
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;   -- 0341: assigned after the permission guard
  v_sec   ledger.webhook_endpoint_secrets%ROWTYPE;
  v_until TIMESTAMPTZ;
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('webhooks.manage');
  v_actor := ledger._l5i_actor(p_tenant_id);
  IF p_grace_seconds IS NULL OR p_grace_seconds NOT BETWEEN 60 AND 604800 THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_GRACE_RANGE: grace must be 60..604800 seconds' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_sec FROM ledger.webhook_endpoint_secrets
   WHERE tenant_id = p_tenant_id AND endpoint_id = p_endpoint_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_ENDPOINT_UNKNOWN: endpoint % not found', p_endpoint_id USING ERRCODE = 'P0002';
  END IF;
  IF p_kms_key_version IS DISTINCT FROM v_sec.kms_key_version THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_KMS_VERSION: new secret must use kms_key_version % (got %)', v_sec.kms_key_version, p_kms_key_version
      USING ERRCODE = '22023';
  END IF;
  IF p_new_secret_enc = v_sec.primary_secret_enc THEN
    RAISE EXCEPTION 'L5I_WEBHOOK_SECRET_REUSE: the new secret equals the current one' USING ERRCODE = '22023';
  END IF;
  v_until := clock_timestamp() + make_interval(secs => p_grace_seconds);
  UPDATE ledger.webhook_endpoint_secrets
     SET secondary_secret_enc  = v_sec.primary_secret_enc,
         secondary_grace_until = v_until,
         primary_secret_enc    = p_new_secret_enc,
         rotated_at            = clock_timestamp()
   WHERE id = v_sec.id;
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'WEBHOOK_SECRET_ROTATED', 'webhook_endpoint_secrets', v_sec.id, v_actor, NULL, NULL,
    jsonb_build_object('endpoint_id', p_endpoint_id, 'secondary_grace_until', v_until));
  RETURN v_until;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.upsert_tenant_accessibility_settings(p_tenant_id uuid, p_coordinator_name text, p_coordinator_phone text, p_coordinator_email text, p_statement_updated_at date, p_tested_assistive_tech text[], p_statement_body_he text, p_logo_alt_text_he text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;   -- 0341: assigned after the permission guard
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard('portal.manage_accessibility');
  v_actor := ledger._l5i_actor(p_tenant_id);
  INSERT INTO ledger.tenant_accessibility_settings AS s (
    tenant_id, coordinator_name, coordinator_phone, coordinator_email, statement_updated_at,
    tested_assistive_tech, statement_body_he, logo_alt_text_he, updated_by, updated_at
  ) VALUES (
    p_tenant_id, p_coordinator_name, p_coordinator_phone, p_coordinator_email, p_statement_updated_at,
    COALESCE(p_tested_assistive_tech, ARRAY['NVDA','JAWS','VoiceOver','TalkBack']),
    p_statement_body_he, p_logo_alt_text_he, v_actor, now()
  )
  ON CONFLICT (tenant_id) DO UPDATE SET
    coordinator_name      = EXCLUDED.coordinator_name,
    coordinator_phone     = EXCLUDED.coordinator_phone,
    coordinator_email     = EXCLUDED.coordinator_email,
    statement_updated_at  = EXCLUDED.statement_updated_at,
    tested_assistive_tech = EXCLUDED.tested_assistive_tech,
    statement_body_he     = EXCLUDED.statement_body_he,
    logo_alt_text_he      = EXCLUDED.logo_alt_text_he,
    updated_by            = EXCLUDED.updated_by,
    updated_at            = now();
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'ACCESSIBILITY_SETTINGS_UPDATED', 'tenant_accessibility_settings', p_tenant_id, v_actor, NULL, NULL,
    jsonb_build_object('statement_updated_at', p_statement_updated_at));
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.append_tenant_statutory_notice(p_tenant_id uuid, p_notice_kind text, p_sent_date date, p_registered_mail_ref text, p_location_desc text, p_cloud_attestation_ref text DEFAULT NULL::text, p_valid_until date DEFAULT NULL::date)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;   -- 0341: assigned after the permission guard
  v_id    UUID := ledger.gen_uuid_v7();
BEGIN
  -- L6 phase 2 (S5 sweep): permission guard, the first statement
  PERFORM ledger.l6_guard_irreversible('APPEND_STATUTORY_NOTICE', 'console.statutory_notices');
  v_actor := ledger._l5i_actor(p_tenant_id);
  IF p_sent_date > (now() AT TIME ZONE 'Asia/Jerusalem')::date THEN
    RAISE EXCEPTION 'L5I_NOTICE_FUTURE_DATE: a notice cannot be recorded as sent on % (future)', p_sent_date
      USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.tenant_statutory_notices (
    id, tenant_id, notice_kind, sent_date, registered_mail_ref, location_desc,
    cloud_attestation_ref, valid_until, recorded_by
  ) VALUES (
    v_id, p_tenant_id, p_notice_kind, p_sent_date, p_registered_mail_ref, p_location_desc,
    p_cloud_attestation_ref, p_valid_until, v_actor
  );
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'STATUTORY_NOTICE_RECORDED', 'tenant_statutory_notices', v_id, v_actor, NULL, NULL,
    jsonb_build_object('notice_kind', p_notice_kind, 'sent_date', p_sent_date));
  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.cpa_report_gate(p_invoker text)
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context;
  v_role text;
  v_cpa  boolean;
BEGIN
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    -- 0341: like the 0299 seam. A session bound by API key (bind_authenticated_session) is checked for that user; the
    -- gateway login without a request context fails closed; other logins keep the 0130 rule.
    IF ledger.current_tenant_id() IS NOT NULL
       AND ledger.current_verified_session_actor(ledger.current_tenant_id()) IS NOT NULL THEN
      IF NOT COALESCE((ledger.iam_evaluate_access(ledger.current_tenant_id(),
                         ledger.current_verified_session_actor(ledger.current_tenant_id()), 'exports.read_reports')
                       ->> 'allowed')::boolean, false) THEN
        RETURN false;
      END IF;
    ELSIF session_user = 'il_erp_gateway' THEN
      RETURN false;
    END IF;
    RETURN p_invoker IS DISTINCT FROM 'il_erp_cpa_auditor';
  END IF;
  IF ledger.current_tenant_id() IS DISTINCT FROM c.tenant_id THEN
    RETURN false;
  END IF;
  -- L6 phase 2 (S5 sweep): READ guard in predicate form (exports.read_reports). A user actor must hold the permission;
  -- a request without a user actor (WORKER, any other non-user credential) sees no report rows. BREAK_GLASS keeps the
  -- 0130 rule (its role grants decide), as in the 0299 seam.
  IF c.credential_kind IS DISTINCT FROM 'BREAK_GLASS'
     AND NOT COALESCE((ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, 'exports.read_reports') ->> 'allowed')::boolean,
                      false) THEN
    RETURN false;
  END IF;
  SELECT u.role INTO v_role FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = c.actor_user_id;
  v_cpa := p_invoker = 'il_erp_cpa_auditor' OR c.effective_tier = 'CPA_AUDITOR' OR v_role = 'CPA_AUDITOR';
  IF NOT v_cpa THEN
    RETURN true;
  END IF;
  RETURN EXISTS (
    SELECT 1 FROM ledger.cpa_engagements e
     WHERE e.tenant_id = c.tenant_id AND e.user_id = c.actor_user_id AND e.revoked_at IS NULL
       AND now() >= e.starts_at AND now() < e.ends_at
       AND 'REPORTS' = ANY (e.allowed_scopes));
END;
$function$;
