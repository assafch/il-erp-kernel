-- ============================================================================
-- 0742 — BH-63: a second AP inbox match on a goods receipt that a DRAFT 700 already claims answers a domain result.
--
-- Defect: POST /v1/ap-inbox/{a}/match with a goods receipt (600) answered 200 READY_TO_BOOK. POST /v1/ap-inbox/{b}/match
-- with the same grn_document_id and a new Idempotency-Key answered 422 VALIDATION_FAILED with the raw trigger text
-- 'ck_stock_link_qty: linked 200000 exceeds source quantity 100000'. Under 6-way and 12-way parallel load the losers got
-- the same raw 422. Integrity held (one link, no over-billing).
-- Rule: ledger.l5_ap_inbox_match (0681) says the link never claims more than is still unbilled on the receipt, but it
-- built its candidates from v_grni_unbilled_receipts, which counts only links of FINALIZED 700 invoices. A Ring 4
-- constraint name is not an API answer.
--
-- Fix (ledger.l5_ap_inbox_match only):
--   1. Each candidate's remaining quantity is LEAST(the view's unbilled quantity, abs(receipt line quantity) - the sum
--      of every link already on that receipt line). That sum is what tg_r4_stock_link_qty (ck_stock_link_qty) checks,
--      so it counts the DRAFT 700 links of earlier matches. A serial second match now answers the function's own domain
--      results: 422 AP_NOTHING_TO_BILL when nothing remains, or NEEDS_REVIEW with QTY_EXCEEDS_RECEIVED (expected = the
--      remainder) when extracted lines ask for more than remains.
--   2. Race: two matches can read the same remainder before either links. The trigger locks the receipt line (rank 27)
--      and the later one fails ck_stock_link_qty; the link INSERT now catches exactly that check_violation and raises
--      L5409 AP_GRN_CLAIMED_CONCURRENTLY (HTTP 409; the request rolls back, a retry answers the serial result). The lock
--      order is unchanged (no new lock: the receipt lines are not locked before the 700 header, rank 26).
-- Kept: ck_stock_link_qty as the last line of defence (every other check_violation is re-raised unchanged); two
-- half-quantity matches on one receipt both succeed; the 0681 SKU snapshot; every other check and mismatch code.
--
-- ledger.l5_ap_inbox_match keeps its signature (with DEFAULT NULL::jsonb), owner il_erp_guard, ACL (tier2_draft,
-- tier2_issue, tier3_post), SECURITY INVOKER, VOLATILE, search_path, and l6_guard as the first statement. Started from
-- pg_get_functiondef on a DB migrated through 0720.
-- ============================================================================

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

  -- candidate lines: what is still unbilled on the 600 (Ring 4 GRNI view), at the 600's own price.
  -- 0742 (BH-63): the view counts only FINALIZED 700 links, so a DRAFT 700 of an earlier match did not reduce it and a
  -- second match ran into ck_stock_link_qty. The remainder is also bounded by the receipt line quantity minus every link
  -- already on that line (draft matches included): the quantity tg_r4_stock_link_qty checks.
  CREATE TEMP TABLE IF NOT EXISTS _l5_match_lines (
    grn_line_id uuid, grn_line_no integer, item_id uuid, description text, qty_remaining bigint, grn_qty bigint,
    grn_total bigint, vat_rule_id uuid, bps integer, warehouse_id uuid) ON COMMIT DROP;
  DELETE FROM _l5_match_lines;
  INSERT INTO _l5_match_lines
  SELECT gl.id, gl.line_no, gl.item_id, gl.description, x.qty_remaining, gl.quantity_scaled4,
         gl.line_total_ex_vat_agorot, gl.vat_rule_id, gl.vat_rate_bps_snapshot, gl.warehouse_id
    FROM ledger.v_grni_unbilled_receipts u
    JOIN ledger.document_lines gl ON gl.tenant_id = u.tenant_id AND gl.id = u.line_id
    CROSS JOIN LATERAL (
      SELECT LEAST((u.qty_scaled4 - u.invoiced_qty_scaled4)::bigint,
                   abs(gl.quantity_scaled4) - (SELECT COALESCE(sum(lk.linked_qty_scaled4), 0)::bigint
                                                 FROM ledger.document_line_links lk
                                                WHERE lk.tenant_id = gl.tenant_id AND lk.source_line_id = gl.id)) AS qty_remaining
    ) x
   WHERE u.tenant_id = c.tenant_id AND u.document_id = g.id AND x.qty_remaining > 0;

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
    INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot,
           line_vat_agorot, warehouse_id, is_financial_credit_only, line_doc_discount_alloc_agorot)
    VALUES (c.tenant_id, v_doc, v_no, '2', r.item_id,
            -- 0681 (BH-49): the kernel writes the SKU snapshot of the item (1.31 D110[1259])
            (SELECT it.internal_sku FROM ledger.items it WHERE it.tenant_id = c.tenant_id AND it.id = r.item_id),
            r.description, v_q, round(v_amt::numeric * 100000000 / v_q)::bigint,
            0, v_amt, r.vat_rule_id, r.bps, v_lvat, r.warehouse_id, false, 0)
    RETURNING id INTO v_line;
    BEGIN
      INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id, link_kind,
             is_primary_base_doc, linked_qty_scaled4)
      -- the link never claims more than is still unbilled on the receipt (Ring 4 ck_stock_link_qty); an over-billed
      -- quantity stays on the 700 line and is already flagged QTY_EXCEEDS_RECEIVED, so the invoice is NEEDS_REVIEW
      VALUES (c.tenant_id, g.id, r.grn_line_id, v_doc, v_line, 'FULFILLMENT', true, LEAST(v_q, r.qty_remaining));
    EXCEPTION WHEN check_violation THEN
      -- 0742 (BH-63): only a concurrent match that linked the same receipt line after the candidates above were read
      -- gets here (the trigger locks the line, rank 27, and counts again). ck_stock_link_qty stays the last line of
      -- defence; the client gets a domain 409 instead of the constraint text. A retry answers the serial result.
      IF SQLERRM LIKE 'ck_stock_link_qty:%' THEN
        RAISE EXCEPTION 'AP_GRN_CLAIMED_CONCURRENTLY: a concurrent match claimed goods receipt line % first; retry the match',
          r.grn_line_no USING ERRCODE = 'L5409';
      END IF;
      RAISE;
    END;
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

-- CREATE OR REPLACE keeps the owner and the ACL; restate them so a rebuilt DB matches.
ALTER FUNCTION ledger.l5_ap_inbox_match(uuid,uuid,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l5_ap_inbox_match(uuid,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.l5_ap_inbox_match(uuid,uuid,jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
