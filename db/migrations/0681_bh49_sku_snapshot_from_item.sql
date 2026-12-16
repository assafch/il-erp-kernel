-- ============================================================================
-- 0681 — BH-49: the kernel owns document_lines.sku_snapshot (1.31 D110 field 1259).
--
-- Defect: no kernel path wrote document_lines.sku_snapshot from the item. ledger.l5_ap_inbox_match (0341) built the
-- lines of its DRAFT 700 with item_id and no sku_snapshot. A client draft with item_id and no snapshot kept NULL after
-- finalize, and a client snapshot that is not the item SKU was stored. ledger.v_doc_export_d110 (0650) reads D110[1259]
-- only from sku_snapshot, so the field was blank for stock items or held the client text.
-- Rule: research/03-gov-specs/01-open-format-1.31-spec.md section 4.5 (D110 field 1259, the internal SKU, mandatory
-- when the business manages stock, linked to M100[1455]) and section 7.2 item 4; compliance rule C-19; CLAUDE.md
-- zero-trust client boundary.
--
-- 1. Trigger trg_dl_sku_snapshot_from_item, BEFORE INSERT OR UPDATE OF item_id, sku_snapshot, document_id, tenant_id
--    on ledger.document_lines (ENABLE ALWAYS, as the other line guards). Only when the line has item_id and its
--    document is a DRAFT:
--      - sku_snapshot NULL                                   -> the item SKU;
--      - an UPDATE that moves the line to another item and leaves sku_snapshot as it was -> the new item SKU;
--      - a kernel path (current_user il_erp_guard: the credit note of record_shaam_outcome and
--        reissue_reverse_charge_action3 copy the lines of a FINALIZED source) -> the item SKU;
--      - any other value that is not the item SKU             -> SKU_SNAPSHOT_MISMATCH (23514).
--    A line of a document that is not a DRAFT is never changed: ledger.import_document writes FINALIZED documents
--    (the legacy SKU text stays exactly as loaded, also without item_id or when it differs from an item), and the
--    FINALIZED rows of native documents stay as they are (Appendix E immutability; old native lines with a NULL
--    snapshot keep NULL). items.internal_sku is frozen once a document line uses the item (tg_r4a_item_freeze), so the
--    value written at draft time is the item SKU at finalize time; 0680 checks it again at finalize.
--    The trigger function is SECURITY INVOKER (it tests current_user, as tg_dl_legacy_fields_import_only of 0590),
--    owner il_erp_owner, pinned search_path, no PUBLIC EXECUTE. Every role that writes document_lines (il_erp_guard,
--    il_erp_owner, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post) can read documents.status and
--    items.internal_sku. Lock order: no new lock (two reads by primary key).
-- 2. Backfill: the lines of DRAFT documents of ACTIVE tenants with item_id and a NULL snapshot get the item SKU, so a
--    draft written before this migration finalizes. No FINALIZED, PENDING_SHAAM or cancelled line is touched.
-- 3. ledger.l5_ap_inbox_match writes sku_snapshot from the item in its INSERT. Replaced from pg_get_functiondef on a DB
--    migrated to 0660; the only change is the sku_snapshot column of that INSERT. Owner il_erp_guard, SECURITY INVOKER,
--    VOLATILE, search_path and EXECUTE grants (il_erp_guard, il_erp_tier2_draft, il_erp_tier2_issue,
--    il_erp_tier3_post) are unchanged.
-- Not changed: the M100 logic and the 1.31 validator (no D110-to-M100 cross check; owner questions OQ-07, OQ-13,
-- OQ-17).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- 1. the trigger --------------------------------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_dl_sku_snapshot_from_item()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_status TEXT;
  v_sku    VARCHAR(20);
BEGIN
  IF NEW.item_id IS NULL THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.item_id IS NOT DISTINCT FROM OLD.item_id AND NEW.sku_snapshot IS NOT DISTINCT FROM OLD.sku_snapshot
     AND NEW.document_id IS NOT DISTINCT FROM OLD.document_id AND NEW.tenant_id IS NOT DISTINCT FROM OLD.tenant_id THEN
    RETURN NEW;
  END IF;

  SELECT d.status INTO v_status FROM ledger.documents d WHERE d.tenant_id = NEW.tenant_id AND d.id = NEW.document_id;
  IF v_status IS DISTINCT FROM 'DRAFT' THEN
    RETURN NEW;   -- the history import (FINALIZED documents) and non-draft rows keep their value
  END IF;

  SELECT i.internal_sku INTO v_sku FROM ledger.items i WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.item_id;
  IF NOT FOUND THEN
    RETURN NEW;   -- the item FK refuses an unknown item; 0680 checks the snapshot again at finalize
  END IF;

  IF NEW.sku_snapshot IS NULL
     OR (TG_OP = 'UPDATE' AND NEW.item_id IS DISTINCT FROM OLD.item_id AND NEW.sku_snapshot IS NOT DISTINCT FROM OLD.sku_snapshot)
     OR current_user = 'il_erp_guard' THEN
    NEW.sku_snapshot := v_sku;
  ELSIF NEW.sku_snapshot <> v_sku THEN
    RAISE EXCEPTION 'SKU_SNAPSHOT_MISMATCH: line % sku_snapshot % is not the SKU % of its item (the kernel writes the snapshot; send none)',
      NEW.line_no, NEW.sku_snapshot, v_sku
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_dl_sku_snapshot_from_item() OWNER TO il_erp_owner;
REVOKE ALL ON FUNCTION ledger.tg_dl_sku_snapshot_from_item() FROM PUBLIC;

CREATE TRIGGER trg_dl_sku_snapshot_from_item
  BEFORE INSERT OR UPDATE OF item_id, sku_snapshot, document_id, tenant_id ON ledger.document_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_dl_sku_snapshot_from_item();
ALTER TABLE ledger.document_lines ENABLE ALWAYS TRIGGER trg_dl_sku_snapshot_from_item;

-- 2. backfill of DRAFT lines ----------------------------------------------------------------------------------------
UPDATE ledger.document_lines dl
   SET sku_snapshot = i.internal_sku
  FROM ledger.items i, ledger.documents d, ledger.tenants t
 WHERE i.tenant_id = dl.tenant_id AND i.id = dl.item_id
   AND d.tenant_id = dl.tenant_id AND d.id = dl.document_id AND d.status = 'DRAFT'
   AND t.id = dl.tenant_id AND t.lifecycle_status = 'ACTIVE'
   AND dl.sku_snapshot IS NULL;

-- 3. ledger.l5_ap_inbox_match writes the snapshot -------------------------------------------------------------------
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
    INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot,
           line_vat_agorot, warehouse_id, is_financial_credit_only, line_doc_discount_alloc_agorot)
    VALUES (c.tenant_id, v_doc, v_no, '2', r.item_id,
            -- 0681 (BH-49): the kernel writes the SKU snapshot of the item (1.31 D110[1259])
            (SELECT it.internal_sku FROM ledger.items it WHERE it.tenant_id = c.tenant_id AND it.id = r.item_id),
            r.description, v_q, round(v_amt::numeric * 100000000 / v_q)::bigint,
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
