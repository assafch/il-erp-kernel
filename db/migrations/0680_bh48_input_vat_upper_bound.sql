-- ============================================================================
-- 0680 — Finalize line math: an UPPER BOUND on the input VAT of 700 / 710 (BH-48); the finalize check of the SKU
-- snapshot (BH-49, the write path is 0681).
--
-- BH-48. Defect: ledger._kernel_check_document_line_math (0570, 0620) tested the VAT amount only on customer-side
--   documents (v_out). A 700 line with a base of 25.00 at the 18% rule and a line VAT of 20.00 or 50.00 finalized. The
--   journal entry debited the input VAT account with that amount, a T fact was written, generatePcn874 built the month,
--   and the kernel's own validatePcn874 then refused the file with error 212 (VAT above net x statutory rate).
--   Rule: CLAUDE.md zero-trust client boundary (the kernel alone calculates VAT); research/03-gov-specs/
--   02-pcn874-vat-spec.md section 3.2 field 6 and section 6.2 error 212.
--   New test 3b (700 / 710 only; lower input VAT stays legal, so this is a bound and not an equality):
--     base  = line total - document-discount allocation (as test 3)
--     vat   = HALF_UP(base x rate)                    the rate from the rule and the reference date (test 2)
--     VAT_AMOUNT_MISMATCH (23514) when |line VAT| > |vat| + 1, or when the line VAT is not 0 and its sign is not the
--     sign of the base (a base of 0 carries no VAT).
--   New test 4b (700 / 710 only), per kernel VAT rate, on the same sums as the BH-29 test 4 (0620):
--     cli = SUM(line VAT), line = SUM(HALF_UP(base x rate)), exact = SUM(base x rate) / 10000
--     VAT_AMOUNT_MISMATCH unless cli <= GREATEST(line, HALF_UP(exact)) (summed base >= 0), or
--     cli >= LEAST(line, HALF_UP(exact)) (summed base < 0). That is the upper end of the values BH-29 accepts; any VAT
--     nearer to zero (a partly deductible or unclaimed VAT) stays legal.
--   Import VAT: a line under a rule of PCN874 type R is not bounded here. Customs computes import VAT on the customs
--   value and pays it in whole shekels; the R fact shape constraint ck_jvf_r_shape (|VAT| <= HALF_UP(base x rate)
--   + 1.00 ILS, base <> 0) stays its limit. The test reads the type from the rule (vat_rules.pcn874_tx_type), never
--   from a client flag. The other import VAT path, ledger.post_import_vat_declaration (Pack B), writes no document
--   line and never reaches this function.
--   The history import (ledger.import_document, 0590 / 0650) never calls finalize, so legacy lines that break rule 212
--   still load.
--   Kept: tests 1, 2, 3 and 4 on customer-side documents (BH-03, BH-04, BH-29) and the header test, unchanged; the
--   zero-snapshot rule of the supplier side (0470: snapshot 0 and VAT 0 claims no input VAT).
--
-- BH-49 (finalize side). A line with item_id must carry the item SKU in sku_snapshot (1.31 spec section 4.5, D110
--   field 1259, linked to M100[1455]; section 7.2 item 4; C-19). 0681 writes it at line write. This function refuses a
--   finalize when a line still holds another value (SKU_SNAPSHOT_MISMATCH, 23514). It runs for every document type,
--   before the type filter. items.internal_sku is frozen once a document line uses the item (tg_r4a_item_freeze), so
--   the value checked here is the item SKU at finalize time.
--
-- Replaced from its live definition (pg_get_functiondef on a DB migrated to 0660). Owner il_erp_guard, ACL
-- (EXECUTE to il_erp_guard only), SECURITY DEFINER, STABLE and search_path are unchanged; the signature is unchanged.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger._kernel_check_document_line_math(p_tenant_id uuid, p_doc_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_doc        ledger.documents%ROWTYPE;
  v_out        BOOLEAN;
  v_src_types  TEXT[];
  v_own_date   DATE;
  v_orig_date  DATE;
  v_ln         RECORD;
  v_ref_date   DATE;
  v_rate       INTEGER;
  v_gross      NUMERIC;
  v_expected   NUMERIC;
  v_base       BIGINT;
  v_exact      NUMERIC;
  v_vat        BIGINT;
  v_sum_vat    BIGINT := 0;
  v_rates      INTEGER[] := '{}';
  v_rate_cli   BIGINT[]  := '{}';
  v_rate_line  BIGINT[]  := '{}';
  v_rate_exact NUMERIC[] := '{}';
  v_i          INTEGER;
  v_hu         BIGINT;   -- 0680: HALF_UP of the summed exact VAT of one rate
  v_sku        RECORD;   -- 0680 (BH-49)
BEGIN
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF NOT FOUND THEN
    RETURN;
  END IF;

  -- 0680 (BH-49): the SKU snapshot of a line with an item is the item SKU (D110[1259]); every document type
  SELECT dl.line_no, dl.sku_snapshot, i.internal_sku INTO v_sku
    FROM ledger.document_lines dl
    JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
   WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id
     AND dl.sku_snapshot IS DISTINCT FROM i.internal_sku
   ORDER BY dl.line_no
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'SKU_SNAPSHOT_MISMATCH: line % sku_snapshot % is not the SKU % of its item',
      v_sku.line_no, COALESCE(v_sku.sku_snapshot, 'NULL'), v_sku.internal_sku
      USING ERRCODE = '23514';
  END IF;

  IF v_doc.doc_type NOT IN ('305','310','320','330','331','332','340','345','700','710') THEN
    RETURN;
  END IF;

  v_out := v_doc.doc_type NOT IN ('700','710');
  v_own_date := COALESCE(v_doc.tax_point_date, v_doc.doc_date);
  v_src_types := CASE
    WHEN v_doc.doc_type IN ('330','331') THEN ARRAY['305','310','320']
    WHEN v_doc.doc_type = '710'         THEN ARRAY['700']
    ELSE NULL
  END;

  -- the credited invoice of the whole document (original_document_id, else any linked source invoice)
  IF v_src_types IS NOT NULL THEN
    SELECT COALESCE(o.tax_point_date, o.doc_date) INTO v_orig_date
      FROM ledger.documents o
     WHERE o.tenant_id = p_tenant_id AND o.id = v_doc.original_document_id AND o.doc_type::text = ANY (v_src_types);
    IF v_orig_date IS NULL THEN
      SELECT COALESCE(sd.tax_point_date, sd.doc_date) INTO v_orig_date
        FROM ledger.document_line_links dll
        JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
       WHERE dll.tenant_id = p_tenant_id AND dll.target_doc_id = p_doc_id AND sd.doc_type::text = ANY (v_src_types)
       ORDER BY COALESCE(sd.tax_point_date, sd.doc_date), sd.id
       LIMIT 1;
    END IF;
  END IF;

  FOR v_ln IN
    SELECT dl.id, dl.line_no, dl.quantity_scaled4, dl.unit_price_ex_vat_micros, dl.line_discount_agorot,
           dl.line_total_ex_vat_agorot, dl.line_doc_discount_alloc_agorot, dl.vat_rule_id, dl.vat_rate_bps_snapshot,
           dl.line_vat_agorot,
           vr.rule_code, vr.statutory_rate_bps, vr.effective_from, vr.effective_to,
           vr.pcn874_tx_type,   -- 0680: type R (import VAT on the customs value) is not bounded by the line base
           (SELECT COALESCE(sd.tax_point_date, sd.doc_date)
              FROM ledger.document_line_links dll
              JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
             WHERE v_src_types IS NOT NULL
               AND dll.tenant_id = p_tenant_id AND dll.target_doc_id = p_doc_id AND dll.target_line_id = dl.id
               AND sd.doc_type::text = ANY (v_src_types)
             ORDER BY dll.is_primary_base_doc DESC, COALESCE(sd.tax_point_date, sd.doc_date), sd.id
             LIMIT 1) AS line_src_date
      FROM ledger.document_lines dl
      LEFT JOIN ledger.vat_rules vr ON vr.tenant_id = dl.tenant_id AND vr.id = dl.vat_rule_id
     WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id
     ORDER BY dl.line_no
  LOOP
    -- 1. line total = quantity x unit price - line discount (1.31 field 1267)
    v_gross := v_ln.quantity_scaled4::numeric * v_ln.unit_price_ex_vat_micros::numeric;
    v_expected := CASE WHEN v_gross >= 0 THEN v_gross - v_ln.line_discount_agorot::numeric * 100000000
                       ELSE v_gross + v_ln.line_discount_agorot::numeric * 100000000 END;
    IF abs(v_ln.line_total_ex_vat_agorot::numeric * 100000000 - v_expected)
       >= 100000000 + abs(v_ln.quantity_scaled4::numeric) / 2 THEN
      RAISE EXCEPTION 'LINE_TOTAL_MISMATCH: line % total % agorot != quantity % (x1e4) x unit price % micros - line discount % (exact % agorot)',
        v_ln.line_no, v_ln.line_total_ex_vat_agorot, v_ln.quantity_scaled4, v_ln.unit_price_ex_vat_micros,
        v_ln.line_discount_agorot, round(v_expected / 100000000, 4)
        USING ERRCODE = '23514';
    END IF;

    IF v_ln.vat_rule_id IS NULL THEN
      CONTINUE;  -- tg_dl_vat_rule_by_doc_type requires a rule on these types; nothing to check without one
    END IF;

    -- 2. the rate from the rule and the reference date (kernel rate table), never from the client snapshot
    v_ref_date := COALESCE(v_ln.line_src_date, v_orig_date, v_own_date);
    IF v_ref_date < v_ln.effective_from OR (v_ln.effective_to IS NOT NULL AND v_ref_date > v_ln.effective_to) THEN
      RAISE EXCEPTION 'VAT_RULE_NOT_EFFECTIVE: line % VAT rule % (% .. %) is not effective on the reference date %',
        v_ln.line_no, v_ln.rule_code, v_ln.effective_from, COALESCE(v_ln.effective_to::text, 'open'), v_ref_date
        USING ERRCODE = '23514';
    END IF;
    IF v_ln.statutory_rate_bps = 0 THEN
      v_rate := 0;
    ELSE
      SELECT t.standard_vat_rate_bps INTO v_rate
        FROM ledger.vat_statutory_thresholds t
       WHERE v_ref_date >= t.effective_from AND (t.effective_to IS NULL OR v_ref_date <= t.effective_to)
       ORDER BY t.effective_from DESC
       LIMIT 1;
      IF v_rate IS NULL THEN
        RAISE EXCEPTION 'VAT_RATE_UNAVAILABLE: no statutory VAT rate covers the reference date % (line %)', v_ref_date, v_ln.line_no
          USING ERRCODE = '23514';
      END IF;
      IF v_ln.statutory_rate_bps <> v_rate THEN
        RAISE EXCEPTION 'VAT_RATE_MISMATCH: line % VAT rule % has rate % bps; the statutory rate on % is % bps',
          v_ln.line_no, v_ln.rule_code, v_ln.statutory_rate_bps, v_ref_date, v_rate
          USING ERRCODE = '23514';
      END IF;
    END IF;
    -- Supplier side: a line with snapshot 0 and VAT 0 claims no input VAT (an UNREGISTERED supplier, 0470); the
    -- rule and its rate are still checked above.
    IF v_ln.vat_rate_bps_snapshot <> v_rate
       AND (v_out OR v_ln.vat_rate_bps_snapshot <> 0 OR v_ln.line_vat_agorot <> 0) THEN
      RAISE EXCEPTION 'VAT_RATE_MISMATCH: line % rate snapshot % bps != % bps of VAT rule % on %',
        v_ln.line_no, v_ln.vat_rate_bps_snapshot, v_rate, v_ln.rule_code, v_ref_date
        USING ERRCODE = '23514';
    END IF;

    -- 3. the VAT amount, customer side: per line, half up, tolerance 1 agora
    IF v_out THEN
      v_base := v_ln.line_total_ex_vat_agorot - v_ln.line_doc_discount_alloc_agorot;
      v_exact := v_base::numeric * v_rate;   -- in 1e-4 agorot
      v_vat := (sign(v_exact) * floor((abs(v_exact) + 5000) / 10000))::bigint;
      IF abs(v_ln.line_vat_agorot - v_vat) > 1 THEN
        RAISE EXCEPTION 'VAT_AMOUNT_MISMATCH: line % VAT % agorot; % bps on base % agorot gives % agorot (tolerance 1 agora)',
          v_ln.line_no, v_ln.line_vat_agorot, v_rate, v_base, v_vat
          USING ERRCODE = '23514';
      END IF;
      v_sum_vat := v_sum_vat + v_ln.line_vat_agorot;
      v_i := array_position(v_rates, v_rate);
      IF v_i IS NULL THEN
        v_rates := v_rates || v_rate;
        v_rate_cli := v_rate_cli || 0::bigint;
        v_rate_line := v_rate_line || 0::bigint;
        v_rate_exact := v_rate_exact || 0::numeric;
        v_i := array_length(v_rates, 1);
      END IF;
      v_rate_cli[v_i] := v_rate_cli[v_i] + v_ln.line_vat_agorot;
      v_rate_line[v_i] := v_rate_line[v_i] + v_vat;
      v_rate_exact[v_i] := v_rate_exact[v_i] + v_exact;
    -- 3b. (0680, BH-48) the VAT amount, supplier side (700 / 710): an upper bound, half up + 1 agora, with the sign of
    --     the base. Not on a type R line (import VAT on the customs value; ck_jvf_r_shape bounds its fact).
    ELSIF v_ln.pcn874_tx_type IS DISTINCT FROM 'R' THEN
      v_base := v_ln.line_total_ex_vat_agorot - v_ln.line_doc_discount_alloc_agorot;
      v_exact := v_base::numeric * v_rate;   -- in 1e-4 agorot
      v_vat := (sign(v_exact) * floor((abs(v_exact) + 5000) / 10000))::bigint;
      IF abs(v_ln.line_vat_agorot) > abs(v_vat) + 1
         OR (v_ln.line_vat_agorot <> 0 AND sign(v_ln.line_vat_agorot) <> sign(v_base)) THEN
        RAISE EXCEPTION 'VAT_AMOUNT_MISMATCH: line % input VAT % agorot; % bps on base % agorot gives % agorot (upper bound: that VAT + 1 agora, with the sign of the base)',
          v_ln.line_no, v_ln.line_vat_agorot, v_rate, v_base, v_vat
          USING ERRCODE = '23514';
      END IF;
      v_i := array_position(v_rates, v_rate);
      IF v_i IS NULL THEN
        v_rates := v_rates || v_rate;
        v_rate_cli := v_rate_cli || 0::bigint;
        v_rate_line := v_rate_line || 0::bigint;
        v_rate_exact := v_rate_exact || 0::numeric;
        v_i := array_length(v_rates, 1);
      END IF;
      v_rate_cli[v_i] := v_rate_cli[v_i] + v_ln.line_vat_agorot;
      v_rate_line[v_i] := v_rate_line[v_i] + v_vat;
      v_rate_exact[v_i] := v_rate_exact[v_i] + v_exact;
    END IF;
  END LOOP;

  -- 4. (0620, BH-29) the document VAT per kernel rate: the per-line tolerance must not accumulate. SUM(line VAT) is
  --    the sum of the kernel per-line half-up VAT, or the half-up or the truncated (toward zero) VAT of the summed base.
  IF v_out THEN
    FOR v_i IN 1 .. COALESCE(array_length(v_rates, 1), 0) LOOP
      IF v_rate_cli[v_i] <> v_rate_line[v_i]
         AND v_rate_cli[v_i] <> (sign(v_rate_exact[v_i]) * floor((abs(v_rate_exact[v_i]) + 5000) / 10000))::bigint
         AND v_rate_cli[v_i] <> (sign(v_rate_exact[v_i]) * floor(abs(v_rate_exact[v_i]) / 10000))::bigint THEN
        RAISE EXCEPTION 'VAT_AMOUNT_MISMATCH: SUM(line VAT) % agorot at % bps; per-line half-up gives % agorot, the summed base gives % agorot (exact %)',
          v_rate_cli[v_i], v_rates[v_i], v_rate_line[v_i],
          (sign(v_rate_exact[v_i]) * floor((abs(v_rate_exact[v_i]) + 5000) / 10000))::bigint, round(v_rate_exact[v_i] / 10000, 4)
          USING ERRCODE = '23514';
      END IF;
    END LOOP;
  -- 4b. (0680, BH-48) supplier side, per kernel rate (type R lines excluded): SUM(line VAT) does not pass the upper end
  --     of what test 4 accepts, in the direction of the summed base. A VAT nearer to zero stays legal.
  ELSE
    FOR v_i IN 1 .. COALESCE(array_length(v_rates, 1), 0) LOOP
      v_hu := (sign(v_rate_exact[v_i]) * floor((abs(v_rate_exact[v_i]) + 5000) / 10000))::bigint;
      IF (v_rate_exact[v_i] >= 0 AND v_rate_cli[v_i] > GREATEST(v_rate_line[v_i], v_hu))
         OR (v_rate_exact[v_i] < 0 AND v_rate_cli[v_i] < LEAST(v_rate_line[v_i], v_hu)) THEN
        RAISE EXCEPTION 'VAT_AMOUNT_MISMATCH: SUM(line input VAT) % agorot at % bps; the bound is % agorot (per-line half-up %, summed base % exact %)',
          v_rate_cli[v_i], v_rates[v_i],
          CASE WHEN v_rate_exact[v_i] >= 0 THEN GREATEST(v_rate_line[v_i], v_hu) ELSE LEAST(v_rate_line[v_i], v_hu) END,
          v_rate_line[v_i], v_hu, round(v_rate_exact[v_i] / 10000, 4)
          USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END IF;

  IF v_out AND v_sum_vat <> v_doc.vat_amount_agorot THEN
    RAISE EXCEPTION 'VAT_AMOUNT_MISMATCH: header VAT % agorot != SUM(line VAT) % agorot', v_doc.vat_amount_agorot, v_sum_vat
      USING ERRCODE = '23514';
  END IF;
END;
$function$;
