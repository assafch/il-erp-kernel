-- ============================================================================
-- 0760 — Finalize: import VAT (PCN874 type R) bounded per document (BH-61); a cheque payment line agrees with its
-- cheque register row (BH-62).
--
-- BH-61. Defect: 0680 (BH-48) bounds the input VAT of a 700 / 710 line to the rate of its VAT rule, but skips a line
--   whose rule has pcn874_tx_type 'R'. The only limit left was the fact shape ck_jvf_r_shape (0030): |VAT| <=
--   HALF_UP(|base| x rate) + 1.00 ILS PER FACT, so the room added up over the lines of one document. A client tenant
--   rule (INPUT, 1800 bps, type R) on a 700 with 20 R lines of base 1.00 and VAT 1.18 finalized (23.60 of input VAT on
--   20.00 of purchases); one R line of base 5.00 and VAT 1.90 finalized, and its PCN874 R record (net 5, VAT 2 whole
--   shekels) failed rule 212 of the kernel's own validatePcn874.
--   Rule: research/03-gov-specs/02-pcn874-vat-spec.md section 3.2 field 6 and error 212 (record VAT may not exceed net x
--   statutory rate plus shekel rounding); CLAUDE.md zero-trust client boundary (the kernel alone calculates VAT);
--   precedent BH-29 (0620: a per-line tolerance must not add up over the lines).
--   ledger._kernel_check_document_line_math (called by the finalize core before the series number) gets, on 700 / 710:
--     3c. a type R line: the VAT has the sign of its base (a base of 0 carries no VAT);
--     4c. per kernel rate, over the type R lines: SUM(line VAT) <= HALF_UP(SUM(base x rate)) + 100 agorot (one rounding
--         room per document), mirrored when the summed base is below 0;
--     5.  the R record that generatePcn874 (src/ring1/pcn874.ts) writes for the document passes rule 212: built from the
--         facts 0630 writes (one record per input category, net = SUM(base - document discount allocation), VAT =
--         SUM(Regulation 18 deductible VAT), both HALF_UP to whole NIS; no record for a rule that is not reported or
--         not deductible, for a reverse-charge document, without a VAT period, or for the zero-VAT line of an
--         UNREGISTERED supplier), against the statutory rate on doc_date (the highest rate up to doc_date for a '-'
--         record), as validatePcn874 reads it.
--     Refusal: IMPORT_VAT_AMOUNT_MISMATCH (23514), in the style of the BH-48 VAT_AMOUNT_MISMATCH.
--   A correct import entry (VAT at the rate on the base, with or without one agora of rounding, or the whole-shekel VAT
--   customs pays) finalizes: HALF_UP(VAT / 100) <= net x rate + 0.6 NIS for it. A local supplier on an R line stays
--   legal (a customs agent invoice). Kept: ck_jvf_r_shape (unchanged), journal_vat_facts_check4 (customs number), the
--   BH-48 bound for non-R lines (3b, 4b), the BH-29 document bound (4) and the BH-03 rate checks (2), unchanged. The
--   history import (ledger.import_document) never calls finalize. ledger.post_import_vat_declaration (Pack B) writes no
--   document line and does not reach this function.
--
-- BH-62. Defect: a cheque payment line (ledger.document_payments, payment_method '2') links its cheque register row
--   (check_id -> ledger.checks). The line carries is_non_negotiable_check, the register row is_non_negotiable, and
--   nothing compared them. A receipt (400) whose line said true while its register row said false finalized, and
--   ledger.claim_document_original(..., 'DIGITAL_SECURE', ...) was allowed, because the s.18b(d) guard
--   (tg_document_signatures_guard, 0011) reads only the line flag.
--   Rule: research/04-blueprint/01-compliance-matrix.md C-10 (s.18b(d)): under SECURE_ONLY signing no electronic dispatch
--   when a payment line is cash or a negotiable cheque. The kernel keeps two records of one cheque; they must agree.
--   1. New trigger trg_dp_cheque_register_flag, BEFORE INSERT OR UPDATE OF payment_method, check_id,
--      is_non_negotiable_check, tenant_id ON ledger.document_payments (ENABLE ALWAYS, as the other payment line guards).
--      When the line is a cheque (method 2) with a check_id, its flag must equal the is_non_negotiable of that register
--      row: CHEQUE_REGISTER_MISMATCH (23514) otherwise. The name sorts after trg_document_payments_guard, so a line
--      with no flag still gets CASH_LAW_OPEN_CHECK_FORBIDDEN (0610) first. The history import writes no check_id
--      (0650), so its lines are not touched. Function ledger.tg_dp_cheque_register_flag: SECURITY DEFINER, owner
--      il_erp_guard, pinned search_path, no PUBLIC EXECUTE; it reads the register row by (NEW.tenant_id, NEW.check_id)
--      only. Lock order: no new lock (one read by primary key).
--   2. The finalize check again (the register row may change after the line is written): in
--      ledger._kernel_check_document_line_math, before the document type filter (400 / 410 / 420 are not in it). The
--      finalize core locks the register rows of the document FOR NO KEY UPDATE before it calls this function.
--   Not changed: tg_document_signatures_guard (0011), the BH-21 child guards and the cash-law presence checks of the
--   cheque line (0610), and ledger.checks (no lock is added on the register row). A register row that changes after
--   its document is FINALIZED is not refused here.
--
-- ledger._kernel_check_document_line_math is replaced from its live definition (pg_get_functiondef on a DB migrated to
-- 0720, the 0680 body). Owner il_erp_guard, ACL (EXECUTE to il_erp_guard only), SECURITY DEFINER, STABLE and
-- search_path are unchanged; the signature is unchanged. No other existing function is replaced.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- BH-61 and BH-62 (finalize arm) -------------------------------------------------------------------------------------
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
  v_chq        RECORD;   -- 0760 (BH-62): a cheque payment line that differs from its cheque register row
  v_r_rates    INTEGER[] := '{}';   -- 0760 (BH-61): type R lines, per kernel rate
  v_r_cli      BIGINT[]  := '{}';   --   SUM(line import VAT)
  v_r_exact    NUMERIC[] := '{}';   --   SUM(base x rate), in 1e-4 agorot
  v_r_unreg    BOOLEAN;             --   the supplier is UNREGISTERED (0630 writes no fact for its zero-VAT line)
  v_r          RECORD;              --   one PCN874 R record of the document (one per input category)
  v_r_net      BIGINT;              --   record net, whole NIS, signed as the fact
  v_r_vatnis   BIGINT;              --   record VAT, whole NIS, signed as the fact
  v_r_neg      BOOLEAN;             --   record sign '-'
  v_r_bps      INTEGER;             --   statutory rate that validatePcn874 applies to the record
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

  -- 0760 (BH-62): a cheque payment line (method 2) states the negotiability of the cheque its check_id names in the
  -- cheque register. The two kernel records of one cheque must agree (C-10, s.18b(d) reads the line). The register rows
  -- of the document are locked FOR NO KEY UPDATE by the finalize core before this call; every document type.
  SELECT dp.payment_line_no, dp.is_non_negotiable_check, c.is_non_negotiable, c.id AS check_id INTO v_chq
    FROM ledger.document_payments dp
    JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
   WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
     AND dp.is_non_negotiable_check IS DISTINCT FROM c.is_non_negotiable
   ORDER BY dp.payment_line_no
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_MISMATCH: payment line % says is_non_negotiable_check %, its cheque register row % says is_non_negotiable %',
      v_chq.payment_line_no, COALESCE(v_chq.is_non_negotiable_check::text, 'NULL'), v_chq.check_id, v_chq.is_non_negotiable::text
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
    -- 3c. (0760, BH-61) a type R line (import VAT): the VAT has the sign of the base (a base of 0 carries no VAT); the
    --     amount is bounded per document in test 4c, not per line (customs pays whole shekels on the customs value).
    ELSE
      v_base := v_ln.line_total_ex_vat_agorot - v_ln.line_doc_discount_alloc_agorot;
      v_exact := v_base::numeric * v_rate;   -- in 1e-4 agorot
      IF v_ln.line_vat_agorot <> 0 AND sign(v_ln.line_vat_agorot) <> sign(v_base) THEN
        RAISE EXCEPTION 'IMPORT_VAT_AMOUNT_MISMATCH: line % import VAT % agorot does not have the sign of its base % agorot',
          v_ln.line_no, v_ln.line_vat_agorot, v_base
          USING ERRCODE = '23514';
      END IF;
      v_i := array_position(v_r_rates, v_rate);
      IF v_i IS NULL THEN
        v_r_rates := v_r_rates || v_rate;
        v_r_cli := v_r_cli || 0::bigint;
        v_r_exact := v_r_exact || 0::numeric;
        v_i := array_length(v_r_rates, 1);
      END IF;
      v_r_cli[v_i] := v_r_cli[v_i] + v_ln.line_vat_agorot;
      v_r_exact[v_i] := v_r_exact[v_i] + v_exact;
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

  -- 4c. (0760, BH-61) supplier side, type R lines, per kernel rate: one rounding room of 1.00 ILS per document, not per
  --     line (BH-29). SUM(line import VAT) <= HALF_UP(SUM(base x rate)) + 100 (summed base >= 0), mirrored below 0.
  -- 5.  (0760, BH-61) the PCN874 R record that generatePcn874 writes for this document passes rule 212 of
  --     validatePcn874 (spec 02 section 3.2 field 6, error 212): VAT <= net x statutory rate + 1 NIS. Built as the
  --     generator builds it from the facts 0630 writes: one record per input category; net = SUM(base), VAT =
  --     SUM(deductible VAT), each HALF_UP to whole NIS; no record line for a rule that is not reported, is not
  --     deductible (0/n), for a reverse-charge document, without a VAT period, or for the zero-VAT line of an
  --     UNREGISTERED supplier; the rate is the statutory rate on doc_date (the highest rate up to doc_date for a '-'
  --     record), as validatePcn874 reads it.
  IF NOT v_out AND COALESCE(array_length(v_r_rates, 1), 0) > 0 THEN
    FOR v_i IN 1 .. array_length(v_r_rates, 1) LOOP
      v_hu := (sign(v_r_exact[v_i]) * floor((abs(v_r_exact[v_i]) + 5000) / 10000))::bigint;
      IF (v_r_exact[v_i] >= 0 AND v_r_cli[v_i] > v_hu + 100)
         OR (v_r_exact[v_i] < 0 AND v_r_cli[v_i] < v_hu - 100) THEN
        RAISE EXCEPTION 'IMPORT_VAT_AMOUNT_MISMATCH: SUM(import VAT) % agorot at % bps; the document bound is % agorot (half-up % of the summed base, exact %, and 1.00 ILS once per document)',
          v_r_cli[v_i], v_r_rates[v_i], CASE WHEN v_r_exact[v_i] >= 0 THEN v_hu + 100 ELSE v_hu - 100 END,
          v_hu, round(v_r_exact[v_i] / 10000, 4)
          USING ERRCODE = '23514';
      END IF;
    END LOOP;

    SELECT s.vat_registration_status = 'UNREGISTERED' INTO v_r_unreg
      FROM ledger.suppliers s
     WHERE s.tenant_id = p_tenant_id AND s.id = v_doc.supplier_id;
    IF NOT COALESCE(v_doc.is_reverse_charge, false) AND v_doc.vat_period_id IS NOT NULL THEN
      FOR v_r IN
        SELECT COALESCE(dl.input_category_override, vr.default_input_category, 'OTHER') AS input_category,
               SUM(dl.line_total_ex_vat_agorot - dl.line_doc_discount_alloc_agorot) AS base_agorot,
               SUM(ledger.calc_reg18_deductible_vat(dl.line_vat_agorot, vr.deductible_num, vr.deductible_den)) AS ded_agorot
          FROM ledger.document_lines dl
          JOIN ledger.vat_rules vr ON vr.tenant_id = dl.tenant_id AND vr.id = dl.vat_rule_id
         WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id
           AND vr.pcn874_tx_type = 'R' AND vr.report_in_pcn874 AND vr.deductible_num <> 0
           AND NOT (COALESCE(v_r_unreg, false) AND dl.line_vat_agorot = 0)
         GROUP BY 1
         ORDER BY 1
      LOOP
        v_r_net := ledger.round_half_up_div(
          (CASE WHEN v_doc.doc_type = '710' THEN -v_r.base_agorot ELSE v_r.base_agorot END)::numeric, 100);
        v_r_vatnis := ledger.round_half_up_div(
          (CASE WHEN v_doc.doc_type = '710' THEN -v_r.ded_agorot ELSE v_r.ded_agorot END)::numeric, 100);
        v_r_neg := v_r_net < 0 OR (v_r_net = 0 AND v_r_vatnis < 0);
        IF v_r_neg THEN
          SELECT max(t.standard_vat_rate_bps) INTO v_r_bps
            FROM ledger.vat_statutory_thresholds t
           WHERE t.effective_from <= v_doc.doc_date;
        ELSE
          SELECT t.standard_vat_rate_bps INTO v_r_bps
            FROM ledger.vat_statutory_thresholds t
           WHERE v_doc.doc_date >= t.effective_from AND (t.effective_to IS NULL OR v_doc.doc_date <= t.effective_to)
           ORDER BY t.effective_from DESC
           LIMIT 1;
        END IF;
        v_r_bps := COALESCE(v_r_bps, v_r_rates[1]);
        IF abs(v_r_vatnis) * 10000 > abs(v_r_net) * v_r_bps + 10000 THEN
          RAISE EXCEPTION 'IMPORT_VAT_AMOUNT_MISMATCH: the PCN874 R record of this document (input category %) has VAT % NIS on net % NIS (sign %); the ceiling is net x % bps + 1 NIS (spec 02 error 212)',
            v_r.input_category, abs(v_r_vatnis), abs(v_r_net), CASE WHEN v_r_neg THEN '-' ELSE '+' END, v_r_bps
            USING ERRCODE = '23514';
        END IF;
      END LOOP;
    END IF;
  END IF;

  IF v_out AND v_sum_vat <> v_doc.vat_amount_agorot THEN
    RAISE EXCEPTION 'VAT_AMOUNT_MISMATCH: header VAT % agorot != SUM(line VAT) % agorot', v_doc.vat_amount_agorot, v_sum_vat
      USING ERRCODE = '23514';
  END IF;
END;
$function$;

-- BH-62: the cheque payment line flag equals its cheque register row, at insert and update of the line --------------
CREATE FUNCTION ledger.tg_dp_cheque_register_flag()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_reg BOOLEAN;
BEGIN
  IF NEW.payment_method <> '2' OR NEW.check_id IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT c.is_non_negotiable INTO v_reg
    FROM ledger.checks c
   WHERE c.tenant_id = NEW.tenant_id AND c.id = NEW.check_id;
  IF NOT FOUND THEN
    RETURN NEW;   -- the (tenant_id, check_id) foreign key refuses an unknown register row
  END IF;
  IF NEW.is_non_negotiable_check IS DISTINCT FROM v_reg THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_MISMATCH: payment line % says is_non_negotiable_check %, its cheque register row % says is_non_negotiable %',
      NEW.payment_line_no, COALESCE(NEW.is_non_negotiable_check::text, 'NULL'), NEW.check_id, v_reg::text
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_dp_cheque_register_flag() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_dp_cheque_register_flag() FROM PUBLIC;

CREATE TRIGGER trg_dp_cheque_register_flag
  BEFORE INSERT OR UPDATE OF payment_method, check_id, is_non_negotiable_check, tenant_id ON ledger.document_payments
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_dp_cheque_register_flag();
ALTER TABLE ledger.document_payments ENABLE ALWAYS TRIGGER trg_dp_cheque_register_flag;
