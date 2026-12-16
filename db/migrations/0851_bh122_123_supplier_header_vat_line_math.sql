-- ============================================================================
-- 0851 — The header VAT of a supplier document equals the sum of its line VAT (BH-122); the import VAT bound of the
-- PCN874 R record computes in NUMERIC (BH-123). Bug hunt 2026-12-12, round 6, task 1.
--
-- Replaces ledger._kernel_check_document_line_math. Start: pg_get_functiondef() on a DB migrated through 0831 (newest
-- body 0800). Signature, owner il_erp_guard, SECURITY DEFINER, STABLE, search_path and ACL kept (self-check below).
-- Every existing check and refusal code is kept: the SKU snapshot (0680), the cheque register pairs and one use (0760,
-- 0800), the line total, the rate, the per-line and per-rate VAT (0570, 0620, 0680), the import VAT bounds (0680, 0760).
--
-- BH-122. Defect: a reverse-charge 700 with header vat_amount_agorot far from SUM(line VAT) FINALIZED. The header test
--   ran only on customer documents (v_out), and on reverse charge the payable is the net amount, so the balance check
--   of the entry did not catch it either.
--   Rule: C-20 and the 1.31 C100 / D110 consistency (C100 1222 is the document VAT).
--   Fix: SUM(line VAT) is summed on every line (customer lines, supplier lines, type R import lines) and the header
--   test runs on every document type that reaches it (305 310 320 330 331 332 340 345 700 710): header VAT = SUM(line
--   VAT), refusal VAT_AMOUNT_MISMATCH (23514, the existing code and text). total_inc_vat_agorot stays consistent with
--   it through CHECK documents_check1 (amount_after_discount + VAT = total), reverse charge included.
--   The history loader writes documents through ledger.import_document; this function is not on its path.
--
-- BH-123. The test of rule 212 (VAT <= net x rate + 1 NIS) multiplied two BIGINT values (SQLSTATE 22003 near the top
--   of BIGINT). It now computes in NUMERIC. (0850 also bounds every document amount before this call.)
-- ============================================================================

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
  v_pair       RECORD;   -- 0800 (BH-82): the first field in which a cheque payment line differs from its register row
  v_dup        RECORD;   -- 0800 (BH-83): a second payment line on one register cheque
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

  -- 0800 (BH-82): every field that a cheque payment line (method 2) and its cheque register row both hold is equal
  -- (helper ledger._kernel_cheque_register_diff: amount, due date, bank, branch, account, cheque number, payee). The
  -- register rows of the document are locked FOR NO KEY UPDATE by the finalize core before this call; every type.
  SELECT dp.payment_line_no, c.id AS check_id, d.field, d.line_value, d.register_value INTO v_pair
    FROM ledger.document_payments dp
    JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
    CROSS JOIN LATERAL ledger._kernel_cheque_register_diff(dp, c) d
   WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
   ORDER BY dp.payment_line_no, d.ord
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_MISMATCH: payment line % field % is %, its cheque register row % has %',
      v_pair.payment_line_no, v_pair.field, v_pair.line_value, v_pair.check_id, v_pair.register_value
      USING ERRCODE = '23514';
  END IF;

  -- 0800 (BH-83): one register cheque backs one payment line: not two lines of this document (every type), and not a
  -- line of another issued document (PENDING_SHAAM / FINALIZED) on the same side: two documents that receive the cheque
  -- (every type but 410 and 420), or two 410 disbursements. A 420 deposit names the cheque that a receipt received
  -- (CHECK_ALREADY_DEPOSITED of the core bounds the deposits), and a 410 may pay out an endorsed cheque that a receipt
  -- received; a DRAFT does not hold the cheque; a document CANCELLED_BEFORE_ISSUE releases it. The core lock on the register rows (FOR NO KEY UPDATE, before this
  -- call) orders two finalizes of one cheque: the second one reads the first one's commit here (READ COMMITTED).
  SELECT a.payment_line_no, a.check_id, b.payment_line_no AS other_line INTO v_dup
    FROM ledger.document_payments a
    JOIN ledger.document_payments b ON b.tenant_id = a.tenant_id AND b.document_id = a.document_id
                                   AND b.check_id = a.check_id AND b.payment_line_no < a.payment_line_no
   WHERE a.tenant_id = p_tenant_id AND a.document_id = p_doc_id AND a.check_id IS NOT NULL
   ORDER BY a.payment_line_no, b.payment_line_no
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_DOUBLE_USE: payment line % names register cheque %, which payment line % of this document already names',
      v_dup.payment_line_no, v_dup.check_id, v_dup.other_line
      USING ERRCODE = '23514';
  END IF;
  IF v_doc.doc_type <> '420' THEN
    SELECT dp.payment_line_no, dp.check_id, o.id AS other_doc, o.status AS other_status, op.payment_line_no AS other_line
      INTO v_dup
      FROM ledger.document_payments dp
      JOIN ledger.document_payments op ON op.tenant_id = dp.tenant_id AND op.check_id = dp.check_id
                                      AND op.document_id <> dp.document_id
      JOIN ledger.documents o ON o.tenant_id = op.tenant_id AND o.id = op.document_id
     WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.check_id IS NOT NULL
       AND o.doc_type <> '420' AND (o.doc_type = '410') = (v_doc.doc_type = '410')
       AND o.status IN ('PENDING_SHAAM', 'FINALIZED')
     ORDER BY dp.payment_line_no, o.id, op.payment_line_no
     LIMIT 1;
    IF FOUND THEN
      RAISE EXCEPTION 'CHEQUE_REGISTER_DOUBLE_USE: payment line % names register cheque %, which already backs payment line % of % document %',
        v_dup.payment_line_no, v_dup.check_id, v_dup.other_line, v_dup.other_status, v_dup.other_doc
        USING ERRCODE = '23514';
    END IF;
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
      v_sum_vat := v_sum_vat + v_ln.line_vat_agorot;   -- 0851 (BH-122)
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
      v_sum_vat := v_sum_vat + v_ln.line_vat_agorot;   -- 0851 (BH-122)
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
        IF abs(v_r_vatnis)::numeric * 10000 > abs(v_r_net)::numeric * v_r_bps + 10000 THEN   -- 0851 (BH-123): NUMERIC
          RAISE EXCEPTION 'IMPORT_VAT_AMOUNT_MISMATCH: the PCN874 R record of this document (input category %) has VAT % NIS on net % NIS (sign %); the ceiling is net x % bps + 1 NIS (spec 02 error 212)',
            v_r.input_category, abs(v_r_vatnis), abs(v_r_net), CASE WHEN v_r_neg THEN '-' ELSE '+' END, v_r_bps
            USING ERRCODE = '23514';
        END IF;
      END LOOP;
    END IF;
  END IF;

  -- 0851 (BH-122): every document type here, the supplier side (700 / 710) too
  IF v_sum_vat <> v_doc.vat_amount_agorot THEN
    RAISE EXCEPTION 'VAT_AMOUNT_MISMATCH: header VAT % agorot != SUM(line VAT) % agorot', v_doc.vat_amount_agorot, v_sum_vat
      USING ERRCODE = '23514';
  END IF;
END;
$function$;

DO $$
BEGIN
  IF (SELECT pg_get_userbyid(proowner) <> 'il_erp_guard' OR NOT prosecdef OR provolatile <> 's'
             OR proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, ledger']
             OR proacl::text IS DISTINCT FROM '{il_erp_guard=X/il_erp_guard}'
        FROM pg_proc WHERE oid = 'ledger._kernel_check_document_line_math(uuid,uuid)'::regprocedure) THEN
    RAISE EXCEPTION '0851: ledger._kernel_check_document_line_math lost its owner, security, volatility, search path or ACL';
  END IF;
END
$$;
