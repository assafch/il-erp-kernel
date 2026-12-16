-- ============================================================================
-- 0620 — Finalize line math: the per-line VAT tolerance does not accumulate over the lines (BH-29).
--
-- Defect: 0570 section 3 allows |line VAT - HALF_UP(base x rate)| <= 1 agora per line and then only tests
-- header VAT = SUM(line VAT). A customer-side document with N lines could carry up to N agorot of VAT that the client
-- chose (round 2: 5 lines, each half-up + 1, finalized). That VAT went to the ledger, journal_vat_facts and the 1.31
-- C100. The kernel alone calculates VAT (CLAUDE.md zero-trust boundary; 02-headless-kernel-architecture.md section 1
-- rule 1; C-20). The 0570 header says the 1 agora exists only to spread one rounding remainder of the document VAT.
--
-- New test 4 (customer-side types only, after the per-line loop, before the header test), per kernel VAT rate (the
-- rate from the rule and the reference date, so a 330 against a 17% invoice is grouped at 1700):
--     cli   = SUM(line_vat_agorot)
--     line  = SUM(HALF_UP(base x rate))             the kernel per-line rounding
--     exact = SUM(base x rate) / 10000              the exact VAT of the summed base (base after the doc-discount
--                                                   allocation, as in test 3)
--     VAT_AMOUNT_MISMATCH (23514) unless cli = line OR cli = HALF_UP(exact) OR cli = TRUNC(exact) (toward zero).
-- HALF_UP(exact) is the one half-up rounding of the summed base. TRUNC(exact) is one value wider than that: it keeps
-- the existing bh-03 test green (one line of 100.03 at 18% with VAT 18.00, exact 18.0054 -> truncated 18.00). It never
-- lets the document VAT move away from zero past the exact value (a header VAT above both rounding methods is refused:
-- for example 100.02 at 18%, exact 18.0036, VAT 18.01), and it bounds the client's choice to one of at most three
-- values per rate for any number of lines.
-- Kept: the per-line test (a single line off by 2 is refused), the exact header test, supplier-side 700/710 (no VAT
-- amount test), the reference-date rate of 330/710, and the document discount allocation (the base is the same as
-- test 3).
--
-- Replaced from its live definition (pg_get_functiondef on a DB migrated to 0613); the only changes are the new
-- declarations, the per-rate sums in the loop, and test 4. Owner il_erp_guard, ACL, SECURITY DEFINER, STABLE and
-- search_path are unchanged.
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
BEGIN
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF NOT FOUND OR v_doc.doc_type NOT IN ('305','310','320','330','331','332','340','345','700','710') THEN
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
  END IF;

  IF v_out AND v_sum_vat <> v_doc.vat_amount_agorot THEN
    RAISE EXCEPTION 'VAT_AMOUNT_MISMATCH: header VAT % agorot != SUM(line VAT) % agorot', v_doc.vat_amount_agorot, v_sum_vat
      USING ERRCODE = '23514';
  END IF;
END;
$function$;
