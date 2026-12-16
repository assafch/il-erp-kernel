-- ============================================================================
-- 0800 — A cheque payment line and its cheque register row are one cheque: every paired field is equal (BH-82), one
-- register cheque backs one payment line (BH-83), and the register row of an issued document is frozen (BH-84).
--
-- A receipt payment line with payment_method '2' (ledger.document_payments) links its cheque register row
-- (ledger.checks) through check_id. 0760 (BH-62) compared only is_non_negotiable_check with checks.is_non_negotiable;
-- its header says "the kernel keeps two records of one cheque; they must agree".
--
-- BH-82. Defect: a receipt (400) whose cheque line differed from its register row in amount, due date, bank, branch,
--   account, cheque number or payee FINALIZED (the receipt booked 199.99 for a register cheque of 200.00).
--   Rule: the 0760 header; research/03-gov-specs/01-open-format-1.31-spec.md section 4.6 (D120 fields 1307 bank, 1308
--   branch, 1309 account and 1310 cheque number are mandatory for a cheque line: the receipt prints the register data).
--   The pairs (read from both table definitions; checks.issuer_name, the drawer, has no partner on the line):
--     amount_agorot           <-> base_agorot (ILS agorot), and amount_minor when the cheque currency is ILS
--     due_date                <-> due_date
--     bank_code, bank_branch  <-> bank_code, bank_branch
--     bank_account_norm       <-> bank_account_norm  (leading zeros ignored, as the register identity uq_checks_active_id)
--     check_no_norm           <-> check_no_norm      (leading zeros ignored, as uq_checks_active_id)
--     payee_name_specified    <-> payee_name_specified
--     payee_name              <-> payee_name         (outer blanks ignored)
--     is_non_negotiable_check <-> is_non_negotiable  (BH-62, unchanged; repeated here so a later line write sees it)
--   One helper, ledger._kernel_cheque_register_diff(line, register row), lists the differing pairs in that order. It is
--   called at the line write (new trigger trg_dp_cheque_register_pairs) and at finalize
--   (ledger._kernel_check_document_line_math, after the BH-62 block, every document type).
--   Refusal: CHEQUE_REGISTER_MISMATCH (23514) with the line field name, as BH-62.
--
-- BH-83. Defect: one register cheque was linked by two payment lines of one receipt, or by the lines of two receipts;
--   all FINALIZED (the receipts said twice the amount the cheque carries). The payment table had only a plain index on
--   (tenant_id, check_id).
--   Rule: spec 1.31 section 4.6 (one D120 line per cheque); the 0760 header.
--   Fix: one register cheque backs at most one payment line among the documents that are not cancelled:
--     a. not two lines of one document (every document type, a 420 deposit too);
--     b. not a line of another issued document (status PENDING_SHAAM or FINALIZED) on the same side: two documents
--        that receive the cheque (every type but 410 and 420), or two 410 disbursements. A 420 deposit names the cheque
--        that a receipt received (the core keeps CHECK_ALREADY_DEPOSITED for a second deposit and lets a BOUNCED cheque
--        be deposited again), and a 410 may pay out a received cheque endorsed to a supplier. A DRAFT does not hold the cheque (a draft is not a
--        statement to anyone and may be dropped); a document CANCELLED_BEFORE_ISSUE (a SHAAM refusal) releases it, and
--        VOIDED_ORDER exists only for 100 / 500. A FINALIZED receipt is never cancelled; it is corrected by a new document.
--   Where: at the line write (trg_dp_cheque_register_pairs, early answer) and at finalize
--     (ledger._kernel_check_document_line_math). Concurrency: the finalize core locks the register rows of the document
--     FOR NO KEY UPDATE (0621) before it calls that function, so two finalizes of one cheque are ordered on that row, and
--     the second one reads the first one's commit (READ COMMITTED, the gateway level) and is refused. No index is added:
--     a partial unique index cannot read the document type or status, and a 400 and a 420 share the cheque.
--   Refusal: CHEQUE_REGISTER_DOUBLE_USE (23514).
--
-- BH-84. Defect: after the receipt was FINALIZED, the posting role updated the linked register row (non-negotiable
--   flag, amount, due date); the document and its register disagreed, and a DIGITAL_SECURE original was claimed for a
--   receipt whose register cheque was then negotiable (compliance matrix C-10, s.18b(d)). 0760 noted the gap.
--   Fix: new trigger trg_checks_register_frozen, BEFORE UPDATE ON ledger.checks, WHEN one of the paired fields or the
--   non-negotiable flag changes (amount_minor, base_agorot, currency_code, due_date, bank_code, bank_branch,
--   bank_account_norm, check_no_norm, payee_name_specified, payee_name, is_non_negotiable): refused when a payment line
--   of an issued document (PENDING_SHAAM / FINALIZED, every type) links the row. ENABLE ALWAYS: every role, the guard
--   too (no kernel function writes these columns; they write status, cleared_at and the endorsement columns only).
--   Kept writable: status, cleared_at, replaced_by_check_id, endorsement_count, endorser_*, endorsee_*, so the life of
--   the cheque after issue (trg_00_checks_endorsement, deposit 420, clear, bounce, redeposit) is unchanged. A row
--   linked only by a DRAFT stays writable (the finalize check above refuses a draft whose register row moved).
--   Refusal: CHEQUE_REGISTER_FROZEN (23514).
--
-- Not changed: tg_dp_cheque_register_flag and trg_dp_cheque_register_flag (0760); trg_00_checks_endorsement and
--   tg_checks_endorsement_guard; tg_doc_child_draft_only and its cash-law presence check (0610, a line with no flag still
--   gets CASH_LAW_OPEN_CHECK_FORBIDDEN first: the new trigger name sorts after trg_document_payments_guard); the finalize
--   core; tg_document_signatures_guard (0011). A cheque line with no check_id (the history import writes such lines as
--   il_erp_guard, 0650) is not touched: every new check joins on check_id.
-- New objects: ledger._kernel_cheque_register_diff, ledger.tg_dp_cheque_register_pairs, ledger.tg_checks_register_frozen
--   (SECURITY DEFINER, owner il_erp_guard, pinned search_path, no PUBLIC EXECUTE), triggers trg_dp_cheque_register_pairs
--   and trg_checks_register_frozen (ENABLE ALWAYS). Lock order: the line-write trigger and the freeze trigger take no
--   new lock (reads only); the finalize arm relies on the core lock of the register rows (rank 28).
--
-- ledger._kernel_check_document_line_math is replaced from its live definition (pg_get_functiondef on a DB migrated
-- through 0770, the 0760 body); only the two declarations and the BH-82 / BH-83 block after the BH-62 block are new.
-- Owner il_erp_guard, ACL (EXECUTE to il_erp_guard only), SECURITY DEFINER, STABLE, search_path and signature are
-- unchanged. No other existing function is replaced.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- BH-82: the paired fields of one cheque line and its register row, the differing ones in a fixed order --------------
CREATE FUNCTION ledger._kernel_cheque_register_diff(p_line ledger.document_payments, p_reg ledger.checks)
 RETURNS TABLE(ord integer, field text, line_value text, register_value text)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT v.ord, v.field, COALESCE(v.line_value, 'NULL'), v.register_value
    FROM (VALUES
      (1, 'amount_agorot', p_line.amount_agorot::text,
          'base_agorot ' || COALESCE(p_reg.base_agorot::text, 'NULL') || ', amount_minor ' || COALESCE(p_reg.amount_minor::text, 'NULL')
          || ' ' || COALESCE(p_reg.currency_code::text, 'NULL'),
          p_line.amount_agorot IS DISTINCT FROM p_reg.base_agorot
          OR (p_reg.currency_code = 'ILS' AND p_line.amount_agorot IS DISTINCT FROM p_reg.amount_minor)),
      (2, 'due_date', p_line.due_date::text, 'due_date ' || COALESCE(p_reg.due_date::text, 'NULL'),
          p_line.due_date IS DISTINCT FROM p_reg.due_date),
      (3, 'bank_code', p_line.bank_code::text, 'bank_code ' || COALESCE(p_reg.bank_code::text, 'NULL'),
          p_line.bank_code IS DISTINCT FROM p_reg.bank_code),
      (4, 'bank_branch', p_line.bank_branch::text, 'bank_branch ' || COALESCE(p_reg.bank_branch::text, 'NULL'),
          p_line.bank_branch IS DISTINCT FROM p_reg.bank_branch),
      (5, 'bank_account_norm', p_line.bank_account_norm::text, 'bank_account_norm ' || COALESCE(p_reg.bank_account_norm::text, 'NULL'),
          ltrim(p_line.bank_account_norm::text, '0') IS DISTINCT FROM ltrim(p_reg.bank_account_norm::text, '0')),
      (6, 'check_no_norm', p_line.check_no_norm::text, 'check_no_norm ' || COALESCE(p_reg.check_no_norm::text, 'NULL'),
          ltrim(p_line.check_no_norm::text, '0') IS DISTINCT FROM ltrim(p_reg.check_no_norm::text, '0')),
      (7, 'payee_name_specified', p_line.payee_name_specified::text,
          'payee_name_specified ' || COALESCE(p_reg.payee_name_specified::text, 'NULL'),
          p_line.payee_name_specified IS DISTINCT FROM p_reg.payee_name_specified),
      (8, 'payee_name', p_line.payee_name::text, 'payee_name ' || COALESCE(p_reg.payee_name::text, 'NULL'),
          btrim(p_line.payee_name::text) IS DISTINCT FROM btrim(p_reg.payee_name::text)),
      (9, 'is_non_negotiable_check', p_line.is_non_negotiable_check::text,
          'is_non_negotiable ' || COALESCE(p_reg.is_non_negotiable::text, 'NULL'),
          p_line.is_non_negotiable_check IS DISTINCT FROM p_reg.is_non_negotiable)
    ) AS v(ord, field, line_value, register_value, differs)
   WHERE v.differs
   ORDER BY v.ord;
$function$;
ALTER FUNCTION ledger._kernel_cheque_register_diff(ledger.document_payments, ledger.checks) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._kernel_cheque_register_diff(ledger.document_payments, ledger.checks) FROM PUBLIC;

-- BH-82 and BH-83 (finalize arm) -------------------------------------------------------------------------------------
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

-- BH-82 and BH-83 (line-write arm): the line equals its register row; the cheque is not named twice ----------------
CREATE FUNCTION ledger.tg_dp_cheque_register_pairs()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_reg      ledger.checks%ROWTYPE;
  v_diff     RECORD;
  v_doc_type TEXT;
  v_other    RECORD;
BEGIN
  IF NEW.check_id IS NULL THEN
    RETURN NEW;   -- cash, transfer, card, and the history cheque line with no register row (0650)
  END IF;

  IF NEW.payment_method = '2' THEN
    SELECT c.* INTO v_reg FROM ledger.checks c WHERE c.tenant_id = NEW.tenant_id AND c.id = NEW.check_id;
    IF FOUND THEN   -- else the (tenant_id, check_id) foreign key refuses the unknown register row
      SELECT d.* INTO v_diff FROM ledger._kernel_cheque_register_diff(NEW, v_reg) d ORDER BY d.ord LIMIT 1;
      IF FOUND THEN
        RAISE EXCEPTION 'CHEQUE_REGISTER_MISMATCH: payment line % field % is %, its cheque register row % has %',
          NEW.payment_line_no, v_diff.field, v_diff.line_value, NEW.check_id, v_diff.register_value
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  SELECT dp.payment_line_no INTO v_other
    FROM ledger.document_payments dp
   WHERE dp.tenant_id = NEW.tenant_id AND dp.document_id = NEW.document_id AND dp.check_id = NEW.check_id
     AND dp.id <> NEW.id
   ORDER BY dp.payment_line_no
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_DOUBLE_USE: payment line % names register cheque %, which payment line % of this document already names',
      NEW.payment_line_no, NEW.check_id, v_other.payment_line_no
      USING ERRCODE = '23514';
  END IF;

  SELECT d.doc_type::text INTO v_doc_type
    FROM ledger.documents d
   WHERE d.tenant_id = NEW.tenant_id AND d.id = NEW.document_id;
  IF v_doc_type IS DISTINCT FROM '420' THEN
    SELECT op.payment_line_no, o.id, o.status INTO v_other
      FROM ledger.document_payments op
      JOIN ledger.documents o ON o.tenant_id = op.tenant_id AND o.id = op.document_id
     WHERE op.tenant_id = NEW.tenant_id AND op.check_id = NEW.check_id AND op.document_id <> NEW.document_id
       AND o.doc_type <> '420' AND (o.doc_type = '410') = (v_doc_type = '410')
       AND o.status IN ('PENDING_SHAAM', 'FINALIZED')
     ORDER BY o.id, op.payment_line_no
     LIMIT 1;
    IF FOUND THEN
      RAISE EXCEPTION 'CHEQUE_REGISTER_DOUBLE_USE: payment line % names register cheque %, which already backs payment line % of % document %',
        NEW.payment_line_no, NEW.check_id, v_other.payment_line_no, v_other.status, v_other.id
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_dp_cheque_register_pairs() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_dp_cheque_register_pairs() FROM PUBLIC;

-- the name sorts after trg_document_payments_guard (draft-only and cash-law presence first) and after
-- trg_dp_cheque_register_flag (0760: a flag mismatch keeps its BH-62 message)
CREATE TRIGGER trg_dp_cheque_register_pairs
  BEFORE INSERT OR UPDATE ON ledger.document_payments
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_dp_cheque_register_pairs();
ALTER TABLE ledger.document_payments ENABLE ALWAYS TRIGGER trg_dp_cheque_register_pairs;

-- BH-84: the register row of an issued document is frozen ----------------------------------------------------------
CREATE FUNCTION ledger.tg_checks_register_frozen()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_field TEXT;
  v_ln    RECORD;
BEGIN
  v_field := CASE
    WHEN NEW.is_non_negotiable    IS DISTINCT FROM OLD.is_non_negotiable    THEN 'is_non_negotiable'
    WHEN NEW.amount_minor         IS DISTINCT FROM OLD.amount_minor         THEN 'amount_minor'
    WHEN NEW.base_agorot          IS DISTINCT FROM OLD.base_agorot          THEN 'base_agorot'
    WHEN NEW.currency_code        IS DISTINCT FROM OLD.currency_code        THEN 'currency_code'
    WHEN NEW.due_date             IS DISTINCT FROM OLD.due_date             THEN 'due_date'
    WHEN NEW.bank_code            IS DISTINCT FROM OLD.bank_code            THEN 'bank_code'
    WHEN NEW.bank_branch          IS DISTINCT FROM OLD.bank_branch          THEN 'bank_branch'
    WHEN NEW.bank_account_norm    IS DISTINCT FROM OLD.bank_account_norm    THEN 'bank_account_norm'
    WHEN NEW.check_no_norm        IS DISTINCT FROM OLD.check_no_norm        THEN 'check_no_norm'
    WHEN NEW.payee_name_specified IS DISTINCT FROM OLD.payee_name_specified THEN 'payee_name_specified'
    WHEN NEW.payee_name           IS DISTINCT FROM OLD.payee_name           THEN 'payee_name'
  END;
  IF v_field IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT dp.payment_line_no, o.id, o.status INTO v_ln
    FROM ledger.document_payments dp
    JOIN ledger.documents o ON o.tenant_id = dp.tenant_id AND o.id = dp.document_id
   WHERE dp.tenant_id = OLD.tenant_id AND dp.check_id = OLD.id AND o.status IN ('PENDING_SHAAM', 'FINALIZED')
   ORDER BY o.id, dp.payment_line_no
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_FROZEN: register cheque % backs payment line % of % document %; field % cannot change',
      OLD.id, v_ln.payment_line_no, v_ln.status, v_ln.id, v_field
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_checks_register_frozen() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_checks_register_frozen() FROM PUBLIC;

-- sorts after trg_00_checks_endorsement; the WHEN keeps status, clear, bounce and endorsement updates out of it
CREATE TRIGGER trg_checks_register_frozen
  BEFORE UPDATE ON ledger.checks
  FOR EACH ROW
  WHEN (NEW.is_non_negotiable IS DISTINCT FROM OLD.is_non_negotiable
     OR NEW.amount_minor IS DISTINCT FROM OLD.amount_minor
     OR NEW.base_agorot IS DISTINCT FROM OLD.base_agorot
     OR NEW.currency_code IS DISTINCT FROM OLD.currency_code
     OR NEW.due_date IS DISTINCT FROM OLD.due_date
     OR NEW.bank_code IS DISTINCT FROM OLD.bank_code
     OR NEW.bank_branch IS DISTINCT FROM OLD.bank_branch
     OR NEW.bank_account_norm IS DISTINCT FROM OLD.bank_account_norm
     OR NEW.check_no_norm IS DISTINCT FROM OLD.check_no_norm
     OR NEW.payee_name_specified IS DISTINCT FROM OLD.payee_name_specified
     OR NEW.payee_name IS DISTINCT FROM OLD.payee_name)
  EXECUTE FUNCTION ledger.tg_checks_register_frozen();
ALTER TABLE ledger.checks ENABLE ALWAYS TRIGGER trg_checks_register_frozen;

-- self-check: the replaced function keeps its attributes; the new functions have the kernel shape
DO $$
DECLARE
  v_bad TEXT;
BEGIN
  IF (SELECT pg_get_userbyid(proowner) <> 'il_erp_guard' OR NOT prosecdef OR provolatile <> 's'
             OR proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, ledger']
             OR proacl::text IS DISTINCT FROM '{il_erp_guard=X/il_erp_guard}'
        FROM pg_proc WHERE oid = 'ledger._kernel_check_document_line_math(uuid,uuid)'::regprocedure) THEN
    RAISE EXCEPTION '0800: ledger._kernel_check_document_line_math lost its owner, security, volatility, search path or ACL';
  END IF;
  SELECT string_agg(p.oid::regprocedure::text, ', ') INTO v_bad
    FROM pg_proc p
   WHERE p.oid IN ('ledger._kernel_cheque_register_diff(ledger.document_payments, ledger.checks)'::regprocedure,
                   'ledger.tg_dp_cheque_register_pairs()'::regprocedure, 'ledger.tg_checks_register_frozen()'::regprocedure)
     AND (pg_get_userbyid(p.proowner) <> 'il_erp_guard' OR NOT p.prosecdef
          OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, ledger']
          OR has_function_privilege('public', p.oid, 'EXECUTE'));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION '0800: wrong owner, security, search path or PUBLIC execute on %', v_bad;
  END IF;
END
$$;
