-- ============================================================================
-- 0850 — Document money at finalize (bug hunt 2026-12-12, round 6, task 1): the rounding bound (BH-108), the
-- kernel-owned document discount shares (BH-120), large amounts (BH-123), the date bound of an allocation request
-- (BH-109) and the allocation threshold on the VAT amount (BH-126).
--
-- Replaces ledger._r2_finalize_document_core. Start: pg_get_functiondef() on a DB migrated through 0831 (newest body
-- 0621). Signature, owner il_erp_guard, SECURITY DEFINER, VOLATILE, search_path and ACL kept (self-check at the end).
-- Every existing check and refusal code is kept, and so are the locks and their order (0621), the cheque rules (0760,
-- 0800), gap-free numbering and the Idempotency-Key behaviour (finalize_document, unchanged).
-- 0851 (BH-122) replaces ledger._kernel_check_document_line_math; 0852 (BH-121) replaces ledger._post_document_to_gl.
-- The history loader writes documents through ledger.import_document, not through this function: none of these rules
-- applies to a history load.
--
-- BH-108. Defect: a 305 with header rounding_adjustment_agorot of any size FINALIZED. The rounding posts to the rounding
--   account with no VAT; the VAT fact holds only the line base; exportOpenFormat131 + validateOpenFormat131 of the month
--   then fail the D110 sum rule (C100[1219] - SUM(D110[1267]) is the rounding; the room is 10 agorot).
--   Rule: CLAUDE.md zero-trust client boundary; C-19 (1.31 cross checks C100 <-> D110), C-20; precedent BH-48 / BH-61:
--   finalize does not accept a document that the kernel's own statutory validator rejects.
--   Fix: refuse |rounding_adjustment_agorot| above the validator room: ROUNDING_ADJUSTMENT_OUT_OF_RANGE (23514), every
--   document type. One constant: ledger._kernel_max_doc_rounding_agorot() = 10 = MAX_D110_ROUNDING_AGOROT of
--   src/ring1/open-format-131.ts (the validator default); tests/bughunt pin the two to each other.
--
-- BH-120. Defect: the core wrote line_doc_discount_alloc_agorot only when doc_discount_agorot > 0 and the lines had a
--   non-zero total; otherwise it kept the client value. A 305 with no document discount and a share equal to the line
--   total FINALIZED with VAT 0 on a taxable line (the line check takes base = line total - share). A document discount on
--   lines that sum to 0 left the shares at 0.
--   Rule: C-20 (the kernel alone computes VAT and totals).
--   Fix: the kernel owns the share column at finalize. First every share is set to 0 (only rows that are not 0: the
--   revision trigger fires per row). With a document discount the shares are computed as before (largest remainder);
--   then SUM(shares) must equal doc_discount_agorot: DOC_DISCOUNT_ALLOCATION_MISMATCH (23514). A document with no lines
--   (400 / 405 / 410 / 420) has no shares.
--   Audit of the other kernel-computed columns that a tier role can write and finalize reads:
--     documents.amount_before_discount_agorot  checked (DOC_TOTAL_MISMATCH: SUM(D110) + rounding)
--     documents.amount_after_discount_agorot   CHECK documents_check (before - discount + header addition)
--     documents.total_inc_vat_agorot           CHECK documents_check1 (after + VAT)
--     documents.vat_amount_agorot              header = SUM(line VAT): customer side (0570), supplier side 0851 (BH-122)
--     documents.rounding_adjustment_agorot     bounded here (BH-108)
--     documents.header_addition_agorot         INSERT-able by a tier role (with any import_batch_id of the tenant) and
--                                              part of the total with no line and no VAT. A live document never has
--                                              one (0401: history only). Refused here: HEADER_ADDITION_IMPORT_ONLY.
--     document_lines.line_total_ex_vat_agorot  checked (LINE_TOTAL_MISMATCH, 0570)
--     document_lines.vat_rate_bps_snapshot     checked (VAT_RATE_MISMATCH, 0570)
--     document_lines.line_vat_agorot           checked (VAT_AMOUNT_MISMATCH, 0570 / 0620 / 0680 / 0760)
--     document_lines.line_doc_discount_alloc   kernel-owned here (BH-120)
--     document_lines.line_addition_agorot      import only (trigger tg_dl_legacy_fields_import_only)
--     document_lines.sku_snapshot              checked (SKU_SNAPSHOT_MISMATCH, 0680)
--   Kept through COALESCE and not about VAT or totals (not changed here): snapshot_* of documents,
--   mandatory_print_legend_code; vat_period_id is client-chosen and not compared with doc_date (the VAT month).
--
-- BH-123. Defect: three shapes with amounts near the top of BIGINT failed with raw SQLSTATE 22003 inside finalize
--   (the cash-law percent product, the import VAT bound product in the line check, SUM(ABS(line totals)) into a BIGINT).
--   Fix: a stated maximum, checked before any sum or product: every money amount of the header, the lines and the
--   payments is at most 99,999,999,999,999 agorot in absolute value (the 1.31 amount fields are X9(12)v99:
--   fmtSignedScaled(v, 12, 2) of src/ring1/open-format-131.ts throws above it, so such a document cannot be exported).
--   Refusal: AMOUNT_OUT_OF_RANGE (23514). Constant: ledger._kernel_max_doc_amount_agorot(). With it a product with a
--   rate (<= 10000 bps) and a sum over 9999 lines stay below 2^63. The three expressions also compute in NUMERIC now
--   (v_abs_total_lines NUMERIC; the cash-law products; the 0851 import VAT bound).
--
-- BH-109. Defect: a 305 above the allocation threshold dated more than one month after the issue day went to
--   PENDING_SHAAM; the queued request held that invoice_date.
--   Rule: research/03-gov-specs/04-shaam-israel-invoices-api-spec.md request field 12 invoice_date: one month ahead at
--   most (error 435).
--   Fix: when the document needs an allocation request and doc_date > the Israeli issue date + 1 month:
--   SHAAM_INVOICE_DATE_TOO_FAR_AHEAD (23514). The allocation decision now runs before the series number is taken, so
--   the refusal comes before a number. No bound for a document with no allocation request (owner question).
--
-- BH-126. Defect: a 305 to a B2B dealer whose VAT equals the minimum VAT amount of the threshold row FINALIZED with no
--   allocation request (the core tested amount_after_discount_agorot > min_net_reference_agorot).
--   Rule (binding): DECISIONS.md section 4 (the MinimumAmount service returns the minimum VAT amount; compare it with
--   the invoice VAT, >=); compliance matrix C-14 (the equality case); blind-panel adjudication verdict (at equality an
--   allocation is requested).
--   Fix: 305 / 310 / 320 / 332 to a B2B dealer, not reverse charge: an allocation is needed when vat_amount_agorot > 0
--   and vat_amount_agorot >= min_vat_amount_agorot of the row in force. The fail-closed rule for a missing row reads
--   min_vat_amount_agorot. force_shaam_allocation and the intra-union dates are unchanged. The threshold is read from
--   ledger.shaam_minimum_amounts, never hard-coded.
--   NOT changed: the 700 supplier gate keeps its strict net compare (v_non_r_net > min_net_reference_agorot): at the
--   equality a supplier may lawfully have no allocation number (owner question OQ-41). The 420 deposit branch is
--   unchanged.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger._kernel_max_doc_rounding_agorot()
 RETURNS bigint
 LANGUAGE sql
 IMMUTABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  -- BH-108: the document rounding room of the 1.31 validator (MAX_D110_ROUNDING_AGOROT, src/ring1/open-format-131.ts)
  SELECT 10::bigint
$function$;
ALTER FUNCTION ledger._kernel_max_doc_rounding_agorot() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._kernel_max_doc_rounding_agorot() FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger._kernel_max_doc_amount_agorot()
 RETURNS bigint
 LANGUAGE sql
 IMMUTABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  -- BH-123: the largest 1.31 amount X9(12)v99 (C100 1219..1223), in agorot
  SELECT 99999999999999::bigint
$function$;
ALTER FUNCTION ledger._kernel_max_doc_amount_agorot() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._kernel_max_doc_amount_agorot() FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger._r2_finalize_document_core(p_tenant_id uuid, p_doc_id uuid, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid, p_approval_token_id uuid DEFAULT NULL::uuid, p_override_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(final_status text, doc_no character varying, journal_entry_no bigint, shaam_allocation_id uuid)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant         UUID := ledger.current_tenant_id();
  v_doc                ledger.documents%ROWTYPE;
  v_tenant             ledger.tenants%ROWTYPE;
  v_meta               ledger.software_release_metadata%ROWTYPE;
  v_cust               ledger.customers%ROWTYPE;
  v_credit_group_id    UUID;
  v_billing_cust       ledger.customers%ROWTYPE;
  v_sup                ledger.suppliers%ROWTYPE;
  v_series             ledger.document_series%ROWTYPE;
  v_next_num           BIGINT;
  v_perm_seq           BIGINT;
  v_doc_no             VARCHAR(20);
  v_eff_tax_point      DATE;
  v_vat_thresh         ledger.vat_statutory_thresholds%ROWTYPE;
  v_exempt_ytd         BIGINT;
  v_has_credit_link    BOOLEAN := false;
  v_d110_sum           BIGINT;
  v_d110_cnt           BIGINT;
  v_d120_sum           BIGINT;
  v_d120_cnt           BIGINT;
  v_cash_sum           BIGINT;
  v_shaam_env          TEXT;
  v_min_amt            ledger.shaam_minimum_amounts%ROWTYPE;
  v_needs_shaam        BOOLEAN := false;
  v_is_intra_union     BOOLEAN := false;
  v_force_zero_ded     BOOLEAN := false;
  v_ap_verified        BOOLEAN := false;
  v_tok                RECORD;
  v_alloc_id           UUID := NULL;
  v_je_no              BIGINT := NULL;
  v_sw_num             TEXT;
  v_shaam_inv_id       VARCHAR(50);
  v_req_payload        JSONB;
  v_deal_key           TEXT;
  v_deal_total         BIGINT;
  v_deal_party         TEXT;
  v_is_unlinked_cash   BOOLEAN := false;
  v_cash_thresh        ledger.cash_law_thresholds%ROWTYPE;
  v_cur_cum_cash       BIGINT;
  v_allowed_cash       BIGINT;
  v_obligo_now         BIGINT;
  v_src_line           RECORD;
  v_already_linked     BIGINT;
  v_332_src            RECORD;
  v_332_used           BIGINT;
  v_chk                RECORD;
  v_next_ev_seq        INT;
  v_snap_addr          ledger.customer_addresses%ROWTYPE;
  v_rem_disc           BIGINT;
  v_abs_total_lines    NUMERIC;   -- 0850 (BH-123): SUM(ABS(...)) is NUMERIC; no BIGINT overflow
  v_max_amt            BIGINT := ledger._kernel_max_doc_amount_agorot();      -- 0850 (BH-123)
  v_max_round          BIGINT := ledger._kernel_max_doc_rounding_agorot();    -- 0850 (BH-108)
  v_big                RECORD;    -- 0850 (BH-123): the first amount above the maximum
  v_dl_rec             RECORD;
  v_alloc_amt          BIGINT;
  v_sum_alloc          BIGINT := 0;
  v_app_item           JSONB;
  v_app_net_sum        BIGINT := 0;
  v_app_vat_sum        BIGINT := 0;
  v_exemp_bad_cnt        INT := 0;
  v_bad_chk_payee_cnt    INT := 0;
  v_tok_consumed_cash    BOOLEAN := false;
  v_has_payment_link     BOOLEAN := false;
  v_pa_invalid_cnt       INT := 0;
  v_doc_gross_cash_basis BIGINT := 0;
  v_non_r_net            BIGINT := 0;
  v_non_r_vat            BIGINT := 0;
  v_has_proforma_convert BOOLEAN := false;
  v_actor_name           TEXT := '';
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_doc_id USING ERRCODE = 'P0002';
  END IF;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'Document % is already % (doc_no=%)', p_doc_id, v_doc.status, v_doc.doc_no
      USING ERRCODE = '23514';
  END IF;

  -- Rank 1 -> 2 -> 4 -> 11 -> 13 -> 25 -> 26 -> 27 -> 28 (Canonical Lock Order!)
  SELECT * INTO v_tenant FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;
  SELECT * INTO v_meta   FROM ledger.software_release_metadata WHERE id = true;
  v_shaam_env := CASE WHEN v_tenant.environment = 'LIVE' THEN 'PRODUCTION' ELSE 'SANDBOX' END;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  PERFORM 1
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id
     AND (id = v_doc.vat_period_id OR (period_kind = 'REGULAR' AND v_doc.posting_date BETWEEN start_date AND end_date))
   ORDER BY id
   FOR SHARE;

  IF v_doc.customer_id IS NOT NULL THEN
    SELECT * INTO v_cust FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_doc.customer_id;
    v_credit_group_id := COALESCE(v_cust.billing_customer_id, v_cust.id);
    SELECT * INTO v_billing_cust
      FROM ledger.customers
     WHERE tenant_id = p_tenant_id AND id = v_credit_group_id
     FOR NO KEY UPDATE;
  END IF;

  IF v_doc.supplier_id IS NOT NULL THEN
    SELECT * INTO v_sup
      FROM ledger.suppliers
     WHERE tenant_id = p_tenant_id AND id = v_doc.supplier_id
     FOR SHARE;
  END IF;

  IF v_doc.series_id IS NULL THEN
    SELECT * INTO v_series
      FROM ledger.document_series
     WHERE tenant_id = p_tenant_id AND doc_type = v_doc.doc_type AND is_default = true AND is_active = true
     ORDER BY id LIMIT 1 FOR NO KEY UPDATE;
  ELSE
    SELECT * INTO v_series
      FROM ledger.document_series
     WHERE tenant_id = p_tenant_id AND id = v_doc.series_id AND doc_type = v_doc.doc_type AND is_active = true
     FOR NO KEY UPDATE;
  END IF;
  IF v_series.id IS NULL THEN
    RAISE EXCEPTION 'No active document_series found for doc_type %', v_doc.doc_type USING ERRCODE = 'P0002';
  END IF;

  PERFORM 1
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id
     AND id IN (
       SELECT p_doc_id
       UNION
       SELECT dll.source_doc_id
         FROM ledger.document_line_links dll
        WHERE dll.tenant_id = p_tenant_id AND dll.target_doc_id = p_doc_id
     )
   ORDER BY id FOR NO KEY UPDATE;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'Concurrent finalization detected on document %', p_doc_id USING ERRCODE = '40001';
  END IF;

  PERFORM 1
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id
     AND id IN (
       SELECT dll.source_line_id
         FROM ledger.document_line_links dll
        WHERE dll.tenant_id = p_tenant_id AND dll.target_doc_id = p_doc_id AND dll.source_line_id IS NOT NULL
     )
   ORDER BY id FOR NO KEY UPDATE;

  PERFORM 1
    FROM ledger.checks
   WHERE tenant_id = p_tenant_id
     AND id IN (
       SELECT dp.check_id
         FROM ledger.document_payments dp
        WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.check_id IS NOT NULL
     )
   ORDER BY id FOR NO KEY UPDATE;

  -- 0850 (BH-123): every money amount of the document is at most the largest 1.31 amount, before any sum or product
  SELECT x.what, x.amt INTO v_big
    FROM (
      SELECT 1 AS ord, 0 AS sub, h.what, h.amt
        FROM (VALUES ('amount_before_discount_agorot', v_doc.amount_before_discount_agorot),
                     ('doc_discount_agorot', v_doc.doc_discount_agorot),
                     ('rounding_adjustment_agorot', v_doc.rounding_adjustment_agorot),
                     ('amount_after_discount_agorot', v_doc.amount_after_discount_agorot),
                     ('vat_amount_agorot', v_doc.vat_amount_agorot),
                     ('total_inc_vat_agorot', v_doc.total_inc_vat_agorot),
                     ('withholding_tax_agorot', v_doc.withholding_tax_agorot),
                     ('header_addition_agorot', v_doc.header_addition_agorot)) AS h(what, amt)
      UNION ALL
      SELECT 2, dl.line_no, 'line ' || dl.line_no || ' ' || c.what, c.amt
        FROM ledger.document_lines dl
        CROSS JOIN LATERAL (VALUES ('line_total_ex_vat_agorot', dl.line_total_ex_vat_agorot),
                                   ('line_discount_agorot', dl.line_discount_agorot),
                                   ('line_doc_discount_alloc_agorot', dl.line_doc_discount_alloc_agorot),
                                   ('line_vat_agorot', dl.line_vat_agorot)) AS c(what, amt)
       WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id
      UNION ALL
      SELECT 3, dp.payment_line_no, 'payment line ' || dp.payment_line_no || ' amount_agorot', dp.amount_agorot
        FROM ledger.document_payments dp
       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id
    ) x
   WHERE abs(x.amt::numeric) > v_max_amt
   ORDER BY x.ord, x.sub
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'AMOUNT_OUT_OF_RANGE: % is % agorot; the largest document amount is % agorot (1.31 amount field X9(12)v99)',
      v_big.what, v_big.amt, v_max_amt
      USING ERRCODE = '23514';
  END IF;

  -- 0850 (BH-120 audit): a header addition (C100 1221 above 1219 - 1220) is a history-only field (0401)
  IF v_doc.header_addition_agorot <> 0 THEN
    RAISE EXCEPTION 'HEADER_ADDITION_IMPORT_ONLY: header_addition_agorot % is written only by ledger.import_document; a live document has none',
      v_doc.header_addition_agorot
      USING ERRCODE = '23514';
  END IF;

  -- 0850 (BH-108): the document rounding stays inside the D110 sum room of the 1.31 validator
  IF abs(v_doc.rounding_adjustment_agorot) > v_max_round THEN
    RAISE EXCEPTION 'ROUNDING_ADJUSTMENT_OUT_OF_RANGE: rounding_adjustment_agorot % is above the document rounding room of % agorot (1.31 C100[1219] - SUM(D110[1267]))',
      v_doc.rounding_adjustment_agorot, v_max_round
      USING ERRCODE = '23514';
  END IF;

  -- Delivery note dispatch_timestamp (R2-ADJ-18, Test #9)
  IF v_doc.doc_type IN ('200','205') AND v_doc.dispatch_timestamp IS NULL THEN
    RAISE EXCEPTION 'DISPATCH_TIMESTAMP_REQUIRED: Delivery note (%) requires dispatch_timestamp', v_doc.doc_type
      USING ERRCODE = '23514';
  END IF;

  -- REG-02 Receipt 400 mandatory recipient signature capture (default ON; only validated statutory exemptions allowed!)
  IF v_doc.doc_type = '400' AND v_tenant.require_receipt_400_signer THEN
    IF COALESCE(length(btrim(v_doc.recipient_signer_name)), 0) < 2 AND COALESCE(btrim(v_doc.recipient_ack_ref), '') = '' THEN
      IF v_doc.receipt_signer_exemption_kind IS NULL THEN
        RAISE EXCEPTION 'RECEIPT_400_SIGNER_REQUIRED: Statutory receipt 400 requires recipient_signer_name (>=2 chars), recipient_ack_ref, or a validated receipt_signer_exemption_kind'
          USING ERRCODE = '23514';
      ELSIF v_doc.receipt_signer_exemption_kind = 'ELECTRONIC_AUTO_ACK' THEN
        RAISE EXCEPTION 'RECEIPT_400_SIGNER_REQUIRED: ELECTRONIC_AUTO_ACK exemption requires non-empty recipient_ack_ref'
          USING ERRCODE = '23514';
      ELSIF v_doc.receipt_signer_exemption_kind = 'BANK_STANDING_ORDER' THEN
        SELECT COUNT(*)::int INTO v_exemp_bad_cnt
          FROM ledger.document_payments dp
         WHERE dp.tenant_id = p_tenant_id
           AND dp.document_id = p_doc_id
           AND dp.payment_method NOT IN ('4', '8');
        IF v_exemp_bad_cnt > 0 THEN
          RAISE EXCEPTION 'RECEIPT_400_EXEMPTION_INVALID: BANK_STANDING_ORDER exemption permits only bank transfer (4) or standing order (8) payments'
            USING ERRCODE = '23514';
        END IF;
      ELSIF v_doc.receipt_signer_exemption_kind = 'REMOTE_CARD_CLEARING' THEN
        SELECT COUNT(*)::int INTO v_exemp_bad_cnt
          FROM ledger.document_payments dp
         WHERE dp.tenant_id = p_tenant_id
           AND dp.document_id = p_doc_id
           AND (dp.payment_method <> '3' OR (COALESCE(btrim(dp.shva_auth_code), '') = '' AND COALESCE(btrim(dp.psp_tx_ref), '') = ''));
        IF v_exemp_bad_cnt > 0 THEN
          RAISE EXCEPTION 'RECEIPT_400_EXEMPTION_INVALID: REMOTE_CARD_CLEARING exemption permits only card clearing (3) payments with shva_auth_code or psp_tx_ref'
            USING ERRCODE = '23514';
        END IF;
      END IF;
    END IF;
  END IF;

  -- REG-11 Statutory VAT Parameters Enforcement (Exempt Dealer 122,833 ILS cap, s.47A 362 ILS; 29,112 ILS applies ONLY to cash payments below!)
  SELECT * INTO v_vat_thresh
    FROM ledger.vat_statutory_thresholds
   WHERE v_doc.doc_date >= effective_from
     AND (effective_to IS NULL OR v_doc.doc_date <= effective_to)
   LIMIT 1;

  IF v_tenant.dealer_vat_status = 'EXEMPT' THEN
    IF v_doc.doc_type IN ('305','310','320','330','331') THEN
      RAISE EXCEPTION 'EXEMPT_DEALER_TAX_INVOICE_FORBIDDEN: Exempt dealer (עוסק פטור) cannot issue tax invoice doc_type %', v_doc.doc_type
        USING ERRCODE = '23514';
    END IF;
    IF v_doc.doc_type IN ('400','405') AND v_vat_thresh.exempt_dealer_cap_agorot IS NOT NULL THEN
      SELECT COALESCE(SUM(d_ex.total_inc_vat_agorot), 0) INTO v_exempt_ytd
        FROM ledger.documents d_ex
       WHERE d_ex.tenant_id = p_tenant_id
         AND d_ex.status = 'FINALIZED'
         AND d_ex.doc_type IN ('400','405')
         AND EXTRACT(YEAR FROM d_ex.doc_date) = EXTRACT(YEAR FROM v_doc.doc_date);
      IF (v_exempt_ytd + v_doc.total_inc_vat_agorot) > v_vat_thresh.exempt_dealer_cap_agorot THEN
        RAISE EXCEPTION 'EXEMPT_DEALER_CAP_EXCEEDED: Annual exempt-dealer turnover % exceeds statutory ceiling % agorot',
          v_exempt_ytd + v_doc.total_inc_vat_agorot, v_vat_thresh.exempt_dealer_cap_agorot
          USING ERRCODE = '23514';
      END IF;
    END IF;
  ELSIF v_vat_thresh.id IS NOT NULL THEN
    -- s.47A Tax Invoice Mandatory Rule (>= 362 ILS for 2026) on dealer receipts (405 or unlinked 400) when customer requests or B2B dealer sale
    IF v_doc.doc_type = '405'
       AND (v_doc.s47a_tax_invoice_requested OR (v_cust.id IS NOT NULL AND v_cust.customer_kind = 'B2B_DEALER'))
       AND v_doc.total_inc_vat_agorot >= v_vat_thresh.tax_invoice_mandatory_agorot THEN
      RAISE EXCEPTION 'VAT_S47A_TAX_INVOICE_REQUIRED: Transaction % agorot >= % agorot requires a tax invoice (305/320) under VAT Law s.47A',
        v_doc.total_inc_vat_agorot, v_vat_thresh.tax_invoice_mandatory_agorot
        USING ERRCODE = '23514';
    ELSIF v_doc.doc_type = '400'
       AND v_doc.s47a_tax_invoice_requested
       AND v_doc.total_inc_vat_agorot >= v_vat_thresh.tax_invoice_mandatory_agorot THEN
      SELECT EXISTS (
        SELECT 1
          FROM ledger.document_line_links dll
          JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
         WHERE dll.tenant_id = p_tenant_id
           AND dll.target_doc_id = p_doc_id
           AND dll.link_kind = 'PAYMENT_AGAINST'
           AND sd.status = 'FINALIZED'
           AND sd.doc_type IN ('305','310','320')
      ) INTO v_has_payment_link;
      IF NOT v_has_payment_link THEN
        RAISE EXCEPTION 'VAT_S47A_TAX_INVOICE_REQUIRED: Unlinked 400 receipt % agorot >= % agorot with s47a_tax_invoice_requested=true requires a tax invoice (305/320) under VAT Law s.47A',
          v_doc.total_inc_vat_agorot, v_vat_thresh.tax_invoice_mandatory_agorot
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  -- REG-02 Instruction 9: 14-day tax-point invoice timing check (server-derived from linked 200/205 when NULL; requires OVERRIDE_INV_TIMING_14D token!)
  IF v_doc.doc_type IN ('305','310','320') THEN
    SELECT COALESCE(
      v_doc.tax_point_date,
      (SELECT MIN((sd.dispatch_timestamp AT TIME ZONE 'Asia/Jerusalem')::date)
         FROM ledger.document_line_links dll
         JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
        WHERE dll.tenant_id = p_tenant_id
          AND dll.target_doc_id = p_doc_id
          AND sd.doc_type IN ('200','205')
          AND sd.dispatch_timestamp IS NOT NULL),
      v_doc.doc_date
    ) INTO v_eff_tax_point;

    IF v_doc.doc_date > (v_eff_tax_point + 14) THEN
      IF COALESCE(btrim(v_doc.tax_point_override_reason), '') = '' THEN
        RAISE EXCEPTION 'INVOICE_14_DAY_TIMING_VIOLATION: doc_date % exceeds 14 days after tax_point_date % (provide tax_point_override_reason + OVERRIDE_INV_TIMING_14D token)',
          v_doc.doc_date, v_eff_tax_point
          USING ERRCODE = '23514';
      END IF;
      IF p_override_token_id IS NULL THEN
        RAISE EXCEPTION 'INVOICE_14_DAY_OVERRIDE_TOKEN_REQUIRED: Overcoming 14-day tax-point limit requires an active OVERRIDE_INV_TIMING_14D approval token'
          USING ERRCODE = '42501';
      END IF;
      SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
        FROM ledger.approval_tokens
       WHERE tenant_id = p_tenant_id AND id = p_override_token_id
       FOR NO KEY UPDATE;
      IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_INV_TIMING_14D'
         OR (v_tok.target_id IS NOT NULL AND v_tok.target_id <> p_doc_id)
         OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
        RAISE EXCEPTION 'Invalid OVERRIDE_INV_TIMING_14D approval token' USING ERRCODE = '42501';
      END IF;
      UPDATE ledger.approval_tokens SET consumed_at = now()
       WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
      PERFORM ledger.append_audit_event(
        p_tenant_id, 'INVOICE_14D_TIMING_OVERRIDE', 'documents', p_doc_id, p_actor_user_id, NULL, p_api_key_id,
        jsonb_build_object('tax_point_date', v_eff_tax_point, 'doc_date', v_doc.doc_date, 'reason', v_doc.tax_point_override_reason, 'token_id', p_override_token_id)
      );
    END IF;
  END IF;

  -- REG-02 Instruction 9(e) / VAT Reg 23A: BOTH Credit Tax Invoice 330 AND Credit Notice 331 require credit_reason + structural link to FINALIZED 305/310/320 of SAME customer!
  IF v_doc.doc_type IN ('330', '331') THEN
    IF COALESCE(btrim(v_doc.credit_reason), '') = '' THEN
      RAISE EXCEPTION 'CREDIT_REASON_REQUIRED: Document % requires explicit credit_reason (Instruction 9(e) / VAT Reg 23A)', v_doc.doc_type
        USING ERRCODE = '23514';
    END IF;
    v_has_credit_link := false;
    IF v_doc.original_document_id IS NOT NULL THEN
      SELECT EXISTS (
        SELECT 1 FROM ledger.documents orig
         WHERE orig.tenant_id = p_tenant_id
           AND orig.id = v_doc.original_document_id
           AND orig.status = 'FINALIZED'
           AND orig.doc_type IN ('305','310','320')
           AND orig.customer_id IS NOT DISTINCT FROM v_doc.customer_id
      ) INTO v_has_credit_link;
    END IF;
    IF NOT v_has_credit_link THEN
      SELECT EXISTS (
        SELECT 1
          FROM ledger.document_line_links dll
          JOIN ledger.documents orig ON orig.tenant_id = dll.tenant_id AND orig.id = dll.source_doc_id
         WHERE dll.tenant_id = p_tenant_id
           AND dll.target_doc_id = p_doc_id
           AND orig.status = 'FINALIZED'
           AND orig.doc_type IN ('305','310','320')
           AND orig.customer_id IS NOT DISTINCT FROM v_doc.customer_id
      ) INTO v_has_credit_link;
    END IF;
    IF NOT v_has_credit_link THEN
      RAISE EXCEPTION 'CREDIT_ORIGINAL_INVOICE_LINK_REQUIRED: Document % requires structural original_document_id or document_line_links reference to a FINALIZED 305/310/320 of the same customer',
        v_doc.doc_type
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Validate D110 totals + rounding_adjustment_agorot against C100[1219]
  SELECT COUNT(*), COALESCE(SUM(line_total_ex_vat_agorot), 0)
    INTO v_d110_cnt, v_d110_sum
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

  IF v_doc.doc_type NOT IN ('400','405','410','420') THEN
    IF v_d110_cnt = 0 THEN
      RAISE EXCEPTION 'Document type % requires at least 1 document_line', v_doc.doc_type USING ERRCODE = '23514';
    END IF;
    IF v_doc.doc_type <> '840' THEN
      PERFORM 1 FROM ledger.document_lines
       WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND quantity_scaled4 = 0;
      IF FOUND THEN
        RAISE EXCEPTION 'Live document type % cannot contain zero-quantity lines', v_doc.doc_type USING ERRCODE = '23514';
      END IF;
    END IF;
    IF v_d110_sum + v_doc.rounding_adjustment_agorot <> v_doc.amount_before_discount_agorot THEN
      RAISE EXCEPTION 'DOC_TOTAL_MISMATCH: SUM(D110) (%) + rounding (%) != amount_before_discount (%)',
        v_d110_sum, v_doc.rounding_adjustment_agorot, v_doc.amount_before_discount_agorot
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- 0850 (BH-120): the kernel owns line_doc_discount_alloc_agorot. Every share starts at 0 (a client value is never
  -- kept); only rows that are not 0 are written (the revision trigger fires per row).
  UPDATE ledger.document_lines
     SET line_doc_discount_alloc_agorot = 0
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND line_doc_discount_alloc_agorot <> 0;

  -- Deterministic Largest Remainder pro-rata doc discount allocation
  IF v_doc.doc_discount_agorot > 0 AND v_d110_cnt > 0 THEN
    SELECT COALESCE(SUM(ABS(line_total_ex_vat_agorot)), 0)
      INTO v_abs_total_lines
      FROM ledger.document_lines
     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

    IF v_abs_total_lines > 0 THEN
      v_sum_alloc := 0;
      FOR v_dl_rec IN
        SELECT id, line_total_ex_vat_agorot,
               (v_doc.doc_discount_agorot::numeric * ABS(line_total_ex_vat_agorot)::numeric) / v_abs_total_lines::numeric AS exact_share
          FROM ledger.document_lines
         WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
         ORDER BY line_no
      LOOP
        v_alloc_amt := FLOOR(v_dl_rec.exact_share)::bigint;
        v_sum_alloc := v_sum_alloc + v_alloc_amt;
        UPDATE ledger.document_lines
           SET line_doc_discount_alloc_agorot = v_alloc_amt
         WHERE tenant_id = p_tenant_id AND id = v_dl_rec.id;
      END LOOP;

      v_rem_disc := v_doc.doc_discount_agorot - v_sum_alloc;
      IF v_rem_disc > 0 THEN
        FOR v_dl_rec IN
          SELECT id
            FROM ledger.document_lines
           WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
           ORDER BY ((v_doc.doc_discount_agorot::numeric * ABS(line_total_ex_vat_agorot)::numeric) % v_abs_total_lines::numeric) DESC,
                    line_no ASC
           LIMIT v_rem_disc
        LOOP
          UPDATE ledger.document_lines
             SET line_doc_discount_alloc_agorot = line_doc_discount_alloc_agorot + 1
           WHERE tenant_id = p_tenant_id AND id = v_dl_rec.id;
        END LOOP;
      END IF;
    END IF;

    -- 0850 (BH-120): the shares carry the whole document discount (lines that sum to 0 in absolute value cannot)
    SELECT COALESCE(SUM(line_doc_discount_alloc_agorot), 0) INTO v_sum_alloc
      FROM ledger.document_lines
     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;
    IF v_sum_alloc <> v_doc.doc_discount_agorot THEN
      RAISE EXCEPTION 'DOC_DISCOUNT_ALLOCATION_MISMATCH: the line shares sum to % agorot; the document discount is % agorot (the lines carry no amount to share it on)',
        v_sum_alloc, v_doc.doc_discount_agorot
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- 0570 (BH-03 / BH-04): zero-trust line math. After the doc-discount allocation (the VAT base uses it), before the
  -- series number and before the PENDING_SHAAM branch.
  PERFORM ledger._kernel_check_document_line_math(p_tenant_id, p_doc_id);

  -- Validate D120 payments sum against C100[1223]
  SELECT COUNT(*), COALESCE(SUM(amount_agorot), 0),
         COALESCE(SUM(amount_agorot) FILTER (WHERE payment_method = '1'), 0)
    INTO v_d120_cnt, v_d120_sum, v_cash_sum
    FROM ledger.document_payments
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

  IF v_doc.doc_type IN ('320','400','405','410','420') THEN
    IF v_d120_cnt = 0 THEN
      RAISE EXCEPTION 'Document type % requires at least 1 document_payments line', v_doc.doc_type USING ERRCODE = '23514';
    END IF;
    IF v_d120_sum <> v_doc.total_inc_vat_agorot THEN
      RAISE EXCEPTION 'D120_SUM_MISMATCH: SUM(document_payments) (%) != total_inc_vat_agorot (%)',
        v_d120_sum, v_doc.total_inc_vat_agorot
        USING ERRCODE = '23514';
    END IF;
    -- REG-14 Open checks strictly forbidden: every check payment line (2) must carry non-empty payee_name (>=2 chars)!
    SELECT COUNT(*)::int INTO v_bad_chk_payee_cnt
      FROM ledger.document_payments dp
     WHERE dp.tenant_id = p_tenant_id
       AND dp.document_id = p_doc_id
       AND dp.payment_method = '2'
       AND (COALESCE(dp.payee_name_specified, false) = false OR dp.payee_name IS NULL OR length(btrim(dp.payee_name)) < 2);
    IF v_bad_chk_payee_cnt > 0 THEN
      RAISE EXCEPTION 'CASH_LAW_OPEN_CHECK_FORBIDDEN: Every check payment line requires payee_name_specified=true and non-empty payee_name (>=2 chars)'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- N:M line fulfillment ceilings
  FOR v_src_line IN
    SELECT dll.source_line_id, dll.link_kind, dll.linked_qty_scaled4, dll.override_approval_token_id,
           sl.quantity_scaled4 AS orig_qty
      FROM ledger.document_line_links dll
      JOIN ledger.document_lines sl
        ON sl.tenant_id = dll.tenant_id AND sl.id = dll.source_line_id
     WHERE dll.tenant_id = p_tenant_id
       AND dll.target_doc_id = p_doc_id
       AND dll.source_line_id IS NOT NULL
       AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RESERVATION_FULFILLMENT')
  LOOP
    SELECT COALESCE(SUM(dll2.linked_qty_scaled4), 0) INTO v_already_linked
      FROM ledger.document_line_links dll2
      JOIN ledger.documents td
        ON td.tenant_id = dll2.tenant_id AND td.id = dll2.target_doc_id
     WHERE dll2.tenant_id = p_tenant_id
       AND dll2.source_line_id = v_src_line.source_line_id
       AND dll2.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RESERVATION_FULFILLMENT')
       AND td.status IN ('FINALIZED', 'PENDING_SHAAM')
       AND td.id <> p_doc_id;

    IF ABS(v_already_linked + v_src_line.linked_qty_scaled4) > ABS(v_src_line.orig_qty) THEN
      IF v_src_line.override_approval_token_id IS NULL THEN
        RAISE EXCEPTION 'OVER_FULFILLMENT: source line % qty=% already_linked=% requested=%',
          v_src_line.source_line_id, v_src_line.orig_qty, v_already_linked, v_src_line.linked_qty_scaled4
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END LOOP;

  -- Proforma 332 conversion ceiling
  FOR v_332_src IN
    SELECT dll.source_doc_id, dll.linked_amount_agorot, sd.amount_after_discount_agorot AS src_net
      FROM ledger.document_line_links dll
      JOIN ledger.documents sd
        ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
     WHERE dll.tenant_id = p_tenant_id
       AND dll.target_doc_id = p_doc_id
       AND dll.link_kind = 'PROFORMA_CONVERT'
       AND sd.doc_type = '332'
  LOOP
    SELECT COALESCE(SUM(dll2.linked_amount_agorot), 0) INTO v_332_used
      FROM ledger.document_line_links dll2
      JOIN ledger.documents td
        ON td.tenant_id = dll2.tenant_id AND td.id = dll2.target_doc_id
     WHERE dll2.tenant_id = p_tenant_id
       AND dll2.source_doc_id = v_332_src.source_doc_id
       AND dll2.link_kind = 'PROFORMA_CONVERT'
       AND td.status IN ('FINALIZED', 'PENDING_SHAAM')
       AND td.id <> p_doc_id;

    IF v_332_used + COALESCE(v_332_src.linked_amount_agorot, v_doc.amount_after_discount_agorot) > v_332_src.src_net THEN
      RAISE EXCEPTION 'PROFORMA_332_CEILING_EXCEEDED: converted total exceeds 332 net %', v_332_src.src_net
        USING ERRCODE = '23514';
    END IF;
  END LOOP;

  -- REG-14 Israeli Cash Reduction Law (Aug 2022+) + REG-11 VAT Law s.47A 29,112 ILS Cash Prohibition
  IF v_cash_sum > 0 AND v_doc.doc_type IN ('320','400','405','410') THEN
    -- Prevent bypassing 6,000 ILS dealer cap by setting cash_deal_kind to PRIVATE_PERSON / PRIVATE_VEHICLE_SALE / TOURIST!
    IF v_doc.cash_deal_kind IN ('PRIVATE_PERSON', 'PRIVATE_VEHICLE_SALE') THEN
      IF (v_cust.id IS NOT NULL AND v_cust.customer_kind = 'B2B_DEALER')
         OR (v_sup.id IS NOT NULL AND NULLIF(btrim(COALESCE(v_sup.vat_id, '')), '') IS NOT NULL AND v_sup.vat_id <> '000000000') THEN
        RAISE EXCEPTION 'CASH_DEAL_KIND_DEALER_COUNTERPARTY: cash_deal_kind % is forbidden when counterparty is a dealer (6,000 ILS dealer cap applies)',
          v_doc.cash_deal_kind
          USING ERRCODE = '23514';
      END IF;
    ELSIF v_doc.cash_deal_kind = 'TOURIST' THEN
      IF v_cust.id IS NULL
         OR v_cust.customer_kind <> 'TOURIST'
         OR (NULLIF(btrim(COALESCE(v_cust.vat_id, '')), '') IS NOT NULL AND v_cust.vat_id <> '000000000') THEN
        RAISE EXCEPTION 'CASH_DEAL_KIND_DEALER_COUNTERPARTY: cash_deal_kind TOURIST requires customer_kind=TOURIST with no Israeli dealer VAT ID'
          USING ERRCODE = '23514';
      END IF;
    END IF;

    -- Non-default cash_deal_kind (other than DEALER_ANY / TOURIST) requires documented evidence + doc-bound OVERRIDE_CASH_DEAL_KIND approval token!
    IF v_doc.cash_deal_kind NOT IN ('DEALER_ANY', 'TOURIST') THEN
      IF COALESCE(length(btrim(v_doc.cash_deal_evidence_ref)), 0) < 3 THEN
        RAISE EXCEPTION 'CASH_DEAL_KIND_EVIDENCE_REQUIRED: Non-dealer cash_deal_kind % requires non-blank cash_deal_evidence_ref (>=3 chars)',
          v_doc.cash_deal_kind
          USING ERRCODE = '23514';
      END IF;
      IF p_override_token_id IS NULL THEN
        RAISE EXCEPTION 'CASH_DEAL_KIND_OVERRIDE_TOKEN_REQUIRED: Non-dealer cash_deal_kind % requires a valid document-bound OVERRIDE_CASH_DEAL_KIND approval token',
          v_doc.cash_deal_kind
          USING ERRCODE = '42501';
      END IF;
      SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
        FROM ledger.approval_tokens
       WHERE tenant_id = p_tenant_id AND id = p_override_token_id
       FOR NO KEY UPDATE;
      IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_CASH_DEAL_KIND'
         OR v_tok.target_id IS NULL OR v_tok.target_id <> p_doc_id
         OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
        RAISE EXCEPTION 'INVALID_OVERRIDE_CASH_DEAL_KIND_TOKEN: Approval token % is invalid, wrong/missing target_id, expired, or already consumed',
          p_override_token_id
          USING ERRCODE = '42501';
      END IF;
      UPDATE ledger.approval_tokens SET consumed_at = now()
       WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
      v_tok_consumed_cash := true;
    END IF;

    v_deal_party := CASE
      WHEN v_doc.cash_deal_kind <> 'DEALER_ANY' THEN v_doc.cash_deal_kind
      WHEN v_cust.id IS NOT NULL AND v_cust.customer_kind = 'TOURIST' THEN 'TOURIST'
      ELSE 'DEALER_ANY'
    END;

    -- REG-11 VAT Law s.47A(b) Cash Payment Prohibition (> 29,112 ILS for 2026) applies strictly to cash payment lines (payment_method='1') on dealer transactions!
    IF v_deal_party = 'DEALER_ANY'
       AND v_tenant.dealer_vat_status = 'AUTHORIZED'
       AND v_vat_thresh.vat_law_cash_cap_agorot IS NOT NULL
       AND v_cash_sum > v_vat_thresh.vat_law_cash_cap_agorot THEN
      RAISE EXCEPTION 'VAT_LAW_CASH_CAP_EXCEEDED: Cash payment % agorot exceeds VAT Law s.47A cash prohibition ceiling % agorot',
        v_cash_sum, v_vat_thresh.vat_law_cash_cap_agorot
        USING ERRCODE = '23514';
    END IF;

    SELECT * INTO v_cash_thresh
      FROM ledger.cash_law_thresholds
     WHERE deal_party_kind = v_deal_party
       AND v_doc.doc_date >= effective_from
       AND (effective_to IS NULL OR v_doc.doc_date <= effective_to)
     LIMIT 1;

    -- UNCONDITIONAL single-receipt statutory cap BEFORE any OVERRIDE_CASH_UNLINKED check!
    -- An unlinked-bucket override may only attest two <=6K receipts belong to separate deals — NEVER bypass single-receipt statutory ceiling!
    IF v_cash_sum > v_cash_thresh.max_cash_agorot THEN
      RAISE EXCEPTION 'CASH_LAW_LIMIT_EXCEEDED (SINGLE_RECEIPT_UNCONDITIONAL): Single cash payment % agorot exceeds unconditional statutory cap % agorot for % (cannot be overridden)',
        v_cash_sum, v_cash_thresh.max_cash_agorot, v_deal_party
        USING ERRCODE = '23514';
    END IF;

    -- REG-14: Validate PAYMENT_AGAINST source document (MUST be FINALIZED 305/310/700 of matching counterparty!)
    SELECT COUNT(*)::int INTO v_pa_invalid_cnt
      FROM ledger.document_line_links dll
      JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
     WHERE dll.tenant_id = p_tenant_id
       AND dll.target_doc_id = p_doc_id
       AND dll.link_kind = 'PAYMENT_AGAINST'
       AND (
         sd.status <> 'FINALIZED'
         OR sd.doc_type NOT IN ('305','310','700')
         OR (v_doc.customer_id IS NOT NULL AND sd.customer_id IS DISTINCT FROM v_doc.customer_id)
         OR (v_doc.supplier_id IS NOT NULL AND sd.supplier_id IS DISTINCT FROM v_doc.supplier_id)
       );
    IF v_pa_invalid_cnt > 0 THEN
      RAISE EXCEPTION 'CASH_LAW_PAYMENT_AGAINST_INVALID_SOURCE: PAYMENT_AGAINST link must reference a FINALIZED 305/310/700 of the same counterparty'
        USING ERRCODE = '23514';
    END IF;

    v_doc_gross_cash_basis := v_doc.total_inc_vat_agorot
      + CASE WHEN v_doc.doc_type = '410' THEN COALESCE(v_doc.withholding_tax_agorot, 0) ELSE 0 END;

    SELECT dll.source_doc_id::text, sd.total_inc_vat_agorot
      INTO v_deal_key, v_deal_total
      FROM ledger.document_line_links dll
      JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
     WHERE dll.tenant_id = p_tenant_id
       AND dll.target_doc_id = p_doc_id
       AND dll.link_kind = 'PAYMENT_AGAINST'
       AND sd.status = 'FINALIZED'
       AND sd.doc_type IN ('305','310','700')
     LIMIT 1;

    IF v_deal_key IS NULL THEN
      IF v_doc.doc_type = '320' THEN
        v_deal_key := p_doc_id::text;
        v_deal_total := v_doc_gross_cash_basis;
      ELSE
        -- Key unlinked buckets distinctly by Customer OR Supplier (fixes 410 supplier disbursements!)
        v_is_unlinked_cash := true;
        v_deal_key := 'UNLINKED:' ||
          COALESCE('C:' || v_doc.customer_id::text, 'S:' || v_doc.supplier_id::text, 'ANON') ||
          ':' || to_char(v_doc.doc_date, 'YYYY-MM');
        v_deal_total := GREATEST(v_doc_gross_cash_basis, v_cash_thresh.max_cash_agorot);
      END IF;
    END IF;

    INSERT INTO ledger.cash_law_deal_ledger (
      tenant_id, deal_key, deal_party_kind, deal_total_inc_vat_agorot, cumulative_cash_agorot, last_receipt_doc_id
    ) VALUES (
      p_tenant_id, v_deal_key, v_deal_party, v_deal_total, 0, p_doc_id
    ) ON CONFLICT (tenant_id, deal_key) DO NOTHING;

    SELECT cumulative_cash_agorot, deal_total_inc_vat_agorot
      INTO v_cur_cum_cash, v_deal_total
      FROM ledger.cash_law_deal_ledger
     WHERE tenant_id = p_tenant_id AND deal_key = v_deal_key
     FOR UPDATE;

    -- TOURIST cumulative cash > 6,000 ILS dealer cap REQUIRES BOTH passport_no_for_tourist AND authoritative entry evidence (no synthetic fallback!)
    IF v_deal_party = 'TOURIST' AND (v_cur_cum_cash + v_cash_sum) > 600000 THEN
      IF v_cust.id IS NULL OR COALESCE(btrim(v_cust.passport_no_for_tourist), '') = '' THEN
        RAISE EXCEPTION 'CASH_LAW_TOURIST_PASSPORT_REQUIRED: Cumulative tourist cash % exceeds 6,000 ILS dealer cap and requires passport_no_for_tourist',
          v_cur_cum_cash + v_cash_sum
          USING ERRCODE = '23514';
      END IF;
      IF COALESCE(length(btrim(v_doc.tourist_entry_evidence_ref)), 0) < 3 THEN
        RAISE EXCEPTION 'CASH_LAW_TOURIST_ENTRY_EVIDENCE_REQUIRED: Cumulative tourist cash % exceeds 6,000 ILS dealer cap and requires non-blank tourist_entry_evidence_ref (B2 entry slip / border control proof)',
          v_cur_cum_cash + v_cash_sum
          USING ERRCODE = '23514';
      END IF;
    END IF;

    IF v_is_unlinked_cash THEN
      -- Enforce 10% rule on mixed-payment unlinked receipts (and gross-inc-WHT 410s!) whose own deal total > max_cash_agorot (cannot be bypassed!)
      IF v_doc_gross_cash_basis > v_cash_thresh.max_cash_agorot THEN
        v_allowed_cash := LEAST(
          v_cash_thresh.max_cash_agorot,
          trunc((v_doc_gross_cash_basis::numeric * v_cash_thresh.pct_cap_bps) / 10000)   -- 0850 (BH-123): NUMERIC product
        );
        IF v_cash_sum > v_allowed_cash THEN
          RAISE EXCEPTION 'CASH_LAW_10PCT_CAP_EXCEEDED: Unlinked receipt/payment gross total % exceeds % cap; cash component % exceeds statutory ceiling %',
            v_doc_gross_cash_basis, v_cash_thresh.max_cash_agorot, v_cash_sum, v_allowed_cash
            USING ERRCODE = '23514';
        END IF;
      ELSE
        v_allowed_cash := v_cash_thresh.max_cash_agorot;
      END IF;
    ELSIF v_deal_total <= v_cash_thresh.max_cash_agorot THEN
      v_allowed_cash := v_deal_total;
    ELSE
      v_allowed_cash := LEAST(
        v_cash_thresh.max_cash_agorot,
        trunc((v_deal_total::numeric * v_cash_thresh.pct_cap_bps) / 10000)   -- 0850 (BH-123): NUMERIC product
      );
    END IF;

    IF (v_cur_cum_cash + v_cash_sum) > v_allowed_cash THEN
      IF v_is_unlinked_cash AND p_override_token_id IS NOT NULL THEN
        SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
          FROM ledger.approval_tokens
         WHERE tenant_id = p_tenant_id AND id = p_override_token_id
         FOR NO KEY UPDATE;
        IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_CASH_UNLINKED'
           OR (v_tok.target_id IS NOT NULL AND v_tok.target_id <> p_doc_id)
           OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
          RAISE EXCEPTION 'Invalid OVERRIDE_CASH_UNLINKED approval token' USING ERRCODE = '42501';
        END IF;
        UPDATE ledger.approval_tokens SET consumed_at = now()
         WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
        v_tok_consumed_cash := true;
      ELSE
        RAISE EXCEPTION 'CASH_LAW_LIMIT_EXCEEDED: cumulative cash % (existing % + new %) exceeds legal limit % for deal total % (%)',
          v_cur_cum_cash + v_cash_sum, v_cur_cum_cash, v_cash_sum, v_allowed_cash, v_deal_total, v_deal_party
          USING ERRCODE = '23514';
      END IF;
    END IF;

    UPDATE ledger.cash_law_deal_ledger
       SET cumulative_cash_agorot = v_cur_cum_cash + v_cash_sum,
           last_receipt_doc_id    = p_doc_id,
           updated_at             = now()
     WHERE tenant_id = p_tenant_id AND deal_key = v_deal_key;

    -- Record immutable tourist passport & authoritative entry evidence whenever cumulative TOURIST cash > 6,000 ILS dealer cap!
    IF v_deal_party = 'TOURIST' AND (v_cur_cum_cash + v_cash_sum) > 600000 THEN
      INSERT INTO ledger.cash_law_tourist_evidences (
        tenant_id, document_id, customer_id, passport_no_snapshot, entry_evidence_ref, cash_amount_agorot
      ) VALUES (
        p_tenant_id, p_doc_id, v_cust.id, v_cust.passport_no_for_tourist,
        btrim(v_doc.tourist_entry_evidence_ref),
        v_cash_sum
      );
    END IF;
  END IF;

  -- Customer Credit Limit & Hold at billing_customer_id group level
  IF v_doc.customer_id IS NOT NULL
     AND v_doc.doc_type IN ('100','200','305','310')
     AND v_series.series_purpose <> 'NON_SALE_DELIVERY' THEN
    IF v_billing_cust.credit_hold OR v_billing_cust.credit_limit_agorot IS NOT NULL THEN
      SELECT COALESCE(total_obligo_agorot, 0) INTO v_obligo_now
        FROM ledger.v_customer_obligo
       WHERE tenant_id = p_tenant_id AND credit_group_id = v_credit_group_id;

      IF v_billing_cust.credit_hold
         OR (v_billing_cust.credit_limit_agorot IS NOT NULL AND (v_obligo_now + v_doc.total_inc_vat_agorot) > v_billing_cust.credit_limit_agorot) THEN
        IF p_override_token_id IS NULL THEN
          RAISE EXCEPTION 'CREDIT_LIMIT_EXCEEDED: credit_group % obligo % + doc % exceeds limit % (hold=%)',
            v_credit_group_id, v_obligo_now, v_doc.total_inc_vat_agorot, v_billing_cust.credit_limit_agorot, v_billing_cust.credit_hold
            USING ERRCODE = '23514';
        END IF;

        SELECT action_type, consumed_at, expires_at INTO v_tok
          FROM ledger.approval_tokens
         WHERE tenant_id = p_tenant_id AND id = p_override_token_id
         FOR NO KEY UPDATE;
        IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_CREDIT_HOLD' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
          RAISE EXCEPTION 'Invalid OVERRIDE_CREDIT_HOLD approval token' USING ERRCODE = '42501';
        END IF;
        UPDATE ledger.approval_tokens SET consumed_at = now() WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
      END IF;
    END IF;
  END IF;

  -- Lookup SHAAM minimum threshold for doc_date
  SELECT *
    INTO v_min_amt
    FROM ledger.shaam_minimum_amounts
   WHERE shaam_env = v_shaam_env
     AND v_doc.doc_date >= effective_from
     AND (effective_to IS NULL OR v_doc.doc_date <= effective_to)
   LIMIT 1;

  -- Universal Supplier 700 SHAAM Allocation Gate (LOCAL & CUSTOMS_BROKER, FAIL CLOSED if threshold missing, STRICT '>' on NON-'R' local lines only!)
  IF v_doc.doc_type = '700' AND v_sup.supplier_kind IN ('LOCAL', 'CUSTOMS_BROKER') AND NOT v_doc.is_reverse_charge
     AND v_doc.vat_amount_agorot > 0 THEN
    -- REG-15: Exclude PCN874 'R' (Customs Import Entry) lines from SHAAM threshold & AP allocation verification!
    SELECT
      COALESCE(SUM(dl.line_total_ex_vat_agorot - dl.line_doc_discount_alloc_agorot), 0),
      COALESCE(SUM(dl.line_vat_agorot), 0)
      INTO v_non_r_net, v_non_r_vat
      FROM ledger.document_lines dl
      JOIN ledger.vat_rules vr ON vr.tenant_id = dl.tenant_id AND vr.id = dl.vat_rule_id
     WHERE dl.tenant_id = p_tenant_id
       AND dl.document_id = p_doc_id
       AND COALESCE(vr.pcn874_tx_type, '') <> 'R';

    IF v_non_r_vat > 0 THEN
      IF v_min_amt.min_net_reference_agorot IS NULL THEN
        IF v_doc.doc_date >= DATE '2024-05-05' THEN
          RAISE EXCEPTION 'SHAAM_THRESHOLD_UNAVAILABLE: No shaam_minimum_amounts row covers doc_date % for env % (fail closed)',
            v_doc.doc_date, v_shaam_env
            USING ERRCODE = '23514';
        END IF;
      ELSIF v_non_r_net > v_min_amt.min_net_reference_agorot THEN
        SELECT EXISTS (
          SELECT 1 FROM ledger.ap_inbox_invoices api
           WHERE api.tenant_id = p_tenant_id
             AND api.shaam_verify_status = 'VERIFIED_MATCH'
             AND api.shaam_confirmation_number_full = v_doc.supplier_allocation_number_full
             AND api.recipient_vat_id_extracted IN (v_tenant.vat_id, COALESCE(v_tenant.shaam_union_vat_id, v_tenant.vat_id))
             AND api.supplier_vat_id_extracted = v_sup.vat_id
             AND api.net_agorot_extracted = v_non_r_net
             AND api.vat_agorot_extracted = v_non_r_vat
        ) INTO v_ap_verified;

        IF NOT v_ap_verified THEN
          IF p_override_token_id IS NULL THEN
            RAISE EXCEPTION 'AP_SHAAM_VERIFICATION_REQUIRED: Supplier 700 above SHAAM threshold requires VERIFIED_MATCH allocation or OVERRIDE_AP_UNVERIFIED token'
              USING ERRCODE = '23514';
          END IF;

          SELECT action_type, consumed_at, expires_at INTO v_tok
            FROM ledger.approval_tokens
           WHERE tenant_id = p_tenant_id AND id = p_override_token_id
           FOR NO KEY UPDATE;
          IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_AP_UNVERIFIED' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
            RAISE EXCEPTION 'Invalid OVERRIDE_AP_UNVERIFIED approval token' USING ERRCODE = '42501';
          END IF;
          UPDATE ledger.approval_tokens SET consumed_at = now() WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
          v_force_zero_ded := true;
        END IF;
      END IF;
    END IF;
  END IF;

  -- Validate 420 Bank Deposit Checks (no double-depositing!)
  IF v_doc.doc_type = '420' THEN
    FOR v_chk IN
      SELECT c.*
        FROM ledger.document_payments dp
        JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
       ORDER BY c.id
    LOOP
      IF v_chk.status NOT IN ('IN_DRAWER', 'BOUNCED') THEN
        RAISE EXCEPTION 'CHECK_ALREADY_DEPOSITED: Check % has status % and cannot be deposited in 420',
          v_chk.check_no_norm, v_chk.status
          USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END IF;

  -- REG-09 FIXED SHAAM Eligibility:
  --   (1) 0850 (BH-126): vat_amount_agorot >= min_vat_amount_agorot of the row in force (the equality requests an
  --       allocation; C-14, DECISIONS.md section 4, adjudication verdict). Was: STRICT '>' on the net amount.
  --   (2) MUST include VAT component: vat_amount_agorot > 0 (0%-VAT / exempt dealer invoices are EXCLUDED!)
  --   (3) Intra-VAT-Union rules (29.06.2026):
  --       - Before 2026-07-01: intra-union exempt from mandatory allocation (unless force_shaam_allocation)
  --       - 2026-07-01 .. 2027-06-30: intra-union MANDATORY above threshold (monthly consolidated 310 allowed ONLY WITH itemized transaction appendix!)
  --       - 2027-07-01+: intra-union consolidated 310 bypass BLOCKED -> every individual invoice > threshold requires allocation!
  IF v_doc.doc_type IN ('305','310','320','332')
     AND v_cust.id IS NOT NULL
     AND v_cust.customer_kind = 'B2B_DEALER'
     AND NOT v_doc.is_reverse_charge THEN
    -- Fail closed if no shaam_minimum_amounts row covers doc_date on or after Israel Invoice reform launch (2024-05-05)!
    IF v_doc.vat_amount_agorot > 0 AND v_min_amt.min_vat_amount_agorot IS NULL AND v_doc.doc_date >= DATE '2024-05-05' THEN   -- 0850 (BH-126)
      RAISE EXCEPTION 'SHAAM_THRESHOLD_UNAVAILABLE: No shaam_minimum_amounts row covers doc_date % for env % (fail closed)',
        v_doc.doc_date, v_shaam_env
        USING ERRCODE = '23514';
    END IF;

    v_is_intra_union := (
      v_tenant.shaam_union_vat_id IS NOT NULL
      AND v_cust.vat_union_id IS NOT NULL
      AND v_tenant.shaam_union_vat_id = v_cust.vat_union_id
    );

    -- Enforce 2027-07-01 cutover: no consolidated monthly 310 shortcut for intra-union invoices from 1.7.2027!
    IF v_is_intra_union AND v_doc.doc_type = '310' AND v_doc.doc_date >= DATE '2027-07-01' THEN
      RAISE EXCEPTION 'VAT_UNION_CONSOLIDATED_ENDED_2027: From 2027-07-01 intra-VAT-union invoices require individual allocation per 305/320 (monthly consolidated 310 transition expired)'
        USING ERRCODE = '23514';
    END IF;

    -- During 2026-07-01..2027-06-30 transition, consolidated intra-union 310 REQUIRES schema-validated, reconciled itemized appendix!
    IF v_is_intra_union AND v_doc.doc_type = '310' AND v_doc.doc_date >= DATE '2026-07-01' THEN
      IF v_doc.intra_union_itemized_appendix_jsonb IS NULL
         OR jsonb_typeof(v_doc.intra_union_itemized_appendix_jsonb) <> 'array'
         OR jsonb_array_length(v_doc.intra_union_itemized_appendix_jsonb) = 0 THEN
        RAISE EXCEPTION 'VAT_UNION_310_APPENDIX_REQUIRED: Consolidated intra-VAT-union 310 during 2026-07-01..2027-06-30 requires non-empty intra_union_itemized_appendix_jsonb'
          USING ERRCODE = '23514';
      END IF;
      v_app_net_sum := 0;
      v_app_vat_sum := 0;
      FOR v_app_item IN SELECT value FROM jsonb_array_elements(v_doc.intra_union_itemized_appendix_jsonb) LOOP
        IF jsonb_typeof(v_app_item) <> 'object'
           OR COALESCE(v_app_item->>'doc_date', '') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
           OR COALESCE(btrim(v_app_item->>'doc_ref'), '') = ''
           OR jsonb_typeof(v_app_item->'net_agorot') <> 'number'
           OR jsonb_typeof(v_app_item->'vat_agorot') <> 'number' THEN
          RAISE EXCEPTION 'VAT_UNION_310_APPENDIX_INVALID_SCHEMA: Every appendix item must contain doc_date (YYYY-MM-DD), doc_ref, integer net_agorot, and integer vat_agorot'
            USING ERRCODE = '23514';
        END IF;
        v_app_net_sum := v_app_net_sum + (v_app_item->>'net_agorot')::bigint;
        v_app_vat_sum := v_app_vat_sum + (v_app_item->>'vat_agorot')::bigint;
      END LOOP;
      IF v_app_net_sum <> v_doc.amount_after_discount_agorot OR v_app_vat_sum <> v_doc.vat_amount_agorot THEN
        RAISE EXCEPTION 'VAT_UNION_310_APPENDIX_RECONCILIATION_MISMATCH: Appendix sums (net=%, vat=%) do not match 310 totals (net=%, vat=%)',
          v_app_net_sum, v_app_vat_sum, v_doc.amount_after_discount_agorot, v_doc.vat_amount_agorot
          USING ERRCODE = '23514';
      END IF;
    END IF;

    IF v_doc.vat_amount_agorot > 0 THEN
      IF v_doc.force_shaam_allocation THEN
        v_needs_shaam := true;
      -- 0850 (BH-126): the invoice VAT against the minimum VAT amount of the row in force, >= (C-14, DECISIONS.md 4)
      ELSIF v_min_amt.min_vat_amount_agorot IS NOT NULL
            AND v_doc.vat_amount_agorot >= v_min_amt.min_vat_amount_agorot THEN
        IF NOT v_is_intra_union OR v_doc.doc_date >= DATE '2026-07-01' THEN
          v_needs_shaam := true;
        END IF;
      END IF;
    END IF;
  END IF;

  -- 0850 (BH-109): an allocation request carries invoice_date (spec 04 request field 12): at most one month after the
  -- issue day (error 435). Checked before the series number is taken.
  IF v_needs_shaam
     AND v_doc.doc_date > ((now() AT TIME ZONE 'Asia/Jerusalem')::date + INTERVAL '1 month')::date THEN
    RAISE EXCEPTION 'SHAAM_INVOICE_DATE_TOO_FAR_AHEAD: doc_date % is more than one month after the issue day % (Israel); an allocation request allows at most %',
      v_doc.doc_date, (now() AT TIME ZONE 'Asia/Jerusalem')::date,
      ((now() AT TIME ZONE 'Asia/Jerusalem')::date + INTERVAL '1 month')::date
      USING ERRCODE = '23514';
  END IF;

  -- 0850 (BH-109): the series number is taken after the allocation decision (no lock is taken in between).
  -- Allocate gap-free document number from locked document_series (Rank 25!)
  UPDATE ledger.document_series
     SET last_number = last_number + 1
   WHERE tenant_id = p_tenant_id AND id = v_series.id
   RETURNING last_number INTO v_next_num;

  -- REG-01 Annex E(a): Allocate tenant-wide gap-free permanent_record_seq (separate from doc_no!)
  INSERT INTO ledger.tenant_permanent_record_counters (tenant_id, last_seq)
  VALUES (p_tenant_id, 0)
  ON CONFLICT (tenant_id) DO NOTHING;

  UPDATE ledger.tenant_permanent_record_counters
     SET last_seq = last_seq + 1
   WHERE tenant_id = p_tenant_id
   RETURNING last_seq INTO v_perm_seq;

  v_doc_no := v_series.prefix || lpad(v_next_num::text, v_series.padding_width, '0');

  IF v_doc.shipping_address_id IS NOT NULL THEN
    SELECT * INTO v_snap_addr FROM ledger.customer_addresses
     WHERE tenant_id = p_tenant_id AND id = v_doc.shipping_address_id;
  END IF;

  IF v_needs_shaam THEN
    UPDATE ledger.documents
       SET series_id            = v_series.id,
           status               = 'PENDING_SHAAM',
           doc_no               = v_doc_no,
           doc_no_numeric       = v_next_num,
           permanent_record_seq = v_perm_seq,
           original_issue_count = 0,
           original_issued_at   = NULL,
           issue_timestamp      = now(),
           pending_deadline_at  = now() + INTERVAL '72 hours',
           mandatory_print_legend_code = COALESCE(
             mandatory_print_legend_code,
             CASE WHEN v_doc.doc_type = '332' THEN 'PROFORMA_332' ELSE NULL END
           ),
           snapshot_name        = COALESCE(snapshot_name, v_cust.legal_name),
           snapshot_vat_id      = COALESCE(snapshot_vat_id, v_cust.vat_id),
           snapshot_account_key = COALESCE(snapshot_account_key, (SELECT account_no FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = v_cust.gl_account_id)),
           snapshot_dest_code   = COALESCE(snapshot_dest_code, v_snap_addr.dest_code),
           snapshot_gln_code    = COALESCE(snapshot_gln_code, v_snap_addr.gln_code),
           finalized_by         = p_actor_user_id,
           finalized_via_api_key_id = p_api_key_id,
           approval_token_id    = p_approval_token_id,
           credit_override_token_id = CASE WHEN p_override_token_id IS NOT NULL THEN p_override_token_id ELSE credit_override_token_id END
     WHERE tenant_id = p_tenant_id AND id = p_doc_id;

    SELECT EXISTS (
      SELECT 1
        FROM ledger.document_line_links dll
        JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
       WHERE dll.tenant_id = p_tenant_id
         AND dll.target_doc_id = p_doc_id
         AND dll.link_kind = 'PROFORMA_CONVERT'
         AND sd.doc_type = '332'
    ) INTO v_has_proforma_convert;

    SELECT left(COALESCE(NULLIF(btrim(full_name), ''), btrim(username)), 25) INTO v_actor_name
      FROM ledger.users
     WHERE tenant_id = p_tenant_id AND id = p_actor_user_id;

    -- Typed SHAAM v2 Request Payload (action=4 ONLY on 305/320 converting a 332 via PROFORMA_CONVERT; omit action on standard 305/310/320 & 332!)
    v_sw_num := CASE WHEN v_meta.registration_cert_no = '00000000' THEN v_tenant.vat_id ELSE v_meta.registration_cert_no END;
    v_shaam_inv_id := v_doc.doc_type || '-' || v_doc_no;
    v_req_payload := jsonb_strip_nulls(jsonb_build_object(
      'invoice_id', v_shaam_inv_id,
      'invoice_type', v_doc.doc_type::int,
      'action', CASE WHEN v_doc.doc_type IN ('305','320') AND v_has_proforma_convert THEN 4 ELSE NULL END,
      'vat_number', v_tenant.vat_id::bigint,
      'union_vat_number', CASE WHEN v_tenant.shaam_union_vat_id IS NOT NULL THEN v_tenant.shaam_union_vat_id::bigint ELSE NULL END,
      'customer_vat_number', v_cust.vat_id::bigint,
      'customer_union_vat_number', CASE WHEN v_cust.vat_union_id IS NOT NULL THEN v_cust.vat_union_id::bigint ELSE NULL END,
      'invoice_reference_number', v_doc_no,
      'invoice_date', to_char(v_doc.doc_date, 'YYYY-MM-DD'),
      'invoice_issuance_date', to_char((now() AT TIME ZONE 'Asia/Jerusalem')::date, 'YYYY-MM-DD'),
      'user_name', v_actor_name,
      'accounting_software_number', v_sw_num::bigint,
      'amount_before_discount', round(v_doc.amount_before_discount_agorot / 100.0, 2),
      'discount', round(v_doc.doc_discount_agorot / 100.0, 2),
      'payment_amount', round(v_doc.amount_after_discount_agorot / 100.0, 2),
      'vat_amount', round(v_doc.vat_amount_agorot / 100.0, 2),
      'payment_amount_including_vat', round(v_doc.total_inc_vat_agorot / 100.0, 2)
    ));

    v_alloc_id := ledger.gen_uuid_v7();
    INSERT INTO ledger.shaam_allocations (
      id, tenant_id, shaam_invoice_id, attempt_no, document_id,
      request_kind, transport_outcome, status, payload_sha256,
      actor_user_id, request_payload
    ) VALUES (
      v_alloc_id, p_tenant_id, v_shaam_inv_id, 1, p_doc_id,
      CASE WHEN v_doc.doc_type IN ('305','320') AND v_has_proforma_convert THEN 'FROM_PROFORMA_A4' ELSE 'APPROVAL' END,
      'NOT_SENT', 'QUEUED',
      digest(convert_to(v_req_payload::text, 'UTF8'), 'sha256'),
      p_actor_user_id, v_req_payload
    );

    PERFORM ledger.append_audit_event(
      p_tenant_id, 'DOC_PENDING_SHAAM', 'documents', p_doc_id, p_actor_user_id, NULL, p_api_key_id,
      jsonb_build_object('doc_type', v_doc.doc_type, 'doc_no', v_doc_no, 'permanent_record_seq', v_perm_seq, 'shaam_allocation_id', v_alloc_id, 'accounting_software_number', v_sw_num)
    );

    RETURN QUERY SELECT 'PENDING_SHAAM'::text, v_doc_no, NULL::bigint, v_alloc_id;
    RETURN;
  END IF;

  -- Direct FINALIZED path
  UPDATE ledger.documents
     SET series_id            = v_series.id,
         status               = 'FINALIZED',
         doc_no               = v_doc_no,
         doc_no_numeric       = v_next_num,
         permanent_record_seq = v_perm_seq,
         original_issue_count = 0,
         original_issued_at   = NULL,
         issue_timestamp      = now(),
         mandatory_print_legend_code = COALESCE(
           mandatory_print_legend_code,
           CASE
             WHEN v_doc.doc_type = '332' THEN 'PROFORMA_332'
             WHEN v_doc.is_reverse_charge THEN 'REVERSE_CHARGE'
             ELSE NULL
           END
         ),
         snapshot_name        = COALESCE(
           snapshot_name,
           v_cust.legal_name,
           v_sup.legal_name,
           CASE WHEN v_doc.doc_type = '420' THEN 'הפקדת בנק' ELSE 'פנימי' END
         ),
         snapshot_vat_id      = COALESCE(snapshot_vat_id, v_cust.vat_id, v_sup.vat_id),
         snapshot_account_key = COALESCE(
           snapshot_account_key,
           (SELECT account_no FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = COALESCE(v_cust.gl_account_id, v_sup.gl_account_id)),
           'INTERNAL'
         ),
         snapshot_dest_code   = COALESCE(snapshot_dest_code, v_snap_addr.dest_code),
         snapshot_gln_code    = COALESCE(snapshot_gln_code, v_snap_addr.gln_code),
         finalized_by         = p_actor_user_id,
         finalized_via_api_key_id = p_api_key_id,
         approval_token_id    = p_approval_token_id
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  IF v_doc.doc_type = '420' THEN
    FOR v_chk IN
      SELECT c.*
        FROM ledger.document_payments dp
        JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
       ORDER BY c.id
    LOOP
      SELECT COALESCE(MAX(event_seq), 0) + 1 INTO v_next_ev_seq
        FROM ledger.check_lifecycle_events
       WHERE tenant_id = p_tenant_id AND check_id = v_chk.id;

      INSERT INTO ledger.check_lifecycle_events (
        tenant_id, check_id, event_seq, event_kind, document_id, event_date, recorded_by
      ) VALUES (
        p_tenant_id, v_chk.id, v_next_ev_seq,
        CASE WHEN v_chk.status = 'BOUNCED' THEN 'REDEPOSITED' ELSE 'DEPOSITED' END,
        p_doc_id, v_doc.doc_date, p_actor_user_id
      );

      UPDATE ledger.checks SET status = 'DEPOSITED_CUSTODY'
       WHERE tenant_id = p_tenant_id AND id = v_chk.id;
    END LOOP;
  ELSIF v_doc.doc_type IN ('320', '400') THEN
    FOR v_chk IN
      SELECT c.*
        FROM ledger.document_payments dp
        JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
       ORDER BY c.id
    LOOP
      SELECT COALESCE(MAX(event_seq), 0) + 1 INTO v_next_ev_seq
        FROM ledger.check_lifecycle_events
       WHERE tenant_id = p_tenant_id AND check_id = v_chk.id;

      INSERT INTO ledger.check_lifecycle_events (
        tenant_id, check_id, event_seq, event_kind, document_id, event_date, recorded_by
      ) VALUES (
        p_tenant_id, v_chk.id, v_next_ev_seq, 'RECEIVED',
        p_doc_id, v_doc.doc_date, p_actor_user_id
      );
    END LOOP;
  END IF;

  v_je_no := ledger._post_document_to_gl(
    p_tenant_id, p_doc_id, p_actor_user_id, p_api_key_id,
    v_doc.supplier_allocation_number_full, v_force_zero_ded,
    CASE WHEN v_doc.doc_type = '410' AND NOT v_tok_consumed_cash THEN p_override_token_id ELSE NULL END
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'DOC_FINALIZED', 'documents', p_doc_id, p_actor_user_id, NULL, p_api_key_id,
    jsonb_build_object('doc_type', v_doc.doc_type, 'doc_no', v_doc_no, 'journal_entry_no', v_je_no)
  );

  RETURN QUERY SELECT 'FINALIZED'::text, v_doc_no, v_je_no, NULL::uuid;
END;
$function$;

-- self-check: the replaced function keeps its attributes; the new helpers have the kernel shape
DO $$
DECLARE
  v_bad TEXT;
BEGIN
  IF (SELECT pg_get_userbyid(proowner) <> 'il_erp_guard' OR NOT prosecdef OR provolatile <> 'v'
             OR proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, ledger']
             OR proacl::text IS DISTINCT FROM '{il_erp_guard=X/il_erp_guard}'
        FROM pg_proc WHERE oid = 'ledger._r2_finalize_document_core(uuid,uuid,uuid,uuid,uuid,uuid)'::regprocedure) THEN
    RAISE EXCEPTION '0850: ledger._r2_finalize_document_core lost its owner, security, volatility, search path or ACL';
  END IF;
  SELECT string_agg(p.oid::regprocedure::text, ', ') INTO v_bad
    FROM pg_proc p
   WHERE p.oid IN ('ledger._kernel_max_doc_rounding_agorot()'::regprocedure, 'ledger._kernel_max_doc_amount_agorot()'::regprocedure)
     AND (pg_get_userbyid(p.proowner) <> 'il_erp_guard' OR NOT p.prosecdef OR p.provolatile <> 'i'
          OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, ledger']
          OR has_function_privilege('public', p.oid, 'EXECUTE'));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION '0850: wrong owner, security, volatility, search path or PUBLIC execute on %', v_bad;
  END IF;
END
$$;
