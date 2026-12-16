-- ============================================================================
-- 1050 — Widen document_payments.bank_code and bank_branch from INTEGER to BIGINT.
--
-- Israeli Tax Authority Open Format 1.31 defines D120[1307] (bank_code) and
-- D120[1308] (bank_branch) as 10-digit integers (N10, up to 9,999,999,999),
-- which exceeds 32-bit PostgreSQL INTEGER (max 2,147,483,647). Real Priority
-- archives contain 10-digit values in D120[1308] (e.g. swapped account/branch
-- in 2020: 5082330060).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

DROP VIEW IF EXISTS ledger.v_receipts;

ALTER TABLE ledger.document_payments
  ALTER COLUMN bank_code TYPE BIGINT,
  ALTER COLUMN bank_branch TYPE BIGINT;

CREATE VIEW ledger.v_receipts
WITH (security_invoker = true)
AS
SELECT
  d.tenant_id,
  d.id AS receipt_document_id,
  d.doc_type,
  d.doc_no,
  d.status,
  d.doc_date,
  d.customer_id,
  d.snapshot_name AS payer_name,
  d.total_inc_vat_agorot AS receipt_total_agorot,
  d.original_issue_count,
  d.original_issued_at,
  d.recipient_signer_name,
  d.recipient_signed_at,
  dp.payment_line_no,
  dp.payment_method,
  dp.amount_agorot,
  dp.bank_code,
  dp.bank_branch,
  dp.bank_account_norm,
  dp.check_no_norm,
  dp.due_date,
  dp.card_last4,
  dp.installments_count
FROM ledger.documents d
JOIN ledger.document_payments dp
  ON dp.tenant_id = d.tenant_id AND dp.document_id = d.id
WHERE d.doc_type IN ('320', '400', '405');

ALTER VIEW ledger.v_receipts OWNER TO il_erp_owner;
REVOKE ALL ON ledger.v_receipts FROM PUBLIC;
GRANT SELECT ON ledger.v_receipts TO
  il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
  il_erp_tier3_post, il_erp_cpa_auditor, il_erp_guard;

DROP FUNCTION IF EXISTS ledger.v_doc_export_d120(date, date);

CREATE FUNCTION ledger.v_doc_export_d120(p_from date, p_to date)
 RETURNS TABLE(
   tenant_id uuid,
   document_id uuid,
   header_line_link_id integer,
   doc_type_131 character,
   doc_no character varying,
   payment_line_no integer,
   payment_method character,
   bank_code bigint,
   bank_branch bigint,
   bank_account_norm character varying,
   check_no_norm character varying,
   due_date date,
   amount_agorot bigint,
   acquirer_code character,
   card_brand_name character varying,
   credit_tx_type character,
   branch_code character varying,
   doc_date date
 )
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('docs.read');   -- L6 phase 2 (S1): READ
  WITH hdr AS (
    SELECT * FROM ledger.v_doc_export_c100(p_from, p_to)
  )
  SELECT
    dp.tenant_id,
    dp.document_id,
    h.header_line_link_id,
    h.doc_type_131,
    h.doc_no,
    dp.payment_line_no,
    dp.payment_method,
    dp.bank_code,
    dp.bank_branch,
    dp.bank_account_norm,
    dp.check_no_norm,
    dp.due_date,
    dp.amount_agorot,
    dp.acquirer_code,
    dp.card_brand_name,
    dp.credit_tx_type,
    h.branch_code,
    h.doc_date
  FROM hdr h
  JOIN ledger.document_payments dp
    ON dp.tenant_id = h.tenant_id AND dp.document_id = h.document_id
  ORDER BY h.header_line_link_id, dp.payment_line_no;
$function$;

ALTER FUNCTION ledger.v_doc_export_d120(date, date) OWNER TO il_erp_owner;
REVOKE ALL ON FUNCTION ledger.v_doc_export_d120(date, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.v_doc_export_d120(date, date) TO
  il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
  il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

CREATE OR REPLACE FUNCTION ledger.import_document(p_tenant_id uuid, p_import_batch_id uuid, p_doc jsonb, p_lines jsonb, p_payments jsonb, p_actor_user_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant   UUID := ledger.current_tenant_id();
  v_sealed       TIMESTAMPTZ;
  v_doc_id       UUID := ledger.gen_uuid_v7();
  v_status       TEXT;
  v_is_canc      BOOLEAN;
  v_doc_type     CHAR(3);
  v_doc_no       VARCHAR(20);
  v_doc_num      BIGINT;
  v_series_id    UUID;
  v_issue_ts     TIMESTAMPTZ;
BEGIN
  PERFORM ledger.l6_guard_irreversible('IMPORT_DOCUMENT', 'ledger.migration_import');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: import_document forbidden after %', v_sealed
      USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.import_batches WHERE tenant_id = p_tenant_id AND id = p_import_batch_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'import_batch % not found', p_import_batch_id USING ERRCODE = 'P0002'; END IF;

  v_doc_type  := (p_doc->>'doc_type')::char(3);
  v_doc_no    := left(p_doc->>'doc_no', 20);
  v_is_canc   := COALESCE((p_doc->>'is_cancelled_1228')::boolean, false);
  v_status    := CASE WHEN v_is_canc THEN 'CANCELLED_BEFORE_ISSUE' ELSE 'FINALIZED' END;
  v_series_id := NULLIF(p_doc->>'series_id', '')::uuid;
  v_doc_num   := NULLIF(regexp_replace(v_doc_no, '\D', '', 'g'), '')::bigint;
  v_issue_ts  := COALESCE(NULLIF(p_doc->>'issue_timestamp', '')::timestamptz, ((p_doc->>'doc_date')::date)::timestamptz);

  INSERT INTO ledger.documents (
    id, tenant_id, doc_type, series_id, branch_id, status, doc_no, doc_no_numeric,
    supplier_doc_no, customer_id, supplier_id,
    snapshot_name, snapshot_vat_id, snapshot_account_key,
    snapshot_street, snapshot_house_no, snapshot_city, snapshot_zip,
    snapshot_country, snapshot_country_code, snapshot_phone,
    doc_date, posting_date, value_date, issue_timestamp, dispatch_timestamp,
    currency_code, fx_rate_micros, fx_total_minor,
    amount_before_discount_agorot, doc_discount_agorot, header_addition_agorot, rounding_adjustment_agorot,
    amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot,
    is_cancelled_1228, legacy_recon_field, import_batch_id, legacy_doc_no,
    created_by, finalized_by, legacy_blank_name
  ) VALUES (
    v_doc_id, p_tenant_id, v_doc_type, v_series_id, NULLIF(p_doc->>'branch_id', '')::uuid,
    v_status, v_doc_no, v_doc_num,
    NULLIF(left(p_doc->>'supplier_doc_no', 20), ''),
    NULLIF(p_doc->>'customer_id', '')::uuid,
    NULLIF(p_doc->>'supplier_id', '')::uuid,
    left(COALESCE(NULLIF(p_doc->>'snapshot_name', ''), 'היסטורי'), 50),
    NULLIF(left(p_doc->>'snapshot_vat_id', 9), ''),
    left(COALESCE(NULLIF(p_doc->>'snapshot_account_key', ''), 'LEGACY'), 15),
    NULLIF(left(p_doc->>'snapshot_street', 50), ''),
    NULLIF(left(p_doc->>'snapshot_house_no', 10), ''),
    NULLIF(left(p_doc->>'snapshot_city', 30), ''),
    NULLIF(left(p_doc->>'snapshot_zip', 8), ''),
    NULLIF(left(p_doc->>'snapshot_country', 30), ''),
    NULLIF(left(p_doc->>'snapshot_country_code', 2), ''),
    NULLIF(left(p_doc->>'snapshot_phone', 15), ''),
    (p_doc->>'doc_date')::date,
    COALESCE(NULLIF(p_doc->>'posting_date', '')::date, (p_doc->>'doc_date')::date),
    COALESCE(NULLIF(p_doc->>'value_date', '')::date, (p_doc->>'doc_date')::date),
    v_issue_ts,
    CASE WHEN v_doc_type IN ('200','205') THEN v_issue_ts ELSE NULL END,
    COALESCE(NULLIF(p_doc->>'currency_code', ''), 'ILS'),
    CASE WHEN COALESCE(NULLIF(p_doc->>'currency_code', ''), 'ILS') <> 'ILS' THEN COALESCE(NULLIF(p_doc->>'fx_rate_micros', '')::bigint, 1000000) ELSE NULL END,
    CASE WHEN COALESCE(NULLIF(p_doc->>'currency_code', ''), 'ILS') <> 'ILS' THEN COALESCE(NULLIF(p_doc->>'fx_total_minor', '')::bigint, 0) ELSE NULL END,
    (p_doc->>'amount_before_discount_agorot')::bigint,
    (p_doc->>'doc_discount_agorot')::bigint,
    COALESCE(NULLIF(p_doc->>'header_addition_agorot', '')::bigint, 0),
    COALESCE((p_doc->>'rounding_adjustment_agorot')::bigint, 0),
    (p_doc->>'amount_after_discount_agorot')::bigint,
    (p_doc->>'vat_amount_agorot')::bigint,
    (p_doc->>'total_inc_vat_agorot')::bigint,
    COALESCE((p_doc->>'withholding_tax_agorot')::bigint, 0),
    v_is_canc,
    NULLIF(left(p_doc->>'legacy_recon_field', 10), ''),
    p_import_batch_id,
    left(COALESCE(p_doc->>'legacy_doc_no', v_doc_no), 20),
    COALESCE(NULLIF(p_doc->>'finalized_by', '')::uuid, p_actor_user_id),
    COALESCE(NULLIF(p_doc->>'finalized_by', '')::uuid, p_actor_user_id),
    -- 0650 (BH-39): the source C100[1207] was blank; snapshot_name holds the placeholder, the re-export writes 1207 blank
    COALESCE(NULLIF(p_doc->>'legacy_blank_name', '')::boolean, false)
  );

  IF v_series_id IS NOT NULL AND v_doc_num IS NOT NULL THEN
    UPDATE ledger.document_series
       SET last_number = GREATEST(last_number, v_doc_num)
     WHERE tenant_id = p_tenant_id AND id = v_series_id;
  END IF;

  IF p_lines IS NOT NULL AND jsonb_typeof(p_lines) = 'array' AND jsonb_array_length(p_lines) > 0 THEN
    INSERT INTO ledger.document_lines (
      tenant_id, document_id, line_no, transaction_type, sku_snapshot,
      description, manufacturer_name, serial_number, trans_uom_desc,
      quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
      vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
      line_addition_agorot, legacy_base_doc_type, legacy_base_doc_no, legacy_discount_positive_1266
    )
    SELECT
      p_tenant_id, v_doc_id,
      (e->>'line_no')::int,
      COALESCE(NULLIF(e->>'transaction_type', ''), '2'),
      NULLIF(left(e->>'sku_snapshot', 20), ''),
      left(COALESCE(NULLIF(e->>'description', ''), 'פריט'), 30),
      NULLIF(left(e->>'manufacturer_name', 50), ''),
      NULLIF(left(e->>'serial_number', 30), ''),
      left(COALESCE(NULLIF(e->>'trans_uom_desc', ''), 'יחידה'), 20),
      (e->>'quantity_scaled4')::bigint,
      (e->>'unit_price_ex_vat_micros')::bigint,
      GREATEST(0, COALESCE((e->>'line_discount_agorot')::bigint, 0)),
      (e->>'line_total_ex_vat_agorot')::bigint,
      (e->>'vat_rule_id')::uuid,
      LEAST(9999, GREATEST(0, COALESCE((e->>'vat_rate_bps_snapshot')::int, 0))),
      COALESCE((e->>'line_vat_agorot')::bigint, 0),
      -- 0590: a legacy line addition (D110[1266] > 0) and the legacy base document (D110[1256]/[1257])
      GREATEST(0, COALESCE(NULLIF(e->>'line_addition_agorot', '')::bigint, 0)),
      CASE WHEN (e->>'legacy_base_doc_type') ~ '^[0-9]{3}$' AND (e->>'legacy_base_doc_type') <> '000'
           THEN (e->>'legacy_base_doc_type')::char(3) ELSE NULL END,
      NULLIF(left(e->>'legacy_base_doc_no', 20), ''),
      -- 0650 (BH-31): the source wrote this discount as a positive D110[1266] (1267 = 1264 x 1265 - 1266)
      COALESCE(NULLIF(e->>'legacy_discount_positive_1266', '')::boolean, false)
    FROM jsonb_array_elements(p_lines) e;
  END IF;

  IF p_payments IS NOT NULL AND jsonb_typeof(p_payments) = 'array' AND jsonb_array_length(p_payments) > 0 THEN
    INSERT INTO ledger.document_payments (
      tenant_id, document_id, payment_line_no, payment_method,
      bank_code, bank_branch, bank_account_norm, check_no_norm,
      due_date, amount_agorot, acquirer_code, card_brand_name, credit_tx_type
    )
    SELECT
      p_tenant_id, v_doc_id,
      (e->>'payment_line_no')::int,
      e->>'payment_method',
      NULLIF(e->>'bank_code', '')::bigint,
      NULLIF(e->>'bank_branch', '')::bigint,
      NULLIF(e->>'bank_account_norm', ''),
      NULLIF(e->>'check_no_norm', ''),
      NULLIF(e->>'due_date', '')::date,
      (e->>'amount_agorot')::bigint,
      CASE WHEN (e->>'acquirer_code') IN ('1','2','3','4','6') THEN e->>'acquirer_code' ELSE NULL END,
      NULLIF(left(e->>'card_brand_name', 20), ''),
      CASE WHEN (e->>'credit_tx_type') IN ('1','2','3','4','5') THEN e->>'credit_tx_type' ELSE NULL END
    FROM jsonb_array_elements(p_payments) e;
  END IF;

  RETURN v_doc_id;
END;
$function$;
