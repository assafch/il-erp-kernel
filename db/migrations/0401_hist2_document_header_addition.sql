-- ============================================================================
-- 0401 — History phase 2: a document header addition (legacy C100[1220] > 0).
--
-- A legacy system can write a positive C100[1220]: an addition to the document (a surcharge), not a discount.
-- The kernel held only a discount (doc_discount_agorot >= 0), so a loader had to fold the addition into another
-- field and the 1.31 re-export could not give back C100[1219]/[1220] as the source had them.
--
-- 1. ledger.documents.header_addition_agorot BIGINT NOT NULL DEFAULT 0, >= 0. Only an imported document
--    (import_batch_id set) can hold one, and never together with a discount: a document the kernel issues itself
--    keeps 1.31 Clarification #5 (field 1220 <= 0).
-- 2. The amount rule documents_check becomes before - discount + addition = after (was before - discount = after).
--    amount_before_discount_agorot stays C100[1219] = sum(D110) + rounding_adjustment_agorot.
-- 3. ledger.import_document takes p_doc.header_addition_agorot.
-- 4. ledger.v_doc_export_c100: doc_discount_agorot comes out signed (discount - addition), so the exporter writes
--    C100[1220] = addition for such a document. Output columns and signature do not change.
-- Both functions start from pg_get_functiondef on a freshly migrated DB (0400 state); owners and grants stay.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

ALTER TABLE ledger.documents ADD COLUMN header_addition_agorot BIGINT NOT NULL DEFAULT 0;
ALTER TABLE ledger.documents ADD CONSTRAINT documents_header_addition_check CHECK (
  header_addition_agorot >= 0
  AND (header_addition_agorot = 0 OR (import_batch_id IS NOT NULL AND doc_discount_agorot = 0))
);
ALTER TABLE ledger.documents DROP CONSTRAINT documents_check;
ALTER TABLE ledger.documents ADD CONSTRAINT documents_check CHECK (
  amount_before_discount_agorot - doc_discount_agorot + header_addition_agorot = amount_after_discount_agorot
);
COMMENT ON COLUMN ledger.documents.header_addition_agorot IS
  'Header addition (legacy C100[1220] > 0), imported documents only; before - discount + addition = after.';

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
    created_by, finalized_by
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
    COALESCE(NULLIF(p_doc->>'finalized_by', '')::uuid, p_actor_user_id)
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
      vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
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
      COALESCE((e->>'line_vat_agorot')::bigint, 0)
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
      NULLIF(e->>'bank_code', '')::int,
      NULLIF(e->>'bank_branch', '')::int,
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

CREATE OR REPLACE FUNCTION ledger.v_doc_export_c100(p_from date, p_to date)
 RETURNS TABLE(tenant_id uuid, document_id uuid, header_line_link_id integer, doc_type_131 character, doc_no character varying, issue_date_il date, issue_time_il character, counterparty_name character varying, street character varying, house_no character varying, city character varying, zip character varying, country character varying, country_code character, phone character varying, counterparty_vat_id character, value_date date, fx_total_minor bigint, fx_currency_code character, fx_minor_units smallint, amount_before_discount_agorot bigint, doc_discount_agorot bigint, amount_after_discount_agorot bigint, vat_amount_agorot bigint, total_inc_vat_agorot bigint, withholding_tax_agorot bigint, counterparty_account_key character varying, reconciliation_field character varying, is_cancelled_1228 boolean, doc_date date, branch_code character varying, operator_username character varying)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('docs.read');   -- L6 phase 2 (S1): READ
  SELECT
    d.tenant_id,
    d.id AS document_id,
    ROW_NUMBER() OVER (ORDER BY d.doc_date, d.doc_type, d.doc_no, d.id)::INTEGER AS header_line_link_id,
    (CASE WHEN d.doc_type = '332' THEN '300' WHEN d.doc_type = '331' THEN '330' ELSE d.doc_type END)::CHAR(3) AS doc_type_131,
    d.doc_no,
    (d.issue_timestamp AT TIME ZONE 'Asia/Jerusalem')::date AS issue_date_il,
    to_char(d.issue_timestamp AT TIME ZONE 'Asia/Jerusalem', 'HH24MI')::CHAR(4) AS issue_time_il,
    d.snapshot_name AS counterparty_name,
    d.snapshot_street AS street,
    d.snapshot_house_no AS house_no,
    d.snapshot_city AS city,
    d.snapshot_zip AS zip,
    d.snapshot_country AS country,
    d.snapshot_country_code AS country_code,
    d.snapshot_phone AS phone,
    d.snapshot_vat_id AS counterparty_vat_id,
    d.value_date,
    CASE WHEN d.currency_code <> 'ILS' THEN d.fx_total_minor ELSE NULL END AS fx_total_minor,
    CASE WHEN d.currency_code <> 'ILS' THEN d.currency_code  ELSE NULL END AS fx_currency_code,
    cur.minor_units AS fx_minor_units,
    d.amount_before_discount_agorot,
    (d.doc_discount_agorot - d.header_addition_agorot) AS doc_discount_agorot,   -- 0401: signed; a header addition comes out negative
    d.amount_after_discount_agorot,
    d.vat_amount_agorot,
    d.total_inc_vat_agorot,
    d.withholding_tax_agorot,
    d.snapshot_account_key AS counterparty_account_key,
    d.legacy_recon_field AS reconciliation_field,
    d.is_cancelled_1228,
    d.doc_date,
    b.branch_code,
    u.username AS operator_username
  FROM ledger.documents d
  LEFT JOIN ledger.currencies cur ON cur.code = d.currency_code
  LEFT JOIN ledger.branches b     ON b.tenant_id = d.tenant_id AND b.id = d.branch_id
  JOIN ledger.users u             ON u.tenant_id = d.tenant_id AND u.id = COALESCE(d.finalized_by, d.created_by)
  WHERE d.status IN ('FINALIZED', 'CANCELLED_BEFORE_ISSUE', 'VOIDED_ORDER')
    AND d.doc_date BETWEEN p_from AND p_to
  ORDER BY d.doc_date, d.doc_type, d.doc_no, d.id;
$function$;
