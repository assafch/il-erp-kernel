-- ============================================================================
-- 0590 — History: a legacy D110 line keeps its base document (1256/1257) and the sign of its line discount (1266).
--
-- A legacy 1.31 file names the base document of a line (D110[1256] type, D110[1257] number; spec 01 §4.5,
-- Clarification 6). The base document is often not in the file (an order, a delivery note), so the kernel cannot
-- link it (document_line_links). The loader dropped both fields, and the re-export wrote 000 / blank.
-- A legacy file can also write a positive D110[1266]: an addition to the line, not a discount. The kernel held only a
-- discount (line_discount_agorot >= 0), so the loader stored |1266| and the re-export wrote it negative. Then
-- 1267 = 1264 x 1265 + 1266 no longer held on those lines.
--
-- 1. ledger.document_lines.line_addition_agorot BIGINT NOT NULL DEFAULT 0, >= 0, never together with a discount
--    (the line equivalent of documents.header_addition_agorot, 0401).
--    ledger.document_lines.legacy_base_doc_type CHAR(3) NULL (3 digits, not 000) and legacy_base_doc_no VARCHAR(20) NULL.
-- 2. ledger.tg_dl_legacy_fields_import_only: only the kernel's guarded import (current_user il_erp_guard, i.e.
--    ledger.import_document) writes these three columns. A document line the kernel issues keeps 1266 <= 0.
-- 3. ledger.import_document takes e.line_addition_agorot, e.legacy_base_doc_type and e.legacy_base_doc_no per line.
-- 4. ledger.v_doc_export_d110: base_doc_type_131 / base_doc_no fall back to the legacy fields when the line has no
--    linked base document; line_discount_agorot comes out net (discount - addition), so the exporter writes
--    D110[1266] = -net: a discount stays negative, a legacy addition is written positive as its source had it.
--    Output columns and signature do not change.
-- Both functions start from pg_get_functiondef on a freshly migrated DB (0551 state); owners, grants, SECURITY and
-- search_path stay.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

ALTER TABLE ledger.document_lines ADD COLUMN line_addition_agorot BIGINT NOT NULL DEFAULT 0;
ALTER TABLE ledger.document_lines ADD COLUMN legacy_base_doc_type CHAR(3);
ALTER TABLE ledger.document_lines ADD COLUMN legacy_base_doc_no VARCHAR(20);
ALTER TABLE ledger.document_lines ADD CONSTRAINT document_lines_line_addition_check CHECK (
  line_addition_agorot >= 0 AND (line_addition_agorot = 0 OR line_discount_agorot = 0)
);
ALTER TABLE ledger.document_lines ADD CONSTRAINT document_lines_legacy_base_doc_type_check CHECK (
  legacy_base_doc_type IS NULL OR (legacy_base_doc_type ~ '^[0-9]{3}$' AND legacy_base_doc_type <> '000')
);
COMMENT ON COLUMN ledger.document_lines.line_addition_agorot IS
  'Line addition (legacy D110[1266] > 0), imported documents only; re-exported as a positive 1266.';
COMMENT ON COLUMN ledger.document_lines.legacy_base_doc_type IS
  'Legacy D110[1256] (base document type) when the base document is not in the kernel; imported documents only.';
COMMENT ON COLUMN ledger.document_lines.legacy_base_doc_no IS
  'Legacy D110[1257] (base document number) when the base document is not in the kernel; imported documents only.';

CREATE OR REPLACE FUNCTION ledger.tg_dl_legacy_fields_import_only()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF current_user <> 'il_erp_guard' AND (
       (TG_OP = 'INSERT' AND (NEW.line_addition_agorot <> 0 OR NEW.legacy_base_doc_type IS NOT NULL OR NEW.legacy_base_doc_no IS NOT NULL))
    OR (TG_OP = 'UPDATE' AND (NEW.line_addition_agorot IS DISTINCT FROM OLD.line_addition_agorot
                              OR NEW.legacy_base_doc_type IS DISTINCT FROM OLD.legacy_base_doc_type
                              OR NEW.legacy_base_doc_no IS DISTINCT FROM OLD.legacy_base_doc_no))
  ) THEN
    RAISE EXCEPTION 'DL_LEGACY_FIELDS_IMPORT_ONLY: line_addition_agorot and legacy_base_doc_* are written only by ledger.import_document'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_dl_legacy_fields_import_only() OWNER TO il_erp_owner;
REVOKE ALL ON FUNCTION ledger.tg_dl_legacy_fields_import_only() FROM PUBLIC;

CREATE TRIGGER trg_dl_legacy_fields_import_only
  BEFORE INSERT OR UPDATE ON ledger.document_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_dl_legacy_fields_import_only();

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
      vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
      line_addition_agorot, legacy_base_doc_type, legacy_base_doc_no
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
      NULLIF(left(e->>'legacy_base_doc_no', 20), '')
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

CREATE OR REPLACE FUNCTION ledger.v_doc_export_d110(p_from date, p_to date)
 RETURNS TABLE(tenant_id uuid, document_id uuid, header_line_link_id integer, doc_type_131 character, doc_no character varying, line_no integer, base_doc_type_131 character, base_doc_no character varying, base_doc_branch_code character varying, transaction_type character, internal_sku character varying, description character varying, manufacturer_name character varying, serial_number character varying, trans_uom_desc character varying, quantity_scaled4 bigint, unit_price_ex_vat_micros bigint, line_discount_agorot bigint, line_total_ex_vat_agorot bigint, vat_rate_bps_snapshot integer, branch_code character varying, doc_date date)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('docs.read');   -- L6 phase 2 (S1): READ
  WITH hdr AS (
    SELECT * FROM ledger.v_doc_export_c100(p_from, p_to)
  )
  SELECT
    dl.tenant_id,
    dl.document_id,
    h.header_line_link_id,
    h.doc_type_131,
    h.doc_no,
    dl.line_no,
    -- 0590: a linked base document wins; else the legacy D110[1256]/[1257] of an imported line
    COALESCE((CASE WHEN sd.doc_type = '332' THEN '300' WHEN sd.doc_type = '331' THEN '330' ELSE sd.doc_type END)::CHAR(3),
             dl.legacy_base_doc_type) AS base_doc_type_131,
    COALESCE(sd.doc_no, dl.legacy_base_doc_no) AS base_doc_no,
    sb.branch_code AS base_doc_branch_code,
    dl.transaction_type,
    dl.sku_snapshot AS internal_sku,
    dl.description,
    dl.manufacturer_name,
    dl.serial_number,
    dl.trans_uom_desc,
    dl.quantity_scaled4,
    dl.unit_price_ex_vat_micros,
    -- 0590: net (discount - addition); the exporter writes D110[1266] = -net
    (dl.line_discount_agorot - dl.line_addition_agorot) AS line_discount_agorot,
    dl.line_total_ex_vat_agorot,
    dl.vat_rate_bps_snapshot,
    h.branch_code,
    h.doc_date
  FROM hdr h
  JOIN ledger.document_lines dl
    ON dl.tenant_id = h.tenant_id AND dl.document_id = h.document_id
  LEFT JOIN ledger.document_line_links dll
    ON dll.tenant_id = dl.tenant_id AND dll.target_line_id = dl.id AND dll.is_primary_base_doc = true
  LEFT JOIN ledger.documents sd
    ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
  LEFT JOIN ledger.branches sb
    ON sb.tenant_id = sd.tenant_id AND sb.id = sd.branch_id
  ORDER BY h.header_line_link_id, dl.line_no;
$function$;
