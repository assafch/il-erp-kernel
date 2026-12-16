-- ============================================================================
-- 0650 — History round 2 (bughunt BH-31, BH-32, BH-39): two legacy markers and the M100 date cut.
--
-- BH-31. A legacy credit note writes the discount of a line with a plus sign: 1267 = 1264 x 1265 - 1266. The loader
--   stored every positive 1266 as a line addition (0590), so the kernel model of these lines was wrong. The loader now
--   classifies a positive 1266 by the line math. When the line total fits quantity x price - 1266 (and not + 1266), the
--   value is a discount: line_discount_agorot, with the marker
--     ledger.document_lines.legacy_discount_positive_1266 BOOLEAN NOT NULL DEFAULT false
--   (only with a discount > 0 and no addition). ledger.v_doc_export_d110 returns such a discount negated, so the exporter
--   writes D110[1266] positive, as the source wrote it. A kernel-issued line never has the marker (trigger
--   trg_dl_legacy_fields_import_only, replaced here), so it writes its discount negative.
-- BH-39. A blank source C100[1207] got the placeholder name, and the re-export wrote the placeholder. The kernel keeps
--   the placeholder (a finalized document needs a name) and the marker
--     ledger.documents.legacy_blank_name BOOLEAN NOT NULL DEFAULT false
--   written only by ledger.import_document (new trigger trg_03_documents_legacy_fields_import_only). The exporter reads
--   the marked documents with the new reader ledger.v_legacy_blank_name_docs(p_from, p_to) and writes 1207 blank.
-- BH-32. ledger.v_legacy_export_m100(p_from, p_to) returned the legacy M100 rows of the tax year for any range inside
--   that year, so a one-month export wrote the year's opening and the year's totals. It now returns them only when the
--   range starts on source_date_from and ends on or after source_date_to (inside that year). The new reader
--   ledger.v_legacy_m100_sources(p_from, p_to) lists the legacy source periods that overlap a range, so the exporter can
--   say that it wrote no legacy M100 record (export warnings, Appendix 4 completion report).
--
-- Replaced from pg_get_functiondef on a DB migrated to 0613 (only the marked lines change; owner, ACL, SECURITY,
-- volatility and search_path stay): ledger.tg_dl_legacy_fields_import_only, ledger.import_document,
-- ledger.v_doc_export_d110, ledger.v_legacy_export_m100. Signatures and output columns do not change.
-- New: ledger.tg_documents_legacy_fields_import_only (trigger function, owner il_erp_owner, not SECURITY DEFINER: it
-- tests current_user, as tg_dl_legacy_fields_import_only of 0590), ledger.v_legacy_m100_sources and
-- ledger.v_legacy_blank_name_docs (SECURITY DEFINER, owner il_erp_guard, pinned search_path, l6_guard, no PUBLIC).
-- Lock order: no new lock; the readers only read, the trigger takes no lock.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

ALTER TABLE ledger.document_lines ADD COLUMN legacy_discount_positive_1266 BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE ledger.document_lines ADD CONSTRAINT document_lines_legacy_discount_positive_1266_check CHECK (
  NOT legacy_discount_positive_1266 OR (line_discount_agorot > 0 AND line_addition_agorot = 0)
);
COMMENT ON COLUMN ledger.document_lines.legacy_discount_positive_1266 IS
  'Imported documents only: the legacy D110[1266] held this discount with a plus sign (1267 = 1264 x 1265 - 1266); re-exported positive.';

ALTER TABLE ledger.documents ADD COLUMN legacy_blank_name BOOLEAN NOT NULL DEFAULT false;
COMMENT ON COLUMN ledger.documents.legacy_blank_name IS
  'Imported documents only: the legacy C100[1207] was blank; snapshot_name holds a placeholder and the 1.31 re-export writes 1207 blank.';

CREATE FUNCTION ledger.tg_documents_legacy_fields_import_only()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF current_user <> 'il_erp_guard' AND (
       (TG_OP = 'INSERT' AND NEW.legacy_blank_name)
    OR (TG_OP = 'UPDATE' AND NEW.legacy_blank_name IS DISTINCT FROM OLD.legacy_blank_name)
  ) THEN
    RAISE EXCEPTION 'DOC_LEGACY_FIELDS_IMPORT_ONLY: legacy_blank_name is written only by ledger.import_document'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_documents_legacy_fields_import_only() OWNER TO il_erp_owner;
REVOKE ALL ON FUNCTION ledger.tg_documents_legacy_fields_import_only() FROM PUBLIC;

CREATE TRIGGER trg_03_documents_legacy_fields_import_only
  BEFORE INSERT OR UPDATE ON ledger.documents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_documents_legacy_fields_import_only();

CREATE OR REPLACE FUNCTION ledger.tg_dl_legacy_fields_import_only()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF current_user <> 'il_erp_guard' AND (
       (TG_OP = 'INSERT' AND (NEW.line_addition_agorot <> 0 OR NEW.legacy_base_doc_type IS NOT NULL OR NEW.legacy_base_doc_no IS NOT NULL
                              OR NEW.legacy_discount_positive_1266))
    OR (TG_OP = 'UPDATE' AND (NEW.line_addition_agorot IS DISTINCT FROM OLD.line_addition_agorot
                              OR NEW.legacy_base_doc_type IS DISTINCT FROM OLD.legacy_base_doc_type
                              OR NEW.legacy_base_doc_no IS DISTINCT FROM OLD.legacy_base_doc_no
                              OR NEW.legacy_discount_positive_1266 IS DISTINCT FROM OLD.legacy_discount_positive_1266))
  ) THEN
    RAISE EXCEPTION 'DL_LEGACY_FIELDS_IMPORT_ONLY: line_addition_agorot, legacy_base_doc_* and legacy_discount_positive_1266 are written only by ledger.import_document'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$function$;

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
    -- 0650 (BH-31): a legacy discount the source wrote positive comes out negative, so the exporter writes it positive
    (CASE WHEN dl.legacy_discount_positive_1266 THEN -dl.line_discount_agorot
          ELSE dl.line_discount_agorot - dl.line_addition_agorot END) AS line_discount_agorot,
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

CREATE OR REPLACE FUNCTION ledger.v_legacy_export_m100(p_from date, p_to date)
 RETURNS TABLE(record_seq integer, universal_barcode character varying, supplier_sku character varying, internal_sku character varying, item_name character varying, category_code character varying, category_desc character varying, uom_name character varying, opening_qty_scaled2 bigint, in_qty_scaled2 bigint, out_qty_scaled2 bigint, unit_cost_agorot bigint, bonded_unit_cost_agorot bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  IF p_from IS NULL OR p_to IS NULL OR extract(year FROM p_from) <> extract(year FROM p_to) THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT r.record_seq, r.universal_barcode, r.supplier_sku, r.internal_sku, r.item_name, r.category_code,
           r.category_desc, r.uom_name, r.opening_qty_scaled2, r.in_qty_scaled2, r.out_qty_scaled2,
           r.unit_cost_agorot, r.bonded_unit_cost_agorot
      FROM ledger.legacy_m100_records r
     WHERE r.tenant_id = ledger.current_tenant_id()
       AND r.tax_year = extract(year FROM p_from)::int
       -- 0650 (BH-32): only a range that starts on the source period and covers all of it (spec 01 §1, §4.9 1460-1462)
       AND r.source_date_from = p_from
       AND r.source_date_to <= p_to
     ORDER BY r.record_seq;
END;
$function$;

-- ---------------------------------------------------------------- BH-32: the legacy M100 source periods of a range
CREATE FUNCTION ledger.v_legacy_m100_sources(p_from date, p_to date)
 RETURNS TABLE(tax_year integer, source_date_from date, source_date_to date, records integer)
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  IF p_from IS NULL OR p_to IS NULL THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT r.tax_year, min(r.source_date_from), max(r.source_date_to), count(*)::int
      FROM ledger.legacy_m100_records r
     WHERE r.tenant_id = ledger.current_tenant_id()
       AND r.source_date_from <= p_to
       AND r.source_date_to >= p_from
     GROUP BY r.tax_year
     ORDER BY r.tax_year;
END;
$function$;
ALTER FUNCTION ledger.v_legacy_m100_sources(date, date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.v_legacy_m100_sources(date, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.v_legacy_m100_sources(date, date) TO
  il_erp_owner, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor,
  il_erp_shaam_worker;

-- ---------------------------------------------------------------- BH-39: imported documents with a blank source 1207
CREATE FUNCTION ledger.v_legacy_blank_name_docs(p_from date, p_to date)
 RETURNS TABLE(document_id uuid)
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  RETURN QUERY
    SELECT d.id
      FROM ledger.documents d
     WHERE d.tenant_id = ledger.current_tenant_id()
       AND d.legacy_blank_name
       AND d.doc_date BETWEEN p_from AND p_to
     ORDER BY d.id;
END;
$function$;
ALTER FUNCTION ledger.v_legacy_blank_name_docs(date, date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.v_legacy_blank_name_docs(date, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.v_legacy_blank_name_docs(date, date) TO
  il_erp_owner, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor,
  il_erp_shaam_worker;
