-- 0334  Layer 6 phase 2, lane S4: permission guards on Ring 4 v14 reg17 (chemicals, poison ledger, SDS, hazardous waste) + reg18 (quality, FEFO, recall).
--
-- Each body below is pg_get_functiondef() from a fresh full migrate of main (through 0299), with ONE change: the
-- first statement is ledger.l6_guard(...) (READ / WRITE) or ledger.l6_guard_irreversible(...) (posting, approval,
-- payment, reconciliation, reversal, statutory filing). CREATE OR REPLACE keeps owner, ACL, SECURITY DEFINER,
-- volatility and search_path. Codes: 0330. Classification table: tests/layer6-s4/SWEEP.md.
--
--   r4_check_chemical_label_render       READ         chemicals.read
--   r4_check_chemical_release            READ         chemicals.read
--   check_poison_permit_headroom         READ         chemicals.read (direct calls only)
--   v_annual_hazardous_waste_report      READ         chemicals.read
--   r4_post_poison_ledger_for_document   WRITE        chemicals.manage (direct calls only)
--   r4_register_sds_version              WRITE        chemicals.manage
--   r4_verify_sds_hebrew_label           WRITE        chemicals.manage
--   r4_hazwaste_filing_action            IRREVERSIBLE chemicals.hazwaste_file / HAZWASTE_SUBMIT
--   allocate_fefo_lots                   READ         inventory.read
--   r4_check_cosmetic_compliance         READ         quality.read
--   r4_record_incoming_qc                WRITE        quality.manage
--   r4_record_recall_return              WRITE        quality.manage
--   r4_update_recall_notification        WRITE        quality.manage
--   execute_recall_drill                 WRITE        quality.recall_execute
--   close_recall_event                   IRREVERSIBLE quality.recall_close / CLOSE_RECALL_EVENT

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.r4_check_chemical_label_render(p_tenant_id uuid, p_item_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$ BEGIN PERFORM ledger.l6_guard('chemicals.read'); /* L6 phase 2 (S4) */ PERFORM ledger.require_tenant(p_tenant_id); PERFORM ledger._r4r_chem_gate(p_tenant_id, p_item_id, true); END; $function$;

CREATE OR REPLACE FUNCTION ledger.r4_check_chemical_release(p_tenant_id uuid, p_item_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$ BEGIN PERFORM ledger.l6_guard('chemicals.read'); /* L6 phase 2 (S4) */ PERFORM ledger.require_tenant(p_tenant_id); PERFORM ledger._r4r_chem_gate(p_tenant_id, p_item_id, false); END; $function$;

CREATE OR REPLACE FUNCTION ledger.check_poison_permit_headroom(p_tenant_id uuid, p_item_id uuid, p_delta_kg numeric)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c RECORD; v_permit RECORD; v_max NUMERIC; v_alert SMALLINT := 80; v_on_hand NUMERIC; v_open_po NUMERIC; v_transit NUMERIC;
  v_total NUMERIC; v_pct NUMERIC; v_sku TEXT;
BEGIN
  IF pg_trigger_depth() = 0 THEN PERFORM ledger.l6_guard('chemicals.read'); END IF;  -- L6 phase 2 (S4): a direct call is guarded; the document-finalize trigger path is covered by the DML that fires it
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT * INTO c FROM ledger.item_chemical_compliance WHERE tenant_id = p_tenant_id AND item_id = p_item_id;
  IF NOT FOUND OR NOT c.poison_permit_required THEN
    RETURN jsonb_build_object('item_id', p_item_id, 'poison_permit_required', false);
  END IF;
  SELECT internal_sku INTO v_sku FROM ledger.items WHERE tenant_id = p_tenant_id AND id = p_item_id;
  SELECT * INTO v_permit FROM ledger.tenant_poison_permits
   WHERE tenant_id = p_tenant_id AND status = 'ACTIVE' AND CURRENT_DATE BETWEEN valid_from AND valid_until
   ORDER BY valid_until DESC LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'POISON_TENANT_PERMIT_MISSING: no ACTIVE poison permit covers today for %', v_sku USING ERRCODE = '23514';
  END IF;
  SELECT l.max_warehouse_qty_kg, l.alert_threshold_pct INTO v_max, v_alert FROM ledger.tenant_poison_permit_limits l
   WHERE l.tenant_id = p_tenant_id AND l.permit_id = v_permit.id
     AND (l.item_id = p_item_id OR (l.item_id IS NULL AND l.un_number IS NOT NULL AND l.un_number = c.un_number))
   ORDER BY l.max_warehouse_qty_kg LIMIT 1;
  IF c.max_warehouse_qty_kg IS NOT NULL AND (v_max IS NULL OR c.max_warehouse_qty_kg < v_max) THEN
    v_max := c.max_warehouse_qty_kg; v_alert := COALESCE(v_alert, 80);
  END IF;
  IF v_max IS NULL THEN
    RAISE EXCEPTION 'POISON_PERMIT_LIMIT_MISSING: permit % has no quantity limit for % (UN %)', v_permit.permit_no, v_sku, c.un_number
      USING ERRCODE = '23514';
  END IF;
  SELECT COALESCE(sum(on_hand_qty_scaled4), 0) INTO v_on_hand FROM ledger.inventory_stock_balances
   WHERE tenant_id = p_tenant_id AND item_id = p_item_id;
  -- open purchase orders: finalized 500 lines not yet fulfilled by a linked 600/700, outside an in-transit import case
  SELECT COALESCE(sum(GREATEST(COALESCE(l.base_qty_scaled4, l.quantity_scaled4)
           - COALESCE((SELECT sum(k.linked_qty_scaled4) FROM ledger.document_line_links k
                        WHERE k.tenant_id = l.tenant_id AND k.source_line_id = l.id), 0), 0)), 0)
    INTO v_open_po
    FROM ledger.document_lines l JOIN ledger.documents d ON d.tenant_id = l.tenant_id AND d.id = l.document_id
   WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND d.doc_type = '500' AND d.status = 'FINALIZED'
     AND NOT EXISTS (SELECT 1 FROM ledger.import_cases ic WHERE ic.tenant_id = l.tenant_id AND ic.id = l.import_case_id
                        AND ic.status IN ('IN_TRANSIT', 'BONDED_STORED'));
  -- in transit / bonded: per case the supplier-invoice quantity, else the PO quantity
  SELECT COALESCE(sum(q), 0) INTO v_transit FROM (
    SELECT COALESCE(NULLIF(sum(COALESCE(l.base_qty_scaled4, l.quantity_scaled4)) FILTER (WHERE d.doc_type = '700'), 0),
                    sum(COALESCE(l.base_qty_scaled4, l.quantity_scaled4)) FILTER (WHERE d.doc_type = '500'), 0) AS q
      FROM ledger.import_cases ic
      JOIN ledger.document_lines l ON l.tenant_id = ic.tenant_id AND l.import_case_id = ic.id AND l.item_id = p_item_id
      JOIN ledger.documents d ON d.tenant_id = l.tenant_id AND d.id = l.document_id AND d.status = 'FINALIZED' AND d.doc_type IN ('500', '700')
     WHERE ic.tenant_id = p_tenant_id AND ic.status IN ('IN_TRANSIT', 'BONDED_STORED')
     GROUP BY ic.id) x;
  v_total := ledger._r4r_item_kg(p_tenant_id, p_item_id, v_on_hand + v_open_po + v_transit) + COALESCE(p_delta_kg, 0);
  v_pct := round(100 * v_total / v_max, 2);
  IF v_total > v_max THEN
    RAISE EXCEPTION 'POISON_PERMIT_HEADROOM_EXCEEDED: % would reach % kg (on hand + open POs + in transit + %) over the % kg cap of permit %',
      v_sku, v_total, COALESCE(p_delta_kg, 0), v_max, v_permit.permit_no USING ERRCODE = '23514';
  END IF;
  RETURN jsonb_build_object('item_id', p_item_id, 'poison_permit_required', true, 'permit_no', v_permit.permit_no,
    'licensing_regime', v_permit.licensing_regime, 'un_number', c.un_number,
    'on_hand_kg', ledger._r4r_item_kg(p_tenant_id, p_item_id, v_on_hand), 'open_po_kg', ledger._r4r_item_kg(p_tenant_id, p_item_id, v_open_po),
    'in_transit_kg', ledger._r4r_item_kg(p_tenant_id, p_item_id, v_transit), 'delta_kg', COALESCE(p_delta_kg, 0),
    'on_hand_plus_in_transit_kg', v_total, 'max_warehouse_qty_kg', v_max, 'utilization_pct', v_pct,
    'severity', CASE WHEN v_pct >= v_alert THEN 'WARN_THRESHOLD_BREACHED' ELSE 'OK' END);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_annual_hazardous_waste_report(p_tax_year integer)
 RETURNS TABLE(disposal_order_id uuid, disposal_no text, disposal_date date, moep_waste_manifest_no text, licensed_disposal_facility_name text, disposal_facility_permit_no text, total_hazardous_weight_kg numeric)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_t UUID := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
BEGIN
  PERFORM ledger.l6_guard('chemicals.read');  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(v_t);
  RETURN QUERY
  SELECT o.id, o.disposal_no::text, o.disposal_date, o.moep_waste_manifest_no::text, o.licensed_disposal_facility_name::text,
         o.disposal_facility_permit_no::text, o.total_hazardous_weight_kg
    FROM ledger.inventory_disposal_orders o
   WHERE o.tenant_id = v_t AND o.is_hazardous_waste AND o.status = 'POSTED'
     AND o.disposal_date BETWEEN make_date(p_tax_year, 1, 1) AND make_date(p_tax_year, 12, 31)
   ORDER BY o.disposal_date, o.disposal_no;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.r4_post_poison_ledger_for_document(p_tenant_id uuid, p_document_id uuid)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE d RECORD; r RECORD; v_n INTEGER := 0; v_kind TEXT; v_cpk TEXT; v_name TEXT; v_addr TEXT; v_permit TEXT; v_until DATE;
BEGIN
  IF pg_trigger_depth() = 0 THEN PERFORM ledger.l6_guard('chemicals.manage'); END IF;  -- L6 phase 2 (S4): a direct call is guarded; the document-finalize trigger path is covered by the DML that fires it
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_document_id AND status = 'FINALIZED';
  IF NOT FOUND OR d.doc_type NOT IN ('600', '700', '200', '205', '305', '320', '820', '830') THEN RETURN 0; END IF;
  IF EXISTS (SELECT 1 FROM ledger.poison_ledger WHERE tenant_id = p_tenant_id AND document_id = p_document_id) THEN RETURN 0; END IF;
  v_kind := CASE WHEN d.doc_type IN ('600', '700') THEN 'PURCHASE_RECEIPT' WHEN d.doc_type = '820' THEN 'DISPOSAL'
                 WHEN d.doc_type = '830' THEN 'TRANSFER' ELSE 'SALE_DISPATCH' END;
  IF d.doc_type IN ('600', '700') THEN
    v_cpk := 'SUPPLIER';
    SELECT s.legal_name, concat_ws(', ', NULLIF(concat_ws(' ', s.street, s.house_no), ''), s.city), s.poison_permit_number, s.poison_permit_valid_until
      INTO v_name, v_addr, v_permit, v_until FROM ledger.suppliers s WHERE s.tenant_id = p_tenant_id AND s.id = d.supplier_id;
  ELSIF v_kind = 'SALE_DISPATCH' THEN
    v_cpk := 'CUSTOMER';
    SELECT COALESCE(d.snapshot_name, c.legal_name),
           COALESCE(NULLIF(concat_ws(', ', NULLIF(concat_ws(' ', d.snapshot_street, d.snapshot_house_no), ''), d.snapshot_city), ''),
                    (SELECT concat_ws(', ', NULLIF(concat_ws(' ', a.street, a.house_no), ''), a.city) FROM ledger.customer_addresses a
                      WHERE a.tenant_id = c.tenant_id AND a.customer_id = c.id ORDER BY a.is_default DESC NULLS LAST, a.id LIMIT 1)),
           c.poison_permit_number, c.poison_permit_valid_until
      INTO v_name, v_addr, v_permit, v_until FROM ledger.customers c WHERE c.tenant_id = p_tenant_id AND c.id = d.customer_id;
  ELSE
    v_cpk := 'INTERNAL';
  END IF;
  FOR r IN SELECT l.item_id, abs(sum(COALESCE(l.base_qty_scaled4, l.quantity_scaled4))) AS qty, i.item_name
             FROM ledger.document_lines l
             JOIN ledger.item_chemical_compliance c ON c.tenant_id = l.tenant_id AND c.item_id = l.item_id AND c.poison_permit_required
             JOIN ledger.items i ON i.tenant_id = l.tenant_id AND i.id = l.item_id
            WHERE l.tenant_id = p_tenant_id AND l.document_id = p_document_id
              -- no double count: an invoice line fulfilled by a linked GRN / delivery note was recorded on that document
              AND NOT EXISTS (SELECT 1 FROM ledger.document_line_links k JOIN ledger.documents s ON s.tenant_id = k.tenant_id AND s.id = k.source_doc_id
                               WHERE k.tenant_id = l.tenant_id AND k.target_line_id = l.id
                                 AND ((d.doc_type = '700' AND s.doc_type = '600') OR (d.doc_type IN ('305', '320') AND s.doc_type IN ('200', '205'))))
            GROUP BY l.item_id, i.item_name ORDER BY l.item_id LOOP
    CONTINUE WHEN r.qty = 0;
    INSERT INTO ledger.poison_ledger (tenant_id, entry_seq, tx_date, tx_kind, document_id, item_id, substance_description, qty_kg, intended_use,
      counterparty_kind, counterparty_id, counterparty_name, counterparty_address, counterparty_poison_permit_no, counterparty_permit_valid_until)
    VALUES (p_tenant_id, 1, d.doc_date, v_kind, d.id, r.item_id, left(r.item_name, 120), ledger._r4r_item_kg(p_tenant_id, r.item_id, r.qty),
            CASE v_kind WHEN 'PURCHASE_RECEIPT' THEN 'רכש לשיווק' WHEN 'SALE_DISPATCH' THEN 'מכירה ללקוח בעל היתר'
                        WHEN 'DISPOSAL' THEN 'פינוי לגורם מורשה' ELSE 'העברה פנימית' END,
            v_cpk, CASE v_cpk WHEN 'SUPPLIER' THEN d.supplier_id WHEN 'CUSTOMER' THEN d.customer_id END,
            v_name, v_addr, v_permit, v_until);
    v_n := v_n + 1;
  END LOOP;
  RETURN v_n;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.r4_register_sds_version(p_tenant_id uuid, p_payload jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_id UUID; v_item UUID := (p_payload->>'item_id')::uuid;
BEGIN
  PERFORM ledger.l6_guard('chemicals.manage');  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.item_sds_versions (tenant_id, item_id, version_no, version_date, language, file_attachment_id, file_sha256, clp_diff_summary)
  VALUES (p_tenant_id, v_item, p_payload->>'version_no', (p_payload->>'version_date')::date, p_payload->>'language',
          (p_payload->>'file_attachment_id')::uuid, decode(p_payload->>'file_sha256_hex', 'hex'), p_payload->>'clp_diff_summary')
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'SDS_VERSION_UPDATED', 'item_sds_versions', v_id, v_actor, NULL, NULL,
    jsonb_build_object('item_id', v_item, 'version_no', p_payload->>'version_no', 'language', p_payload->>'language'));
  PERFORM ledger.append_audit_event(p_tenant_id, 'CHEM_HEBREW_LABEL_TASK_OPENED', 'item_sds_versions', v_id, v_actor, NULL, NULL,
    jsonb_build_object('item_id', v_item, 'standard', 'SI_2302', 'version_no', p_payload->>'version_no'));
  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.r4_verify_sds_hebrew_label(p_tenant_id uuid, p_sds_version_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID;
BEGIN
  PERFORM ledger.l6_guard('chemicals.manage');  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  UPDATE ledger.item_sds_versions SET hebrew_label_review_status = 'VERIFIED', hebrew_label_verified_at = now(), verified_by = v_actor
   WHERE tenant_id = p_tenant_id AND id = p_sds_version_id AND hebrew_label_review_status = 'PENDING_REVIEW';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CHEM_SDS_VERSION_NOT_PENDING: % is not a pending SDS version of this tenant', p_sds_version_id USING ERRCODE = '23514';
  END IF;
  PERFORM ledger.append_audit_event(p_tenant_id, 'CHEM_HEBREW_LABEL_VERIFIED', 'item_sds_versions', p_sds_version_id, v_actor, NULL, NULL, '{}');
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.r4_hazwaste_filing_action(p_tenant_id uuid, p_tax_year integer, p_action text, p_submission_receipt_ref text DEFAULT NULL::text, p_file_sha256_hex text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_ids UUID[]; v_total NUMERIC; v_rows JSONB; f RECORD;
BEGIN
  IF p_action = 'SUBMIT' THEN PERFORM ledger.l6_guard_irreversible('HAZWASTE_SUBMIT', 'chemicals.hazwaste_file'); ELSE PERFORM ledger.l6_guard('chemicals.hazwaste_file'); END IF;  -- L6 phase 2 (S4): SUBMIT is a statutory filing
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_action NOT IN ('VALIDATE', 'SUBMIT') THEN
    RAISE EXCEPTION 'HAZWASTE_ACTION_INVALID: %', p_action USING ERRCODE = '22023';
  END IF;
  IF p_action = 'VALIDATE' THEN
    SELECT COALESCE(array_agg(r.disposal_order_id ORDER BY r.disposal_date, r.disposal_no), '{}'), COALESCE(sum(r.total_hazardous_weight_kg), 0),
           COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.disposal_date, r.disposal_no), '[]')
      INTO v_ids, v_total, v_rows FROM ledger.v_annual_hazardous_waste_report(p_tax_year) r;
    INSERT INTO ledger.hazardous_waste_annual_filings (tenant_id, tax_year, reporting_period_from, reporting_period_to, due_date, status,
      moep_payload_jsonb, disposal_order_ids, total_hazardous_weight_kg)
    VALUES (p_tenant_id, p_tax_year, make_date(p_tax_year, 1, 1), make_date(p_tax_year, 12, 31), make_date(p_tax_year + 1, 3, 31), 'VALIDATED',
            jsonb_build_object('tax_year', p_tax_year, 'disposals', v_rows), v_ids, v_total)
    ON CONFLICT (tenant_id, tax_year) DO UPDATE
      SET status = 'VALIDATED', moep_payload_jsonb = EXCLUDED.moep_payload_jsonb, disposal_order_ids = EXCLUDED.disposal_order_ids,
          total_hazardous_weight_kg = EXCLUDED.total_hazardous_weight_kg
      WHERE ledger.hazardous_waste_annual_filings.status IN ('DRAFT', 'VALIDATED');
  ELSE
    UPDATE ledger.hazardous_waste_annual_filings
       SET status = 'SUBMITTED', submission_receipt_ref = p_submission_receipt_ref, submitted_at = now(), submitted_by = v_actor,
           file_sha256 = decode(p_file_sha256_hex, 'hex')
     WHERE tenant_id = p_tenant_id AND tax_year = p_tax_year AND status = 'VALIDATED';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'HAZWASTE_FILING_NOT_VALIDATED: % has no VALIDATED filing to submit', p_tax_year USING ERRCODE = '23514';
    END IF;
  END IF;
  SELECT * INTO f FROM ledger.hazardous_waste_annual_filings WHERE tenant_id = p_tenant_id AND tax_year = p_tax_year;
  IF NOT FOUND OR f.status <> (CASE WHEN p_action = 'VALIDATE' THEN 'VALIDATED' ELSE 'SUBMITTED' END) THEN
    RAISE EXCEPTION 'HAZWASTE_FILING_IMMUTABLE: % filing is already %', p_tax_year, f.status USING ERRCODE = '42501';
  END IF;
  PERFORM ledger.append_audit_event(p_tenant_id, 'HAZWASTE_FILING_' || p_action, 'hazardous_waste_annual_filings', f.id, v_actor, NULL, NULL,
    jsonb_build_object('tax_year', p_tax_year, 'status', f.status));
  RETURN jsonb_build_object('schema_version', '1.0', 'filing_id', f.id, 'tax_year', f.tax_year, 'reporting_period_from', f.reporting_period_from,
    'reporting_period_to', f.reporting_period_to, 'due_date', f.due_date, 'status', f.status, 'disposals_count', cardinality(f.disposal_order_ids),
    'total_hazardous_weight_kg', f.total_hazardous_weight_kg, 'completeness_100pct', true, 'submission_receipt_ref', f.submission_receipt_ref,
    'file_sha256', encode(f.file_sha256, 'hex'));
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.allocate_fefo_lots(p_tenant_id uuid, p_item_id uuid, p_warehouse_id uuid, p_qty_scaled4 bigint, p_as_of_date date DEFAULT CURRENT_DATE)
 RETURNS TABLE(lot_id uuid, lot_no text, expiry_date date, allocated_qty_scaled4 bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE r RECORD; v_left BIGINT := p_qty_scaled4;
BEGIN
  PERFORM ledger.l6_guard('inventory.read', p_warehouse_ids => ARRAY[p_warehouse_id]);  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_qty_scaled4 IS NULL OR p_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'FEFO_QTY_INVALID: %', p_qty_scaled4 USING ERRCODE = '22023';
  END IF;
  FOR r IN SELECT l.id, l.lot_no::text AS lot_no, l.expiry_date AS exp,
                  sum(b.on_hand_qty_scaled4 - COALESCE(b.reserved_qty_scaled4, 0))::bigint AS free
             FROM ledger.inventory_lots l
             JOIN ledger.inventory_stock_balances b ON b.tenant_id = l.tenant_id AND b.lot_id = l.id AND b.warehouse_id = p_warehouse_id
            WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.qc_status = 'RELEASED'
              AND (l.expiry_date IS NULL OR l.expiry_date >= p_as_of_date)
              AND NOT ledger._r4r_lot_in_open_recall(p_tenant_id, l.id)
            GROUP BY l.id, l.lot_no, l.expiry_date
           HAVING sum(b.on_hand_qty_scaled4 - COALESCE(b.reserved_qty_scaled4, 0)) > 0
            ORDER BY l.expiry_date NULLS LAST, l.lot_no, l.id LOOP
    EXIT WHEN v_left <= 0;
    lot_id := r.id; lot_no := r.lot_no; expiry_date := r.exp; allocated_qty_scaled4 := LEAST(r.free, v_left);
    v_left := v_left - allocated_qty_scaled4;
    RETURN NEXT;
  END LOOP;
  IF v_left > 0 THEN
    RAISE EXCEPTION 'FEFO_SHORTFALL: % of % (scaled4) cannot be allocated from released, unexpired, non-recalled lots', v_left, p_qty_scaled4
      USING ERRCODE = '23514';
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.r4_check_cosmetic_compliance(p_tenant_id uuid, p_item_id uuid, p_as_of date DEFAULT CURRENT_DATE)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$ BEGIN PERFORM ledger.l6_guard('quality.read'); /* L6 phase 2 (S4) */ PERFORM ledger.require_tenant(p_tenant_id); PERFORM ledger._r4r_cosmetic_gate(p_tenant_id, p_item_id, p_as_of); END; $function$;

CREATE OR REPLACE FUNCTION ledger.r4_record_incoming_qc(p_tenant_id uuid, p_grn_document_line_id uuid, p_lot_id uuid, p_decision text, p_coa_verified boolean DEFAULT false, p_notes text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_doc UUID; v_id UUID;
BEGIN
  PERFORM ledger.l6_guard('quality.manage');  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT document_id INTO v_doc FROM ledger.document_lines WHERE tenant_id = p_tenant_id AND id = p_grn_document_line_id;
  INSERT INTO ledger.incoming_qc_inspections (tenant_id, grn_document_id, grn_document_line_id, lot_id, inspector_user_id, decision, coa_verified, notes)
  VALUES (p_tenant_id, v_doc, p_grn_document_line_id, p_lot_id, v_actor, p_decision, COALESCE(p_coa_verified, false), p_notes)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'QC_INSPECTION_' || p_decision, 'incoming_qc_inspections', v_id, v_actor, NULL, NULL,
    jsonb_build_object('lot_id', p_lot_id, 'grn_document_line_id', p_grn_document_line_id));
  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.r4_record_recall_return(p_tenant_id uuid, p_recall_event_id uuid, p_lot_id uuid, p_returned_qty_scaled4 bigint, p_credit_doc_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_status TEXT;
BEGIN
  PERFORM ledger.l6_guard('quality.manage');  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT status INTO v_status FROM ledger.recall_events WHERE tenant_id = p_tenant_id AND id = p_recall_event_id;
  IF v_status IS NULL OR v_status = 'RECONCILED_CLOSED' THEN
    RAISE EXCEPTION 'RECALL_EVENT_CLOSED: recall % is closed or not found', p_recall_event_id USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.recall_event_lots SET returned_qty_scaled4 = p_returned_qty_scaled4, credit_doc_id = p_credit_doc_id
   WHERE tenant_id = p_tenant_id AND recall_event_id = p_recall_event_id AND lot_id = p_lot_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'RECALL_EVENT_LOT_NOT_FOUND: lot % is not in recall %', p_lot_id, p_recall_event_id USING ERRCODE = '23514';
  END IF;
  PERFORM ledger.append_audit_event(p_tenant_id, 'RECALL_RETURN_RECORDED', 'recall_events', p_recall_event_id, v_actor, NULL, NULL,
    jsonb_build_object('lot_id', p_lot_id, 'returned_qty_scaled4', p_returned_qty_scaled4, 'credit_doc_id', p_credit_doc_id));
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.r4_update_recall_notification(p_tenant_id uuid, p_notification_id uuid, p_status text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; n RECORD;
BEGIN
  PERFORM ledger.l6_guard('quality.manage');  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT rn.*, re.status AS event_status INTO n FROM ledger.recall_notifications rn
    JOIN ledger.recall_events re ON re.tenant_id = rn.tenant_id AND re.id = rn.recall_event_id
   WHERE rn.tenant_id = p_tenant_id AND rn.id = p_notification_id FOR UPDATE OF rn;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'RECALL_NOTIFICATION_NOT_FOUND: %', p_notification_id USING ERRCODE = '23514';
  END IF;
  IF n.event_status = 'RECONCILED_CLOSED' THEN
    RAISE EXCEPTION 'RECALL_EVENT_CLOSED: notification % belongs to a closed recall', p_notification_id USING ERRCODE = '42501';
  END IF;
  IF array_position(ARRAY['PENDING','NOTIFIED','RETURN_ISSUED','CLOSED'], p_status) IS NULL
     OR array_position(ARRAY['PENDING','NOTIFIED','RETURN_ISSUED','CLOSED'], p_status) <= array_position(ARRAY['PENDING','NOTIFIED','RETURN_ISSUED','CLOSED'], n.status) THEN
    RAISE EXCEPTION 'RECALL_NOTIFICATION_STATUS_BACKWARDS: % -> %', n.status, p_status USING ERRCODE = '23514';
  END IF;
  UPDATE ledger.recall_notifications SET status = p_status, notified_at = COALESCE(notified_at, now())
   WHERE tenant_id = p_tenant_id AND id = p_notification_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'RECALL_NOTIFICATION_' || p_status, 'recall_notifications', p_notification_id, v_actor, NULL, NULL,
    jsonb_build_object('customer_id', n.customer_id, 'lot_id', n.lot_id));
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.execute_recall_drill(p_tenant_id uuid, p_lot_ids uuid[], p_mode text, p_reason text, p_actor_user_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_t0 TIMESTAMPTZ := clock_timestamp();
  v_actor UUID; v_id UUID; v_no TEXT; v_dup UUID; v_bad UUID; v_ms INTEGER;
  v_lots INTEGER; v_customers INTEGER; v_docs INTEGER; v_frozen BIGINT; v_manifest JSONB;
BEGIN
  PERFORM ledger.l6_guard('quality.recall_execute');  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_actor_user_id IS DISTINCT FROM v_actor THEN
    RAISE EXCEPTION 'RECALL_ACTOR_MISMATCH: p_actor_user_id must be the bound actor' USING ERRCODE = '42501';
  END IF;
  IF p_mode NOT IN ('DRILL_DRY_RUN', 'LIVE_RECALL_FREEZE') THEN
    RAISE EXCEPTION 'RECALL_MODE_INVALID: %', p_mode USING ERRCODE = '22023';
  END IF;
  IF ledger._r4r_is_blank(p_reason) THEN
    RAISE EXCEPTION 'RECALL_REASON_REQUIRED' USING ERRCODE = '23514';
  END IF;
  IF cardinality(COALESCE(p_lot_ids, '{}')) = 0 THEN
    RAISE EXCEPTION 'RECALL_LOTS_REQUIRED: at least one lot' USING ERRCODE = '23514';
  END IF;
  SELECT x INTO v_dup FROM unnest(p_lot_ids) x GROUP BY x HAVING count(*) > 1 LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'RECALL_DUPLICATE_LOT: lot % listed twice', v_dup USING ERRCODE = '23514';
  END IF;
  SELECT x INTO v_bad FROM unnest(p_lot_ids) x
   WHERE x IS NULL OR NOT EXISTS (SELECT 1 FROM ledger.inventory_lots l WHERE l.tenant_id = p_tenant_id AND l.id = x) LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'RECALL_LOT_NOT_FOUND: lot % is not a lot of this tenant', v_bad USING ERRCODE = '23514';
  END IF;

  -- affected lots: the named lots plus every kit lot assembled from them (recursively)
  CREATE TEMP TABLE _r4r_rc_lots ON COMMIT DROP AS
  WITH RECURSIVE aff(lot_id, via_assembly_id, depth) AS (
    SELECT x, NULL::uuid, 0 FROM unnest(p_lot_ids) x
    UNION
    SELECT a.output_lot_id, a.id, aff.depth + 1
      FROM aff
      JOIN ledger.warehouse_assembly_lines al ON al.tenant_id = p_tenant_id AND al.lot_id = aff.lot_id
      JOIN ledger.warehouse_assemblies a ON a.tenant_id = al.tenant_id AND a.id = al.assembly_id
     WHERE a.output_lot_id IS NOT NULL AND COALESCE(a.status, '') <> 'CANCELLED' AND aff.depth < 20)
  SELECT DISTINCT ON (aff.lot_id) aff.lot_id, l.item_id, l.lot_no::text AS lot_no, aff.via_assembly_id, aff.depth
    FROM aff JOIN ledger.inventory_lots l ON l.tenant_id = p_tenant_id AND l.id = aff.lot_id
   ORDER BY aff.lot_id, aff.depth;

  -- forward: shipments of those lots (document lines carrying the lot, and component movements of virtual kits), each line once
  CREATE TEMP TABLE _r4r_rc_ship ON COMMIT DROP AS
  SELECT d.customer_id,
         COALESCE(d.shipping_address_id, (SELECT ca.id FROM ledger.customer_addresses ca WHERE ca.tenant_id = d.tenant_id AND ca.customer_id = d.customer_id
                                            AND ca.address_kind = 'SHIPPING' ORDER BY ca.is_default DESC, ca.id LIMIT 1)) AS shipping_address_id,
         d.id AS document_id, d.doc_type::text AS doc_type, s.lot_id, sum(s.qty)::bigint AS qty
    FROM (SELECT l.id AS line_id, l.document_id, l.lot_id, abs(COALESCE(l.base_qty_scaled4, l.quantity_scaled4)) AS qty
            FROM ledger.document_lines l JOIN _r4r_rc_lots a ON a.lot_id = l.lot_id
           WHERE l.tenant_id = p_tenant_id
          UNION
          SELECT m.source_document_line_id, l.document_id, m.lot_id, abs(m.qty_delta_scaled4)
            FROM ledger.inventory_movements m JOIN _r4r_rc_lots a ON a.lot_id = m.lot_id
            JOIN ledger.document_lines l ON l.tenant_id = m.tenant_id AND l.id = m.source_document_line_id
           WHERE m.tenant_id = p_tenant_id AND m.qty_delta_scaled4 < 0 AND l.lot_id IS DISTINCT FROM m.lot_id) s
    JOIN ledger.documents d ON d.tenant_id = p_tenant_id AND d.id = s.document_id
   WHERE d.status = 'FINALIZED' AND d.doc_type IN ('200', '205', '305', '310', '320') AND d.customer_id IS NOT NULL
     -- a 305/310/320 line invoicing a 200/205 delivery is the same shipment
     AND NOT EXISTS (SELECT 1 FROM ledger.document_line_links k JOIN ledger.documents src ON src.tenant_id = k.tenant_id AND src.id = k.source_doc_id
                      WHERE k.tenant_id = p_tenant_id AND k.target_line_id = s.line_id AND src.doc_type IN ('200', '205'))
   GROUP BY d.tenant_id, d.customer_id, d.shipping_address_id, d.id, d.doc_type, s.lot_id
  HAVING sum(s.qty) > 0;

  SELECT count(*) INTO v_lots FROM _r4r_rc_lots;
  SELECT count(DISTINCT customer_id), count(DISTINCT document_id) INTO v_customers, v_docs FROM _r4r_rc_ship;
  SELECT COALESCE(sum(GREATEST(b.on_hand_qty_scaled4, 0)), 0)::bigint INTO v_frozen
    FROM ledger.inventory_stock_balances b JOIN _r4r_rc_lots a ON a.lot_id = b.lot_id WHERE b.tenant_id = p_tenant_id;

  SELECT jsonb_build_object(
    'lots', (SELECT jsonb_agg(jsonb_build_object('lot_id', lot_id, 'lot_no', lot_no, 'item_id', item_id, 'via_assembly_id', via_assembly_id,
                                                 'depth', depth) ORDER BY depth, lot_no) FROM _r4r_rc_lots),
    'forward', COALESCE((SELECT jsonb_agg(jsonb_build_object('customer_id', customer_id, 'document_id', document_id, 'doc_type', doc_type,
                                                             'lot_id', lot_id, 'qty_scaled4', qty) ORDER BY document_id, lot_id) FROM _r4r_rc_ship), '[]'),
    'backward', COALESCE((SELECT jsonb_agg(DISTINCT jsonb_build_object('kind', b.kind, 'id', b.id, 'supplier_id', b.supplier_id)) FROM (
        SELECT 'IMPORT_CASE' AS kind, ic.id, ic.supplier_id FROM _r4r_rc_lots a
          JOIN ledger.inventory_lots l ON l.tenant_id = p_tenant_id AND l.id = a.lot_id
          JOIN ledger.import_cases ic ON ic.tenant_id = l.tenant_id AND ic.id = l.import_case_id
        UNION
        SELECT 'SUPPLIER_DOC_' || d.doc_type, d.id, d.supplier_id FROM _r4r_rc_lots a
          JOIN ledger.document_lines dl ON dl.tenant_id = p_tenant_id AND dl.lot_id = a.lot_id
          JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id AND d.doc_type IN ('600', '700') AND d.status = 'FINALIZED'
        UNION
        SELECT 'SUPPLIER_DOC_' || d.doc_type, d.id, d.supplier_id FROM _r4r_rc_lots a
          JOIN ledger.inventory_movements m ON m.tenant_id = p_tenant_id AND m.lot_id = a.lot_id AND m.qty_delta_scaled4 > 0
          JOIN ledger.documents d ON d.tenant_id = m.tenant_id AND d.id = m.source_document_id AND d.doc_type IN ('600', '700')) b), '[]'))
    INTO v_manifest;

  PERFORM pg_advisory_xact_lock(hashtextextended('r4r_recall_no:' || p_tenant_id::text, 0));
  SELECT 'RC-' || to_char(now() AT TIME ZONE 'Asia/Jerusalem', 'YYYYMMDD') || '-' ||
         lpad((count(*) + 1)::text, 4, '0') INTO v_no FROM ledger.recall_events WHERE tenant_id = p_tenant_id;
  INSERT INTO ledger.recall_events (tenant_id, recall_no, mode, reason, affected_lots_count, affected_customers_count, affected_documents_count,
    frozen_qty_scaled4, execution_ms, status, trace_manifest_jsonb, initiated_by)
  VALUES (p_tenant_id, v_no, p_mode, p_reason, v_lots, v_customers, v_docs, CASE WHEN p_mode = 'LIVE_RECALL_FREEZE' THEN v_frozen ELSE 0 END,
          0, 'OPEN', v_manifest, v_actor)
  RETURNING id INTO v_id;
  INSERT INTO ledger.recall_event_lots (tenant_id, recall_event_id, lot_id, item_id, frozen_qty_scaled4, shipped_qty_scaled4, customer_notification_status)
  SELECT p_tenant_id, v_id, a.lot_id, a.item_id,
         COALESCE((SELECT sum(GREATEST(b.on_hand_qty_scaled4, 0)) FROM ledger.inventory_stock_balances b WHERE b.tenant_id = p_tenant_id AND b.lot_id = a.lot_id), 0),
         COALESCE((SELECT sum(s.qty) FROM _r4r_rc_ship s WHERE s.lot_id = a.lot_id), 0),
         CASE WHEN EXISTS (SELECT 1 FROM _r4r_rc_ship s WHERE s.lot_id = a.lot_id) THEN 'PENDING' ELSE 'NOT_APPLICABLE' END
    FROM _r4r_rc_lots a;
  INSERT INTO ledger.recall_notifications (tenant_id, recall_event_id, customer_id, shipping_address_id, source_document_id, lot_id, shipped_qty_scaled4)
  SELECT p_tenant_id, v_id, s.customer_id, s.shipping_address_id, s.document_id, s.lot_id, s.qty FROM _r4r_rc_ship s;

  IF p_mode = 'LIVE_RECALL_FREEZE' THEN
    UPDATE ledger.inventory_lots l SET qc_status = 'RECALL_HOLD'
      FROM _r4r_rc_lots a WHERE l.tenant_id = p_tenant_id AND l.id = a.lot_id AND l.qc_status <> 'RECALL_HOLD';
  END IF;

  v_ms := GREATEST(0, round(EXTRACT(EPOCH FROM clock_timestamp() - v_t0) * 1000))::int;
  UPDATE ledger.recall_events SET execution_ms = v_ms WHERE tenant_id = p_tenant_id AND id = v_id;
  DROP TABLE _r4r_rc_ship; DROP TABLE _r4r_rc_lots;
  PERFORM ledger.append_audit_event(p_tenant_id, 'RECALL_' || p_mode, 'recall_events', v_id, v_actor, NULL, NULL,
    jsonb_build_object('recall_no', v_no, 'lots', v_lots, 'customers', v_customers, 'documents', v_docs, 'execution_ms', v_ms));
  RETURN jsonb_build_object('recall_event_id', v_id, 'recall_no', v_no, 'mode', p_mode, 'affected_lots_count', v_lots,
    'affected_customers_count', v_customers, 'affected_documents_count', v_docs,
    'frozen_qty_scaled4', CASE WHEN p_mode = 'LIVE_RECALL_FREEZE' THEN v_frozen ELSE 0 END, 'execution_ms', v_ms, 'trace', v_manifest);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.close_recall_event(p_tenant_id uuid, p_recall_event_id uuid, p_approval_token_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; e RECORD; v_bad TEXT; v_released INTEGER;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLOSE_RECALL_EVENT', 'quality.recall_close');  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO e FROM ledger.recall_events WHERE tenant_id = p_tenant_id AND id = p_recall_event_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'RECALL_EVENT_NOT_FOUND: %', p_recall_event_id USING ERRCODE = '23514';
  END IF;
  IF e.status = 'RECONCILED_CLOSED' THEN
    RAISE EXCEPTION 'RECALL_EVENT_CLOSED: recall % is closed', e.recall_no USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.recall_event_lots WHERE tenant_id = p_tenant_id AND recall_event_id = e.id) THEN
    RAISE EXCEPTION 'RECALL_EVENT_NO_LOTS: recall % has no lots', e.recall_no USING ERRCODE = '23514';
  END IF;
  IF e.mode = 'LIVE_RECALL_FREEZE' THEN
    SELECT l.lot_no INTO v_bad FROM ledger.recall_event_lots r JOIN ledger.inventory_lots l ON l.tenant_id = r.tenant_id AND l.id = r.lot_id
     WHERE r.tenant_id = p_tenant_id AND r.recall_event_id = e.id AND r.customer_notification_status NOT IN ('ALL_NOTIFIED', 'NOT_APPLICABLE') LIMIT 1;
    IF FOUND THEN
      RAISE EXCEPTION 'RECALL_NOT_ALL_NOTIFIED: lot % still has customers to notify', v_bad USING ERRCODE = '23514';
    END IF;
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'CLOSE_RECALL_EVENT', e.id, v_actor);
  UPDATE ledger.recall_events SET status = 'RECONCILED_CLOSED', closure_approval_token_id = p_approval_token_id, closed_by = v_actor, closed_at = now()
   WHERE tenant_id = p_tenant_id AND id = e.id;
  -- only lots that no other open live recall still holds go back to QUARANTINE
  UPDATE ledger.inventory_lots l SET qc_status = 'QUARANTINE'
    FROM ledger.recall_event_lots r
   WHERE r.tenant_id = p_tenant_id AND r.recall_event_id = e.id AND l.tenant_id = r.tenant_id AND l.id = r.lot_id
     AND l.qc_status = 'RECALL_HOLD' AND NOT ledger._r4r_lot_in_open_recall(p_tenant_id, l.id);
  GET DIAGNOSTICS v_released = ROW_COUNT;
  PERFORM ledger.append_audit_event(p_tenant_id, 'RECALL_RECONCILED_CLOSED', 'recall_events', e.id, v_actor, NULL, NULL,
    jsonb_build_object('recall_no', e.recall_no, 'lots_to_quarantine', v_released));
  RETURN jsonb_build_object('recall_event_id', e.id, 'status', 'RECONCILED_CLOSED', 'lots_to_quarantine', v_released);
END;
$function$;
