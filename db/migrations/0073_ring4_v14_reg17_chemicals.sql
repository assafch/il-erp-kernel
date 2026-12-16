-- ============================================================================
-- 0073 — Ring 4 v1.4 regulatory appendix: REG-17 chemicals, Hebrew SDS, two-sided poison ledger, WMS segregation,
--        annual hazardous-waste filing (#73 item_chemical_compliance, #74 item_sds_versions, #75/#76 tenant poison permits + limits,
--        #77 poison_ledger, #90 hazardous_waste_annual_filings; spec §5.2 #4, torture test §5.3 #48)
--
-- Owns:
--   #73 tg_r4r_chem_compliance_guard     CHEM_BIOCIDE_BPR_MISSING; "verified" state only through a VERIFIED #74 row
--   #74 append-only (review PENDING_REVIEW -> VERIFIED is the one update) + SDS_VERSION_UPDATED state reset / verify re-open
--   #71 formulation change -> #73 back to stale (sds_matches_current_formulation = false)
--   r4_check_chemical_release(tenant, item)          CHEM_SDS_MISSING_OR_STALE / CHEM_SDS_NOT_HEBREW / CHEM_HEBREW_LABEL_UNVERIFIED
--   r4_check_chemical_label_render(tenant, item)     + CHEM_BIOCIDE_BPR_MISSING (gateway label renderer calls this)
--   check_poison_permit_headroom(tenant, item, delta_kg)  on-hand + open 500 + IN_TRANSIT/BONDED_STORED import cases vs the cap
--   trg_r4r_chem_poison_release_gate     (documents BEFORE UPDATE OF status) SDS gate 200/205/305/320, customer permit 200/205/305/320,
--                                        supplier permit 500/600/700, headroom 500/600/810/830
--   r4_post_poison_ledger_for_document(tenant, doc)  idempotent; called by trg_r4r_poison_ledger_on_finalize (and safe for Pack A to call)
--   #77 gap-free entry_seq (own counter under an advisory lock) + append-only
--   tg_inventory_wms_segregation_guard   (inventory_movements / inventory_stock_balances) WMS_SEGREGATION_VIOLATION
--   tg_warehouse_locations_zone_guard    (+ the same rule on warehouses) WMS_INCOMPATIBLE_STOCK_IN_LOCATION
--   v_annual_hazardous_waste_report(tax_year) + trg_hazwaste_filing_completeness + r4_hazwaste_filing_action
-- Stock has no location_id (inventory_stock_balances / inventory_movements are per warehouse), so zone rules apply at warehouse
-- level: a location's zone change is checked against the stock of its warehouse (fail-closed). Listed as a conflict in the report.
-- Shared objects touched: new triggers on ledger.documents, inventory_movements, inventory_stock_balances, warehouses (merge hazards).
-- ============================================================================

-- ---------------------------------------------------------------------------
-- §1 #73 / #74 SDS state machine
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4r_chem_compliance_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF NEW.is_biocide AND ledger._r4r_is_blank(NEW.biocide_bpr_approval_no) THEN
    RAISE EXCEPTION 'CHEM_BIOCIDE_BPR_MISSING: a biocide needs its BPR approval number' USING ERRCODE = '23514';
  END IF;
  -- the "current & verified" state can only be claimed for a VERIFIED #74 version that is the current one
  IF (NEW.sds_matches_current_formulation OR NEW.hebrew_label_verified_for_sds_version IS NOT NULL)
     AND (TG_OP = 'INSERT' OR NEW.sds_matches_current_formulation IS DISTINCT FROM OLD.sds_matches_current_formulation
          OR NEW.hebrew_label_verified_for_sds_version IS DISTINCT FROM OLD.hebrew_label_verified_for_sds_version
          OR NEW.sds_version_no IS DISTINCT FROM OLD.sds_version_no OR NEW.current_sds_attachment_id IS DISTINCT FROM OLD.current_sds_attachment_id)
     AND NOT EXISTS (SELECT 1 FROM ledger.item_sds_versions v
                      WHERE v.tenant_id = NEW.tenant_id AND v.item_id = NEW.item_id AND v.version_no = NEW.sds_version_no
                        AND v.file_attachment_id = NEW.current_sds_attachment_id AND v.hebrew_label_review_status = 'VERIFIED'
                        AND NEW.hebrew_label_verified_for_sds_version IS NOT DISTINCT FROM v.version_no) THEN
    RAISE EXCEPTION 'CHEM_HEBREW_LABEL_UNVERIFIED: SDS version % has no VERIFIED Hebrew-label review (#74)', NEW.sds_version_no
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_chem_compliance_guard BEFORE INSERT OR UPDATE ON ledger.item_chemical_compliance
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_chem_compliance_guard();
ALTER TABLE ledger.item_chemical_compliance ENABLE ALWAYS TRIGGER trg_r4r_chem_compliance_guard;

-- #74 is append-only; the single permitted update is the Hebrew-label review PENDING_REVIEW -> VERIFIED
CREATE FUNCTION ledger.tg_r4r_sds_versions_append_only()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND OLD.hebrew_label_review_status = 'PENDING_REVIEW' AND NEW.hebrew_label_review_status = 'VERIFIED'
     AND (NEW.id, NEW.tenant_id, NEW.item_id, NEW.version_no, NEW.version_date, NEW.language, NEW.file_attachment_id, NEW.file_sha256,
          NEW.clp_diff_summary, NEW.created_at)
         IS NOT DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.item_id, OLD.version_no, OLD.version_date, OLD.language, OLD.file_attachment_id,
                               OLD.file_sha256, OLD.clp_diff_summary, OLD.created_at) THEN
    IF NEW.language <> 'he' THEN
      RAISE EXCEPTION 'CHEM_SDS_NOT_HEBREW: a % SDS cannot be verified for the Hebrew label', NEW.language USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'R4_APPEND_ONLY: item_sds_versions rows are append-only (% refused; only PENDING_REVIEW -> VERIFIED)', TG_OP
    USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER trg_r4r_sds_versions_append_only BEFORE UPDATE OR DELETE ON ledger.item_sds_versions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_sds_versions_append_only();
ALTER TABLE ledger.item_sds_versions ENABLE ALWAYS TRIGGER trg_r4r_sds_versions_append_only;

-- SDS_VERSION_UPDATED: a new version becomes current and stale; a VERIFIED review of the current version re-opens the gate
CREATE FUNCTION ledger.tg_r4r_sds_versions_sync()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    UPDATE ledger.item_chemical_compliance
       SET current_sds_attachment_id = NEW.file_attachment_id, sds_version_no = NEW.version_no, sds_version_date = NEW.version_date,
           current_sds_language = NEW.language, sds_matches_current_formulation = false, hebrew_label_verified_for_sds_version = NULL
     WHERE tenant_id = NEW.tenant_id AND item_id = NEW.item_id;
  ELSE
    UPDATE ledger.item_chemical_compliance
       SET sds_matches_current_formulation = true, hebrew_label_verified_for_sds_version = NEW.version_no
     WHERE tenant_id = NEW.tenant_id AND item_id = NEW.item_id AND sds_version_no = NEW.version_no
       AND current_sds_attachment_id = NEW.file_attachment_id;
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_r4r_sds_versions_sync AFTER INSERT OR UPDATE OF hebrew_label_review_status ON ledger.item_sds_versions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_sds_versions_sync();
ALTER TABLE ledger.item_sds_versions ENABLE ALWAYS TRIGGER trg_r4r_sds_versions_sync;

-- a formulation change (#71) makes the current SDS stale
CREATE FUNCTION ledger.tg_r4r_formulation_stales_sds()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  UPDATE ledger.item_chemical_compliance
     SET sds_matches_current_formulation = false, hebrew_label_verified_for_sds_version = NULL
   WHERE tenant_id = NEW.tenant_id AND item_id = NEW.item_id
     AND (sds_matches_current_formulation OR hebrew_label_verified_for_sds_version IS NOT NULL);
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_r4r_formulation_stales_sds AFTER UPDATE OF formulation_version ON ledger.product_compliance_files
  FOR EACH ROW WHEN (OLD.formulation_version IS DISTINCT FROM NEW.formulation_version)
  EXECUTE FUNCTION ledger.tg_r4r_formulation_stales_sds();
ALTER TABLE ledger.product_compliance_files ENABLE ALWAYS TRIGGER trg_r4r_formulation_stales_sds;

-- RPCs: register a version (opens the SI 2302 Hebrew-label task) and verify it
CREATE FUNCTION ledger.r4_register_sds_version(p_tenant_id UUID, p_payload JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_id UUID; v_item UUID := (p_payload->>'item_id')::uuid;
BEGIN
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
$$;

CREATE FUNCTION ledger.r4_verify_sds_hebrew_label(p_tenant_id UUID, p_sds_version_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID;
BEGIN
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
$$;

-- ---------------------------------------------------------------------------
-- §2 Release / label gate
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4r_chem_gate(p_tenant_id UUID, p_item_id UUID, p_label BOOLEAN)
RETURNS VOID
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE c RECORD; v_sku TEXT;
BEGIN
  SELECT * INTO c FROM ledger.item_chemical_compliance WHERE tenant_id = p_tenant_id AND item_id = p_item_id;
  IF NOT FOUND OR NOT c.is_hazardous_chemical THEN
    IF p_label AND FOUND AND c.is_biocide AND ledger._r4r_is_blank(c.biocide_bpr_approval_no) THEN
      RAISE EXCEPTION 'CHEM_BIOCIDE_BPR_MISSING: item % is a biocide without a BPR approval', p_item_id USING ERRCODE = '23514';
    END IF;
    RETURN;
  END IF;
  SELECT internal_sku INTO v_sku FROM ledger.items WHERE tenant_id = p_tenant_id AND id = p_item_id;
  IF c.current_sds_attachment_id IS NULL THEN
    RAISE EXCEPTION 'CHEM_SDS_MISSING_OR_STALE: % has no SDS on file', v_sku USING ERRCODE = '23514';
  END IF;
  IF c.current_sds_language IS DISTINCT FROM 'he' THEN
    RAISE EXCEPTION 'CHEM_SDS_NOT_HEBREW: % current SDS % is in %', v_sku, c.sds_version_no, c.current_sds_language USING ERRCODE = '23514';
  END IF;
  -- a new SDS version is current but its Hebrew label is still in review (SI 2302 task open)
  IF EXISTS (SELECT 1 FROM ledger.item_sds_versions v WHERE v.tenant_id = p_tenant_id AND v.item_id = p_item_id AND v.version_no = c.sds_version_no
                AND v.file_attachment_id = c.current_sds_attachment_id AND v.hebrew_label_review_status = 'PENDING_REVIEW')
     OR (c.sds_matches_current_formulation AND c.hebrew_label_verified_for_sds_version IS DISTINCT FROM c.sds_version_no) THEN
    RAISE EXCEPTION 'CHEM_HEBREW_LABEL_UNVERIFIED: % Hebrew label not verified for SDS % (verified: %)', v_sku, c.sds_version_no,
      COALESCE(c.hebrew_label_verified_for_sds_version, 'none') USING ERRCODE = '23514';
  END IF;
  IF NOT c.sds_matches_current_formulation THEN
    RAISE EXCEPTION 'CHEM_SDS_MISSING_OR_STALE: % SDS % no longer matches the current formulation', v_sku, c.sds_version_no USING ERRCODE = '23514';
  END IF;
  IF p_label AND c.is_biocide AND ledger._r4r_is_blank(c.biocide_bpr_approval_no) THEN
    RAISE EXCEPTION 'CHEM_BIOCIDE_BPR_MISSING: % is a biocide without a BPR approval', v_sku USING ERRCODE = '23514';
  END IF;
END;
$$;
CREATE FUNCTION ledger.r4_check_chemical_release(p_tenant_id UUID, p_item_id UUID)
RETURNS VOID LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$ BEGIN PERFORM ledger.require_tenant(p_tenant_id); PERFORM ledger._r4r_chem_gate(p_tenant_id, p_item_id, false); END; $$;
CREATE FUNCTION ledger.r4_check_chemical_label_render(p_tenant_id UUID, p_item_id UUID)
RETURNS VOID LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$ BEGIN PERFORM ledger.require_tenant(p_tenant_id); PERFORM ledger._r4r_chem_gate(p_tenant_id, p_item_id, true); END; $$;

-- ---------------------------------------------------------------------------
-- §3 Poison permit headroom (#75/#76)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4r_item_kg(p_tenant_id UUID, p_item_id UUID, p_qty_scaled4 NUMERIC)
RETURNS NUMERIC
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_g NUMERIC; v_sku TEXT;
BEGIN
  SELECT unit_weight_grams, internal_sku INTO v_g, v_sku FROM ledger.items WHERE tenant_id = p_tenant_id AND id = p_item_id;
  IF v_g IS NULL OR v_g <= 0 THEN
    RAISE EXCEPTION 'POISON_ITEM_WEIGHT_MISSING: % needs unit_weight_grams to be measured in kg', v_sku USING ERRCODE = '23514';
  END IF;
  RETURN round(p_qty_scaled4 / 10000 * v_g / 1000, 3);
END;
$$;

CREATE FUNCTION ledger.check_poison_permit_headroom(p_tenant_id UUID, p_item_id UUID, p_delta_kg NUMERIC)
RETURNS JSONB
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c RECORD; v_permit RECORD; v_max NUMERIC; v_alert SMALLINT := 80; v_on_hand NUMERIC; v_open_po NUMERIC; v_transit NUMERIC;
  v_total NUMERIC; v_pct NUMERIC; v_sku TEXT;
BEGIN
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
$$;

-- ---------------------------------------------------------------------------
-- §4 Release gate on finalize (own trigger; Pack A's r4_before_document_finalize is left alone)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4r_chem_poison_release_gate()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD; v_cp RECORD; v_addr TEXT;
BEGIN
  IF NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_INVENTORY_COMMERCE') THEN RETURN NEW; END IF;
  FOR r IN SELECT l.item_id, sum(COALESCE(l.base_qty_scaled4, l.quantity_scaled4)) AS qty, i.internal_sku,
                  COALESCE(c.poison_permit_required, false) AS poison
             FROM ledger.document_lines l
             JOIN ledger.items i ON i.tenant_id = l.tenant_id AND i.id = l.item_id
             LEFT JOIN ledger.item_chemical_compliance c ON c.tenant_id = l.tenant_id AND c.item_id = l.item_id
            WHERE l.tenant_id = NEW.tenant_id AND l.document_id = NEW.id AND l.item_id IS NOT NULL
            GROUP BY l.item_id, i.internal_sku, c.poison_permit_required
            ORDER BY l.item_id LOOP
    IF NEW.doc_type IN ('200', '205', '305', '320') THEN
      PERFORM ledger._r4r_chem_gate(NEW.tenant_id, r.item_id, false);
      IF r.poison THEN
        SELECT c.poison_permit_number, c.poison_permit_valid_until INTO v_cp FROM ledger.customers c
         WHERE c.tenant_id = NEW.tenant_id AND c.id = NEW.customer_id;
        IF NOT FOUND OR ledger._r4r_is_blank(v_cp.poison_permit_number) OR v_cp.poison_permit_valid_until IS NULL
           OR v_cp.poison_permit_valid_until < NEW.doc_date THEN
          RAISE EXCEPTION 'POISON_CUSTOMER_PERMIT_INVALID: % needs a customer poison permit valid on % (got %, valid until %)', r.internal_sku,
            NEW.doc_date, v_cp.poison_permit_number, v_cp.poison_permit_valid_until USING ERRCODE = '23514';
        END IF;
      END IF;
    END IF;
    IF r.poison AND NEW.doc_type IN ('500', '600', '700') THEN
      SELECT s.poison_permit_number, s.poison_permit_valid_until INTO v_cp FROM ledger.suppliers s
       WHERE s.tenant_id = NEW.tenant_id AND s.id = NEW.supplier_id;
      IF NOT FOUND OR ledger._r4r_is_blank(v_cp.poison_permit_number) OR v_cp.poison_permit_valid_until IS NULL
         OR v_cp.poison_permit_valid_until < NEW.doc_date THEN
        RAISE EXCEPTION 'POISON_SUPPLIER_PERMIT_INVALID: % needs a supplier poison permit valid on % (got %, valid until %)', r.internal_sku,
          NEW.doc_date, v_cp.poison_permit_number, v_cp.poison_permit_valid_until USING ERRCODE = '23514';
      END IF;
    END IF;
    IF r.poison AND NEW.doc_type IN ('500', '600', '810', '830') AND r.qty > 0 THEN
      PERFORM ledger.check_poison_permit_headroom(NEW.tenant_id, r.item_id, ledger._r4r_item_kg(NEW.tenant_id, r.item_id, r.qty));
    END IF;
  END LOOP;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_chem_poison_release_gate BEFORE UPDATE OF status ON ledger.documents
  FOR EACH ROW WHEN (OLD.status = 'DRAFT' AND NEW.status IN ('PENDING_SHAAM', 'FINALIZED')
                     AND NEW.doc_type IN ('200', '205', '305', '320', '500', '600', '700', '810', '830'))
  EXECUTE FUNCTION ledger.tg_r4r_chem_poison_release_gate();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_r4r_chem_poison_release_gate;

-- ---------------------------------------------------------------------------
-- §5 #77 poison ledger: gap-free own counter, append-only, idempotent posting from finalized documents
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4r_poison_ledger_seq()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('r4r_poison_ledger'), hashtext(NEW.tenant_id::text));
  SELECT COALESCE(max(entry_seq), 0) + 1 INTO NEW.entry_seq FROM ledger.poison_ledger WHERE tenant_id = NEW.tenant_id;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_poison_ledger_seq BEFORE INSERT ON ledger.poison_ledger
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_poison_ledger_seq();
ALTER TABLE ledger.poison_ledger ENABLE ALWAYS TRIGGER trg_r4r_poison_ledger_seq;
CREATE TRIGGER trg_r4r_poison_ledger_append_only BEFORE UPDATE OR DELETE ON ledger.poison_ledger
  FOR EACH ROW EXECUTE FUNCTION ledger._r4r_tg_append_only();
ALTER TABLE ledger.poison_ledger ENABLE ALWAYS TRIGGER trg_r4r_poison_ledger_append_only;

CREATE FUNCTION ledger.r4_post_poison_ledger_for_document(p_tenant_id UUID, p_document_id UUID)
RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE d RECORD; r RECORD; v_n INTEGER := 0; v_kind TEXT; v_cpk TEXT; v_name TEXT; v_addr TEXT; v_permit TEXT; v_until DATE;
BEGIN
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
$$;

CREATE FUNCTION ledger.tg_r4r_poison_ledger_on_finalize()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(NEW.tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    PERFORM ledger.r4_post_poison_ledger_for_document(NEW.tenant_id, NEW.id);
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_r4r_poison_ledger_on_finalize AFTER UPDATE OF status ON ledger.documents
  FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status AND NEW.status = 'FINALIZED') EXECUTE FUNCTION ledger.tg_r4r_poison_ledger_on_finalize();
CREATE TRIGGER trg_r4r_poison_ledger_on_insert AFTER INSERT ON ledger.documents
  FOR EACH ROW WHEN (NEW.status = 'FINALIZED') EXECUTE FUNCTION ledger.tg_r4r_poison_ledger_on_finalize();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_r4r_poison_ledger_on_finalize;
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_r4r_poison_ledger_on_insert;

-- ---------------------------------------------------------------------------
-- §6 WMS segregation (warehouse level; see header)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4r_item_storage_group(p_tenant_id UUID, p_item_id UUID, OUT grp TEXT, OUT is_chem BOOLEAN)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(c.storage_incompatibility_group, 'GENERAL'),
         COALESCE(c.is_hazardous_chemical, false) OR COALESCE(c.storage_incompatibility_group, 'GENERAL') IN ('ACID', 'ALKALI_BLEACH', 'FLAMMABLE')
         OR EXISTS (SELECT 1 FROM ledger.product_compliance_files p WHERE p.tenant_id = p_tenant_id AND p.item_id = p_item_id
                     AND p.product_category IN ('CLEANING', 'CHEMICAL'))
         OR EXISTS (SELECT 1 FROM ledger.item_consumer_labeling k WHERE k.tenant_id = p_tenant_id AND k.item_id = p_item_id
                     AND k.hebrew_label_payload->>'product_category' IN ('CLEANING', 'CHEMICAL'))
    FROM (SELECT 1) one
    LEFT JOIN ledger.item_chemical_compliance c ON c.tenant_id = p_tenant_id AND c.item_id = p_item_id;
$$;

-- returns NULL when the item may sit in a zone, else the rule it breaks
CREATE FUNCTION ledger._r4r_zone_violation(p_zone TEXT, p_incompatible TEXT[], p_grp TEXT, p_is_chem BOOLEAN)
RETURNS TEXT
LANGUAGE sql IMMUTABLE
AS $$
  SELECT CASE
    WHEN (p_grp = 'ACID' AND p_zone = 'ALKALI_BLEACH') OR (p_grp = 'ALKALI_BLEACH' AND p_zone = 'ACID') THEN 'ACID_ALKALI_BLEACH'
    WHEN p_zone = 'FOOD' AND p_is_chem THEN 'CHEMICAL_IN_FOOD_ZONE'
    WHEN p_grp = 'FOOD' AND p_zone IN ('ACID', 'ALKALI_BLEACH', 'FLAMMABLE') THEN 'FOOD_IN_CHEMICAL_ZONE'
    WHEN p_grp = ANY (COALESCE(p_incompatible, '{}')) THEN 'ZONE_EXCLUDES_GROUP'
  END;
$$;

CREATE FUNCTION ledger._r4r_wms_check(p_tenant_id UUID, p_warehouse_id UUID, p_item_id UUID)
RETURNS VOID
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE w RECORD; g RECORD; v_rule TEXT; v_other TEXT;
BEGIN
  SELECT warehouse_code, storage_zone_group, incompatible_with_groups INTO w FROM ledger.warehouses
   WHERE tenant_id = p_tenant_id AND id = p_warehouse_id;
  SELECT * INTO g FROM ledger._r4r_item_storage_group(p_tenant_id, p_item_id);
  v_rule := ledger._r4r_zone_violation(w.storage_zone_group, w.incompatible_with_groups, g.grp, g.is_chem);
  IF v_rule IS NULL AND g.grp IN ('ACID', 'ALKALI_BLEACH') THEN
    -- co-storage: acid next to alkali/bleach releases chlorine
    SELECT i.internal_sku INTO v_other FROM ledger.inventory_stock_balances b
      JOIN ledger.item_chemical_compliance c ON c.tenant_id = b.tenant_id AND c.item_id = b.item_id
      JOIN ledger.items i ON i.tenant_id = b.tenant_id AND i.id = b.item_id
     WHERE b.tenant_id = p_tenant_id AND b.warehouse_id = p_warehouse_id AND b.on_hand_qty_scaled4 > 0
       AND c.storage_incompatibility_group = CASE g.grp WHEN 'ACID' THEN 'ALKALI_BLEACH' ELSE 'ACID' END
     LIMIT 1;
    IF FOUND THEN v_rule := 'ACID_ALKALI_BLEACH_CO_STORAGE with ' || v_other; END IF;
  END IF;
  IF v_rule IS NOT NULL THEN
    RAISE EXCEPTION 'WMS_SEGREGATION_VIOLATION: item % (%) cannot be stored in % (zone %): %', p_item_id, g.grp, w.warehouse_code,
      w.storage_zone_group, v_rule USING ERRCODE = '23514';
  END IF;
END;
$$;

CREATE FUNCTION ledger.tg_inventory_wms_segregation_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_TABLE_NAME = 'inventory_movements' THEN
    IF NEW.qty_delta_scaled4 > 0 THEN PERFORM ledger._r4r_wms_check(NEW.tenant_id, NEW.warehouse_id, NEW.item_id); END IF;
  ELSIF NEW.on_hand_qty_scaled4 > 0
        AND (TG_OP = 'INSERT' OR OLD.on_hand_qty_scaled4 <= 0 OR NEW.warehouse_id IS DISTINCT FROM OLD.warehouse_id
             OR NEW.item_id IS DISTINCT FROM OLD.item_id) THEN
    PERFORM ledger._r4r_wms_check(NEW.tenant_id, NEW.warehouse_id, NEW.item_id);
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER tg_inventory_wms_segregation_guard BEFORE INSERT ON ledger.inventory_movements
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_inventory_wms_segregation_guard();
CREATE TRIGGER tg_inventory_wms_segregation_guard BEFORE INSERT OR UPDATE OF on_hand_qty_scaled4, warehouse_id, item_id
  ON ledger.inventory_stock_balances FOR EACH ROW EXECUTE FUNCTION ledger.tg_inventory_wms_segregation_guard();
ALTER TABLE ledger.inventory_movements ENABLE ALWAYS TRIGGER tg_inventory_wms_segregation_guard;
ALTER TABLE ledger.inventory_stock_balances ENABLE ALWAYS TRIGGER tg_inventory_wms_segregation_guard;

-- a zone change is refused while incompatible stock still sits there (location -> its warehouse's stock; warehouse -> its stock)
CREATE FUNCTION ledger.tg_warehouse_locations_zone_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_wh UUID; v_sku TEXT; v_rule TEXT;
BEGIN
  IF TG_TABLE_NAME = 'warehouses' THEN v_wh := NEW.id; ELSE v_wh := (to_jsonb(NEW)->>'warehouse_id')::uuid; END IF;
  SELECT i.internal_sku, ledger._r4r_zone_violation(NEW.storage_zone_group, NEW.incompatible_with_groups, g.grp, g.is_chem)
    INTO v_sku, v_rule
    FROM ledger.inventory_stock_balances b
    JOIN ledger.items i ON i.tenant_id = b.tenant_id AND i.id = b.item_id
    CROSS JOIN LATERAL ledger._r4r_item_storage_group(b.tenant_id, b.item_id) g
   WHERE b.tenant_id = NEW.tenant_id AND b.warehouse_id = v_wh AND b.on_hand_qty_scaled4 > 0
     AND ledger._r4r_zone_violation(NEW.storage_zone_group, NEW.incompatible_with_groups, g.grp, g.is_chem) IS NOT NULL
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'WMS_INCOMPATIBLE_STOCK_IN_LOCATION: % still holds % (%); zone % refused', TG_TABLE_NAME, v_sku, v_rule, NEW.storage_zone_group
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER tg_warehouse_locations_zone_guard BEFORE UPDATE OF storage_zone_group, incompatible_with_groups ON ledger.warehouse_locations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_warehouse_locations_zone_guard();
CREATE TRIGGER tg_r4r_warehouses_zone_guard BEFORE UPDATE OF storage_zone_group, incompatible_with_groups ON ledger.warehouses
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_warehouse_locations_zone_guard();
ALTER TABLE ledger.warehouse_locations ENABLE ALWAYS TRIGGER tg_warehouse_locations_zone_guard;
ALTER TABLE ledger.warehouses ENABLE ALWAYS TRIGGER tg_r4r_warehouses_zone_guard;

-- ---------------------------------------------------------------------------
-- §7 Annual hazardous-waste report (#90), due 31 March of the following year
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.v_annual_hazardous_waste_report(p_tax_year INTEGER)
RETURNS TABLE (disposal_order_id UUID, disposal_no TEXT, disposal_date DATE, moep_waste_manifest_no TEXT, licensed_disposal_facility_name TEXT,
               disposal_facility_permit_no TEXT, total_hazardous_weight_kg NUMERIC)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_t UUID := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
BEGIN
  PERFORM ledger.require_tenant(v_t);
  RETURN QUERY
  SELECT o.id, o.disposal_no::text, o.disposal_date, o.moep_waste_manifest_no::text, o.licensed_disposal_facility_name::text,
         o.disposal_facility_permit_no::text, o.total_hazardous_weight_kg
    FROM ledger.inventory_disposal_orders o
   WHERE o.tenant_id = v_t AND o.is_hazardous_waste AND o.status = 'POSTED'
     AND o.disposal_date BETWEEN make_date(p_tax_year, 1, 1) AND make_date(p_tax_year, 12, 31)
   ORDER BY o.disposal_date, o.disposal_no;
END;
$$;

CREATE FUNCTION ledger._r4r_hazwaste_completeness(p_tenant_id UUID, p_tax_year INTEGER, p_ids UUID[], p_total NUMERIC)
RETURNS VOID
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_missing INTEGER; v_extra INTEGER; v_total NUMERIC;
BEGIN
  WITH due AS (SELECT o.id, o.total_hazardous_weight_kg AS kg FROM ledger.inventory_disposal_orders o
                WHERE o.tenant_id = p_tenant_id AND o.is_hazardous_waste AND o.status = 'POSTED'
                  AND o.disposal_date BETWEEN make_date(p_tax_year, 1, 1) AND make_date(p_tax_year, 12, 31))
  SELECT (SELECT count(*) FROM due WHERE id <> ALL (COALESCE(p_ids, '{}'))),
         (SELECT count(*) FROM unnest(COALESCE(p_ids, '{}')) x WHERE x NOT IN (SELECT id FROM due)),
         (SELECT COALESCE(sum(kg), 0) FROM due)
    INTO v_missing, v_extra, v_total;
  IF v_missing > 0 OR v_extra > 0 OR v_total IS DISTINCT FROM p_total OR cardinality(p_ids) <> (SELECT count(DISTINCT x) FROM unnest(p_ids) x) THEN
    RAISE EXCEPTION 'HAZWASTE_DISPOSALS_INCOMPLETE: % posted hazardous disposals of % missing, % foreign, filed % kg vs % kg (diff % kg)',
      v_missing, p_tax_year, v_extra, p_total, v_total, p_total - v_total USING ERRCODE = '23514';
  END IF;
END;
$$;

CREATE FUNCTION ledger.tg_hazwaste_filing_completeness()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_rank_old INTEGER; v_rank_new INTEGER;
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.status IN ('SUBMITTED', 'ACKNOWLEDGED') THEN
      RAISE EXCEPTION 'HAZWASTE_FILING_IMMUTABLE: a % filing cannot be deleted', OLD.status USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;
  v_rank_new := array_position(ARRAY['DRAFT', 'VALIDATED', 'SUBMITTED', 'ACKNOWLEDGED'], NEW.status);
  IF TG_OP = 'UPDATE' THEN
    v_rank_old := array_position(ARRAY['DRAFT', 'VALIDATED', 'SUBMITTED', 'ACKNOWLEDGED'], OLD.status);
    IF v_rank_new < v_rank_old THEN
      RAISE EXCEPTION 'HAZWASTE_FILING_STATUS_BACKWARDS: % -> % refused', OLD.status, NEW.status USING ERRCODE = '23514';
    END IF;
    IF OLD.status IN ('SUBMITTED', 'ACKNOWLEDGED')
       AND ((NEW.tax_year, NEW.moep_payload_jsonb, NEW.disposal_order_ids, NEW.total_hazardous_weight_kg, NEW.submission_receipt_ref,
             NEW.submitted_at, NEW.submitted_by, NEW.file_sha256)
            IS DISTINCT FROM (OLD.tax_year, OLD.moep_payload_jsonb, OLD.disposal_order_ids, OLD.total_hazardous_weight_kg,
                              OLD.submission_receipt_ref, OLD.submitted_at, OLD.submitted_by, OLD.file_sha256)
            OR OLD.status = 'ACKNOWLEDGED') THEN
      RAISE EXCEPTION 'HAZWASTE_FILING_IMMUTABLE: a submitted filing only moves to ACKNOWLEDGED' USING ERRCODE = '42501';
    END IF;
  END IF;
  IF NEW.status IN ('SUBMITTED', 'ACKNOWLEDGED') AND ledger._r4r_is_blank(NEW.submission_receipt_ref) THEN
    RAISE EXCEPTION 'HAZWASTE_RECEIPT_REQUIRED: a submitted filing needs the MoEP submission receipt' USING ERRCODE = '23514';
  END IF;
  IF NEW.status IN ('VALIDATED', 'SUBMITTED')
     AND (TG_OP = 'INSERT' OR NEW.status IS DISTINCT FROM OLD.status OR NEW.disposal_order_ids IS DISTINCT FROM OLD.disposal_order_ids
          OR NEW.total_hazardous_weight_kg IS DISTINCT FROM OLD.total_hazardous_weight_kg) THEN
    PERFORM ledger._r4r_hazwaste_completeness(NEW.tenant_id, NEW.tax_year, NEW.disposal_order_ids, NEW.total_hazardous_weight_kg);
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_hazwaste_filing_completeness BEFORE INSERT OR UPDATE OR DELETE ON ledger.hazardous_waste_annual_filings
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_hazwaste_filing_completeness();
ALTER TABLE ledger.hazardous_waste_annual_filings ENABLE ALWAYS TRIGGER trg_hazwaste_filing_completeness;

-- POST /v1/compliance/hazardous-waste/{year}: VALIDATE builds the filing from the report; SUBMIT records the receipt
CREATE FUNCTION ledger.r4_hazwaste_filing_action(p_tenant_id UUID, p_tax_year INTEGER, p_action TEXT, p_submission_receipt_ref TEXT DEFAULT NULL,
                                                 p_file_sha256_hex TEXT DEFAULT NULL)
RETURNS JSONB
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_ids UUID[]; v_total NUMERIC; v_rows JSONB; f RECORD;
BEGIN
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
$$;

-- ---------------------------------------------------------------------------
-- §8 Ownership / grants
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.tg_r4r_chem_compliance_guard()', 'ledger.tg_r4r_sds_versions_append_only()', 'ledger.tg_r4r_sds_versions_sync()',
    'ledger.tg_r4r_formulation_stales_sds()', 'ledger.r4_register_sds_version(uuid,jsonb)', 'ledger.r4_verify_sds_hebrew_label(uuid,uuid)',
    'ledger._r4r_chem_gate(uuid,uuid,boolean)', 'ledger.r4_check_chemical_release(uuid,uuid)', 'ledger.r4_check_chemical_label_render(uuid,uuid)',
    'ledger._r4r_item_kg(uuid,uuid,numeric)', 'ledger.check_poison_permit_headroom(uuid,uuid,numeric)',
    'ledger.tg_r4r_chem_poison_release_gate()', 'ledger.tg_r4r_poison_ledger_seq()', 'ledger.r4_post_poison_ledger_for_document(uuid,uuid)',
    'ledger.tg_r4r_poison_ledger_on_finalize()', 'ledger._r4r_item_storage_group(uuid,uuid)', 'ledger._r4r_zone_violation(text,text[],text,boolean)',
    'ledger._r4r_wms_check(uuid,uuid,uuid)', 'ledger.tg_inventory_wms_segregation_guard()', 'ledger.tg_warehouse_locations_zone_guard()',
    'ledger.v_annual_hazardous_waste_report(integer)', 'ledger._r4r_hazwaste_completeness(uuid,integer,uuid[],numeric)',
    'ledger.tg_hazwaste_filing_completeness()', 'ledger.r4_hazwaste_filing_action(uuid,integer,text,text,text)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.tg_r4r_chem_compliance_guard(), ledger.tg_r4r_sds_versions_append_only(), ledger.tg_r4r_sds_versions_sync(),
  ledger.tg_r4r_formulation_stales_sds(), ledger.tg_r4r_chem_poison_release_gate(), ledger.tg_r4r_poison_ledger_seq(),
  ledger.tg_r4r_poison_ledger_on_finalize(), ledger.tg_inventory_wms_segregation_guard(), ledger.tg_warehouse_locations_zone_guard(),
  ledger.tg_hazwaste_filing_completeness()
  TO il_erp_owner, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.r4_register_sds_version(uuid,jsonb), ledger.r4_verify_sds_hebrew_label(uuid,uuid),
  ledger.r4_check_chemical_release(uuid,uuid), ledger.r4_check_chemical_label_render(uuid,uuid),
  ledger.check_poison_permit_headroom(uuid,uuid,numeric), ledger.v_annual_hazardous_waste_report(integer),
  ledger.r4_post_poison_ledger_for_document(uuid,uuid),
  ledger.r4_hazwaste_filing_action(uuid,integer,text,text,text)
  TO il_erp_tier3_post;

DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT p.oid::regprocedure AS sig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND has_function_privilege('public', p.oid, 'EXECUTE') LOOP
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', r.sig);
  END LOOP;
END $$;
