-- ============================================================================
-- 0072 — Ring 4 v1.4 regulatory appendix: REG-16 Standards reform (#71 product_compliance_files, #72 importer_commitment_letters,
--        #95 product_compliance_shipments, #97 approved_standards_labs, tenants.standards_breach_of_trust_until;
--        spec §5.2 #3, torture test §5.3 #47)
--
-- Owns:
--   tg_product_compliance_active_lab_guard   (#71 BEFORE)  STANDARDS_LAB_INACTIVE_OR_CODE_MISMATCH (spec code), code 65, matam,
--                                                          declarations, breach-of-trust, formulation/standard change -> NEEDS_RENEWAL
--   tg_approved_lab_deactivation_invalidate  (#97 AFTER)   lab true->false => every affected file REQUIRES_RECERTIFICATION, audit_ready=false
--   trg_r4r_commitment_letter_guard          (#72 BEFORE)  ISSUED needs ACTIVE files + finalized purchase source docs; ISSUED is frozen
--   trg_r4r_group4_consumer_sale_guard       (documents BEFORE UPDATE OF status) STANDARDS_GROUP4_CONSUMER_SALE_BLOCKED
--   ledger.r4_check_compliance_readiness(tenant, item, as_of)           the gate Pack A (finalize 500) / Pack B (import case
--   ledger.r4_check_document_compliance_readiness(tenant, document_id)   IN_TRANSIT / CLEARED_PROVISIONAL) call
--   ledger.v_standards_distribution_channels(item, import_case, from, to)
--   ledger.r4_standards_audit_manifest(tenant, item, import_case, from, to)  -> STANDARDS_AUDIT_PACKAGE_INCOMPLETE
-- Shared objects touched: one new trigger on ledger.documents (core table) — merge hazard, listed in the report.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- §1 #71 guard (spec name). Every lab / route rule is enforced when the row is (or becomes) ACTIVE.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_product_compliance_active_lab_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_lab RECORD; v_breach DATE; v_code65 BOOLEAN;
BEGIN
  -- (ב) a formulation / standard change invalidates the evidence: back to NEEDS_RENEWAL, out of the audit package
  IF TG_OP = 'UPDATE' AND (NEW.formulation_version IS DISTINCT FROM OLD.formulation_version
                           OR NEW.official_standard_no IS DISTINCT FROM OLD.official_standard_no) THEN
    IF OLD.status = 'ACTIVE' AND NEW.status = 'ACTIVE' THEN NEW.status := 'NEEDS_RENEWAL'; END IF;
    NEW.audit_ready := false;
  END IF;
  v_code65 := COALESCE(NEW.eu_code_65_used, false) OR NEW.customs_exemption_code IS NOT DISTINCT FROM '65';
  -- (1) group 1 can never use code 65 (the CHECK says the same; the trigger names the rule first)
  IF NEW.import_group = 1 AND v_code65 THEN
    RAISE EXCEPTION 'STANDARDS_GROUP1_CODE65_FORBIDDEN: group 1 products cannot be released under customs code 65' USING ERRCODE = '23514';
  END IF;
  -- (ד) breach of trust closes code 65 for groups 2-3 as well
  IF v_code65 AND NEW.status IN ('ACTIVE', 'NEEDS_RENEWAL') THEN
    SELECT standards_breach_of_trust_until INTO v_breach FROM ledger.tenants WHERE id = NEW.tenant_id;
    IF v_breach IS NOT NULL AND v_breach >= CURRENT_DATE THEN
      RAISE EXCEPTION 'STANDARDS_BREACH_OF_TRUST_BLOCKED: the code-65 route is closed to this importer until %', v_breach
        USING ERRCODE = '23514';
    END IF;
  END IF;
  IF NEW.status IS DISTINCT FROM 'ACTIVE' AND NOT COALESCE(NEW.audit_ready, false) THEN RETURN NEW; END IF;

  IF NEW.compliance_route IN ('ISRAELI', 'CASSIS')
     AND (NEW.importer_declaration_kind IS NULL OR NEW.importer_declaration_kind NOT IN ('2V_A', '2V_B')
          OR NEW.importer_declaration_attachment_id IS NULL OR NEW.israeli_or_cassis_test_cert_id IS NULL) THEN
    RAISE EXCEPTION 'STANDARDS_IMPORTER_DECLARATION_INVALID: % route needs a 2V_A / 2V_B declaration, its attachment and the test certificate (got %)',
      NEW.compliance_route, NEW.importer_declaration_kind USING ERRCODE = '23514';
  END IF;
  IF NEW.compliance_route = 'EU' AND (NEW.importer_declaration_kind IS DISTINCT FROM '2V_B1' OR NEW.importer_declaration_attachment_id IS NULL) THEN
    RAISE EXCEPTION 'STANDARDS_IMPORTER_DECLARATION_INVALID: EU route needs a 2V_B1 declaration and its attachment (got %)', NEW.importer_declaration_kind
      USING ERRCODE = '23514';
  END IF;
  IF NEW.import_group = 1 AND NEW.compliance_route IN ('ISRAELI', 'CASSIS', 'EU') AND ledger._r4r_is_blank(NEW.matam_approval_ref) THEN
    RAISE EXCEPTION 'STANDARDS_MATAM_REF_REQUIRED: group 1 needs a non-blank matam approval reference' USING ERRCODE = '23514';
  END IF;
  -- (א) group 1 EU_NO_CODE_65: the lab must exist, be active and carry the same approver code
  IF NEW.import_group = 1 AND NEW.compliance_route = 'EU' THEN
    IF NEW.lab_test_cert_attachment_id IS NULL THEN
      RAISE EXCEPTION 'STANDARDS_LAB_CERT_REQUIRED: group 1 EU route needs the lab test certificate' USING ERRCODE = '23514';
    END IF;
    SELECT is_active, approver_code INTO v_lab FROM ledger.approved_standards_labs WHERE id = NEW.approved_lab_id;
    IF NOT FOUND OR NOT COALESCE(v_lab.is_active, false) OR v_lab.approver_code IS DISTINCT FROM NEW.eu_group1_approver_code THEN
      RAISE EXCEPTION 'STANDARDS_LAB_INACTIVE_OR_CODE_MISMATCH: lab % (active %, approver %) vs file approver %', NEW.approved_lab_id,
        v_lab.is_active, v_lab.approver_code, NEW.eu_group1_approver_code USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER tg_product_compliance_active_lab_guard BEFORE INSERT OR UPDATE ON ledger.product_compliance_files
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_product_compliance_active_lab_guard();
ALTER TABLE ledger.product_compliance_files ENABLE ALWAYS TRIGGER tg_product_compliance_active_lab_guard;

-- #97 is global; deactivating a lab invalidates every tenant's dependent files at once (guard role bypasses RLS)
CREATE FUNCTION ledger.tg_approved_lab_deactivation_invalidate()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  UPDATE ledger.product_compliance_files
     SET status = 'REQUIRES_RECERTIFICATION', audit_ready = false
   WHERE approved_lab_id = NEW.id AND status IN ('ACTIVE', 'NEEDS_RENEWAL');
  RETURN NULL;
END;
$$;
CREATE TRIGGER tg_approved_lab_deactivation_invalidate AFTER UPDATE OF is_active ON ledger.approved_standards_labs
  FOR EACH ROW WHEN (OLD.is_active AND NOT NEW.is_active) EXECUTE FUNCTION ledger.tg_approved_lab_deactivation_invalidate();
ALTER TABLE ledger.approved_standards_labs ENABLE ALWAYS TRIGGER tg_approved_lab_deactivation_invalidate;

-- ---------------------------------------------------------------------------
-- §2 #72 B2B importer commitment letters
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4r_commitment_letter_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_bad UUID; v_kind TEXT;
BEGIN
  IF TG_OP = 'UPDATE' AND OLD.status IN ('ISSUED', 'REVOKED') THEN
    IF OLD.status = 'REVOKED' OR NEW.status <> 'REVOKED'
       OR (NEW.customer_id, NEW.compliance_file_ids, NEW.purchase_source_doc_ids, NEW.valid_from, NEW.valid_until, NEW.signed_pdf_storage_uri,
           NEW.pdf_sha256, NEW.issued_by, NEW.issued_at)
          IS DISTINCT FROM (OLD.customer_id, OLD.compliance_file_ids, OLD.purchase_source_doc_ids, OLD.valid_from, OLD.valid_until,
                            OLD.signed_pdf_storage_uri, OLD.pdf_sha256, OLD.issued_by, OLD.issued_at) THEN
      RAISE EXCEPTION 'STANDARDS_COMMITMENT_IMMUTABLE: an % letter can only be revoked', OLD.status USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.status = 'ISSUED' THEN
    IF cardinality(COALESCE(NEW.purchase_source_doc_ids, '{}')) = 0 THEN
      RAISE EXCEPTION 'STANDARDS_COMMITMENT_SOURCE_DOCS_REQUIRED: an issued letter lists the purchase source documents' USING ERRCODE = '23514';
    END IF;
    SELECT customer_kind INTO v_kind FROM ledger.customers WHERE tenant_id = NEW.tenant_id AND id = NEW.customer_id;
    IF v_kind IN ('B2C_PRIVATE', 'TOURIST') THEN
      RAISE EXCEPTION 'STANDARDS_COMMITMENT_B2B_ONLY: commitment letters are issued to business customers (got %)', v_kind USING ERRCODE = '23514';
    END IF;
    SELECT f INTO v_bad FROM unnest(NEW.compliance_file_ids) f
     WHERE NOT EXISTS (SELECT 1 FROM ledger.product_compliance_files p WHERE p.tenant_id = NEW.tenant_id AND p.id = f AND p.status = 'ACTIVE'
                          AND p.import_group <> 4)
     LIMIT 1;
    IF FOUND THEN
      RAISE EXCEPTION 'STANDARDS_COMMITMENT_FILE_INVALID: compliance file % is not an ACTIVE, consumer-marketable (group 1-3) file of this tenant', v_bad USING ERRCODE = '23514';
    END IF;
    SELECT d INTO v_bad FROM unnest(NEW.purchase_source_doc_ids) d
     WHERE NOT EXISTS (SELECT 1 FROM ledger.documents x WHERE x.tenant_id = NEW.tenant_id AND x.id = d AND x.status = 'FINALIZED'
                         AND x.doc_type IN ('500', '600', '700'))
     LIMIT 1;
    IF FOUND THEN
      RAISE EXCEPTION 'STANDARDS_COMMITMENT_SOURCE_DOC_INVALID: % is not a finalized purchase document of this tenant', v_bad USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_commitment_letter_guard BEFORE INSERT OR UPDATE ON ledger.importer_commitment_letters
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_commitment_letter_guard();
ALTER TABLE ledger.importer_commitment_letters ENABLE ALWAYS TRIGGER trg_r4r_commitment_letter_guard;

-- ---------------------------------------------------------------------------
-- §3 Group 4 (not consumer-marketable) may never be sold to a consumer / POS
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4r_group4_consumer_sale_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_consumer BOOLEAN; v_sku TEXT;
BEGIN
  SELECT NEW.customer_id IS NULL OR c.customer_kind IN ('B2C_PRIVATE', 'TOURIST') OR COALESCE(c.is_walkin_b2c_pool, false)
    INTO v_consumer
    FROM (SELECT 1) one LEFT JOIN ledger.customers c ON c.tenant_id = NEW.tenant_id AND c.id = NEW.customer_id;
  IF NOT v_consumer THEN RETURN NEW; END IF;
  SELECT i.internal_sku INTO v_sku
    FROM ledger.document_lines l
    JOIN ledger.items i ON i.tenant_id = l.tenant_id AND i.id = l.item_id
   WHERE l.tenant_id = NEW.tenant_id AND l.document_id = NEW.id
     AND EXISTS (SELECT 1 FROM ledger.product_compliance_files p
                  WHERE p.tenant_id = l.tenant_id AND p.item_id = l.item_id AND p.import_group = 4
                    AND (p.valid_until IS NULL OR p.valid_until >= NEW.doc_date))
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'STANDARDS_GROUP4_CONSUMER_SALE_BLOCKED: % is import group 4 (not consumer-marketable) and cannot go on a consumer % document',
      v_sku, NEW.doc_type USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_group4_consumer_sale_guard BEFORE UPDATE OF status ON ledger.documents
  FOR EACH ROW WHEN (OLD.status = 'DRAFT' AND NEW.status IN ('PENDING_SHAAM', 'FINALIZED')
                     AND NEW.doc_type IN ('200', '205', '305', '310', '320'))
  EXECUTE FUNCTION ledger.tg_r4r_group4_consumer_sale_guard();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_r4r_group4_consumer_sale_guard;

-- ---------------------------------------------------------------------------
-- §4 Readiness gate (Pack A: finalize_document(500); Pack B: transition_import_case_status IN_TRANSIT / CLEARED_PROVISIONAL)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_check_compliance_readiness(p_tenant_id UUID, p_item_id UUID, p_as_of DATE DEFAULT CURRENT_DATE)
RETURNS UUID
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_id UUID; v_status TEXT; v_sku TEXT;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT p.id INTO v_id FROM ledger.product_compliance_files p
   WHERE p.tenant_id = p_tenant_id AND p.item_id = p_item_id AND p.status = 'ACTIVE'
     AND p.valid_from <= p_as_of AND (p.valid_until IS NULL OR p.valid_until >= p_as_of)
   ORDER BY p.valid_from DESC LIMIT 1;
  IF v_id IS NULL THEN
    SELECT i.internal_sku INTO v_sku FROM ledger.items i WHERE i.tenant_id = p_tenant_id AND i.id = p_item_id;
    SELECT string_agg(DISTINCT p.status, ',') INTO v_status FROM ledger.product_compliance_files p
     WHERE p.tenant_id = p_tenant_id AND p.item_id = p_item_id;
    RAISE EXCEPTION 'STANDARDS_COMPLIANCE_NOT_READY: item % has no ACTIVE compliance file valid on % (files: %)', v_sku, p_as_of,
      COALESCE(v_status, 'none') USING ERRCODE = '23514';
  END IF;
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.r4_check_document_compliance_readiness(p_tenant_id UUID, p_document_id UUID)
RETURNS VOID
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  FOR r IN SELECT DISTINCT l.item_id, d.doc_date FROM ledger.document_lines l
             JOIN ledger.documents d ON d.tenant_id = l.tenant_id AND d.id = l.document_id
            WHERE l.tenant_id = p_tenant_id AND l.document_id = p_document_id AND l.item_id IS NOT NULL LOOP
    PERFORM ledger.r4_check_compliance_readiness(p_tenant_id, r.item_id, r.doc_date);
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------------------
-- §5 Audit package: distribution channels + manifest (the gateway zips the attachments it lists)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.v_standards_distribution_channels(p_item_id UUID, p_import_case_id UUID, p_from DATE, p_to DATE)
RETURNS TABLE (document_id UUID, doc_type TEXT, doc_no TEXT, doc_date DATE, customer_id UUID, customer_name TEXT, customer_kind TEXT,
               address_he TEXT, quantity NUMERIC)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_t UUID := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
BEGIN
  PERFORM ledger.require_tenant(v_t);
  RETURN QUERY
  SELECT d.id, d.doc_type::text, d.doc_no::text, d.doc_date, d.customer_id, COALESCE(d.snapshot_name, c.legal_name)::text, c.customer_kind,
         concat_ws(', ', NULLIF(concat_ws(' ', COALESCE(d.snapshot_street, a.street), COALESCE(d.snapshot_house_no, a.house_no)), ''),
                   COALESCE(d.snapshot_city, a.city))::text,
         sum(COALESCE(l.base_qty_scaled4, l.quantity_scaled4))::numeric / 10000
    FROM ledger.documents d
    JOIN ledger.document_lines l ON l.tenant_id = d.tenant_id AND l.document_id = d.id
    LEFT JOIN ledger.customers c ON c.tenant_id = d.tenant_id AND c.id = d.customer_id
    LEFT JOIN LATERAL (SELECT * FROM ledger.customer_addresses ca WHERE ca.tenant_id = d.tenant_id AND ca.customer_id = d.customer_id
                        ORDER BY ca.is_default DESC NULLS LAST, ca.id LIMIT 1) a ON true
   WHERE d.tenant_id = v_t AND d.status = 'FINALIZED' AND d.doc_type IN ('200', '205', '305', '310', '320')
     AND d.doc_date BETWEEN p_from AND p_to AND l.item_id = p_item_id
     AND (p_import_case_id IS NULL OR l.import_case_id = p_import_case_id)
   GROUP BY d.id, d.doc_type, d.doc_no, d.doc_date, d.customer_id, d.snapshot_name, c.legal_name, c.customer_kind,
            d.snapshot_street, d.snapshot_house_no, d.snapshot_city, a.street, a.house_no, a.city
   ORDER BY d.doc_date, d.doc_no;
END;
$$;

CREATE FUNCTION ledger.r4_standards_audit_manifest(p_tenant_id UUID, p_item_id UUID, p_import_case_id UUID, p_from DATE, p_to DATE)
RETURNS JSONB
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_t0 TIMESTAMPTZ := clock_timestamp();
  f RECORD;
  v_missing TEXT[] := '{}';
  v_files JSONB := '[]'; v_ship JSONB; v_letters JSONB; v_dist JSONB;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  SELECT * INTO f FROM ledger.product_compliance_files p
   WHERE p.tenant_id = p_tenant_id AND p.item_id = p_item_id AND p.status = 'ACTIVE' AND p.audit_ready
   ORDER BY p.valid_from DESC LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'STANDARDS_AUDIT_PACKAGE_INCOMPLETE: no ACTIVE audit_ready compliance file for item %', p_item_id USING ERRCODE = '23514';
  END IF;
  -- attachments of the file (label photo, conformity evidence, Hebrew label are CHECK-guaranteed by audit_ready)
  SELECT COALESCE(jsonb_agg(jsonb_build_object('path', x.path, 'attachment_id', x.att) ORDER BY x.path), '[]') INTO v_files
    FROM (VALUES ('compliance/product_label_photo', f.product_label_photo_attachment_id),
                 ('compliance/conformity_evidence', f.conformity_evidence_attachment_id),
                 ('compliance/hebrew_label', f.hebrew_label_attachment_id),
                 ('compliance/lab_test_certificate', f.lab_test_cert_attachment_id),
                 ('compliance/importer_declaration', f.importer_declaration_attachment_id),
                 ('compliance/doc_or_alternative', f.doc_or_alternative_attachment_id),
                 ('compliance/eu_free_circulation_evidence', f.eu_free_circulation_evidence_attachment_id),
                 ('compliance/eu_doc', f.doc_file_attachment_id),
                 ('compliance/producer_declaration', f.producer_declaration_attachment_id)) x(path, att)
   WHERE x.att IS NOT NULL;
  IF f.import_group = 1 AND f.compliance_route = 'EU' AND f.lab_test_cert_attachment_id IS NULL THEN v_missing := v_missing || text 'lab_test_certificate'; END IF;
  IF f.compliance_route IN ('ISRAELI','CASSIS','EU','TRADITIONAL_DECLARATION') AND f.importer_declaration_attachment_id IS NULL THEN
    v_missing := v_missing || text 'importer_declaration';
  END IF;
  IF f.import_group = 2 AND f.compliance_route = 'EU' AND f.doc_or_alternative_attachment_id IS NULL THEN v_missing := v_missing || text 'doc_or_alternative'; END IF;

  SELECT COALESCE(jsonb_agg(jsonb_build_object('import_case_id', s.import_case_id, 'import_no', ic.import_no,
           'commercial_invoice_attachment_id', s.commercial_invoice_attachment_id, 'bl_awb_attachment_id', s.bl_awb_attachment_id,
           'import_declaration_attachment_id', s.import_declaration_attachment_id) ORDER BY ic.import_no), '[]')
    INTO v_ship
    FROM ledger.product_compliance_shipments s
    JOIN ledger.import_cases ic ON ic.tenant_id = s.tenant_id AND ic.id = s.import_case_id
   WHERE s.tenant_id = p_tenant_id AND s.compliance_file_id = f.id AND (p_import_case_id IS NULL OR s.import_case_id = p_import_case_id);
  IF jsonb_array_length(v_ship) = 0 THEN v_missing := v_missing || text 'shipments'; END IF;

  SELECT COALESCE(jsonb_agg(jsonb_build_object('letter_id', l.id, 'customer_id', l.customer_id, 'signed_pdf_storage_uri', l.signed_pdf_storage_uri,
           'purchase_source_docs', (SELECT jsonb_agg(jsonb_build_object('path', 'purchase_source_docs/' || x.doc_type || '-' || x.doc_no,
                                                                        'document_id', x.id) ORDER BY x.doc_no)
                                      FROM ledger.documents x WHERE x.tenant_id = l.tenant_id AND x.id = ANY (l.purchase_source_doc_ids)))
           ORDER BY l.issued_at), '[]')
    INTO v_letters
    FROM ledger.importer_commitment_letters l
   WHERE l.tenant_id = p_tenant_id AND l.status = 'ISSUED' AND f.id = ANY (l.compliance_file_ids);

  SELECT COALESCE(jsonb_agg(to_jsonb(dc)), '[]') INTO v_dist FROM ledger.v_standards_distribution_channels(p_item_id, p_import_case_id, p_from, p_to) dc;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_dist) x WHERE x->>'customer_kind' NOT IN ('B2C_PRIVATE','TOURIST'))
     AND jsonb_array_length(v_letters) = 0 THEN
    v_missing := v_missing || text 'commitment_letters';   -- sold to a business customer without a #72 letter
  END IF;

  IF cardinality(v_missing) > 0 THEN
    RAISE EXCEPTION 'STANDARDS_AUDIT_PACKAGE_INCOMPLETE: %', array_to_string(v_missing, ', ') USING ERRCODE = '23514';
  END IF;
  RETURN jsonb_build_object('item_id', p_item_id, 'compliance_file_id', f.id, 'model_family_code', f.model_family_code,
    'import_group', f.import_group, 'compliance_route', f.compliance_route, 'files', v_files, 'shipments', v_ship,
    'commitment_letters', v_letters, 'distribution_channels', v_dist,
    'build_ms', round(EXTRACT(EPOCH FROM clock_timestamp() - v_t0) * 1000));
END;
$$;

-- ---------------------------------------------------------------------------
-- §6 Ownership / grants
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.tg_product_compliance_active_lab_guard()', 'ledger.tg_approved_lab_deactivation_invalidate()',
    'ledger.tg_r4r_commitment_letter_guard()', 'ledger.tg_r4r_group4_consumer_sale_guard()',
    'ledger.r4_check_compliance_readiness(uuid,uuid,date)', 'ledger.r4_check_document_compliance_readiness(uuid,uuid)',
    'ledger.v_standards_distribution_channels(uuid,uuid,date,date)', 'ledger.r4_standards_audit_manifest(uuid,uuid,uuid,date,date)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.tg_product_compliance_active_lab_guard(), ledger.tg_approved_lab_deactivation_invalidate(),
  ledger.tg_r4r_commitment_letter_guard(), ledger.tg_r4r_group4_consumer_sale_guard()
  TO il_erp_owner, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.r4_check_compliance_readiness(uuid,uuid,date), ledger.r4_check_document_compliance_readiness(uuid,uuid),
  ledger.v_standards_distribution_channels(uuid,uuid,date,date), ledger.r4_standards_audit_manifest(uuid,uuid,uuid,date,date)
  TO il_erp_tier3_post;

DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT p.oid::regprocedure AS sig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND has_function_privilege('public', p.oid, 'EXECUTE') LOOP
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', r.sig);
  END LOOP;
END $$;
