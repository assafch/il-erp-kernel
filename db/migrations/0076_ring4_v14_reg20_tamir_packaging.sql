-- ============================================================================
-- 0076 — Ring 4 v1.4 regulatory appendix: REG-20 Packaging Law / Tamir
--        (#67 tmir_product_families, #68 tmir_tariff_versions, #86 item_packaging_sheets, #87 tenant_tamir_profiles,
--         #88 tamir_filings, #94 packaging_exemption_tracking, #96 packaging_reduced_conversion_factors;
--         spec §5.2 #7, torture test §5.3 #51)
--
-- Owns:
--   ledger.r4_tamir_fee_agorot(weight_grams, base_tariff_agorot_per_kg, eco_bonus_malus_bps)    the eco-modulated fee formula
--   ledger.r4_resolve_tamir_tariff(year, method, family, stream, material, eco_cat, grade, recycled_pct)
--   ledger.r4_set_tamir_profile(tenant, payload) / r4_register_packaging_sheet(tenant, payload)
--   ledger.r4_register_reduced_conversion_factor(tenant, payload)
--   ledger.r4_refresh_packaging_exemption(tenant, tax_year, as_of)   #94 tracker; Pack A's on_document_finalized may call it
--   ledger.v_tamir_packaging_report(tenant, from, to, filing_period)  the 5-sheet TAMIR_RECOGNIZED_BODY_XLSX_V2026_1 payload
--   ledger.r4_tamir_template_v2026_1()                                pinned sheet / column mapping (spec §5.2 #7 table)
--   ledger.r4_prepare_tamir_filing(tenant, year, period) / r4_advance_tamir_filing(tenant, filing_id, status, cpa)
--   friendly-error triggers on #86 / #87 / #88 / #94 (fire before the CHECKs, so the TAMIR_* code wins)
-- Not seeded: the official A.1..Z.10 family catalogue and the yearly tariff are not available offline — no invented values.
-- Not owned: the documents FINALIZED trigger the spec mentions for #94 (Pack A owns finalize_document / on_document_finalized);
--            Pack A calls ledger.r4_refresh_packaging_exemption() from its hook instead.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- §1 Fee formula and tariff resolution
-- ---------------------------------------------------------------------------
-- fee_agorot = ROUND_HALF_UP(weight_grams * base_tariff_agorot_per_kg * (10000 + bps) / (1000 * 10000))
-- NUMERIC round() is half-away-from-zero; every factor is >= 0 (bps >= -5000), so it is ROUND_HALF_UP.
CREATE FUNCTION ledger.r4_tamir_fee_agorot(p_weight_grams NUMERIC, p_base_tariff_agorot_per_kg BIGINT, p_eco_bonus_malus_bps INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $$
BEGIN
  IF p_weight_grams IS NULL OR p_base_tariff_agorot_per_kg IS NULL OR p_eco_bonus_malus_bps IS NULL
     OR p_weight_grams < 0 OR p_base_tariff_agorot_per_kg < 0 OR p_eco_bonus_malus_bps NOT BETWEEN -5000 AND 10000 THEN
    RAISE EXCEPTION 'TAMIR_FEE_ARGS_INVALID: weight %, tariff %, bps %', p_weight_grams, p_base_tariff_agorot_per_kg, p_eco_bonus_malus_bps
      USING ERRCODE = '22023';
  END IF;
  RETURN round(p_weight_grams * p_base_tariff_agorot_per_kg * (10000 + p_eco_bonus_malus_bps) / 10000000.0)::bigint;
END;
$$;

-- Tariff row for one packaging line. A family-specific row beats the generic (family_code IS NULL) row.
-- Eco-modulation: a bonus (bps < 0) is granted only when recycled_content_pct >= min_recycled_content_pct;
-- a malus (bps > 0) always applies (spec §5.2 #7 "ולעמידה ב-recycled_content_pct >= min_recycled_content_pct").
CREATE FUNCTION ledger.r4_resolve_tamir_tariff(p_tax_year INTEGER, p_method TEXT, p_family_code TEXT, p_stream TEXT,
                                               p_material_type TEXT, p_eco_category TEXT, p_grade TEXT, p_recycled_pct INTEGER)
RETURNS TABLE (tariff_id UUID, base_tariff_agorot_per_kg BIGINT, eco_bonus_malus_bps INTEGER)
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v RECORD;
BEGIN
  SELECT tv.id, tv.base_tariff_agorot_per_kg, tv.eco_bonus_malus_bps, tv.min_recycled_content_pct INTO v
    FROM ledger.tmir_tariff_versions tv
   WHERE tv.tax_year = p_tax_year AND tv.method = p_method AND tv.stream = p_stream AND tv.material_type = p_material_type
     AND tv.eco_modulation_category = p_eco_category AND tv.recyclability_grade = p_grade
     AND (tv.family_code = p_family_code OR tv.family_code IS NULL)
   ORDER BY (tv.family_code IS NULL), tv.id
   LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'TAMIR_TARIFF_VERSION_MISSING: no % tariff for year %, family %, stream %, material %, eco %, grade %',
      p_method, p_tax_year, p_family_code, p_stream, p_material_type, p_eco_category, p_grade USING ERRCODE = '23514';
  END IF;
  tariff_id := v.id;
  base_tariff_agorot_per_kg := v.base_tariff_agorot_per_kg;
  eco_bonus_malus_bps := CASE WHEN v.eco_bonus_malus_bps < 0 AND COALESCE(p_recycled_pct, 0) < v.min_recycled_content_pct
                              THEN 0 ELSE v.eco_bonus_malus_bps END;
  RETURN NEXT;
END;
$$;

-- items.base_uom (free text, default 'יחידה') -> #96 unit_kind
CREATE FUNCTION ledger._r4r_tamir_unit_kind(p_uom TEXT)
RETURNS TEXT
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT CASE upper(btrim(COALESCE(p_uom, '')))
           WHEN 'L' THEN 'LITER' WHEN 'LTR' THEN 'LITER' WHEN 'LITER' THEN 'LITER' WHEN 'ליטר' THEN 'LITER'
           WHEN 'KG' THEN 'KG' WHEN 'ק"ג' THEN 'KG' WHEN 'קג' THEN 'KG'
           WHEN 'PACK' THEN 'PACK' WHEN 'אריזה' THEN 'PACK'
           WHEN 'CARTON' THEN 'CARTON' WHEN 'קרטון' THEN 'CARTON'
           ELSE 'UNIT' END
$$;

-- ---------------------------------------------------------------------------
-- §2 Friendly-error triggers (BEFORE triggers fire before CHECK constraints)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4r_packaging_sheet_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_fam RECORD; v_billing TEXT;
BEGIN
  IF NEW.is_reusable IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'TAMIR_REUSABLE_FORBIDDEN: item_packaging_sheets holds single-use packaging only (Packaging Law 2011)'
      USING ERRCODE = '23514';
  END IF;
  SELECT stream, is_active INTO v_fam FROM ledger.tmir_product_families WHERE family_code = NEW.tmir_family_code;
  IF FOUND THEN
    IF NOT v_fam.is_active THEN
      RAISE EXCEPTION 'TAMIR_FAMILY_INACTIVE: family % is not active', NEW.tmir_family_code USING ERRCODE = '23514';
    END IF;
    v_billing := CASE WHEN NEW.level = 'TRANSPORT' THEN 'COMMERCIAL' ELSE NEW.stream END;
    IF v_fam.stream <> v_billing THEN
      RAISE EXCEPTION 'TAMIR_FAMILY_STREAM_MISMATCH: family % is %, but this % sheet bills to %',
        NEW.tmir_family_code, v_fam.stream, NEW.level, v_billing USING ERRCODE = '23514';
    END IF;
  END IF;  -- unknown family: the FK reports it
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_packaging_sheet_guard BEFORE INSERT OR UPDATE ON ledger.item_packaging_sheets
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_packaging_sheet_guard();
ALTER TABLE ledger.item_packaging_sheets ENABLE ALWAYS TRIGGER trg_r4r_packaging_sheet_guard;

CREATE FUNCTION ledger.tg_r4r_tamir_profile_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_first SMALLINT;
BEGIN
  IF NEW.household_method = 'TURNOVER' AND NEW.reporting_year = NEW.first_reporting_year THEN
    RAISE EXCEPTION 'TAMIR_FIRST_YEAR_TURNOVER_BLOCKED: the turnover method is not allowed in the first reporting year %', NEW.reporting_year
      USING ERRCODE = '23514';
  END IF;
  IF NEW.household_method = 'TURNOVER' AND NEW.reporting_year >= 2027 AND (NEW.reporting_year - 2027) % 5 = 0 THEN
    RAISE EXCEPTION 'TAMIR_RESET_YEAR_TURNOVER_BLOCKED: % is a five-year detailed reset year', NEW.reporting_year USING ERRCODE = '23514';
  END IF;
  IF NEW.local_turnover_agorot > 4000000000 AND NEW.household_method <> 'DETAILED' THEN
    RAISE EXCEPTION 'TAMIR_DETAILED_REQUIRED_OVER_40M: local turnover above 40M ILS requires the DETAILED method (got %)', NEW.household_method
      USING ERRCODE = '23514';
  END IF;
  IF NEW.household_method = 'TURNOVER' AND NEW.prior_year_packaging_tons >= 300 THEN
    RAISE EXCEPTION 'TAMIR_TURNOVER_TONNAGE_EXCEEDED: the turnover method needs prior-year packaging below 300 t (got %)', NEW.prior_year_packaging_tons
      USING ERRCODE = '23514';
  END IF;
  -- a tenant has one first reporting year: a later profile cannot move it to dodge the first-year block
  SELECT p.first_reporting_year INTO v_first FROM ledger.tenant_tamir_profiles p
   WHERE p.tenant_id = NEW.tenant_id AND p.id <> NEW.id AND p.first_reporting_year <> NEW.first_reporting_year LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'TAMIR_FIRST_YEAR_INCONSISTENT: first_reporting_year % differs from % on the tenant''s other profiles',
      NEW.first_reporting_year, v_first USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_tamir_profile_guard BEFORE INSERT OR UPDATE ON ledger.tenant_tamir_profiles
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_tamir_profile_guard();
ALTER TABLE ledger.tenant_tamir_profiles ENABLE ALWAYS TRIGGER trg_r4r_tamir_profile_guard;

CREATE FUNCTION ledger._r4r_tamir_status_rank(p TEXT)
RETURNS INTEGER
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$ SELECT CASE p WHEN 'DRAFT' THEN 0 WHEN 'PENDING' THEN 1 WHEN 'SUBMITTED' THEN 2 WHEN 'CPA_AUDITED_FILED' THEN 3 END $$;

CREATE FUNCTION ledger.tg_r4r_tamir_filing_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF ledger._r4r_tamir_status_rank(OLD.status) >= 2 THEN
      RAISE EXCEPTION 'TAMIR_FILING_IMMUTABLE: a % filing cannot be deleted', OLD.status USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW.due_date IS NULL THEN
    NEW.due_date := CASE NEW.filing_period WHEN 'H1' THEN make_date(NEW.reporting_year, 7, 31)
                                           WHEN 'H2' THEN make_date(NEW.reporting_year + 1, 1, 31)
                                           WHEN 'ANNUAL_AUDITED' THEN make_date(NEW.reporting_year + 1, 4, 30) END;
  END IF;
  IF TG_OP = 'INSERT' AND COALESCE(NEW.status, 'DRAFT') NOT IN ('DRAFT', 'PENDING') THEN
    RAISE EXCEPTION 'TAMIR_FILING_STATUS_INVALID: a filing is created as DRAFT or PENDING (got %)', NEW.status USING ERRCODE = '23514';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF (NEW.tenant_id, NEW.reporting_year, NEW.filing_period) IS DISTINCT FROM (OLD.tenant_id, OLD.reporting_year, OLD.filing_period) THEN
      RAISE EXCEPTION 'TAMIR_FILING_IMMUTABLE: tenant / year / period of a filing cannot change' USING ERRCODE = '42501';
    END IF;
    IF ledger._r4r_tamir_status_rank(NEW.status) < ledger._r4r_tamir_status_rank(OLD.status) THEN
      RAISE EXCEPTION 'TAMIR_FILING_STATUS_INVALID: % -> % goes backwards', OLD.status, NEW.status USING ERRCODE = '23514';
    END IF;
    IF ledger._r4r_tamir_status_rank(OLD.status) >= 2
       AND NOT (OLD.status = 'SUBMITTED' AND NEW.status = 'CPA_AUDITED_FILED' AND OLD.filing_period = 'ANNUAL_AUDITED'
                AND (NEW.summary_jsonb, NEW.file_sha256) IS NOT DISTINCT FROM (OLD.summary_jsonb, OLD.file_sha256)) THEN
      RAISE EXCEPTION 'TAMIR_FILING_IMMUTABLE: a % filing is frozen', OLD.status USING ERRCODE = '42501';
    END IF;
  END IF;
  IF NEW.status = 'CPA_AUDITED_FILED' AND NEW.filing_period <> 'ANNUAL_AUDITED' THEN
    RAISE EXCEPTION 'TAMIR_FILING_STATUS_INVALID: CPA_AUDITED_FILED applies to ANNUAL_AUDITED only (got %)', NEW.filing_period
      USING ERRCODE = '23514';
  END IF;
  IF NEW.filing_period = 'ANNUAL_AUDITED' AND NEW.status IN ('SUBMITTED', 'CPA_AUDITED_FILED')
     AND (ledger._r4r_is_blank(NEW.cpa_license_no) OR NEW.cpa_opinion_attachment_id IS NULL OR NEW.cpa_signed_at IS NULL
          OR NEW.cpa_auditor_user_id IS NULL) THEN
    RAISE EXCEPTION 'TAMIR_CPA_SIGNOFF_REQUIRED: the annual audited filing needs the CPA auditor, licence no., opinion and signature time'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.status IN ('SUBMITTED', 'CPA_AUDITED_FILED') AND NEW.file_sha256 IS NULL THEN
    RAISE EXCEPTION 'TAMIR_FILING_INCOMPLETE: a submitted filing needs the workbook SHA-256' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_tamir_filing_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.tamir_filings
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_tamir_filing_guard();
ALTER TABLE ledger.tamir_filings ENABLE ALWAYS TRIGGER trg_r4r_tamir_filing_guard;

-- #94 is computed, never typed: only r4_refresh_packaging_exemption() (session flag = tenant id) writes it,
-- and a recorded mid-year crossing can never be erased.
CREATE FUNCTION ledger.tg_r4r_packaging_exemption_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_row RECORD;
BEGIN
  v_row := CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
  IF NOT COALESCE((CASE WHEN pg_has_role(current_user, 'il_erp_guard', 'MEMBER') THEN current_setting('ledger.r4r_tamir_refresh', true) END) = v_row.tenant_id::text, false) THEN
    RAISE EXCEPTION 'TAMIR_EXEMPTION_SERVER_SIDE: packaging_exemption_tracking is maintained by r4_refresh_packaging_exemption()'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  IF TG_OP = 'UPDATE' AND OLD.threshold_crossed_at IS NOT NULL
     AND NEW.threshold_crossed_at IS DISTINCT FROM OLD.threshold_crossed_at THEN
    RAISE EXCEPTION 'TAMIR_EXEMPTION_CROSSING_STICKY: the % crossing of 1,000 kg is permanent for the year', OLD.threshold_crossed_at
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_packaging_exemption_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.packaging_exemption_tracking
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_packaging_exemption_guard();
ALTER TABLE ledger.packaging_exemption_tracking ENABLE ALWAYS TRIGGER trg_r4r_packaging_exemption_guard;

-- ---------------------------------------------------------------------------
-- §3 Master-data RPCs (all #86/#87/#96 tables are guard-written; tier 3 goes through these)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_set_tamir_profile(p_tenant_id UUID, p_payload JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_id UUID;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.tenant_tamir_profiles (tenant_id, reporting_year, first_reporting_year, household_method, local_turnover_agorot,
                                            prior_year_packaging_tons, commercial_tr_enabled)
  VALUES (p_tenant_id, (p_payload->>'reporting_year')::smallint, (p_payload->>'first_reporting_year')::smallint,
          p_payload->>'household_method', (p_payload->>'local_turnover_agorot')::bigint,
          COALESCE((p_payload->>'prior_year_packaging_tons')::numeric, 0), COALESCE((p_payload->>'commercial_tr_enabled')::boolean, true))
  ON CONFLICT (tenant_id, reporting_year) DO UPDATE
     SET first_reporting_year = EXCLUDED.first_reporting_year, household_method = EXCLUDED.household_method,
         local_turnover_agorot = EXCLUDED.local_turnover_agorot, prior_year_packaging_tons = EXCLUDED.prior_year_packaging_tons,
         commercial_tr_enabled = EXCLUDED.commercial_tr_enabled
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_PROFILE_SET', 'tenant_tamir_profiles', v_id, v_actor, NULL, NULL, p_payload);
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.r4_register_packaging_sheet(p_tenant_id UUID, p_payload JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_id UUID;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.item_packaging_sheets (tenant_id, item_id, stream, tmir_family_code, level, material_type, eco_modulation_category,
                                            recyclability_grade, recycled_content_pct, is_reusable, disposable_weight_grams,
                                            effective_from, effective_to)
  VALUES (p_tenant_id, (p_payload->>'item_id')::uuid, p_payload->>'stream', p_payload->>'tmir_family_code', p_payload->>'level',
          p_payload->>'material_type', COALESCE(p_payload->>'eco_modulation_category', 'STANDARD'),
          COALESCE(p_payload->>'recyclability_grade', 'B'), COALESCE((p_payload->>'recycled_content_pct')::smallint, 0),
          COALESCE((p_payload->>'is_reusable')::boolean, false), (p_payload->>'disposable_weight_grams')::numeric,
          (p_payload->>'effective_from')::date, (p_payload->>'effective_to')::date)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_PACKAGING_SHEET_REGISTERED', 'item_packaging_sheets', v_id, v_actor, NULL, NULL, p_payload);
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.r4_register_reduced_conversion_factor(p_tenant_id UUID, p_payload JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_id UUID;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.packaging_reduced_conversion_factors (tenant_id, family_code, unit_kind, packaging_material, grams_per_unit_scaled4,
                                                           valid_from, valid_to)
  VALUES (p_tenant_id, p_payload->>'family_code', p_payload->>'unit_kind', p_payload->>'packaging_material',
          (p_payload->>'grams_per_unit_scaled4')::numeric, (p_payload->>'valid_from')::date, (p_payload->>'valid_to')::date)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_REDUCED_FACTOR_REGISTERED', 'packaging_reduced_conversion_factors', v_id, v_actor,
    NULL, NULL, p_payload);
  RETURN v_id;
END;
$$;

-- ---------------------------------------------------------------------------
-- §4 Packaging movements: every FINALIZED item line of 200/305/310/320 (sale), 210 (return), 330 (credit),
--    exploded over the item's packaging sheets in force on doc_date, with the per-unit grams of the method.
--    Double counting: an invoice line fulfilled from a 200 delivery note (document_line_links) is counted on the 200;
--    a 330 credit that sits on a 210 return is counted on the 210; a financial-only 330 line moves no packaging.
--    Export: a sale to an EXPORT_0 customer is counted in gross and deducted as EXPORT_0; that customer's returns are ignored.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4r_tamir_movements(p_tenant_id UUID, p_from DATE, p_to DATE, p_household_method TEXT)
RETURNS TABLE (move_kind TEXT, document_id UUID, document_no TEXT, doc_date DATE, item_id UUID, internal_sku TEXT, item_name_he TEXT,
               sheet_id UUID, factor_id UUID, billing_stream TEXT, tmir_family_code TEXT, packaging_level TEXT, material_type TEXT,
               eco_modulation_category TEXT, recyclability_grade TEXT, recycled_content_pct INTEGER, units NUMERIC, unit_grams NUMERIC,
               line_grams BIGINT)
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, public, ledger
AS $$

BEGIN
  RETURN QUERY
  WITH lines AS (
    SELECT d.id AS doc_id, d.doc_no::text AS doc_no, d.doc_date, d.doc_type::text AS doc_type, l.id AS line_id, l.item_id,
           (COALESCE(l.base_qty_scaled4, l.quantity_scaled4)::numeric / 10000) AS qty,
           COALESCE(c.tax_classification = 'EXPORT_0', false) AS is_export
      FROM ledger.documents d
      JOIN ledger.document_lines l ON l.tenant_id = d.tenant_id AND l.document_id = d.id
      LEFT JOIN ledger.customers c ON c.tenant_id = d.tenant_id AND c.id = d.customer_id
     WHERE d.tenant_id = p_tenant_id AND d.status = 'FINALIZED' AND d.doc_date BETWEEN p_from AND p_to
       AND d.doc_type IN ('200', '305', '310', '320', '210', '330') AND l.item_id IS NOT NULL
       AND NOT (d.doc_type = '330' AND COALESCE(l.is_financial_credit_only, false))
       AND NOT (d.doc_type IN ('305', '310', '320') AND EXISTS (
             SELECT 1 FROM ledger.document_line_links k JOIN ledger.documents s ON s.tenant_id = k.tenant_id AND s.id = k.source_doc_id
              WHERE k.tenant_id = d.tenant_id AND k.target_doc_id = d.id AND (k.target_line_id = l.id OR k.target_line_id IS NULL)
                AND s.doc_type = '200'))
       AND NOT (d.doc_type = '330' AND EXISTS (
             SELECT 1 FROM ledger.document_line_links k JOIN ledger.documents s ON s.tenant_id = k.tenant_id
                AND s.id IN (k.source_doc_id, k.target_doc_id)
              WHERE k.tenant_id = d.tenant_id AND d.id IN (k.source_doc_id, k.target_doc_id)
                AND (l.id IN (k.source_line_id, k.target_line_id) OR (k.source_line_id IS NULL AND k.target_line_id IS NULL))
                AND s.doc_type = '210'))
  ), kinds AS (
    SELECT x.*, 'SALE'::text AS move_kind FROM lines x WHERE x.doc_type IN ('200', '305', '310', '320')
    UNION ALL
    SELECT x.*, 'EXPORT_0' FROM lines x WHERE x.doc_type IN ('200', '305', '310', '320') AND x.is_export
    UNION ALL
    SELECT x.*, CASE x.doc_type WHEN '210' THEN 'RETURN_210' ELSE 'CREDIT_330' END
      FROM lines x WHERE x.doc_type IN ('210', '330') AND NOT x.is_export
  ), exploded AS (
    SELECT k.*, i.internal_sku::text AS sku, i.item_name::text AS iname, i.base_uom::text AS uom,
           s.id AS s_id, s.billing_stream_derived AS bstream, s.tmir_family_code::text AS fam, s.level AS lvl, s.material_type AS mat,
           s.eco_modulation_category::text AS eco, s.recyclability_grade AS grade, s.recycled_content_pct::int AS rpct,
           s.disposable_weight_grams AS sgrams
      FROM kinds k
      JOIN ledger.items i ON i.tenant_id = p_tenant_id AND i.id = k.item_id
      LEFT JOIN ledger.item_packaging_sheets s ON s.tenant_id = p_tenant_id AND s.item_id = k.item_id
             AND s.effective_from <= k.doc_date AND (s.effective_to IS NULL OR s.effective_to >= k.doc_date)
  ), priced AS (
    SELECT e.*, f.id AS f_id, f.grams_per_unit_scaled4 AS fgrams,
           (p_household_method = 'REDUCED' AND e.bstream = 'HOUSEHOLD') AS use_factor
      FROM exploded e
      LEFT JOIN ledger.packaging_reduced_conversion_factors f
             ON p_household_method = 'REDUCED' AND e.bstream = 'HOUSEHOLD'
            AND f.tenant_id = p_tenant_id AND f.family_code = e.fam AND f.unit_kind = ledger._r4r_tamir_unit_kind(e.uom)
            AND f.packaging_material = e.mat AND f.valid_from <= e.doc_date AND (f.valid_to IS NULL OR f.valid_to >= e.doc_date)
  )
  SELECT p.move_kind, p.doc_id, p.doc_no, p.doc_date, p.item_id, p.sku, p.iname, p.s_id, p.f_id, p.bstream, p.fam, p.lvl, p.mat,
         p.eco, p.grade, p.rpct, p.qty,
         CASE WHEN p.use_factor THEN p.fgrams ELSE p.sgrams END,
         -- integer grams per movement line = the 3-dp kg the workbook shows, so every reconciliation is exact
         (round(p.qty * (CASE WHEN p.use_factor THEN p.fgrams ELSE p.sgrams END) / 1000, 3) * 1000)::bigint
    FROM priced p;
END;
$$;

-- Fail-closed check: no sheet -> TAMIR_MISSING_PACKAGING_BOM; REDUCED without a factor -> TAMIR_REDUCED_CONVERSION_FACTOR_MISSING
CREATE FUNCTION ledger._r4r_tamir_assert_movements(p_tenant_id UUID, p_from DATE, p_to DATE, p_household_method TEXT)
RETURNS VOID
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v RECORD;
BEGIN
  SELECT m.internal_sku, m.document_no, m.doc_date INTO v
    FROM ledger._r4r_tamir_movements(p_tenant_id, p_from, p_to, p_household_method) m WHERE m.sheet_id IS NULL LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'TAMIR_MISSING_PACKAGING_BOM: item % (document %, %) has no packaging sheet in force', v.internal_sku, v.document_no, v.doc_date
      USING ERRCODE = '23514';
  END IF;
  SELECT m.internal_sku, m.tmir_family_code, m.material_type, m.doc_date INTO v
    FROM ledger._r4r_tamir_movements(p_tenant_id, p_from, p_to, p_household_method) m
   WHERE p_household_method = 'REDUCED' AND m.billing_stream = 'HOUSEHOLD' AND m.factor_id IS NULL LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'TAMIR_REDUCED_CONVERSION_FACTOR_MISSING: no #96 factor for family %, material %, item % on %',
      v.tmir_family_code, v.material_type, v.internal_sku, v.doc_date USING ERRCODE = '23514';
  END IF;
END;
$$;

-- ---------------------------------------------------------------------------
-- §5 #94 exemption tracker (1,000 kg / year). Crossing is found from the running net weight in doc_date order,
--    is sticky, and is audited once (obligation is retroactive from 1 January).
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_refresh_packaging_exemption(p_tenant_id UUID, p_tax_year INTEGER, p_as_of DATE DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor   UUID;
  v_prof    RECORD;
  v_from    DATE := make_date(p_tax_year, 1, 1);
  v_to      DATE := LEAST(COALESCE(p_as_of, make_date(p_tax_year, 12, 31)), make_date(p_tax_year, 12, 31));
  v_gross   BIGINT; v_ded BIGINT;
  v_cross   DATE;
  v_old     RECORD;
  v_cross_at TIMESTAMPTZ;
  v_prior_obligated BOOLEAN;
  v_status  TEXT;
  v_last    UUID;
  v_id      UUID;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF v_to < v_from THEN
    RAISE EXCEPTION 'TAMIR_REPORT_PERIOD_INVALID: as_of % is before %', p_as_of, v_from USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_prof FROM ledger.tenant_tamir_profiles WHERE tenant_id = p_tenant_id AND reporting_year = p_tax_year;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'TAMIR_PROFILE_MISSING: no tenant_tamir_profiles row for %', p_tax_year USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4r_tamir_assert_movements(p_tenant_id, v_from, v_to, v_prof.household_method);

  WITH m AS (SELECT * FROM ledger._r4r_tamir_movements(p_tenant_id, v_from, v_to, v_prof.household_method)),
       daily AS (SELECT m.doc_date, sum(CASE WHEN m.move_kind = 'SALE' THEN m.line_grams ELSE -m.line_grams END) AS net
                   FROM m GROUP BY m.doc_date),
       run AS (SELECT d.doc_date, sum(d.net) OVER (ORDER BY d.doc_date) AS cum FROM daily d)
  SELECT COALESCE((SELECT sum(line_grams) FROM m WHERE move_kind = 'SALE'), 0),
         COALESCE((SELECT sum(line_grams) FROM m WHERE move_kind <> 'SALE'), 0),
         (SELECT min(r.doc_date) FROM run r WHERE r.cum > 1000000),
         (SELECT m.document_id FROM m ORDER BY m.doc_date DESC, m.document_id DESC LIMIT 1)
    INTO v_gross, v_ded, v_cross, v_last;

  SELECT * INTO v_old FROM ledger.packaging_exemption_tracking WHERE tenant_id = p_tenant_id AND tax_year = p_tax_year;
  v_cross_at := COALESCE(v_old.threshold_crossed_at, (v_cross::timestamp AT TIME ZONE 'Asia/Jerusalem'));
  v_prior_obligated := COALESCE(v_prof.prior_year_packaging_tons >= 1, false)
                    OR EXISTS (SELECT 1 FROM ledger.packaging_exemption_tracking pe
                                WHERE pe.tenant_id = p_tenant_id AND pe.tax_year = p_tax_year - 1
                                  AND pe.exemption_status <> 'EXEMPT_UNDER_1000KG');
  v_status := CASE WHEN v_cross_at IS NULL AND GREATEST(0, v_gross - v_ded) <= 1000000 THEN 'EXEMPT_UNDER_1000KG'
                   WHEN v_prior_obligated THEN 'OBLIGATED_FULL'
                   ELSE 'OBLIGATED_MID_YEAR_CROSSING' END;
  IF v_status <> 'EXEMPT_UNDER_1000KG' AND v_cross_at IS NULL THEN
    v_cross_at := (v_to::timestamp AT TIME ZONE 'Asia/Jerusalem');
  END IF;

  PERFORM set_config('ledger.r4r_tamir_refresh', p_tenant_id::text, true);
  INSERT INTO ledger.packaging_exemption_tracking (tenant_id, tax_year, as_of_date, gross_packaging_grams, returns_exports_deduction_grams,
                                                   threshold_crossed_at, exemption_status, last_source_doc_id, updated_at)
  VALUES (p_tenant_id, p_tax_year, v_to, v_gross, v_ded, v_cross_at, v_status, v_last, now())
  ON CONFLICT (tenant_id, tax_year) DO UPDATE
     SET as_of_date = EXCLUDED.as_of_date, gross_packaging_grams = EXCLUDED.gross_packaging_grams,
         returns_exports_deduction_grams = EXCLUDED.returns_exports_deduction_grams,
         threshold_crossed_at = EXCLUDED.threshold_crossed_at, exemption_status = EXCLUDED.exemption_status,
         last_source_doc_id = EXCLUDED.last_source_doc_id, updated_at = now()
  RETURNING id INTO v_id;
  PERFORM set_config('ledger.r4r_tamir_refresh', '', true);

  IF v_old.threshold_crossed_at IS NULL AND v_cross_at IS NOT NULL THEN
    PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_EXEMPTION_THRESHOLD_CROSSED', 'packaging_exemption_tracking', v_id, v_actor, NULL, NULL,
      jsonb_build_object('tax_year', p_tax_year, 'crossed_at', v_cross_at, 'status', v_status,
                         'net_grams', GREATEST(0, v_gross - v_ded), 'obligation_retroactive_from', v_from));
  END IF;
  RETURN v_id;
END;
$$;

-- ---------------------------------------------------------------------------
-- §6 Pinned workbook template TAMIR_RECOGNIZED_BODY_XLSX_V2026_1 (spec §5.2 #7 mapping table, 5 sheets)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_tamir_template_v2026_1()
RETURNS JSONB
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $tpl$
  SELECT jsonb_build_object('template_id', 'TAMIR_RECOGNIZED_BODY_XLSX_V2026_1', 'sheets', jsonb_build_array(
    jsonb_build_object('sheet', '01_Summary', 'tamir_sheet_he', 'ריכוז דיווח שנתי_תקופתי', 'columns', jsonb_build_array(
      jsonb_build_array('A','שנת דיווח','reporting_year','INT'), jsonb_build_array('B','תקופת דיווח','filing_period','ENUM'),
      jsonb_build_array('C','ח.פ./ע.מ. יבואן/יצרן','tenant_vat_id','CHAR9'), jsonb_build_array('D','מסלול דיווח ביתי','household_method','ENUM'),
      jsonb_build_array('E','סטטוס פטור 1000 ק"ג','exemption_status','ENUM'),
      jsonb_build_array('F','משקל מצטבר נטו (ק"ג)','cumulative_packaging_kg','DEC3'),
      jsonb_build_array('G','סה"כ זרם ביתי (ק"ג)','total_household_kg','DEC3'),
      jsonb_build_array('H','סה"כ זרם מסחרי TR (ק"ג)','total_commercial_kg','DEC3'),
      jsonb_build_array('I','סה"כ קיזוזים החזרות/יצוא (ק"ג)','total_deductions_kg','DEC3'),
      jsonb_build_array('J','דמי טיפול בסיס (ש"ח)','total_base_fee_ils','DEC2'),
      jsonb_build_array('K','התאמת אקו-מודולציה (ש"ח)','total_ecomod_adj_ils','DEC2'),
      jsonb_build_array('L','סה"כ דמי טיפול לתשלום (ש"ח)','total_payable_fee_ils','DEC2'),
      jsonb_build_array('M','נדרשת חוות דעת רו"ח','cpa_signoff_required','BOOL'),
      jsonb_build_array('N','חתימת SHA-256','workbook_sha256','HEX64'))),
    jsonb_build_object('sheet', '02_Household_BOM_Sales', 'tamir_sheet_he', 'זרם ביתי - מפורט ומקוצר', 'columns', jsonb_build_array(
      jsonb_build_array('A','מק"ט פנימי','internal_sku','STR20'), jsonb_build_array('B','תיאור פריט','item_name_he','STR50'),
      jsonb_build_array('C','קוד קבוצת מוצר תמיר','tmir_family_code','STR10'), jsonb_build_array('D','רמת אריזה','packaging_level','ENUM'),
      jsonb_build_array('E','סוג חומר אריזה','material_type','ENUM'), jsonb_build_array('F','קטגוריית אקו-מודולציה','eco_modulation_category','STR30'),
      jsonb_build_array('G','דרגת מיחזור','recyclability_grade','ENUM'), jsonb_build_array('H','אחוז חומר ממוחזר','recycled_content_pct','INT'),
      jsonb_build_array('I','יחידות נמכרו נטו','units_sold_net','DEC4'),
      jsonb_build_array('J','מקדם/משקל אריזה ליחידה (גרם)','unit_packaging_grams','DEC4'),
      jsonb_build_array('K','משקל כולל (ק"ג)','total_weight_kg','DEC3'), jsonb_build_array('L','מס'' מסמכי מקור','source_doc_count','INT'))),
    jsonb_build_object('sheet', '03_Industrial_Commercial', 'tamir_sheet_he', 'זרם מסחרי והובלה TR', 'columns', jsonb_build_array(
      jsonb_build_array('A','מק"ט פנימי','internal_sku','STR20'), jsonb_build_array('B','תיאור פריט','item_name_he','STR50'),
      jsonb_build_array('C','קוד זרם מסחרי','tmir_family_code','STR10'), jsonb_build_array('D','רמת אריזה','packaging_level','ENUM'),
      jsonb_build_array('E','סוג חומר אריזה','material_type','ENUM'), jsonb_build_array('F','קטגוריית אקו-מודולציה','eco_modulation_category','STR30'),
      jsonb_build_array('G','דרגת מיחזור','recyclability_grade','ENUM'), jsonb_build_array('H','יחידות נמכרו נטו','units_sold_net','DEC4'),
      jsonb_build_array('I','משקל אריזה ליחידה (גרם)','unit_packaging_grams','DEC3'), jsonb_build_array('J','משקל כולל (ק"ג)','total_weight_kg','DEC3'))),
    jsonb_build_object('sheet', '04_Returns_Exports_Deductions', 'tamir_sheet_he', 'קיזוזי החזרות ויצוא', 'columns', jsonb_build_array(
      jsonb_build_array('A','סוג קיזוז','deduction_kind','ENUM'), jsonb_build_array('B','מספר מסמך','document_no','STR20'),
      jsonb_build_array('C','תאריך מסמך','doc_date','DATE'), jsonb_build_array('D','מק"ט פנימי','internal_sku','STR20'),
      jsonb_build_array('E','זרם','stream','ENUM'), jsonb_build_array('F','סוג חומר אריזה','material_type','ENUM'),
      jsonb_build_array('G','כמות מקוזזת','deducted_units','DEC4'), jsonb_build_array('H','משקל מקוזז (ק"ג)','deducted_weight_kg','DEC3'))),
    jsonb_build_object('sheet', '05_EcoModulation_FeeCalc', 'tamir_sheet_he', 'תחשיב דמי טיפול ואקו-מודולציה', 'columns', jsonb_build_array(
      jsonb_build_array('A','זרם','stream','ENUM'), jsonb_build_array('B','קוד קבוצת מוצר','tmir_family_code','STR10'),
      jsonb_build_array('C','סוג חומר אריזה','material_type','ENUM'), jsonb_build_array('D','קטגוריית אקו-מודולציה','eco_modulation_category','STR30'),
      jsonb_build_array('E','דרגת מיחזור','recyclability_grade','ENUM'), jsonb_build_array('F','אחוז חומר ממוחזר','recycled_content_pct','INT'),
      jsonb_build_array('G','משקל נטו לחיוב (ק"ג)','net_weight_kg','DEC3'), jsonb_build_array('H','תעריף בסיס (ש"ח/ק"ג)','base_tariff_ils_per_kg','DEC4'),
      jsonb_build_array('I','שיעור בונוס/מאלוס (bps)','eco_bonus_malus_bps','INT'), jsonb_build_array('J','דמי טיפול בסיס (ש"ח)','base_fee_ils','DEC2'),
      jsonb_build_array('K','הפרש אקו-מודולציה (ש"ח)','ecomod_delta_ils','DEC2'), jsonb_build_array('L','דמי טיפול סופיים (ש"ח)','final_fee_ils','DEC2')))))
$tpl$;

-- ---------------------------------------------------------------------------
-- §7 The report: ledger.v_tamir_packaging_report(tenant, from, to [, filing_period]) -> JSONB
--    {template_id, sheets: {"01_Summary": {...}, "02_…": [rows], …}}; every row carries exactly the template's fields.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.v_tamir_packaging_report(p_tenant_id UUID, p_from DATE, p_to DATE, p_filing_period TEXT DEFAULT NULL)
RETURNS JSONB
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_year   INTEGER := EXTRACT(YEAR FROM p_from)::int;
  v_period TEXT;
  v_prof   RECORD;
  v_ex     RECORD;
  v_vat    TEXT;
  v_hh     JSONB; v_co JSONB; v_ded JSONB; v_fee JSONB; v_sum JSONB;
  v_g NUMERIC; v_h NUMERIC; v_i NUMERIC; v_j BIGINT; v_l BIGINT; v_l05 BIGINT;
  v_turnover_kg NUMERIC;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  PERFORM ledger._r3_actor(p_tenant_id);
  IF p_from IS NULL OR p_to IS NULL OR p_to < p_from OR EXTRACT(YEAR FROM p_to)::int <> v_year THEN
    RAISE EXCEPTION 'TAMIR_REPORT_PERIOD_INVALID: % .. % must be one calendar year', p_from, p_to USING ERRCODE = '22023';
  END IF;
  v_period := COALESCE(p_filing_period,
                CASE WHEN p_from = make_date(v_year, 1, 1) AND p_to = make_date(v_year, 6, 30) THEN 'H1'
                     WHEN p_from = make_date(v_year, 7, 1) AND p_to = make_date(v_year, 12, 31) THEN 'H2'
                     WHEN p_from = make_date(v_year, 1, 1) AND p_to = make_date(v_year, 12, 31) THEN 'ANNUAL_AUDITED' END);
  IF v_period IS NULL OR v_period NOT IN ('H1', 'H2', 'ANNUAL_AUDITED') THEN
    RAISE EXCEPTION 'TAMIR_REPORT_PERIOD_INVALID: % .. % is not H1 / H2 / ANNUAL_AUDITED', p_from, p_to USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_prof FROM ledger.tenant_tamir_profiles WHERE tenant_id = p_tenant_id AND reporting_year = v_year;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'TAMIR_PROFILE_MISSING: no tenant_tamir_profiles row for %', v_year USING ERRCODE = '23514';
  END IF;
  -- defence in depth (the #87 CHECKs + trigger already refuse these rows)
  IF v_prof.household_method = 'TURNOVER' AND v_prof.reporting_year = v_prof.first_reporting_year THEN
    RAISE EXCEPTION 'TAMIR_FIRST_YEAR_TURNOVER_BLOCKED: %', v_year USING ERRCODE = '23514';
  END IF;
  IF v_prof.household_method = 'TURNOVER' AND v_prof.is_five_year_detailed_reset_year THEN
    RAISE EXCEPTION 'TAMIR_RESET_YEAR_TURNOVER_BLOCKED: %', v_year USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4r_tamir_assert_movements(p_tenant_id, p_from, p_to, v_prof.household_method);

  CREATE TEMP TABLE _r4r_tamir_m ON COMMIT DROP AS
    SELECT * FROM ledger._r4r_tamir_movements(p_tenant_id, p_from, p_to, v_prof.household_method);

  IF v_prof.household_method = 'TURNOVER' THEN
    SELECT COALESCE(sum(line_grams), 0) / 1000.0 INTO v_turnover_kg FROM _r4r_tamir_m WHERE billing_stream = 'HOUSEHOLD';
    IF v_turnover_kg <> 0 THEN
      DROP TABLE _r4r_tamir_m;
      RAISE EXCEPTION 'TAMIR_TURNOVER_FORMULA_NOT_SPECIFIED: the turnover-method household fee has no formula in spec §5.2 #7 (% kg)', v_turnover_kg
        USING ERRCODE = '0A000';
    END IF;
  END IF;

  -- 02 / 03: one row per (item, sheet [, #96 factor], per-unit grams); units net of every deduction
  CREATE TEMP TABLE _r4r_tamir_rows ON COMMIT DROP AS
    SELECT m.billing_stream, m.item_id, m.internal_sku, m.item_name_he, m.sheet_id, m.factor_id, m.tmir_family_code, m.packaging_level,
           m.material_type, m.eco_modulation_category, m.recyclability_grade, m.recycled_content_pct, m.unit_grams,
           sum(CASE WHEN m.move_kind = 'SALE' THEN m.units ELSE -m.units END) AS units_net,
           count(DISTINCT m.document_id) AS docs
      FROM _r4r_tamir_m m
     GROUP BY 1,2,3,4,5,6,7,8,9,10,11,12,13;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'internal_sku', r.internal_sku, 'item_name_he', left(r.item_name_he, 50), 'tmir_family_code', r.tmir_family_code,
           'packaging_level', r.packaging_level, 'material_type', r.material_type, 'eco_modulation_category', r.eco_modulation_category,
           'recyclability_grade', r.recyclability_grade, 'recycled_content_pct', r.recycled_content_pct,
           'units_sold_net', round(r.units_net, 4), 'unit_packaging_grams', round(r.unit_grams, 4),
           'total_weight_kg', round(r.units_net * r.unit_grams / 1000, 3), 'source_doc_count', r.docs)
           ORDER BY r.internal_sku, r.packaging_level, r.material_type, r.sheet_id), '[]'::jsonb),
         COALESCE(sum(round(r.units_net * r.unit_grams / 1000, 3)), 0)
    INTO v_hh, v_g FROM _r4r_tamir_rows r WHERE r.billing_stream = 'HOUSEHOLD';

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'internal_sku', r.internal_sku, 'item_name_he', left(r.item_name_he, 50), 'tmir_family_code', r.tmir_family_code,
           'packaging_level', r.packaging_level, 'material_type', r.material_type, 'eco_modulation_category', r.eco_modulation_category,
           'recyclability_grade', r.recyclability_grade, 'units_sold_net', round(r.units_net, 4),
           'unit_packaging_grams', round(r.unit_grams, 3), 'total_weight_kg', round(r.units_net * r.unit_grams / 1000, 3))
           ORDER BY r.internal_sku, r.packaging_level, r.material_type, r.sheet_id), '[]'::jsonb),
         COALESCE(sum(round(r.units_net * r.unit_grams / 1000, 3)), 0)
    INTO v_co, v_h FROM _r4r_tamir_rows r WHERE r.billing_stream = 'COMMERCIAL' AND v_prof.commercial_tr_enabled;
  IF NOT v_prof.commercial_tr_enabled THEN DELETE FROM _r4r_tamir_rows WHERE billing_stream = 'COMMERCIAL'; END IF;

  -- 04: one row per deduction movement
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'deduction_kind', m.move_kind, 'document_no', m.document_no, 'doc_date', to_char(m.doc_date, 'YYYY-MM-DD'),
           'internal_sku', m.internal_sku, 'stream', m.billing_stream, 'material_type', m.material_type,
           'deducted_units', round(m.units, 4), 'deducted_weight_kg', round(m.line_grams / 1000.0, 3))
           ORDER BY m.doc_date, m.document_no, m.internal_sku, m.move_kind, m.material_type), '[]'::jsonb),
         COALESCE(sum(m.line_grams), 0) / 1000.0
    INTO v_ded, v_i FROM _r4r_tamir_m m WHERE m.move_kind <> 'SALE';

  -- 05: fee per (stream, family, material, eco category, grade, recycled %), tariff of the reporting year
  CREATE TEMP TABLE _r4r_tamir_fee ON COMMIT DROP AS
    SELECT g.*, t.tariff_id, t.base_tariff_agorot_per_kg AS base, t.eco_bonus_malus_bps AS bps,
           (round(GREATEST(g.kg, 0), 3) * 1000) AS grams
      FROM (SELECT r.billing_stream, r.tmir_family_code, r.material_type, r.eco_modulation_category, r.recyclability_grade,
                   r.recycled_content_pct, sum(round(r.units_net * r.unit_grams / 1000, 3)) AS kg
              FROM _r4r_tamir_rows r GROUP BY 1,2,3,4,5,6) g
      CROSS JOIN LATERAL ledger.r4_resolve_tamir_tariff(v_year,
                  CASE WHEN g.billing_stream = 'HOUSEHOLD' AND v_prof.household_method = 'REDUCED' THEN 'REDUCED' ELSE 'DETAILED' END,
                  g.tmir_family_code, g.billing_stream, g.material_type, g.eco_modulation_category, g.recyclability_grade,
                  g.recycled_content_pct) t;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'stream', f.billing_stream, 'tmir_family_code', f.tmir_family_code, 'material_type', f.material_type,
           'eco_modulation_category', f.eco_modulation_category, 'recyclability_grade', f.recyclability_grade,
           'recycled_content_pct', f.recycled_content_pct, 'net_weight_kg', round(f.grams / 1000, 3),
           'base_tariff_ils_per_kg', round(f.base / 100.0, 4), 'eco_bonus_malus_bps', f.bps,
           'base_fee_ils', round(ledger.r4_tamir_fee_agorot(f.grams, f.base, 0) / 100.0, 2),
           'ecomod_delta_ils', round((ledger.r4_tamir_fee_agorot(f.grams, f.base, f.bps) - ledger.r4_tamir_fee_agorot(f.grams, f.base, 0)) / 100.0, 2),
           'final_fee_ils', round(ledger.r4_tamir_fee_agorot(f.grams, f.base, f.bps) / 100.0, 2))
           ORDER BY f.billing_stream DESC, f.tmir_family_code, f.material_type, f.eco_modulation_category, f.recyclability_grade,
                    f.recycled_content_pct), '[]'::jsonb),
         COALESCE(sum(ledger.r4_tamir_fee_agorot(f.grams, f.base, 0)), 0),
         COALESCE(sum(ledger.r4_tamir_fee_agorot(f.grams, f.base, f.bps)), 0)
    INTO v_fee, v_j, v_l FROM _r4r_tamir_fee f;
  SELECT COALESCE(sum(round((x->>'final_fee_ils')::numeric * 100)), 0) INTO v_l05 FROM jsonb_array_elements(v_fee) x;

  -- #94 (year to date as of p_to) and the 04 <-> #94 reconciliation (exact when the period starts on 1 January)
  PERFORM ledger.r4_refresh_packaging_exemption(p_tenant_id, v_year, p_to);
  SELECT * INTO v_ex FROM ledger.packaging_exemption_tracking WHERE tenant_id = p_tenant_id AND tax_year = v_year;
  IF p_from = make_date(v_year, 1, 1) AND round(v_i * 1000) <> v_ex.returns_exports_deduction_grams THEN
    RAISE EXCEPTION 'TAMIR_EXEMPT_THRESHOLD_MISMATCH: sheet 04 deducts % g, #94 holds % g', round(v_i * 1000), v_ex.returns_exports_deduction_grams
      USING ERRCODE = '23514';
  END IF;
  IF v_l <> v_l05 OR v_g <> (SELECT COALESCE(sum((x->>'total_weight_kg')::numeric), 0) FROM jsonb_array_elements(v_hh) x)
     OR v_h <> (SELECT COALESCE(sum((x->>'total_weight_kg')::numeric), 0) FROM jsonb_array_elements(v_co) x) THEN
    RAISE EXCEPTION 'TAMIR_WORKBOOK_TOTAL_MISMATCH: L % vs SUM(05) %, G %, H %', v_l, v_l05, v_g, v_h USING ERRCODE = 'XX000';
  END IF;

  SELECT vat_id INTO v_vat FROM ledger.tenants WHERE id = p_tenant_id;
  v_sum := jsonb_build_object(
    'reporting_year', v_year, 'filing_period', v_period, 'tenant_vat_id', v_vat, 'household_method', v_prof.household_method,
    'exemption_status', v_ex.exemption_status, 'cumulative_packaging_kg', round(v_ex.cumulative_packaging_grams / 1000.0, 3),
    'total_household_kg', round(v_g, 3), 'total_commercial_kg', round(v_h, 3), 'total_deductions_kg', round(v_i, 3),
    'total_base_fee_ils', round(v_j / 100.0, 2), 'total_ecomod_adj_ils', round((v_l - v_j) / 100.0, 2),
    'total_payable_fee_ils', round(v_l / 100.0, 2), 'cpa_signoff_required', v_period = 'ANNUAL_AUDITED');
  v_sum := v_sum || jsonb_build_object('workbook_sha256', encode(sha256(convert_to(
             jsonb_build_object('01', v_sum, '02', v_hh, '03', v_co, '04', v_ded, '05', v_fee)::text, 'UTF8')), 'hex'));

  DROP TABLE _r4r_tamir_m; DROP TABLE _r4r_tamir_rows; DROP TABLE _r4r_tamir_fee;
  RETURN jsonb_build_object('template_id', 'TAMIR_RECOGNIZED_BODY_XLSX_V2026_1', 'sheets', jsonb_build_object(
    '01_Summary', v_sum, '02_Household_BOM_Sales', v_hh, '03_Industrial_Commercial', v_co,
    '04_Returns_Exports_Deductions', v_ded, '05_EcoModulation_FeeCalc', v_fee));
END;
$$;

-- ---------------------------------------------------------------------------
-- §8 Filings: prepare (DRAFT/PENDING snapshot of the report) and advance (forward-only, CPA sign-off for the annual one)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_prepare_tamir_filing(p_tenant_id UUID, p_reporting_year INTEGER, p_filing_period TEXT)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_rep JSONB; v_id UUID; v_from DATE; v_to DATE;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  v_from := CASE p_filing_period WHEN 'H2' THEN make_date(p_reporting_year, 7, 1) ELSE make_date(p_reporting_year, 1, 1) END;
  v_to   := CASE p_filing_period WHEN 'H1' THEN make_date(p_reporting_year, 6, 30) ELSE make_date(p_reporting_year, 12, 31) END;
  IF p_filing_period IS NULL OR p_filing_period NOT IN ('H1', 'H2', 'ANNUAL_AUDITED') THEN
    RAISE EXCEPTION 'TAMIR_REPORT_PERIOD_INVALID: filing period %', p_filing_period USING ERRCODE = '22023';
  END IF;
  v_rep := ledger.v_tamir_packaging_report(p_tenant_id, v_from, v_to, p_filing_period);
  INSERT INTO ledger.tamir_filings (tenant_id, reporting_year, filing_period, status, summary_jsonb, file_sha256)
  VALUES (p_tenant_id, p_reporting_year, p_filing_period, 'DRAFT', v_rep,
          decode(v_rep #>> '{sheets,01_Summary,workbook_sha256}', 'hex'))
  ON CONFLICT (tenant_id, reporting_year, filing_period) DO UPDATE
     SET summary_jsonb = EXCLUDED.summary_jsonb, file_sha256 = EXCLUDED.file_sha256
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_FILING_PREPARED', 'tamir_filings', v_id, v_actor, NULL, NULL,
    jsonb_build_object('reporting_year', p_reporting_year, 'filing_period', p_filing_period,
                       'workbook_sha256', v_rep #>> '{sheets,01_Summary,workbook_sha256}'));
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.r4_advance_tamir_filing(p_tenant_id UUID, p_filing_id UUID, p_status TEXT, p_cpa JSONB DEFAULT NULL)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_old TEXT;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT status INTO v_old FROM ledger.tamir_filings WHERE tenant_id = p_tenant_id AND id = p_filing_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'TAMIR_FILING_NOT_FOUND: %', p_filing_id USING ERRCODE = 'P0002';
  END IF;
  UPDATE ledger.tamir_filings
     SET status = p_status,
         cpa_auditor_user_id = COALESCE((p_cpa->>'cpa_auditor_user_id')::uuid, cpa_auditor_user_id),
         cpa_license_no = COALESCE(p_cpa->>'cpa_license_no', cpa_license_no),
         cpa_opinion_attachment_id = COALESCE((p_cpa->>'cpa_opinion_attachment_id')::uuid, cpa_opinion_attachment_id),
         cpa_signed_at = CASE WHEN p_cpa ? 'cpa_license_no' THEN COALESCE(cpa_signed_at, now()) ELSE cpa_signed_at END
   WHERE tenant_id = p_tenant_id AND id = p_filing_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_FILING_STATUS', 'tamir_filings', p_filing_id, v_actor, NULL, NULL,
    jsonb_build_object('from', v_old, 'to', p_status));
END;
$$;

-- ---------------------------------------------------------------------------
-- §9 Ownership / grants
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.r4_tamir_fee_agorot(numeric,bigint,integer)',
    'ledger.r4_resolve_tamir_tariff(integer,text,text,text,text,text,text,integer)',
    'ledger._r4r_tamir_unit_kind(text)', 'ledger.tg_r4r_packaging_sheet_guard()', 'ledger.tg_r4r_tamir_profile_guard()',
    'ledger._r4r_tamir_status_rank(text)', 'ledger.tg_r4r_tamir_filing_guard()', 'ledger.tg_r4r_packaging_exemption_guard()',
    'ledger.r4_set_tamir_profile(uuid,jsonb)', 'ledger.r4_register_packaging_sheet(uuid,jsonb)',
    'ledger.r4_register_reduced_conversion_factor(uuid,jsonb)', 'ledger._r4r_tamir_movements(uuid,date,date,text)',
    'ledger._r4r_tamir_assert_movements(uuid,date,date,text)', 'ledger.r4_refresh_packaging_exemption(uuid,integer,date)',
    'ledger.r4_tamir_template_v2026_1()', 'ledger.v_tamir_packaging_report(uuid,date,date,text)',
    'ledger.r4_prepare_tamir_filing(uuid,integer,text)', 'ledger.r4_advance_tamir_filing(uuid,uuid,text,jsonb)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
-- trigger functions + pure helpers: every writer role must be able to fire / call them
GRANT EXECUTE ON FUNCTION ledger.tg_r4r_packaging_sheet_guard(), ledger.tg_r4r_tamir_profile_guard(), ledger.tg_r4r_tamir_filing_guard(),
  ledger.tg_r4r_packaging_exemption_guard(), ledger._r4r_tamir_status_rank(text)
  TO il_erp_owner, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.r4_tamir_fee_agorot(numeric,bigint,integer),
  ledger.r4_resolve_tamir_tariff(integer,text,text,text,text,text,text,integer), ledger.r4_tamir_template_v2026_1(),
  ledger.r4_set_tamir_profile(uuid,jsonb), ledger.r4_register_packaging_sheet(uuid,jsonb),
  ledger.r4_register_reduced_conversion_factor(uuid,jsonb), ledger.r4_refresh_packaging_exemption(uuid,integer,date),
  ledger.v_tamir_packaging_report(uuid,date,date,text), ledger.r4_prepare_tamir_filing(uuid,integer,text),
  ledger.r4_advance_tamir_filing(uuid,uuid,text,jsonb)
  TO il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.r4_tamir_fee_agorot(numeric,bigint,integer), ledger.r4_tamir_template_v2026_1() TO il_erp_cpa_auditor;

DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT p.oid::regprocedure AS sig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND has_function_privilege('public', p.oid, 'EXECUTE') LOOP
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', r.sig);
  END LOOP;
END $$;
