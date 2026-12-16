-- ============================================================================
-- 0053  Ring 4 Pack B — shared-hook dispatch, ownership, grants
-- ----------------------------------------------------------------------------
-- Shared hooks (0036) are replaced with a DISPATCH-ONLY body. Packs A/C/D add their own
-- IF ... PERFORM line to the same body at merge time; Pack B adds nothing else here.
-- The document hooks (r4_before_document_finalize, ...) are Pack A's and untouched.
-- r4_before_seal_migration: Pack B has no cutover balance of its own (no dispatch).
-- ============================================================================

-- ---------------------------------------------------------------------------
-- A. Pack B hook bodies
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4b_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_n INTEGER;
BEGIN
  IF p_pack_code <> 'PACK_IMPORT_LANDED_COST' THEN RETURN; END IF;
  SELECT count(*) INTO v_n FROM ledger.import_cases
   WHERE tenant_id = p_tenant_id AND status NOT IN ('CLOSED_FINAL','CLOSED_SUPPLEMENTED','CANCELLED');
  IF v_n > 0 THEN
    RAISE EXCEPTION 'PACK_B_OPEN_WORK: % import case(s) are still open', v_n USING ERRCODE = '55000';
  END IF;
  SELECT count(*) INTO v_n FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND status = 'DRAFT';
  IF v_n > 0 THEN
    RAISE EXCEPTION 'PACK_B_OPEN_WORK: % customs declaration(s) are still DRAFT', v_n USING ERRCODE = '55000';
  END IF;
END;
$$;

CREATE FUNCTION ledger._r4b_before_close_fiscal_year(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_n INTEGER;
BEGIN
  SELECT count(*) INTO v_n
    FROM ledger.customs_declarations d
    JOIN ledger.fiscal_years y ON y.tenant_id = d.tenant_id AND y.id = p_fiscal_year_id
   WHERE d.tenant_id = p_tenant_id AND d.status = 'DRAFT' AND d.declaration_date BETWEEN y.start_date AND y.end_date;
  IF v_n > 0 THEN
    RAISE EXCEPTION 'PACK_B_YEAR_HAS_DRAFT_DECLARATIONS: % customs declaration(s) of the year are not posted', v_n USING ERRCODE = '55000';
  END IF;
END;
$$;

-- ---------------------------------------------------------------------------
-- B. dispatch-only replacements (guard-owned 0036 stubs: replaced as superuser, owner kept)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.r4_before_close_fiscal_year(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN
    PERFORM ledger._r4b_before_close_fiscal_year(p_tenant_id, p_fiscal_year_id);
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN
    PERFORM ledger._r4b_before_disable_pack(p_tenant_id, p_pack_code);
  END IF;
END;
$$;

-- ---------------------------------------------------------------------------
-- C. ownership + EXECUTE: every Pack B function is guard-owned, never PUBLIC
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOR f IN
    SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname = 'ledger'
       AND (p.proname LIKE '\_r4b\_%' OR p.proname LIKE 'tg\_r4b\_%'
            OR p.proname IN ('r4_apply_stock_cost_adjustment','post_import_vat_declaration','post_broker_import_settlement',
                             'post_estimated_landed_cost','release_from_bonded_warehouse','close_import_case_landed_cost',
                             'post_supplementary_import_cost','calc_customs_duty',
                             'tg_customs_declarations_freeze_posted','tg_customs_declarations_reconcile_deferred',
                             'tg_customs_declaration_lines_freeze_posted','tg_customs_decl_lines_reconcile_deferred',
                             'post_entry_from_pack',
                             'r4_before_close_fiscal_year','r4_before_disable_pack'))
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END;
$$;

-- tier-3 entry points
GRANT EXECUTE ON FUNCTION
  ledger.post_import_vat_declaration(UUID, UUID, UUID, DATE),
  ledger.post_broker_import_settlement(UUID, UUID, UUID, UUID, DATE),
  ledger.post_estimated_landed_cost(UUID, UUID, UUID, DATE),
  ledger.release_from_bonded_warehouse(UUID, UUID, UUID),
  ledger.close_import_case_landed_cost(UUID, UUID, UUID, DATE),
  ledger.post_supplementary_import_cost(UUID, UUID, UUID, DATE)
TO il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.calc_customs_duty(UUID, TEXT, TEXT, DATE, BIGINT, BIGINT)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- called from INVOKER triggers by tier-2 writers (the helper is SECURITY DEFINER and read-only
-- apart from the FOR SHARE / advisory locks it takes)
GRANT EXECUTE ON FUNCTION ledger._r4b_cost_line_checks(ledger.import_case_cost_lines, BOOLEAN),
                          ledger._r4b_is_closed(TEXT)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
