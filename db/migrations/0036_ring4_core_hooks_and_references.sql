-- ============================================================================
-- 0036  Ring 4 — additive Ring 1-3 contracts (spec 04 §1.4) WITHOUT Core->Pack FKs (REG-15 "0 Core->Pack")
-- ----------------------------------------------------------------------------
--  A. Core->Pack reference triggers (tenant match + pack enabled, FOR KEY SHARE on the pack row)
--     document_lines.{item_id, lot_id, warehouse_id, to_warehouse_id, import_case_id}
--     bank_feed_tx_claims.{loan_amortization_line_id, loan_id, payroll_batch_id} (+ payroll cap)
--     cashflow_forecast_items.superseded_by_loan_line_id
--     customers.default_price_list_code -> price_lists(list_kind='SALES')
--  B. Pack-side guard: referenced pack rows cannot be deleted or re-keyed
--  C. document_line_links ck_stock_link_qty (trigger: needs items.item_kind + source qty)
--  D. Hook stubs the pack agents CREATE OR REPLACE (same signature, owner il_erp_guard):
--     r4_before_document_finalize, on_document_pending_shaam, on_document_finalized,
--     on_document_cancelled_before_issue, r4_before_close_fiscal_year, r4_before_seal_migration,
--     r4_before_disable_pack — wired by ENABLE ALWAYS triggers here, so packs never touch Core DDL.
-- ============================================================================

-- ---------------------------------------------------------------------------
-- A. Core->Pack reference checks
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4_ref_check(p_tenant_id UUID, p_table TEXT, p_id UUID, p_pack_code TEXT, p_col TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_ok BOOLEAN;
BEGIN
  IF p_id IS NULL THEN RETURN; END IF;
  IF NOT ledger.pack_enabled(p_tenant_id, p_pack_code) THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: % references % but % is not enabled', p_col, p_table, p_pack_code
      USING ERRCODE = '42501';
  END IF;
  EXECUTE format('SELECT true FROM ledger.%I WHERE tenant_id = $1 AND id = $2 FOR KEY SHARE', p_table)
    INTO v_ok USING p_tenant_id, p_id;
  IF v_ok IS NULL THEN
    RAISE EXCEPTION 'R4_REF_NOT_FOUND: % = % has no %.id in this tenant', p_col, p_id, p_table USING ERRCODE = '23503';
  END IF;
END;
$$;

CREATE FUNCTION ledger.tg_r4_document_line_pack_refs()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_ok BOOLEAN;
BEGIN
  IF TG_OP = 'INSERT' OR NEW.item_id IS DISTINCT FROM OLD.item_id THEN
    PERFORM ledger._r4_ref_check(NEW.tenant_id, 'items', NEW.item_id, 'PACK_INVENTORY_COMMERCE', 'item_id');
  END IF;
  IF TG_OP = 'INSERT' OR NEW.warehouse_id IS DISTINCT FROM OLD.warehouse_id THEN
    PERFORM ledger._r4_ref_check(NEW.tenant_id, 'warehouses', NEW.warehouse_id, 'PACK_INVENTORY_COMMERCE', 'warehouse_id');
  END IF;
  IF TG_OP = 'INSERT' OR NEW.to_warehouse_id IS DISTINCT FROM OLD.to_warehouse_id THEN
    PERFORM ledger._r4_ref_check(NEW.tenant_id, 'warehouses', NEW.to_warehouse_id, 'PACK_INVENTORY_COMMERCE', 'to_warehouse_id');
  END IF;
  IF TG_OP = 'INSERT' OR NEW.import_case_id IS DISTINCT FROM OLD.import_case_id THEN
    PERFORM ledger._r4_ref_check(NEW.tenant_id, 'import_cases', NEW.import_case_id, 'PACK_IMPORT_LANDED_COST', 'import_case_id');
  END IF;
  IF NEW.lot_id IS NOT NULL AND (TG_OP = 'INSERT' OR NEW.lot_id IS DISTINCT FROM OLD.lot_id OR NEW.item_id IS DISTINCT FROM OLD.item_id) THEN
    IF NEW.item_id IS NULL THEN
      RAISE EXCEPTION 'R4_LOT_WITHOUT_ITEM: document_lines.lot_id requires item_id' USING ERRCODE = '23514';
    END IF;
    PERFORM ledger._r4_ref_check(NEW.tenant_id, 'inventory_lots', NEW.lot_id, 'PACK_INVENTORY_COMMERCE', 'lot_id');
    SELECT true INTO v_ok FROM ledger.inventory_lots
     WHERE tenant_id = NEW.tenant_id AND id = NEW.lot_id AND item_id = NEW.item_id;
    IF v_ok IS NULL THEN
      RAISE EXCEPTION 'R4_LOT_ITEM_MISMATCH: lot % does not belong to item %', NEW.lot_id, NEW.item_id USING ERRCODE = '23503';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4_dl_pack_refs BEFORE INSERT OR UPDATE OF item_id, lot_id, warehouse_id, to_warehouse_id, import_case_id
  ON ledger.document_lines FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4_document_line_pack_refs();
ALTER TABLE ledger.document_lines ENABLE ALWAYS TRIGGER trg_r4_dl_pack_refs;

CREATE FUNCTION ledger.tg_r4_claim_pack_refs()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_net   BIGINT;
  v_sum   BIGINT;
BEGIN
  IF TG_OP = 'INSERT' OR NEW.loan_amortization_line_id IS DISTINCT FROM OLD.loan_amortization_line_id THEN
    PERFORM ledger._r4_ref_check(NEW.tenant_id, 'loan_amortization_lines', NEW.loan_amortization_line_id, 'PACK_FINANCE_OPS', 'loan_amortization_line_id');
  END IF;
  IF TG_OP = 'INSERT' OR NEW.loan_id IS DISTINCT FROM OLD.loan_id THEN
    PERFORM ledger._r4_ref_check(NEW.tenant_id, 'loans', NEW.loan_id, 'PACK_FINANCE_OPS', 'loan_id');
  END IF;
  IF NEW.payroll_batch_id IS NOT NULL THEN
    IF TG_OP = 'INSERT' OR NEW.payroll_batch_id IS DISTINCT FROM OLD.payroll_batch_id THEN
      PERFORM ledger._r4_ref_check(NEW.tenant_id, 'payroll_batches', NEW.payroll_batch_id, 'PACK_FINANCE_OPS', 'payroll_batch_id');
    END IF;
    IF NEW.status = 'ACTIVE' THEN
      -- multi-transfer split allowed, capped at the batch net (R4 §1.4 Ring 3.1); batch row serialises claimers
      SELECT net_wages_payable_agorot INTO v_net FROM ledger.payroll_batches
       WHERE tenant_id = NEW.tenant_id AND id = NEW.payroll_batch_id FOR NO KEY UPDATE;
      IF NEW.claimed_signed_minor >= 0 THEN
        RAISE EXCEPTION 'R4_PAYROLL_CLAIM_SIGN: a payroll wages claim must be an outflow (claimed_signed_minor < 0)' USING ERRCODE = '23514';
      END IF;
      SELECT COALESCE(sum(claimed_signed_base_agorot), 0) INTO v_sum FROM ledger.bank_feed_tx_claims
       WHERE tenant_id = NEW.tenant_id AND payroll_batch_id = NEW.payroll_batch_id AND status = 'ACTIVE'
         AND id IS DISTINCT FROM NEW.id;
      IF abs(v_sum + NEW.claimed_signed_base_agorot) > v_net THEN
        RAISE EXCEPTION 'R4_PAYROLL_CLAIM_CAP: claims % exceed net wages payable %', abs(v_sum + NEW.claimed_signed_base_agorot), v_net
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4_claim_pack_refs BEFORE INSERT OR UPDATE OF loan_amortization_line_id, loan_id, payroll_batch_id, status, claimed_signed_base_agorot, claimed_signed_minor
  ON ledger.bank_feed_tx_claims FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4_claim_pack_refs();
ALTER TABLE ledger.bank_feed_tx_claims ENABLE ALWAYS TRIGGER trg_r4_claim_pack_refs;

CREATE FUNCTION ledger.tg_r4_cashflow_pack_refs()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' OR NEW.superseded_by_loan_line_id IS DISTINCT FROM OLD.superseded_by_loan_line_id THEN
    PERFORM ledger._r4_ref_check(NEW.tenant_id, 'loan_amortization_lines', NEW.superseded_by_loan_line_id, 'PACK_FINANCE_OPS', 'superseded_by_loan_line_id');
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4_cashflow_pack_refs BEFORE INSERT OR UPDATE OF superseded_by_loan_line_id
  ON ledger.cashflow_forecast_items FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4_cashflow_pack_refs();
ALTER TABLE ledger.cashflow_forecast_items ENABLE ALWAYS TRIGGER trg_r4_cashflow_pack_refs;

-- customers.default_price_list_code -> some SALES price list of that code (survives yearly version swaps)
CREATE FUNCTION ledger.tg_r4_customer_price_list_code()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_ok BOOLEAN;
BEGIN
  IF NEW.default_price_list_code IS NULL THEN RETURN NEW; END IF;
  IF TG_OP = 'UPDATE' AND NEW.default_price_list_code IS NOT DISTINCT FROM OLD.default_price_list_code THEN RETURN NEW; END IF;
  IF NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: customers.default_price_list_code needs PACK_INVENTORY_COMMERCE' USING ERRCODE = '42501';
  END IF;
  SELECT true INTO v_ok FROM ledger.price_lists
   WHERE tenant_id = NEW.tenant_id AND price_list_code = NEW.default_price_list_code AND list_kind = 'SALES'
   ORDER BY id LIMIT 1 FOR KEY SHARE;
  IF v_ok IS NULL THEN
    RAISE EXCEPTION 'R4_PRICE_LIST_CODE_NOT_FOUND: no SALES price list with code %', NEW.default_price_list_code USING ERRCODE = '23503';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4_customer_price_list_code BEFORE INSERT OR UPDATE OF default_price_list_code
  ON ledger.customers FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4_customer_price_list_code();
ALTER TABLE ledger.customers ENABLE ALWAYS TRIGGER trg_r4_customer_price_list_code;

-- lookup indexes for the pack-side guard (B)
CREATE INDEX ix_r4_dl_item       ON ledger.document_lines (tenant_id, item_id)         WHERE item_id IS NOT NULL;
CREATE INDEX ix_r4_dl_lot        ON ledger.document_lines (tenant_id, lot_id)          WHERE lot_id IS NOT NULL;
CREATE INDEX ix_r4_dl_wh         ON ledger.document_lines (tenant_id, warehouse_id)    WHERE warehouse_id IS NOT NULL;
CREATE INDEX ix_r4_dl_to_wh      ON ledger.document_lines (tenant_id, to_warehouse_id) WHERE to_warehouse_id IS NOT NULL;
CREATE INDEX ix_r4_dl_import     ON ledger.document_lines (tenant_id, import_case_id)  WHERE import_case_id IS NOT NULL;
CREATE INDEX ix_r4_claim_payroll ON ledger.bank_feed_tx_claims (tenant_id, payroll_batch_id) WHERE payroll_batch_id IS NOT NULL;
CREATE INDEX ix_r4_cf_loan_line  ON ledger.cashflow_forecast_items (tenant_id, superseded_by_loan_line_id) WHERE superseded_by_loan_line_id IS NOT NULL;
CREATE INDEX ix_r4_cust_pl_code  ON ledger.customers (tenant_id, default_price_list_code) WHERE default_price_list_code IS NOT NULL;

-- ---------------------------------------------------------------------------
-- B. Pack-side guard: a pack row a Core row points at is never deleted or re-keyed
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4_core_referenced_guard()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_hit BOOLEAN;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
      RAISE EXCEPTION 'R4_PACK_KEY_IMMUTABLE: %.id / tenant_id never change', TG_TABLE_NAME USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  v_hit := CASE TG_TABLE_NAME
    WHEN 'items' THEN EXISTS (SELECT 1 FROM ledger.document_lines WHERE tenant_id = OLD.tenant_id AND item_id = OLD.id)
    WHEN 'inventory_lots' THEN EXISTS (SELECT 1 FROM ledger.document_lines WHERE tenant_id = OLD.tenant_id AND lot_id = OLD.id)
    WHEN 'warehouses' THEN EXISTS (SELECT 1 FROM ledger.document_lines WHERE tenant_id = OLD.tenant_id AND (warehouse_id = OLD.id OR to_warehouse_id = OLD.id))
    WHEN 'import_cases' THEN EXISTS (SELECT 1 FROM ledger.document_lines WHERE tenant_id = OLD.tenant_id AND import_case_id = OLD.id)
    WHEN 'loans' THEN EXISTS (SELECT 1 FROM ledger.bank_feed_tx_claims WHERE tenant_id = OLD.tenant_id AND loan_id = OLD.id)
    WHEN 'loan_amortization_lines' THEN
         EXISTS (SELECT 1 FROM ledger.bank_feed_tx_claims WHERE tenant_id = OLD.tenant_id AND loan_amortization_line_id = OLD.id)
      OR EXISTS (SELECT 1 FROM ledger.cashflow_forecast_items WHERE tenant_id = OLD.tenant_id AND superseded_by_loan_line_id = OLD.id)
    WHEN 'payroll_batches' THEN EXISTS (SELECT 1 FROM ledger.bank_feed_tx_claims WHERE tenant_id = OLD.tenant_id AND payroll_batch_id = OLD.id)
    ELSE false END;
  IF v_hit THEN
    RAISE EXCEPTION 'R4_PACK_ROW_REFERENCED: %.% is referenced by a Core row', TG_TABLE_NAME, OLD.id USING ERRCODE = '23503';
  END IF;
  RETURN OLD;
END;
$$;
DO $$
DECLARE v TEXT;
BEGIN
  FOREACH v IN ARRAY ARRAY['items','inventory_lots','warehouses','import_cases','loans','loan_amortization_lines','payroll_batches'] LOOP
    EXECUTE format('CREATE TRIGGER trg_r4_%s_core_ref_guard BEFORE DELETE OR UPDATE OF id, tenant_id ON ledger.%I
                      FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4_core_referenced_guard()', v, v);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_r4_%s_core_ref_guard', v, v);
  END LOOP;
END $$;

-- the last SALES version of a code a customer points at cannot disappear
CREATE FUNCTION ledger.tg_r4_price_list_code_guard()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.price_list_code IS NOT DISTINCT FROM OLD.price_list_code
     AND NEW.list_kind IS NOT DISTINCT FROM OLD.list_kind AND NEW.tenant_id IS NOT DISTINCT FROM OLD.tenant_id THEN
    RETURN NEW;
  END IF;
  IF OLD.list_kind = 'SALES'
     AND EXISTS (SELECT 1 FROM ledger.customers WHERE tenant_id = OLD.tenant_id AND default_price_list_code = OLD.price_list_code)
     AND NOT EXISTS (SELECT 1 FROM ledger.price_lists WHERE tenant_id = OLD.tenant_id AND price_list_code = OLD.price_list_code
                       AND list_kind = 'SALES' AND id <> OLD.id) THEN
    RAISE EXCEPTION 'R4_PRICE_LIST_CODE_IN_USE: % is the last SALES version of a code customers use', OLD.price_list_code
      USING ERRCODE = '23503';
  END IF;
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
CREATE TRIGGER trg_r4_price_list_code_guard BEFORE DELETE OR UPDATE OF price_list_code, list_kind, tenant_id
  ON ledger.price_lists FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4_price_list_code_guard();
ALTER TABLE ledger.price_lists ENABLE ALWAYS TRIGGER trg_r4_price_list_code_guard;

-- ---------------------------------------------------------------------------
-- C. ck_stock_link_qty (document_line_links between stock lines)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4_stock_link_qty()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_qty  BIGINT;
  v_kind TEXT;
  v_sum  BIGINT;
BEGIN
  IF NEW.source_line_id IS NULL THEN RETURN NEW; END IF;
  -- rank 27: the source line serialises concurrent links against it
  SELECT dl.quantity_scaled4, i.item_kind INTO v_qty, v_kind
    FROM ledger.document_lines dl
    LEFT JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
   WHERE dl.tenant_id = NEW.tenant_id AND dl.id = NEW.source_line_id
   FOR NO KEY UPDATE OF dl;
  IF v_kind IS NULL OR v_kind NOT IN ('STOCK','VIRTUAL_KIT','PRE_ASSEMBLED_KIT') THEN RETURN NEW; END IF;
  IF NEW.linked_qty_scaled4 IS NULL OR NEW.linked_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'ck_stock_link_qty: a link from a stock line needs linked_qty_scaled4 > 0' USING ERRCODE = '23514';
  END IF;
  SELECT COALESCE(sum(linked_qty_scaled4), 0) INTO v_sum FROM ledger.document_line_links
   WHERE tenant_id = NEW.tenant_id AND source_line_id = NEW.source_line_id AND id IS DISTINCT FROM NEW.id;
  IF v_sum + NEW.linked_qty_scaled4 > abs(v_qty) THEN
    RAISE EXCEPTION 'ck_stock_link_qty: linked % exceeds source quantity %', v_sum + NEW.linked_qty_scaled4, abs(v_qty)
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4_stock_link_qty BEFORE INSERT OR UPDATE OF source_line_id, linked_qty_scaled4
  ON ledger.document_line_links FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4_stock_link_qty();
ALTER TABLE ledger.document_line_links ENABLE ALWAYS TRIGGER trg_r4_stock_link_qty;

-- ---------------------------------------------------------------------------
-- D. Hook stubs (no-ops until a pack replaces them) + the Core triggers that call them
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_before_document_finalize(p_tenant_id UUID, p_document_id UUID, p_new_status TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$ BEGIN RETURN; END; $$;   -- Pack B: PACK_B_IMPORT_VAT_MUST_POST_VIA_DECLARATION
CREATE FUNCTION ledger.on_document_pending_shaam(p_tenant_id UUID, p_document_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$ BEGIN RETURN; END; $$;   -- Pack A: create inventory_reservations
CREATE FUNCTION ledger.on_document_finalized(p_tenant_id UUID, p_document_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$ BEGIN RETURN; END; $$;   -- Pack A: release reservation, movements, COGS
CREATE FUNCTION ledger.on_document_cancelled_before_issue(p_tenant_id UUID, p_document_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$ BEGIN RETURN; END; $$;   -- Pack A: release a PENDING_SHAAM reservation
CREATE FUNCTION ledger.r4_before_close_fiscal_year(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$ BEGIN RETURN; END; $$;   -- Pack A: shortfall queue / statutory count / PERIODIC closing gates
CREATE FUNCTION ledger.r4_before_seal_migration(p_tenant_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$ BEGIN RETURN; END; $$;   -- every pack: 0.00 cutover gap
CREATE FUNCTION ledger.r4_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$ BEGIN RETURN; END; $$;   -- each pack: refuse while it has open work

CREATE FUNCTION ledger.tg_r4_documents_before_status()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF OLD.status = 'DRAFT' AND NEW.status IN ('PENDING_SHAAM','FINALIZED') THEN
    PERFORM ledger.r4_before_document_finalize(NEW.tenant_id, NEW.id, NEW.status);
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4_documents_before_status BEFORE UPDATE OF status ON ledger.documents
  FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status) EXECUTE FUNCTION ledger.tg_r4_documents_before_status();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_r4_documents_before_status;

CREATE FUNCTION ledger.tg_r4_documents_after_status()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF NEW.status = 'PENDING_SHAAM' THEN
    PERFORM ledger.on_document_pending_shaam(NEW.tenant_id, NEW.id);
  ELSIF NEW.status = 'FINALIZED' THEN
    PERFORM ledger.on_document_finalized(NEW.tenant_id, NEW.id);
  ELSIF NEW.status = 'CANCELLED_BEFORE_ISSUE' AND TG_OP = 'UPDATE' AND OLD.status = 'PENDING_SHAAM' THEN
    PERFORM ledger.on_document_cancelled_before_issue(NEW.tenant_id, NEW.id);
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_r4_documents_after_status AFTER UPDATE OF status ON ledger.documents
  FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status) EXECUTE FUNCTION ledger.tg_r4_documents_after_status();
CREATE TRIGGER trg_r4_documents_after_insert AFTER INSERT ON ledger.documents
  FOR EACH ROW WHEN (NEW.status IN ('PENDING_SHAAM','FINALIZED')) EXECUTE FUNCTION ledger.tg_r4_documents_after_status();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_r4_documents_after_status;
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_r4_documents_after_insert;

CREATE FUNCTION ledger.tg_r4_fiscal_year_close_gate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r4_before_close_fiscal_year(NEW.tenant_id, NEW.id);
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4_fiscal_year_close_gate BEFORE UPDATE OF status ON ledger.fiscal_years
  FOR EACH ROW WHEN (NEW.status = 'CLOSED' AND OLD.status IS DISTINCT FROM 'CLOSED')
  EXECUTE FUNCTION ledger.tg_r4_fiscal_year_close_gate();
ALTER TABLE ledger.fiscal_years ENABLE ALWAYS TRIGGER trg_r4_fiscal_year_close_gate;

CREATE FUNCTION ledger.tg_r4_seal_migration_gate()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r4_before_seal_migration(NEW.id);
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4_seal_migration_gate BEFORE UPDATE OF migration_sealed_at ON ledger.tenants
  FOR EACH ROW WHEN (OLD.migration_sealed_at IS NULL AND NEW.migration_sealed_at IS NOT NULL)
  EXECUTE FUNCTION ledger.tg_r4_seal_migration_gate();
ALTER TABLE ledger.tenants ENABLE ALWAYS TRIGGER trg_r4_seal_migration_gate;

-- ---------------------------------------------------------------------------
-- ownership + EXECUTE: guard owns everything; nothing for PUBLIC
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._r4_ref_check(uuid,text,uuid,text,text)',
    'ledger.tg_r4_document_line_pack_refs()', 'ledger.tg_r4_claim_pack_refs()', 'ledger.tg_r4_cashflow_pack_refs()',
    'ledger.tg_r4_customer_price_list_code()', 'ledger.tg_r4_core_referenced_guard()', 'ledger.tg_r4_price_list_code_guard()',
    'ledger.tg_r4_stock_link_qty()',
    'ledger.r4_before_document_finalize(uuid,uuid,text)', 'ledger.on_document_pending_shaam(uuid,uuid)',
    'ledger.on_document_finalized(uuid,uuid)', 'ledger.on_document_cancelled_before_issue(uuid,uuid)',
    'ledger.r4_before_close_fiscal_year(uuid,uuid)', 'ledger.r4_before_seal_migration(uuid)',
    'ledger.r4_before_disable_pack(uuid,text)',
    'ledger.tg_r4_documents_before_status()', 'ledger.tg_r4_documents_after_status()',
    'ledger.tg_r4_fiscal_year_close_gate()', 'ledger.tg_r4_seal_migration_gate()'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;

-- belt and braces (spec §1.2): no ledger function is executable by PUBLIC
DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT p.oid::regprocedure AS sig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND has_function_privilege('public', p.oid, 'EXECUTE') LOOP
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', r.sig);
  END LOOP;
END $$;
