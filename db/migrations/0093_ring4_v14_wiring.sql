-- 0093_ring4_v14_wiring.sql
-- Ring 4 v1.4 final integration (spec §5.2, §1.3; adjudication-verdict.md). Wires the v1.4 guards into the
-- Pack A / Pack B paths that actually run, and fixes the v1.4 gates that fought the Pack A movement engine.
--
--   1. _r4r_lot_out_gate        : no blocking lock at rank 26 (plain read); INV_LOT_NOT_RELEASED / INV_LOT_EXPIRED codes
--                                 so the document gate and the Pack A movement guard speak one language; RECALL_LOT_BLOCKED kept.
--   2. _r4a_fefo                : Pack A FEFO never picks a lot that is in an open recall (spec §5.2 #5, REG-18).
--   3. r4_check_document_compliance_readiness : scoped to imported goods lines (import case or FOREIGN supplier);
--      r4_before_document_finalize : new v1.4 dispatch line -> readiness on finalize(500) when Pack B is on.
--   4. trg_r4r_import_case_readiness_gate (import_cases, ENABLE ALWAYS): DRAFT/BONDED -> IN_TRANSIT|CLEARED_PROVISIONAL
--      checks compliance readiness + cosmetic compliance for every goods item of the case. There is no
--      transition_import_case_status() RPC in this build; a status UPDATE on import_cases is that transition.
--   5. r4_before_disable_pack   : refuses to disable PACK_INVENTORY_COMMERCE while a LIVE_RECALL_FREEZE recall is open.
--   6. _r4_pack_aux_tables      : registry of pack-owned auxiliary (staging) tables, so "Core -> Pack FK" checks
--      (#46) classify them by owner instead of by name prefix.
--
-- Lock order (§1.3): every function added here is read-only (no FOR SHARE / FOR UPDATE), so calling it at rank 20
-- (import_cases row) or rank 26 (documents row) cannot invert the canonical order.

RESET ROLE;  -- guard-owned functions from 0036/0042/0074 are replaced as superuser; ownership and ACLs kept
SET search_path = pg_catalog, public, ledger;

-- 1 --------------------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._r4r_lot_out_gate(p_tenant_id UUID, p_lot_id UUID, p_as_of DATE)
RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_lot RECORD;
BEGIN
  -- plain read: this runs from a documents trigger (rank 26) and a movements trigger (rank 32); a FOR SHARE on
  -- inventory_lots (rank 19) here would invert the canonical lock order. The movement engine re-reads the lot.
  SELECT lot_no, qc_status, expiry_date INTO v_lot FROM ledger.inventory_lots WHERE tenant_id = p_tenant_id AND id = p_lot_id;
  IF v_lot.qc_status = 'RECALL_HOLD' OR ledger._r4r_lot_in_open_recall(p_tenant_id, p_lot_id) THEN
    RAISE EXCEPTION 'RECALL_LOT_BLOCKED: lot % is held by an open recall (%)', v_lot.lot_no, v_lot.qc_status USING ERRCODE = '23514';
  END IF;
  IF v_lot.qc_status IS DISTINCT FROM 'RELEASED' THEN
    RAISE EXCEPTION 'INV_LOT_NOT_RELEASED: lot % is %', v_lot.lot_no, v_lot.qc_status USING ERRCODE = '23514';
  END IF;
  IF v_lot.expiry_date < p_as_of THEN
    RAISE EXCEPTION 'INV_LOT_EXPIRED: lot % expired on %, movement/document date %', v_lot.lot_no, v_lot.expiry_date, p_as_of
      USING ERRCODE = '23514';
  END IF;
END;
$$;

-- 2 --------------------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._r4a_fefo(p_tenant_id UUID, p_item_id UUID, p_warehouse_id UUID, p_qty BIGINT, p_date DATE, p_doc_id UUID)
RETURNS TABLE(lot_id UUID, qty BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD; v_need BIGINT := p_qty; v_last UUID;
BEGIN
  -- available = on hand - reserved by OTHER documents (this document's own PENDING_SHAAM reservation counts as its stock)
  -- v1.4 REG-18: a lot in an open recall is never picked, whatever its qc_status
  FOR r IN SELECT * FROM (
             SELECT b.lot_id AS lid, l.expiry_date AS exp, l.lot_no AS lno,
                    b.on_hand_qty_scaled4 - b.reserved_qty_scaled4
                    + COALESCE((SELECT sum(rv.reserved_qty_scaled4) FROM ledger.inventory_reservations rv
                                 WHERE rv.tenant_id = b.tenant_id AND rv.document_id = p_doc_id AND rv.status = 'ACTIVE'
                                   AND rv.item_id = b.item_id AND rv.warehouse_id = b.warehouse_id AND rv.lot_id = b.lot_id), 0) AS avail
               FROM ledger.inventory_stock_balances b
               JOIN ledger.inventory_lots l ON l.tenant_id = b.tenant_id AND l.id = b.lot_id
              WHERE b.tenant_id = p_tenant_id AND b.item_id = p_item_id AND b.warehouse_id = p_warehouse_id
                AND l.qc_status = 'RELEASED' AND (l.expiry_date IS NULL OR l.expiry_date >= p_date)
                AND NOT ledger._r4r_lot_in_open_recall(p_tenant_id, l.id)) z
            WHERE z.avail > 0
            ORDER BY z.exp NULLS LAST, z.lno, z.lid LOOP
    EXIT WHEN v_need = 0;
    lot_id := r.lid; qty := LEAST(v_need, r.avail); v_need := v_need - qty; v_last := r.lid;
    RETURN NEXT;
  END LOOP;
  IF v_need > 0 THEN
    -- nothing (more) available: let the engine refuse (or queue a shortfall under an override) on the best lot
    lot_id := COALESCE(v_last, (SELECT l.id FROM ledger.inventory_lots l
                                 WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.qc_status = 'RELEASED'
                                   AND (l.expiry_date IS NULL OR l.expiry_date >= p_date)
                                   AND NOT ledger._r4r_lot_in_open_recall(p_tenant_id, l.id)
                                 ORDER BY l.expiry_date NULLS LAST, l.lot_no, l.id LIMIT 1));
    IF lot_id IS NULL THEN
      RAISE EXCEPTION 'INV_LOT_REQUIRED: no released lot of item % can cover the exit', p_item_id USING ERRCODE = '23514';
    END IF;
    qty := v_need;
    RETURN NEXT;
  END IF;
END;
$$;

-- 3 --------------------------------------------------------------------------------------------------------------
-- An imported goods line = a STOCK / PRE_ASSEMBLED_KIT line that belongs to an import case or comes from a FOREIGN
-- supplier. Domestic purchases are covered by the domestic importer's own compliance file, not by this tenant's.
CREATE OR REPLACE FUNCTION ledger.r4_check_document_compliance_readiness(p_tenant_id UUID, p_document_id UUID)
RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  FOR r IN SELECT DISTINCT l.item_id, d.doc_date
             FROM ledger.document_lines l
             JOIN ledger.documents d ON d.tenant_id = l.tenant_id AND d.id = l.document_id
             JOIN ledger.items i ON i.tenant_id = l.tenant_id AND i.id = l.item_id
             LEFT JOIN ledger.suppliers s ON s.tenant_id = d.tenant_id AND s.id = d.supplier_id
            WHERE l.tenant_id = p_tenant_id AND l.document_id = p_document_id AND l.item_id IS NOT NULL
              AND i.item_kind IN ('STOCK', 'PRE_ASSEMBLED_KIT')
              AND (l.import_case_id IS NOT NULL OR s.supplier_kind = 'FOREIGN')
            ORDER BY l.item_id LOOP
    PERFORM ledger.r4_check_compliance_readiness(p_tenant_id, r.item_id, r.doc_date);
  END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_document_finalize(p_tenant_id UUID, p_document_id UUID, p_new_status TEXT)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_type TEXT;
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    PERFORM ledger._r4a_before_document_finalize(p_tenant_id, p_document_id, p_new_status);
  END IF;
  -- v1.4 REG-16 Compliance Readiness Gate on finalize_document(500) (read-only, rank-safe at 26)
  IF ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN
    SELECT doc_type INTO v_type FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_document_id;
    IF v_type = '500' THEN
      PERFORM ledger.r4_check_document_compliance_readiness(p_tenant_id, p_document_id);
    END IF;
  END IF;
END;
$$;

-- 4 --------------------------------------------------------------------------------------------------------------
CREATE FUNCTION ledger._r4r_import_case_items(p_tenant_id UUID, p_import_case_id UUID)
RETURNS TABLE(item_id UUID)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT DISTINCT x.item_id FROM (
      SELECT l.item_id FROM ledger.document_lines l
       WHERE l.tenant_id = p_tenant_id AND l.import_case_id = p_import_case_id AND l.item_id IS NOT NULL
    UNION
      SELECT l.item_id FROM ledger.import_case_documents icd
        JOIN ledger.document_lines l ON l.tenant_id = icd.tenant_id AND l.document_id = icd.document_id
       WHERE icd.tenant_id = p_tenant_id AND icd.import_case_id = p_import_case_id AND l.item_id IS NOT NULL
    UNION
      SELECT cl.item_id FROM ledger.customs_declarations cd
        JOIN ledger.customs_declaration_lines cl ON cl.tenant_id = cd.tenant_id AND cl.customs_declaration_id = cd.id
       WHERE cd.tenant_id = p_tenant_id AND cd.import_case_id = p_import_case_id AND cl.item_id IS NOT NULL) x
  JOIN ledger.items i ON i.tenant_id = p_tenant_id AND i.id = x.item_id AND i.item_kind IN ('STOCK', 'PRE_ASSEMBLED_KIT')
  ORDER BY x.item_id;
$$;

CREATE FUNCTION ledger.tg_r4r_import_case_readiness_gate()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  -- spec §5.2 #3: transition_import_case_status('IN_TRANSIT'|'CLEARED_PROVISIONAL') enforces an ACTIVE compliance file
  -- per goods item; Pack B import is also where a cosmetic needs a valid responsible person (REG-18). Read-only.
  FOR r IN SELECT * FROM ledger._r4r_import_case_items(NEW.tenant_id, NEW.id) LOOP
    PERFORM ledger.r4_check_compliance_readiness(NEW.tenant_id, r.item_id, CURRENT_DATE);
    PERFORM ledger._r4r_cosmetic_gate(NEW.tenant_id, r.item_id, CURRENT_DATE);
  END LOOP;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_import_case_readiness_gate BEFORE UPDATE OF status ON ledger.import_cases
  FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status AND NEW.status IN ('IN_TRANSIT', 'CLEARED_PROVISIONAL'))
  EXECUTE FUNCTION ledger.tg_r4r_import_case_readiness_gate();
ALTER TABLE ledger.import_cases ENABLE ALWAYS TRIGGER trg_r4r_import_case_readiness_gate;

-- 5 --------------------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.r4_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_no TEXT;
BEGIN
  -- v1.4 REG-18: RECALL_HOLD is unbypassable; turning the inventory pack off would switch its guards off mid-recall
  IF p_pack_code = 'PACK_INVENTORY_COMMERCE' THEN
    SELECT recall_no INTO v_no FROM ledger.recall_events
     WHERE tenant_id = p_tenant_id AND mode = 'LIVE_RECALL_FREEZE' AND status <> 'RECONCILED_CLOSED'
     ORDER BY created_at, id LIMIT 1;
    IF FOUND THEN
      RAISE EXCEPTION 'R4_PACK_DISABLE_OPEN_RECALL: live recall % is open; close it before disabling %', v_no, p_pack_code
        USING ERRCODE = '23514';
    END IF;
  END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN PERFORM ledger._r4a_before_disable_pack(p_tenant_id, p_pack_code); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN PERFORM ledger._r4b_before_disable_pack(p_tenant_id, p_pack_code); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FIXED_ASSETS') THEN PERFORM ledger._r4c_before_disable_pack(p_tenant_id, p_pack_code); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FINANCE_OPS') THEN PERFORM ledger._r4d_before_disable_pack(p_tenant_id, p_pack_code); END IF;
END;
$$;

-- 6 --------------------------------------------------------------------------------------------------------------
CREATE TABLE ledger._r4_pack_aux_tables (
  table_name TEXT PRIMARY KEY,
  pack_code  TEXT NOT NULL CHECK (pack_code IN ('PACK_INVENTORY_COMMERCE', 'PACK_IMPORT_LANDED_COST', 'PACK_FIXED_ASSETS', 'PACK_FINANCE_OPS')),
  purpose    TEXT NOT NULL
);
INSERT INTO ledger._r4_pack_aux_tables (table_name, pack_code, purpose) VALUES
  ('r4b_stock_cost_adjustment_staging', 'PACK_IMPORT_LANDED_COST', 'landed-cost true-up lines staged for the Pack A stock-cost hook (0051/0092)'),
  ('r4r_payroll_import_staging',       'PACK_FINANCE_OPS',        'raw parsed payroll file kept as the audit trace of r4_import_payroll_file (0070/0094)');
COMMENT ON TABLE ledger._r4_pack_aux_tables IS
  'Pack-owned auxiliary tables outside the 91-table spec catalogue (_r4_pack_tables). Each is tenant-scoped, FORCE RLS and pack-gated; '
  'its FKs into pack tables are Pack -> Pack, not Core -> Pack.';
ALTER TABLE ledger._r4_pack_aux_tables OWNER TO il_erp_owner;
REVOKE ALL ON ledger._r4_pack_aux_tables FROM PUBLIC;
GRANT SELECT ON ledger._r4_pack_aux_tables TO il_erp_guard, il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier3_post;

-- ownership / privileges -------------------------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._r4r_lot_out_gate(uuid,uuid,date)', 'ledger._r4a_fefo(uuid,uuid,uuid,bigint,date,uuid)',
    'ledger.r4_check_document_compliance_readiness(uuid,uuid)', 'ledger.r4_before_document_finalize(uuid,uuid,text)',
    'ledger._r4r_import_case_items(uuid,uuid)', 'ledger.tg_r4r_import_case_readiness_gate()',
    'ledger.r4_before_disable_pack(uuid,text)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.tg_r4r_import_case_readiness_gate()
  TO il_erp_owner, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
