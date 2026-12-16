-- ============================================================================
-- 0860 — BH-105: a stock document that waits for its allocation number (PENDING_SHAAM) can always post its stock when
-- the approval arrives.
--
-- Defect. A 305 of a stock item above the allocation threshold entered PENDING_SHAAM (number taken, no entry, no stock
--   movement; the stock exit is written at approval, phase 3, by ledger._r4a_on_finalized with the document posting
--   date). A 305 of the same item dated one day later was then FINALIZED with its exit. The approval of the first
--   document (ledger.record_shaam_outcome APPROVED) was refused 23514 INV_BACKDATED by the movement trigger: an exit
--   may not precede an existing exit of the item and pool. EMERGENCY_USED needs a pool number and DECISION_CANCEL needs
--   a prior refusal, so the first document kept its number and stayed PENDING_SHAAM for good. The same document just
--   below the threshold was refused INV_BACKDATED at finalize: the stock rule depended on the allocation threshold.
-- Rule. Compliance matrix C-15 (two-phase finalization: the number first, the posting on approval), C-07 (no partly
--   created document), C-02 (a number is used: the document can be neither issued nor cancelled). The approval of the
--   tax authority must always be recordable. The cost chronology rule (INV_BACKDATED) stays as it is for every movement.
--
-- Fix.
--   a. The date conditions of the movement trigger move into one helper, ledger._r4a_stock_date_gate (same order,
--      same codes, same texts): INV_PERIOD_CLOSED, INV_LOCKED_THROUGH, INV_BACKDATED. The movement trigger calls it, and
--      a new trigger calls it when a document enters PENDING_SHAAM (trg_r4a_pending_stock_gate, AFTER UPDATE OF status,
--      DRAFT -> PENDING_SHAAM), for every (item, valuation pool) of the stock plan of the document, on the document
--      posting date (the date that phase 3 gives the movements). A refusal there rolls back the whole finalize call,
--      the series number included. The stock on hand is already checked at that point (_r4a_on_pending_shaam,
--      INV_NEGATIVE_STOCK) and phase 3 does not check it again for a document that holds a reservation.
--   b. While a document is PENDING_SHAAM, its (item, pool, posting date) pairs are a hold, kept in the new table
--      ledger.inventory_pending_stock_holds (written once at PENDING_SHAAM entry; a hold counts while the document is
--      PENDING_SHAAM, so approval and cancellation release it with no write). With a hold on (item, pool) at date D:
--        - a new stock exit of that item and pool dated after D is refused INV_PENDING_SHAAM_HOLD, which names the
--          pending document (movement trigger: every source of an exit, a document, a count, an assembly, a transfer);
--        - a second document that would enter PENDING_SHAAM with a movement of that item and pool dated before D, or
--          with an exit dated after D, is refused INV_PENDING_SHAAM_HOLD (pend entry). Two pending documents of one
--          item and pool therefore share one posting date, or the later one has only entries dated after the earlier
--          one: then every order of the two approvals posts (OQ-50).
--      Not changed: a movement dated on or before D, an entry dated after D, and every movement of another item or pool.
--      The stock date of a pending document stays its posting date.
--   c. A period close or an inventory lock cannot strand a pending document: the REGULAR period that holds the posting
--      date of a hold cannot leave OPEN (trg_r4a_period_close_pending_stock, BEFORE UPDATE OF gl_status ON
--      fiscal_periods, PERIOD_CLOSE_PENDING_SHAAM_STOCK), and inventory_locked_through cannot reach that date
--      (trg_r4a_inventory_lock_pending_stock, BEFORE INSERT OR UPDATE OF inventory_locked_through ON
--      tenant_enabled_packs, INV_LOCK_PENDING_SHAAM_STOCK). Before 0860 neither write looked at pending documents.
-- Concurrency. The pend gate takes the stock plan locks of the document (ledger._r4a_lock_plan: the rank-18 advisory
--   lock of each (item, pool), the period and pack rows FOR SHARE NOWAIT) before it reads. Every stock movement holds the
--   rank-18 lock of its (item, pool) (_r4a_move asserts it), close_period locks the period row FOR UPDATE and an update
--   of tenant_enabled_packs locks the pack row. So a pend and a conflicting exit, close or lock are ordered: the second
--   one reads the first one's commit or gets 40001 R4A_LOCK_RETRY. Lock order: no new rank; the hold table is written
--   after the rank-18 / 30 locks of the plan.
-- New objects: table ledger.inventory_pending_stock_holds (tenant-scoped, FORCE RLS, pack-gated policy, TRUNCATE block,
--   written by il_erp_guard only; no foreign key into a pack table, spec #46); functions ledger._r4a_stock_date_gate,
--   ledger._r4a_pending_hold_conflict, ledger.tg_r4a_pending_stock_gate, ledger.tg_r4a_period_close_pending_stock,
--   ledger.tg_r4a_inventory_lock_pending_stock (SECURITY DEFINER, owner il_erp_guard, pinned search_path, no PUBLIC
--   EXECUTE); four triggers (ENABLE ALWAYS).
-- Replaced: ledger.tg_r4a_movement_before_insert, from pg_get_functiondef on a DB migrated through 0831. Owner
--   il_erp_guard, SECURITY INVOKER (it reads current_user), VOLATILE, search_path and ACL are kept. Only the three date
--   checks now call the helper, and the hold check follows them; every other line is unchanged.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- the hold table
CREATE TABLE ledger.inventory_pending_stock_holds (
  id             UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id      UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  document_id    UUID NOT NULL,
  item_id        UUID NOT NULL,   -- pack reference, written from the stock plan (no FK into a pack table, spec #46)
  valuation_pool TEXT NOT NULL,
  movement_date  DATE NOT NULL,   -- the document posting date: the date phase 3 gives the movements
  has_exit       BOOLEAN NOT NULL,
  has_entry      BOOLEAN NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, document_id, item_id, valuation_pool),
  FOREIGN KEY (tenant_id, document_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  CHECK (has_exit OR has_entry)
);
CREATE INDEX idx_inventory_pending_stock_holds_key ON ledger.inventory_pending_stock_holds (tenant_id, item_id, valuation_pool, movement_date);
CREATE INDEX idx_inventory_pending_stock_holds_date ON ledger.inventory_pending_stock_holds (tenant_id, movement_date);
ALTER TABLE ledger.inventory_pending_stock_holds OWNER TO il_erp_owner;
COMMENT ON TABLE ledger.inventory_pending_stock_holds IS
  'Pack A (0860, BH-105): the (item, pool, posting date) of each stock document while it is PENDING_SHAAM. A row counts only while its document is PENDING_SHAAM. Written by ledger.tg_r4a_pending_stock_gate only.';

SET LOCAL ROLE il_erp_owner;
ALTER TABLE ledger.inventory_pending_stock_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.inventory_pending_stock_holds FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.inventory_pending_stock_holds FOR ALL
  USING (tenant_id = (SELECT ledger.current_tenant_id()))
  WITH CHECK (tenant_id = (SELECT ledger.current_tenant_id()) AND ledger.pack_enabled(tenant_id, 'PACK_INVENTORY_COMMERCE'));
CREATE TRIGGER trg_inventory_pending_stock_holds_no_truncate BEFORE TRUNCATE ON ledger.inventory_pending_stock_holds
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.inventory_pending_stock_holds ENABLE ALWAYS TRIGGER trg_inventory_pending_stock_holds_no_truncate;
REVOKE ALL ON ledger.inventory_pending_stock_holds FROM PUBLIC;
GRANT SELECT, INSERT ON ledger.inventory_pending_stock_holds TO il_erp_guard;
GRANT SELECT ON ledger.inventory_pending_stock_holds TO il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
RESET ROLE;
-- zero PAN (BH-93 class): the kernel writes the text column valuation_pool from a document; the guard scans it
CREATE TRIGGER trg_00_inventory_pending_stock_holds_zero_pan BEFORE INSERT OR UPDATE ON ledger.inventory_pending_stock_holds
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
ALTER TABLE ledger.inventory_pending_stock_holds ENABLE ALWAYS TRIGGER trg_00_inventory_pending_stock_holds_zero_pan;

-- ---------------------------------------------------------------------------- a. the date conditions of a stock movement
-- Same order, codes and texts as the movement trigger had them (0041). Returns the REGULAR period of the date.
CREATE FUNCTION ledger._r4a_stock_date_gate(p_tenant_id uuid, p_item_id uuid, p_pool text, p_date date)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c    ledger.tenant_enabled_packs%ROWTYPE := ledger._r4a_cfg(p_tenant_id);
  v_fp ledger.fiscal_periods%ROWTYPE;
BEGIN
  -- period: REGULAR + gl OPEN, and after inventory_locked_through
  SELECT * INTO v_fp FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND period_kind = 'REGULAR' AND p_date BETWEEN start_date AND end_date
   ORDER BY start_date DESC LIMIT 1;
  IF NOT FOUND OR v_fp.gl_status <> 'OPEN' THEN
    RAISE EXCEPTION 'INV_PERIOD_CLOSED: no OPEN regular period covers %', p_date USING ERRCODE = '23514';
  END IF;
  IF c.inventory_locked_through IS NOT NULL AND p_date <= c.inventory_locked_through THEN
    RAISE EXCEPTION 'INV_LOCKED_THROUGH: inventory is locked through %', c.inventory_locked_through USING ERRCODE = '23514';
  END IF;
  -- chronology: never before an existing exit of the same item/pool (cost already consumed)
  IF EXISTS (SELECT 1 FROM ledger.inventory_movements m
              WHERE m.tenant_id = p_tenant_id AND m.item_id = p_item_id AND m.valuation_pool = p_pool
                AND m.qty_delta_scaled4 < 0 AND m.movement_date > p_date) THEN
    RAISE EXCEPTION 'INV_BACKDATED: % precedes an existing exit of item %', p_date, p_item_id USING ERRCODE = '23514';
  END IF;
  RETURN v_fp.id;
END;
$function$;
ALTER FUNCTION ledger._r4a_stock_date_gate(uuid, uuid, text, date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._r4a_stock_date_gate(uuid, uuid, text, date) FROM PUBLIC;

-- ---------------------------------------------------------------------------- b. a hold of another pending document
-- The first hold of another PENDING_SHAAM document on (item, pool) that a stock write dated p_date conflicts with:
--   p_exit:  that document has a movement dated before p_date (the new exit would follow it);
--   always:  that document has an exit dated after p_date (the new movement would precede it).
-- p_any_after = false checks the first case only (the movement trigger: an entry dated before a pending exit is posted
-- before that exit in time, which is the order INV_BACKDATED wants).
CREATE FUNCTION ledger._r4a_pending_hold_conflict(p_tenant_id uuid, p_item_id uuid, p_pool text, p_date date,
                                                  p_exit boolean, p_any_after boolean, p_self_doc uuid)
 RETURNS TABLE(document_id uuid, doc_type text, doc_no text, movement_date date)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT o.id, o.doc_type::text, o.doc_no::text, h.movement_date
    FROM ledger.inventory_pending_stock_holds h
    JOIN ledger.documents o ON o.tenant_id = h.tenant_id AND o.id = h.document_id
   WHERE h.tenant_id = p_tenant_id AND h.item_id = p_item_id AND h.valuation_pool = p_pool
     AND o.status = 'PENDING_SHAAM' AND o.id IS DISTINCT FROM p_self_doc
     AND ((p_exit AND h.movement_date < p_date) OR (p_any_after AND h.has_exit AND h.movement_date > p_date))
   ORDER BY h.movement_date, o.id
   LIMIT 1
$function$;
ALTER FUNCTION ledger._r4a_pending_hold_conflict(uuid, uuid, text, date, boolean, boolean, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._r4a_pending_hold_conflict(uuid, uuid, text, date, boolean, boolean, uuid) FROM PUBLIC;

-- ---------------------------------------------------------------------------- the movement trigger (a + b)
CREATE OR REPLACE FUNCTION ledger.tg_r4a_movement_before_insert()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.tenant_enabled_packs%ROWTYPE;
  v_fp   ledger.fiscal_periods%ROWTYPE;
  v_wh   RECORD;
  v_item RECORD;
  v_lot  RECORD;
  v_hold RECORD;   -- 0860 (BH-105)
  v_out  BOOLEAN := NEW.qty_delta_scaled4 < 0;
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'INV_MOVEMENT_SERVER_ONLY: inventory_movements are written by Pack A functions only' USING ERRCODE = '42501';
  END IF;
  c := ledger._r4a_cfg(NEW.tenant_id);
  SELECT warehouse_kind, valuation_pool, is_active INTO v_wh FROM ledger.warehouses WHERE tenant_id = NEW.tenant_id AND id = NEW.warehouse_id;
  SELECT item_kind, track_lots INTO v_item FROM ledger.items WHERE tenant_id = NEW.tenant_id AND id = NEW.item_id;
  NEW.valuation_pool := v_wh.valuation_pool;

  -- 0860: period (REGULAR + gl OPEN), inventory_locked_through and chronology (INV_BACKDATED), in that order; the
  -- pend gate (trg_r4a_pending_stock_gate) applies the same helper when a document enters PENDING_SHAAM
  NEW.fiscal_period_id := ledger._r4a_stock_date_gate(NEW.tenant_id, NEW.item_id, NEW.valuation_pool, NEW.movement_date);
  -- 0860 (BH-105): an exit may not follow the stock of a document that waits for its allocation number: that document
  -- posts its movements at approval with its own (earlier) date, and INV_BACKDATED would then refuse the approval
  IF v_out THEN
    SELECT * INTO v_hold
      FROM ledger._r4a_pending_hold_conflict(NEW.tenant_id, NEW.item_id, NEW.valuation_pool, NEW.movement_date,
                                             true, false, NEW.source_document_id);
    IF FOUND THEN
      RAISE EXCEPTION 'INV_PENDING_SHAAM_HOLD: an exit of item % dated % would follow the stock of document % % (%), which waits for its allocation number with stock dated %; record the allocation outcome of that document first',
        NEW.item_id, NEW.movement_date, v_hold.doc_type, COALESCE(v_hold.doc_no, ''), v_hold.document_id, v_hold.movement_date
        USING ERRCODE = '23514';
    END IF;
  END IF;

  IF v_item.item_kind NOT IN ('STOCK','PRE_ASSEMBLED_KIT') THEN
    RAISE EXCEPTION 'INV_ITEM_NOT_STOCKED: item kind % carries no stock', v_item.item_kind USING ERRCODE = '23514';
  END IF;
  IF v_item.track_lots AND NEW.lot_id IS NULL THEN
    RAISE EXCEPTION 'INV_LOT_REQUIRED: item % tracks lots', NEW.item_id USING ERRCODE = '23514';
  END IF;
  IF NOT v_wh.is_active THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_INACTIVE' USING ERRCODE = '23514';
  END IF;

  -- warehouse x movement-kind matrix (R4-ADJ-06)
  IF NEW.movement_kind IN ('SALES_DELIVERY_200','SALES_DIRECT_305_320','KIT_COMPONENT_OUT')
     AND v_wh.warehouse_kind IN ('BONDED','QUARANTINE_DAMAGED','CUSTOMER_REWORK') THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_KIND_FORBIDDEN: % may not leave a % warehouse', NEW.movement_kind, v_wh.warehouse_kind USING ERRCODE = '23514';
  END IF;
  IF NEW.movement_kind IN ('ASSEMBLY_OUT_910','ASSEMBLY_IN_900') AND v_wh.warehouse_kind <> 'REGULAR' THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_KIND_FORBIDDEN: assembly only in a REGULAR warehouse' USING ERRCODE = '23514';
  END IF;
  IF NEW.movement_kind = 'BONDED_RELEASE_OUT' AND v_wh.warehouse_kind <> 'BONDED' THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_KIND_FORBIDDEN: bonded release leaves a BONDED warehouse' USING ERRCODE = '23514';
  END IF;
  IF NEW.movement_kind = 'BONDED_RELEASE_IN' AND v_wh.warehouse_kind = 'BONDED' THEN
    RAISE EXCEPTION 'INV_WAREHOUSE_KIND_FORBIDDEN: bonded release enters a non-BONDED warehouse' USING ERRCODE = '23514';
  END IF;

  -- lots: an exit to a customer may not use an expired or held lot (R4-ADJ-18, REG-19)
  IF NEW.lot_id IS NOT NULL THEN
    SELECT expiry_date, qc_status INTO v_lot FROM ledger.inventory_lots WHERE tenant_id = NEW.tenant_id AND id = NEW.lot_id;
    IF v_out AND NEW.movement_kind IN ('SALES_DELIVERY_200','SALES_DIRECT_305_320','KIT_COMPONENT_OUT') THEN
      IF v_lot.expiry_date IS NOT NULL AND v_lot.expiry_date < NEW.movement_date THEN
        RAISE EXCEPTION 'INV_LOT_EXPIRED: lot % expired on %', NEW.lot_id, v_lot.expiry_date USING ERRCODE = '23514';
      END IF;
      IF v_lot.qc_status <> 'RELEASED' THEN
        RAISE EXCEPTION 'INV_LOT_NOT_RELEASED: lot % is %', NEW.lot_id, v_lot.qc_status USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

-- ---------------------------------------------------------------------------- a + b at PENDING_SHAAM entry
CREATE FUNCTION ledger.tg_r4a_pending_stock_gate()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_plan ledger._r4a_move_plan[];
  v_act  UUID;
  k      RECORD;
  v_hold RECORD;
BEGIN
  IF NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    RETURN NULL;   -- no stock hook runs at approval either (ledger.on_document_finalized)
  END IF;
  -- the plan phase 3 will move (both directions; 830 does not enter PENDING_SHAAM)
  SELECT array_agg(x ORDER BY x.ord) INTO v_plan
    FROM ledger._r4a_plan_document(NEW.tenant_id, NEW.id, false) x WHERE x.qty <> 0;
  IF v_plan IS NULL THEN
    RETURN NULL;
  END IF;
  v_act := COALESCE(ledger._r4a_doc_actor(NEW.tenant_id, NEW.id), NEW.created_by);
  PERFORM ledger._r4a_lock_plan(NEW.tenant_id, v_act, NEW.posting_date, v_plan);   -- 1-19 NOWAIT (re-entrant), 30

  FOR k IN SELECT x.item_id, w.valuation_pool AS pool, bool_or(x.qty < 0) AS has_exit, bool_or(x.qty > 0) AS has_entry
             FROM unnest(v_plan) x
             JOIN ledger.warehouses w ON w.tenant_id = NEW.tenant_id AND w.id = x.warehouse_id
            GROUP BY 1, 2 ORDER BY 1, 2 LOOP
    -- the movement trigger conditions, on the date phase 3 will use
    PERFORM ledger._r4a_stock_date_gate(NEW.tenant_id, k.item_id, k.pool, NEW.posting_date);
    -- another pending document of this item and pool: one approval order would refuse the other
    SELECT * INTO v_hold
      FROM ledger._r4a_pending_hold_conflict(NEW.tenant_id, k.item_id, k.pool, NEW.posting_date, k.has_exit, true, NEW.id);
    IF FOUND THEN
      RAISE EXCEPTION 'INV_PENDING_SHAAM_HOLD: the stock of item % dated % conflicts with document % % (%), which waits for its allocation number with stock dated %; record the allocation outcome of that document first',
        k.item_id, NEW.posting_date, v_hold.doc_type, COALESCE(v_hold.doc_no, ''), v_hold.document_id, v_hold.movement_date
        USING ERRCODE = '23514';
    END IF;
    INSERT INTO ledger.inventory_pending_stock_holds (tenant_id, document_id, item_id, valuation_pool, movement_date, has_exit, has_entry)
    VALUES (NEW.tenant_id, NEW.id, k.item_id, k.pool, NEW.posting_date, k.has_exit, k.has_entry);
  END LOOP;
  RETURN NULL;
END;
$function$;
ALTER FUNCTION ledger.tg_r4a_pending_stock_gate() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_r4a_pending_stock_gate() FROM PUBLIC;

-- the name sorts after trg_r4_documents_after_status (its reservation runs first; the gate reads after it)
CREATE TRIGGER trg_r4a_pending_stock_gate
  AFTER UPDATE OF status ON ledger.documents
  FOR EACH ROW WHEN (OLD.status = 'DRAFT' AND NEW.status = 'PENDING_SHAAM')
  EXECUTE FUNCTION ledger.tg_r4a_pending_stock_gate();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_r4a_pending_stock_gate;

-- ---------------------------------------------------------------------------- c. period close and inventory lock
CREATE FUNCTION ledger.tg_r4a_period_close_pending_stock()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v RECORD;
BEGIN
  SELECT o.id, o.doc_type::text AS doc_type, o.doc_no::text AS doc_no, h.movement_date INTO v
    FROM ledger.inventory_pending_stock_holds h
    JOIN ledger.documents o ON o.tenant_id = h.tenant_id AND o.id = h.document_id
   WHERE h.tenant_id = NEW.tenant_id AND h.movement_date BETWEEN NEW.start_date AND NEW.end_date
     AND o.status = 'PENDING_SHAAM'
   ORDER BY h.movement_date, o.id
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'PERIOD_CLOSE_PENDING_SHAAM_STOCK: period % cannot leave OPEN: document % % (%) waits for its allocation number with stock dated %; record the allocation outcome first',
      NEW.period_code, v.doc_type, COALESCE(v.doc_no, ''), v.id, v.movement_date
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_r4a_period_close_pending_stock() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_r4a_period_close_pending_stock() FROM PUBLIC;

CREATE TRIGGER trg_r4a_period_close_pending_stock
  BEFORE UPDATE OF gl_status ON ledger.fiscal_periods
  FOR EACH ROW WHEN (OLD.gl_status = 'OPEN' AND NEW.gl_status <> 'OPEN' AND NEW.period_kind = 'REGULAR')
  EXECUTE FUNCTION ledger.tg_r4a_period_close_pending_stock();
ALTER TABLE ledger.fiscal_periods ENABLE ALWAYS TRIGGER trg_r4a_period_close_pending_stock;

CREATE FUNCTION ledger.tg_r4a_inventory_lock_pending_stock()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v RECORD;
BEGIN
  SELECT o.id, o.doc_type::text AS doc_type, o.doc_no::text AS doc_no, h.movement_date INTO v
    FROM ledger.inventory_pending_stock_holds h
    JOIN ledger.documents o ON o.tenant_id = h.tenant_id AND o.id = h.document_id
   WHERE h.tenant_id = NEW.tenant_id AND h.movement_date <= NEW.inventory_locked_through
     AND o.status = 'PENDING_SHAAM'
   ORDER BY h.movement_date, o.id
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'INV_LOCK_PENDING_SHAAM_STOCK: inventory cannot be locked through %: document % % (%) waits for its allocation number with stock dated %; record the allocation outcome first',
      NEW.inventory_locked_through, v.doc_type, COALESCE(v.doc_no, ''), v.id, v.movement_date
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_r4a_inventory_lock_pending_stock() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_r4a_inventory_lock_pending_stock() FROM PUBLIC;

CREATE TRIGGER trg_r4a_inventory_lock_pending_stock
  BEFORE UPDATE OF inventory_locked_through ON ledger.tenant_enabled_packs
  FOR EACH ROW WHEN (NEW.inventory_locked_through IS NOT NULL
                     AND NEW.inventory_locked_through IS DISTINCT FROM OLD.inventory_locked_through)
  EXECUTE FUNCTION ledger.tg_r4a_inventory_lock_pending_stock();
ALTER TABLE ledger.tenant_enabled_packs ENABLE ALWAYS TRIGGER trg_r4a_inventory_lock_pending_stock;
CREATE TRIGGER trg_r4a_inventory_lock_pending_stock_ins
  BEFORE INSERT ON ledger.tenant_enabled_packs
  FOR EACH ROW WHEN (NEW.inventory_locked_through IS NOT NULL)
  EXECUTE FUNCTION ledger.tg_r4a_inventory_lock_pending_stock();
ALTER TABLE ledger.tenant_enabled_packs ENABLE ALWAYS TRIGGER trg_r4a_inventory_lock_pending_stock_ins;

-- ---------------------------------------------------------------------------- holds of documents already pending
-- A document that is PENDING_SHAAM before 0860 gets its hold from its stock plan now (no conflict check between pending
-- documents: their state is already on file). A document that the date conditions already refuse (it is stuck: a later
-- exit, a closed period or an inventory lock came first) gets no hold, because a hold would then refuse every later exit
-- of the item for good; the migration reports it with a NOTICE and the owner resolves it. A document whose plan cannot
-- be built is reported in the same way.
DO $$
DECLARE
  d RECORD;
  k RECORD;
BEGIN
  FOR d IN SELECT o.tenant_id, o.id, o.posting_date FROM ledger.documents o
            WHERE o.status = 'PENDING_SHAAM'
              AND EXISTS (SELECT 1 FROM ledger.tenant_enabled_packs p WHERE p.tenant_id = o.tenant_id
                             AND p.pack_code = 'PACK_INVENTORY_COMMERCE' AND p.disabled_at IS NULL)
            ORDER BY o.tenant_id, o.id LOOP
    BEGIN
      PERFORM set_config('app.tenant_id', d.tenant_id::text, true);
      FOR k IN SELECT x.item_id, w.valuation_pool AS pool, bool_or(x.qty < 0) AS has_exit, bool_or(x.qty > 0) AS has_entry
                 FROM ledger._r4a_plan_document(d.tenant_id, d.id, false) x
                 JOIN ledger.warehouses w ON w.tenant_id = d.tenant_id AND w.id = x.warehouse_id
                WHERE x.qty <> 0
                GROUP BY 1, 2 ORDER BY 1, 2 LOOP
        PERFORM ledger._r4a_stock_date_gate(d.tenant_id, k.item_id, k.pool, d.posting_date);
        INSERT INTO ledger.inventory_pending_stock_holds (tenant_id, document_id, item_id, valuation_pool, movement_date, has_exit, has_entry)
        VALUES (d.tenant_id, d.id, k.item_id, k.pool, d.posting_date, k.has_exit, k.has_entry);
      END LOOP;
    EXCEPTION WHEN OTHERS THEN
      RAISE NOTICE '0860: no stock hold for pending document % (tenant %): %', d.id, d.tenant_id, SQLERRM;
    END;
  END LOOP;
  PERFORM set_config('app.tenant_id', '', true);
END
$$;

-- ---------------------------------------------------------------------------- self-check
DO $$
DECLARE
  v_bad TEXT;
BEGIN
  IF (SELECT pg_get_userbyid(proowner) <> 'il_erp_guard' OR prosecdef OR provolatile <> 'v'
             OR proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, public, ledger']
             OR proacl::text IS DISTINCT FROM '{il_erp_guard=X/il_erp_guard}'
        FROM pg_proc WHERE oid = 'ledger.tg_r4a_movement_before_insert()'::regprocedure) THEN
    RAISE EXCEPTION '0860: ledger.tg_r4a_movement_before_insert lost its owner, security, volatility, search path or ACL';
  END IF;
  SELECT string_agg(p.oid::regprocedure::text, ', ') INTO v_bad
    FROM pg_proc p
   WHERE p.oid IN ('ledger._r4a_stock_date_gate(uuid,uuid,text,date)'::regprocedure,
                   'ledger._r4a_pending_hold_conflict(uuid,uuid,text,date,boolean,boolean,uuid)'::regprocedure,
                   'ledger.tg_r4a_pending_stock_gate()'::regprocedure,
                   'ledger.tg_r4a_period_close_pending_stock()'::regprocedure,
                   'ledger.tg_r4a_inventory_lock_pending_stock()'::regprocedure)
     AND (pg_get_userbyid(p.proowner) <> 'il_erp_guard' OR NOT p.prosecdef OR p.proconfig IS NULL
          OR has_function_privilege('public', p.oid, 'EXECUTE'));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION '0860: wrong owner, security, search path or PUBLIC execute on %', v_bad;
  END IF;
END
$$;
