-- =============================================================================
-- 0150  Ring 4 · Pack A (PACK_INVENTORY_COMMERCE) — gap closure, part 1 of 2
--        blanket orders (#61/#62), RMA (#63), serial numbers (#55), below-cost guard (#56)
-- -----------------------------------------------------------------------------
-- Everything here is opt-in and a strict no-op for tenants/items that do not use it:
--   * serials       — only items with items.track_serials = true (one unit per document line,
--                     document_lines.serial_number names the unit);
--   * below-cost    — only tenants with a tenant_inventory_guardrails row (no row = guard off);
--   * blanket       — only document lines linked with link_blanket_release();
--   * RMA           — only documents attached with attach_rma_return_document().
-- Part 2 (0151) wires the engines below into the Pack A finalize hook chain.
--
-- Constraints honoured (lane rules): no existing object dropped, no CHECK widened, no existing
-- function replaced in this file. The only new table (r4a_blanket_releases) is NOT registered in
-- _r4_pack_tables / _r4_pack_aux_tables (both are pinned by tests) and has NO foreign key into a pack
-- table (spec #46: 0 Core->Pack FKs); its pack references are checked by trigger instead. It still gets
-- ENABLE + FORCE RLS, a pack-gated p_tenant_iso policy, the TRUNCATE block and no PUBLIC grant.
--
-- Lock ranks (0035 _r4_lock_order): serials 19, blanket_orders / rma_orders 23, documents 26.
-- RPCs here take r4_prelock (ranks 1-5, 17) first. Inside the document hooks (rank 26 held) the
-- lower-rank rows are only re-taken with NOWAIT (40001 R4A_LOCK_RETRY on contention), exactly like
-- _r4a_hook_relock. The finalize_document wrapper already holds rank 1 (tenants FOR NO KEY UPDATE)
-- for every Pack A tenant, so all stock work of a tenant is serialised before the hooks run.
-- =============================================================================

-- ---------------------------------------------------------------------------
-- A. Additive columns on rma_orders (#63): the authorization record and the sold line it returns
-- ---------------------------------------------------------------------------
ALTER TABLE ledger.rma_orders
  ADD COLUMN source_line_id    UUID,
  ADD COLUMN authorized_by     UUID,
  ADD COLUMN authorized_at     TIMESTAMPTZ,
  ADD COLUMN goods_received_at TIMESTAMPTZ;
ALTER TABLE ledger.rma_orders
  ADD CONSTRAINT rma_orders_source_line_fk FOREIGN KEY (tenant_id, source_line_id)
    REFERENCES ledger.document_lines(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT rma_orders_authorized_by_fk FOREIGN KEY (tenant_id, authorized_by)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT;
COMMENT ON COLUMN ledger.rma_orders.goods_received_at IS
  'NULL = authorized, goods not yet back (status stays RECEIVED: the #63 CHECK has no AUTHORIZED value).';

-- ---------------------------------------------------------------------------
-- B. r4a_blanket_releases: one row per document line called off a blanket order line
-- ---------------------------------------------------------------------------
CREATE TABLE ledger.r4a_blanket_releases (
  id                    UUID PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id             UUID NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  blanket_order_id      UUID NOT NULL,   -- pack reference, trigger-checked (no FK into a pack table)
  blanket_order_line_id UUID NOT NULL,   -- pack reference, trigger-checked
  document_id           UUID NOT NULL,
  document_line_id      UUID NOT NULL,
  status                TEXT NOT NULL DEFAULT 'LINKED' CHECK (status IN ('LINKED','CONSUMED','CANCELLED')),
  released_qty_scaled4  BIGINT CHECK (released_qty_scaled4 IS NULL OR released_qty_scaled4 > 0),
  released_value_minor  BIGINT CHECK (released_value_minor IS NULL OR released_value_minor >= 0),
  linked_by             UUID NOT NULL,
  linked_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  consumed_at           TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, document_line_id),
  FOREIGN KEY (tenant_id, document_id, document_line_id) REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, linked_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  CHECK (status <> 'CONSUMED' OR (released_qty_scaled4 IS NOT NULL AND released_value_minor IS NOT NULL AND consumed_at IS NOT NULL))
);
CREATE INDEX idx_r4a_blanket_releases_line ON ledger.r4a_blanket_releases (tenant_id, blanket_order_line_id, status);
CREATE INDEX idx_r4a_blanket_releases_doc  ON ledger.r4a_blanket_releases (tenant_id, document_id);
ALTER TABLE ledger.r4a_blanket_releases OWNER TO il_erp_owner;
COMMENT ON TABLE ledger.r4a_blanket_releases IS
  'Pack A: call-off links document line -> blanket_order_lines (#62). Written only by Pack A functions.';

SET LOCAL ROLE il_erp_owner;
ALTER TABLE ledger.r4a_blanket_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.r4a_blanket_releases FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.r4a_blanket_releases FOR ALL
  USING (tenant_id = ledger.current_tenant_id())
  WITH CHECK (tenant_id = ledger.current_tenant_id() AND ledger.pack_enabled(tenant_id, 'PACK_INVENTORY_COMMERCE'));
RESET ROLE;
CREATE TRIGGER trg_r4a_blanket_releases_no_truncate BEFORE TRUNCATE ON ledger.r4a_blanket_releases
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.r4a_blanket_releases ENABLE ALWAYS TRIGGER trg_r4a_blanket_releases_no_truncate;
CREATE TRIGGER trg_r4a_blanket_releases_server_only BEFORE INSERT OR UPDATE ON ledger.r4a_blanket_releases
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_server_only();
ALTER TABLE ledger.r4a_blanket_releases ENABLE ALWAYS TRIGGER trg_r4a_blanket_releases_server_only;
REVOKE ALL ON ledger.r4a_blanket_releases FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.r4a_blanket_releases TO il_erp_guard;
GRANT SELECT ON ledger.r4a_blanket_releases TO il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- pack references (instead of FKs): the blanket line must belong to the named blanket order, same tenant
CREATE FUNCTION ledger.tg_r4a_blanket_release_refs()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM ledger.blanket_order_lines bl
                  WHERE bl.tenant_id = NEW.tenant_id AND bl.id = NEW.blanket_order_line_id
                    AND bl.blanket_order_id = NEW.blanket_order_id) THEN
    RAISE EXCEPTION 'BLANKET_REF_INVALID: blanket line % is not a line of blanket order %', NEW.blanket_order_line_id, NEW.blanket_order_id
      USING ERRCODE = '23503';
  END IF;
  IF TG_OP = 'UPDATE' AND (NEW.blanket_order_line_id IS DISTINCT FROM OLD.blanket_order_line_id
                           OR NEW.document_line_id IS DISTINCT FROM OLD.document_line_id) THEN
    RAISE EXCEPTION 'BLANKET_RELEASE_FROZEN: a release cannot be re-pointed' USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4a_blanket_release_refs BEFORE INSERT OR UPDATE ON ledger.r4a_blanket_releases
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_blanket_release_refs();
ALTER TABLE ledger.r4a_blanket_releases ENABLE ALWAYS TRIGGER trg_r4a_blanket_release_refs;

-- ---------------------------------------------------------------------------
-- C. Client-write guards on the tier2-writable pack tables (#61, #62, #63)
-- ---------------------------------------------------------------------------
-- blanket_orders: clients create DRAFTs and edit them; status and every non-DRAFT order are server-owned
CREATE FUNCTION ledger.tg_r4a_blanket_order_guard()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN RETURN NEW; END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'BLANKET_STATUS_SERVER_ONLY: a blanket order is created as DRAFT and activated by activate_blanket_order()'
        USING ERRCODE = '42501';
    END IF;
  ELSE
    IF OLD.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'BLANKET_FROZEN: blanket order % is %; only DRAFT orders can be edited', OLD.blanket_no, OLD.status
        USING ERRCODE = '55000';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
      RAISE EXCEPTION 'BLANKET_STATUS_SERVER_ONLY: status changes go through activate/close/expire_blanket_order(s)'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4a_blanket_order_guard BEFORE INSERT OR UPDATE ON ledger.blanket_orders
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_blanket_order_guard();
ALTER TABLE ledger.blanket_orders ENABLE ALWAYS TRIGGER trg_r4a_blanket_order_guard;

-- blanket_order_lines: the locked quantity/price/item freeze with the order; fulfilled_qty is server-owned
CREATE FUNCTION ledger.tg_r4a_blanket_line_guard()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_status TEXT;
BEGIN
  IF NEW.fulfilled_qty_scaled4 > NEW.committed_qty_scaled4 THEN
    RAISE EXCEPTION 'BLANKET_QTY_EXCEEDED: fulfilled % exceeds committed %', NEW.fulfilled_qty_scaled4, NEW.committed_qty_scaled4
      USING ERRCODE = '23514';
  END IF;
  IF current_user = 'il_erp_guard' THEN RETURN NEW; END IF;
  SELECT status INTO v_status FROM ledger.blanket_orders WHERE tenant_id = NEW.tenant_id AND id = NEW.blanket_order_id;
  IF v_status IS DISTINCT FROM 'DRAFT' THEN
    RAISE EXCEPTION 'BLANKET_FROZEN: lines of a % blanket order are locked', v_status USING ERRCODE = '55000';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    SELECT status INTO v_status FROM ledger.blanket_orders WHERE tenant_id = OLD.tenant_id AND id = OLD.blanket_order_id;
    IF v_status IS DISTINCT FROM 'DRAFT' THEN
      RAISE EXCEPTION 'BLANKET_FROZEN: lines of a % blanket order are locked', v_status USING ERRCODE = '55000';
    END IF;
  END IF;
  IF NEW.fulfilled_qty_scaled4 <> (CASE WHEN TG_OP = 'INSERT' THEN 0 ELSE OLD.fulfilled_qty_scaled4 END) THEN
    RAISE EXCEPTION 'BLANKET_FULFILLED_SERVER_ONLY: fulfilled quantity is tracked from finalized releases only'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4a_blanket_line_guard BEFORE INSERT OR UPDATE ON ledger.blanket_order_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_blanket_line_guard();
ALTER TABLE ledger.blanket_order_lines ENABLE ALWAYS TRIGGER trg_r4a_blanket_line_guard;

-- rma_orders: opened by authorize_rma(), moved by the hooks / advance_rma_status(); clients may edit notes only
CREATE FUNCTION ledger.tg_r4a_rma_guard()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN RETURN NEW; END IF;
  IF TG_OP = 'INSERT' THEN
    RAISE EXCEPTION 'RMA_SERVER_ONLY: an RMA is opened by authorize_rma()' USING ERRCODE = '42501';
  END IF;
  IF (to_jsonb(NEW) - 'notes') IS DISTINCT FROM (to_jsonb(OLD) - 'notes') THEN
    RAISE EXCEPTION 'RMA_SERVER_ONLY: only notes may be edited directly; status moves through the RMA functions'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4a_rma_guard BEFORE INSERT OR UPDATE ON ledger.rma_orders
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_rma_guard();
ALTER TABLE ledger.rma_orders ENABLE ALWAYS TRIGGER trg_r4a_rma_guard;

-- inventory_serials (#55): the state machine, for every writer (the guard included).
-- "IN_STOCK -> SHIPPED is refused unless the serial is IN_STOCK" — RESERVED is the same unit held by the
-- PENDING_SHAAM document that will ship it, so RESERVED -> SHIPPED is allowed only for that document.
CREATE FUNCTION ledger.tg_r4a_serial_state()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'INV_SERIAL_PERMANENT: serial history is never deleted' USING ERRCODE = '55000';
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'IN_STOCK' THEN
      RAISE EXCEPTION 'INV_SERIAL_STATE: a serial is created IN_STOCK, not %', NEW.status USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.item_id IS DISTINCT FROM OLD.item_id OR NEW.serial_no IS DISTINCT FROM OLD.serial_no THEN
    RAISE EXCEPTION 'INV_SERIAL_FROZEN: item and serial number never change' USING ERRCODE = '55000';
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status THEN
    IF NEW.status = 'SHIPPED' AND NOT (OLD.status = 'IN_STOCK'
         OR (OLD.status = 'RESERVED' AND NEW.shipped_document_id IS NOT DISTINCT FROM OLD.shipped_document_id)) THEN
      RAISE EXCEPTION 'INV_SERIAL_DOUBLE_SHIP: serial % is %, it cannot be shipped', OLD.serial_no, OLD.status USING ERRCODE = '23514';
    END IF;
    IF NOT ((OLD.status, NEW.status) IN (('IN_STOCK','RESERVED'), ('IN_STOCK','SHIPPED'), ('IN_STOCK','SCRAPPED'),
                                         ('RESERVED','SHIPPED'), ('RESERVED','SCRAPPED'), ('RESERVED','IN_STOCK'),
                                         ('SHIPPED','RETURNED'), ('SHIPPED','IN_STOCK'),
                                         ('RETURNED','IN_STOCK'))) THEN
      RAISE EXCEPTION 'INV_SERIAL_STATE: % -> % is not a serial transition', OLD.status, NEW.status USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4a_serial_state BEFORE INSERT OR UPDATE OR DELETE ON ledger.inventory_serials
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4a_serial_state();
ALTER TABLE ledger.inventory_serials ENABLE ALWAYS TRIGGER trg_r4a_serial_state;

-- ---------------------------------------------------------------------------
-- D. Shared helpers
-- ---------------------------------------------------------------------------
-- NOWAIT row lock for a lower rank taken while the document row (rank 26) is held
CREATE FUNCTION ledger._r4a_nowait_lock(p_sql TEXT, p_id UUID, p_tenant_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  EXECUTE p_sql USING p_tenant_id, p_id;
EXCEPTION WHEN lock_not_available THEN
  RAISE EXCEPTION 'R4A_LOCK_RETRY: % row % is locked by a concurrent transaction; retry', split_part(p_sql, ' ', 4), p_id
    USING ERRCODE = '40001';
END;
$$;

-- tenant guardrails row (#56) or NULL (no row = guardrails not configured)
CREATE FUNCTION ledger._r4a_guardrails(p_tenant_id UUID)
RETURNS ledger.tenant_inventory_guardrails LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$ SELECT g FROM ledger.tenant_inventory_guardrails g WHERE g.tenant_id = p_tenant_id $$;

CREATE FUNCTION ledger._r4a_hook_actor(p_tenant_id UUID, p_doc_id UUID)
RETURNS UUID LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$ SELECT COALESCE(NULLIF(current_setting('r4a.actor', true), '')::uuid, ledger._r4a_doc_actor(p_tenant_id, p_doc_id)) $$;

-- same customer or same credit group (billing customer)
CREATE FUNCTION ledger._r4a_same_customer(p_tenant_id UUID, p_a UUID, p_b UUID)
RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT p_a IS NOT NULL AND p_b IS NOT NULL AND (p_a = p_b OR
    (SELECT COALESCE(a.billing_customer_id, a.id) = COALESCE(b.billing_customer_id, b.id)
       FROM ledger.customers a, ledger.customers b
      WHERE a.tenant_id = p_tenant_id AND a.id = p_a AND b.tenant_id = p_tenant_id AND b.id = p_b))
$$;

-- ---------------------------------------------------------------------------
-- E. Guardrails RPC (#56) — UPDATE_PACK_SETTINGS token bound to PACK_INVENTORY_COMMERCE
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.set_inventory_guardrails(p_tenant_id UUID, p_below_cost_sale_mode TEXT, p_min_margin_bps INTEGER,
  p_enforce_serial_on_delivery BOOLEAN, p_duplicate_sku_in_order_mode TEXT, p_approval_token_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'UPDATE_PACK_SETTINGS',
                                   ledger.pack_token_target(p_tenant_id, 'PACK_INVENTORY_COMMERCE'), v_actor);  -- 50
  INSERT INTO ledger.tenant_inventory_guardrails (tenant_id, duplicate_sku_in_order_mode, below_cost_sale_mode, min_margin_bps,
    enforce_serial_on_delivery, updated_by, updated_at)
  VALUES (p_tenant_id, COALESCE(p_duplicate_sku_in_order_mode, 'WARN'), COALESCE(p_below_cost_sale_mode, 'WARN'), p_min_margin_bps,
    COALESCE(p_enforce_serial_on_delivery, true), v_actor, now())
  ON CONFLICT (tenant_id) DO UPDATE SET
    duplicate_sku_in_order_mode = EXCLUDED.duplicate_sku_in_order_mode, below_cost_sale_mode = EXCLUDED.below_cost_sale_mode,
    min_margin_bps = EXCLUDED.min_margin_bps, enforce_serial_on_delivery = EXCLUDED.enforce_serial_on_delivery,
    updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at;
  PERFORM ledger.append_audit_event(p_tenant_id, 'INV_GUARDRAILS_UPDATED', 'tenant_inventory_guardrails', p_tenant_id, v_actor, NULL, NULL,
    jsonb_build_object('below_cost_sale_mode', p_below_cost_sale_mode, 'min_margin_bps', p_min_margin_bps,
                       'enforce_serial_on_delivery', p_enforce_serial_on_delivery, 'approval_token_id', p_approval_token_id));
END;
$$;

-- ---------------------------------------------------------------------------
-- F. Below-cost sale guard (#56, PAIN-51). Runs once, at DRAFT -> PENDING_SHAAM / FINALIZED.
--    Scope: positive lines of STOCK / PRE_ASSEMBLED_KIT items on 100 / 200 / 305 / 320 (unpriced 200 lines
--    and EXCLUDED_CONSIGNMENT warehouses skipped). Cost = the pool's current average value
--    (FIFO: open layers net of shortfall; MOVING_AVERAGE: running average), else the last unit cost.
--    Floor = cost * (10000 + min_margin_bps) / 10000. Net = line total ex VAT - document-discount share (ILS).
--    WARN: notice + audit event, never raises. BLOCK: needs an OVERRIDE_BELOW_COST token for this document
--    (passed as finalize_document's override token; consumed here, approver <> actor).
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_below_cost_check(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  g      ledger.tenant_inventory_guardrails;
  d      RECORD;
  l      RECORD;
  st     RECORD;
  v_def  UUID;
  v_pool TEXT;
  v_cost BIGINT;
  v_floor BIGINT;
  v_net  BIGINT;
  v_hits JSONB := '[]'::jsonb;
  v_tok  UUID := NULLIF(current_setting('r4a.below_cost_token', true), '')::uuid;
  v_act  UUID;
BEGIN
  g := ledger._r4a_guardrails(p_tenant_id);
  IF g.tenant_id IS NULL OR g.below_cost_sale_mode = 'ALLOW' THEN RETURN; END IF;
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF d.doc_type NOT IN ('100','200','305','320') THEN RETURN; END IF;
  SELECT id INTO v_def FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND is_default AND is_active ORDER BY id LIMIT 1;
  FOR l IN SELECT dl.* FROM ledger.document_lines dl JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
            WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id AND dl.base_qty_scaled4 > 0
              AND i.item_kind IN ('STOCK','PRE_ASSEMBLED_KIT') AND NOT dl.is_financial_credit_only
            ORDER BY dl.line_no LOOP
    CONTINUE WHEN d.doc_type = '200' AND l.line_total_ex_vat_agorot = 0;
    SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = COALESCE(l.warehouse_id, v_def);
    CONTINUE WHEN v_pool IS NULL OR v_pool = 'EXCLUDED_CONSIGNMENT';
    SELECT * INTO st FROM ledger._r4a_pool_state(p_tenant_id, l.item_id, v_pool);
    v_cost := CASE WHEN st.qty > 0 AND st.value > 0 THEN ledger._r4a_rdiv(st.value::numeric * l.base_qty_scaled4, st.qty)
                   ELSE ledger._r4a_rdiv(ledger._r4a_last_unit_cost(p_tenant_id, l.item_id, v_pool)::numeric * l.base_qty_scaled4, 100000000) END;
    CONTINUE WHEN v_cost <= 0;
    v_floor := ledger._r4a_rdiv(v_cost::numeric * (10000 + COALESCE(g.min_margin_bps, 0)), 10000);
    v_net := l.line_total_ex_vat_agorot - COALESCE(l.line_doc_discount_alloc_agorot, 0);
    IF v_net < v_floor THEN
      v_hits := v_hits || jsonb_build_object('line_no', l.line_no, 'item_id', l.item_id, 'net_agorot', v_net,
                                             'cost_agorot', v_cost, 'floor_agorot', v_floor);
    END IF;
  END LOOP;
  IF jsonb_array_length(v_hits) = 0 THEN RETURN; END IF;
  v_act := ledger._r4a_hook_actor(p_tenant_id, p_doc_id);
  IF g.below_cost_sale_mode = 'WARN' THEN
    RAISE NOTICE 'INV_BELOW_COST_SALE_WARNING: document % sells % line(s) below the cost floor', p_doc_id, jsonb_array_length(v_hits);
    PERFORM ledger.append_audit_event(p_tenant_id, 'INV_BELOW_COST_SALE_WARNING', 'documents', p_doc_id, v_act, NULL, NULL,
      jsonb_build_object('mode', 'WARN', 'lines', v_hits));
    RETURN;
  END IF;
  -- BLOCK
  IF v_tok IS NULL THEN
    RAISE EXCEPTION 'INV_BELOW_COST_SALE: line % sells at % agorot, below the cost floor % agorot (OVERRIDE_BELOW_COST token required)',
      v_hits->0->>'line_no', v_hits->0->>'net_agorot', v_hits->0->>'floor_agorot' USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, v_tok, 'OVERRIDE_BELOW_COST', p_doc_id, v_act);            -- 50
  PERFORM set_config('r4a.below_cost_token', '', true);
  PERFORM ledger.append_audit_event(p_tenant_id, 'INV_BELOW_COST_SALE_OVERRIDE', 'documents', p_doc_id, v_act, NULL, NULL,
    jsonb_build_object('mode', 'BLOCK', 'token_id', v_tok, 'lines', v_hits));
END;
$$;

-- ---------------------------------------------------------------------------
-- G. Serial engine (#55, PAIN-51). A serialized item (items.track_serials) moves exactly one unit per
--    document line and document_lines.serial_number names it. Keyed on the quantity the line actually
--    moves (linked 200 <-> 305 lines move 0 and need no serial). Phases:
--      CHECK   (DRAFT -> PENDING/FINALIZED)  validate + lock; no writes
--      RESERVE (-> PENDING_SHAAM)            outbound IN_STOCK -> RESERVED (held for this document)
--      APPLY   (-> FINALIZED)                validate again (the after-insert path skips CHECK) and move
--      RELEASE (PENDING_SHAAM -> CANCELLED_BEFORE_ISSUE)  RESERVED by this document -> IN_STOCK
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_serial_lines(p_tenant_id UUID, p_doc_id UUID)
RETURNS TABLE (line_id UUID, line_no INTEGER, item_id UUID, serial_no TEXT, warehouse_id UUID, to_warehouse_id UUID,
               lot_id UUID, moved_qty BIGINT, is_in BOOLEAN, is_sales_return BOOLEAN)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  d     RECORD;
  l     RECORD;
  v_dir INT;
  v_def UUID;
BEGIN
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  v_dir := ledger._r4a_doc_direction(d.doc_type);
  IF v_dir = 0 AND d.doc_type <> '830' THEN RETURN; END IF;
  SELECT id INTO v_def FROM ledger.warehouses w WHERE w.tenant_id = p_tenant_id AND w.is_default AND w.is_active ORDER BY w.id LIMIT 1;
  FOR l IN SELECT dl.* FROM ledger.document_lines dl JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
            WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id AND i.track_serials
              AND i.item_kind IN ('STOCK','PRE_ASSEMBLED_KIT')
            ORDER BY dl.line_no LOOP
    CONTINUE WHEN d.doc_type IN ('330','710') AND l.is_financial_credit_only;
    CONTINUE WHEN d.doc_type = '700' AND l.import_case_id IS NOT NULL;
    line_id := l.id; line_no := l.line_no; item_id := l.item_id; serial_no := NULLIF(btrim(l.serial_number), '');
    warehouse_id := COALESCE(l.warehouse_id, v_def); to_warehouse_id := l.to_warehouse_id; lot_id := l.lot_id;
    moved_qty := GREATEST(0, abs(l.base_qty_scaled4) - ledger._r4a_linked_moved(p_tenant_id, l.id, d.doc_type));
    IF d.doc_type = '830' THEN
      is_in := false; is_sales_return := false;
    ELSE
      is_in := (v_dir > 0) = (l.base_qty_scaled4 > 0);
      is_sales_return := is_in AND d.doc_type IN ('200','205','210','305','320','330','345');
    END IF;
    RETURN NEXT;
  END LOOP;
END;
$$;

CREATE FUNCTION ledger._r4a_serial_apply(p_tenant_id UUID, p_doc_id UUID, p_phase TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  d        RECORD;
  x        RECORD;
  s        ledger.inventory_serials%ROWTYPE;
  g        ledger.tenant_inventory_guardrails;
  v_enf    BOOLEAN;
  v_seen   TEXT[] := '{}';
  v_key    TEXT;
  v_mv     UUID;
  v_mvlot  UUID;
  v_srcser TEXT;
  v_shipc  UUID;
  v_shipt  TEXT;
BEGIN
  IF p_phase NOT IN ('CHECK','RESERVE','APPLY','RELEASE') THEN
    RAISE EXCEPTION 'INV_SERIAL_PHASE: %', p_phase USING ERRCODE = '22023';
  END IF;
  IF p_phase = 'RELEASE' THEN
    UPDATE ledger.inventory_serials SET status = 'IN_STOCK', shipped_document_id = NULL
     WHERE tenant_id = p_tenant_id AND status = 'RESERVED' AND shipped_document_id = p_doc_id;
    RETURN;
  END IF;
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  g := ledger._r4a_guardrails(p_tenant_id);
  v_enf := COALESCE(g.enforce_serial_on_delivery, true);

  FOR x IN SELECT * FROM ledger._r4a_serial_lines(p_tenant_id, p_doc_id) LOOP
    CONTINUE WHEN x.moved_qty = 0;
    CONTINUE WHEN p_phase = 'RESERVE' AND (x.is_in OR d.doc_type = '830');
    IF x.moved_qty <> 10000 THEN
      RAISE EXCEPTION 'INV_SERIAL_LINE_QTY: line % of a serialized item must move exactly one unit (moves % scaled4)',
        x.line_no, x.moved_qty USING ERRCODE = '23514';
    END IF;
    IF x.serial_no IS NULL THEN
      CONTINUE WHEN NOT x.is_in AND NOT v_enf;
      RAISE EXCEPTION 'INV_SERIAL_REQUIRED: line % moves a serialized item and needs serial_number', x.line_no USING ERRCODE = '23514';
    END IF;
    v_key := x.item_id::text || '|' || x.serial_no;
    IF v_key = ANY (v_seen) THEN
      RAISE EXCEPTION 'INV_SERIAL_DUPLICATE_IN_DOCUMENT: serial % appears twice', x.serial_no USING ERRCODE = '23514';
    END IF;
    v_seen := v_seen || v_key;

    s := NULL;
    SELECT * INTO s FROM ledger.inventory_serials WHERE tenant_id = p_tenant_id AND item_id = x.item_id AND serial_no = x.serial_no;
    IF s.id IS NOT NULL THEN
      PERFORM ledger._r4a_nowait_lock(
        'SELECT 1 FROM ledger.inventory_serials WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE NOWAIT', s.id, p_tenant_id); -- 19
      SELECT * INTO s FROM ledger.inventory_serials WHERE tenant_id = p_tenant_id AND id = s.id;
    END IF;

    IF NOT x.is_in THEN
      -- --------------------------------------------------- outbound (and 830 transfer)
      IF s.id IS NULL THEN
        RAISE EXCEPTION 'INV_SERIAL_UNKNOWN: serial % of line % was never received', x.serial_no, x.line_no USING ERRCODE = '23514';
      END IF;
      IF NOT (s.status = 'IN_STOCK' OR (p_phase = 'APPLY' AND s.status = 'RESERVED' AND s.shipped_document_id = p_doc_id)) THEN
        RAISE EXCEPTION 'INV_SERIAL_NOT_IN_STOCK: serial % is % (line %); it cannot leave twice', x.serial_no, s.status, x.line_no
          USING ERRCODE = '23514';
      END IF;
      IF s.warehouse_id IS DISTINCT FROM x.warehouse_id THEN
        RAISE EXCEPTION 'INV_SERIAL_WRONG_WAREHOUSE: serial % is in another warehouse than line %', x.serial_no, x.line_no
          USING ERRCODE = '23514';
      END IF;
      IF p_phase = 'RESERVE' THEN
        UPDATE ledger.inventory_serials SET status = 'RESERVED', shipped_document_id = p_doc_id WHERE tenant_id = p_tenant_id AND id = s.id;
      ELSIF p_phase = 'APPLY' THEN
        IF d.doc_type = '830' THEN
          UPDATE ledger.inventory_serials SET warehouse_id = x.to_warehouse_id, location_id = NULL WHERE tenant_id = p_tenant_id AND id = s.id;
        ELSE
          SELECT m.id INTO v_mv FROM ledger.inventory_movements m
           WHERE m.tenant_id = p_tenant_id AND m.source_document_line_id = x.line_id AND m.qty_delta_scaled4 < 0
           ORDER BY m.movement_seq DESC LIMIT 1;
          UPDATE ledger.inventory_serials
             SET status = CASE WHEN d.doc_type = '820' THEN 'SCRAPPED' ELSE 'SHIPPED' END,
                 shipped_document_id = p_doc_id, out_movement_id = v_mv, location_id = NULL
           WHERE tenant_id = p_tenant_id AND id = s.id;
        END IF;
      END IF;
      CONTINUE;
    END IF;

    -- ----------------------------------------------------- inbound
    IF x.is_sales_return THEN
      IF s.id IS NULL THEN
        RAISE EXCEPTION 'INV_SERIAL_UNKNOWN: returned serial % was never received', x.serial_no USING ERRCODE = '23514';
      END IF;
      IF s.status <> 'SHIPPED' THEN
        RAISE EXCEPTION 'INV_SERIAL_NOT_SHIPPED: serial % is %, it cannot come back', x.serial_no, s.status USING ERRCODE = '23514';
      END IF;
      SELECT customer_id INTO v_shipc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = s.shipped_document_id;
      IF NOT ledger._r4a_same_customer(p_tenant_id, v_shipc, d.customer_id) THEN
        RAISE EXCEPTION 'INV_SERIAL_RETURN_CUSTOMER_MISMATCH: serial % was shipped to another customer', x.serial_no
          USING ERRCODE = '23514';
      END IF;
      SELECT NULLIF(btrim(sl.serial_number), '') INTO v_srcser
        FROM ledger.document_line_links k JOIN ledger.document_lines sl ON sl.tenant_id = k.tenant_id AND sl.id = k.source_line_id
       WHERE k.tenant_id = p_tenant_id AND k.target_line_id = x.line_id AND k.link_kind IN ('RETURN_AGAINST','CREDIT_AGAINST')
         AND sl.item_id = x.item_id
       ORDER BY k.id LIMIT 1;
      IF v_srcser IS NOT NULL AND v_srcser <> x.serial_no THEN
        RAISE EXCEPTION 'INV_SERIAL_RETURN_MISMATCH: line % returns serial % against a line that shipped %', x.line_no, x.serial_no, v_srcser
          USING ERRCODE = '23514';
      END IF;
      IF p_phase = 'APPLY' THEN
        SELECT m.id INTO v_mv FROM ledger.inventory_movements m
         WHERE m.tenant_id = p_tenant_id AND m.source_document_line_id = x.line_id AND m.qty_delta_scaled4 > 0
         ORDER BY m.movement_seq DESC LIMIT 1;
        UPDATE ledger.inventory_serials SET status = 'RETURNED', warehouse_id = x.warehouse_id, location_id = NULL, in_movement_id = v_mv
         WHERE tenant_id = p_tenant_id AND id = s.id;
      END IF;
      CONTINUE;
    END IF;

    -- receipt (purchase / opening / general / supplier credit reversal)
    IF s.id IS NOT NULL THEN
      SELECT doc_type INTO v_shipt FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = s.shipped_document_id;
      IF NOT (s.status = 'SHIPPED' AND v_shipt IN ('610','710')) THEN
        RAISE EXCEPTION 'INV_SERIAL_ALREADY_RECEIVED: serial % already exists (%); a unit is received once', x.serial_no, s.status
          USING ERRCODE = '23505';
      END IF;
    END IF;
    IF p_phase = 'APPLY' THEN
      SELECT m.id, m.lot_id INTO v_mv, v_mvlot FROM ledger.inventory_movements m
       WHERE m.tenant_id = p_tenant_id AND m.source_document_line_id = x.line_id AND m.qty_delta_scaled4 > 0
       ORDER BY m.movement_seq DESC LIMIT 1;
      IF s.id IS NULL THEN
        INSERT INTO ledger.inventory_serials (tenant_id, item_id, serial_no, lot_id, warehouse_id, status, in_movement_id)
        VALUES (p_tenant_id, x.item_id, x.serial_no, COALESCE(v_mvlot, x.lot_id), x.warehouse_id, 'IN_STOCK', v_mv);
      ELSE
        UPDATE ledger.inventory_serials SET status = 'IN_STOCK', shipped_document_id = NULL, warehouse_id = x.warehouse_id,
               location_id = NULL, lot_id = COALESCE(v_mvlot, x.lot_id), in_movement_id = v_mv
         WHERE tenant_id = p_tenant_id AND id = s.id;
      END IF;
    END IF;
  END LOOP;
END;
$$;

-- RETURNED (after an RMA / sales return) -> IN_STOCK once inspected; the unit is already in the stock balance
CREATE FUNCTION ledger.restock_returned_serial(p_tenant_id UUID, p_serial_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; s RECORD;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO s FROM ledger.inventory_serials WHERE tenant_id = p_tenant_id AND id = p_serial_id FOR NO KEY UPDATE;   -- 19
  IF NOT FOUND THEN RAISE EXCEPTION 'INV_SERIAL_UNKNOWN: %', p_serial_id USING ERRCODE = '23514'; END IF;
  IF s.status <> 'RETURNED' THEN
    RAISE EXCEPTION 'INV_SERIAL_STATE: serial % is %, only RETURNED units are restocked', s.serial_no, s.status USING ERRCODE = '23514';
  END IF;
  UPDATE ledger.inventory_serials SET status = 'IN_STOCK', shipped_document_id = NULL WHERE tenant_id = p_tenant_id AND id = p_serial_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'INV_SERIAL_RESTOCKED', 'inventory_serials', p_serial_id, v_actor, NULL, NULL,
    jsonb_build_object('serial_no', s.serial_no));
END;
$$;

-- full history of one unit: every finalized document line that moved it, plus the RMAs that name it
CREATE FUNCTION ledger.trace_serial(p_tenant_id UUID, p_item_id UUID, p_serial_no TEXT)
RETURNS TABLE (seq BIGINT, event_date DATE, event_kind TEXT, document_id UUID, doc_type TEXT, doc_no VARCHAR(20),
               document_line_id UUID, movement_id UUID, warehouse_id UUID, qty_delta_scaled4 BIGINT, rma_id UUID, rma_no VARCHAR(20),
               rma_status TEXT, current_status TEXT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  RETURN QUERY
  WITH ev AS (
    SELECT m.movement_date AS ed, m.movement_seq AS ms, m.movement_kind::text AS ek, d.id AS did, d.doc_type::text AS dt, d.doc_no AS dn,
           dl.id AS lid, m.id AS mid, m.warehouse_id AS wid, m.qty_delta_scaled4 AS q,
           NULL::uuid AS rid, NULL::varchar(20) AS rno, NULL::text AS rst
      FROM ledger.document_lines dl
      JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id AND d.status = 'FINALIZED'
      JOIN ledger.inventory_movements m ON m.tenant_id = dl.tenant_id AND m.source_document_line_id = dl.id
     WHERE dl.tenant_id = p_tenant_id AND dl.item_id = p_item_id AND NULLIF(btrim(dl.serial_number), '') = p_serial_no
    UNION ALL
    SELECT r.created_at::date, NULL::bigint, 'RMA_' || r.rma_kind, r.return_doc_id, NULL, NULL, r.source_line_id, NULL, r.warehouse_id, NULL,
           r.id, r.rma_no, r.status
      FROM ledger.rma_orders r
     WHERE r.tenant_id = p_tenant_id AND r.item_id = p_item_id AND r.serial_no = p_serial_no)
  SELECT row_number() OVER (ORDER BY ev.ed, ev.ms NULLS LAST, ev.rid)::bigint, ev.ed, ev.ek, ev.did, ev.dt, ev.dn, ev.lid, ev.mid, ev.wid, ev.q,
         ev.rid, ev.rno, ev.rst,
         (SELECT s.status FROM ledger.inventory_serials s WHERE s.tenant_id = p_tenant_id AND s.item_id = p_item_id AND s.serial_no = p_serial_no)
    FROM ev
   ORDER BY 1;
END;
$$;

-- ---------------------------------------------------------------------------
-- H. Blanket orders (#61 / #62, PAIN-54): call-off releases, consumed qty + value, expiry
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_blanket_lock(p_tenant_id UUID, p_blanket_id UUID, p_nowait BOOLEAN)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF p_nowait THEN
    PERFORM ledger._r4a_nowait_lock('SELECT 1 FROM ledger.blanket_orders WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE NOWAIT',
                                    p_blanket_id, p_tenant_id);
    PERFORM ledger._r4a_nowait_lock('SELECT 1 FROM ledger.blanket_order_lines WHERE tenant_id = $1 AND blanket_order_id = $2 ORDER BY id FOR NO KEY UPDATE NOWAIT',
                                    p_blanket_id, p_tenant_id);
  ELSE
    PERFORM 1 FROM ledger.blanket_orders WHERE tenant_id = p_tenant_id AND id = p_blanket_id FOR NO KEY UPDATE;          -- 23
    PERFORM 1 FROM ledger.blanket_order_lines WHERE tenant_id = p_tenant_id AND blanket_order_id = p_blanket_id ORDER BY id FOR NO KEY UPDATE;
  END IF;
END;
$$;

-- every document line connected to p_line_id through document_line_links (either direction, any depth)
CREATE FUNCTION ledger._r4a_line_chain(p_tenant_id UUID, p_line_id UUID)
RETURNS TABLE (line_id UUID) LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  WITH RECURSIVE c(id) AS (
    SELECT p_line_id
    UNION
    SELECT CASE WHEN k.source_line_id = c.id THEN k.target_line_id ELSE k.source_line_id END
      FROM c JOIN ledger.document_line_links k ON k.tenant_id = p_tenant_id AND (k.source_line_id = c.id OR k.target_line_id = c.id))
  SELECT id FROM c
$$;

-- release validation shared by link_blanket_release() and the finalize hook
CREATE FUNCTION ledger._r4a_blanket_validate(p_tenant_id UUID, p_release_id UUID, p_line_id UUID, p_blanket_line_id UUID, p_at_finalize BOOLEAN)
RETURNS TABLE (qty BIGINT, value_minor BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  dl RECORD; d RECORD; bl RECORD; bo RECORD;
  v_consumed BIGINT;
  v_price    BIGINT;
BEGIN
  SELECT * INTO dl FROM ledger.document_lines WHERE tenant_id = p_tenant_id AND id = p_line_id;
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = dl.document_id;
  SELECT * INTO bl FROM ledger.blanket_order_lines WHERE tenant_id = p_tenant_id AND id = p_blanket_line_id;
  IF bl.id IS NULL THEN RAISE EXCEPTION 'BLANKET_REF_INVALID: blanket line % not found', p_blanket_line_id USING ERRCODE = '23503'; END IF;
  SELECT * INTO bo FROM ledger.blanket_orders WHERE tenant_id = p_tenant_id AND id = bl.blanket_order_id;
  IF bo.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'BLANKET_NOT_ACTIVE: blanket order % is %', bo.blanket_no, bo.status USING ERRCODE = '23514';
  END IF;
  IF d.doc_date > bo.valid_to THEN
    RAISE EXCEPTION 'BLANKET_EXPIRED: blanket order % expired on %; document dated %', bo.blanket_no, bo.valid_to, d.doc_date
      USING ERRCODE = '23514';
  END IF;
  IF d.doc_date < bo.valid_from THEN
    RAISE EXCEPTION 'BLANKET_NOT_YET_VALID: blanket order % starts on %', bo.blanket_no, bo.valid_from USING ERRCODE = '23514';
  END IF;
  IF NOT ((bo.order_side = 'SALES' AND d.doc_type IN ('100','200','305','320') AND ledger._r4a_same_customer(p_tenant_id, bo.customer_id, d.customer_id))
       OR (bo.order_side = 'PURCHASE' AND d.doc_type IN ('500','600','700') AND bo.supplier_id = d.supplier_id)) THEN
    RAISE EXCEPTION 'BLANKET_PARTY_MISMATCH: % document % does not belong to % blanket order %', d.doc_type, d.id, bo.order_side, bo.blanket_no
      USING ERRCODE = '23514';
  END IF;
  IF d.currency_code IS DISTINCT FROM bo.currency_code THEN
    RAISE EXCEPTION 'BLANKET_CURRENCY_MISMATCH: document in %, blanket order in %', d.currency_code, bo.currency_code USING ERRCODE = '23514';
  END IF;
  IF dl.item_id IS DISTINCT FROM bl.item_id THEN
    RAISE EXCEPTION 'BLANKET_ITEM_MISMATCH: line % is another item than blanket line %', dl.line_no, bl.line_no USING ERRCODE = '23514';
  END IF;
  IF dl.base_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'BLANKET_RELEASE_QTY_POSITIVE: a call-off line must have a positive quantity' USING ERRCODE = '23514';
  END IF;
  v_price := CASE WHEN bo.currency_code = 'ILS' THEN dl.unit_price_ex_vat_micros ELSE dl.unit_price_fx_micros END;
  IF v_price IS DISTINCT FROM bl.unit_price_ex_vat_micros THEN
    RAISE EXCEPTION 'BLANKET_PRICE_MISMATCH: line % priced % micros, blanket price is locked at %', dl.line_no, v_price, bl.unit_price_ex_vat_micros
      USING ERRCODE = '23514';
  END IF;
  -- one call-off per delivery chain (100 -> 200 -> 305 counts once)
  IF EXISTS (SELECT 1 FROM ledger._r4a_line_chain(p_tenant_id, p_line_id) c
               JOIN ledger.r4a_blanket_releases r ON r.tenant_id = p_tenant_id AND r.document_line_id = c.line_id
              WHERE c.line_id <> p_line_id AND r.status IN ('LINKED','CONSUMED') AND r.id IS DISTINCT FROM p_release_id) THEN
    RAISE EXCEPTION 'BLANKET_DOUBLE_RELEASE: line % is linked to a line that already calls off a blanket order', dl.line_no
      USING ERRCODE = '23514';
  END IF;
  qty := dl.base_qty_scaled4;
  value_minor := CASE WHEN bo.currency_code = 'ILS' THEN dl.line_total_ex_vat_agorot - COALESCE(dl.line_doc_discount_alloc_agorot, 0)
                      ELSE dl.line_total_fx_minor END;
  IF qty > bl.committed_qty_scaled4 - bl.fulfilled_qty_scaled4 THEN
    RAISE EXCEPTION 'BLANKET_QTY_EXCEEDED: line % calls off % but only % remain on blanket line %',
      dl.line_no, qty, bl.committed_qty_scaled4 - bl.fulfilled_qty_scaled4, bl.line_no USING ERRCODE = '23514';
  END IF;
  IF bo.max_total_agorot IS NOT NULL THEN
    SELECT COALESCE(sum(r.released_value_minor), 0) INTO v_consumed FROM ledger.r4a_blanket_releases r
     WHERE r.tenant_id = p_tenant_id AND r.blanket_order_id = bo.id AND r.status = 'CONSUMED';
    IF v_consumed + COALESCE(value_minor, 0) > bo.max_total_agorot THEN
      RAISE EXCEPTION 'BLANKET_VALUE_EXCEEDED: blanket order % has % of % left; line % is %',
        bo.blanket_no, bo.max_total_agorot - v_consumed, bo.max_total_agorot, dl.line_no, value_minor USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEXT;
END;
$$;

CREATE FUNCTION ledger.activate_blanket_order(p_tenant_id UUID, p_blanket_order_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; bo RECORD;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  PERFORM ledger._r4a_blanket_lock(p_tenant_id, p_blanket_order_id, false);
  SELECT * INTO bo FROM ledger.blanket_orders WHERE tenant_id = p_tenant_id AND id = p_blanket_order_id;
  IF bo.id IS NULL THEN RAISE EXCEPTION 'BLANKET_REF_INVALID: %', p_blanket_order_id USING ERRCODE = '23503'; END IF;
  IF bo.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'BLANKET_STATE: blanket order % is %, only DRAFT orders are activated', bo.blanket_no, bo.status USING ERRCODE = '23514';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.blanket_order_lines WHERE tenant_id = p_tenant_id AND blanket_order_id = p_blanket_order_id) THEN
    RAISE EXCEPTION 'BLANKET_NO_LINES: blanket order % has no lines', bo.blanket_no USING ERRCODE = '23514';
  END IF;
  UPDATE ledger.blanket_orders SET status = 'ACTIVE' WHERE tenant_id = p_tenant_id AND id = p_blanket_order_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'BLANKET_ORDER_ACTIVATED', 'blanket_orders', p_blanket_order_id, v_actor, NULL, NULL,
    jsonb_build_object('blanket_no', bo.blanket_no));
END;
$$;

CREATE FUNCTION ledger.close_blanket_order(p_tenant_id UUID, p_blanket_order_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; bo RECORD;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  PERFORM ledger._r4a_blanket_lock(p_tenant_id, p_blanket_order_id, false);
  SELECT * INTO bo FROM ledger.blanket_orders WHERE tenant_id = p_tenant_id AND id = p_blanket_order_id;
  IF bo.id IS NULL THEN RAISE EXCEPTION 'BLANKET_REF_INVALID: %', p_blanket_order_id USING ERRCODE = '23503'; END IF;
  IF bo.status = 'CLOSED' THEN RETURN; END IF;
  UPDATE ledger.blanket_orders SET status = 'CLOSED' WHERE tenant_id = p_tenant_id AND id = p_blanket_order_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'BLANKET_ORDER_CLOSED', 'blanket_orders', p_blanket_order_id, v_actor, NULL, NULL,
    jsonb_build_object('blanket_no', bo.blanket_no, 'previous_status', bo.status));
END;
$$;

-- ACTIVE orders whose valid_to is before p_as_of become EXPIRED (a call-off dated after valid_to is refused anyway)
CREATE FUNCTION ledger.expire_blanket_orders(p_tenant_id UUID, p_as_of DATE)
RETURNS INTEGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; r RECORD; v_n INT := 0;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  FOR r IN SELECT id FROM ledger.blanket_orders
            WHERE tenant_id = p_tenant_id AND status = 'ACTIVE' AND valid_to < p_as_of ORDER BY id FOR NO KEY UPDATE LOOP   -- 23
    UPDATE ledger.blanket_orders SET status = 'EXPIRED' WHERE tenant_id = p_tenant_id AND id = r.id;
    PERFORM ledger.append_audit_event(p_tenant_id, 'BLANKET_ORDER_EXPIRED', 'blanket_orders', r.id, v_actor, NULL, NULL,
      jsonb_build_object('as_of', p_as_of));
    v_n := v_n + 1;
  END LOOP;
  RETURN v_n;
END;
$$;

CREATE FUNCTION ledger.link_blanket_release(p_tenant_id UUID, p_document_line_id UUID, p_blanket_order_line_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; bl RECORD; d RECORD; v_id UUID;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO bl FROM ledger.blanket_order_lines WHERE tenant_id = p_tenant_id AND id = p_blanket_order_line_id;
  IF bl.id IS NULL THEN RAISE EXCEPTION 'BLANKET_REF_INVALID: blanket line % not found', p_blanket_order_line_id USING ERRCODE = '23503'; END IF;
  PERFORM ledger._r4a_blanket_lock(p_tenant_id, bl.blanket_order_id, false);                                       -- 23
  SELECT dd.* INTO d FROM ledger.documents dd JOIN ledger.document_lines dl ON dl.tenant_id = dd.tenant_id AND dl.document_id = dd.id
   WHERE dl.tenant_id = p_tenant_id AND dl.id = p_document_line_id FOR NO KEY UPDATE OF dd;                       -- 26
  IF d.id IS NULL THEN RAISE EXCEPTION 'BLANKET_REF_INVALID: document line % not found', p_document_line_id USING ERRCODE = '23503'; END IF;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'BLANKET_DOC_NOT_DRAFT: only DRAFT document lines are linked (document is %)', d.status USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.r4a_blanket_releases WHERE tenant_id = p_tenant_id AND document_line_id = p_document_line_id) THEN
    RAISE EXCEPTION 'BLANKET_LINE_ALREADY_LINKED: document line % already calls off a blanket line', p_document_line_id USING ERRCODE = '23505';
  END IF;
  PERFORM 1 FROM ledger._r4a_blanket_validate(p_tenant_id, NULL, p_document_line_id, p_blanket_order_line_id, false);
  INSERT INTO ledger.r4a_blanket_releases (tenant_id, blanket_order_id, blanket_order_line_id, document_id, document_line_id, linked_by)
  VALUES (p_tenant_id, bl.blanket_order_id, p_blanket_order_line_id, d.id, p_document_line_id, v_actor)
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.unlink_blanket_release(p_tenant_id UUID, p_document_line_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; r RECORD;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO r FROM ledger.r4a_blanket_releases WHERE tenant_id = p_tenant_id AND document_line_id = p_document_line_id;
  IF r.id IS NULL THEN RETURN; END IF;
  PERFORM ledger._r4a_blanket_lock(p_tenant_id, r.blanket_order_id, false);                                        -- 23
  PERFORM 1 FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = r.document_id FOR NO KEY UPDATE;          -- 26
  SELECT r0.*, d.status AS doc_status INTO r FROM ledger.r4a_blanket_releases r0
    JOIN ledger.documents d ON d.tenant_id = r0.tenant_id AND d.id = r0.document_id
   WHERE r0.tenant_id = p_tenant_id AND r0.id = r.id;
  IF r.status <> 'LINKED' OR r.doc_status <> 'DRAFT' THEN
    RAISE EXCEPTION 'BLANKET_DOC_NOT_DRAFT: a consumed call-off is undone only by cancelling its document' USING ERRCODE = '23514';
  END IF;
  DELETE FROM ledger.r4a_blanket_releases WHERE tenant_id = p_tenant_id AND id = r.id AND status = 'LINKED';
END;
$$;

-- finalize hook: consume every LINKED call-off of the document (DRAFT -> PENDING_SHAAM / FINALIZED)
CREATE FUNCTION ledger._r4a_blanket_consume(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD; v RECORD; bo RECORD; v_val BIGINT;
BEGIN
  FOR r IN SELECT DISTINCT blanket_order_id FROM ledger.r4a_blanket_releases
            WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND status = 'LINKED' ORDER BY blanket_order_id LOOP
    PERFORM ledger._r4a_blanket_lock(p_tenant_id, r.blanket_order_id, true);                                      -- 23 NOWAIT
  END LOOP;
  FOR r IN SELECT * FROM ledger.r4a_blanket_releases
            WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND status = 'LINKED' ORDER BY blanket_order_id, blanket_order_line_id LOOP
    SELECT * INTO v FROM ledger._r4a_blanket_validate(p_tenant_id, r.id, r.document_line_id, r.blanket_order_line_id, true);
    UPDATE ledger.blanket_order_lines SET fulfilled_qty_scaled4 = fulfilled_qty_scaled4 + v.qty
     WHERE tenant_id = p_tenant_id AND id = r.blanket_order_line_id;
    UPDATE ledger.r4a_blanket_releases SET status = 'CONSUMED', released_qty_scaled4 = v.qty, released_value_minor = COALESCE(v.value_minor, 0),
           consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = r.id;
  END LOOP;
  FOR bo IN SELECT o.* FROM ledger.blanket_orders o
             WHERE o.tenant_id = p_tenant_id AND o.status = 'ACTIVE'
               AND o.id IN (SELECT blanket_order_id FROM ledger.r4a_blanket_releases WHERE tenant_id = p_tenant_id AND document_id = p_doc_id) LOOP
    SELECT COALESCE(sum(released_value_minor), 0) INTO v_val FROM ledger.r4a_blanket_releases
     WHERE tenant_id = p_tenant_id AND blanket_order_id = bo.id AND status = 'CONSUMED';
    IF NOT EXISTS (SELECT 1 FROM ledger.blanket_order_lines WHERE tenant_id = p_tenant_id AND blanket_order_id = bo.id
                      AND fulfilled_qty_scaled4 < committed_qty_scaled4)
       OR (bo.max_total_agorot IS NOT NULL AND v_val >= bo.max_total_agorot) THEN
      UPDATE ledger.blanket_orders SET status = 'EXHAUSTED' WHERE tenant_id = p_tenant_id AND id = bo.id;
    END IF;
  END LOOP;
END;
$$;

-- cancel-before-issue hook: give the consumed quantity back; an EXHAUSTED order becomes ACTIVE again
CREATE FUNCTION ledger._r4a_blanket_unconsume(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT DISTINCT blanket_order_id FROM ledger.r4a_blanket_releases
            WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND status IN ('LINKED','CONSUMED') ORDER BY blanket_order_id LOOP
    PERFORM ledger._r4a_blanket_lock(p_tenant_id, r.blanket_order_id, true);
  END LOOP;
  FOR r IN SELECT * FROM ledger.r4a_blanket_releases
            WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND status = 'CONSUMED' ORDER BY blanket_order_line_id LOOP
    UPDATE ledger.blanket_order_lines SET fulfilled_qty_scaled4 = fulfilled_qty_scaled4 - r.released_qty_scaled4
     WHERE tenant_id = p_tenant_id AND id = r.blanket_order_line_id;
    UPDATE ledger.blanket_orders SET status = 'ACTIVE'
     WHERE tenant_id = p_tenant_id AND id = r.blanket_order_id AND status = 'EXHAUSTED';
  END LOOP;
  UPDATE ledger.r4a_blanket_releases SET status = 'CANCELLED'
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND status IN ('LINKED','CONSUMED');
END;
$$;

-- utilization (spec #62: v_blanket_order_utilization). security_invoker: RLS of the reader applies.
CREATE VIEW ledger.v_blanket_order_utilization WITH (security_invoker = true) AS
SELECT bo.tenant_id, bo.id AS blanket_order_id, bo.blanket_no, bo.order_side, bo.customer_id, bo.supplier_id, bo.currency_code,
       bo.valid_from, bo.valid_to, bo.status, bo.max_total_agorot,
       bl.id AS blanket_order_line_id, bl.line_no, bl.item_id, bl.unit_price_ex_vat_micros,
       bl.committed_qty_scaled4, bl.fulfilled_qty_scaled4,
       bl.committed_qty_scaled4 - bl.fulfilled_qty_scaled4 AS remaining_qty_scaled4,
       COALESCE((SELECT sum(r.released_qty_scaled4) FROM ledger.r4a_blanket_releases r
                  WHERE r.tenant_id = bl.tenant_id AND r.blanket_order_line_id = bl.id AND r.status = 'CONSUMED'), 0) AS consumed_qty_scaled4,
       COALESCE((SELECT sum(r.released_value_minor) FROM ledger.r4a_blanket_releases r
                  WHERE r.tenant_id = bl.tenant_id AND r.blanket_order_line_id = bl.id AND r.status = 'CONSUMED'), 0) AS consumed_value_minor,
       COALESCE((SELECT sum(r.released_value_minor) FROM ledger.r4a_blanket_releases r
                  WHERE r.tenant_id = bo.tenant_id AND r.blanket_order_id = bo.id AND r.status = 'CONSUMED'), 0) AS order_consumed_value_minor,
       (SELECT count(*) FROM ledger.r4a_blanket_releases r
         WHERE r.tenant_id = bl.tenant_id AND r.blanket_order_line_id = bl.id AND r.status = 'LINKED') AS pending_releases,
       (bo.valid_to < current_date) AS is_past_valid_to
  FROM ledger.blanket_orders bo
  JOIN ledger.blanket_order_lines bl ON bl.tenant_id = bo.tenant_id AND bl.blanket_order_id = bo.id;
ALTER VIEW ledger.v_blanket_order_utilization OWNER TO il_erp_owner;
REVOKE ALL ON ledger.v_blanket_order_utilization FROM PUBLIC;
GRANT SELECT ON ledger.v_blanket_order_utilization TO il_erp_guard, il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ---------------------------------------------------------------------------
-- I. RMA (#63, PAIN-54): authorize -> goods back through a 210 / 330 that is finalized normally
--    (stock returns at the source cost through _r4a_plan_document) -> CREDITED / IN_DIAGNOSIS -> CLOSED.
--    REPAIR_CUSTOMER_OWNED (customer-owned goods in a CUSTOMER_REWORK warehouse) is a status workflow only.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.authorize_rma(p_tenant_id UUID, p_rma_no VARCHAR(20), p_rma_kind TEXT, p_customer_id UUID, p_item_id UUID,
  p_qty_scaled4 BIGINT, p_warehouse_id UUID, p_source_line_id UUID DEFAULT NULL, p_serial_no TEXT DEFAULT NULL, p_notes TEXT DEFAULT NULL)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor  UUID;
  v_whkind TEXT;
  v_ser    BOOLEAN;
  sl       RECORD;
  s        RECORD;
  v_open   BIGINT;
  v_serial TEXT := NULLIF(btrim(p_serial_no), '');
  v_srcdoc UUID;
  v_srcser TEXT;
  v_shipq  BIGINT := 0;
  v_shipdocs UUID[] := '{}';
  v_id     UUID;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_rma_kind IS NULL OR p_rma_kind NOT IN ('REPAIR_CUSTOMER_OWNED','WARRANTY_REPLACE','RETURN_CREDIT') THEN
    RAISE EXCEPTION 'RMA_KIND_UNKNOWN: %', p_rma_kind USING ERRCODE = '22023';
  END IF;
  IF p_qty_scaled4 IS NULL OR p_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'RMA_QTY_POSITIVE: quantity must be positive' USING ERRCODE = '22023';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT track_serials INTO v_ser FROM ledger.items WHERE tenant_id = p_tenant_id AND id = p_item_id FOR SHARE;       -- 19
  IF v_ser IS NULL THEN RAISE EXCEPTION 'RMA_ITEM_UNKNOWN: %', p_item_id USING ERRCODE = '23503'; END IF;
  SELECT warehouse_kind INTO v_whkind FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = p_warehouse_id AND is_active FOR SHARE;
  IF v_whkind IS NULL THEN RAISE EXCEPTION 'RMA_WAREHOUSE_UNKNOWN: %', p_warehouse_id USING ERRCODE = '23503'; END IF;
  IF v_ser AND v_serial IS NOT NULL THEN
    PERFORM 1 FROM ledger.inventory_serials WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND serial_no = v_serial
       FOR NO KEY UPDATE;                                                                                          -- 19 (serials after items / warehouses)
  END IF;
  IF (p_rma_kind = 'REPAIR_CUSTOMER_OWNED') <> (v_whkind = 'CUSTOMER_REWORK')
     OR (p_rma_kind <> 'REPAIR_CUSTOMER_OWNED' AND v_whkind NOT IN ('REGULAR','QUARANTINE_DAMAGED')) THEN
    RAISE EXCEPTION 'RMA_WAREHOUSE_KIND: % goes to a % warehouse, not %',
      p_rma_kind, CASE WHEN p_rma_kind = 'REPAIR_CUSTOMER_OWNED' THEN 'CUSTOMER_REWORK' ELSE 'REGULAR / QUARANTINE_DAMAGED' END, v_whkind
      USING ERRCODE = '23514';
  END IF;

  IF p_rma_kind <> 'REPAIR_CUSTOMER_OWNED' AND p_source_line_id IS NULL THEN
    RAISE EXCEPTION 'RMA_SOURCE_REQUIRED: % needs the sold document line it returns', p_rma_kind USING ERRCODE = '23514';
  END IF;
  IF p_source_line_id IS NOT NULL THEN
    SELECT dl.*, d.doc_type, d.status AS doc_status, d.customer_id AS doc_customer INTO sl
      FROM ledger.document_lines dl JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id
     WHERE dl.tenant_id = p_tenant_id AND dl.id = p_source_line_id;
    -- shipped by the line itself, or (a 305 / 320 billing a delivery note) by the FINALIZED 200 / 205 lines it bills:
    -- those notes are already billed, so a credit note links to the invoice line, never to the note
    IF sl.id IS NOT NULL THEN
      v_shipq := COALESCE(sl.inventory_moved_qty_scaled4, 0);
      v_shipdocs := ARRAY[sl.document_id];
      IF sl.doc_type IN ('305','320') THEN
        SELECT v_shipq + COALESCE(sum(COALESCE(k.linked_qty_scaled4, 0)), 0), v_shipdocs || COALESCE(array_agg(DISTINCT sd.id), '{}')
          INTO v_shipq, v_shipdocs
          FROM ledger.document_line_links k
          JOIN ledger.documents sd ON sd.tenant_id = k.tenant_id AND sd.id = k.source_doc_id
         WHERE k.tenant_id = p_tenant_id AND k.target_line_id = p_source_line_id AND k.link_kind = 'FULFILLMENT'
           AND sd.doc_type IN ('200','205') AND sd.status = 'FINALIZED';
      END IF;
    END IF;
    IF sl.id IS NULL OR sl.doc_status <> 'FINALIZED' OR sl.doc_type NOT IN ('200','205','305','320')
       OR sl.item_id IS DISTINCT FROM p_item_id OR v_shipq <= 0
       OR NOT ledger._r4a_same_customer(p_tenant_id, sl.doc_customer, p_customer_id) THEN
      RAISE EXCEPTION 'RMA_SOURCE_INVALID: the source must be a finalized 200/205/305/320 line of this customer that shipped this item'
        USING ERRCODE = '23514';
    END IF;
    v_srcdoc := sl.document_id;
    v_srcser := NULLIF(btrim(sl.serial_number), '');
    -- 23; concurrent authorizations of one line are also serialised by rank 1 (tenants FOR NO KEY UPDATE in r4_prelock)
    PERFORM 1 FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND source_line_id = p_source_line_id ORDER BY id FOR NO KEY UPDATE;
    SELECT COALESCE(sum(qty_scaled4), 0) INTO v_open FROM ledger.rma_orders
     WHERE tenant_id = p_tenant_id AND source_line_id = p_source_line_id
       AND NOT (status = 'CLOSED' AND goods_received_at IS NULL);
    IF v_open + p_qty_scaled4 > v_shipq THEN
      RAISE EXCEPTION 'RMA_QTY_EXCEEDS_SOLD: % already authorized of % shipped on the source line; % more refused',
        v_open, v_shipq, p_qty_scaled4 USING ERRCODE = '23514';
    END IF;
  END IF;

  IF v_ser AND p_rma_kind <> 'REPAIR_CUSTOMER_OWNED' THEN
    IF v_serial IS NULL OR p_qty_scaled4 <> 10000 THEN
      RAISE EXCEPTION 'RMA_SERIAL_REQUIRED: a serialized item is authorized one unit at a time, with its serial' USING ERRCODE = '23514';
    END IF;
    SELECT * INTO s FROM ledger.inventory_serials WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND serial_no = v_serial;  -- locked above
    IF s.id IS NULL OR s.status <> 'SHIPPED' OR NOT (s.shipped_document_id = ANY (v_shipdocs))
       OR (v_srcser IS NOT NULL AND v_srcser <> v_serial) THEN
      RAISE EXCEPTION 'RMA_SERIAL_NOT_SHIPPED_ON_SOURCE: serial % was not shipped by the source document', v_serial USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND serial_no = v_serial
                 AND status <> 'CLOSED') THEN
      RAISE EXCEPTION 'RMA_SERIAL_ALREADY_OPEN: serial % already has an open RMA', v_serial USING ERRCODE = '23505';
    END IF;
  END IF;

  INSERT INTO ledger.rma_orders (tenant_id, rma_no, customer_id, warehouse_id, item_id, serial_no, qty_scaled4, rma_kind, status,
    source_doc_id, source_line_id, notes, created_by, authorized_by, authorized_at, goods_received_at)
  VALUES (p_tenant_id, p_rma_no, p_customer_id, p_warehouse_id, p_item_id, v_serial, p_qty_scaled4, p_rma_kind, 'RECEIVED',
    v_srcdoc, p_source_line_id, p_notes, v_actor, v_actor, now(),
    CASE WHEN p_rma_kind = 'REPAIR_CUSTOMER_OWNED' THEN now() END)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'RMA_AUTHORIZED', 'rma_orders', v_id, v_actor, NULL, NULL,
    jsonb_build_object('rma_no', p_rma_no, 'kind', p_rma_kind, 'qty_scaled4', p_qty_scaled4, 'serial_no', v_serial, 'source_line_id', p_source_line_id));
  RETURN v_id;
END;
$$;

-- the return document must return exactly this RMA: its item, quantity and serial, linked to the RMA's source line
CREATE FUNCTION ledger._r4a_rma_check_doc(p_tenant_id UUID, p_rma_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD; d RECORD;
BEGIN
  SELECT * INTO r FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND id = p_rma_id;
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF d.doc_type IS DISTINCT FROM (CASE r.rma_kind WHEN 'RETURN_CREDIT' THEN '330' WHEN 'WARRANTY_REPLACE' THEN '210' END) THEN
    RAISE EXCEPTION 'RMA_DOC_TYPE: % RMAs come back on %, not %', r.rma_kind,
      CASE r.rma_kind WHEN 'RETURN_CREDIT' THEN 'a 330 credit note' WHEN 'WARRANTY_REPLACE' THEN 'a 210 return note' ELSE 'no stock document' END,
      d.doc_type USING ERRCODE = '23514';
  END IF;
  IF NOT ledger._r4a_same_customer(p_tenant_id, r.customer_id, d.customer_id) THEN
    RAISE EXCEPTION 'RMA_CUSTOMER_MISMATCH: the return document belongs to another customer' USING ERRCODE = '23514';
  END IF;
  IF NOT EXISTS (
       SELECT 1 FROM ledger.document_lines dl
         JOIN ledger.document_line_links k ON k.tenant_id = dl.tenant_id AND k.target_line_id = dl.id
              AND k.source_line_id = r.source_line_id AND k.link_kind IN ('RETURN_AGAINST','CREDIT_AGAINST')
        WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id AND dl.item_id = r.item_id
          AND abs(dl.base_qty_scaled4) = r.qty_scaled4 AND NOT dl.is_financial_credit_only
          AND (r.serial_no IS NULL OR NULLIF(btrim(dl.serial_number), '') = r.serial_no)) THEN
    RAISE EXCEPTION 'RMA_RETURN_DOC_MISMATCH: document % has no line returning % x item % (serial %) against the RMA source line',
      p_doc_id, r.qty_scaled4, r.item_id, COALESCE(r.serial_no, '-') USING ERRCODE = '23514';
  END IF;
END;
$$;

CREATE FUNCTION ledger.attach_rma_return_document(p_tenant_id UUID, p_rma_id UUID, p_document_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; r RECORD; d RECORD; v_cur TEXT;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO r FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND id = p_rma_id FOR NO KEY UPDATE;          -- 23
  IF r.id IS NULL THEN RAISE EXCEPTION 'RMA_UNKNOWN: %', p_rma_id USING ERRCODE = '23503'; END IF;
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_document_id FOR NO KEY UPDATE;      -- 26
  IF d.id IS NULL THEN RAISE EXCEPTION 'RMA_DOC_UNKNOWN: %', p_document_id USING ERRCODE = '23503'; END IF;
  IF r.rma_kind = 'REPAIR_CUSTOMER_OWNED' THEN
    RAISE EXCEPTION 'RMA_KIND_NO_RETURN_DOC: customer-owned repairs do not move our stock' USING ERRCODE = '23514';
  END IF;
  IF r.status <> 'RECEIVED' OR r.goods_received_at IS NOT NULL THEN
    RAISE EXCEPTION 'RMA_STATE: RMA % is % (goods received %); a return document is attached only while authorized',
      r.rma_no, r.status, r.goods_received_at USING ERRCODE = '23514';
  END IF;
  IF r.return_doc_id IS NOT NULL AND r.return_doc_id <> p_document_id THEN
    SELECT status INTO v_cur FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = r.return_doc_id;
    IF v_cur NOT IN ('DRAFT','CANCELLED_BEFORE_ISSUE') THEN
      RAISE EXCEPTION 'RMA_DOC_ALREADY_ATTACHED: RMA % already has return document % (%)', r.rma_no, r.return_doc_id, v_cur
        USING ERRCODE = '23505';
    END IF;
  END IF;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'RMA_DOC_NOT_DRAFT: attach the return document before finalizing it (it is %)', d.status USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND return_doc_id = p_document_id AND id <> p_rma_id) THEN
    RAISE EXCEPTION 'RMA_DOC_ALREADY_ATTACHED: document % returns another RMA', p_document_id USING ERRCODE = '23505';
  END IF;
  PERFORM ledger._r4a_rma_check_doc(p_tenant_id, p_rma_id, p_document_id);
  UPDATE ledger.rma_orders SET return_doc_id = p_document_id WHERE tenant_id = p_tenant_id AND id = p_rma_id;
END;
$$;

CREATE FUNCTION ledger.advance_rma_status(p_tenant_id UUID, p_rma_id UUID, p_new_status TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; r RECORD; v_ok BOOLEAN; v_docst TEXT;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO r FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND id = p_rma_id FOR NO KEY UPDATE;          -- 23
  IF r.id IS NULL THEN RAISE EXCEPTION 'RMA_UNKNOWN: %', p_rma_id USING ERRCODE = '23503'; END IF;
  v_ok := CASE
    -- authorization withdrawn before any goods came back
    WHEN r.status = 'RECEIVED' AND p_new_status = 'CLOSED' THEN r.goods_received_at IS NULL OR r.rma_kind = 'REPAIR_CUSTOMER_OWNED'
    WHEN r.rma_kind = 'REPAIR_CUSTOMER_OWNED' THEN (r.status, p_new_status) IN
         (('RECEIVED','IN_DIAGNOSIS'), ('IN_DIAGNOSIS','REPAIRED'), ('REPAIRED','SHIPPED_BACK'), ('SHIPPED_BACK','CLOSED'))
    WHEN r.rma_kind = 'WARRANTY_REPLACE' THEN (r.status, p_new_status) IN
         (('IN_DIAGNOSIS','REPAIRED'), ('REPAIRED','SHIPPED_BACK'), ('SHIPPED_BACK','CLOSED'))
    WHEN r.rma_kind = 'RETURN_CREDIT' THEN (r.status, p_new_status) IN (('CREDITED','CLOSED'))
    ELSE false END;
  IF NOT COALESCE(v_ok, false) THEN
    RAISE EXCEPTION 'RMA_TRANSITION: % RMA % cannot go % -> %', r.rma_kind, r.rma_no, r.status, p_new_status USING ERRCODE = '23514';
  END IF;
  IF r.status = 'RECEIVED' AND p_new_status = 'CLOSED' AND r.return_doc_id IS NOT NULL THEN
    SELECT status INTO v_docst FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = r.return_doc_id;
    IF v_docst NOT IN ('DRAFT','CANCELLED_BEFORE_ISSUE') THEN
      RAISE EXCEPTION 'RMA_TRANSITION: return document % is %; finish or cancel it first', r.return_doc_id, v_docst USING ERRCODE = '23514';
    END IF;
  END IF;
  UPDATE ledger.rma_orders SET status = p_new_status,
         return_doc_id = CASE WHEN r.status = 'RECEIVED' AND p_new_status = 'CLOSED' AND r.rma_kind <> 'REPAIR_CUSTOMER_OWNED'
                              THEN NULL ELSE return_doc_id END
   WHERE tenant_id = p_tenant_id AND id = p_rma_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'RMA_STATUS_CHANGED', 'rma_orders', p_rma_id, v_actor, NULL, NULL,
    jsonb_build_object('rma_no', r.rma_no, 'from', r.status, 'to', p_new_status));
END;
$$;

-- finalize hooks for RMAs
CREATE FUNCTION ledger._r4a_rma_before_finalize(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT id FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND return_doc_id = p_doc_id ORDER BY id LOOP
    PERFORM ledger._r4a_nowait_lock('SELECT 1 FROM ledger.rma_orders WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE NOWAIT', r.id, p_tenant_id);
    SELECT * INTO r FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND id = r.id;
    IF r.status <> 'RECEIVED' OR r.goods_received_at IS NOT NULL THEN
      RAISE EXCEPTION 'RMA_STATE: RMA % is % and no longer expects its goods', r.rma_no, r.status USING ERRCODE = '23514';
    END IF;
    PERFORM ledger._r4a_rma_check_doc(p_tenant_id, r.id, p_doc_id);
  END LOOP;
END;
$$;

CREATE FUNCTION ledger._r4a_rma_on_finalized(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT id, rma_kind, rma_no FROM ledger.rma_orders
            WHERE tenant_id = p_tenant_id AND return_doc_id = p_doc_id AND status = 'RECEIVED' AND goods_received_at IS NULL ORDER BY id LOOP
    PERFORM ledger._r4a_nowait_lock('SELECT 1 FROM ledger.rma_orders WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE NOWAIT', r.id, p_tenant_id);
    UPDATE ledger.rma_orders
       SET goods_received_at = now(),
           status = CASE r.rma_kind WHEN 'RETURN_CREDIT' THEN 'CREDITED' ELSE 'IN_DIAGNOSIS' END
     WHERE tenant_id = p_tenant_id AND id = r.id;
  END LOOP;
END;
$$;

CREATE FUNCTION ledger._r4a_rma_on_cancelled(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  -- the cancelled document never brought the goods back: the RMA stays authorized and can take a new document
  UPDATE ledger.rma_orders SET return_doc_id = NULL
   WHERE tenant_id = p_tenant_id AND return_doc_id = p_doc_id AND goods_received_at IS NULL;
END;
$$;

-- ---------------------------------------------------------------------------
-- J. Hook entry points (called from the Pack A hooks, wired in 0151)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_gaps_before_finalize(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger._r4a_serial_apply(p_tenant_id, p_doc_id, 'CHECK');   -- 19 NOWAIT
  PERFORM ledger._r4a_rma_before_finalize(p_tenant_id, p_doc_id);     -- 23 NOWAIT
  PERFORM ledger._r4a_blanket_consume(p_tenant_id, p_doc_id);         -- 23 NOWAIT
  PERFORM ledger._r4a_below_cost_check(p_tenant_id, p_doc_id);        -- 50 (token)
END;
$$;

CREATE FUNCTION ledger._r4a_gaps_on_pending_shaam(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger._r4a_serial_apply(p_tenant_id, p_doc_id, 'RESERVE');
END;
$$;

CREATE FUNCTION ledger._r4a_gaps_on_finalized(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger._r4a_serial_apply(p_tenant_id, p_doc_id, 'APPLY');
  PERFORM ledger._r4a_rma_on_finalized(p_tenant_id, p_doc_id);
END;
$$;

CREATE FUNCTION ledger._r4a_gaps_on_cancelled(p_tenant_id UUID, p_doc_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger._r4a_serial_apply(p_tenant_id, p_doc_id, 'RELEASE');
  PERFORM ledger._r4a_blanket_unconsume(p_tenant_id, p_doc_id);
  PERFORM ledger._r4a_rma_on_cancelled(p_tenant_id, p_doc_id);
END;
$$;

-- ---------------------------------------------------------------------------
-- K. Ownership + EXECUTE (nothing for PUBLIC; RPCs to tier 3, readers to every tier)
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.tg_r4a_blanket_release_refs()', 'ledger.tg_r4a_blanket_order_guard()', 'ledger.tg_r4a_blanket_line_guard()',
    'ledger.tg_r4a_rma_guard()', 'ledger.tg_r4a_serial_state()',
    'ledger._r4a_nowait_lock(text,uuid,uuid)', 'ledger._r4a_guardrails(uuid)', 'ledger._r4a_hook_actor(uuid,uuid)',
    'ledger._r4a_same_customer(uuid,uuid,uuid)',
    'ledger.set_inventory_guardrails(uuid,text,integer,boolean,text,uuid)', 'ledger._r4a_below_cost_check(uuid,uuid)',
    'ledger._r4a_serial_lines(uuid,uuid)', 'ledger._r4a_serial_apply(uuid,uuid,text)', 'ledger.restock_returned_serial(uuid,uuid)',
    'ledger.trace_serial(uuid,uuid,text)',
    'ledger._r4a_blanket_lock(uuid,uuid,boolean)', 'ledger._r4a_line_chain(uuid,uuid)',
    'ledger._r4a_blanket_validate(uuid,uuid,uuid,uuid,boolean)', 'ledger.activate_blanket_order(uuid,uuid)',
    'ledger.close_blanket_order(uuid,uuid)', 'ledger.expire_blanket_orders(uuid,date)',
    'ledger.link_blanket_release(uuid,uuid,uuid)', 'ledger.unlink_blanket_release(uuid,uuid)',
    'ledger._r4a_blanket_consume(uuid,uuid)', 'ledger._r4a_blanket_unconsume(uuid,uuid)',
    'ledger.authorize_rma(uuid,character varying,text,uuid,uuid,bigint,uuid,uuid,text,text)',
    'ledger._r4a_rma_check_doc(uuid,uuid,uuid)', 'ledger.attach_rma_return_document(uuid,uuid,uuid)',
    'ledger.advance_rma_status(uuid,uuid,text)', 'ledger._r4a_rma_before_finalize(uuid,uuid)',
    'ledger._r4a_rma_on_finalized(uuid,uuid)', 'ledger._r4a_rma_on_cancelled(uuid,uuid)',
    'ledger._r4a_gaps_before_finalize(uuid,uuid)', 'ledger._r4a_gaps_on_pending_shaam(uuid,uuid)',
    'ledger._r4a_gaps_on_finalized(uuid,uuid)', 'ledger._r4a_gaps_on_cancelled(uuid,uuid)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
  END LOOP;
  FOREACH f IN ARRAY ARRAY[
    'ledger.set_inventory_guardrails(uuid,text,integer,boolean,text,uuid)', 'ledger.restock_returned_serial(uuid,uuid)',
    'ledger.activate_blanket_order(uuid,uuid)', 'ledger.close_blanket_order(uuid,uuid)', 'ledger.expire_blanket_orders(uuid,date)',
    'ledger.link_blanket_release(uuid,uuid,uuid)', 'ledger.unlink_blanket_release(uuid,uuid)',
    'ledger.authorize_rma(uuid,character varying,text,uuid,uuid,bigint,uuid,uuid,text,text)',
    'ledger.attach_rma_return_document(uuid,uuid,uuid)', 'ledger.advance_rma_status(uuid,uuid,text)'] LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_tier3_post', f);
  END LOOP;
  EXECUTE 'GRANT EXECUTE ON FUNCTION ledger.trace_serial(uuid,uuid,text) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor';
END $$;
