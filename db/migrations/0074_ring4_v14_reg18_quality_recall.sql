-- ============================================================================
-- 0074 — Ring 4 v1.4 regulatory appendix: REG-18 quality, FEFO, recall < 10 s with an unbypassable RECALL_HOLD, cosmetics fail-closed
--        (#78 recall_events, #79 recall_notifications, #80 incoming_qc_inspections, #82/#83 cosmetics, #91 recall_event_lots;
--        spec §5.2 #5, torture test §5.3 #49)
--
-- Owns:
--   inventory_lots: tg_r4r_lot_qc_default (requires_incoming_qc -> QUARANTINE), tg_r4r_lot_status_guard (RECALL_HOLD leaves only through
--     close_recall_event; a QC-required lot is released only by a PASS inspection)
--   #80 tg_r4r_incoming_qc_guard (42501 RECALL_HOLD_CANNOT_BE_CLEARED_BY_QC; PASS only from QUARANTINE) + append-only
--   trg_r4r_recall_movement_guard (inventory_movements) + trg_r4r_cosmetic_lot_release_gate (documents): RECALL_LOT_BLOCKED,
--     LOT_NOT_RELEASED, COSMETIC_COMPLIANCE_BLOCKED
--   ledger.allocate_fefo_lots(tenant, item, warehouse, qty, as_of)     FEFO, skips any lot not RELEASED / expired / in an open live recall
--   ledger.execute_recall_drill(tenant, lot_ids, mode, reason, actor)  forward (kits, partial shipments) + backward trace, #78/#91/#79
--   ledger.close_recall_event(tenant, event, token)                     CLOSE_RECALL_EVENT token + every customer notified
--   ledger.r4_check_cosmetic_compliance(tenant, item, as_of)           for Pack B transition_import_case_status
--   tier-3 write path: r4_record_incoming_qc, r4_update_recall_notification, r4_record_recall_return
-- No session flags: every release is checked against table state (a consumed token, a same-transaction PASS row, open #91 rows),
-- because tier-2 roles hold UPDATE on inventory_lots and set_config() is open to every role.
-- Spec §5.2 #5 SQL taken literally: ANY #91 row of an event that is not RECONCILED_CLOSED blocks QC PASS, FEFO and exits, also for a
-- DRILL_DRY_RUN (only LIVE_RECALL_FREEZE writes RECALL_HOLD); a drill is closed with the same token flow (no notification check).
-- Interpretation (listed in the report): closing returns RECALL_HOLD lots to QUARANTINE, not straight to RELEASED (a QC-required
-- item then needs a PASS; for other items a tier-2 UPDATE QUARANTINE -> RELEASED is allowed).
-- Not built: the optional AVL gate on 500 POs (suppliers.avl_status) — no pack setting exists for it.
-- Shared objects touched: new triggers on ledger.documents, inventory_movements, inventory_lots (merge hazards).
-- ============================================================================

CREATE INDEX IF NOT EXISTS idx_im_tenant_lot ON ledger.inventory_movements (tenant_id, lot_id, movement_date);
CREATE INDEX IF NOT EXISTS idx_r4r_dl_tenant_lot ON ledger.document_lines (tenant_id, lot_id) WHERE lot_id IS NOT NULL;

-- a lot is "in an open recall" while a #91 row ties it to an event (drill or live) that is not RECONCILED_CLOSED (spec §5.2 #5)
CREATE FUNCTION ledger._r4r_lot_in_open_recall(p_tenant_id UUID, p_lot_id UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT EXISTS (SELECT 1 FROM ledger.recall_event_lots rel
                   JOIN ledger.recall_events re ON re.tenant_id = rel.tenant_id AND re.id = rel.recall_event_id
                  WHERE rel.tenant_id = p_tenant_id AND rel.lot_id = p_lot_id AND re.status <> 'RECONCILED_CLOSED');
$$;

-- ---------------------------------------------------------------------------
-- §1 Lot status: QC default, RECALL_HOLD lock
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4r_lot_qc_default()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM ledger.items WHERE tenant_id = NEW.tenant_id AND id = NEW.item_id AND requires_incoming_qc)
     AND NEW.qc_status IS DISTINCT FROM 'QUARANTINE' AND NEW.qc_status IS DISTINCT FROM 'REJECTED' THEN
    NEW.qc_status := 'QUARANTINE';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_lot_qc_default BEFORE INSERT ON ledger.inventory_lots
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_lot_qc_default();
ALTER TABLE ledger.inventory_lots ENABLE ALWAYS TRIGGER trg_r4r_lot_qc_default;

CREATE FUNCTION ledger.tg_r4r_lot_status_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.item_id IS DISTINCT FROM OLD.item_id THEN
    RAISE EXCEPTION 'R4_LOT_IDENTITY_IMMUTABLE: a lot cannot move to another tenant or item' USING ERRCODE = '42501';
  END IF;
  IF NEW.qc_status IS NOT DISTINCT FROM OLD.qc_status THEN RETURN NEW; END IF;
  -- RECALL_HOLD is left only to QUARANTINE and only once no open live recall holds the lot (close_recall_event closes it first)
  IF OLD.qc_status = 'RECALL_HOLD' AND (NEW.qc_status IS DISTINCT FROM 'QUARANTINE' OR ledger._r4r_lot_in_open_recall(NEW.tenant_id, NEW.id)) THEN
    RAISE EXCEPTION 'RECALL_HOLD_CANNOT_BE_CLEARED_BY_QC: lot % is on RECALL_HOLD; only close_recall_event() releases it (to QUARANTINE)', OLD.lot_no
      USING ERRCODE = '42501';
  END IF;
  IF NEW.qc_status = 'RELEASED' AND ledger._r4r_lot_in_open_recall(NEW.tenant_id, NEW.id) THEN
    RAISE EXCEPTION 'RECALL_HOLD_CANNOT_BE_CLEARED_BY_QC: lot % is in an open recall', OLD.lot_no USING ERRCODE = '42501';
  END IF;
  -- a QC-required lot becomes RELEASED (from any state) only in the transaction that records its PASS inspection
  IF NEW.qc_status = 'RELEASED'
     AND EXISTS (SELECT 1 FROM ledger.items WHERE tenant_id = NEW.tenant_id AND id = NEW.item_id AND requires_incoming_qc)
     AND NOT EXISTS (SELECT 1 FROM ledger.incoming_qc_inspections q WHERE q.tenant_id = NEW.tenant_id AND q.lot_id = NEW.id
                        AND q.decision = 'PASS' AND q.inspected_at = now()) THEN
    RAISE EXCEPTION 'QC_PASS_REQUIRED: lot % of a QC-required item is released only by an incoming_qc_inspections PASS', OLD.lot_no
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_lot_status_guard BEFORE UPDATE ON ledger.inventory_lots
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_lot_status_guard();
ALTER TABLE ledger.inventory_lots ENABLE ALWAYS TRIGGER trg_r4r_lot_status_guard;

-- ---------------------------------------------------------------------------
-- §2 #80 incoming QC
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4r_incoming_qc_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_lot RECORD;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM ledger.document_lines l JOIN ledger.documents d ON d.tenant_id = l.tenant_id AND d.id = l.document_id
                  WHERE l.tenant_id = NEW.tenant_id AND l.id = NEW.grn_document_line_id AND d.id = NEW.grn_document_id AND d.doc_type = '600') THEN
    RAISE EXCEPTION 'QC_GRN_INVALID: % / % is not a 600 goods-receipt line of this tenant', NEW.grn_document_id, NEW.grn_document_line_id
      USING ERRCODE = '23514';
  END IF;
  NEW.inspected_at := now();
  SELECT * INTO v_lot FROM ledger.inventory_lots WHERE tenant_id = NEW.tenant_id AND id = NEW.lot_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'QC_LOT_NOT_FOUND: lot % is not a lot of this tenant', NEW.lot_id USING ERRCODE = '23514';
  END IF;
  IF NEW.decision = 'PASS' AND (v_lot.qc_status = 'RECALL_HOLD' OR ledger._r4r_lot_in_open_recall(NEW.tenant_id, NEW.lot_id)) THEN
    RAISE EXCEPTION 'RECALL_HOLD_CANNOT_BE_CLEARED_BY_QC: lot % is % / in an open recall; QC cannot release it', v_lot.lot_no, v_lot.qc_status
      USING ERRCODE = '42501';
  END IF;
  IF NEW.decision IN ('PASS', 'FAIL') AND v_lot.qc_status <> 'QUARANTINE' THEN
    RAISE EXCEPTION 'QC_LOT_NOT_IN_QUARANTINE: lot % is %; % applies only to QUARANTINE', v_lot.lot_no, v_lot.qc_status, NEW.decision
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_incoming_qc_guard BEFORE INSERT ON ledger.incoming_qc_inspections
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_incoming_qc_guard();
ALTER TABLE ledger.incoming_qc_inspections ENABLE ALWAYS TRIGGER trg_r4r_incoming_qc_guard;
CREATE TRIGGER trg_r4r_incoming_qc_append_only BEFORE UPDATE OR DELETE ON ledger.incoming_qc_inspections
  FOR EACH ROW EXECUTE FUNCTION ledger._r4r_tg_append_only();
ALTER TABLE ledger.incoming_qc_inspections ENABLE ALWAYS TRIGGER trg_r4r_incoming_qc_append_only;

CREATE FUNCTION ledger.tg_r4r_incoming_qc_apply()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF NEW.decision = 'PASS' THEN
    UPDATE ledger.inventory_lots SET qc_status = 'RELEASED' WHERE tenant_id = NEW.tenant_id AND id = NEW.lot_id;
  ELSIF NEW.decision = 'FAIL' THEN
    UPDATE ledger.inventory_lots SET qc_status = 'REJECTED' WHERE tenant_id = NEW.tenant_id AND id = NEW.lot_id;
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_r4r_incoming_qc_apply AFTER INSERT ON ledger.incoming_qc_inspections
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_incoming_qc_apply();
ALTER TABLE ledger.incoming_qc_inspections ENABLE ALWAYS TRIGGER trg_r4r_incoming_qc_apply;

-- ---------------------------------------------------------------------------
-- §3 Cosmetics (#82/#83) fail-closed
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4r_cosmetic_compliance_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF NEW.cosmetic_route = 'LEGACY_LICENSE' AND (ledger._r4r_is_blank(NEW.moh_license_no) OR NEW.moh_license_valid_until IS NULL) THEN
    RAISE EXCEPTION 'COSMETIC_ROUTE_FIELDS_REQUIRED: LEGACY_LICENSE needs moh_license_no and moh_license_valid_until' USING ERRCODE = '23514';
  END IF;
  IF NEW.cosmetic_route = 'EU_NOTIFICATION' AND (ledger._r4r_is_blank(NEW.portal_notification_no) OR NEW.notification_valid_until IS NULL) THEN
    RAISE EXCEPTION 'COSMETIC_ROUTE_FIELDS_REQUIRED: EU_NOTIFICATION needs portal_notification_no and notification_valid_until' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_cosmetic_compliance_guard BEFORE INSERT OR UPDATE ON ledger.item_cosmetic_compliance
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_cosmetic_compliance_guard();
ALTER TABLE ledger.item_cosmetic_compliance ENABLE ALWAYS TRIGGER trg_r4r_cosmetic_compliance_guard;

CREATE FUNCTION ledger._r4r_cosmetic_gate(p_tenant_id UUID, p_item_id UUID, p_as_of DATE)
RETURNS VOID
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE c RECORD; v_sku TEXT;
BEGIN
  SELECT k.effective_valid_until, k.cosmetic_route, rp.status AS rp_status INTO c
    FROM ledger.item_cosmetic_compliance k
    LEFT JOIN ledger.cosmetic_responsible_persons rp ON rp.tenant_id = k.tenant_id AND rp.id = k.responsible_person_id
   WHERE k.tenant_id = p_tenant_id AND k.item_id = p_item_id;
  IF NOT FOUND THEN RETURN; END IF;
  IF c.effective_valid_until IS NULL OR c.effective_valid_until < p_as_of OR c.rp_status IS DISTINCT FROM 'ACTIVE' THEN
    SELECT internal_sku INTO v_sku FROM ledger.items WHERE tenant_id = p_tenant_id AND id = p_item_id;
    RAISE EXCEPTION 'COSMETIC_COMPLIANCE_BLOCKED: % (%) valid until %, responsible person %, on %', v_sku, c.cosmetic_route,
      c.effective_valid_until, c.rp_status, p_as_of USING ERRCODE = '23514';
  END IF;
END;
$$;
CREATE FUNCTION ledger.r4_check_cosmetic_compliance(p_tenant_id UUID, p_item_id UUID, p_as_of DATE DEFAULT CURRENT_DATE)
RETURNS VOID LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$ BEGIN PERFORM ledger.require_tenant(p_tenant_id); PERFORM ledger._r4r_cosmetic_gate(p_tenant_id, p_item_id, p_as_of); END; $$;

-- ---------------------------------------------------------------------------
-- §4 Movement + document gates
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4r_lot_out_gate(p_tenant_id UUID, p_lot_id UUID, p_as_of DATE)
RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_lot RECORD;
BEGIN
  SELECT lot_no, qc_status, expiry_date INTO v_lot FROM ledger.inventory_lots WHERE tenant_id = p_tenant_id AND id = p_lot_id FOR SHARE;
  IF v_lot.qc_status = 'RECALL_HOLD' OR ledger._r4r_lot_in_open_recall(p_tenant_id, p_lot_id) THEN
    RAISE EXCEPTION 'RECALL_LOT_BLOCKED: lot % is held by an open recall (%)', v_lot.lot_no, v_lot.qc_status USING ERRCODE = '23514';
  END IF;
  IF v_lot.qc_status IS DISTINCT FROM 'RELEASED' THEN
    RAISE EXCEPTION 'LOT_NOT_RELEASED: lot % is %', v_lot.lot_no, v_lot.qc_status USING ERRCODE = '23514';
  END IF;
  IF v_lot.expiry_date < p_as_of THEN
    RAISE EXCEPTION 'LOT_EXPIRED: lot % expired on %, movement/document date %', v_lot.lot_no, v_lot.expiry_date, p_as_of USING ERRCODE = '23514';
  END IF;
END;
$$;

CREATE FUNCTION ledger.tg_r4r_recall_movement_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  -- spec §5.2 #5: no exit of a lot that is not RELEASED or is in an open live recall (every negative movement)
  IF NEW.lot_id IS NOT NULL AND NEW.qty_delta_scaled4 < 0 THEN
    PERFORM ledger._r4r_lot_out_gate(NEW.tenant_id, NEW.lot_id, NEW.movement_date);
  END IF;
  -- cosmetics: only import and sale movements are gated (returns, counts, transfers and disposals stay possible)
  IF NEW.movement_kind IN ('PURCHASE_RECEIPT_600', 'PURCHASE_DIRECT_700', 'BONDED_RELEASE_IN', 'SALES_DELIVERY_200', 'SALES_DIRECT_305_320',
                           'KIT_COMPONENT_OUT') THEN
    PERFORM ledger._r4r_cosmetic_gate(NEW.tenant_id, NEW.item_id, NEW.movement_date);
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_recall_movement_guard BEFORE INSERT ON ledger.inventory_movements
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_recall_movement_guard();
ALTER TABLE ledger.inventory_movements ENABLE ALWAYS TRIGGER trg_r4r_recall_movement_guard;

CREATE FUNCTION ledger.tg_r4r_cosmetic_lot_release_gate()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  IF NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_INVENTORY_COMMERCE') THEN RETURN NEW; END IF;
  FOR r IN SELECT DISTINCT l.item_id, l.lot_id, l.quantity_scaled4 > 0 AS outbound FROM ledger.document_lines l
            WHERE l.tenant_id = NEW.tenant_id AND l.document_id = NEW.id AND l.item_id IS NOT NULL ORDER BY l.item_id, l.lot_id LOOP
    PERFORM ledger._r4r_cosmetic_gate(NEW.tenant_id, r.item_id, NEW.doc_date);
    IF r.lot_id IS NOT NULL AND r.outbound AND NEW.doc_type IN ('200', '205', '305', '310', '320') THEN
      PERFORM ledger._r4r_lot_out_gate(NEW.tenant_id, r.lot_id, NEW.doc_date);
    END IF;
  END LOOP;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_cosmetic_lot_release_gate BEFORE UPDATE OF status ON ledger.documents
  FOR EACH ROW WHEN (OLD.status = 'DRAFT' AND NEW.status IN ('PENDING_SHAAM', 'FINALIZED')
                     AND NEW.doc_type IN ('200', '205', '305', '310', '320', '500', '600', '700'))
  EXECUTE FUNCTION ledger.tg_r4r_cosmetic_lot_release_gate();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_r4r_cosmetic_lot_release_gate;

-- ---------------------------------------------------------------------------
-- §5 FEFO allocation
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.allocate_fefo_lots(p_tenant_id UUID, p_item_id UUID, p_warehouse_id UUID, p_qty_scaled4 BIGINT,
                                          p_as_of_date DATE DEFAULT CURRENT_DATE)
RETURNS TABLE (lot_id UUID, lot_no TEXT, expiry_date DATE, allocated_qty_scaled4 BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD; v_left BIGINT := p_qty_scaled4;
BEGIN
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
$$;

-- ---------------------------------------------------------------------------
-- §6 Recall drill / freeze and closure
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4r_recall_event_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'R4_APPEND_ONLY: recall_events rows cannot be deleted' USING ERRCODE = '42501';
  END IF;
  IF OLD.status = 'RECONCILED_CLOSED' THEN
    RAISE EXCEPTION 'RECALL_EVENT_CLOSED: recall % is closed', OLD.recall_no USING ERRCODE = '42501';
  END IF;
  IF (NEW.id, NEW.tenant_id, NEW.recall_no, NEW.mode, NEW.reason, NEW.initiated_by, NEW.created_at)
     IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.recall_no, OLD.mode, OLD.reason, OLD.initiated_by, OLD.created_at) THEN
    RAISE EXCEPTION 'RECALL_EVENT_IMMUTABLE: identity, mode and reason of recall % are fixed', OLD.recall_no USING ERRCODE = '42501';
  END IF;
  -- closing needs a CLOSE_RECALL_EVENT token for this event, already consumed (close_recall_event consumes it first), from another user
  IF NEW.status = 'RECONCILED_CLOSED' AND NOT EXISTS (
       SELECT 1 FROM ledger.approval_tokens t WHERE t.tenant_id = NEW.tenant_id AND t.id = NEW.closure_approval_token_id
          AND t.action_type = 'CLOSE_RECALL_EVENT' AND t.target_id = NEW.id AND t.consumed_at IS NOT NULL
          AND t.approved_by IS DISTINCT FROM NEW.closed_by) THEN
    RAISE EXCEPTION 'RECALL_CLOSE_VIA_RPC: only close_recall_event() with a consumed CLOSE_RECALL_EVENT token closes recall %', OLD.recall_no
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_recall_event_guard BEFORE UPDATE OR DELETE ON ledger.recall_events
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_recall_event_guard();
ALTER TABLE ledger.recall_events ENABLE ALWAYS TRIGGER trg_r4r_recall_event_guard;

-- #91: notification status mirrors #79; returns are backed by a finalized 210/330
CREATE FUNCTION ledger.tg_r4r_recall_event_lots_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_total INTEGER; v_done INTEGER;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'R4_APPEND_ONLY: recall_event_lots rows cannot be deleted' USING ERRCODE = '42501';
  END IF;
  IF (NEW.tenant_id, NEW.recall_event_id, NEW.lot_id, NEW.item_id, NEW.shipped_qty_scaled4, NEW.frozen_qty_scaled4)
     IS DISTINCT FROM (OLD.tenant_id, OLD.recall_event_id, OLD.lot_id, OLD.item_id, OLD.shipped_qty_scaled4, OLD.frozen_qty_scaled4) THEN
    RAISE EXCEPTION 'RECALL_EVENT_LOT_IMMUTABLE: the traced quantities of a recall lot are fixed' USING ERRCODE = '42501';
  END IF;
  SELECT count(*), count(*) FILTER (WHERE status <> 'PENDING') INTO v_total, v_done FROM ledger.recall_notifications
   WHERE tenant_id = NEW.tenant_id AND recall_event_id = NEW.recall_event_id AND lot_id = NEW.lot_id;
  IF NEW.customer_notification_status = 'ALL_NOTIFIED' AND v_done < v_total THEN
    RAISE EXCEPTION 'RECALL_NOTIFICATIONS_PENDING: % of % customer notifications for this lot are still PENDING', v_total - v_done, v_total
      USING ERRCODE = '23514';
  END IF;
  IF NEW.returned_qty_scaled4 > 0 AND NOT EXISTS (
       SELECT 1 FROM ledger.documents d WHERE d.tenant_id = NEW.tenant_id AND d.id = NEW.credit_doc_id AND d.status = 'FINALIZED'
          AND d.doc_type IN ('210', '330')) THEN
    RAISE EXCEPTION 'RECALL_CREDIT_DOC_INVALID: returned quantity needs a finalized 210/330 of this tenant (got %)', NEW.credit_doc_id
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_recall_event_lots_guard BEFORE UPDATE OR DELETE ON ledger.recall_event_lots
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_recall_event_lots_guard();
ALTER TABLE ledger.recall_event_lots ENABLE ALWAYS TRIGGER trg_r4r_recall_event_lots_guard;

-- #79 -> #91 roll-up of the notification status
CREATE FUNCTION ledger.tg_r4r_recall_notifications_rollup()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  UPDATE ledger.recall_event_lots rel
     SET customer_notification_status = CASE WHEN x.done = 0 THEN 'PENDING' WHEN x.done < x.total THEN 'PARTIALLY_NOTIFIED' ELSE 'ALL_NOTIFIED' END,
         notified_at = CASE WHEN x.done = x.total THEN COALESCE(rel.notified_at, now()) ELSE rel.notified_at END
    FROM (SELECT count(*) AS total, count(*) FILTER (WHERE status <> 'PENDING') AS done FROM ledger.recall_notifications
           WHERE tenant_id = NEW.tenant_id AND recall_event_id = NEW.recall_event_id AND lot_id = NEW.lot_id) x
   WHERE rel.tenant_id = NEW.tenant_id AND rel.recall_event_id = NEW.recall_event_id AND rel.lot_id = NEW.lot_id
     AND rel.customer_notification_status <> 'NOT_APPLICABLE';
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_r4r_recall_notifications_rollup AFTER UPDATE OF status ON ledger.recall_notifications
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_recall_notifications_rollup();
ALTER TABLE ledger.recall_notifications ENABLE ALWAYS TRIGGER trg_r4r_recall_notifications_rollup;

CREATE FUNCTION ledger.execute_recall_drill(p_tenant_id UUID, p_lot_ids UUID[], p_mode TEXT, p_reason TEXT, p_actor_user_id UUID)
RETURNS JSONB
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_t0 TIMESTAMPTZ := clock_timestamp();
  v_actor UUID; v_id UUID; v_no TEXT; v_dup UUID; v_bad UUID; v_ms INTEGER;
  v_lots INTEGER; v_customers INTEGER; v_docs INTEGER; v_frozen BIGINT; v_manifest JSONB;
BEGIN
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
$$;

CREATE FUNCTION ledger.close_recall_event(p_tenant_id UUID, p_recall_event_id UUID, p_approval_token_id UUID)
RETURNS JSONB
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; e RECORD; v_bad TEXT; v_released INTEGER;
BEGIN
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
$$;

-- ---------------------------------------------------------------------------
-- §6b Tier-3 write path (the #78-#91 tables are guard-written only)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_record_incoming_qc(p_tenant_id UUID, p_grn_document_line_id UUID, p_lot_id UUID, p_decision TEXT,
                                             p_coa_verified BOOLEAN DEFAULT false, p_notes TEXT DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_doc UUID; v_id UUID;
BEGIN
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
$$;

CREATE FUNCTION ledger.r4_update_recall_notification(p_tenant_id UUID, p_notification_id UUID, p_status TEXT)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; n RECORD;
BEGIN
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
$$;

CREATE FUNCTION ledger.r4_record_recall_return(p_tenant_id UUID, p_recall_event_id UUID, p_lot_id UUID, p_returned_qty_scaled4 BIGINT, p_credit_doc_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID; v_status TEXT;
BEGIN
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
$$;

-- ---------------------------------------------------------------------------
-- §7 Ownership / grants
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._r4r_lot_in_open_recall(uuid,uuid)', 'ledger.tg_r4r_lot_qc_default()', 'ledger.tg_r4r_lot_status_guard()',
    'ledger.tg_r4r_incoming_qc_guard()', 'ledger.tg_r4r_incoming_qc_apply()', 'ledger.tg_r4r_cosmetic_compliance_guard()',
    'ledger._r4r_cosmetic_gate(uuid,uuid,date)', 'ledger.r4_check_cosmetic_compliance(uuid,uuid,date)', 'ledger._r4r_lot_out_gate(uuid,uuid,date)',
    'ledger.tg_r4r_recall_movement_guard()', 'ledger.tg_r4r_cosmetic_lot_release_gate()',
    'ledger.r4_record_incoming_qc(uuid,uuid,uuid,text,boolean,text)', 'ledger.r4_update_recall_notification(uuid,uuid,text)',
    'ledger.r4_record_recall_return(uuid,uuid,uuid,bigint,uuid)',
    'ledger.allocate_fefo_lots(uuid,uuid,uuid,bigint,date)', 'ledger.tg_r4r_recall_event_guard()', 'ledger.tg_r4r_recall_event_lots_guard()',
    'ledger.tg_r4r_recall_notifications_rollup()', 'ledger.execute_recall_drill(uuid,uuid[],text,text,uuid)',
    'ledger.close_recall_event(uuid,uuid,uuid)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.tg_r4r_lot_qc_default(), ledger.tg_r4r_lot_status_guard(), ledger.tg_r4r_incoming_qc_guard(),
  ledger.tg_r4r_incoming_qc_apply(), ledger.tg_r4r_cosmetic_compliance_guard(), ledger.tg_r4r_recall_movement_guard(),
  ledger.tg_r4r_cosmetic_lot_release_gate(), ledger.tg_r4r_recall_event_guard(), ledger.tg_r4r_recall_event_lots_guard(),
  ledger.tg_r4r_recall_notifications_rollup()
  TO il_erp_owner, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.r4_check_cosmetic_compliance(uuid,uuid,date), ledger.allocate_fefo_lots(uuid,uuid,uuid,bigint,date),
  ledger.execute_recall_drill(uuid,uuid[],text,text,uuid), ledger.close_recall_event(uuid,uuid,uuid),
  ledger.r4_record_incoming_qc(uuid,uuid,uuid,text,boolean,text), ledger.r4_update_recall_notification(uuid,uuid,text),
  ledger.r4_record_recall_return(uuid,uuid,uuid,bigint,uuid)
  TO il_erp_tier3_post;

DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT p.oid::regprocedure AS sig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND has_function_privilege('public', p.oid, 'EXECUTE') LOOP
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', r.sig);
  END LOOP;
END $$;
