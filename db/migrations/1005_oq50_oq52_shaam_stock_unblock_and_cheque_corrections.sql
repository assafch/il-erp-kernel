-- ============================================================================
-- 1005 — OQ-50 & OQ-52:
--   1. OQ-50: Do not block later stock exits while a stock invoice waits for
--      its SHAAM allocation number. Instead, when the waiting invoice is
--      approved and finalized, if a later exit of the same item/pool already
--      occurred, record the waiting invoice's stock movement on that later
--      chronology date (preventing INV_BACKDATED without halting sales).
--   2. OQ-52: Add audited kernel correction paths for the cheque register:
--      - ledger.undo_check_endorsement
--      - ledger.replace_check
--      - ledger.update_check_party
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- 1. OQ-50: unblock later exits during PENDING_SHAAM
CREATE OR REPLACE FUNCTION ledger._r4a_pending_hold_conflict(
  p_tenant_id uuid,
  p_item_id uuid,
  p_pool text,
  p_date date,
  p_exit boolean,
  p_any_after boolean,
  p_self_doc uuid
)
 RETURNS TABLE(document_id uuid, doc_type text, doc_no text, movement_date date)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  -- OQ-50 (2026-12-14): later stock exits are never blocked by a PENDING_SHAAM document;
  -- _r4a_on_finalized advances the waiting document's stock movement date if a later exit occurred.
  SELECT NULL::uuid, NULL::text, NULL::text, NULL::date WHERE false
$function$;
ALTER FUNCTION ledger._r4a_pending_hold_conflict(uuid, uuid, text, date, boolean, boolean, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._r4a_pending_hold_conflict(uuid, uuid, text, date, boolean, boolean, uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger._r4a_on_finalized(p_tenant_id uuid, p_doc_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.tenant_enabled_packs%ROWTYPE := ledger._r4a_cfg(p_tenant_id);
  d           RECORD;
  v_plan      ledger._r4a_move_plan[];
  v_act       UUID;
  v_tok       UUID := NULLIF(current_setting('r4a.override_token', true), '')::uuid;
  x           ledger._r4a_move_plan;
  mv          RECORD;
  g           RECORD;
  v_pool      TEXT;
  v_inv       UUID;
  v_ctr       UUID;
  v_modes     TEXT[] := '{}';
  v_accts     UUID[] := '{}';
  v_amts      BIGINT[] := '{}';
  v_mids      UUID[] := '{}';
  v_mmode     TEXT[] := '{}';
  v_jes       JSONB;
  v_cogs      UUID;
  v_resv      BOOLEAN;
  v_had_hold  BOOLEAN;
  v_move_date DATE;
  v_max_exit  DATE;
  i           INT;
BEGIN
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF ledger._r4a_doc_direction(d.doc_type) = 0 AND d.doc_type <> '830' THEN RETURN; END IF;
  SELECT array_agg(p ORDER BY p.ord) INTO v_plan FROM ledger._r4a_plan_document(p_tenant_id, p_doc_id, false) p;
  IF v_plan IS NULL THEN RETURN; END IF;
  v_act := ledger._r4a_doc_actor(p_tenant_id, p_doc_id);
  IF v_act IS NULL THEN
    RAISE EXCEPTION 'PACK_ACTOR_INVALID: no active user can author the stock entries of document %', p_doc_id USING ERRCODE = '42501';
  END IF;

  v_move_date := d.posting_date;
  v_resv := EXISTS (SELECT 1 FROM ledger.inventory_reservations
                     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND status = 'ACTIVE');
  v_had_hold := EXISTS (SELECT 1 FROM ledger.inventory_pending_stock_holds
                         WHERE tenant_id = p_tenant_id AND document_id = p_doc_id);

  -- OQ-50: if this document waited in PENDING_SHAAM and a later exit of the same item/pool
  -- occurred in the meantime, advance the stock movement date to keep cost chronology valid.
  IF v_resv OR v_had_hold THEN
    SELECT max(m.movement_date) INTO v_max_exit
      FROM ledger.inventory_movements m
      JOIN (
        SELECT DISTINCT p.item_id, w.valuation_pool
          FROM unnest(v_plan) p
          JOIN ledger.warehouses w ON w.tenant_id = p_tenant_id AND w.id = p.warehouse_id
         WHERE p.qty <> 0
      ) k ON k.item_id = m.item_id AND k.valuation_pool = m.valuation_pool
     WHERE m.tenant_id = p_tenant_id AND m.qty_delta_scaled4 < 0;
    IF v_max_exit IS NOT NULL AND v_max_exit > v_move_date THEN
      v_move_date := v_max_exit;
    END IF;
  END IF;

  PERFORM ledger._r4a_lock_plan(p_tenant_id, v_act, v_move_date, v_plan);                       -- 1-19 NOWAIT, 30
  PERFORM ledger._r4a_resolve_reservations(p_tenant_id, p_doc_id, 'CONSUMED');                  -- 30, 31

  -- freeze the moved quantity of every stock line (write-once, guard only)
  FOR g IN SELECT DISTINCT y.line_id, y.moved_qty FROM unnest(v_plan) y LOOP
    UPDATE ledger.document_lines SET inventory_moved_qty_scaled4 = g.moved_qty
     WHERE tenant_id = p_tenant_id AND id = g.line_id AND inventory_moved_qty_scaled4 IS NULL;
  END LOOP;

  FOREACH x IN ARRAY v_plan LOOP
    CONTINUE WHEN x.qty = 0;
    SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_act, v_move_date, x.kind, x.item_id, x.warehouse_id, x.lot_id,
      x.qty, x.in_value, p_doc_id, x.line_id, x.pair_id, x.reverses, NULL, NULL, v_tok, NULL, v_resv);
    IF c.inventory_gl_mode = 'PERPETUAL' THEN
      SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = x.warehouse_id;
      SELECT * INTO g FROM ledger._r4a_kind_gl(x.kind);
      IF g.entry_mode IS NOT NULL AND v_pool <> 'EXCLUDED_CONSIGNMENT' THEN
        v_inv := ledger._r4a_inventory_account(p_tenant_id, v_pool);
        v_ctr := CASE g.counter_role WHEN 'PURCHASE_LINE' THEN ledger._r4a_purchase_line_account(p_tenant_id, x.line_id)
                                     WHEN 'INVENTORY_SCRAP_EXPENSE' THEN ledger._r4a_role(p_tenant_id, 'INVENTORY_SCRAP_EXPENSE', 'INVENTORY_SHRINKAGE_ADJ')
                                     ELSE ledger._r4a_role(p_tenant_id, g.counter_role) END;
        v_modes := v_modes || g.entry_mode || g.entry_mode;
        v_accts := v_accts || v_inv || v_ctr;
        v_amts  := v_amts || mv.value_delta || (-mv.value_delta);
        v_mids  := v_mids || mv.movement_id; v_mmode := v_mmode || g.entry_mode;
        IF mv.cogs_trueup <> 0 THEN
          v_cogs := ledger._r4a_role(p_tenant_id, 'COGS_DEFAULT');
          v_modes := v_modes || 'INVENTORY_COGS'::text || 'INVENTORY_COGS'::text;
          v_accts := v_accts || v_cogs || v_inv;
          v_amts  := v_amts || mv.cogs_trueup || (-mv.cogs_trueup);
        END IF;
      END IF;
    END IF;
  END LOOP;

  -- 700 linked to 600: clear GRNI at the 600 value, FX difference to FX_DIFF, PPV split stock/COGS (R4-ADJ-03)
  IF d.doc_type = '700' AND c.inventory_gl_mode = 'PERPETUAL' THEN
    SELECT * INTO g FROM ledger._r4a_grni_clear_700(p_tenant_id, p_doc_id, v_act);
    v_modes := v_modes || g.modes; v_accts := v_accts || g.accounts; v_amts := v_amts || g.amounts;
  END IF;

  -- the override token is consumed (rank 50) only when an exit of this document actually went short
  IF v_tok IS NOT NULL AND EXISTS (
       SELECT 1 FROM ledger.inventory_shortfall_queue q JOIN ledger.inventory_movements m
         ON m.tenant_id = q.tenant_id AND m.id = q.outbound_movement_id
        WHERE q.tenant_id = p_tenant_id AND m.source_document_id = p_doc_id) THEN
    PERFORM ledger._r3_consume_token(p_tenant_id, v_tok, 'OVERRIDE_NEGATIVE_STOCK', p_doc_id, v_act);
  END IF;

  IF c.inventory_gl_mode = 'PERPETUAL' AND array_length(v_modes, 1) > 0 THEN
    v_jes := ledger._r4a_post_gl(p_tenant_id, v_act, v_move_date, p_doc_id, 'DOC:' || p_doc_id::text,
      'מלאי ' || d.doc_type || ' ' || COALESCE(d.doc_no, ''), v_modes, v_accts, v_amts);
    FOR i IN 1 .. COALESCE(array_length(v_mids, 1), 0) LOOP
      IF v_jes ? v_mmode[i] THEN
        UPDATE ledger.inventory_movements SET cogs_je_id = (v_jes->>v_mmode[i])::uuid
         WHERE tenant_id = p_tenant_id AND id = v_mids[i];
      END IF;
    END LOOP;
  END IF;
  PERFORM ledger._r4a_gaps_on_finalized(p_tenant_id, p_doc_id);   -- 0151
  PERFORM set_config('r4a.override_token', '', true);
END;
$function$;

-- ---------------------------------------------------------------------------- 2. OQ-52: audited cheque correction paths
CREATE OR REPLACE FUNCTION ledger.undo_check_endorsement(
  p_tenant_id uuid,
  p_check_id uuid,
  p_reason text,
  p_actor_user_id uuid
)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v       ledger.checks%ROWTYPE;
  v_paid  RECORD;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'CHEQUE_CORRECTION_REASON_REQUIRED: undo_check_endorsement requires a non-empty reason' USING ERRCODE = '22023';
  END IF;
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;
  SELECT * INTO v FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_check_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Check % not found', p_check_id USING ERRCODE = 'P0002';
  END IF;
  IF v.status <> 'IN_DRAWER' OR v.endorsement_count = 0 THEN
    RAISE EXCEPTION 'CHEQUE_UNDO_ENDORSE_REFUSED: register cheque % is % with endorsement_count %; only an endorsed cheque IN_DRAWER can undo endorsement',
      p_check_id, v.status, v.endorsement_count USING ERRCODE = '23514';
  END IF;
  SELECT o.id, o.status INTO v_paid
    FROM ledger.document_payments dp
    JOIN ledger.documents o ON o.tenant_id = dp.tenant_id AND o.id = dp.document_id
   WHERE dp.tenant_id = p_tenant_id AND dp.check_id = p_check_id
     AND o.doc_type = '410' AND o.status IN ('PENDING_SHAAM', 'FINALIZED')
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'CHEQUE_ALREADY_PAID_OUT: register cheque % already backs % supplier payment 410 %',
      p_check_id, v_paid.status, v_paid.id USING ERRCODE = '23514';
  END IF;

  UPDATE ledger.checks
     SET endorsement_count = 0,
         endorser_name = NULL,
         endorser_id = NULL,
         endorsee_name = NULL,
         endorsee_id = NULL
   WHERE tenant_id = p_tenant_id AND id = p_check_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'CHECK_ENDORSEMENT_UNDONE', 'checks', p_check_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object(
      'reason', btrim(p_reason),
      'previous_endorser_id', v.endorser_id,
      'previous_endorsee_id', v.endorsee_id
    )
  );
END;
$function$;
ALTER FUNCTION ledger.undo_check_endorsement(uuid, uuid, text, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.undo_check_endorsement(uuid, uuid, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.undo_check_endorsement(uuid, uuid, text, uuid) TO il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.replace_check(
  p_tenant_id uuid,
  p_old_check_id uuid,
  p_new_check_id uuid,
  p_reason text,
  p_actor_user_id uuid
)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_old ledger.checks%ROWTYPE;
  v_new ledger.checks%ROWTYPE;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'CHEQUE_CORRECTION_REASON_REQUIRED: replace_check requires a non-empty reason' USING ERRCODE = '22023';
  END IF;
  IF p_old_check_id = p_new_check_id THEN
    RAISE EXCEPTION 'CHEQUE_REPLACE_SAME_ID: old and new check ids must differ' USING ERRCODE = '22023';
  END IF;
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;
  -- Lock in deterministic UUID order to prevent deadlocks
  PERFORM 1 FROM ledger.checks WHERE tenant_id = p_tenant_id AND id IN (p_old_check_id, p_new_check_id) ORDER BY id FOR UPDATE;
  SELECT * INTO v_old FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_old_check_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Check % not found', p_old_check_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_new FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_new_check_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Replacement check % not found', p_new_check_id USING ERRCODE = 'P0002';
  END IF;
  IF v_old.status NOT IN ('IN_DRAWER', 'BOUNCED') THEN
    RAISE EXCEPTION 'CHEQUE_REPLACE_REFUSED: check % has status %; only IN_DRAWER or BOUNCED checks can be replaced',
      p_old_check_id, v_old.status USING ERRCODE = '23514';
  END IF;
  IF v_new.status <> 'IN_DRAWER' OR v_new.direction <> v_old.direction THEN
    RAISE EXCEPTION 'CHEQUE_REPLACE_INVALID_TARGET: replacement check % must be IN_DRAWER with direction %',
      p_new_check_id, v_old.direction USING ERRCODE = '23514';
  END IF;

  UPDATE ledger.checks
     SET status = 'REPLACED',
         replaced_by_check_id = p_new_check_id
   WHERE tenant_id = p_tenant_id AND id = p_old_check_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'CHECK_REPLACED', 'checks', p_old_check_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object(
      'reason', btrim(p_reason),
      'previous_status', v_old.status,
      'replaced_by_check_id', p_new_check_id
    )
  );
END;
$function$;
ALTER FUNCTION ledger.replace_check(uuid, uuid, uuid, text, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.replace_check(uuid, uuid, uuid, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.replace_check(uuid, uuid, uuid, text, uuid) TO il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.update_check_party(
  p_tenant_id uuid,
  p_check_id uuid,
  p_customer_id uuid,
  p_supplier_id uuid,
  p_issuer_name text,
  p_reason text,
  p_actor_user_id uuid
)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v    ledger.checks%ROWTYPE;
  v_ln RECORD;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'CHEQUE_CORRECTION_REASON_REQUIRED: update_check_party requires a non-empty reason' USING ERRCODE = '22023';
  END IF;
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;
  SELECT * INTO v FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_check_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Check % not found', p_check_id USING ERRCODE = 'P0002';
  END IF;
  IF v.status <> 'IN_DRAWER' THEN
    RAISE EXCEPTION 'CHEQUE_PARTY_UPDATE_REFUSED: check % has status %; party edits require IN_DRAWER',
      p_check_id, v.status USING ERRCODE = '23514';
  END IF;
  SELECT dp.payment_line_no, o.id, o.status INTO v_ln
    FROM ledger.document_payments dp
    JOIN ledger.documents o ON o.tenant_id = dp.tenant_id AND o.id = dp.document_id
   WHERE dp.tenant_id = p_tenant_id AND dp.check_id = p_check_id AND o.status IN ('PENDING_SHAAM', 'FINALIZED')
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_FROZEN: register cheque % backs % document %; party cannot change after document issue',
      p_check_id, v_ln.status, v_ln.id USING ERRCODE = '23514';
  END IF;

  UPDATE ledger.checks
     SET customer_id = COALESCE(p_customer_id, customer_id),
         supplier_id = COALESCE(p_supplier_id, supplier_id),
         issuer_name = COALESCE(NULLIF(btrim(p_issuer_name), ''), issuer_name)
   WHERE tenant_id = p_tenant_id AND id = p_check_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'CHECK_PARTY_UPDATED', 'checks', p_check_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object(
      'reason', btrim(p_reason),
      'previous_customer_id', v.customer_id,
      'previous_supplier_id', v.supplier_id,
      'previous_issuer_name', v.issuer_name,
      'new_customer_id', COALESCE(p_customer_id, v.customer_id),
      'new_supplier_id', COALESCE(p_supplier_id, v.supplier_id),
      'new_issuer_name', COALESCE(NULLIF(btrim(p_issuer_name), ''), v.issuer_name)
    )
  );
END;
$function$;
ALTER FUNCTION ledger.update_check_party(uuid, uuid, uuid, uuid, text, text, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.update_check_party(uuid, uuid, uuid, uuid, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.update_check_party(uuid, uuid, uuid, uuid, text, text, uuid) TO il_erp_tier3_post;
