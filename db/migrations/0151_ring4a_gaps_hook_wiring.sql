-- =============================================================================
-- 0151  Ring 4 · Pack A — gap closure, part 2 of 2: wire the 0150 engines into the Pack A hooks
-- -----------------------------------------------------------------------------
-- Every replacement below starts from pg_get_functiondef() of a database migrated with ALL migrations
-- up to 0150 (not from 0040 / 0042 text). Each body is the live body plus ONE added call, marked
-- "-- 0151". Signatures, owners and grants are unchanged (CREATE OR REPLACE keeps the ACL; the
-- ownership / grant block at the end restates them).
--   _r4a_before_document_finalize      + PERFORM _r4a_gaps_before_finalize()   (serial CHECK, RMA, blanket, below-cost)
--   _r4a_on_pending_shaam              + PERFORM _r4a_gaps_on_pending_shaam()  (serial RESERVE) before the plan early-return
--   _r4a_on_finalized                  + PERFORM _r4a_gaps_on_finalized()      (serial APPLY, RMA receipt) before the GUC reset
--   on_document_cancelled_before_issue + PERFORM _r4a_gaps_on_cancelled()      (serial RELEASE, blanket give-back, RMA detach)
--   finalize_document                  + OVERRIDE_BELOW_COST token routed to GUC r4a.below_cost_token (hidden from the core,
--                                        exactly like OVERRIDE_NEGATIVE_STOCK), reset after the core
-- =============================================================================

CREATE OR REPLACE FUNCTION ledger._r4a_before_document_finalize(p_tenant_id uuid, p_doc_id uuid, p_new_status text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE d RECORD; l RECORD;
BEGIN
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF d.doc_type IN ('840','900','910') AND EXISTS (
       SELECT 1 FROM ledger.document_lines dl JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
        WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id AND i.item_kind IN ('STOCK','VIRTUAL_KIT','PRE_ASSEMBLED_KIT')) THEN
    RAISE EXCEPTION 'INV_DOC_RPC_ONLY: % stock documents are produced by post_stock_count / complete_warehouse_assembly', d.doc_type
      USING ERRCODE = '42501';
  END IF;
  IF d.doc_type = '830' THEN
    FOR l IN SELECT dl.line_no, dl.warehouse_id, dl.to_warehouse_id FROM ledger.document_lines dl
               JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
              WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id AND i.item_kind IN ('STOCK','PRE_ASSEMBLED_KIT','VIRTUAL_KIT') LOOP
      IF l.to_warehouse_id IS NULL THEN
        RAISE EXCEPTION 'INV_TRANSFER_TO_WAREHOUSE_REQUIRED: 830 line % needs to_warehouse_id', l.line_no USING ERRCODE = '23514';
      END IF;
      IF (SELECT valuation_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id
            AND id = COALESCE(l.warehouse_id, (SELECT id FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND is_default AND is_active ORDER BY id LIMIT 1)))
         IS DISTINCT FROM (SELECT valuation_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = l.to_warehouse_id) THEN
        RAISE EXCEPTION 'INV_TRANSFER_POOL_MISMATCH: 830 line % crosses valuation pools', l.line_no USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END IF;
  PERFORM ledger._r4a_gaps_before_finalize(p_tenant_id, p_doc_id);   -- 0151
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._r4a_on_pending_shaam(p_tenant_id uuid, p_doc_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  d      RECORD;
  v_plan ledger._r4a_move_plan[];
  v_act  UUID;
  r      RECORD;
  b      RECORD;
BEGIN
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  PERFORM ledger._r4a_gaps_on_pending_shaam(p_tenant_id, p_doc_id);   -- 0151
  SELECT array_agg(x ORDER BY x.ord) INTO v_plan FROM ledger._r4a_plan_document(p_tenant_id, p_doc_id, true) x
   WHERE x.qty < 0 AND x.kind NOT IN ('TRANSFER_OUT_830');
  IF v_plan IS NULL THEN RETURN; END IF;
  v_act := COALESCE(ledger._r4a_doc_actor(p_tenant_id, p_doc_id), d.created_by);
  PERFORM ledger._r4a_lock_plan(p_tenant_id, v_act, d.posting_date, v_plan);
  FOR r IN SELECT x.line_id, x.item_id, x.warehouse_id, x.lot_id, sum(-x.qty)::bigint AS q
             FROM unnest(v_plan) x GROUP BY 1, 2, 3, 4 ORDER BY 2, 3, 4 NULLS FIRST, 1 LOOP
    SELECT on_hand_qty_scaled4 AS on_hand, reserved_qty_scaled4 AS reserved INTO b FROM ledger.inventory_stock_balances
     WHERE tenant_id = p_tenant_id AND item_id = r.item_id AND warehouse_id = r.warehouse_id AND lot_id IS NOT DISTINCT FROM r.lot_id;
    IF r.q > b.on_hand - b.reserved AND NOT (ledger._r4a_cfg(p_tenant_id)).allow_negative_stock THEN
      RAISE EXCEPTION 'INV_NEGATIVE_STOCK: item % needs %, available % (reserved %)', r.item_id, r.q, b.on_hand - b.reserved, b.reserved
        USING ERRCODE = '23514';
    END IF;
    UPDATE ledger.inventory_stock_balances SET reserved_qty_scaled4 = reserved_qty_scaled4 + r.q, updated_at = now()
     WHERE tenant_id = p_tenant_id AND item_id = r.item_id AND warehouse_id = r.warehouse_id AND lot_id IS NOT DISTINCT FROM r.lot_id;
    INSERT INTO ledger.inventory_reservations (tenant_id, document_id, document_line_id, item_id, warehouse_id, lot_id, reserved_qty_scaled4)
    VALUES (p_tenant_id, p_doc_id, r.line_id, r.item_id, r.warehouse_id, r.lot_id, r.q);
  END LOOP;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._r4a_on_finalized(p_tenant_id uuid, p_doc_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c       ledger.tenant_enabled_packs%ROWTYPE := ledger._r4a_cfg(p_tenant_id);
  d       RECORD;
  v_plan  ledger._r4a_move_plan[];
  v_act   UUID;
  v_tok   UUID := NULLIF(current_setting('r4a.override_token', true), '')::uuid;
  x       ledger._r4a_move_plan;
  mv      RECORD;
  g       RECORD;
  v_pool  TEXT;
  v_inv   UUID;
  v_ctr   UUID;
  v_modes TEXT[] := '{}';
  v_accts UUID[] := '{}';
  v_amts  BIGINT[] := '{}';
  v_mids  UUID[] := '{}';
  v_mmode TEXT[] := '{}';
  v_jes   JSONB;
  v_cogs  UUID;
  v_resv  BOOLEAN;
  v_short BOOLEAN := false;
  i       INT;
BEGIN
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF ledger._r4a_doc_direction(d.doc_type) = 0 AND d.doc_type <> '830' THEN RETURN; END IF;
  SELECT array_agg(p ORDER BY p.ord) INTO v_plan FROM ledger._r4a_plan_document(p_tenant_id, p_doc_id, false) p;
  IF v_plan IS NULL THEN RETURN; END IF;
  v_act := ledger._r4a_doc_actor(p_tenant_id, p_doc_id);
  IF v_act IS NULL THEN
    RAISE EXCEPTION 'PACK_ACTOR_INVALID: no active user can author the stock entries of document %', p_doc_id USING ERRCODE = '42501';
  END IF;

  PERFORM ledger._r4a_lock_plan(p_tenant_id, v_act, d.posting_date, v_plan);                       -- 1-19 NOWAIT, 30
  -- a document that held a PENDING_SHAAM reservation already has its allocation number: its stock was promised,
  -- so approval never fails on quantity; a deficit (another document went negative meanwhile) is queued instead
  v_resv := EXISTS (SELECT 1 FROM ledger.inventory_reservations
                     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND status = 'ACTIVE');
  PERFORM ledger._r4a_resolve_reservations(p_tenant_id, p_doc_id, 'CONSUMED');                      -- 30, 31

  -- freeze the moved quantity of every stock line (write-once, guard only)
  FOR g IN SELECT DISTINCT y.line_id, y.moved_qty FROM unnest(v_plan) y LOOP
    UPDATE ledger.document_lines SET inventory_moved_qty_scaled4 = g.moved_qty
     WHERE tenant_id = p_tenant_id AND id = g.line_id AND inventory_moved_qty_scaled4 IS NULL;
  END LOOP;

  FOREACH x IN ARRAY v_plan LOOP
    CONTINUE WHEN x.qty = 0;
    SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_act, d.posting_date, x.kind, x.item_id, x.warehouse_id, x.lot_id,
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
    v_jes := ledger._r4a_post_gl(p_tenant_id, v_act, d.posting_date, p_doc_id, 'DOC:' || p_doc_id::text,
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

CREATE OR REPLACE FUNCTION ledger.on_document_cancelled_before_issue(p_tenant_id uuid, p_document_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  -- release even if the pack was disabled meanwhile: a reservation must never outlive its document
  PERFORM ledger._r4a_resolve_reservations(p_tenant_id, p_document_id, 'RELEASED');
  -- 0151: same rule for held serials, consumed blanket call-offs and attached RMAs (no rows = no-op)
  PERFORM ledger._r4a_gaps_on_cancelled(p_tenant_id, p_document_id);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.finalize_document(p_tenant_id uuid, p_doc_id uuid, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid, p_approval_token_id uuid DEFAULT NULL::uuid, p_override_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(final_status text, doc_no character varying, journal_entry_no bigint, shaam_allocation_id uuid)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_core_override UUID := p_override_token_id;
BEGIN
  -- Pack A: canonical ranks 1..19 before the core touches series (25) / documents (26)
  IF ledger._r4a_doc_prelock(p_tenant_id, p_doc_id, p_actor_user_id) THEN
    -- hand the actor and an OVERRIDE_NEGATIVE_STOCK token to the stock hooks (transaction-local);
    -- that token kind means nothing to the core, so the core does not see it
    PERFORM set_config('r4a.actor', p_actor_user_id::text, true);
    IF p_override_token_id IS NOT NULL AND EXISTS (
         SELECT 1 FROM ledger.approval_tokens WHERE tenant_id = p_tenant_id AND id = p_override_token_id
            AND action_type = 'OVERRIDE_NEGATIVE_STOCK') THEN
      PERFORM 1 FROM ledger.users u JOIN ledger.approval_tokens t ON t.tenant_id = u.tenant_id AND t.approved_by = u.id
       WHERE t.tenant_id = p_tenant_id AND t.id = p_override_token_id FOR SHARE OF u;                     -- rank 2 (approver)
      PERFORM set_config('r4a.override_token', p_override_token_id::text, true);
      v_core_override := NULL;
    -- 0151: an OVERRIDE_BELOW_COST token goes to the below-cost guard (#56), also hidden from the core
    ELSIF p_override_token_id IS NOT NULL AND EXISTS (
         SELECT 1 FROM ledger.approval_tokens WHERE tenant_id = p_tenant_id AND id = p_override_token_id
            AND action_type = 'OVERRIDE_BELOW_COST') THEN
      PERFORM 1 FROM ledger.users u JOIN ledger.approval_tokens t ON t.tenant_id = u.tenant_id AND t.approved_by = u.id
       WHERE t.tenant_id = p_tenant_id AND t.id = p_override_token_id FOR SHARE OF u;                     -- rank 2 (approver)
      PERFORM set_config('r4a.below_cost_token', p_override_token_id::text, true);
      v_core_override := NULL;
    END IF;
  END IF;
  RETURN QUERY SELECT * FROM ledger._r2_finalize_document_core(
    p_tenant_id, p_doc_id, p_actor_user_id, p_api_key_id, p_approval_token_id, v_core_override);
  PERFORM set_config('r4a.override_token', '', true);
  PERFORM set_config('r4a.below_cost_token', '', true);   -- 0151
END;
$function$;

-- ownership + EXECUTE restated (unchanged from the live ACLs)
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY['ledger._r4a_before_document_finalize(uuid,uuid,text)', 'ledger._r4a_on_pending_shaam(uuid,uuid)',
                           'ledger._r4a_on_finalized(uuid,uuid)', 'ledger.on_document_cancelled_before_issue(uuid,uuid)',
                           'ledger.finalize_document(uuid,uuid,uuid,uuid,uuid,uuid)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
  END LOOP;
  GRANT EXECUTE ON FUNCTION ledger.finalize_document(uuid,uuid,uuid,uuid,uuid,uuid) TO il_erp_tier2_issue, il_erp_tier3_post;
END $$;
