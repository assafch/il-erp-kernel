-- ============================================================================
-- 0910 — BH-130: in PERIODIC stock mode the stock count posting reads no GL role, and the seal asks a PERIODIC tenant
--        only for the roles a PERIODIC posting reads.
--
-- Defect (a regression of round 6). ledger.post_stock_count built the account list of its entry for every GL mode: it
-- read the inventory account of the pool and INVENTORY_SHRINKAGE_ADJ for a valued variance, and COGS_DEFAULT for a
-- count-in that settles a shortfall. It writes the entry only in PERPETUAL mode. So a PERIODIC count with a valued
-- variance was refused INV_GL_ROLE_UNMAPPED for an account it never posts to. 0871 (BH-102) made the seal list follow
-- the read: PACK_INVENTORY_COMMERCE PERIODIC asked for INVENTORY_SHRINKAGE_ADJ and COGS_DEFAULT (and INVENTORY_BONDED
-- with an active BONDED warehouse, for the count of a bonded warehouse). The owner-approved posting-rules file of the
-- PERIODIC cut-over holds neither cost role, so the approved rehearsal stopped at step 10
-- (MIGRATION_SEAL_ROLE_MISSING ... INVENTORY_SHRINKAGE_ADJ).
--
-- Fix.
-- 1. ledger.post_stock_count: the two blocks that read the accounts run only when inventory_gl_mode = 'PERPETUAL'
--    (the same test that already guards the entry). Nothing else changes: locks and their order, the L6 guard, the
--    approval payload check, the movements, the token, the status update. PERPETUAL reads and posts as before.
-- 2. ledger._seal_required_roles: the PERIODIC rows are now INVENTORY_NON_BONDED, GRNI_CLEARING and
--    INVENTORY_CHANGE_PERIODIC: the three roles ledger.post_periodic_closing_inventory reads (the only PERIODIC
--    posting of the pack; ledger.periodic_close_approval_preview reads INVENTORY_NON_BONDED too). Removed:
--    INVENTORY_SHRINKAGE_ADJ, COGS_DEFAULT and the bonded-only INVENTORY_BONDED row. Evidence for each (function
--    bodies of a DB migrated through 0894): the other readers of these roles test PERPETUAL before the read
--    (_r4a_on_finalized, complete_warehouse_assembly, r4_apply_stock_cost_adjustment, post_inventory_nrv_writedown) or
--    are called only from a PERPETUAL branch (_r4a_grni_clear_700); the periodic close reads the NON_BONDED account
--    only; ledger._r4a_before_seal_migration compares the opening stock with the imported opening balance of the role
--    account and needs no account when there is none. The readers of the import pack (release_from_bonded_warehouse,
--    _r4b_emit_landed_cost_adjustments) keep their own rows (PACK_IMPORT_LANDED_COST), in every GL mode.
--    The PERPETUAL rows and the rows of the other packs are unchanged.
-- Known gap, not changed (class of owner question OQ-46): a PERIODIC tenant that changes to PERPETUAL after the seal
-- (ledger.change_inventory_gl_mode_fy_start) then needs the PERPETUAL roles, and no path adds a role after the seal.
--
-- Both functions: started from pg_get_functiondef on a DB migrated through 0894; signature, owner, SECURITY DEFINER,
-- volatility, search_path and grants kept.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.post_stock_count(p_tenant_id uuid, p_stock_count_id uuid, p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  c       ledger.tenant_enabled_packs%ROWTYPE;
  sc      ledger.stock_counts%ROWTYPE;
  v_pool  TEXT;
  v_items UUID[];
  v_lots  UUID[];
  v_keys  JSONB;
  r       RECORD;
  mv      RECORD;
  v_modes TEXT[] := '{}';
  v_accs  UUID[] := '{}';
  v_amts  BIGINT[] := '{}';
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'POST_STOCK_COUNT',
    p_permission_code => 'inventory.post_stock',
    p_warehouse_ids => (SELECT array_agg(l6g_x.warehouse_id) FROM ledger.stock_counts l6g_x WHERE l6g_x.tenant_id = ledger.current_tenant_id() AND l6g_x.id = p_stock_count_id AND l6g_x.warehouse_id IS NOT NULL));   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r3_actor(p_tenant_id);
  c := ledger._r4a_cfg(p_tenant_id);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_COUNT_UNKNOWN: %', p_stock_count_id USING ERRCODE = '23503';
  END IF;
  SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = sc.warehouse_id;
  SELECT array_agg(DISTINCT r2.item_id ORDER BY r2.item_id), array_agg(DISTINCT r2.lot_id) FILTER (WHERE r2.lot_id IS NOT NULL)
    INTO v_items, v_lots
    FROM ledger.stock_count_reconciliations r2
   WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0;
  v_items := COALESCE(v_items, '{}');
  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[sc.count_date], v_items,
                               array_fill(v_pool, ARRAY[cardinality(v_items)]), ARRAY[sc.warehouse_id], v_lots);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id FOR NO KEY UPDATE;   -- 23
  IF sc.status <> 'LOCKED_FOR_REVIEW' THEN
    RAISE EXCEPTION 'INV_COUNT_STATE: count % is %, post needs LOCKED_FOR_REVIEW', sc.count_no, sc.status USING ERRCODE = '55000';
  END IF;
  IF sc.verified_by IS NULL THEN
    RAISE EXCEPTION 'INV_COUNT_VERIFIER_REQUIRED: a count is posted only after verification' USING ERRCODE = '23514';
  END IF;
  IF sc.verified_by = sc.counted_by AND NOT COALESCE((SELECT t.solo_owner_mode FROM ledger.tenants t WHERE t.id = p_tenant_id), false) THEN
    RAISE EXCEPTION 'INV_COUNT_SAME_VERIFIER: the verifier must differ from the counter' USING ERRCODE = '42501';
  END IF;
  -- 0880 (BH-104): a console token carries the count (header, verifier, reconciliation rows) the human approved
  PERFORM ledger._posting_token_payload_assert(p_tenant_id, p_approval_token_id, 'POST_STOCK_COUNT', sc.id,
    ledger._posting_approval_payload(p_tenant_id, 'POST_STOCK_COUNT', sc.id, NULL));
  SELECT COALESCE(jsonb_agg(jsonb_build_object('item_id', r2.item_id, 'warehouse_id', sc.warehouse_id, 'lot_id', r2.lot_id)), '[]')
    INTO v_keys FROM ledger.stock_count_reconciliations r2
   WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0;
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, v_keys);                                        -- 30

  FOR r IN SELECT r2.* FROM ledger.stock_count_reconciliations r2
            WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0
            ORDER BY r2.item_id, r2.lot_id NULLS FIRST LOOP
    SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_actor, sc.count_date, 'STOCK_COUNT_ADJ_840', r.item_id, sc.warehouse_id,
      r.lot_id, r.variance_qty_scaled4, CASE WHEN r.variance_qty_scaled4 > 0 THEN COALESCE(r.variance_value_agorot, 0) END, NULL, NULL,
      p_count => sc.id, p_reason => COALESCE(r.explanation, 'stock count ' || sc.count_no));
    -- 0910 (BH-130): the accounts are read only in the mode that posts the entry; PERIODIC posts none
    IF c.inventory_gl_mode = 'PERPETUAL' AND mv.value_delta <> 0 THEN
      v_modes := v_modes || 'INVENTORY_ADJUSTMENT'::text || 'INVENTORY_ADJUSTMENT'::text;
      v_accs := v_accs || ledger._r4a_inventory_account(p_tenant_id, v_pool) || ledger._r4a_role(p_tenant_id, 'INVENTORY_SHRINKAGE_ADJ');
      v_amts := v_amts || mv.value_delta || (-mv.value_delta);
    END IF;
    IF c.inventory_gl_mode = 'PERPETUAL' AND COALESCE(mv.cogs_trueup, 0) <> 0 THEN          -- a count-in that settles a shortfall trues up its provisional COGS
      v_modes := v_modes || 'INVENTORY_ADJUSTMENT'::text || 'INVENTORY_ADJUSTMENT'::text;
      v_accs := v_accs || ledger._r4a_role(p_tenant_id, 'COGS_DEFAULT') || ledger._r4a_inventory_account(p_tenant_id, v_pool);
      v_amts := v_amts || mv.cogs_trueup || (-mv.cogs_trueup);
    END IF;
  END LOOP;

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_STOCK_COUNT', sc.id, v_actor);   -- 50
  IF c.inventory_gl_mode = 'PERPETUAL' AND cardinality(v_modes) > 0 THEN
    v_je := (ledger._r4a_post_gl(p_tenant_id, v_actor, sc.count_date, NULL, 'CNT:' || sc.id::text, 'Stock count ' || sc.count_no,
                                 v_modes, v_accs, v_amts, 'stock_counts') ->> 'INVENTORY_ADJUSTMENT')::uuid;
    UPDATE ledger.inventory_movements SET cogs_je_id = v_je
     WHERE tenant_id = p_tenant_id AND stock_count_id = sc.id AND v_je IS NOT NULL;
  END IF;
  UPDATE ledger.stock_counts SET status = 'POSTED', adjustment_je_id = v_je, approval_token_id = p_approval_token_id, signed_at = now()
   WHERE tenant_id = p_tenant_id AND id = sc.id;
  RETURN v_je;
END;
$function$;
ALTER FUNCTION ledger.post_stock_count(p_tenant_id uuid, p_stock_count_id uuid, p_approval_token_id uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.post_stock_count(p_tenant_id uuid, p_stock_count_id uuid, p_approval_token_id uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.post_stock_count(p_tenant_id uuid, p_stock_count_id uuid, p_approval_token_id uuid) TO il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger._seal_required_roles(p_tenant_id uuid)
 RETURNS TABLE(system_role text, needed_by text)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
  WITH packs AS (
    SELECT p.pack_code, p.inventory_gl_mode
      FROM ledger.tenant_enabled_packs p
     WHERE p.tenant_id = p_tenant_id AND p.disabled_at IS NULL
  ), bonded AS (
    SELECT EXISTS (SELECT 1 FROM ledger.warehouses w
                    WHERE w.tenant_id = p_tenant_id AND w.valuation_pool = 'BONDED' AND w.is_active) AS has
  ), req (ord, pack_code, mode, role, bonded_only) AS (VALUES
    (1,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_NON_BONDED',       false),
    (2,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'COGS_DEFAULT',               false),
    (3,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'GRNI_CLEARING',              false),
    (4,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_SHRINKAGE_ADJ',    false),
    (5,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_NRV_WRITEDOWN',    false),
    (6,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'FX_DIFF',                    false),
    (7,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_BONDED',           true),
    (11, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'INVENTORY_NON_BONDED',       false),
    (12, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'GRNI_CLEARING',              false),
    (13, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'INVENTORY_CHANGE_PERIODIC',  false),
    (21, 'PACK_IMPORT_LANDED_COST', NULL,        'CUSTOMS_AUTHORITY_PAYABLE',  false),
    (22, 'PACK_IMPORT_LANDED_COST', NULL,        'LANDED_COST_ACCRUAL',        false),
    (23, 'PACK_IMPORT_LANDED_COST', NULL,        'VAT_INPUT_IMPORT_OTHER',     false),
    (24, 'PACK_IMPORT_LANDED_COST', NULL,        'VAT_INPUT_IMPORT_EQUIPMENT', false),
    (25, 'PACK_IMPORT_LANDED_COST', NULL,        'PURCHASE_PRICE_VARIANCE',    false),
    (26, 'PACK_IMPORT_LANDED_COST', NULL,        'INVENTORY_NON_BONDED',       false),
    (27, 'PACK_IMPORT_LANDED_COST', NULL,        'COGS_DEFAULT',               false),
    (28, 'PACK_IMPORT_LANDED_COST', NULL,        'INVENTORY_SHRINKAGE_ADJ',    false),
    (29, 'PACK_IMPORT_LANDED_COST', NULL,        'INVENTORY_BONDED',           true),
    (31, 'PACK_FIXED_ASSETS',       NULL,        'ASSET_DISPOSAL_CLEARING',    false),
    (41, 'PACK_FINANCE_OPS',        NULL,        'PAYROLL_WAGES_PAYABLE',      false),
    (42, 'PACK_FINANCE_OPS',        NULL,        'SOCIAL_SECURITY_PAYABLE',    false),
    (43, 'PACK_FINANCE_OPS',        NULL,        'PAYROLL_TAX_102_PAYABLE',    false),
    (44, 'PACK_FINANCE_OPS',        NULL,        'PAYROLL_PENSION_PAYABLE',    false),
    (45, 'PACK_FINANCE_OPS',        NULL,        'PAYROLL_SEVERANCE_PAYABLE',  false),
    (46, 'PACK_FINANCE_OPS',        NULL,        'PAYROLL_STUDY_FUND_PAYABLE', false),
    (47, 'PACK_FINANCE_OPS',        NULL,        'FX_DIFF',                    false)
  )
  SELECT q.role, q.pack_code || COALESCE(' ' || q.mode, '')
    FROM req q
    JOIN packs p ON p.pack_code = q.pack_code AND (q.mode IS NULL OR p.inventory_gl_mode = q.mode)
   CROSS JOIN bonded b
   WHERE NOT q.bonded_only OR b.has
   ORDER BY q.ord
$function$;
ALTER FUNCTION ledger._seal_required_roles(p_tenant_id uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._seal_required_roles(p_tenant_id uuid) FROM PUBLIC;
