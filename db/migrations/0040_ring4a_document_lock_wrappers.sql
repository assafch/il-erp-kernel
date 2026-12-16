-- =============================================================================
-- 0040  Ring 4 · Pack A (PACK_INVENTORY_COMMERCE) — document lock-order wrappers
-- -----------------------------------------------------------------------------
-- Problem: the four document hooks fire from a status trigger on ledger.documents (rank 26),
-- so the stock work inside them (pack row 17, INV advisory 18, items/warehouses/lots 19)
-- would be taken AFTER rank 26 — an inversion against every Pack A RPC (r4_prelock first).
--
-- Resolution (two parts, both fail-closed):
--   1. finalize_document() and record_shaam_outcome() are renamed to *_core and replaced by
--      same-signature wrappers. In a tenant with Pack A enabled the wrapper first takes, in
--      canonical order, ranks 1-5 (_r3_prelock: tenants NO KEY UPDATE ...), 11 billing customer
--      FOR UPDATE, 16 supplier FOR SHARE, 17 pack row FOR SHARE, 18 INV advisory locks for every
--      (item, pool) the document can move (kit components exploded), 19 master rows — then calls
--      the unchanged core. Inside the core every one of these is a re-acquire (no wait).
--      Tenants without Pack A pass straight through (no new lock, no new error).
--   2. Inside the hooks, ranks < 26 are only ever RE-taken with NOWAIT / pg_try_advisory_xact_lock
--      (_r4a_hook_relock). A path that was not prelocked (a nested call, a future caller) therefore
--      never blocks on a lower rank while holding documents: it either finds the locks free or
--      fails with 40001 R4A_LOCK_RETRY (retryable). Nothing waits out of order => no deadlock.
--
-- Because rank 1 (tenants FOR NO KEY UPDATE) is held by every inventory mutation (Pack A RPCs via
-- r4_prelock, hooks via the wrapper/relock, Pack B via r4_prelock), all stock work of a tenant is
-- serialised at rank 1.
-- =============================================================================

-- ---------------------------------------------------------------------------
-- A. Lock plan: every (item, pool, warehouse, lot) a document's stock lines can touch.
--    Kit components (VIRTUAL_KIT, BOM effective at doc_date, is_info_only skipped) are exploded
--    recursively. Pool comes from the line warehouse, else the tenant default warehouse.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_doc_stock_keys(p_tenant_id UUID, p_doc_id UUID)
RETURNS TABLE (item_id UUID, valuation_pool TEXT, warehouse_id UUID, lot_id UUID)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  WITH RECURSIVE d AS (
    SELECT doc.id, doc.doc_date FROM ledger.documents doc WHERE doc.tenant_id = p_tenant_id AND doc.id = p_doc_id
  ), defwh AS (
    SELECT w.id FROM ledger.warehouses w
     WHERE w.tenant_id = p_tenant_id AND w.is_default AND w.is_active ORDER BY w.id LIMIT 1
  ), base AS (
    SELECT dl.item_id, COALESCE(dl.warehouse_id, (SELECT id FROM defwh)) AS wh, dl.to_warehouse_id AS to_wh, dl.lot_id, 0 AS depth
      FROM ledger.document_lines dl JOIN d ON d.id = dl.document_id
      JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
     WHERE dl.tenant_id = p_tenant_id AND i.item_kind IN ('STOCK','VIRTUAL_KIT','PRE_ASSEMBLED_KIT')
    UNION ALL
    SELECT c.component_item_id, b.wh, b.to_wh, NULL::uuid, b.depth + 1
      FROM base b
      JOIN ledger.items pi ON pi.tenant_id = p_tenant_id AND pi.id = b.item_id AND pi.item_kind = 'VIRTUAL_KIT'
      JOIN ledger.item_components c ON c.tenant_id = p_tenant_id AND c.parent_item_id = b.item_id AND NOT c.is_info_only
      CROSS JOIN d
     WHERE (SELECT doc_date FROM d) BETWEEN c.effective_from AND COALESCE(c.effective_to, 'infinity'::date)
       AND b.depth < 8
  )
  SELECT DISTINCT b.item_id, w.valuation_pool, w.id, b.lot_id
    FROM base b JOIN ledger.warehouses w ON w.tenant_id = p_tenant_id AND w.id IN (b.wh, b.to_wh)
$$;

-- every GL account a Pack A posting may touch (control roles of the pack) — rank 5 superset
CREATE FUNCTION ledger._r4a_pack_accounts(p_tenant_id UUID)
RETURNS UUID[] LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(array_agg(a.id ORDER BY a.id), '{}')
    FROM ledger.gl_accounts a
   WHERE a.tenant_id = p_tenant_id
     AND EXISTS (SELECT 1 FROM ledger._r4_pack_control_roles r
                  WHERE r.pack_code = 'PACK_INVENTORY_COMMERCE' AND a.system_role LIKE r.system_role_like)
$$;

-- ---------------------------------------------------------------------------
-- B. Canonical prelock used by the wrappers (blocking, strictly ascending ranks).
--    Returns false (and takes nothing) when the wrapper must pass straight through.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_doc_prelock(p_tenant_id UUID, p_doc_id UUID, p_actor UUID)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_doc   RECORD;
  v_bill  UUID;
  v_items UUID[];
  v_pools TEXT[];
  v_whs   UUID[];
  v_lots  UUID[];
BEGIN
  -- pass-through cases: the core raises its own (unchanged) errors
  IF ledger.current_tenant_id() IS DISTINCT FROM p_tenant_id THEN RETURN false; END IF;
  IF NOT ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN RETURN false; END IF;
  SELECT id, customer_id, supplier_id, posting_date, doc_date, value_date, vat_period_id INTO v_doc
    FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF NOT FOUND THEN RETURN false; END IF;

  -- ranks 1-4 (tenants NO KEY UPDATE, actor, fiscal years/periods of every date the core may post on)
  PERFORM ledger._r3_prelock(p_tenant_id, p_actor,
    ARRAY[v_doc.posting_date, v_doc.doc_date, v_doc.value_date]::date[], ARRAY[]::uuid[]);
  PERFORM 1 FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_doc.vat_period_id FOR SHARE;   -- rank 4
  -- rank 5: every Pack A control account
  PERFORM 1 FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = ANY (ledger._r4a_pack_accounts(p_tenant_id))
   ORDER BY id FOR SHARE;
  -- rank 11: the credit-group (billing) customer, as the core takes it
  IF v_doc.customer_id IS NOT NULL THEN
    SELECT COALESCE(billing_customer_id, id) INTO v_bill FROM ledger.customers
     WHERE tenant_id = p_tenant_id AND id = v_doc.customer_id;
    PERFORM 1 FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_bill FOR UPDATE;
  END IF;
  -- rank 16
  IF v_doc.supplier_id IS NOT NULL THEN
    PERFORM 1 FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = v_doc.supplier_id FOR SHARE;
  END IF;
  -- rank 17
  PERFORM 1 FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = 'PACK_INVENTORY_COMMERCE' AND disabled_at IS NULL FOR SHARE;
  -- ranks 18-19
  SELECT array_agg(k.item_id ORDER BY k.item_id, k.valuation_pool), array_agg(k.valuation_pool ORDER BY k.item_id, k.valuation_pool)
    INTO v_items, v_pools FROM (SELECT DISTINCT s.item_id, s.valuation_pool FROM ledger._r4a_doc_stock_keys(p_tenant_id, p_doc_id) s) k;
  IF v_items IS NOT NULL THEN
    SELECT array_agg(DISTINCT s.warehouse_id), array_agg(DISTINCT s.lot_id) FILTER (WHERE s.lot_id IS NOT NULL)
      INTO v_whs, v_lots FROM ledger._r4a_doc_stock_keys(p_tenant_id, p_doc_id) s;
    PERFORM ledger.r4_lock_inventory_pools(p_tenant_id, v_items, v_pools);
    PERFORM ledger.r4_lock_inventory_master(p_tenant_id, v_items, v_whs, NULL, v_lots, NULL);
  END IF;
  RETURN true;
END;
$$;

-- ---------------------------------------------------------------------------
-- C. Hook-side re-acquire: never waits on a rank below documents (26).
--    p_keys = rows of (item_id, valuation_pool, warehouse_id, lot_id).
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4a_hook_relock(p_tenant_id UUID, p_actor UUID, p_dates DATE[],
  p_items UUID[], p_pools TEXT[], p_warehouses UUID[], p_lots UUID[])
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  BEGIN
    PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR NO KEY UPDATE NOWAIT;                  -- 1
    PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor FOR SHARE NOWAIT;    -- 2
    PERFORM 1 FROM ledger.fiscal_years y                                                             -- 3
     WHERE y.tenant_id = p_tenant_id
       AND y.id IN (SELECT p.fiscal_year_id FROM ledger.fiscal_periods p
                     WHERE p.tenant_id = p_tenant_id AND p.period_kind = 'REGULAR'
                       AND EXISTS (SELECT 1 FROM unnest(p_dates) d WHERE d BETWEEN p.start_date AND p.end_date))
     ORDER BY y.id FOR SHARE NOWAIT;
    PERFORM 1 FROM ledger.fiscal_periods p                                                           -- 4
     WHERE p.tenant_id = p_tenant_id AND p.period_kind = 'REGULAR'
       AND EXISTS (SELECT 1 FROM unnest(p_dates) d WHERE d BETWEEN p.start_date AND p.end_date)
     ORDER BY p.id FOR SHARE NOWAIT;
    PERFORM 1 FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id                                  -- 5
       AND id = ANY (ledger._r4a_pack_accounts(p_tenant_id)) ORDER BY id FOR SHARE NOWAIT;
    PERFORM 1 FROM ledger.tenant_enabled_packs                                                       -- 17
     WHERE tenant_id = p_tenant_id AND pack_code = 'PACK_INVENTORY_COMMERCE' AND disabled_at IS NULL FOR SHARE NOWAIT;
    FOR r IN SELECT DISTINCT i, p FROM unnest(COALESCE(p_items, '{}'), COALESCE(p_pools, '{}')) x(i, p)
              WHERE i IS NOT NULL ORDER BY i, p LOOP                                                 -- 18
      IF NOT pg_try_advisory_xact_lock(hashtextextended('INV:' || p_tenant_id::text || ':' || r.i::text || ':' || COALESCE(r.p, ''), 0)) THEN
        RAISE EXCEPTION 'R4A_LOCK_RETRY: inventory pool % / % is busy and was not prelocked', r.i, r.p USING ERRCODE = '40001';
      END IF;
    END LOOP;
    PERFORM 1 FROM ledger.items WHERE tenant_id = p_tenant_id AND id = ANY (COALESCE(p_items, '{}')) ORDER BY id FOR SHARE NOWAIT;   -- 19
    PERFORM 1 FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = ANY (COALESCE(p_warehouses, '{}')) ORDER BY id FOR SHARE NOWAIT;
    PERFORM 1 FROM ledger.inventory_lots WHERE tenant_id = p_tenant_id AND id = ANY (COALESCE(p_lots, '{}')) ORDER BY id FOR SHARE NOWAIT;
  EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'R4A_LOCK_RETRY: a lower-rank lock is busy and was not prelocked (retry the call)' USING ERRCODE = '40001';
  END;
END;
$$;

-- ---------------------------------------------------------------------------
-- D. Wrappers
-- ---------------------------------------------------------------------------
ALTER FUNCTION ledger.finalize_document(UUID, UUID, UUID, UUID, UUID, UUID) RENAME TO _r2_finalize_document_core;
ALTER FUNCTION ledger.record_shaam_outcome(UUID, UUID, TEXT, TEXT, UUID, VARCHAR(30), VARCHAR(10), TEXT, JSONB, UUID)
  RENAME TO _r2_record_shaam_outcome_core;
REVOKE ALL ON FUNCTION ledger._r2_finalize_document_core(UUID, UUID, UUID, UUID, UUID, UUID) FROM PUBLIC, il_erp_tier2_issue, il_erp_tier3_post;
REVOKE ALL ON FUNCTION ledger._r2_record_shaam_outcome_core(UUID, UUID, TEXT, TEXT, UUID, VARCHAR(30), VARCHAR(10), TEXT, JSONB, UUID)
  FROM PUBLIC, il_erp_shaam_worker, il_erp_tier3_post;

CREATE FUNCTION ledger.finalize_document(
  p_tenant_id UUID, p_doc_id UUID, p_actor_user_id UUID,
  p_api_key_id UUID DEFAULT NULL, p_approval_token_id UUID DEFAULT NULL, p_override_token_id UUID DEFAULT NULL)
RETURNS TABLE (final_status TEXT, doc_no VARCHAR(20), journal_entry_no BIGINT, shaam_allocation_id UUID)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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
    END IF;
  END IF;
  RETURN QUERY SELECT * FROM ledger._r2_finalize_document_core(
    p_tenant_id, p_doc_id, p_actor_user_id, p_api_key_id, p_approval_token_id, v_core_override);
  PERFORM set_config('r4a.override_token', '', true);
END;
$$;

CREATE FUNCTION ledger.record_shaam_outcome(
  p_tenant_id UUID, p_doc_id UUID, p_outcome_status TEXT, p_transport_outcome TEXT, p_actor_user_id UUID,
  p_alloc_no VARCHAR(30) DEFAULT NULL, p_error_code VARCHAR(10) DEFAULT NULL, p_error_msg TEXT DEFAULT NULL,
  p_response_payload JSONB DEFAULT NULL, p_approval_token_id UUID DEFAULT NULL)
RETURNS TABLE (new_doc_status TEXT, journal_entry_no BIGINT, allocation_no_9 CHAR(9))
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger._r4a_doc_prelock(p_tenant_id, p_doc_id, p_actor_user_id) THEN
    PERFORM set_config('r4a.actor', p_actor_user_id::text, true);
  END IF;
  RETURN QUERY SELECT * FROM ledger._r2_record_shaam_outcome_core(
    p_tenant_id, p_doc_id, p_outcome_status, p_transport_outcome, p_actor_user_id,
    p_alloc_no, p_error_code, p_error_msg, p_response_payload, p_approval_token_id);
END;
$$;

-- ---------------------------------------------------------------------------
-- E. Ownership + EXECUTE (nothing for PUBLIC; wrappers inherit the cores' callers)
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._r4a_doc_stock_keys(uuid,uuid)', 'ledger._r4a_pack_accounts(uuid)',
    'ledger._r4a_doc_prelock(uuid,uuid,uuid)',
    'ledger._r4a_hook_relock(uuid,uuid,date[],uuid[],text[],uuid[],uuid[])',
    'ledger.finalize_document(uuid,uuid,uuid,uuid,uuid,uuid)',
    'ledger.record_shaam_outcome(uuid,uuid,text,text,uuid,character varying,character varying,text,jsonb,uuid)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.finalize_document(UUID, UUID, UUID, UUID, UUID, UUID) TO il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.record_shaam_outcome(UUID, UUID, TEXT, TEXT, UUID, VARCHAR(30), VARCHAR(10), TEXT, JSONB, UUID)
  TO il_erp_shaam_worker, il_erp_tier3_post;
