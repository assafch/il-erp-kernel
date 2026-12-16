-- ============================================================================
-- 0035  Ring 4 — shared cross-pack contracts (spec 04 §1.2 / §1.3)
-- ----------------------------------------------------------------------------
--  * ledger._r4_lock_order         : the canonical rank table for Ring 4 objects (data, read by reviewers/tests)
--  * ledger._r4_pack_control_roles : which allow_manual_posting=false accounts a pack may post to
--  * ledger.pack_token_target()    : deterministic approval-token target for pack-level actions
--  * ledger.enable_pack() / disable_pack() / update_pack_settings()   (tier3 RPCs)
--  * ledger.r4_prelock()           : ranks 1-5 + 17 in one call — every pack RPC starts here
--  * ledger.r4_lock_inventory_pools(): rank 18 advisory :INV: locks
--  * ledger.r4_lock_inventory_master(): rank 19 items -> warehouses -> locations -> lots -> serials
--  * ledger.r4_lock_stock_balances(): rank 30 FOR UPDATE (creates missing rows in key order)
--  * ledger.r4_next_sequence()     : rank 53 gap-free INV_MOVEMENT counter (FOR UPDATE)
--  * ledger.post_entry_from_pack() : the ONLY journal path for Ring 4 (guard-only)
-- Pack agents (0040+) call these; they may CREATE OR REPLACE only the hook stubs of 0036.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------------------
-- Canonical lock order for Ring 4 objects (skeleton §4 ranks; spec §1.3)
-- ---------------------------------------------------------------------------
CREATE TABLE ledger._r4_lock_order (
  rank       SMALLINT NOT NULL CHECK (rank BETWEEN 1 AND 55),
  object     TEXT     NOT NULL,
  lock_mode  TEXT     NOT NULL,
  order_by   TEXT     NOT NULL,
  helper     TEXT,
  PRIMARY KEY (rank, object)
);
INSERT INTO ledger._r4_lock_order (rank, object, lock_mode, order_by, helper) VALUES
  (1,  'tenants',                         'FOR NO KEY UPDATE', 'id',                          'r4_prelock'),
  (2,  'users',                           'FOR SHARE',         'id',                          'r4_prelock'),
  (3,  'fiscal_years',                    'FOR SHARE',         'id',                          'r4_prelock'),
  (4,  'fiscal_periods',                  'FOR SHARE',         'id',                          'r4_prelock'),
  (5,  'gl_accounts',                     'FOR SHARE',         'id',                          'r4_prelock'),
  (11, 'customers',                       'FOR SHARE / FOR NO KEY UPDATE', 'id',              NULL),
  (16, 'suppliers',                       'FOR SHARE / FOR NO KEY UPDATE', 'id',              NULL),
  (17, 'tenant_enabled_packs',            'FOR SHARE (ops) / FOR UPDATE (enable/disable/settings)', 'pack_code', 'r4_prelock'),
  (18, 'pg_advisory_xact_lock(:INV: item, valuation_pool)', 'ADVISORY XACT', 'item_id, valuation_pool', 'r4_lock_inventory_pools'),
  (19, 'items',                           'FOR SHARE',         'id',                          'r4_lock_inventory_master'),
  (19, 'warehouses',                      'FOR SHARE',         'id (after items)',            'r4_lock_inventory_master'),
  (19, 'warehouse_locations',             'FOR SHARE',         'id (after warehouses)',       'r4_lock_inventory_master'),
  (19, 'inventory_lots',                  'FOR SHARE',         'id (after locations)',        'r4_lock_inventory_master'),
  (19, 'inventory_serials',               'FOR NO KEY UPDATE', 'id (after lots)',             'r4_lock_inventory_master'),
  (20, 'import_cases / product_compliance_files / product_compliance_shipments', 'FOR NO KEY UPDATE', 'id', NULL),
  (21, 'customs_declarations -> customs_declaration_lines', 'FOR NO KEY UPDATE', 'id',       NULL),
  (22, 'bonded_warehouse_releases -> bonded_warehouse_release_lines', 'FOR NO KEY UPDATE', 'id', NULL),
  (23, 'warehouse_assemblies / stock_counts / inventory_disposal_orders / hazwaste / recall_events / consumer_cancellation_requests / packaging / periodic_inventory_closings / blanket_orders / rma_orders', 'FOR NO KEY UPDATE', 'id', NULL),
  (25, 'document_series',                 'FOR UPDATE',        'id',                          NULL),
  (26, 'documents',                       'FOR NO KEY UPDATE', 'id',                          NULL),
  (27, 'document_lines',                  'FOR NO KEY UPDATE', 'document_id, line_no',        NULL),
  (30, 'inventory_stock_balances',        'FOR UPDATE',        'item_id, warehouse_id, lot_id NULLS FIRST', 'r4_lock_stock_balances'),
  (31, 'inventory_reservations',          'FOR UPDATE',        'id',                          NULL),
  (32, 'inventory_cost_layers -> inventory_shortfall_queue -> inventory_movements -> inventory_avg_cost_ledger -> import_case_cost_lines -> import_cost_allocations', 'FOR UPDATE', 'id', NULL),
  (33, 'fixed_assets -> fixed_asset_sources -> depreciation_runs', 'FOR NO KEY UPDATE', 'id', NULL),
  (34, 'loans -> loan_amortization_lines -> deferral_schedules -> budgets -> payroll_batches', 'FOR NO KEY UPDATE', 'id', NULL),
  (49, 'approval_previews',               'FOR UPDATE',        'id',                          NULL),
  (50, 'approval_tokens',                 'FOR UPDATE',        'id',                          '_r3_consume_token'),
  (51, 'journal_entries',                 'INSERT / FOR UPDATE','id',                         'post_entry_from_pack'),
  (52, 'journal_lines',                   'INSERT',            'line_no',                     'post_entry_from_pack'),
  (53, 'sequence_counters',               'FOR UPDATE',        'scope_key',                   'r4_next_sequence'),
  (54, 'audit_chain_heads',               'FOR UPDATE',        'tenant_id',                   'append_audit_event'),
  (55, 'core_domain_events',              'INSERT',            'id',                          NULL);
COMMENT ON TABLE ledger._r4_lock_order IS 'Ring 4 canonical lock ranks (skeleton §4). A pack RPC must acquire in ascending rank; r4_prelock covers ranks 1-5 and 17.';

-- ---------------------------------------------------------------------------
-- Control accounts a pack may post to (allow_manual_posting = false).
-- Pack migrations (0040+) INSERT more rows; they never widen another pack's list.
-- ---------------------------------------------------------------------------
CREATE TABLE ledger._r4_pack_control_roles (
  pack_code         TEXT NOT NULL CHECK (pack_code IN ('PACK_INVENTORY_COMMERCE','PACK_IMPORT_LANDED_COST','PACK_FIXED_ASSETS','PACK_FINANCE_OPS')),
  system_role_like  TEXT NOT NULL,
  PRIMARY KEY (pack_code, system_role_like)
);
INSERT INTO ledger._r4_pack_control_roles VALUES
  ('PACK_INVENTORY_COMMERCE','INVENTORY\_%'), ('PACK_INVENTORY_COMMERCE','GRNI_CLEARING'),
  ('PACK_INVENTORY_COMMERCE','PURCHASE_PRICE_VARIANCE'), ('PACK_INVENTORY_COMMERCE','COGS_DEFAULT'),
  ('PACK_IMPORT_LANDED_COST','INVENTORY\_%'), ('PACK_IMPORT_LANDED_COST','GRNI_CLEARING'),
  ('PACK_IMPORT_LANDED_COST','LANDED_COST_ACCRUAL'), ('PACK_IMPORT_LANDED_COST','CUSTOMS_AUTHORITY_PAYABLE'),
  ('PACK_FIXED_ASSETS','ASSET\_%'), ('PACK_FIXED_ASSETS','ASSETS\_%'),
  ('PACK_FINANCE_OPS','PAYROLL\_%'), ('PACK_FINANCE_OPS','SOCIAL_SECURITY_PAYABLE');

-- entry modes each pack may post (journal_entries.entry_mode)
CREATE TABLE ledger._r4_pack_entry_modes (
  pack_code  TEXT NOT NULL CHECK (pack_code IN ('PACK_INVENTORY_COMMERCE','PACK_IMPORT_LANDED_COST','PACK_FIXED_ASSETS','PACK_FINANCE_OPS')),
  entry_mode TEXT NOT NULL,
  PRIMARY KEY (pack_code, entry_mode)
);
INSERT INTO ledger._r4_pack_entry_modes VALUES
  ('PACK_INVENTORY_COMMERCE','INVENTORY_RECEIPT'), ('PACK_INVENTORY_COMMERCE','INVENTORY_COGS'),
  ('PACK_INVENTORY_COMMERCE','INVENTORY_ADJUSTMENT'), ('PACK_INVENTORY_COMMERCE','INVENTORY_NRV'),
  ('PACK_INVENTORY_COMMERCE','PERIODIC_INVENTORY_CLOSE'), ('PACK_INVENTORY_COMMERCE','WAREHOUSE_ASSEMBLY'),
  ('PACK_IMPORT_LANDED_COST','LANDED_COST_ALLOCATION'), ('PACK_IMPORT_LANDED_COST','IMPORT_VAT_DECLARATION'),
  ('PACK_IMPORT_LANDED_COST','BONDED_RELEASE'), ('PACK_IMPORT_LANDED_COST','ACCRUAL'),
  ('PACK_FIXED_ASSETS','DEPRECIATION'), ('PACK_FIXED_ASSETS','ASSET_DISPOSAL'),
  ('PACK_FINANCE_OPS','LOAN_REPAYMENT'), ('PACK_FINANCE_OPS','LOAN_RECLASS'),
  ('PACK_FINANCE_OPS','PAYROLL'), ('PACK_FINANCE_OPS','ACCRUAL');

RESET ROLE;

-- ---------------------------------------------------------------------------
-- pack_token_target(): the approval-token target_id for pack-level actions
-- (ENABLE_PACK / DISABLE_PACK / UPDATE_PACK_SETTINGS). Binds a token to ONE pack.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.pack_token_target(p_tenant_id UUID, p_pack_code TEXT)
RETURNS UUID LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog, public, ledger
AS $$ SELECT md5('IL_ERP_PACK:' || p_tenant_id::text || ':' || p_pack_code)::uuid $$;

-- ---------------------------------------------------------------------------
-- r4_prelock(): ranks 1-5 (via _r3_prelock) then rank 17 (the pack row, FOR SHARE).
-- Every pack RPC calls this FIRST with every posting date and every GL account it may touch,
-- so post_entry_from_pack's own prelock is a re-acquire (no inversion). Returns tenant_enabled_packs.id.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_prelock(p_tenant_id UUID, p_actor UUID, p_pack_code TEXT, p_dates DATE[], p_account_ids UUID[])
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_id UUID;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger._r3_prelock(p_tenant_id, p_actor, COALESCE(p_dates, ARRAY[]::date[]), COALESCE(p_account_ids, ARRAY[]::uuid[]));
  SELECT id INTO v_id FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = p_pack_code AND disabled_at IS NULL
   FOR SHARE;                                                                                     -- rank 17
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: % is not enabled for tenant %', p_pack_code, p_tenant_id USING ERRCODE = '42501';
  END IF;
  RETURN v_id;
END;
$$;

-- ---------------------------------------------------------------------------
-- r4_lock_inventory_pools(): rank 18 — transaction advisory locks per (item, valuation_pool),
-- sorted, so two movers of the same item/pool serialise before touching master rows.
-- p_item_ids and p_pools are parallel arrays.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_lock_inventory_pools(p_tenant_id UUID, p_item_ids UUID[], p_pools TEXT[])
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF COALESCE(array_length(p_item_ids, 1), 0) <> COALESCE(array_length(p_pools, 1), 0) THEN
    RAISE EXCEPTION 'R4_LOCK_ARGS: item and pool arrays differ in length' USING ERRCODE = '22023';
  END IF;
  FOR r IN SELECT DISTINCT i, p FROM unnest(p_item_ids, p_pools) AS x(i, p) WHERE i IS NOT NULL ORDER BY i, p LOOP
    PERFORM pg_advisory_xact_lock(hashtextextended('INV:' || p_tenant_id::text || ':' || r.i::text || ':' || COALESCE(r.p, ''), 0));
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------------------
-- r4_lock_inventory_master(): rank 19 — items -> warehouses -> locations -> lots (FOR SHARE)
-- -> serials (FOR NO KEY UPDATE), each sorted by id. NULL arrays are skipped.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_lock_inventory_master(p_tenant_id UUID, p_item_ids UUID[], p_warehouse_ids UUID[],
  p_location_ids UUID[] DEFAULT NULL, p_lot_ids UUID[] DEFAULT NULL, p_serial_ids UUID[] DEFAULT NULL)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM 1 FROM ledger.items WHERE tenant_id = p_tenant_id AND id = ANY (COALESCE(p_item_ids, '{}')) ORDER BY id FOR SHARE;
  PERFORM 1 FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = ANY (COALESCE(p_warehouse_ids, '{}')) ORDER BY id FOR SHARE;
  PERFORM 1 FROM ledger.warehouse_locations WHERE tenant_id = p_tenant_id AND id = ANY (COALESCE(p_location_ids, '{}')) ORDER BY id FOR SHARE;
  PERFORM 1 FROM ledger.inventory_lots WHERE tenant_id = p_tenant_id AND id = ANY (COALESCE(p_lot_ids, '{}')) ORDER BY id FOR SHARE;
  PERFORM 1 FROM ledger.inventory_serials WHERE tenant_id = p_tenant_id AND id = ANY (COALESCE(p_serial_ids, '{}')) ORDER BY id FOR NO KEY UPDATE;
END;
$$;

-- ---------------------------------------------------------------------------
-- r4_lock_stock_balances(): rank 30 — FOR UPDATE on every (item, warehouse, lot) key, sorted.
-- Missing balance rows are created first, in the same sorted order (valuation_pool from the warehouse).
-- p_keys = [{"item_id":..., "warehouse_id":..., "lot_id": null|...}, ...]
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_lock_stock_balances(p_tenant_id UUID, p_keys JSONB)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE r RECORD;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_keys IS NULL OR jsonb_typeof(p_keys) <> 'array' THEN
    RAISE EXCEPTION 'R4_LOCK_ARGS: p_keys must be a JSON array' USING ERRCODE = '22023';
  END IF;
  FOR r IN
    SELECT DISTINCT (k->>'item_id')::uuid AS item_id, (k->>'warehouse_id')::uuid AS wh_id, (k->>'lot_id')::uuid AS lot_id
      FROM jsonb_array_elements(p_keys) k
     ORDER BY 1, 2, 3 NULLS FIRST
  LOOP
    INSERT INTO ledger.inventory_stock_balances (tenant_id, item_id, warehouse_id, valuation_pool, lot_id)
    SELECT p_tenant_id, r.item_id, r.wh_id, w.valuation_pool, r.lot_id
      FROM ledger.warehouses w WHERE w.tenant_id = p_tenant_id AND w.id = r.wh_id
    ON CONFLICT DO NOTHING;
  END LOOP;
  PERFORM 1 FROM ledger.inventory_stock_balances b
    JOIN (SELECT DISTINCT (k->>'item_id')::uuid AS item_id, (k->>'warehouse_id')::uuid AS wh_id, (k->>'lot_id')::uuid AS lot_id
            FROM jsonb_array_elements(p_keys) k) x
      ON b.item_id = x.item_id AND b.warehouse_id = x.wh_id AND b.lot_id IS NOT DISTINCT FROM x.lot_id
   WHERE b.tenant_id = p_tenant_id
   ORDER BY b.item_id, b.warehouse_id, b.lot_id NULLS FIRST
   FOR UPDATE OF b;
END;
$$;

-- ---------------------------------------------------------------------------
-- r4_next_sequence(): rank 53 — gap-free counter, FOR UPDATE. Ring 4 owns INV_MOVEMENT only.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_next_sequence(p_tenant_id UUID, p_scope_key TEXT)
RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v BIGINT;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_scope_key IS DISTINCT FROM 'INV_MOVEMENT' THEN
    RAISE EXCEPTION 'R4_SEQUENCE_SCOPE: Ring 4 may only allocate INV_MOVEMENT, not %', p_scope_key USING ERRCODE = '42501';
  END IF;
  INSERT INTO ledger.sequence_counters (tenant_id, scope_key, last_value) VALUES (p_tenant_id, p_scope_key, 0)
  ON CONFLICT DO NOTHING;
  SELECT last_value INTO v FROM ledger.sequence_counters WHERE tenant_id = p_tenant_id AND scope_key = p_scope_key FOR UPDATE;
  UPDATE ledger.sequence_counters SET last_value = v + 1 WHERE tenant_id = p_tenant_id AND scope_key = p_scope_key;
  RETURN v + 1;
END;
$$;

-- ---------------------------------------------------------------------------
-- post_entry_from_pack(): the single journal path for every Ring 4 pack (R4-ADJ-02).
-- p_je_payload = {
--   "entry_mode": "INVENTORY_COGS",            -- must be in _r4_pack_entry_modes for the pack
--   "posting_date": "2026-03-31",              -- doc_date / value_date default to posting_date
--   "description": "...",                      -- <= 50 chars kept
--   "actor_user_id": "<uuid>",                 -- active, non-system user of the tenant
--   "source_doc_id": "<uuid>" | null,
--   "lines": [ {"account_id","side":"DEBIT"|"CREDIT","amount": <bigint agorot > 0>,
--               "fx_currency_code"?, "fx_amount_minor"?, "fx_rate_micros"?, "memo"?}, ... ]
-- }
-- Refuses: pack off, foreign source table, unknown mode, amount <= 0, non-control locked account.
-- Idempotent on (tenant, 'PACK:'||p_source_table, p_external_ref): a replay returns the same JE id.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.post_entry_from_pack(p_tenant_id UUID, p_je_payload JSONB, p_pack_code TEXT,
  p_source_table TEXT, p_external_ref TEXT)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_source TEXT;
  v_mode   TEXT := p_je_payload->>'entry_mode';
  v_date   DATE;
  v_actor  UUID;
  v_srcdoc UUID := (p_je_payload->>'source_doc_id')::uuid;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  v_je     UUID;
  v_old    RECORD;
  v_no     INTEGER := 0;
  v_l      RECORD;
  v_bad    TEXT;
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, p_pack_code);
  IF p_source_table IS NULL OR NOT EXISTS (SELECT 1 FROM ledger._r4_pack_tables
                                            WHERE table_name = p_source_table AND pack_code = p_pack_code) THEN
    RAISE EXCEPTION 'PACK_SOURCE_TABLE_INVALID: % is not a table of %', p_source_table, p_pack_code USING ERRCODE = '42501';
  END IF;
  IF p_external_ref IS NULL OR length(p_external_ref) = 0 OR length(p_external_ref) > 64 THEN
    RAISE EXCEPTION 'PACK_EXTERNAL_REF_REQUIRED: 1..64 chars' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger._r4_pack_entry_modes WHERE pack_code = p_pack_code AND entry_mode = v_mode) THEN
    RAISE EXCEPTION 'PACK_ENTRY_MODE_FORBIDDEN: % may not post entry_mode %', p_pack_code, v_mode USING ERRCODE = '42501';
  END IF;
  v_date  := (p_je_payload->>'posting_date')::date;
  v_actor := (p_je_payload->>'actor_user_id')::uuid;
  IF v_date IS NULL OR v_actor IS NULL OR NULLIF(p_je_payload->>'description', '') IS NULL
     OR jsonb_typeof(p_je_payload->'lines') IS DISTINCT FROM 'array' OR jsonb_array_length(p_je_payload->'lines') < 2 THEN
    RAISE EXCEPTION 'PACK_JE_PAYLOAD_INVALID: posting_date, actor_user_id, description and >= 2 lines are required' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_je_payload->'lines') e
              WHERE (e->>'amount') IS NULL OR (e->>'amount')::bigint <= 0
                 OR e->>'side' NOT IN ('DEBIT','CREDIT') OR (e->>'account_id') IS NULL) THEN
    RAISE EXCEPTION 'PACK_JE_SIGN_MODE: every line needs account_id, side DEBIT|CREDIT and amount > 0 (sign_mode POSITIVE)'
      USING ERRCODE = '23514';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_actor AND is_active AND NOT is_system) THEN
    RAISE EXCEPTION 'PACK_ACTOR_INVALID: actor % is not an active user of the tenant', v_actor USING ERRCODE = '42501';
  END IF;

  v_source := 'PACK:' || p_source_table;
  -- ranks 1-5; a pack RPC already holds these (r4_prelock), so this re-acquires without waiting
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date],
    ARRAY(SELECT DISTINCT (e->>'account_id')::uuid FROM jsonb_array_elements(p_je_payload->'lines') e));

  -- idempotency AFTER the tenant lock: concurrent replays serialise on rank 1
  SELECT id, entry_mode INTO v_old FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND source_system = v_source AND external_ref = p_external_ref;
  IF FOUND THEN
    -- a replay must be the same entry: mode, line count and debit total (amounts are agorot, sign POSITIVE)
    IF v_old.entry_mode <> v_mode
       OR (SELECT count(*) FROM ledger.journal_lines WHERE tenant_id = p_tenant_id AND journal_entry_id = v_old.id)
          <> jsonb_array_length(p_je_payload->'lines')
       OR (SELECT COALESCE(sum(base_amount_agorot), 0) FROM ledger.journal_lines
            WHERE tenant_id = p_tenant_id AND journal_entry_id = v_old.id AND side = 'DEBIT')
          <> (SELECT COALESCE(sum((e->>'amount')::bigint), 0) FROM jsonb_array_elements(p_je_payload->'lines') e WHERE e->>'side' = 'DEBIT') THEN
      RAISE EXCEPTION 'PACK_EXTERNAL_REF_CONFLICT: % was already posted with a different mode, line count or total', p_external_ref
        USING ERRCODE = '23505';
    END IF;
    RETURN v_old.id;
  END IF;

  -- locked accounts: only the pack's own control roles
  SELECT string_agg(a.account_no, ',') INTO v_bad
    FROM ledger.gl_accounts a
   WHERE a.tenant_id = p_tenant_id
     AND a.id IN (SELECT (e->>'account_id')::uuid FROM jsonb_array_elements(p_je_payload->'lines') e)
     AND NOT a.allow_manual_posting
     AND NOT EXISTS (SELECT 1 FROM ledger._r4_pack_control_roles r
                      WHERE r.pack_code = p_pack_code AND a.system_role LIKE r.system_role_like);
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'PACK_CONTROL_ACCOUNT_FORBIDDEN: % may not post to locked account(s) %', p_pack_code, v_bad USING ERRCODE = '42501';
  END IF;

  v_fp := ledger._r3_period(p_tenant_id, v_date);
  v_je := ledger.gen_uuid_v7();
  INSERT INTO ledger.journal_entries (id, tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
    entry_type_label, posting_date, doc_date, value_date, description, source_system, external_ref, source_doc_id, created_by)
  VALUES (v_je, p_tenant_id, v_fp.fiscal_year_id, v_fp.id, 'DRAFT', 'POSITIVE', v_mode,
    left(v_mode, 15), v_date, COALESCE((p_je_payload->>'doc_date')::date, v_date), COALESCE((p_je_payload->>'value_date')::date, v_date),
    left(p_je_payload->>'description', 50), v_source, p_external_ref, v_srcdoc, v_actor);
  FOR v_l IN SELECT (e->>'account_id')::uuid AS acct, e->>'side' AS side, (e->>'amount')::bigint AS amt,
                    e->>'fx_currency_code' AS fxc, (e->>'fx_amount_minor')::bigint AS fxa, (e->>'fx_rate_micros')::bigint AS fxr,
                    e->>'memo' AS memo
               FROM jsonb_array_elements(p_je_payload->'lines') WITH ORDINALITY AS x(e, n)
              ORDER BY n
  LOOP
    v_no := v_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot,
      fx_currency_code, fx_amount_minor, fx_rate_micros, line_memo)
    VALUES (p_tenant_id, v_je, v_no, v_l.acct, v_l.side, v_l.amt, v_l.fxc, v_l.fxa, v_l.fxr, left(v_l.memo, 50));
  END LOOP;
  -- guard-internal post: balance, period, FX, sign_mode and audit-chain checks of Ring 1 all apply
  PERFORM ledger._post_entry_internal(p_tenant_id, v_je, v_actor, NULL, NULL, true, NULL);
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_JE_POSTED', 'journal_entries', v_je, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'source_table', p_source_table, 'external_ref', p_external_ref, 'entry_mode', v_mode));
  RETURN v_je;
END;
$$;

-- ---------------------------------------------------------------------------
-- enable_pack / disable_pack / update_pack_settings  (tier3 RPCs; spec §1.2)
-- Locks: rank 1 tenants, rank 2 actor, rank 17 ALL of the tenant's pack rows FOR UPDATE (by pack_code),
-- rank 50 token, rank 54 audit.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4_apply_pack_settings(p_row_id UUID, p_settings JSONB, p_allow_locked BOOLEAN)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_unknown TEXT;
BEGIN
  IF p_settings IS NULL OR p_settings = '{}'::jsonb THEN RETURN; END IF;
  IF jsonb_typeof(p_settings) <> 'object' THEN
    RAISE EXCEPTION 'PACK_SETTINGS_INVALID: settings must be a JSON object' USING ERRCODE = '22023';
  END IF;
  SELECT string_agg(k, ',') INTO v_unknown FROM jsonb_object_keys(p_settings) k
   WHERE k NOT IN ('inventory_costing_method','inventory_gl_mode','import_receipt_rate_source',
                   'depreciation_proration_mode','disposal_vat_policy','allow_negative_stock');
  IF v_unknown IS NOT NULL THEN
    RAISE EXCEPTION 'PACK_SETTING_UNKNOWN: %', v_unknown USING ERRCODE = '22023';
  END IF;
  IF NOT p_allow_locked AND (p_settings ? 'inventory_gl_mode' OR p_settings ? 'inventory_costing_method') THEN
    RAISE EXCEPTION 'PACK_SETTING_LOCKED: inventory_gl_mode / inventory_costing_method change only through the Pack A fiscal-year-start RPC'
      USING ERRCODE = '42501';
  END IF;
  IF p_row_id IS NULL THEN RETURN; END IF;
  UPDATE ledger.tenant_enabled_packs SET
    inventory_costing_method    = CASE WHEN p_settings ? 'inventory_costing_method' THEN p_settings->>'inventory_costing_method' ELSE inventory_costing_method END,
    inventory_gl_mode           = CASE WHEN p_settings ? 'inventory_gl_mode' THEN p_settings->>'inventory_gl_mode' ELSE inventory_gl_mode END,
    import_receipt_rate_source  = CASE WHEN p_settings ? 'import_receipt_rate_source' THEN p_settings->>'import_receipt_rate_source' ELSE import_receipt_rate_source END,
    depreciation_proration_mode = CASE WHEN p_settings ? 'depreciation_proration_mode' THEN p_settings->>'depreciation_proration_mode' ELSE depreciation_proration_mode END,
    disposal_vat_policy         = CASE WHEN p_settings ? 'disposal_vat_policy' THEN p_settings->>'disposal_vat_policy' ELSE disposal_vat_policy END,
    allow_negative_stock        = CASE WHEN p_settings ? 'allow_negative_stock' THEN (p_settings->>'allow_negative_stock')::boolean ELSE allow_negative_stock END
  WHERE id = p_row_id;
END;
$$;

CREATE FUNCTION ledger._r4_pack_admin_prelude(p_tenant_id UUID, p_pack_code TEXT)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_actor UUID;
BEGIN
  v_actor := ledger._r3_actor(p_tenant_id);           -- require_tenant + verified TIER3 actor
  IF p_pack_code NOT IN ('PACK_INVENTORY_COMMERCE','PACK_IMPORT_LANDED_COST','PACK_FIXED_ASSETS','PACK_FINANCE_OPS') THEN
    RAISE EXCEPTION 'PACK_CODE_UNKNOWN: %', p_pack_code USING ERRCODE = '22023';
  END IF;
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR NO KEY UPDATE;                            -- rank 1
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_actor FOR SHARE;              -- rank 2
  PERFORM 1 FROM ledger.tenant_enabled_packs WHERE tenant_id = p_tenant_id ORDER BY pack_code FOR UPDATE; -- rank 17
  RETURN v_actor;
END;
$$;

CREATE FUNCTION ledger.enable_pack(p_tenant_id UUID, p_pack_code TEXT, p_settings JSONB, p_approval_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_row   ledger.tenant_enabled_packs%ROWTYPE;
BEGIN
  v_actor := ledger._r4_pack_admin_prelude(p_tenant_id, p_pack_code);
  SELECT * INTO v_row FROM ledger.tenant_enabled_packs WHERE tenant_id = p_tenant_id AND pack_code = p_pack_code;
  IF FOUND AND v_row.disabled_at IS NULL THEN
    RAISE EXCEPTION 'PACK_ALREADY_ENABLED: %', p_pack_code USING ERRCODE = '23505';
  END IF;
  IF p_pack_code = 'PACK_IMPORT_LANDED_COST' AND NOT ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    RAISE EXCEPTION 'PACK_DEPENDENCY_MISSING: PACK_IMPORT_LANDED_COST requires PACK_INVENTORY_COMMERCE' USING ERRCODE = '42501';
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'ENABLE_PACK',
                                   ledger.pack_token_target(p_tenant_id, p_pack_code), v_actor);        -- rank 50
  IF v_row.id IS NULL THEN
    PERFORM ledger._r4_apply_pack_settings(NULL, p_settings, true);   -- key validation only
    INSERT INTO ledger.tenant_enabled_packs (tenant_id, pack_code, enabled_by, approval_token_id,
      inventory_costing_method, inventory_gl_mode, import_receipt_rate_source,
      depreciation_proration_mode, disposal_vat_policy, allow_negative_stock)
    VALUES (p_tenant_id, p_pack_code, v_actor, p_approval_token_id,
      CASE WHEN p_pack_code = 'PACK_INVENTORY_COMMERCE' THEN COALESCE(p_settings->>'inventory_costing_method', 'MOVING_AVERAGE') END,
      CASE WHEN p_pack_code = 'PACK_INVENTORY_COMMERCE' THEN COALESCE(p_settings->>'inventory_gl_mode', 'PERPETUAL') END,
      p_settings->>'import_receipt_rate_source', p_settings->>'depreciation_proration_mode',
      p_settings->>'disposal_vat_policy', COALESCE((p_settings->>'allow_negative_stock')::boolean, false))
    RETURNING * INTO v_row;
  ELSE
    UPDATE ledger.tenant_enabled_packs
       SET enabled_by = v_actor, approval_token_id = p_approval_token_id, enabled_at = now(),
           disabled_at = NULL, disabled_by = NULL
     WHERE id = v_row.id;
    PERFORM ledger._r4_apply_pack_settings(v_row.id, p_settings, true);
  END IF;
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_ENABLED', 'tenant_enabled_packs', v_row.id, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'settings', COALESCE(p_settings, '{}'::jsonb), 'approval_token_id', p_approval_token_id));
  RETURN v_row.id;
END;
$$;

CREATE FUNCTION ledger.disable_pack(p_tenant_id UUID, p_pack_code TEXT, p_approval_token_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_id    UUID;
BEGIN
  v_actor := ledger._r4_pack_admin_prelude(p_tenant_id, p_pack_code);
  SELECT id INTO v_id FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = p_pack_code AND disabled_at IS NULL;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: %', p_pack_code USING ERRCODE = '42501';
  END IF;
  IF p_pack_code = 'PACK_INVENTORY_COMMERCE' AND ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN
    RAISE EXCEPTION 'PACK_DEPENDENCY_ACTIVE: disable PACK_IMPORT_LANDED_COST first' USING ERRCODE = '42501';
  END IF;
  PERFORM ledger.r4_before_disable_pack(p_tenant_id, p_pack_code);   -- pack hook (0036 stub; packs refuse open work)
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'DISABLE_PACK',
                                   ledger.pack_token_target(p_tenant_id, p_pack_code), v_actor);
  UPDATE ledger.tenant_enabled_packs SET disabled_at = now(), disabled_by = v_actor WHERE id = v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_DISABLED', 'tenant_enabled_packs', v_id, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'approval_token_id', p_approval_token_id));
END;
$$;

CREATE FUNCTION ledger.update_pack_settings(p_tenant_id UUID, p_pack_code TEXT, p_settings JSONB, p_approval_token_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_id    UUID;
BEGIN
  v_actor := ledger._r4_pack_admin_prelude(p_tenant_id, p_pack_code);
  SELECT id INTO v_id FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = p_pack_code AND disabled_at IS NULL;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: %', p_pack_code USING ERRCODE = '42501';
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'UPDATE_PACK_SETTINGS',
                                   ledger.pack_token_target(p_tenant_id, p_pack_code), v_actor);
  PERFORM ledger._r4_apply_pack_settings(v_id, p_settings, false);
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_SETTINGS_UPDATED', 'tenant_enabled_packs', v_id, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'settings', COALESCE(p_settings, '{}'::jsonb), 'approval_token_id', p_approval_token_id));
END;
$$;

-- ---------------------------------------------------------------------------
-- ownership + EXECUTE (no PUBLIC; tiers get only the three admin RPCs)
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger.pack_token_target(uuid,text)',
    'ledger.r4_prelock(uuid,uuid,text,date[],uuid[])',
    'ledger.r4_lock_inventory_pools(uuid,uuid[],text[])',
    'ledger.r4_lock_inventory_master(uuid,uuid[],uuid[],uuid[],uuid[],uuid[])',
    'ledger.r4_lock_stock_balances(uuid,jsonb)',
    'ledger.r4_next_sequence(uuid,text)',
    'ledger.post_entry_from_pack(uuid,jsonb,text,text,text)',
    'ledger._r4_apply_pack_settings(uuid,jsonb,boolean)',
    'ledger._r4_pack_admin_prelude(uuid,text)',
    'ledger.enable_pack(uuid,text,jsonb,uuid)',
    'ledger.disable_pack(uuid,text,uuid)',
    'ledger.update_pack_settings(uuid,text,jsonb,uuid)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.enable_pack(uuid,text,jsonb,uuid), ledger.disable_pack(uuid,text,uuid),
  ledger.update_pack_settings(uuid,text,jsonb,uuid) TO il_erp_tier3_post;
-- the token target is a pure function the gateway needs to mint approval previews
GRANT EXECUTE ON FUNCTION ledger.pack_token_target(uuid,text) TO il_erp_tier3_post, il_erp_tier2_draft, il_erp_tier2_issue;

ALTER TABLE ledger._r4_lock_order OWNER TO il_erp_owner;
ALTER TABLE ledger._r4_pack_control_roles OWNER TO il_erp_owner;
ALTER TABLE ledger._r4_pack_entry_modes OWNER TO il_erp_owner;
REVOKE ALL ON ledger._r4_lock_order, ledger._r4_pack_control_roles, ledger._r4_pack_entry_modes FROM PUBLIC;
GRANT SELECT ON ledger._r4_lock_order, ledger._r4_pack_control_roles, ledger._r4_pack_entry_modes
  TO il_erp_guard, il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier3_post;
