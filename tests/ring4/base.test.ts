// Ring 4 shared base (migrations 0030-0039) on real PostgreSQL 16 — 100% synthetic data.
// Proves: 97 tables, FORCE RLS + tenant isolation, pack gating in RLS WITH CHECK, the pack registry RPCs,
// post_entry_from_pack() refusal/acceptance, the lock/sequence helpers and the Core->Pack reference guard.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { extendForBusiness, finalize700 } from '../ring3/business-harness.js';
import {
  adminDbUrl,
  createFreshTestDatabase,
  disablePack,
  dropTestDatabase,
  enablePack,
  expectPgError,
  mintPackToken,
  Ring4TenantFixture,
  seedRing4Tenant,
  t3,
  withGuard,
  withRole,
} from './db-harness.js';

const TEST_DB = 'il_erp_ring4_base_test';
let A: Ring4TenantFixture;
let B: Ring4TenantFixture;
let whA: string; // Pack A warehouse of tenant A

async function admin<T>(fn: (c: Client) => Promise<T>, tenantId?: string, commit = true): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    if (tenantId) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    const r = await fn(c);
    await c.query(commit ? 'COMMIT' : 'ROLLBACK');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    await c.end();
  }
}

const insertWarehouse = (c: Client, tenantId: string, code: string) =>
  c.query<{ id: string }>(
    `INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind)
     VALUES ($1, $2, 'מחסן סינתטי', 'REGULAR') RETURNING id`, [tenantId, code]);

function cogsPayload(f: Ring4TenantFixture, amount = 12_345, extra: Record<string, unknown> = {}) {
  return {
    entry_mode: 'INVENTORY_COGS',
    posting_date: '2026-03-31',
    description: 'עלות מכר סינתטית',
    actor_user_id: f.ownerId,
    lines: [
      { account_id: f.r4Accounts.cogs, side: 'DEBIT', amount },
      { account_id: f.r4Accounts.inventoryNonBonded, side: 'CREDIT', amount },
    ],
    ...extra,
  };
}

const postFromPack = (c: Client, f: Ring4TenantFixture, payload: unknown, pack: string, table: string, ref: string) =>
  c.query<{ id: string }>(`SELECT ledger.post_entry_from_pack($1, $2::jsonb, $3, $4, $5) AS id`,
    [f.tenantId, JSON.stringify(payload), pack, table, ref]);

describe('Ring 4 shared base', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    A = await seedRing4Tenant(TEST_DB, {
      environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברה סינתטית טבעת 4 בע"מ',
    });
    B = await seedRing4Tenant(TEST_DB, {
      environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'חברת סנדבוקס טבעת 4 בע"מ',
    });
  }, 180_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('builds all 97 Ring 4 tables: 91 tenant tables with ENABLE+FORCE RLS, 6 global tables', async () => {
    const r = await admin((c) => c.query<{ tenant: string; forced: string; policies: string; gated: string; globals: string }>(`
      SELECT count(*)                                                         AS tenant,
             count(*) FILTER (WHERE c.relrowsecurity AND c.relforcerowsecurity) AS forced,
             count(*) FILTER (WHERE EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'ledger'
                                             AND p.tablename = t.table_name AND p.policyname = 'p_tenant_iso')) AS policies,
             count(*) FILTER (WHERE EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'ledger'
                                             AND p.tablename = t.table_name AND p.with_check LIKE '%pack_enabled%')) AS gated,
             (SELECT count(*) FROM pg_class g JOIN pg_namespace n ON n.oid = g.relnamespace
               WHERE n.nspname = 'ledger' AND g.relkind = 'r' AND g.relname IN (
                 'il_statutory_depreciation_rates','il_statutory_depreciation_rate_versions','standard_uom_conversions',
                 'tmir_product_families','tmir_tariff_versions','approved_standards_labs')) AS globals
        FROM ledger._r4_pack_tables t
        JOIN pg_class c ON c.relname = t.table_name
        JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'ledger'`));
    const row = r.rows[0]!;
    expect(Number(row.tenant)).toBe(91);
    expect(Number(row.forced)).toBe(91);
    expect(Number(row.policies)).toBe(91);
    expect(Number(row.gated)).toBe(90); // every table except tenant_enabled_packs itself
    expect(Number(row.globals)).toBe(6);
    expect(Number(row.tenant) + Number(row.globals)).toBe(97);
  });

  it('exposes no ledger function to PUBLIC and post_entry_from_pack to no tier', async () => {
    const r = await admin((c) => c.query<{ pub: string; tiers: string }>(`
      SELECT (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
               WHERE n.nspname = 'ledger' AND has_function_privilege('public', p.oid, 'EXECUTE')) AS pub,
             (SELECT count(*) FROM unnest(ARRAY['il_erp_tier1_ro','il_erp_tier2_draft','il_erp_tier2_issue',
                                                'il_erp_tier3_post','il_erp_cpa_auditor']) r
               WHERE has_function_privilege(r, 'ledger.post_entry_from_pack(uuid,jsonb,text,text,text)', 'EXECUTE')) AS tiers`));
    expect(Number(r.rows[0]!.pub)).toBe(0);
    expect(Number(r.rows[0]!.tiers)).toBe(0);
    await expectPgError(
      t3(TEST_DB, A, (c) => postFromPack(c, A, cogsPayload(A), 'PACK_INVENTORY_COMMERCE', 'inventory_movements', 'tier3-try')),
      { code: '42501', msg: /permission denied/ });
  });

  it('pack gating: a GRANTed tier-2 write into a disabled pack is refused by RLS; enabling opens it', async () => {
    await expectPgError(withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) => insertWarehouse(c, A.tenantId, 'WH-OFF')),
      { code: '42501', msg: /row-level security/ });
    // tenant_enabled_packs itself: no tier DML
    await expectPgError(withRole(TEST_DB, 'il_erp_tier3_post', A.tenantId, (c) =>
      c.query(`UPDATE ledger.tenant_enabled_packs SET allow_negative_stock = true`)), { code: '42501' });

    await enablePack(TEST_DB, A, 'PACK_INVENTORY_COMMERCE');
    const wh = await withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) => insertWarehouse(c, A.tenantId, 'WH-ON'));
    expect(wh.rows[0]!.id).toMatch(/^[0-9a-f-]{36}$/);
    whA = wh.rows[0]!.id;

    // tenant B never enabled Pack A — its own writes are still refused
    await expectPgError(withRole(TEST_DB, 'il_erp_tier2_draft', B.tenantId, (c) => insertWarehouse(c, B.tenantId, 'WH-B')),
      { code: '42501', msg: /row-level security/ });
  });

  it('RLS isolation: tenant B neither sees nor writes tenant A rows', async () => {
    const seenByB = await withRole(TEST_DB, 'il_erp_tier1_ro', B.tenantId, (c) =>
      c.query(`SELECT 1 FROM ledger.warehouses WHERE tenant_id = $1`, [A.tenantId]));
    expect(seenByB.rowCount).toBe(0);
    const seenByA = await withRole(TEST_DB, 'il_erp_tier1_ro', A.tenantId, (c) =>
      c.query(`SELECT 1 FROM ledger.warehouses WHERE tenant_id = $1`, [A.tenantId]));
    expect(seenByA.rowCount).toBe(1);
    await expectPgError(withRole(TEST_DB, 'il_erp_tier2_draft', B.tenantId, (c) => insertWarehouse(c, A.tenantId, 'WH-X')),
      { code: '42501', msg: /row-level security/ });
    const packsSeenByB = await withRole(TEST_DB, 'il_erp_tier1_ro', B.tenantId, (c) =>
      c.query(`SELECT 1 FROM ledger.tenant_enabled_packs`));
    expect(packsSeenByB.rowCount).toBe(0);
  });

  it('enable_pack refuses: dependency, replayed token, token bound to another pack, tier-2 caller', async () => {
    await expectPgError(enablePack(TEST_DB, B, 'PACK_IMPORT_LANDED_COST'), { code: '42501', msg: /PACK_DEPENDENCY_MISSING/ });
    // a token minted for Pack C cannot enable Pack D
    const tokC = await mintPackToken(TEST_DB, A, 'ENABLE_PACK', 'PACK_FIXED_ASSETS');
    await expectPgError(t3(TEST_DB, A, (c) => c.query(`SELECT ledger.enable_pack($1,'PACK_FINANCE_OPS','{}'::jsonb,$2)`, [A.tenantId, tokC])),
      { code: '42501', msg: /TOKEN_TARGET_MISMATCH/ });
    await expectPgError(withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) =>
      c.query(`SELECT ledger.enable_pack($1,'PACK_FINANCE_OPS','{}'::jsonb,$2)`, [A.tenantId, tokC])),
      { code: '42501', msg: /permission denied/ });
    await enablePack(TEST_DB, A, 'PACK_FINANCE_OPS');
    await expectPgError(enablePack(TEST_DB, A, 'PACK_FINANCE_OPS'), { code: '23505', msg: /PACK_ALREADY_ENABLED/ });
    // B then A disable order
    await enablePack(TEST_DB, A, 'PACK_IMPORT_LANDED_COST');
    await expectPgError(disablePack(TEST_DB, A, 'PACK_INVENTORY_COMMERCE'), { code: '42501', msg: /PACK_DEPENDENCY_ACTIVE/ });
    await disablePack(TEST_DB, A, 'PACK_IMPORT_LANDED_COST');
    const audit = await admin((c) => c.query<{ n: string }>(
      `SELECT count(*) AS n FROM ledger.audit_events WHERE tenant_id = $1 AND event_type IN ('PACK_ENABLED','PACK_DISABLED')`, [A.tenantId]));
    expect(Number(audit.rows[0]!.n)).toBe(4);
  });

  it('post_entry_from_pack refuses: pack off, foreign source table, foreign mode, non-positive amount, another pack\'s control account', async () => {
    // Pack B was disabled above
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) =>
      postFromPack(c, A, { ...cogsPayload(A), entry_mode: 'LANDED_COST_ALLOCATION' }, 'PACK_IMPORT_LANDED_COST', 'import_cost_allocations', 'b-off')),
      { code: '42501', msg: /PACK_NOT_ENABLED/ });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) =>
      postFromPack(c, A, cogsPayload(A), 'PACK_INVENTORY_COMMERCE', 'payroll_batches', 'wrong-table')),
      { code: '42501', msg: /PACK_SOURCE_TABLE_INVALID/ });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) =>
      postFromPack(c, A, { ...cogsPayload(A), entry_mode: 'PAYROLL' }, 'PACK_INVENTORY_COMMERCE', 'inventory_movements', 'wrong-mode')),
      { code: '42501', msg: /PACK_ENTRY_MODE_FORBIDDEN/ });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) =>
      postFromPack(c, A, cogsPayload(A, -500), 'PACK_INVENTORY_COMMERCE', 'inventory_movements', 'negative')),
      { code: '23514', msg: /PACK_JE_SIGN_MODE/ });
    // Pack D may not touch Pack A's locked INVENTORY_* account
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) =>
      postFromPack(c, A, {
        ...cogsPayload(A), entry_mode: 'PAYROLL',
        lines: [
          { account_id: A.r4Accounts.payrollWagesExpense, side: 'DEBIT', amount: 1000 },
          { account_id: A.r4Accounts.inventoryNonBonded, side: 'CREDIT', amount: 1000 },
        ],
      }, 'PACK_FINANCE_OPS', 'payroll_batches', 'cross-pack')),
      { code: '42501', msg: /PACK_CONTROL_ACCOUNT_FORBIDDEN/ });
    // tenant context must match
    await expectPgError(withGuard(TEST_DB, B.tenantId, (c) =>
      postFromPack(c, A, cogsPayload(A), 'PACK_INVENTORY_COMMERCE', 'inventory_movements', 'ctx')),
      { code: '42501', msg: /TENANT_CONTEXT_MISMATCH/ });
  });

  it('post_entry_from_pack accepts: posts to locked control accounts, PACK: source, idempotent replay, audited', async () => {
    // 0911 (BH-127): this is the first LIVE posting of tenant A, so it seals the tenant and runs the role check of the
    // seal. The fixture gives A an account for each role its enabled packs still lack (fixture set-up as admin, with
    // the class and side of ledger._system_role_rules()).
    await admin(async (c) => {
      const missing = await c.query<{ role: string; cls: string; side: string }>(`
        SELECT DISTINCT ON (s.system_role) s.system_role AS role, r.account_class AS cls, r.normal_side AS side
          FROM ledger._seal_required_roles($1) s
          JOIN ledger._system_role_rules() r ON r.system_role = s.system_role
         WHERE NOT EXISTS (SELECT 1 FROM ledger.gl_accounts g
                            WHERE g.tenant_id = $1 AND g.system_role = s.system_role AND g.is_active)
         ORDER BY s.system_role, r.account_class`, [A.tenantId]);
      let no = 9900;
      for (const m of missing.rows) {
        await c.query(
          `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind,
             system_role, trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting)
           VALUES ($1,$2,'חשבון תפקיד סינתטי',$3,$4,'GENERAL',$5,'100','סינתטי','ILS',false,false)`,
          [A.tenantId, String(++no), m.cls, m.side, m.role]);
      }
    }, A.tenantId);
    const first = await withGuard(TEST_DB, A.tenantId, (c) =>
      postFromPack(c, A, cogsPayload(A), 'PACK_INVENTORY_COMMERCE', 'inventory_movements', 'mov-0001'));
    const jeId = first.rows[0]!.id;
    const replay = await withGuard(TEST_DB, A.tenantId, (c) =>
      postFromPack(c, A, cogsPayload(A), 'PACK_INVENTORY_COMMERCE', 'inventory_movements', 'mov-0001'));
    expect(replay.rows[0]!.id).toBe(jeId);
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) =>
      postFromPack(c, A, { ...cogsPayload(A), entry_mode: 'INVENTORY_RECEIPT' }, 'PACK_INVENTORY_COMMERCE', 'inventory_movements', 'mov-0001')),
      { code: '23505', msg: /PACK_EXTERNAL_REF_CONFLICT/ });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) =>
      postFromPack(c, A, cogsPayload(A, 99_999), 'PACK_INVENTORY_COMMERCE', 'inventory_movements', 'mov-0001')),
      { code: '23505', msg: /PACK_EXTERNAL_REF_CONFLICT/ });
    const je = await admin((c) => c.query<{ status: string; source_system: string; sign_mode: string; entry_mode: string; n: string; total: string }>(
      `SELECT je.status, je.source_system, je.sign_mode, je.entry_mode,
              (SELECT count(*) FROM ledger.journal_lines jl WHERE jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id) AS n,
              (SELECT sum(base_amount_agorot) FROM ledger.journal_lines jl WHERE jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id AND side = 'DEBIT') AS total
         FROM ledger.journal_entries je WHERE je.tenant_id = $1 AND je.id = $2`, [A.tenantId, jeId]));
    expect(je.rows[0]).toMatchObject({ status: 'POSTED', source_system: 'PACK:inventory_movements', sign_mode: 'POSITIVE', entry_mode: 'INVENTORY_COGS' });
    expect(Number(je.rows[0]!.n)).toBe(2);
    expect(Number(je.rows[0]!.total)).toBe(12_345);
    const audit = await admin((c) => c.query<{ n: string }>(
      `SELECT count(*) AS n FROM ledger.audit_events WHERE tenant_id = $1 AND event_type = 'PACK_JE_POSTED' AND entity_id = $2`, [A.tenantId, jeId]));
    expect(Number(audit.rows[0]!.n)).toBe(1);
  });

  it('lock helpers: r4_prelock refuses a disabled pack; INV_MOVEMENT counter is gap-free and Ring 4-only', async () => {
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) =>
      c.query(`SELECT ledger.r4_prelock($1,$2,'PACK_FIXED_ASSETS',ARRAY['2026-03-31'::date],ARRAY[]::uuid[])`, [A.tenantId, A.ownerId])),
      { code: '42501', msg: /PACK_NOT_ENABLED/ });
    const seq = await withGuard(TEST_DB, A.tenantId, async (c) => {
      await c.query(`SELECT ledger.r4_prelock($1,$2,'PACK_INVENTORY_COMMERCE',ARRAY['2026-03-31'::date],ARRAY[$3]::uuid[])`,
        [A.tenantId, A.ownerId, A.r4Accounts.cogs]);
      const a = (await c.query<{ n: string }>(`SELECT ledger.r4_next_sequence($1,'INV_MOVEMENT') AS n`, [A.tenantId])).rows[0]!.n;
      const b = (await c.query<{ n: string }>(`SELECT ledger.r4_next_sequence($1,'INV_MOVEMENT') AS n`, [A.tenantId])).rows[0]!.n;
      return [Number(a), Number(b)];
    });
    expect(seq).toEqual([1, 2]);
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(`SELECT ledger.r4_next_sequence($1,'JE')`, [A.tenantId])),
      { code: '42501', msg: /R4_SEQUENCE_SCOPE/ });
  });

  it('disabling a pack closes its tables again but keeps history readable', async () => {
    await enablePack(TEST_DB, A, 'PACK_FIXED_ASSETS');
    await disablePack(TEST_DB, A, 'PACK_FIXED_ASSETS');
    await expectPgError(withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) =>
      // RLS WITH CHECK runs before NOT NULL / FK checks, so placeholder references are enough here
      c.query(`INSERT INTO ledger.asset_categories (tenant_id, category_code, category_name, statutory_rate_code,
                 default_annual_rate_bps, asset_cost_gl_account_id, accum_depr_gl_account_id, depr_expense_gl_account_id,
                 capital_gain_loss_gl_account_id)
               VALUES ($1, 'COMP', 'מחשבים סינתטי', 'SYN-1', 3300, $2, $2, $2, $2)`, [A.tenantId, A.r4Accounts.cogs])),
      { code: '42501', msg: /row-level security/ });
    // re-enable reuses the same registry row with a fresh one-shot token
    await enablePack(TEST_DB, A, 'PACK_FIXED_ASSETS');
    const rows = await admin((c) => c.query(`SELECT 1 FROM ledger.tenant_enabled_packs WHERE tenant_id = $1 AND pack_code = 'PACK_FIXED_ASSETS'`, [A.tenantId]));
    expect(rows.rowCount).toBe(1);
  });

  it('Core->Pack references: customers.default_price_list_code needs a SALES list; the last version is protected', async () => {
    await expectPgError(admin((c) => c.query(`UPDATE ledger.customers SET default_price_list_code = 'NOPE' WHERE tenant_id = $1 AND id = $2`,
      [A.tenantId, A.customers.b2b1]), A.tenantId), { code: '23503', msg: /R4_PRICE_LIST_CODE_NOT_FOUND/ });
    const pl = await admin((c) => c.query<{ id: string }>(
      `INSERT INTO ledger.price_lists (tenant_id, price_list_code, price_list_name, list_kind, currency_code, effective_from)
       VALUES ($1,'B2B-STD','מחירון סינתטי','SALES','ILS','2026-01-01') RETURNING id`, [A.tenantId]), A.tenantId);
    await admin((c) => c.query(`UPDATE ledger.customers SET default_price_list_code = 'B2B-STD' WHERE tenant_id = $1 AND id = $2`,
      [A.tenantId, A.customers.b2b1]), A.tenantId);
    await expectPgError(admin((c) => c.query(`DELETE FROM ledger.price_lists WHERE tenant_id = $1 AND id = $2`, [A.tenantId, pl.rows[0]!.id]), A.tenantId),
      { code: '23503', msg: /R4_PRICE_LIST_CODE_IN_USE/ });
  });

  it('hooks: the fiscal-year close gate calls the replaceable r4_before_close_fiscal_year()', async () => {
    // a pack migration CREATE OR REPLACEs the stub; Core's trigger then refuses the close (rolled back here)
    await expectPgError(admin(async (c) => {
      await c.query(`CREATE OR REPLACE FUNCTION ledger.r4_before_close_fiscal_year(p_tenant_id UUID, p_fiscal_year_id UUID) RETURNS VOID
                     LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
                     AS $$ BEGIN RAISE EXCEPTION 'R4_TEST_CLOSE_GATE %', p_fiscal_year_id USING ERRCODE = 'P0001'; END; $$`);
      const r = await c.query(`UPDATE ledger.fiscal_years SET status = 'CLOSED' WHERE tenant_id = $1 AND id = $2 AND status <> 'CLOSED'`,
        [A.tenantId, A.fy2025Id]);
      if (r.rowCount !== 1) throw new Error('fixture: FY2025 was not open');
    }, A.tenantId, false), { msg: /R4_TEST_CLOSE_GATE/ });
  });

  it('_r4_ref_check (every Core->Pack trigger): pack off -> 42501, unknown id -> 23503, real row -> ok', async () => {
    const call = (f: Ring4TenantFixture, id: string) => withGuard(TEST_DB, f.tenantId, (c) =>
      c.query(`SELECT ledger._r4_ref_check($1, 'warehouses', $2, 'PACK_INVENTORY_COMMERCE', 'warehouse_id')`, [f.tenantId, id]));
    await expectPgError(call(B, whA), { code: '42501', msg: /PACK_NOT_ENABLED/ });
    await expectPgError(call(A, '00000000-0000-4000-8000-000000000001'), { code: '23503', msg: /R4_REF_NOT_FOUND/ });
    await call(A, whA);
  });

  it('shared lock helpers and update_pack_settings execute (smoke)', async () => {
    const itemId = (await admin((c) => c.query<{ id: string }>(
      `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind) VALUES ($1,'SYN-0001','פריט סינתטי','STOCK') RETURNING id`,
      [A.tenantId]), A.tenantId)).rows[0]!.id;
    const bal = await withGuard(TEST_DB, A.tenantId, async (c) => {
      await c.query(`SELECT ledger.r4_prelock($1,$2,'PACK_INVENTORY_COMMERCE',ARRAY['2026-03-31'::date],ARRAY[]::uuid[])`, [A.tenantId, A.ownerId]);
      await c.query(`SELECT ledger.r4_lock_inventory_pools($1, ARRAY[$2]::uuid[], ARRAY['NON_BONDED'])`, [A.tenantId, itemId]);
      await c.query(`SELECT ledger.r4_lock_inventory_master($1, ARRAY[$2]::uuid[], ARRAY[$3]::uuid[])`, [A.tenantId, itemId, whA]);
      const keys = JSON.stringify([{ item_id: itemId, warehouse_id: whA, lot_id: null }, { item_id: itemId, warehouse_id: whA, lot_id: null }]);
      await c.query(`SELECT ledger.r4_lock_stock_balances($1, $2::jsonb)`, [A.tenantId, keys]);
      return c.query<{ n: string }>(`SELECT count(*) AS n FROM ledger.inventory_stock_balances WHERE tenant_id = $1 AND item_id = $2`, [A.tenantId, itemId]);
    });
    expect(Number(bal.rows[0]!.n)).toBe(1);
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) =>
      c.query(`SELECT ledger.r4_lock_inventory_pools($1, ARRAY[gen_random_uuid()], ARRAY[]::text[])`, [A.tenantId])),
      { code: '22023', msg: /R4_LOCK_ARGS/ });

    const tok1 = await mintPackToken(TEST_DB, A, 'UPDATE_PACK_SETTINGS', 'PACK_INVENTORY_COMMERCE');
    await t3(TEST_DB, A, (c) => c.query(`SELECT ledger.update_pack_settings($1,'PACK_INVENTORY_COMMERCE','{"allow_negative_stock":true}'::jsonb,$2)`, [A.tenantId, tok1]));
    const tok2 = await mintPackToken(TEST_DB, A, 'UPDATE_PACK_SETTINGS', 'PACK_INVENTORY_COMMERCE');
    await expectPgError(t3(TEST_DB, A, (c) =>
      c.query(`SELECT ledger.update_pack_settings($1,'PACK_INVENTORY_COMMERCE','{"inventory_gl_mode":"PERIODIC"}'::jsonb,$2)`, [A.tenantId, tok2])),
      { code: '42501', msg: /PACK_SETTING_LOCKED/ });
    const neg = await admin((c) => c.query<{ v: boolean }>(
      `SELECT allow_negative_stock AS v FROM ledger.tenant_enabled_packs WHERE tenant_id = $1 AND pack_code = 'PACK_INVENTORY_COMMERCE'`, [A.tenantId]));
    expect(neg.rows[0]!.v).toBe(true);
  });

  it('hooks: seal_migration() calls the replaceable r4_before_seal_migration() (SANDBOX tenant, not auto-sealed)', async () => {
    await expectPgError(admin(async (c) => {
      const s = await c.query<{ s: string | null }>(`SELECT migration_sealed_at AS s FROM ledger.tenants WHERE id = $1`, [B.tenantId]);
      if (s.rows[0]!.s !== null) throw new Error('fixture: tenant B already sealed');
      await c.query(`CREATE OR REPLACE FUNCTION ledger.r4_before_seal_migration(p_tenant_id UUID) RETURNS VOID
                     LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
                     AS $$ BEGIN RAISE EXCEPTION 'R4_TEST_SEAL_GATE %', p_tenant_id USING ERRCODE = 'P0001'; END; $$`);
      await c.query(`SELECT ledger.seal_migration($1, $2)`, [B.tenantId, B.ownerId]);
    }, B.tenantId, false), { msg: /R4_TEST_SEAL_GATE/ });
  });

  it('hooks: finalize_document() fires on_document_finalized() through the documents status trigger', async () => {
    const biz = await extendForBusiness(TEST_DB, A);
    const raising = `CREATE OR REPLACE FUNCTION ledger.on_document_finalized(p_tenant_id UUID, p_document_id UUID) RETURNS VOID
                     LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
                     AS $$ BEGIN RAISE EXCEPTION 'R4_TEST_FINALIZED_HOOK %', p_document_id USING ERRCODE = 'P0001'; END; $$`;
    const noop = `CREATE OR REPLACE FUNCTION ledger.on_document_finalized(p_tenant_id UUID, p_document_id UUID) RETURNS VOID
                  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
                  AS $$ BEGIN RETURN; END; $$`;
    await admin((c) => c.query(raising));
    try {
      await expectPgError(finalize700(TEST_DB, A, biz, { supplierId: A.suppliers.local1, net: 100_000, vat: 18_000, date: '2026-04-15' }),
        { msg: /R4_TEST_FINALIZED_HOOK/ });
    } finally {
      await admin((c) => c.query(noop));
    }
    // with the no-op stub back, the same document flow finalizes normally
    const docId = await finalize700(TEST_DB, A, biz, { supplierId: A.suppliers.local1, net: 100_000, vat: 18_000, date: '2026-04-16' });
    const st = await admin((c) => c.query<{ status: string }>(`SELECT status FROM ledger.documents WHERE tenant_id = $1 AND id = $2`, [A.tenantId, docId]));
    expect(st.rows[0]!.status).toBe('FINALIZED');
  });
});
