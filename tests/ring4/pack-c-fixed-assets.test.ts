// Ring 4 Pack C (PACK_FIXED_ASSETS) hostile torture tests on real PostgreSQL 16 — 100% synthetic data.
// #30 source caps, #31 dated statutory rates, #32 chronological YTD depreciation + LIFO reversal,
// #33 disposal through ASSET_DISPOSAL_CLEARING + VAT regime + advance-turnover exclusion + Form 1342,
// #39 token binding (action, replay, payload), #41 (Pack C part) cutover 0.00 gap at seal_migration().
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { Client } from 'pg';
import { BizFixture, extendForBusiness } from '../ring3/business-harness.js';
import { openR3Session, waitUntilBlocked } from '../ring3/db-harness.js';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  enablePack,
  expectPgError,
  issueApprovalToken,
  Ring4TenantFixture,
  seedRing4Tenant,
  t3,
  withGuard,
  withRole,
} from './db-harness.js';

const DB = 'il_erp_ring4_pack_c_test';

interface AssetEnv {
  f: Ring4TenantFixture;
  biz: BizFixture;
  acc: { cost: string; accum: string; depr: string; gainLoss: string; clearing: string; otherExpense: string };
  cat: { equip: string; car: string; land: string };
}
let A: AssetEnv; // #30 #31 #32
let B: AssetEnv; // #33 #39
let C: AssetEnv; // #41 (cutover, never sealed before the test)
// one LIVE tenant per database (uq_v1_single_live_tenant): B is LIVE, A and C are SANDBOX

// ---------------------------------------------------------------------------- helpers
async function admin<T>(fn: (c: Client) => Promise<T>, tenantId?: string): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    if (tenantId) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    await c.end();
  }
}
const u1 = <T>(e: AssetEnv, fn: (c: Client) => Promise<T>) => t3(DB, e.f, fn);
const tier2 = <T>(e: AssetEnv, fn: (c: Client) => Promise<T>) => withRole(DB, 'il_erp_tier2_draft', e.f.tenantId, fn);
const one = async <R>(c: Client, sql: string, args: unknown[]) => (await c.query(sql, args)).rows[0] as R;

/** Round half up of n/d for non-negative bigint — the reference the DB must equal to the agora. */
const rhu = (n: bigint, d: bigint) => (2n * n + d) / (2n * d);

/** U3 signs a C/D token over the server's own digest of target state + params (U1 then acts). */
async function mint(e: AssetEnv, action: string, target: string, params: Record<string, unknown> = {}): Promise<string> {
  return t3(DB, e.f, async (c) => {
    const p = (await c.query<{ p: Buffer }>(`SELECT ledger.pack_cd_token_payload($1,$2,$3,$4::jsonb) AS p`,
      [e.f.tenantId, action, target, JSON.stringify(params)])).rows[0]!.p;
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
       VALUES ($1,$2,$3,$4,$5, now() + INTERVAL '1 hour') RETURNING id`, [e.f.tenantId, action, target, p, e.f.u3Id])).rows[0]!.id;
  }, e.f.keys.u3);
}

async function setupEnv(f: Ring4TenantFixture, biz: BizFixture): Promise<AssetEnv> {
  await enablePack(DB, f, 'PACK_FIXED_ASSETS');
  const acc = await admin(async (c) => {
    const a = async (no: string, name: string, cls: string, role: string | null, manual: boolean) =>
      (await c.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind, system_role,
           trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting)
         VALUES ($1,$2,$3,$4,$5,'GENERAL',$6,'150','רכוש קבוע סינתטי','ILS',false,$7) RETURNING id`,
        [f.tenantId, no, name, cls, cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT', role, manual])).rows[0]!.id;
    return {
      cost: await a('1510', 'ציוד — עלות', 'ASSET', null, true),
      // locked, role-less pack accounts: only post_entry_from_pack (0069 widening) may post to them
      accum: await a('1519', 'ציוד — פחת נצבר', 'ASSET', null, false),
      depr: await a('6810', 'הוצאות פחת', 'EXPENSE', null, false),
      gainLoss: await a('6820', 'רווח/הפסד הון', 'EXPENSE', null, false),
      clearing: await a('1590', 'מסלקת מימוש רכוש', 'ASSET', 'ASSET_DISPOSAL_CLEARING', true),
      otherExpense: f.accounts.expense,
    };
  }, f.tenantId);
  const cat = await tier2({ f } as AssetEnv, async (c) => {
    const k = async (code: string, rate: string, bps: number) =>
      (await c.query<{ id: string }>(
        `INSERT INTO ledger.asset_categories (tenant_id, category_code, category_name, statutory_rate_code, default_annual_rate_bps,
           asset_cost_gl_account_id, accum_depr_gl_account_id, depr_expense_gl_account_id, capital_gain_loss_gl_account_id)
         VALUES ($1,$2,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
        [f.tenantId, code, rate, bps, acc.cost, acc.accum, acc.depr, acc.gainLoss])).rows[0]!.id;
    return { equip: await k('EQUIP', 'SYN_EQUIP', 1500), car: await k('CAR', 'SYN_CAR', 1500), land: await k('LAND', 'SYN_LAND', 0) };
  });
  return { f, biz, acc, cat };
}

function period(e: AssetEnv, date: string): string {
  const y = Number(date.slice(0, 4));
  const m = Number(date.slice(5, 7));
  return y === 2027 ? e.biz.periods2027[m]! : e.f.periods2026[m]!;
}

let docSeq = 0;
/** A real FINALIZED document with one line (700 from a supplier, 305 to a customer). */
async function doc(
  e: AssetEnv,
  o: { type: '700' | '305'; net: number; vat: number; date: string; rule: string; override?: string | null; cat?: string; rateBps?: number }
): Promise<{ doc: string; line: string }> {
  const seq = ++docSeq;
  return u1(e, async (c) => {
    const d = (await c.query<{ id: string }>(
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, supplier_id, customer_id, supplier_doc_no, doc_date,
         posting_date, value_date, vat_period_id, currency_code, amount_before_discount_agorot, doc_discount_agorot,
         rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
       VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$7,$7,$8,'ILS',$9,0,0,$9,$10,$11,0,$12) RETURNING id`,
      [e.f.tenantId, o.type, e.f.series[o.type] ?? null, o.type === '700' ? e.f.suppliers.local1 : null,
       o.type === '305' ? e.f.customers.b2b1 : null, o.type === '700' ? `SYN-C-${seq}` : null, o.date, period(e, o.date),
       o.net, o.vat, o.net + o.vat, e.f.ownerId])).rows[0]!.id;
    const l = (await c.query<{ id: string }>(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
         gl_account_override_id, input_category_override)
       VALUES ($1,$2,1,'2','פריט רכוש סינתטי',10000,$3,0,$4,$5,$6,$7,$8,$9) RETURNING id`,
      [e.f.tenantId, d, o.net * 10_000, o.net, o.rule, o.rateBps ?? (o.vat === 0 ? 0 : 1800), o.vat, o.override ?? null, o.cat ?? null])).rows[0]!.id;
    await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [e.f.tenantId, d, e.f.ownerId]);
    return { doc: d, line: l };
  });
}

let assetSeq = 0;
async function newAsset(
  e: AssetEnv,
  o: { cat: string; cost: number; nonded?: number; inService: string; acquired?: string; rate: number; basis?: string | null;
       regime?: string; num?: number; den?: number; cutover?: boolean; openingAccum?: number; salvage?: number; no?: string }
): Promise<string> {
  const no = o.no ?? `FA-${++assetSeq}`;
  return tier2(e, async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.fixed_assets (tenant_id, asset_no, asset_name, category_id, is_opening_cutover, acquisition_date, in_service_date,
       cost_ex_vat_agorot, non_deductible_vat_capitalized_agorot, acq_vat_deductible_num, acq_vat_deductible_den, acq_input_vat_regime,
       tax_salvage_value_agorot, annual_rate_bps, rate_override_basis, opening_accumulated_depreciation_agorot,
       accumulated_depreciation_agorot, status, created_by)
     VALUES ($1,$2,'נכס סינתטי',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$15,$16,$17) RETURNING id`,
    [e.f.tenantId, no, o.cat, o.cutover ?? false, o.acquired ?? o.inService, o.inService, o.cost, o.nonded ?? 0, o.num ?? 1, o.den ?? 1,
     o.regime ?? 'FULL_DEDUCTIBLE', o.salvage ?? 0, o.rate, o.basis ?? null, o.openingAccum ?? 0, o.cutover ? 'ACTIVE' : 'DRAFT',
     e.f.ownerId])).rows[0]!.id);
}

const addSource = (e: AssetEnv, asset: string, src: { doc: string; line: string }, net: number, nonded = 0, c?: Client) => {
  const run = (k: Client) => k.query(
    `INSERT INTO ledger.fixed_asset_sources (tenant_id, fixed_asset_id, source_document_id, source_document_line_id,
       capitalized_net_agorot, capitalized_non_deductible_vat_agorot) VALUES ($1,$2,$3,$4,$5,$6)`,
    [e.f.tenantId, asset, src.doc, src.line, net, nonded]);
  return c ? run(c) : tier2(e, run);
};

async function activate(e: AssetEnv, asset: string, tok?: string): Promise<void> {
  const t = tok ?? (await mint(e, 'ACTIVATE_FIXED_ASSET', asset));
  await u1(e, (c) => c.query(`SELECT ledger.activate_fixed_asset($1,$2,$3)`, [e.f.tenantId, asset, t]));
}
/** A capitalised 700 line + DRAFT asset + source + activation, in one go. */
async function activeAsset(e: AssetEnv, o: { cost: number; inService: string; rate?: number; cat?: string; docDate?: string }): Promise<string> {
  const src = await doc(e, { type: '700', net: o.cost, vat: rhuN(o.cost * 18, 100), date: o.docDate ?? o.inService,
    rule: e.f.vatRules.input18Equip, override: e.acc.cost });
  const id = await newAsset(e, { cat: o.cat ?? e.cat.equip, cost: o.cost, inService: o.inService, rate: o.rate ?? 1500 });
  await addSource(e, id, src, o.cost);
  await activate(e, id);
  return id;
}
function rhuN(n: number, d: number): number { return Number(rhu(BigInt(n), BigInt(d))); }

const preview = (e: AssetEnv, periodId: string) =>
  u1(e, async (c) => (await one<{ id: string }>(c, `SELECT ledger.preview_depreciation_run($1,$2) AS id`, [e.f.tenantId, periodId])).id);
async function postRun(e: AssetEnv, run: string, tok?: string): Promise<string> {
  const t = tok ?? (await mint(e, 'POST_DEPRECIATION_RUN', run));
  return u1(e, async (c) => (await one<{ je: string }>(c, `SELECT ledger.post_depreciation_run($1,$2,$3) AS je`, [e.f.tenantId, run, t])).je);
}
async function runMonth(e: AssetEnv, month: number, year = 2026): Promise<{ run: string; je: string }> {
  const run = await preview(e, year === 2027 ? e.biz.periods2027[month]! : e.f.periods2026[month]!);
  return { run, je: await postRun(e, run) };
}
async function reverseRun(e: AssetEnv, run: string): Promise<string> {
  const t = await mint(e, 'REVERSE_DEPRECIATION_RUN', run);
  return u1(e, async (c) => (await one<{ je: string }>(c, `SELECT ledger.reverse_depreciation_run($1,$2,$3) AS je`, [e.f.tenantId, run, t])).je);
}
async function dispose(e: AssetEnv, asset: string, date: string, proceeds: number, src: { doc: string; line: string } | null, tok?: string) {
  const t = tok ?? (await mint(e, 'DISPOSE_FIXED_ASSET', asset, { disposal_date: date, proceeds_ex_vat_agorot: proceeds, document_line_id: src?.line ?? null }));
  return u1(e, async (c) => (await one<{ je: string }>(c, `SELECT ledger.dispose_fixed_asset($1,$2,$3,$4,$5,$6,$7) AS je`,
    [e.f.tenantId, asset, date, proceeds, src?.doc ?? null, src?.line ?? null, t])).je);
}

/** Non-reversed depreciation of one asset, per line, ordered. */
const assetLines = (e: AssetEnv, asset: string) => admin(async (c) => (await c.query<{ kind: string; from: string; to: string; amt: string }>(
  `SELECT l.line_kind AS kind, to_char(l.period_from,'YYYY-MM-DD') AS from, to_char(l.period_to,'YYYY-MM-DD') AS to, l.depreciation_agorot AS amt
     FROM ledger.depreciation_lines l LEFT JOIN ledger.depreciation_runs r ON r.tenant_id = l.tenant_id AND r.id = l.depreciation_run_id
    WHERE l.tenant_id = $1 AND l.fixed_asset_id = $2 AND l.reversed_at IS NULL AND (r.id IS NULL OR r.status = 'POSTED')
    ORDER BY l.period_to`, [e.f.tenantId, asset])).rows, e.f.tenantId);
const assetRow = (e: AssetEnv, asset: string) => admin(async (c) => (await c.query<{ status: string; accum: string; through: string | null }>(
  `SELECT status, accumulated_depreciation_agorot AS accum, to_char(depreciated_through,'YYYY-MM-DD') AS through
     FROM ledger.fixed_assets WHERE tenant_id = $1 AND id = $2`, [e.f.tenantId, asset])).rows[0]!, e.f.tenantId);
/** Signed (debit +) POSTED balance of an account, all entry modes (STORNO included). */
const bal = (e: AssetEnv, account: string) => admin(async (c) => Number((await c.query<{ b: string }>(
  `SELECT COALESCE(sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END),0) AS b
     FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
    WHERE jl.tenant_id = $1 AND jl.account_id = $2 AND je.status = 'POSTED'`, [e.f.tenantId, account])).rows[0]!.b), e.f.tenantId);

// ---------------------------------------------------------------------------- fixture
describe('Ring 4 Pack C — PACK_FIXED_ASSETS', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    // dated statutory rate table (global, synthetic codes): equipment 10% until 2025, 15% (max 30%) from 2026
    await admin(async (c) => {
      await c.query(`INSERT INTO ledger.il_statutory_depreciation_rates (rate_code, category_he, is_depreciable, law_citation, is_active) VALUES
        ('SYN_EQUIP','ציוד סינתטי',true,'תקנות פחת — סינתטי',true),
        ('SYN_CAR','רכב פרטי סינתטי',true,'תקנות פחת — סינתטי',true),
        ('SYN_LAND','קרקע סינתטית',false,'פקודת מס הכנסה — סינתטי',true)`);
      await c.query(`INSERT INTO ledger.il_statutory_depreciation_rate_versions (rate_code, effective_from, effective_to, annual_rate_bps, max_accelerated_rate_bps, law_amendment_ref) VALUES
        ('SYN_EQUIP','2020-01-01','2025-12-31',1000,2000,'SYN-2020'),
        ('SYN_EQUIP','2026-01-01',NULL,1500,3000,'SYN-2026'),
        ('SYN_CAR','2020-01-01',NULL,1500,NULL,'SYN-CAR')`);
    });
    const seed = async (vat: string, file: string, name: string, environment: 'LIVE' | 'SANDBOX') => {
      const f = await seedRing4Tenant(DB, { environment, vatId: vat, deductionsFileNo: file, legalName: name });
      return setupEnv(f, await extendForBusiness(DB, f));
    };
    A = await seed('510000011', '910000017', 'חברת רכוש סינתטית א בע"מ', 'SANDBOX');
    B = await seed('510000029', '910000025', 'חברת רכוש סינתטית ב בע"מ', 'LIVE');
    C = await seed('510000037', '910000033', 'חברת רכוש סינתטית ג בע"מ', 'SANDBOX');
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  // ==========================================================================
  it('#30 fixed_asset_sources: one 700 line never capitalised twice (race-tested), blocked VAT capped at the fact, expense-charged and non-EQUIPMENT lines refused', async () => {
    const line = await doc(A, { type: '700', net: 100_000, vat: 18_000, date: '2026-02-10', rule: A.f.vatRules.input18Equip, override: A.acc.cost });
    const x1 = await newAsset(A, { cat: A.cat.equip, cost: 100_000, inService: '2026-02-10', rate: 1500 });
    const x2 = await newAsset(A, { cat: A.cat.equip, cost: 100_000, inService: '2026-02-10', rate: 1500 });
    await addSource(A, x1, line, 100_000);
    // 200,000 > 100,000 across two cards
    await expectPgError(addSource(A, x2, line, 100_000), { code: '23514', msg: /R4C_SOURCE_CAP_EXCEEDED: .*net 100000, capitalised 200000/ });
    await expectPgError(addSource(A, x2, line, 1), { code: '23514', msg: /R4C_SOURCE_CAP_EXCEEDED: .*capitalised 100001/ });
    // an UPDATE that grows an existing source is measured the same way
    await expectPgError(tier2(A, (c) => c.query(`UPDATE ledger.fixed_asset_sources SET capitalized_net_agorot = 100001 WHERE tenant_id = $1 AND fixed_asset_id = $2`,
      [A.f.tenantId, x1])), { code: '23514', msg: /R4C_SOURCE_CAP_EXCEEDED: .*capitalised 100001/ });

    // race: two sessions each capitalise 60,000 of one 100,000 line — the second waits on the source lock, then is refused
    const line2 = await doc(A, { type: '700', net: 100_000, vat: 18_000, date: '2026-02-11', rule: A.f.vatRules.input18Equip, override: A.acc.cost });
    const x3 = await newAsset(A, { cat: A.cat.equip, cost: 60_000, inService: '2026-02-11', rate: 1500 });
    const x4 = await newAsset(A, { cat: A.cat.equip, cost: 60_000, inService: '2026-02-11', rate: 1500 });
    const s1 = await openR3Session(DB, 'il_erp_tier2_draft', A.f.tenantId, null);
    const s2 = await openR3Session(DB, 'il_erp_tier2_draft', A.f.tenantId, null);
    try {
      await addSource(A, x3, line2, 60_000, 0, s1.client);
      const p2 = addSource(A, x4, line2, 60_000, 0, s2.client).then(() => 'OK', (err: { message: string }) => err.message);
      await waitUntilBlocked(DB, s2.pid);
      await s1.client.query('COMMIT');
      expect(await p2).toMatch(/R4C_SOURCE_CAP_EXCEEDED: .*net 100000, capitalised 120000/);
      await s2.client.query('ROLLBACK');
    } finally {
      await s1.client.end();
      await s2.client.end();
    }
    const capped = await admin(async (c) => (await c.query<{ n: string }>(
      `SELECT sum(capitalized_net_agorot) AS n FROM ledger.fixed_asset_sources WHERE tenant_id = $1 AND source_document_line_id = $2`,
      [A.f.tenantId, line2.line])).rows[0]!.n, A.f.tenantId);
    expect(capped).toBe('60000');

    // blocked VAT: 2/3-deductible rule on a 100,000 + 18,000 line -> the fact's non-deductible part is exactly 6,000
    const partial = await doc(A, { type: '700', net: 100_000, vat: 18_000, date: '2026-02-12', rule: A.f.vatRules.input18Reg18TwoThirds,
      override: A.acc.cost, cat: 'EQUIPMENT' });
    const fact = await admin(async (c) => (await c.query<{ nd: string; t: string; ic: string }>(
      `SELECT f.vat_non_deductible_agorot AS nd, f.pcn874_tx_type AS t, f.input_category AS ic
         FROM ledger.journal_vat_facts f JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id
        WHERE f.tenant_id = $1 AND je.source_doc_id = $2`, [A.f.tenantId, partial.doc])).rows[0]!, A.f.tenantId);
    expect(fact).toEqual({ nd: '6000', t: 'T', ic: 'EQUIPMENT' });
    const x5 = await newAsset(A, { cat: A.cat.equip, cost: 100_000, nonded: 6_001, inService: '2026-02-12', rate: 1500, regime: 'PARTIAL_REG18', num: 2, den: 3 });
    await expectPgError(addSource(A, x5, partial, 100_000, 6_001), { code: '23514', msg: /R4C_SOURCE_NONDEDUCTIBLE_CAP: capitalised blocked VAT 6001 exceeds the pro-rata 6000/ });
    // half of the line may carry only half of the blocked VAT (3,000)
    await expectPgError(addSource(A, x5, partial, 50_000, 3_001), { code: '23514', msg: /R4C_SOURCE_NONDEDUCTIBLE_CAP: capitalised blocked VAT 3001 exceeds the pro-rata 3000/ });
    await addSource(A, x5, partial, 50_000, 3_000);

    // a 700 line expensed (rule account, no asset-cost override) is not a capital source
    const expensed = await doc(A, { type: '700', net: 40_000, vat: 7_200, date: '2026-02-13', rule: A.f.vatRules.input18Equip, override: null });
    const x6 = await newAsset(A, { cat: A.cat.equip, cost: 40_000, inService: '2026-02-13', rate: 1500 });
    await expectPgError(addSource(A, x6, expensed, 40_000), { code: '23514', msg: /R4C_SOURCE_NOT_CAPITALIZED/ });
    // charged to the asset account but reported as ordinary inputs (T + OTHER) -> not an EQUIPMENT source
    const other = await doc(A, { type: '700', net: 40_000, vat: 7_200, date: '2026-02-13', rule: A.f.vatRules.input18Full, override: A.acc.cost });
    await expectPgError(addSource(A, x6, other, 40_000), { code: '23514', msg: /R4C_SOURCE_NOT_EQUIPMENT: .*found T\/OTHER/ });
    // activation needs sources that add up to the card's cost
    await expectPgError(activate(A, x5), { code: '23514', msg: /R4C_SOURCES_DO_NOT_MATCH_COST: 1 sources give net 50000 \/ blocked VAT 3000, asset says 100000 \/ 6001/ });
  });

  // ==========================================================================
  it('#31 dated statutory rates: land at 0 only, override needs a basis and stays under the accelerated ceiling, the version in force on the in-service date, tax salvage = 0, pack-owned accounts only', async () => {
    // land
    await expectPgError(tier2(A, (c) => c.query(`UPDATE ledger.asset_categories SET default_annual_rate_bps = 100 WHERE id = $1`, [A.cat.land])),
      { code: '23514', msg: /R4C_LAND_NOT_DEPRECIABLE: rate code SYN_LAND is not depreciable/ });
    await expectPgError(newAsset(A, { cat: A.cat.land, cost: 500_000, inService: '2026-03-01', rate: 100 }),
      { code: '23514', msg: /R4C_LAND_NOT_DEPRECIABLE: SYN_LAND \(קרקע סינתטית\) is not depreciable; annual_rate_bps must be 0, is 100/ });
    await newAsset(A, { cat: A.cat.land, cost: 500_000, inService: '2026-03-01', rate: 0 });
    // override without a basis / above the ceiling (2026 version: 1500, max 3000)
    await expectPgError(newAsset(A, { cat: A.cat.equip, cost: 10_000, inService: '2026-03-01', rate: 2000 }),
      { code: '23514', msg: /R4C_RATE_OVERRIDE_BASIS_REQUIRED: 2000 bps differs from the statutory 1500 bps/ });
    await expectPgError(newAsset(A, { cat: A.cat.equip, cost: 10_000, inService: '2026-03-01', rate: 3001, basis: 'משמרות נוספות — סינתטי' }),
      { code: '23514', msg: /R4C_RATE_ABOVE_MAX_ACCELERATED: 3001 bps exceeds the 3000 bps ceiling of SYN_EQUIP/ });
    await newAsset(A, { cat: A.cat.equip, cost: 10_000, inService: '2026-03-01', rate: 3000, basis: 'משמרות נוספות — סינתטי' });
    // the version in force on the in-service date: 2025 is still 10% (max 20%)
    await expectPgError(newAsset(A, { cat: A.cat.equip, cost: 10_000, inService: '2025-06-01', rate: 1500 }),
      { code: '23514', msg: /R4C_RATE_OVERRIDE_BASIS_REQUIRED: 1500 bps differs from the statutory 1000 bps/ });
    await expectPgError(newAsset(A, { cat: A.cat.equip, cost: 10_000, inService: '2025-06-01', rate: 2500, basis: 'סינתטי' }),
      { code: '23514', msg: /R4C_RATE_ABOVE_MAX_ACCELERATED: 2500 bps exceeds the 2000 bps ceiling/ });
    await newAsset(A, { cat: A.cat.equip, cost: 10_000, inService: '2025-06-01', rate: 1000 });
    await expectPgError(newAsset(A, { cat: A.cat.equip, cost: 10_000, inService: '2019-12-31', acquired: '2019-12-01', rate: 1000 }),
      { code: 'P0002', msg: /R4C_RATE_VERSION_MISSING: no statutory rate version of SYN_EQUIP covers 2019-12-31/ });
    // tax salvage value is always 0
    await expectPgError(newAsset(A, { cat: A.cat.equip, cost: 10_000, inService: '2026-03-01', rate: 1500, salvage: 1 }),
      { code: '23514', msg: /fixed_assets_tax_salvage_value_agorot_check/ });
    // categories may only name pack-ownable accounts of the right class (this is what keeps the 0069 widening narrow)
    const cat = (cost: string, accum: string) => tier2(A, (c) => c.query(
      `INSERT INTO ledger.asset_categories (tenant_id, category_code, category_name, statutory_rate_code, default_annual_rate_bps,
         asset_cost_gl_account_id, accum_depr_gl_account_id, depr_expense_gl_account_id, capital_gain_loss_gl_account_id)
       VALUES ($1,'BAD','רע','SYN_EQUIP',1500,$2,$3,$4,$5)`, [A.f.tenantId, cost, accum, A.acc.depr, A.acc.gainLoss]));
    await expectPgError(cat(A.acc.otherExpense, A.acc.accum), { code: '23514', msg: /R4CD_ACCOUNT_CLASS: asset_cost account .* must be class \{ASSET\}, is EXPENSE/ });
    await expectPgError(cat(A.acc.cost, A.f.accounts.bank), { code: '42501', msg: /R4CD_ACCOUNT_NOT_PACK_OWNABLE: accum_depr account/ });
    await expectPgError(cat(A.acc.cost, A.f.accounts.vatInputEquip), { code: '42501', msg: /R4CD_ACCOUNT_NOT_PACK_OWNABLE: accum_depr account .* role VAT_INPUT_EQUIPMENT/ });
    await expectPgError(cat(A.acc.cost, A.f.accounts.arCustomer), { code: '42501', msg: /R4CD_ACCOUNT_NOT_PACK_OWNABLE: accum_depr account 12001 belongs to another subsystem \(subledger CUSTOMER, role -\)/ });
    await expectPgError(cat(A.acc.cost, A.acc.cost), { code: '23514', msg: /R4C_CATEGORY_ACCOUNTS_DISTINCT/ });
  });

  // ==========================================================================
  it('#32 YTD depreciation: chronological runs, LIFO-only reversal, 12 monthly runs equal the annual charge to the agora (naive monthly rounding would drift 3), no run across 31.12 -> 01.01', async () => {
    const COST = 123_457;
    const p = await activeAsset(A, { cost: COST, inService: '2026-01-15', docDate: '2026-01-10' });
    // state is RPC-only and the activated core is frozen
    await expectPgError(tier2(A, (c) => c.query(`UPDATE ledger.fixed_assets SET accumulated_depreciation_agorot = 1 WHERE id = $1`, [p])),
      { code: '42501', msg: /R4C_ASSET_STATE_RPC_ONLY/ });
    await expectPgError(tier2(A, (c) => c.query(`UPDATE ledger.fixed_assets SET cost_ex_vat_agorot = 123458 WHERE id = $1`, [p])),
      { code: '55000', msg: /R4C_ASSET_CORE_FROZEN/ });
    await expectPgError(tier2(A, (c) => c.query(`UPDATE ledger.asset_categories SET accum_depr_gl_account_id = depr_expense_gl_account_id WHERE id = $1`, [A.cat.equip])),
      { code: '23514', msg: /R4CD_ACCOUNT_CLASS/ });

    const jan = await runMonth(A, 1);
    // March before February
    await expectPgError(preview(A, A.f.periods2026[3]!), { code: '55000', msg: /R4C_RUN_SKIPS_PERIOD: the next depreciation run after 2026-01 must be the following month, not 2026-03/ });
    const feb = await runMonth(A, 2);
    // January while February is posted: LIFO only
    await expectPgError(reverseRun(A, jan.run), { code: '55000', msg: /R4C_REVERSE_NOT_LIFO/ });
    await expectPgError(preview(A, A.f.periods2026[2]!), { code: '55000', msg: /R4C_RUN_NOT_CHRONOLOGICAL/ });
    const storno = await reverseRun(A, feb.run);
    expect(await assetRow(A, p)).toEqual({ status: 'ACTIVE', accum: '1543', through: '2026-01-31' });
    const st = await admin(async (c) => (await c.query<{ mode: string; sign: string; rev: string }>(
      `SELECT entry_mode AS mode, sign_mode AS sign, reverses_entry_id AS rev FROM ledger.journal_entries WHERE tenant_id = $1 AND id = $2`,
      [A.f.tenantId, storno])).rows[0]!, A.f.tenantId);
    expect(st).toEqual({ mode: 'STORNO', sign: 'NEGATIVE', rev: feb.je });
    await expectPgError(reverseRun(A, feb.run), { code: '55000', msg: /R4C_RUN_NOT_POSTED: .* is REVERSED/ });
    await runMonth(A, 2);

    // a preview goes stale when an asset changes under it (a new activation), and posting refuses it
    const marPreview = await preview(A, A.f.periods2026[3]!);
    const marTok = await mint(A, 'POST_DEPRECIATION_RUN', marPreview);
    const q = await activeAsset(A, { cost: 10_000, inService: '2026-03-01' });
    await expectPgError(postRun(A, marPreview, marTok), { code: '55000', msg: /R4C_RUN_PREVIEW_STALE/ });
    for (let m = 3; m <= 12; m++) await runMonth(A, m);

    // exact YTD: every month books target(m) - target(m-1); the year sums to ROUND(cost * 15%) = 18,519
    const target = (m: number) => rhu(BigInt(COST) * 1500n * BigInt(m), 120_000n);
    const expected = Array.from({ length: 12 }, (_, i) => String(target(i + 1) - target(i)));
    const lines = await assetLines(A, p);
    expect(lines.map((l) => l.amt)).toEqual(expected);
    expect(lines.reduce((s, l) => s + Number(l.amt), 0)).toBe(18_519);
    expect(Number(rhu(BigInt(COST) * 1500n, 10_000n))).toBe(18_519);
    expect(12 * Number(rhu(BigInt(COST) * 1500n, 120_000n))).toBe(18_516); // what per-month rounding would have booked
    expect(lines[0]).toMatchObject({ kind: 'PERIODIC_RUN', from: '2026-01-15', to: '2026-01-31', amt: '1543' }); // whole in-service month
    expect(await assetRow(A, p)).toEqual({ status: 'ACTIVE', accum: '18519', through: '2026-12-31' });
    // Q from March: 10 months of 15% of 10,000 = 1,250
    expect((await assetLines(A, q)).reduce((s, l) => s + Number(l.amt), 0)).toBe(1_250);
    // GL = cards (posted + storno netted): expense 18,519 + 1,250, accumulated -(same)
    expect(await bal(A, A.acc.depr)).toBe(19_769);
    expect(await bal(A, A.acc.accum)).toBe(-19_769);

    // no run across 31.12 -> 01.01, no run over a non-REGULAR period
    await expectPgError(withGuard(DB, A.f.tenantId, (c) => c.query(
      `INSERT INTO ledger.depreciation_runs (tenant_id, fiscal_year_id, fiscal_period_id, period_from, period_to)
       VALUES ($1,$2,$3,'2026-12-01','2027-01-31')`, [A.f.tenantId, A.f.fy2026Id, A.f.periods2026[12]])),
      { code: '23514', msg: /depreciation_runs_check/ });
    const adj = await admin(async (c) => (await c.query<{ id: string }>(
      `SELECT id FROM ledger.fiscal_periods WHERE tenant_id = $1 AND fiscal_year_id = $2 AND period_kind = 'ADJUSTMENT'`,
      [A.f.tenantId, A.f.fy2026Id])).rows[0]!.id, A.f.tenantId);
    await expectPgError(preview(A, adj), { code: '22023', msg: /R4C_RUN_PERIOD_NOT_REGULAR/ });
    // an empty month is refused: everything is through December, the next month (Jan 2027) is a new run with
    // a fresh YTD (asset P books January 2027 exactly target(1) again, not a catch-up of 2026)
    const jan27 = await runMonth(A, 1, 2027);
    expect((await assetLines(A, p)).at(-1)).toMatchObject({ from: '2027-01-01', to: '2027-01-31', amt: '1543' });
    expect(jan27.je).toBeTruthy();
  });

  // ==========================================================================
  it('#33 disposal: not before depreciated_through, VAT follows the acquisition regime, proceeds go through ASSET_DISPOSAL_CLEARING and leave advance turnover, Form 1342 drops REVERSED runs and keeps DISPOSAL_PARTIAL across all 13 columns', async () => {
    const e = B;
    const d1 = await activeAsset(e, { cost: 100_000, inService: '2026-01-10', docDate: '2026-01-05' });
    // a private car whose input VAT is blocked (reg. 14): a 0/1-deductible EQUIPMENT rule -> the 700's fact has no VAT line
    const blocked = await admin(async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.vat_rules (tenant_id, rule_code, description, direction, effective_from, statutory_rate_bps,
         deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, default_input_category)
       VALUES ($1,'IN_18_T_BLK14','רכב פרטי — מע"מ חסום (תקנה 14)','INPUT','2024-01-01',1800,0,1,true,'T','EQUIPMENT') RETURNING id`,
      [e.f.tenantId])).rows[0]!.id, e.f.tenantId);
    const carSrc = await doc(e, { type: '700', net: 50_000, vat: 9_000, date: '2026-01-18', rule: blocked, override: e.acc.cost });
    const d2 = await newAsset(e, { cat: e.cat.car, cost: 50_000, nonded: 9_000, inService: '2026-01-20', rate: 1500, regime: 'BLOCKED_REG14',
      num: 0, den: 1, no: 'CAR-1' });
    await expectPgError(addSource(e, d2, carSrc, 50_000, 9_001), { code: '23514', msg: /R4C_SOURCE_NONDEDUCTIBLE_CAP: capitalised blocked VAT 9001 exceeds the pro-rata 9000/ });
    await addSource(e, d2, carSrc, 50_000, 9_000);
    await activate(e, d2);
    for (let m = 1; m <= 3; m++) await runMonth(e, m);
    const apr = await runMonth(e, 4);
    await reverseRun(e, apr.run); // REVERSED: must not reach Form 1342
    expect(await assetRow(e, d1)).toEqual({ status: 'ACTIVE', accum: '3750', through: '2026-03-31' });

    // proceeds invoice: 90,000 + 18% VAT, credited to the clearing account
    const s1 = await doc(e, { type: '305', net: 90_000, vat: 16_200, date: '2026-05-20', rule: e.f.vatRules.output18, override: e.acc.clearing });
    await expectPgError(dispose(e, d1, '2026-03-15', 90_000, s1), { code: '55000', msg: /R4C_DISPOSAL_BEFORE_DEPRECIATED_THROUGH: .*through 2026-03-31/ });
    await expectPgError(dispose(e, d1, '2026-05-20', 89_999, s1), { code: '23514', msg: /R4C_DISPOSAL_PROCEEDS_MISMATCH: proceeds 89999 differ from the invoice line net 90000/ });
    await expectPgError(dispose(e, d1, '2026-05-20', 1_000, null), { code: '23514', msg: /R4C_DISPOSAL_PROCEEDS_WITHOUT_DOC/ });
    const je = await dispose(e, d1, '2026-05-20', 90_000, s1);
    // partial year Apr 1 – May 20: YTD(May) 6,250 - 3,750 = 2,500; NBV 93,750; loss 3,750
    const jl = await admin(async (c) => (await c.query<{ a: string; side: string; amt: string }>(
      `SELECT account_id AS a, side, base_amount_agorot AS amt FROM ledger.journal_lines WHERE tenant_id = $1 AND journal_entry_id = $2 ORDER BY line_no`,
      [e.f.tenantId, je])).rows, e.f.tenantId);
    expect(jl).toEqual([
      { a: e.acc.depr, side: 'DEBIT', amt: '2500' },
      { a: e.acc.accum, side: 'DEBIT', amt: '3750' },
      { a: e.acc.clearing, side: 'DEBIT', amt: '90000' },
      { a: e.acc.gainLoss, side: 'DEBIT', amt: '3750' },
      { a: e.acc.cost, side: 'CREDIT', amt: '100000' },
    ]);
    const jeRow = await admin(async (c) => (await c.query<{ mode: string; ext: string; src: string }>(
      `SELECT entry_mode AS mode, external_ref AS ext, source_system AS src FROM ledger.journal_entries WHERE tenant_id = $1 AND id = $2`, [e.f.tenantId, je])).rows[0]!, e.f.tenantId);
    expect(jeRow).toEqual({ mode: 'ASSET_DISPOSAL', ext: `DISP:${d1}`, src: 'PACK:fixed_assets' });
    expect(await assetRow(e, d1)).toEqual({ status: 'DISPOSED', accum: '6250', through: '2026-05-20' });
    expect((await assetLines(e, d1)).at(-1)).toEqual({ kind: 'DISPOSAL_PARTIAL', from: '2026-04-01', to: '2026-05-20', amt: '2500' });
    // a disposed asset blocks reversing the runs it took part in
    const marRun = await admin(async (c) => (await c.query<{ id: string }>(
      `SELECT id FROM ledger.depreciation_runs WHERE tenant_id = $1 AND fiscal_period_id = $2 AND status = 'POSTED'`, [e.f.tenantId, e.f.periods2026[3]])).rows[0]!.id, e.f.tenantId);
    await expectPgError(reverseRun(e, marRun), { code: '55000', msg: /R4C_REVERSE_BLOCKED_BY_DISPOSAL/ });
    // the same invoice line cannot sell a second asset
    await expectPgError(dispose(e, d2, '2026-05-20', 90_000, s1), { code: '23505', msg: /R4C_DISPOSAL_DOC_LINE_USED/ });

    // the blocked-VAT car sold with 18% VAT -> refused; a revenue-account invoice -> refused; exempt + clearing -> accepted
    const s2 = await doc(e, { type: '305', net: 30_000, vat: 5_400, date: '2026-05-20', rule: e.f.vatRules.output18, override: e.acc.clearing });
    await expectPgError(dispose(e, d2, '2026-05-20', 30_000, s2), { code: '23514', msg: /R4C_DISPOSAL_VAT_REGIME: input VAT on CAR-1 was blocked \(reg\. 14\); its sale is VAT-exempt, not 1800 bps/ });
    const s4 = await doc(e, { type: '305', net: 10_000, vat: 1_800, date: '2026-05-21', rule: e.f.vatRules.output18, override: null });
    await expectPgError(dispose(e, d2, '2026-05-21', 10_000, s4), { code: '23514', msg: /R4C_DISPOSAL_NOT_VIA_CLEARING/ });
    const exempt = await admin(async (c) => (await c.query<{ id: string }>(
      `SELECT id FROM ledger.vat_rules WHERE tenant_id = $1 AND rule_code = 'OUT_0_S'`, [e.f.tenantId])).rows[0]!.id, e.f.tenantId);
    const s3 = await doc(e, { type: '305', net: 30_000, vat: 0, date: '2026-05-22', rule: exempt, override: e.acc.clearing, rateBps: 0 });
    const je2 = await dispose(e, d2, '2026-05-22', 30_000, s3);
    // car (59,000): Jan–Mar YTD 2,213 before; YTD(May) 3,688 - 2,213 = 1,475 partial; NBV 55,312 -> loss 25,312
    const car = await admin(async (c) => (await c.query<{ side: string; amt: string }>(
      `SELECT side, base_amount_agorot AS amt FROM ledger.journal_lines WHERE tenant_id = $1 AND journal_entry_id = $2 ORDER BY line_no`,
      [e.f.tenantId, je2])).rows, e.f.tenantId);
    expect(car).toEqual([
      { side: 'DEBIT', amt: '1475' }, { side: 'DEBIT', amt: '2213' }, { side: 'DEBIT', amt: '30000' },
      { side: 'DEBIT', amt: '25312' }, { side: 'CREDIT', amt: '59000' },
    ]);
    // clearing: s1 and s3 are cleared, s2 (never used) still sits there
    expect(await bal(e, e.acc.clearing)).toBe(-30_000);

    // income-tax advance for May 2026: only s4's 10,000 is turnover (s1, s2, s3 credited the clearing account)
    await u1(e, (c) => c.query(`INSERT INTO ledger.tenant_tax_advance_rates (tenant_id, effective_from, advance_mode, rate_bps, ita_notice_ref)
      VALUES ($1,'2026-01-01','PERCENT_OF_TURNOVER',250,'ITA-SYN-C')`, [e.f.tenantId]));
    await u1(e, (c) => c.query(`SELECT ledger.lock_vat_period($1,'202605',$2)`, [e.f.tenantId, e.f.ownerId]));
    const advTok = await t3(DB, e.f, (c) => issueApprovalToken(c, e.f.tenantId, 'POST_TAX_ADVANCE_ACCRUAL', e.f.u3Id, e.f.periods2026[5]!), e.f.keys.u3);
    const adv = await u1(e, async (c) => (await one<{ id: string }>(c, `SELECT ledger.post_tax_advance_accrual($1,'202605',0,$2) AS id`, [e.f.tenantId, advTok])).id);
    const sp = await admin(async (c) => (await c.query<{ t: string; a: string }>(
      `SELECT calculated_turnover_base_agorot AS t, amount_due_agorot AS a FROM ledger.statutory_tax_payments WHERE tenant_id = $1 AND id = $2`,
      [e.f.tenantId, adv])).rows[0]!, e.f.tenantId);
    expect(sp).toEqual({ t: '10000', a: '250' });

    // Form 1342 for 2026 — all 13 spec columns, exact agorot
    const form = await withRole(DB, 'il_erp_cpa_auditor', e.f.tenantId, async (c) => (await c.query(
      `SELECT * FROM ledger.read_form_1342_fixed_assets($1, 2026)`, [e.f.tenantId])).rows);
    const n = (v: number | null) => (v === null ? null : String(v));
    expect(form).toEqual([
      { category_he: 'רכב פרטי סינתטי', statutory_rate_code: 'SYN_CAR', asset_no: 'CAR-1', asset_name: 'נכס סינתטי', acquisition_date: expect.any(Date),
        original_cost_agorot: n(59_000), additions_in_year_agorot: n(59_000), disposals_original_cost_agorot: n(59_000), annual_rate_bps: 1500,
        opening_accum_depr_agorot: n(0), current_year_depr_agorot: n(3_688), disposal_accum_depr_removed_agorot: n(3_688),
        closing_accum_depr_agorot: n(0), closing_nbv_agorot: n(0), disposal_proceeds_agorot: n(30_000), capital_gain_loss_agorot: n(-25_312) },
      { category_he: 'ציוד סינתטי', statutory_rate_code: 'SYN_EQUIP', asset_no: expect.stringMatching(/^FA-/), asset_name: 'נכס סינתטי', acquisition_date: expect.any(Date),
        original_cost_agorot: n(100_000), additions_in_year_agorot: n(100_000), disposals_original_cost_agorot: n(100_000), annual_rate_bps: 1500,
        opening_accum_depr_agorot: n(0), current_year_depr_agorot: n(6_250), disposal_accum_depr_removed_agorot: n(6_250),
        closing_accum_depr_agorot: n(0), closing_nbv_agorot: n(0), disposal_proceeds_agorot: n(90_000), capital_gain_loss_agorot: n(-3_750) },
    ]);
    // the reversed April run is not in Form 1342: D1 shows 6,250, not 7,500
  });

  // ==========================================================================
  it('#39 tokens: another action\'s token, a replayed token, self-approval and an amount changed after signing are all refused; a refused call leaves the token unconsumed', async () => {
    const e = B;
    const src = await doc(e, { type: '700', net: 20_001, vat: 3_600, date: '2026-06-01', rule: e.f.vatRules.input18Equip, override: e.acc.cost });
    const e1 = await newAsset(e, { cat: e.cat.equip, cost: 20_000, inService: '2026-06-01', rate: 1500 });
    await addSource(e, e1, src, 20_000);
    const e2 = await newAsset(e, { cat: e.cat.equip, cost: 1, inService: '2026-06-01', rate: 1500 });
    await addSource(e, e2, src, 1);

    // amount changed after the approver signed: U3 signs E1 at 20,000, then the card and its source move to 19,999
    const signed = await mint(e, 'ACTIVATE_FIXED_ASSET', e1);
    await tier2(e, async (c) => {
      await c.query(`UPDATE ledger.fixed_asset_sources SET capitalized_net_agorot = 19999 WHERE fixed_asset_id = $1`, [e1]);
      await c.query(`UPDATE ledger.fixed_assets SET cost_ex_vat_agorot = 19999 WHERE id = $1`, [e1]);
    });
    await expectPgError(activate(e, e1, signed), { code: '42501', msg: /R4CD_TOKEN_PAYLOAD_MISMATCH/ });
    const consumed = (tok: string) => admin(async (c) => (await c.query<{ c: Date | null }>(
      `SELECT consumed_at AS c FROM ledger.approval_tokens WHERE tenant_id = $1 AND id = $2`, [e.f.tenantId, tok])).rows[0]!.c, e.f.tenantId);
    expect(await consumed(signed)).toBeNull();
    // the same token on another asset: target mismatch
    await expectPgError(activate(e, e2, signed), { code: '42501', msg: /R3_TOKEN_TARGET_MISMATCH/ });
    // approved by the acting user himself
    const self = await t3(DB, e.f, async (c) => {
      const p = (await c.query<{ p: Buffer }>(`SELECT ledger.pack_cd_token_payload($1,'ACTIVATE_FIXED_ASSET',$2) AS p`, [e.f.tenantId, e1])).rows[0]!.p;
      return (await c.query<{ id: string }>(`INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
        VALUES ($1,'ACTIVATE_FIXED_ASSET',$2,$3,$4, now() + INTERVAL '1 hour') RETURNING id`, [e.f.tenantId, e1, p, e.f.ownerId])).rows[0]!.id;
    });
    await expectPgError(activate(e, e1, self), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    // fresh signature over the current state -> accepted; replaying it -> refused
    const ok = await mint(e, 'ACTIVATE_FIXED_ASSET', e1);
    await activate(e, e1, ok);
    expect(await consumed(ok)).not.toBeNull();
    await expectPgError(activate(e, e1, ok), { code: '42501', msg: /R3_TOKEN_REPLAY/ });

    // a POST_PAYROLL_BATCH token handed to dispose_fixed_asset()
    const payroll = await t3(DB, e.f, (c) => issueApprovalToken(c, e.f.tenantId, 'POST_PAYROLL_BATCH', e.f.u3Id, e1), e.f.keys.u3);
    await expectPgError(dispose(e, e1, '2026-06-30', 0, null, payroll), { code: '42501', msg: /R3_TOKEN_ACTION_MISMATCH/ });
    // a disposal signed for 30.06 and called for 29.06 -> payload mismatch, token kept; the signed call then succeeds
    const wo = await mint(e, 'DISPOSE_FIXED_ASSET', e1, { disposal_date: '2026-06-30', proceeds_ex_vat_agorot: 0, document_line_id: null });
    await expectPgError(dispose(e, e1, '2026-06-29', 0, null, wo), { code: '42501', msg: /R4CD_TOKEN_PAYLOAD_MISMATCH/ });
    expect(await consumed(wo)).toBeNull();
    await dispose(e, e1, '2026-06-30', 0, null, wo);
    expect((await assetRow(e, e1)).status).toBe('WRITTEN_OFF');
    await expectPgError(dispose(e, e1, '2026-06-30', 0, null, wo), { code: '55000', msg: /R4C_ASSET_NOT_ACTIVE: .* is WRITTEN_OFF/ });
    // a random digest (not what the server computes) is refused even with the right action and target
    const forged = await t3(DB, e.f, (c) => issueApprovalToken(c, e.f.tenantId, 'ACTIVATE_FIXED_ASSET', e.f.u3Id, e2), e.f.keys.u3);
    await expectPgError(activate(e, e2, forged), { code: '42501', msg: /R4CD_TOKEN_PAYLOAD_MISMATCH/ });
  });

  // ==========================================================================
  it('#41 (Pack C part) Cutover 1.1: cutover asset cards vs the period-0 opening GL — a 0.01 ILS gap blocks seal_migration(), 0.00 seals; no cutover asset after the seal', async () => {
    const e = C;
    expect(await admin(async (c) => (await c.query<{ s: Date | null }>(`SELECT migration_sealed_at AS s FROM ledger.tenants WHERE id = $1`, [e.f.tenantId])).rows[0]!.s, e.f.tenantId)).toBeNull();
    await newAsset(e, { cat: e.cat.equip, cost: 50_000, inService: '2024-03-01', rate: 1000, cutover: true, openingAccum: 20_000, no: 'OPEN-1' });
    // a cutover card can only be created ACTIVE as a cutover card; a normal card cannot start ACTIVE
    await expectPgError(tier2(e, (c) => c.query(
      `INSERT INTO ledger.fixed_assets (tenant_id, asset_no, asset_name, category_id, acquisition_date, in_service_date, cost_ex_vat_agorot,
         annual_rate_bps, status, created_by) VALUES ($1,'SNEAK','x',$2,'2026-01-01','2026-01-01',1000,1500,'ACTIVE',$3)`,
      [e.f.tenantId, e.cat.equip, e.f.ownerId])), { code: '42501', msg: /R4C_ASSET_STATE_RPC_ONLY/ });

    const batch = await admin(async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
       VALUES ($1,'LEGACY_131','opening.zip',$2,'UTF8',$3) RETURNING id`, [e.f.tenantId, crypto.randomBytes(32), e.f.ownerId])).rows[0]!.id, e.f.tenantId);
    const opening = (lines: Array<[string, 'DEBIT' | 'CREDIT', number]>) => admin((c) => c.query(
      `SELECT * FROM ledger.import_journal_entry($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7)`,
      [e.f.tenantId, batch, e.f.fy2026Id, e.f.periods2026[0], JSON.stringify({ posting_date: '2026-01-01', entry_mode: 'GENERAL', description: 'יתרות פתיחה סינתטיות' }),
       JSON.stringify(lines.map(([a, s, v], i) => ({ line_no: i + 1, account_id: a, side: s, base_amount_agorot: v }))), e.f.ownerId]), e.f.tenantId);
    // OPENING_800: cost 50,000 but accumulated depreciation 199.99 ILS instead of 200.00
    await opening([[e.acc.cost, 'DEBIT', 50_000], [e.acc.accum, 'CREDIT', 19_999], [e.f.accounts.retainedEarnings, 'CREDIT', 30_001]]);
    const seal = () => admin((c) => c.query(`SELECT ledger.seal_migration($1,$2)`, [e.f.tenantId, e.f.ownerId]), e.f.tenantId);
    await expectPgError(seal(), { code: '23514', msg: /R4C_CUTOVER_GAP: account 1519 opens at -19999 agorot, cutover assets claim -20000/ });
    await opening([[e.f.accounts.retainedEarnings, 'DEBIT', 1], [e.acc.accum, 'CREDIT', 1]]);
    await seal();
    expect(await admin(async (c) => (await c.query<{ s: Date | null }>(`SELECT migration_sealed_at AS s FROM ledger.tenants WHERE id = $1`, [e.f.tenantId])).rows[0]!.s, e.f.tenantId)).not.toBeNull();
    await expectPgError(newAsset(e, { cat: e.cat.equip, cost: 1_000, inService: '2024-03-01', rate: 1000, cutover: true, no: 'OPEN-2' }),
      { code: '55000', msg: /R4C_CUTOVER_AFTER_SEAL/ });
  });
});
