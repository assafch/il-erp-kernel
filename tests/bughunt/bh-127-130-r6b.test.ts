// BH-130 (migration 0910): in PERIODIC stock mode ledger.post_stock_count reads no GL role (it writes no entry), and the
//   seal list of PACK_INVENTORY_COMMERCE PERIODIC holds only the roles a PERIODIC posting reads
//   (INVENTORY_NON_BONDED, GRNI_CLEARING, INVENTORY_CHANGE_PERIODIC). PERPETUAL keeps its list.
// BH-127 (0911): the automatic seal of the first LIVE posting runs the role check of ledger.seal_migration and refuses
//   with the same code and text (MIGRATION_SEAL_ROLE_MISSING).
// BH-128 (0912): the cheque endorsement guard takes the threshold row in force on the Israeli date, in every session
//   time zone (the limit decides which refusal an endorsed cheque without names gets); no ledger function body reads
//   the session date.
// BH-129 is a test defect: tests/bughunt/bh-89-90-91-lost-connection-and-length.test.ts stops and checks its children.
// Every test seeds its own tenants and rows. 100% synthetic data. No test depends on the clock or the session zone:
// the BH-128 test picks, in SQL, a session zone whose date differs from the Israeli date of the same transaction.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { adminTx, bal, doc, newItem, s4, seedPackA, type PackAFixture } from '../ring4/pack-a-harness.js';
import { issueApprovalToken, t3, withR3 } from '../ring4/db-harness.js';
import { admin, createApiKey } from '../layer6/l6-harness.js';
import { ilId } from '../helpers/il-id.js';
import { inRequest, type Key, refusal } from './bhfix5-harness.js';
import { toProblemError } from '../../src/layer5/errors.js';

const DB = 'bh_fix7_r6b_bh127_130';
const PERPETUAL = { inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERPETUAL' };
const PERIODIC = { inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERIODIC' };
let seq = 0;
let acctNo = 9600;
let countSeq = 0;

interface T { f: PackAFixture; env: 'LIVE' | 'SANDBOX'; owner: Key }

/** a pack-A tenant of its own, NOT sealed by the harness, and an owner INTEGRATION key */
async function tenant(env: 'LIVE' | 'SANDBOX', settings: Record<string, unknown> = PERPETUAL): Promise<T> {
  const n = String(++seq).padStart(2, '0');
  const f = await seedPackA(DB, { environment: env, vatId: ilId(`519620${n}`), deductionsFileNo: ilId(`919620${n}`),
    legalName: `חברת חתימה סינתטית ${n} בע"מ` }, settings, true);
  const owner = await createApiKey(DB, { tenantId: f.tenantId, env }, f.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  // a cycle count needs an assessor notice on the pack row (fixture set-up, as tests/ring4/pack-a-inventory-ops does)
  await adminTx(DB, f.tenantId, (c) => c.query(
    `UPDATE ledger.tenant_enabled_packs SET cycle_count_assessor_notice_ref = 'SYN-CYC-R6B', cycle_count_notice_date = '2026-01-01'
      WHERE tenant_id = $1 AND pack_code = 'PACK_INVENTORY_COMMERCE'`, [f.tenantId]));
  return { f, env, owner };
}

const q = <R = Record<string, unknown>>(sql: string, args: unknown[] = []) =>
  admin(DB, async (c) => (await c.query(sql, args)).rows as R[]);
const as = <R>(t: T, role: string, fn: (c: Client) => Promise<R>) => inRequest(DB, t.owner, role, fn);
const holder = async (t: T, role: string) =>
  (await q<{ id: string }>(`SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND system_role = $2`, [t.f.tenantId, role]))[0]?.id ?? null;
/** the admin fixture takes a role away (test set-up only: the superuser is not a client tier role) */
const dropRole = (t: T, role: string) => adminTx(DB, t.f.tenantId, (c) =>
  c.query(`UPDATE ledger.gl_accounts SET system_role = NULL WHERE tenant_id = $1 AND system_role = $2`, [t.f.tenantId, role]));
/** a new EXPENSE / DEBIT account gets the role through the cut-over writer (only before the seal) */
async function giveExpenseRole(t: T, role: string): Promise<string> {
  const id = await as(t, 'il_erp_tier3_post', async (c) =>
    (await c.query<{ id: string }>(`INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side,
       subledger_kind, trial_balance_code, trial_balance_desc) VALUES ($1,$2,'חשבון סינתטי','EXPENSE','DEBIT','GENERAL','100','סינתטי') RETURNING id`,
      [t.f.tenantId, String(++acctNo)])).rows[0]!.id);
  await as(t, 'il_erp_tier3_post', (c) => c.query(`SELECT ledger.assign_account_system_role($1, $2, $3)`, [t.f.tenantId, id, role]));
  return id;
}
const seal = (t: T) => as(t, 'il_erp_tier3_post', (c) => c.query(`SELECT ledger.seal_migration($1, $2, $3)`, [t.f.tenantId, t.f.ownerId, t.owner.id]));
const sealed = async (t: T) => (await q<{ s: boolean }>(`SELECT migration_sealed_at IS NOT NULL s FROM ledger.tenants WHERE id = $1`, [t.f.tenantId]))[0]!.s;
const requiredRoles = async (t: T) => (await q<{ system_role: string; needed_by: string }>(
  `SELECT * FROM ledger._seal_required_roles($1)`, [t.f.tenantId]));
const postedEntries = async (t: T) => Number((await q<{ n: string }>(
  `SELECT count(*) n FROM ledger.journal_entries WHERE tenant_id = $1 AND status = 'POSTED'`, [t.f.tenantId]))[0]!.n);

/** a cycle count of one item in the main warehouse, locked for review and verified by the owner */
async function verifiedCount(t: T, item: string, countedQty: number): Promise<string> {
  const f = t.f;
  const t2 = <R>(fn: (c: Client) => Promise<R>) => withR3(DB, 'il_erp_tier2_draft', f.tenantId, null, fn);
  const cnt = await t2(async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.stock_counts (tenant_id, count_no, count_kind, fiscal_year_id, balance_sheet_date, count_date, warehouse_id,
       counted_by, status)
     VALUES ($1,$2,'CYCLE_COUNT',$3,'2026-12-31','2026-08-01',$4,$5,'COUNTING') RETURNING id`,
    [f.tenantId, `SYN-R6B-${++countSeq}`, f.fy2026Id, f.pa.wh.main, f.operatorId])).rows[0]!.id);
  const sheet = await t2(async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.stock_count_sheets (tenant_id, stock_count_id, sheet_no, location_desc, counter_names)
     VALUES ($1,$2,1,'מדף סינתטי','סופר סינתטי') RETURNING id`, [f.tenantId, cnt])).rows[0]!.id);
  await t2((c) => c.query(
    `INSERT INTO ledger.stock_count_lines (tenant_id, stock_count_id, sheet_id, line_no, item_id, condition_code, counted_qty_scaled4)
     VALUES ($1,$2,$3,1,$4,'GOOD',$5)`, [f.tenantId, cnt, sheet, item, s4(countedQty)]));
  await t3(DB, f, (c) => c.query(`SELECT ledger.lock_stock_count_for_review($1,$2)`, [f.tenantId, cnt]));
  await t2((c) => c.query(`UPDATE ledger.stock_counts SET verified_by = $2 WHERE id = $1`, [cnt, f.ownerId]));
  return cnt;
}
async function postCount(t: T, cnt: string): Promise<string | null> {
  const f = t.f;
  const tok = await t3(DB, f, (c) => issueApprovalToken(c, f.tenantId, 'POST_STOCK_COUNT', f.u3Id, cnt), f.keys.u3);
  return t3(DB, f, async (c) => (await c.query<{ je: string | null }>(`SELECT ledger.post_stock_count($1,$2,$3) je`,
    [f.tenantId, cnt, tok])).rows[0]!.je);
}
const countRow = async (cnt: string) => (await q<{ status: string; je: string | null }>(
  `SELECT status, adjustment_je_id je FROM ledger.stock_counts WHERE id = $1`, [cnt]))[0]!;

describe('BH-127 / BH-128 / BH-130 — periodic count reads no cost role, the automatic seal checks the roles, Israeli date in the cheque guard', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  // ---------------------------------------------------------------------------------------------------------- BH-130
  it('BH-130: PERIODIC — a count with a valued variance posts with no shrinkage, cost-of-sales or inventory role; it writes no entry', async () => {
    const t = await tenant('SANDBOX', PERIODIC);
    const item = await newItem(DB, t.f);
    await doc(DB, t.f, { type: '800', date: '2026-01-05', lines: [{ item, qty: 7, price: 100, wh: t.f.pa.wh.main }] });
    for (const role of ['INVENTORY_SHRINKAGE_ADJ', 'COGS_DEFAULT', 'INVENTORY_SCRAP_EXPENSE', 'INVENTORY_BONDED']) await dropRole(t, role);
    const before = await postedEntries(t);

    // a shortage (value leaves the stock) and, on a second item, a count-in (value enters the stock)
    const short = await verifiedCount(t, item, 6);
    expect(await postCount(t, short)).toBeNull();
    expect(await countRow(short)).toEqual({ status: 'POSTED', je: null });
    expect(await bal(DB, t.f, item, t.f.pa.wh.main)).toEqual({ onHand: s4(6), reserved: 0 });

    const item2 = await newItem(DB, t.f);
    await doc(DB, t.f, { type: '800', date: '2026-01-05', lines: [{ item: item2, qty: 3, price: 100, wh: t.f.pa.wh.main }] });
    const over = await verifiedCount(t, item2, 4);
    expect(await postCount(t, over)).toBeNull();
    expect(await countRow(over)).toEqual({ status: 'POSTED', je: null });
    expect(await bal(DB, t.f, item2, t.f.pa.wh.main)).toEqual({ onHand: s4(4), reserved: 0 });

    const mv = await q<{ kind: string; qty: string; je: string | null }>(`SELECT movement_kind kind, qty_delta_scaled4::text qty, cogs_je_id je
      FROM ledger.inventory_movements WHERE tenant_id = $1 AND stock_count_id = ANY($2::uuid[]) ORDER BY qty_delta_scaled4`,
      [t.f.tenantId, [short, over]]);
    expect(mv).toEqual([{ kind: 'STOCK_COUNT_ADJ_840', qty: String(-s4(1)), je: null }, { kind: 'STOCK_COUNT_ADJ_840', qty: String(s4(1)), je: null }]);
    expect(await postedEntries(t)).toBe(before);
  });

  it('BH-130: PERIODIC — the seal list is the three roles a periodic posting reads; the tenant seals without the two cost roles', async () => {
    const t = await tenant('SANDBOX', PERIODIC);
    const req = await requiredRoles(t);
    expect(req.map((r) => r.system_role)).toEqual(['INVENTORY_NON_BONDED', 'GRNI_CLEARING', 'INVENTORY_CHANGE_PERIODIC']);
    expect([...new Set(req.map((r) => r.needed_by))]).toEqual(['PACK_INVENTORY_COMMERCE PERIODIC']);
    // the fixture holds an active BONDED warehouse: a periodic posting reads no bonded inventory account
    expect((await q(`SELECT 1 FROM ledger.warehouses WHERE tenant_id = $1 AND valuation_pool = 'BONDED' AND is_active`, [t.f.tenantId])).length).toBe(1);
    for (const role of ['INVENTORY_SHRINKAGE_ADJ', 'COGS_DEFAULT', 'INVENTORY_BONDED']) await dropRole(t, role);

    // each of the three is still needed
    for (const role of ['INVENTORY_NON_BONDED', 'GRNI_CLEARING', 'INVENTORY_CHANGE_PERIODIC']) {
      const account = (await holder(t, role))!;
      await dropRole(t, role);
      const e = await refusal(seal(t));
      expect([role, e.code]).toEqual([role, 'P0001']);
      expect(e.message).toMatch(new RegExp(`^MIGRATION_SEAL_ROLE_MISSING: PACK_INVENTORY_COMMERCE PERIODIC needs an active account with system role ${role};`));
      expect(await sealed(t)).toBe(false);
      await as(t, 'il_erp_tier3_post', (c) => c.query(`SELECT ledger.assign_account_system_role($1, $2, $3)`, [t.f.tenantId, account, role]));
    }
    await seal(t);
    expect(await sealed(t)).toBe(true);
    expect([await holder(t, 'INVENTORY_SHRINKAGE_ADJ'), await holder(t, 'COGS_DEFAULT')]).toEqual([null, null]);
  });

  it('BH-130: PERPETUAL — the seal still needs the shrinkage and cost-of-sales roles, and a count still reads its accounts', async () => {
    const t = await tenant('SANDBOX');
    const roles = (await requiredRoles(t)).map((r) => r.system_role);
    expect(roles).toEqual(['INVENTORY_NON_BONDED', 'COGS_DEFAULT', 'GRNI_CLEARING', 'INVENTORY_SHRINKAGE_ADJ',
      'INVENTORY_NRV_WRITEDOWN', 'FX_DIFF', 'INVENTORY_BONDED']);
    for (const role of ['COGS_DEFAULT', 'INVENTORY_SHRINKAGE_ADJ']) {
      const account = (await holder(t, role))!;
      await dropRole(t, role);
      const e = await refusal(seal(t));
      expect(e.message).toMatch(new RegExp(`^MIGRATION_SEAL_ROLE_MISSING: PACK_INVENTORY_COMMERCE PERPETUAL needs an active account with system role ${role};`));
      expect(await sealed(t)).toBe(false);
      await as(t, 'il_erp_tier3_post', (c) => c.query(`SELECT ledger.assign_account_system_role($1, $2, $3)`, [t.f.tenantId, account, role]));
    }
    // a perpetual count with a valued variance posts to the shrinkage account; without the role it is refused
    const item = await newItem(DB, t.f);
    await doc(DB, t.f, { type: '800', date: '2026-01-05', lines: [{ item, qty: 7, price: 100, wh: t.f.pa.wh.main }] });
    const shrink = (await holder(t, 'INVENTORY_SHRINKAGE_ADJ'))!;
    await dropRole(t, 'INVENTORY_SHRINKAGE_ADJ');
    const cnt = await verifiedCount(t, item, 6);
    const e = await refusal(postCount(t, cnt));
    expect([e.code, e.message]).toEqual(['P0001', 'INV_GL_ROLE_UNMAPPED: tenant has no active INVENTORY_SHRINKAGE_ADJ account']);
    expect((await countRow(cnt)).status).toBe('LOCKED_FOR_REVIEW');
    await as(t, 'il_erp_tier3_post', (c) => c.query(`SELECT ledger.assign_account_system_role($1, $2, $3)`, [t.f.tenantId, shrink, 'INVENTORY_SHRINKAGE_ADJ']));
    const je = await postCount(t, cnt);
    expect(je).not.toBeNull();
    const lines = await q<{ a: string; side: string; amt: string }>(`SELECT account_id a, side, base_amount_agorot::text amt
      FROM ledger.journal_lines WHERE tenant_id = $1 AND journal_entry_id = $2 ORDER BY side DESC`, [t.f.tenantId, je]);
    expect(lines).toEqual([{ a: shrink, side: 'DEBIT', amt: '100' }, { a: t.f.r4Accounts.inventoryNonBonded, side: 'CREDIT', amt: '100' }]);
  });

  // ---------------------------------------------------------------------------------------------------------- BH-127
  it('BH-127: the first LIVE posting of a tenant that lacks a pack role is refused like the seal; with the role it posts and seals', async () => {
    const t = await tenant('LIVE');
    expect(await sealed(t)).toBe(false);
    const nrv = (await holder(t, 'INVENTORY_NRV_WRITEDOWN'))!;
    await dropRole(t, 'INVENTORY_NRV_WRITEDOWN');
    const before = await postedEntries(t);
    const item = t.f.pa.items.a;
    const receipt = () => doc(DB, t.f, { type: '600', date: '2026-03-02', lines: [{ item, qty: 4, price: 2_500 }] });

    // the explicit seal names the role ...
    const viaSeal = await refusal(seal(t));
    expect(viaSeal.message).toMatch(/^MIGRATION_SEAL_ROLE_MISSING: PACK_INVENTORY_COMMERCE PERPETUAL needs an active account with system role INVENTORY_NRV_WRITEDOWN;/);
    // ... and the first live posting (a 600 receipt posts a pack entry) is refused with the same code and text
    const viaPost = await refusal(receipt());
    expect([viaPost.code, viaPost.message]).toEqual(['P0001', viaSeal.message]);
    const p = toProblemError(viaPost);
    expect([p.status, p.code]).toEqual([422, 'MIGRATION_SEAL_ROLE_MISSING']);
    expect(await sealed(t)).toBe(false);
    expect(await postedEntries(t)).toBe(before);
    expect((await q(`SELECT 1 FROM ledger.documents WHERE tenant_id = $1 AND status <> 'DRAFT'`, [t.f.tenantId])).length).toBe(0);

    // the tenant is still open: the writer gives the role back, the posting goes through and seals the tenant
    await as(t, 'il_erp_tier3_post', (c) => c.query(`SELECT ledger.assign_account_system_role($1, $2, $3)`, [t.f.tenantId, nrv, 'INVENTORY_NRV_WRITEDOWN']));
    const ok = await receipt();
    expect(ok.status).toBe('FINALIZED');
    expect(await sealed(t)).toBe(true);
    expect(await postedEntries(t)).toBeGreaterThan(before);

    // a sealed tenant: a later posting runs no role check (the seal is the gate; no path adds a role after it)
    await dropRole(t, 'INVENTORY_NRV_WRITEDOWN');
    expect((await receipt()).status).toBe('FINALIZED');
  });

  it('BH-127: a SANDBOX tenant is never sealed by a posting, so a missing role does not stop its postings', async () => {
    const t = await tenant('SANDBOX');
    await dropRole(t, 'INVENTORY_NRV_WRITEDOWN');
    const ok = await doc(DB, t.f, { type: '600', date: '2026-03-02', lines: [{ item: t.f.pa.items.a, qty: 1, price: 2_500 }] });
    expect(ok.status).toBe('FINALIZED');
    expect(await sealed(t)).toBe(false);
  });

  it('BH-127 catalog: only ledger.seal_migration and ledger._post_entry_internal set the seal time, and both call the one role check', async () => {
    const writers = await q<{ f: string; checks: boolean }>(`SELECT p.proname f, p.prosrc ~ 'ledger\\._seal_assert_roles\\(' checks
      FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace AND p.prosrc ~* 'SET\\s+migration_sealed_at\\s*=' ORDER BY 1`);
    expect(writers).toEqual([{ f: '_post_entry_internal', checks: true }, { f: 'seal_migration', checks: true }]);
    // the helper is kernel-internal: no client tier role may execute it
    const acl = await q<{ r: string }>(`SELECT r.rolname r FROM pg_roles r
      WHERE r.rolname LIKE 'il\\_erp\\_%' AND r.rolname NOT IN ('il_erp_guard', 'il_erp_owner')
        AND has_function_privilege(r.rolname, 'ledger._seal_assert_roles(uuid)', 'EXECUTE')`);
    expect(acl).toEqual([]);
  });

  // ---------------------------------------------------------------------------------------------------------- BH-128
  it('BH-128: the endorsement guard uses the threshold row in force on the Israeli date when the session date differs', async () => {
    const t = await tenant('SANDBOX');
    const c = new Client({ connectionString: adminDbUrl(DB) });
    await c.connect();
    try {
      // one transaction: now() is fixed, so the Israeli date and the session dates below cannot move during the test
      await c.query('BEGIN');
      const z = (await c.query<{ il: string; zone: string; other: string }>(`
        SELECT il::text, zone, (now() AT TIME ZONE zone)::date::text other
          FROM (SELECT (now() AT TIME ZONE 'Asia/Jerusalem')::date il) i,
               LATERAL (SELECT zone FROM unnest(ARRAY['Etc/GMT+12', 'Pacific/Kiritimati']) zone
                         WHERE (now() AT TIME ZONE zone)::date <> i.il LIMIT 1) x`)).rows[0]!;
      expect(z.other).not.toBe(z.il);

      // the DEALER_ANY rows: until yesterday and from tomorrow 1,000,000; on the Israeli date only: $1
      const setToday = async (limit: number) => {
        await c.query(`DELETE FROM ledger.cash_law_thresholds WHERE deal_party_kind = 'DEALER_ANY'`);
        await c.query(`INSERT INTO ledger.cash_law_thresholds (deal_party_kind, effective_from, effective_to, max_cash_agorot, endorsement_limit_agorot)
          VALUES ('DEALER_ANY', '2022-08-01', $1::date - 1, 600000, 1000000),
                 ('DEALER_ANY', $1::date, $1::date, 600000, $2),
                 ('DEALER_ANY', $1::date + 1, NULL, 600000, 1000000)`, [z.il, limit]);
      };
      let chequeNo = 71000;
      /**
       * An endorsed incoming cheque written by the posting role; `named` = with endorser and endorsee name and id.
       * Answer: null = accepted, else the refusal: the guard's code CASH_LAW_ENDORSEMENT_OVER_10K (the amount is above
       * the limit in force and a name or id is missing) or the table constraint chk_checks_endorsement_identity (the
       * guard let it through; the constraint asks every endorsed cheque for the four fields).
       */
      const endorsed = async (zone: string, baseAgorot: number, named = false): Promise<string | null> => {
        await c.query('SAVEPOINT s');
        try {
          await c.query(`SELECT set_config('TimeZone', $1, true)`, [zone]);
          await c.query('SET LOCAL ROLE il_erp_tier3_post');
          await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.f.tenantId]);
          await c.query(`INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
               issuer_name, payee_name_specified, payee_name, is_non_negotiable, endorsement_count,
               endorser_name, endorser_id, endorsee_name, endorsee_id, amount_minor, base_agorot, due_date, status, customer_id)
             VALUES ($1,'INCOMING',12,610,'123450',$2,'מושך סינתטי',true,'מוטב סינתטי בע"מ',false,1,$5,$6,'נסב סינתטי',$7,$3,$3,'2026-07-01','IN_DRAWER',$4)`,
            [t.f.tenantId, String(++chequeNo), baseAgorot, t.f.customers.b2b1,
             named ? 'מסב סינתטי' : null, named ? ilId('51962090') : null, ilId('51962091')]);
          return null;
        } catch (e) {
          const err = e as { message: string; constraint?: string };
          return err.constraint ?? err.message.split(':')[0]!;
        } finally {
          await c.query('ROLLBACK TO SAVEPOINT s');
          await c.query('RESET ROLE');
        }
      };

      for (const zone of [z.zone, 'Asia/Jerusalem', 'UTC']) {
        // today's limit is higher than its neighbours: 1,200,000 is under it (the guard passes), 5,000,100 is over it
        await setToday(5_000_000);
        expect([zone, 'high', await endorsed(zone, 1_200_000)]).toEqual([zone, 'high', 'chk_checks_endorsement_identity']);
        expect([zone, 'high', await endorsed(zone, 5_000_100)]).toEqual([zone, 'high', 'CASH_LAW_ENDORSEMENT_OVER_10K']);
        // today's limit is lower than its neighbours: 800,000 is over it, 500,000 is at it (the guard passes)
        await setToday(500_000);
        expect([zone, 'low', await endorsed(zone, 800_000)]).toEqual([zone, 'low', 'CASH_LAW_ENDORSEMENT_OVER_10K']);
        expect([zone, 'low', await endorsed(zone, 500_000)]).toEqual([zone, 'low', 'chk_checks_endorsement_identity']);
        // a fully named endorsement is accepted above every limit
        expect([zone, 'named', await endorsed(zone, 5_000_100, true)]).toEqual([zone, 'named', null]);
      }
    } finally {
      await c.query('ROLLBACK').catch(() => undefined);
      await c.end();
    }
    // the transaction was rolled back: the shared threshold table is as the migrations left it
    expect(await q(`SELECT effective_from::text f, effective_to t, endorsement_limit_agorot::text l FROM ledger.cash_law_thresholds
      WHERE deal_party_kind = 'DEALER_ANY'`)).toEqual([{ f: '2022-08-01', t: null, l: '1000000' }]);
  });

  it('BH-128 catalog: no ledger function body reads the session date or the session year (one stated placeholder)', async () => {
    const hits = await q<{ f: string; line: string }>(`
      SELECT p.proname f, btrim(m[1]) line
        FROM pg_proc p, regexp_matches(p.prosrc,
          '([^\\n]*(current_date|localtimestamp|localtime|current_time\\M|\\(\\)\\s*::\\s*date|\\(\\)\\s*::\\s*timestamp\\M(?!tz)|current_timestamp\\s*::\\s*date'
          || '|_at\\)?\\s*::\\s*date|extract\\s*\\(\\s*(year|month|day|doy|dow|isodow|week|quarter|hour)\\s+from\\s+(now\\(\\)|current_timestamp|clock_timestamp\\(\\))\\s*\\)'
          || '|to_char\\s*\\(\\s*(now\\(\\)|current_timestamp|clock_timestamp\\(\\))\\s*,|date_trunc\\s*\\(\\s*''[a-z]+''\\s*,\\s*(now\\(\\)|current_timestamp)\\s*\\))[^\\n]*)', 'gi') m
       WHERE p.pronamespace = 'ledger'::regnamespace AND p.prokind IN ('f', 'p')
       ORDER BY 1, 2`);
    // ledger.r4_register_consumer_cancellation inserts CURRENT_DATE only as a placeholder for a NOT NULL column: the
    // BEFORE INSERT trigger tg_consumer_cancellation_set_deadline overwrites it from cancellation_received_at in Asia/Jerusalem
    expect(hits.map((h) => h.f)).toEqual(['r4_register_consumer_cancellation']);
    expect(hits[0]!.line).toMatch(/CURRENT_DATE \/\* replaced by tg_consumer_cancellation_set_deadline \*\//);
    const trg = await q<{ src: string }>(`SELECT prosrc src FROM pg_proc WHERE pronamespace = 'ledger'::regnamespace
      AND proname = 'tg_consumer_cancellation_set_deadline'`);
    expect(trg[0]!.src).toMatch(/NEW\.refund_deadline_date\s*:=/);
    expect(trg[0]!.src).toMatch(/Asia\/Jerusalem/);
  });
});
