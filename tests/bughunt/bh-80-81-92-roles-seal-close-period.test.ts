// BH-80 (migration 0790): gl_accounts.system_role is written only by the guarded writers. A client tier role cannot set,
//   move or clear a role by a direct UPDATE or INSERT, on a sealed or an unsealed tenant.
// BH-81 (0791): a PERPETUAL inventory tenant can get COGS_DEFAULT (and the other PERPETUAL roles) through
//   ledger.assign_account_system_role; ledger.seal_migration refuses a PERPETUAL tenant without them; an unmapped role
//   is a 422 domain refusal (INV_GL_ROLE_UNMAPPED), not a 404.
// BH-92 (0792): ledger.close_period never lowers a period status (CLOSED -> SOFT_CLOSED); a table guard lets only
//   ledger.reopen_period (with a console approval) and the year-end re-close lower gl_status.
// Every test seeds its own tenants. 100% synthetic data.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Client, Pool } from 'pg';
import { createFreshTestDatabase, createDraftJE, dropTestDatabase } from '../ring1/db-harness.js';
import { adminTx, doc, seedPackA, type PackAFixture } from '../ring4/pack-a-harness.js';
import { admin, createApiKey, createConsoleSession, createUser, gatewayPool, mintToken } from '../layer6/l6-harness.js';
import { ilId } from '../helpers/il-id.js';
import { inRequest, type Key, refusal } from './bhfix5-harness.js';
import { toProblemError } from '../../src/layer5/errors.js';

const DB = 'il_erp_bh80_81_92_test';
const PERPETUAL = { inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERPETUAL' };
const PERIODIC = { inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERIODIC' };
let seq = 0;
let pool: Pool;

interface T { f: PackAFixture; env: 'LIVE' | 'SANDBOX'; owner: Key }

/** a pack-A tenant of its own (LIVE = sealed by the harness, SANDBOX = unsealed) and an owner INTEGRATION key */
async function tenant(env: 'LIVE' | 'SANDBOX', settings: Record<string, unknown> = PERPETUAL): Promise<T> {
  const n = String(++seq).padStart(2, '0');
  const f = await seedPackA(DB, { environment: env, vatId: ilId(`519780${n}`), deductionsFileNo: ilId(`919780${n}`),
    legalName: `חברת תפקידים סינתטית ${n} בע"מ` }, settings, env === 'SANDBOX');
  const owner = await createApiKey(DB, { tenantId: f.tenantId, env }, f.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  return { f, env, owner };
}

const q = <R = Record<string, unknown>>(sql: string, args: unknown[] = []) =>
  admin(DB, async (c) => (await c.query(sql, args)).rows as R[]);
const as = <R>(t: T, role: string, fn: (c: Client) => Promise<R>, key: Key = t.owner) => inRequest(DB, key, role, fn);
const roleOf = async (id: string) => (await q<{ r: string | null }>(`SELECT system_role r FROM ledger.gl_accounts WHERE id = $1`, [id]))[0]!.r;
const holder = async (t: T, role: string) =>
  (await q<{ id: string }>(`SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND system_role = $2`, [t.f.tenantId, role]))[0]?.id ?? null;
const roleAudits = async (t: T) => Number((await q<{ n: string }>(`SELECT count(*) n FROM ledger.audit_events
  WHERE tenant_id = $1 AND event_type = 'GL_ACCOUNT_SYSTEM_ROLE_ASSIGNED'`, [t.f.tenantId]))[0]!.n);
/** a new GENERAL account inserted by the posting role (no system_role column) */
const newAccount = (t: T, no: string, cls: string, side: string) => as(t, 'il_erp_tier3_post', async (c) =>
  (await c.query<{ id: string }>(`INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side,
     subledger_kind, trial_balance_code, trial_balance_desc) VALUES ($1,$2,'חשבון סינתטי',$3,$4,'GENERAL','100','סינתטי') RETURNING id`,
    [t.f.tenantId, no, cls, side])).rows[0]!.id);
/** the admin fixture takes a role away (test set-up only: the superuser is not a client tier role) */
const dropRole = (t: T, role: string) => adminTx(DB, t.f.tenantId, (c) =>
  c.query(`UPDATE ledger.gl_accounts SET system_role = NULL WHERE tenant_id = $1 AND system_role = $2`, [t.f.tenantId, role]));
const assign = (t: T, account: string, role: string) => as(t, 'il_erp_tier3_post', (c) =>
  c.query(`SELECT ledger.assign_account_system_role($1, $2, $3)`, [t.f.tenantId, account, role]));
const seal = (t: T) => as(t, 'il_erp_tier3_post', (c) => c.query(`SELECT ledger.seal_migration($1, $2, $3)`, [t.f.tenantId, t.f.ownerId, t.owner.id]));
const sealed = async (t: T) => (await q<{ s: boolean }>(`SELECT migration_sealed_at IS NOT NULL s FROM ledger.tenants WHERE id = $1`, [t.f.tenantId]))[0]!.s;

/** every role the gateway login may SET ROLE to: the client tier roles */
let clientRoles: string[] = [];
/** the one LIVE tenant of the database (one LIVE tenant per database), sealed at seed time; tests use their own accounts in it */
let live: T;

describe('BH-80 / BH-81 / BH-92 — system roles only through the writers, the PERPETUAL roles and the seal, no period lowering', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    pool = gatewayPool(DB, 4);
    clientRoles = (await q<{ r: string }>(`SELECT r.rolname r FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid
      JOIN pg_roles u ON u.oid = m.member WHERE u.rolname = 'il_erp_gateway' ORDER BY 1`)).map((x) => x.r);
    live = await tenant('LIVE');
  }, 300_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  // ---------------------------------------------------------------------------------------------------------- BH-80
  it('BH-80 catalog: no client tier role may INSERT or UPDATE gl_accounts.system_role; TIER3 keeps the other columns', async () => {
    expect(clientRoles).toContain('il_erp_tier3_post');
    const priv = await q<{ r: string; ins: boolean; upd: boolean }>(`SELECT r,
        has_column_privilege(r, 'ledger.gl_accounts', 'system_role', 'INSERT') ins,
        has_column_privilege(r, 'ledger.gl_accounts', 'system_role', 'UPDATE') upd
      FROM unnest($1::text[]) r ORDER BY r`, [clientRoles]);
    expect(priv.filter((p) => p.ins || p.upd)).toEqual([]);
    const keep = (await q<{ c: string }>(`SELECT a.attname c FROM pg_attribute a
      WHERE a.attrelid = 'ledger.gl_accounts'::regclass AND a.attnum > 0 AND NOT a.attisdropped AND a.attname <> 'system_role'
        AND NOT (has_column_privilege('il_erp_tier3_post', 'ledger.gl_accounts', a.attname, 'INSERT')
             AND has_column_privilege('il_erp_tier3_post', 'ledger.gl_accounts', a.attname, 'UPDATE'))`));
    expect(keep).toEqual([]);
  });

  it('BH-80: a direct UPDATE or INSERT with a role is refused on every client tier role, sealed and unsealed; the writer still works before the seal', async () => {
    const open = await tenant('SANDBOX');
    const done = live;
    expect([await sealed(open), await sealed(done)]).toEqual([false, true]);
    for (const t of [open, done]) {
      const vatOut = (await holder(t, 'VAT_OUTPUT'))!;
      const free = await newAccount(t, '9801', 'ASSET', 'DEBIT');
      const before = await roleAudits(t);
      for (const role of clientRoles) {
        const tries: Array<[string, (c: Client) => Promise<unknown>]> = [
          ['set', (c) => c.query(`UPDATE ledger.gl_accounts SET system_role = 'ASSET_DISPOSAL_CLEARING' WHERE tenant_id = $1 AND id = $2`, [t.f.tenantId, free])],
          ['clear', (c) => c.query(`UPDATE ledger.gl_accounts SET system_role = NULL WHERE tenant_id = $1 AND id = $2`, [t.f.tenantId, vatOut])],
          ['insert', (c) => c.query(`INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side,
             subledger_kind, system_role, trial_balance_code, trial_balance_desc)
             VALUES ($1,'9802','חשבון סינתטי','ASSET','DEBIT','GENERAL','ASSETS_UNDER_CONSTRUCTION','100','סינתטי')`, [t.f.tenantId])],
        ];
        for (const [what, fn] of tries) {
          const e = await refusal(as(t, role, fn));
          expect([role, what, e.code]).toEqual([role, what, '42501']);
        }
      }
      expect([await roleOf(free), await roleOf(vatOut), await roleAudits(t)]).toEqual([null, 'VAT_OUTPUT', before]);
      // ordinary account maintenance by the posting role still works
      await as(t, 'il_erp_tier3_post', (c) => c.query(`UPDATE ledger.gl_accounts SET account_name = 'שם סינתטי חדש', form_6111_code = NULL
        WHERE tenant_id = $1 AND id = $2`, [t.f.tenantId, free]));
      expect((await q<{ n: string }>(`SELECT account_name n FROM ledger.gl_accounts WHERE id = $1`, [free]))[0]!.n).toBe('שם סינתטי חדש');
    }
    // the writer: before the seal it assigns (with its audit event); after the seal it refuses
    const cogs = await newAccount(open, '9803', 'COGS', 'DEBIT');
    await dropRole(open, 'COGS_DEFAULT');
    const before = await roleAudits(open);
    await assign(open, cogs, 'COGS_DEFAULT');
    expect([await roleOf(cogs), await roleAudits(open)]).toEqual(['COGS_DEFAULT', before + 1]);
    const late = await newAccount(done, '9803', 'COGS', 'DEBIT');
    expect((await refusal(assign(done, late, 'INVENTORY_SHRINKAGE_ADJ'))).message).toMatch(/^MIGRATION_WINDOW_SEALED/);
  });

  it('BH-80: the history VAT writer assigns a VAT role before the seal only, to a balance-sheet account, with its audit event', async () => {
    const open = await tenant('SANDBOX');
    const done = live;
    const vat = (t: T, account: string, role: string) => as(t, 'il_erp_tier3_post', (c) =>
      c.query(`SELECT ledger.assign_history_vat_role($1, $2, $3)`, [t.f.tenantId, account, role]));
    await dropRole(open, 'VAT_INPUT_IMPORT_OTHER');
    const liab = await newAccount(open, '9811', 'LIABILITY', 'CREDIT');
    const rev = await newAccount(open, '9812', 'REVENUE', 'CREDIT');
    expect((await refusal(vat(open, rev, 'VAT_INPUT_IMPORT_OTHER'))).message).toMatch(/^SYSTEM_ROLE_CLASS_MISMATCH/);
    expect((await refusal(vat(open, liab, 'VAT_OUTPUT'))).message).toMatch(/^SYSTEM_ROLE_TAKEN/);
    expect((await refusal(vat(open, liab, 'COGS_DEFAULT'))).message).toMatch(/^SYSTEM_ROLE_NOT_ASSIGNABLE/);
    await vat(open, liab, 'VAT_INPUT_IMPORT_OTHER');
    expect(await roleOf(liab)).toBe('VAT_INPUT_IMPORT_OTHER');
    expect((await q<{ d: { source: string; system_role: string } }>(`SELECT payload d FROM ledger.audit_events
      WHERE tenant_id = $1 AND event_type = 'GL_ACCOUNT_SYSTEM_ROLE_ASSIGNED' AND entity_id = $2`, [open.f.tenantId, liab]))
      .map((r) => [r.d.system_role, r.d.source])).toEqual([['VAT_INPUT_IMPORT_OTHER', 'HISTORY_LOAD']]);
    await dropRole(done, 'VAT_INPUT_IMPORT_OTHER');
    const late = await newAccount(done, '9813', 'LIABILITY', 'CREDIT');
    expect((await refusal(vat(done, late, 'VAT_INPUT_IMPORT_OTHER'))).message).toMatch(/^MIGRATION_WINDOW_SEALED/);
  });

  // ---------------------------------------------------------------------------------------------------------- BH-81
  it('BH-81: PERPETUAL without COGS_DEFAULT — the sale is a 422 INV_GL_ROLE_UNMAPPED, the seal refuses; the writer assigns COGS_DEFAULT, then both pass', async () => {
    const t = await tenant('SANDBOX');
    await dropRole(t, 'COGS_DEFAULT');
    const item = t.f.pa.items.a;
    await doc(DB, t.f, { type: '600', date: '2026-03-02', lines: [{ item, qty: 4, price: 2_500 }] });
    const sale = () => doc(DB, t.f, { type: '305', date: '2026-03-03', lines: [{ item, qty: 1, price: 9_000 }] });

    const e = await refusal(sale());
    expect([e.code, e.message]).toEqual(['P0001', 'INV_GL_ROLE_UNMAPPED: tenant has no active COGS_DEFAULT account']);
    const p = toProblemError(e);
    expect([p.status, p.code]).toEqual([422, 'INV_GL_ROLE_UNMAPPED']);

    const s = await refusal(seal(t));
    expect(s.code).toBe('P0001');
    expect(s.message).toMatch(/^MIGRATION_SEAL_ROLE_MISSING: .*COGS_DEFAULT/);
    expect(toProblemError(s).status).toBe(422);
    expect(await sealed(t)).toBe(false);

    // class rule of the writer: COGS or EXPENSE, debit side, GENERAL
    const asset = await newAccount(t, '9821', 'ASSET', 'DEBIT');
    const revenue = await newAccount(t, '9822', 'REVENUE', 'CREDIT');
    for (const bad of [asset, revenue]) expect((await refusal(assign(t, bad, 'COGS_DEFAULT'))).message).toMatch(/^SYSTEM_ROLE_CLASS_MISMATCH/);
    const cogs = await newAccount(t, '9823', 'COGS', 'DEBIT');
    await assign(t, cogs, 'COGS_DEFAULT');

    const ok = await sale();
    const cogsLines = await q<{ side: string; amt: string }>(`SELECT jl.side, jl.base_amount_agorot::text amt
      FROM ledger.journal_entries je JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
      WHERE je.tenant_id = $1 AND je.source_doc_id = $2 AND jl.account_id = $3`, [t.f.tenantId, ok.docId, cogs]);
    expect(cogsLines).toEqual([{ side: 'DEBIT', amt: '2500' }]);
    await seal(t);
    expect(await sealed(t)).toBe(true);
  });

  it('BH-81: the other PERPETUAL roles are assignable with their class rules; a PERIODIC tenant seals without COGS_DEFAULT (BH-130)', async () => {
    const t = await tenant('SANDBOX');
    for (const role of ['INVENTORY_SHRINKAGE_ADJ', 'INVENTORY_SCRAP_EXPENSE', 'INVENTORY_NRV_WRITEDOWN', 'INVENTORY_BONDED', 'FX_DIFF']) await dropRole(t, role);
    const exp = async (no: string) => newAccount(t, no, 'EXPENSE', 'DEBIT');
    const rules: Array<[string, string, string]> = [
      ['INVENTORY_SHRINKAGE_ADJ', await exp('9831'), await newAccount(t, '9841', 'LIABILITY', 'CREDIT')],
      ['INVENTORY_SCRAP_EXPENSE', await exp('9832'), await newAccount(t, '9842', 'ASSET', 'DEBIT')],
      ['INVENTORY_NRV_WRITEDOWN', await exp('9833'), await newAccount(t, '9843', 'REVENUE', 'CREDIT')],
      ['INVENTORY_BONDED', await newAccount(t, '9834', 'ASSET', 'DEBIT'), await newAccount(t, '9844', 'EXPENSE', 'DEBIT')],
      ['FX_DIFF', await newAccount(t, '9835', 'REVENUE', 'CREDIT'), await newAccount(t, '9845', 'ASSET', 'DEBIT')],
    ];
    for (const [role, good, bad] of rules) {
      expect([role, (await refusal(assign(t, bad, role))).message.split(':')[0]]).toEqual([role, 'SYSTEM_ROLE_CLASS_MISMATCH']);
      await assign(t, good, role);
      expect(await roleOf(good)).toBe(role);
    }
    // the cut-over writer still does not assign a VAT role (the history VAT writer does)
    expect((await refusal(assign(t, await newAccount(t, '9846', 'LIABILITY', 'CREDIT'), 'VAT_OUTPUT'))).message).toMatch(/^SYSTEM_ROLE_NOT_ASSIGNABLE/);

    // 0910 (BH-130): a PERIODIC tenant needs no COGS_DEFAULT: ledger.post_stock_count reads it only in PERPETUAL mode.
    // (Under 0871 this test expected MIGRATION_SEAL_ROLE_MISSING here; the PERPETUAL tenant above still needs the role.)
    const periodic = await tenant('SANDBOX', PERIODIC);
    await dropRole(periodic, 'COGS_DEFAULT');
    expect(await sealed(periodic)).toBe(false);
    await seal(periodic);
    expect(await sealed(periodic)).toBe(true);
    // the cut-over writer still assigns the role on a COGS account of a tenant that is not sealed
    const open = await tenant('SANDBOX', PERIODIC);
    await dropRole(open, 'COGS_DEFAULT');
    const cogs = await newAccount(open, '9847', 'COGS', 'DEBIT');
    await assign(open, cogs, 'COGS_DEFAULT');
    expect(await roleOf(cogs)).toBe('COGS_DEFAULT');
  });

  // ---------------------------------------------------------------------------------------------------------- BH-92
  it('BH-92: close_period never moves CLOSED back to SOFT_CLOSED (owner key and posting key); ADJUSTING stays refused; forward moves work', async () => {
    const t = await tenant('SANDBOX');
    const bookkeeper = await createApiKey(DB, { tenantId: t.f.tenantId, env: t.env }, t.f.u3Id, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    const close = (key: Key, period: string, to: string) => as(t, 'il_erp_tier3_post', (c) =>
      c.query(`SELECT ledger.close_period($1,$2,$3,$4,NULL)`, [t.f.tenantId, period, to, t.f.ownerId]), key);
    const gl = async (period: string) => (await q<{ s: string }>(`SELECT gl_status s FROM ledger.fiscal_periods WHERE id = $1`, [period]))[0]!.s;
    const p13 = t.f.periods2025[13]!;
    const adjusting = () => as(t, 'il_erp_tier3_post', async (c) => {
      const j = await createDraftJE(c, { tenantId: t.f.tenantId, fyId: t.f.fy2025Id, fpId: p13, postingDate: '2025-12-31', createdBy: t.f.ownerId,
        entryMode: 'ADJUSTING', lines: [{ accountId: t.f.accounts.expense, side: 'DEBIT', amount: 4_242n },
          { accountId: t.f.accounts.accruedLiab, side: 'CREDIT', amount: 4_242n }] });
      return c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.f.tenantId, j.jeId, t.f.ownerId]);
    });

    await close(t.owner, p13, 'CLOSED');
    expect(await gl(p13)).toBe('CLOSED');
    const audits = async () => Number((await q<{ n: string }>(`SELECT count(*) n FROM ledger.audit_events WHERE tenant_id = $1 AND entity_id = $2`,
      [t.f.tenantId, p13]))[0]!.n);
    const n0 = await audits();
    for (const key of [t.owner, bookkeeper]) {
      const e = await refusal(close(key, p13, 'SOFT_CLOSED'));
      expect(e.code).toBe('P0001');
      expect(e.message).toMatch(/^PERIOD_STATUS_REGRESSION: /);
      expect(toProblemError(e).status).toBe(422);
      expect(await gl(p13)).toBe('CLOSED');
    }
    expect(await audits()).toBe(n0);
    expect((await refusal(adjusting())).message).toMatch(/closed/i);

    // a same-status call works as before; the forward moves work
    await close(t.owner, p13, 'CLOSED');
    const [a, b] = [t.f.periods2026[2]!, t.f.periods2026[3]!];
    await close(t.owner, a, 'SOFT_CLOSED');
    await close(bookkeeper, a, 'SOFT_CLOSED');
    await close(bookkeeper, a, 'CLOSED');
    await close(t.owner, b, 'CLOSED');
    expect([await gl(p13), await gl(a), await gl(b)]).toEqual(['CLOSED', 'CLOSED', 'CLOSED']);
  });

  it('BH-92 table guard: no role lowers gl_status by a direct UPDATE (client roles, il_erp_guard without a reopen approval); the admin fixture still can', async () => {
    const t = await tenant('SANDBOX');
    const p = t.f.periods2026[5]!;
    await as(t, 'il_erp_tier3_post', (c) => c.query(`SELECT ledger.close_period($1,$2,'CLOSED',$3,NULL)`, [t.f.tenantId, p, t.f.ownerId]));
    for (const role of clientRoles) {
      for (const to of ['SOFT_CLOSED', 'OPEN']) {
        const e = await refusal(as(t, role, (c) => c.query(`UPDATE ledger.fiscal_periods SET gl_status = $2 WHERE id = $1`, [p, to])));
        expect([role, to, e.code]).toEqual([role, to, '42501']);
      }
    }
    // the definer role itself (as inside any SECURITY DEFINER function): refused without a REOPEN_PERIOD approval
    for (const to of ['SOFT_CLOSED', 'OPEN']) {
      const e = await refusal(adminTx(DB, t.f.tenantId, async (c) => {
        await c.query('SET LOCAL ROLE il_erp_guard');
        await c.query(`UPDATE ledger.fiscal_periods SET gl_status = $2 WHERE id = $1`, [p, to]);
      }));
      expect([e.code, e.message.split(':')[0]]).toEqual(['42501', 'PERIOD_STATUS_LOWER_REFUSED']);
    }
    expect((await q<{ s: string }>(`SELECT gl_status s FROM ledger.fiscal_periods WHERE id = $1`, [p]))[0]!.s).toBe('CLOSED');
    // the superuser fixture (tests, migrations) is not a client role
    await adminTx(DB, t.f.tenantId, (c) => c.query(`UPDATE ledger.fiscal_periods SET gl_status = 'OPEN' WHERE id = $1`, [p]));
    expect((await q<{ s: string }>(`SELECT gl_status s FROM ledger.fiscal_periods WHERE id = $1`, [p]))[0]!.s).toBe('OPEN');
  });

  it('BH-92 keep: reopen_period with a console approval reopens a CLOSED period; the year-end close and re-close still pass', async () => {
    const t = await tenant('SANDBOX');
    const approverId = await createUser(DB, { tenantId: t.f.tenantId }, 'BOOKKEEPER', 'apprv');
    const p = t.f.periods2026[7]!;
    await as(t, 'il_erp_tier3_post', (c) => c.query(`SELECT ledger.close_period($1,$2,'CLOSED',$3,NULL)`, [t.f.tenantId, p, t.f.ownerId]));
    const previewId = (await as(t, 'il_erp_tier3_post', (c) =>
      c.query<{ r: { preview_id: string } }>(`SELECT ledger.reopen_period_approval_preview($1) r`, [p]))).rows[0]!.r.preview_id;
    const session = await createConsoleSession(DB, { tenantId: t.f.tenantId, env: t.env }, approverId, { mfa: 'WEBAUTHN' });
    const tok = await mintToken(pool, session, previewId);
    await as(t, 'il_erp_tier3_post', (c) => c.query(`SELECT ledger.reopen_period($1,$2,$3,$4)`, [t.f.tenantId, p, t.f.ownerId, tok]));
    expect((await q<{ s: string }>(`SELECT gl_status s FROM ledger.fiscal_periods WHERE id = $1`, [p]))[0]!.s).toBe('OPEN');

    // year-end close of 2025, then a re-close: the CLOSING period goes CLOSED -> SOFT_CLOSED -> CLOSED inside close_fiscal_year
    const closeYear = () => as(t, 'il_erp_tier3_post', (c) =>
      c.query(`SELECT * FROM ledger.close_fiscal_year($1,$2,$3)`, [t.f.tenantId, t.f.fy2025Id, t.f.ownerId]));
    await closeYear();
    await closeYear();
    expect((await q<{ s: string }>(`SELECT gl_status s FROM ledger.fiscal_periods WHERE id = $1`, [t.f.periods2025[14]!]))[0]!.s).toBe('CLOSED');
  });
});
