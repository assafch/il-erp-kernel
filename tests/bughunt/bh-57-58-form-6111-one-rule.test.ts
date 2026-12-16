// BH-57 / BH-58 (migration 0770): the Form 6111 report had two effective-code rules.
//   ledger.v_form_6111_report(date, date) (0671): a balance-sheet account took its side code when set, else form_6111_code,
//     with no BANK rule, so a bank overdraft with no credit-side code netted into the asset code with no error (BH-57).
//   the CPA view ledger.v_form_6111_report (0660): COALESCE(side code, form_6111_code) for EVERY class, so an expense with
//     only a debit-side code showed as MAPPED while the function refused it (BH-58).
// Rule (spec 05 §6 report 3 and test 34; ring 1 spec gl_accounts): a bank account in credit is short-term credit, so it
// needs form_6111_code_credit (no fallback); the side codes belong to balance-sheet accounts; an unmapped account gives
// 422 FORM_6111_UNMAPPED_ACCOUNT. 0770 puts the rule in ONE function, ledger.form_6111_effective_code(...), and both
// paths call it.
// Test: a matrix of synthetic accounts (every class x every subledger kind x every code combination x both balance
// signs). The view must give each account the code of an independent oracle; the function must give the oracle's
// per-code totals for the mapped accounts and refuse with the oracle's count for the unmapped ones.
// Synthetic data only: seeded synthetic tenants, made-up account numbers, made-up amounts.
import crypto from 'node:crypto';
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { toProblemError } from '../../src/layer5/errors.js';
import { ilId } from '../helpers/il-id.js';
import {
  adminDbUrl, createFreshTestDatabase, dropTestDatabase, seedSyntheticTenant, type TenantFixture, withRoleTx,
} from '../ring1/db-harness.js';

const DB = 'il_erp_bh57_58_6111_one_rule';
const CLASSES = ['ASSET', 'LIABILITY', 'EQUITY', 'REVENUE', 'COGS', 'EXPENSE'] as const;
const KINDS = ['GENERAL', 'CUSTOMER', 'SUPPLIER', 'BANK', 'CREDIT_CARD', 'CASH_BOX', 'FIXED_ASSET', 'EMPLOYEE'] as const;
type Cls = typeof CLASSES[number];
type Kind = typeof KINDS[number];
/** the base code per class (distinct, so that a wrong pick shows in the per-code totals); one debit-side and one credit-side code */
const BASE: Record<Cls, string> = { ASSET: '7210', LIABILITY: '8210', EQUITY: '8510', REVENUE: '1020', COGS: '1310', EXPENSE: '3020' };
const DR = '7320';
const CR = '8120';
const BS = new Set<Cls>(['ASSET', 'LIABILITY', 'EQUITY']);

/** the oracle: the rule of the brief, written apart from the SQL */
function oracle(cls: Cls, kind: Kind, amount: number, base: string | null, dr: string | null, cr: string | null): string | null {
  if (!BS.has(cls)) return base;
  if (amount < 0 && kind === 'BANK') return cr;
  if (amount < 0) return cr ?? base;
  if (amount > 0) return dr ?? base;
  return base;
}

interface Acct { no: string; cls: Cls; kind: Kind; base: string | null; dr: string | null; cr: string | null; amount: number; code: string | null; id?: string }

/** every class x kind x code combination x sign; amounts distinct and non-zero */
function matrix(): Acct[] {
  const out: Acct[] = [];
  let i = 0;
  for (const cls of CLASSES) for (const kind of KINDS) for (let combo = 0; combo < 8; combo++) for (const sign of [1, -1]) {
    i++;
    const base = combo & 1 ? BASE[cls] : null;
    const dr = combo & 2 ? DR : null;
    const cr = combo & 4 ? CR : null;
    const amount = sign * (10_000 + i * 37);
    out.push({ no: `Z${String(i).padStart(4, '0')}`, cls, kind, base, dr, cr, amount, code: oracle(cls, kind, amount, base, dr, cr) });
  }
  return out;
}

const ALL = matrix();
const MAPPED = ALL.filter((a) => a.code !== null);
const UNMAPPED = ALL.filter((a) => a.code === null);
let M: TenantFixture;   // the mapped accounts
let U: TenantFixture;   // the unmapped accounts (the function refuses the whole year there)
let S: TenantFixture;   // the two cases of the bug report

async function admin<X>(fn: (c: Client) => Promise<X>): Promise<X> {
  const c = new Client({ connectionString: adminDbUrl(DB) });
  await c.connect();
  try { return await fn(c); } finally { await c.end(); }
}

async function load(T: TenantFixture, accts: Acct[]): Promise<void> {
  await admin(async (c) => {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [T.tenantId]);
    for (const a of accts) {
      a.id = (await c.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind,
           trial_balance_code, trial_balance_desc, form_6111_code, form_6111_code_debit, form_6111_code_credit, default_currency,
           allow_manual_posting, counterparty_unregistered)
         VALUES ($1, $2, $3, $4, $5, $6, '690', 'סינתטי', $7, $8, $9, 'ILS', true, $10) RETURNING id`,
        [T.tenantId, a.no, `חשבון סינתטי ${a.no}`, a.cls, a.cls === 'ASSET' || a.cls === 'EXPENSE' || a.cls === 'COGS' ? 'DEBIT' : 'CREDIT',
          a.kind, a.base, a.dr, a.cr, a.kind === 'SUPPLIER'])).rows[0]!.id;
    }
    await c.query('COMMIT');
  });
  // one imported entry per 50 accounts, balanced on retained earnings (mapped, not BANK, not a side code)
  await withRoleTx(DB, 'il_erp_tier3_post', T.tenantId, async (c) => {
    const batchId = (await c.query<{ id: string }>(
      `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
       VALUES ($1, 'LEGACY_TEST', 'bh57.txt', $2, 'CP862_VISUAL', $3) RETURNING id`,
      [T.tenantId, crypto.randomBytes(32), T.ownerId])).rows[0]!.id;
    for (let k = 0; k * 50 < accts.length; k++) {
      const part = accts.slice(k * 50, k * 50 + 50);
      const net = part.reduce((s, a) => s + a.amount, 0);
      const lines = [...part.map((a) => [a.id!, a.amount > 0 ? 'DEBIT' : 'CREDIT', Math.abs(a.amount)] as const),
        [T.accounts.retainedEarnings, net > 0 ? 'CREDIT' : 'DEBIT', Math.abs(net)] as const].filter((l) => l[2] !== 0);
      await c.query(`SELECT * FROM ledger.import_journal_entry($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7)`, [
        T.tenantId, batchId, T.fy2025Id, T.periods2025[2],
        JSON.stringify({ posting_date: '2025-02-10', entry_mode: 'GENERAL', entry_type_label: 'סינתטי', legacy_entry_no: k + 1, legacy_created_on: '2025-02-10' }),
        JSON.stringify(lines.map(([account_id, side, amt], i) => ({ line_no: i + 1, account_id, side, base_amount_agorot: amt }))),
        T.ownerId,
      ]);
    }
  });
}

type ViewRow = { form_6111_code: string | null; mapping_status: string; account_nos: string | null; accounts_count: number;
  amount_signed_agorot: string; unmapped_rows: number; is_balanced: boolean; row_no: number; rows_total: number; end_of_output_marker: string | null };
const viewRows = (T: TenantFixture) => withRoleTx(DB, 'il_erp_tier3_post', T.tenantId, async (c) => (await c.query<ViewRow>(
  `SELECT form_6111_code, mapping_status, account_nos, accounts_count, amount_signed_agorot::text, unmapped_rows, is_balanced,
          row_no, rows_total, end_of_output_marker
     FROM ledger.v_form_6111_report WHERE tax_year = 2025 ORDER BY row_no`)).rows);
/** account no -> the code the view put it under (null = the unmapped row) */
function viewCodeByAccount(rows: ViewRow[]): Map<string, string | null> {
  const m = new Map<string, string | null>();
  for (const r of rows) for (const no of (r.account_nos ?? '').split(',').filter(Boolean)) {
    expect(m.has(no), `account ${no} in two rows`).toBe(false);
    m.set(no, r.mapping_status === 'MAPPED' ? r.form_6111_code : null);
  }
  return m;
}
const fn6111 = (T: TenantFixture) => withRoleTx(DB, 'il_erp_tier3_post', T.tenantId, async (c) => (await c.query<{ form_6111_code: string;
  statement_section: string; amount_agorot: string }>(`SELECT form_6111_code, statement_section, amount_agorot::text FROM ledger.v_form_6111_report('2025-01-01', '2025-12-31')`)).rows);

describe('BH-57 / BH-58: one Form 6111 effective-code rule for the report function and the CPA view', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    M = await seedSyntheticTenant(DB, { environment: 'SANDBOX', vatId: ilId('51000061'), legalName: 'חברת מיפוי סינתטית בע"מ' });
    U = await seedSyntheticTenant(DB, { environment: 'SANDBOX', vatId: ilId('51000062'), legalName: 'חברת אי-מיפוי סינתטית בע"מ' });
    S = await seedSyntheticTenant(DB, { environment: 'SANDBOX', vatId: ilId('51000063'), legalName: 'חברת תרחיש סינתטית בע"מ' });
    await load(M, MAPPED);
    await load(U, UNMAPPED);
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  }, 60_000);

  it('the matrix covers each class, each subledger kind, each code combination and both signs; both sets are not empty', () => {
    expect(ALL).toHaveLength(CLASSES.length * KINDS.length * 8 * 2);
    expect(MAPPED.length).toBeGreaterThan(0);
    expect(UNMAPPED.length).toBeGreaterThan(0);
    // the two cases of the bug report are in the unmapped set
    expect(UNMAPPED.some((a) => a.cls === 'ASSET' && a.kind === 'BANK' && a.amount < 0 && a.base && !a.cr)).toBe(true);   // BH-57
    expect(UNMAPPED.some((a) => a.cls === 'EXPENSE' && a.dr && !a.base && !a.cr)).toBe(true);                             // BH-58
  });

  it('the helper gives the oracle code for every class, kind, code combination and sign (zero too)', async () => {
    const grid: Array<[Cls, Kind, number, string | null, string | null, string | null]> = [];
    for (const cls of CLASSES) for (const kind of KINDS) for (let combo = 0; combo < 8; combo++) for (const amt of [1, 0, -1]) {
      grid.push([cls, kind, amt, combo & 1 ? BASE[cls] : null, combo & 2 ? DR : null, combo & 4 ? CR : null]);
    }
    const got = await withRoleTx(DB, 'il_erp_tier1_ro', M.tenantId, async (c) => (await c.query<{ code: string | null }>(
      `SELECT ledger.form_6111_effective_code(g.j ->> 'cls', g.j ->> 'kind', (g.j ->> 'amt')::bigint, (g.j ->> 'base')::character(4),
                (g.j ->> 'dr')::character(4), (g.j ->> 'cr')::character(4))::text AS code
         FROM jsonb_array_elements($1::jsonb) WITH ORDINALITY AS g(j, n)
        ORDER BY g.n`, [JSON.stringify(grid.map(([cls, kind, amt, base, dr, cr]) => ({ cls, kind, amt, base, dr, cr })))])).rows);
    expect(got.map((r) => r.code)).toEqual(grid.map(([cls, kind, amt, base, dr, cr]) => oracle(cls, kind, amt, base, dr, cr)));
  });

  it('mapped tenant: the view puts every account under the oracle code; the function gives the oracle totals; both agree', async () => {
    const rows = await viewRows(M);
    const byAcct = viewCodeByAccount(rows);
    for (const a of MAPPED) expect(byAcct.get(a.no), `${a.no} ${a.cls} ${a.kind} ${a.base}/${a.dr}/${a.cr} ${a.amount}`).toBe(a.code);
    expect(rows.every((r) => r.mapping_status === 'MAPPED' && r.unmapped_rows === 0)).toBe(true);
    // the function: the per-code totals of the oracle (the seeded accounts carry the balancing entry under their own codes)
    const fn = await fn6111(M);
    const fnByCode = new Map(fn.map((r) => [r.form_6111_code, BigInt(r.amount_agorot)]));
    const sections = new Map(fn.map((r) => [r.form_6111_code, r.statement_section]));
    const oracleByCode = new Map<string, bigint>();
    for (const a of MAPPED) oracleByCode.set(a.code!, (oracleByCode.get(a.code!) ?? 0n) + BigInt(a.amount));
    for (const [code, sum] of oracleByCode) {
      if (sum === 0n) { expect(fnByCode.has(code), code).toBe(false); continue; }
      const sec = sections.get(code);
      const shown = sec === 'BALANCE_SHEET_LIAB_EQUITY' || sec === 'PNL_REVENUE' ? -sum : sum;
      expect(fnByCode.get(code), code).toBe(shown);
    }
    // the view and the function agree on every matrix code's amount (signed by the view as debit-positive)
    const viewByCode = new Map(rows.filter((r) => r.form_6111_code).map((r) => [r.form_6111_code!, BigInt(r.amount_signed_agorot)]));
    for (const code of oracleByCode.keys()) {
      const sec = sections.get(code);
      const f = fnByCode.get(code) ?? 0n;
      expect(viewByCode.get(code) ?? 0n, code).toBe(sec === 'BALANCE_SHEET_LIAB_EQUITY' || sec === 'PNL_REVENUE' ? -f : f);
    }
  });

  it('unmapped tenant: the view lists exactly the oracle-unmapped accounts; the function refuses with the same count (23514 / 422)', async () => {
    const rows = await viewRows(U);
    const byAcct = viewCodeByAccount(rows);
    for (const a of UNMAPPED) expect(byAcct.get(a.no), `${a.no} ${a.cls} ${a.kind} ${a.base}/${a.dr}/${a.cr} ${a.amount}`).toBeNull();
    const un = rows.filter((r) => r.mapping_status === 'FORM_6111_UNMAPPED_ACCOUNT');
    expect(un).toHaveLength(1);
    expect(un[0]!.accounts_count).toBe(UNMAPPED.length);
    expect(rows.every((r) => r.unmapped_rows === 1)).toBe(true);
    // BH-33 / BH-43: the row numbering and the one end marker stay
    expect(rows.map((r) => r.row_no)).toEqual(rows.map((_, i) => i + 1));
    expect(rows.filter((r) => r.end_of_output_marker !== null).map((r) => r.row_no)).toEqual([rows.length]);
    const err = await fn6111(U).then(() => null, (e: { code?: string; message?: string }) => e);
    expect(err?.code).toBe('23514');
    expect(err!.message).toBe(`FORM_6111_UNMAPPED_ACCOUNT: ${UNMAPPED.length} account(s) with an amount in the range have no Form 6111 code; map them before the form is built`);
    expect(toProblemError(err).status).toBe(422);
  });

  it('BH-57 / BH-58 as reported: one bank overdraft with only form_6111_code, one expense with only a debit-side code', async () => {
    const bank = { no: 'Z9001', cls: 'ASSET', kind: 'BANK', base: '7110', dr: null, cr: null, amount: -40_000, code: null } as Acct;
    const exp = { no: 'Z9002', cls: 'EXPENSE', kind: 'GENERAL', base: null, dr: '3010', cr: null, amount: 15_000, code: null } as Acct;
    await load(S, [bank, exp]);
    const setCodes = (a: Acct, base: string | null, dr: string | null, cr: string | null) => admin(async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [S.tenantId]);
      await c.query(`UPDATE ledger.gl_accounts SET form_6111_code = $3, form_6111_code_debit = $4, form_6111_code_credit = $5
                      WHERE tenant_id = $1 AND id = $2`, [S.tenantId, a.id, base, dr, cr]);
      await c.query('COMMIT');
    });
    const state = async () => {
      const rows = await viewRows(S);
      const byAcct = viewCodeByAccount(rows);
      const fn = await fn6111(S).then((r) => new Map(r.map((x) => [x.form_6111_code, x.amount_agorot])), (e: { code?: string; message?: string }) =>
        `${e.code} ${e.message!.split(' account(s)')[0]}`);
      return { bank: byAcct.get(bank.no), exp: byAcct.get(exp.no), balanced: rows.every((r) => r.is_balanced), fn };
    };
    // both unmapped in both paths: the function counts 2, the view lists both on its unmapped row
    let st = await state();
    expect([st.bank, st.exp, st.balanced, st.fn]).toEqual([null, null, false, '23514 FORM_6111_UNMAPPED_ACCOUNT: 2']);
    // BH-58: the side code of a P&L account is not used; with form_6111_code it maps in both paths
    await setCodes(exp, '3010', '3010', null);
    st = await state();
    expect([st.bank, st.exp, st.fn]).toEqual([null, '3010', '23514 FORM_6111_UNMAPPED_ACCOUNT: 1']);
    // BH-57: the overdraft needs the credit-side code; a debit-side code does not help it
    await setCodes(bank, '7110', '7110', null);
    st = await state();
    expect([st.bank, st.fn]).toEqual([null, '23514 FORM_6111_UNMAPPED_ACCOUNT: 1']);
    await setCodes(bank, '7110', null, '8110');
    st = await state();
    expect([st.bank, st.exp, st.balanced]).toEqual(['8110', '3010', true]);
    expect(typeof st.fn).toBe('object');
    const fn = st.fn as Map<string, string>;
    expect(fn.get('8110')).toBe('40000');    // the overdraft is short-term credit, not a negative asset
    expect(fn.get('3010')).toBe('15000');
    expect(fn.has('7110')).toBe(false);
  });

  it('catalog: the function and the view both call the helper and hold no inline rule; the helper keeps its attributes', async () => {
    const [x] = await admin(async (c) => (await c.query<{ fsrc: string; vdef: string; owner: string; vol: string; secdef: boolean; cfg: string[];
      pub: boolean; missing: string[] }>(
      `SELECT (SELECT prosrc FROM pg_proc WHERE oid = 'ledger.v_form_6111_report(date, date)'::regprocedure) AS fsrc,
              pg_get_viewdef('ledger.v_form_6111_report'::regclass) AS vdef,
              pg_get_userbyid(h.proowner) AS owner, h.provolatile::text AS vol, h.prosecdef AS secdef, h.proconfig AS cfg,
              has_function_privilege('public', h.oid, 'EXECUTE') AS pub,
              ARRAY(SELECT r.rolname::text FROM pg_roles r
                     WHERE (has_function_privilege(r.oid, 'ledger.v_form_6111_report(date, date)'::regprocedure, 'EXECUTE')
                            OR has_table_privilege(r.oid, 'ledger.v_form_6111_report', 'SELECT'))
                       AND NOT r.rolsuper AND r.rolname !~ '^pg_' AND NOT has_function_privilege(r.oid, h.oid, 'EXECUTE') ORDER BY 1) AS missing
         FROM pg_proc h
        WHERE h.oid = 'ledger.form_6111_effective_code(text, text, bigint, character, character, character)'::regprocedure`)).rows);
    expect(x!.fsrc.match(/ledger\.form_6111_effective_code\(/g)?.length).toBe(2);
    expect(x!.fsrc).not.toMatch(/form_6111_code_credit IS NOT NULL THEN/);
    expect(x!.vdef).toMatch(/ledger\.form_6111_effective_code\(/);
    expect(x!.vdef).not.toMatch(/'BANK'/);
    expect(x!.vdef).not.toMatch(/COALESCE\(b\.form_6111_code_credit/);
    expect([x!.owner, x!.vol, x!.secdef, x!.cfg, x!.pub, x!.missing]).toEqual(['il_erp_owner', 'i', false, ['search_path=pg_catalog'], false, []]);
  });
});
