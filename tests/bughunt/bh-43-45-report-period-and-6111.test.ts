// BH-43 (migration 0670): one CPA report output holds one fiscal period (compliance matrix C-05; ring 1 ledger spec §5).
// Fiscal periods 13 (ADJUSTMENT) and 14 (CLOSING) have the same dates. The per-period report views numbered their rows,
// pages and end marker per (tenant, period_from, period_to), so the two periods came out as one output: period 13 had no
// end marker and each account showed twice. The readers (console, scripts/history-reports.ts) merged them the same way.
// BH-45 (migration 0671): ledger.v_form_6111_report(p_from, p_to) dropped accounts with no effective 6111 code and
// raised nothing (spec 05 §6 item 3: 422 FORM_6111_UNMAPPED_ACCOUNT).
// Synthetic data only: a seeded synthetic tenant, made-up account numbers and round amounts.
import crypto from 'node:crypto';
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  type OutputKey, outputByPeriodCode, outputFileName, outputKeysSql, outputRowsQuery, REPORT_BY_VIEW, type ReportRow, renderReport,
} from '../../apps/console/src/reports.js';
import { toProblemError } from '../../src/layer5/errors.js';
import {
  adminDbUrl, createFreshTestDatabase, dropTestDatabase, seedSyntheticTenant, type TenantFixture, withRoleTx,
} from '../ring1/db-harness.js';

const DB = 'il_erp_bh43_45_report_period';
const MARKER = '*** סוף הפלט ***';
const PER_PERIOD_VIEWS = ['v_trial_balance', 'v_account_ledger_report', 'v_pcn874_workpaper', 'v_open_format_m100'];
let T: TenantFixture;
const extra: Record<string, string> = {};

async function admin<X>(fn: (c: Client) => Promise<X>): Promise<X> {
  const c = new Client({ connectionString: adminDbUrl(DB) });
  await c.connect();
  try { return await fn(c); } finally { await c.end(); }
}

const tx = <X>(fn: (c: Client) => Promise<X>) => withRoleTx(DB, 'il_erp_tier3_post', T.tenantId, fn);

type L = [string, 'DEBIT' | 'CREDIT', number];
async function importEntry(c: Client, batchId: string, fyId: string, periodId: string, date: string, mode: string, no: number, lines: L[]) {
  await c.query(`SELECT * FROM ledger.import_journal_entry($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7)`, [
    T.tenantId, batchId, fyId, periodId,
    JSON.stringify({ posting_date: date, entry_mode: mode, entry_type_label: 'סינתטי', legacy_entry_no: no, legacy_created_on: date }),
    JSON.stringify(lines.map(([account_id, side, amt], i) => ({ line_no: i + 1, account_id, side, base_amount_agorot: amt }))),
    T.ownerId,
  ]);
}

describe('BH-43: one report output per fiscal period; BH-45: the 6111 function fails closed on unmapped accounts', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    T = await seedSyntheticTenant(DB, { environment: 'SANDBOX', vatId: '510000052', legalName: 'חברת דוחות סינתטית בע"מ' });
    // accounts with no 6111 code (BH-45): a P&L account, a liability with a credit-side code only, a P&L account that nets to 0
    await admin(async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [T.tenantId]);
      for (const [key, no, cls, side, cr] of [
        ['unmappedExp', '6901', 'EXPENSE', 'DEBIT', null], ['creditOnlyLiab', '2901', 'LIABILITY', 'CREDIT', '8310'],
        ['zeroExp', '6902', 'EXPENSE', 'DEBIT', null],
      ] as const) {
        extra[key] = (await c.query<{ id: string }>(
          `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind,
             trial_balance_code, trial_balance_desc, form_6111_code_credit, default_currency, allow_manual_posting)
           VALUES ($1, $2, $3, $4, $5, 'GENERAL', '690', 'סינתטי', $6, 'ILS', true) RETURNING id`,
          [T.tenantId, no, `חשבון סינתטי ${no}`, cls, side, cr])).rows[0]!.id;
      }
      await c.query('COMMIT');
    });
    const a = T.accounts;
    const p25 = T.periods2025;
    const p26 = T.periods2026;
    await tx(async (c) => {
      const batchId = (await c.query<{ id: string }>(
        `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
         VALUES ($1, 'LEGACY_TEST', 'bh43.txt', $2, 'CP862_VISUAL', $3) RETURNING id`,
        [T.tenantId, crypto.randomBytes(32), T.ownerId])).rows[0]!.id;
      await importEntry(c, batchId, T.fy2025Id, p25[1]!, '2025-01-15', 'GENERAL', 1, [[a.bank, 'DEBIT', 100000], [a.revenue, 'CREDIT', 100000]]);
      await importEntry(c, batchId, T.fy2025Id, p25[3]!, '2025-03-10', 'GENERAL', 2,
        [[a.expense, 'DEBIT', 30000], [a.vatInputOther, 'DEBIT', 5400], [a.bank, 'CREDIT', 35400]]);
      // period 13: a CPA adjusting entry, with a VAT account line
      await importEntry(c, batchId, T.fy2025Id, p25[13]!, '2025-12-31', 'ADJUSTING', 3,
        [[a.expense, 'DEBIT', 10000], [a.vatInputOther, 'DEBIT', 1800], [a.accruedLiab, 'CREDIT', 11800]]);
      // period 14: the year-end close, and a year-change bridge line on a VAT account (as the history loader books it)
      await importEntry(c, batchId, T.fy2025Id, p25[14]!, '2025-12-31', 'YEAR_END_CLOSE', 4, [
        [a.revenue, 'DEBIT', 100000], [a.expense, 'CREDIT', 40000], [a.retainedEarnings, 'CREDIT', 60000],
        [a.retainedEarnings, 'DEBIT', 500], [a.vatInputOther, 'CREDIT', 500]]);
      // year 2: two unmapped accounts with an amount, one unmapped account whose amount nets to 0
      await importEntry(c, batchId, T.fy2026Id, p26[2]!, '2026-02-10', 'GENERAL', 5, [[extra.unmappedExp!, 'DEBIT', 1000], [a.bank, 'CREDIT', 1000]]);
      await importEntry(c, batchId, T.fy2026Id, p26[2]!, '2026-02-11', 'GENERAL', 6, [[extra.creditOnlyLiab!, 'DEBIT', 2000], [a.bank, 'CREDIT', 2000]]);
      await importEntry(c, batchId, T.fy2026Id, p26[3]!, '2026-03-05', 'GENERAL', 7, [[extra.zeroExp!, 'DEBIT', 700], [a.bank, 'CREDIT', 700]]);
      await importEntry(c, batchId, T.fy2026Id, p26[3]!, '2026-03-06', 'GENERAL', 8, [[a.bank, 'DEBIT', 700], [extra.zeroExp!, 'CREDIT', 700]]);
    });
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  }, 60_000);

  it('BH-43: every per-period view numbers rows, pages and the end marker per fiscal period', async () => {
    await tx(async (c) => {
      for (const v of PER_PERIOD_VIEWS) {
        const parts = (await c.query<{ pc: string; pf: string; pt: string; n: number; mn: number; mx: number; rt1: number; rt2: number;
          rn: number; markers: number; marker: string | null; last_ok: boolean; pages_ok: boolean }>(
          `SELECT period_code AS pc, min(period_from)::text AS pf, max(period_to)::text AS pt, count(*)::int AS n,
                  min(row_no) AS mn, max(row_no) AS mx, min(rows_total) AS rt1, max(rows_total) AS rt2, count(DISTINCT row_no)::int AS rn,
                  count(end_of_output_marker)::int AS markers, max(end_of_output_marker) AS marker,
                  bool_and((row_no = rows_total) = (end_of_output_marker IS NOT NULL)) AS last_ok,
                  bool_and(page_no = (row_no - 1) / 40 + 1 AND pages_total = (rows_total - 1) / 40 + 1) AS pages_ok
             FROM ledger.${v} GROUP BY tenant_id, period_code`)).rows;
        for (const p of parts) {
          expect({ v, pc: p.pc, mn: p.mn, mx: p.mx, rt1: p.rt1, rt2: p.rt2, rn: p.rn, markers: p.markers, marker: p.marker, last_ok: p.last_ok, pages_ok: p.pages_ok })
            .toEqual({ v, pc: p.pc, mn: 1, mx: p.n, rt1: p.n, rt2: p.n, rn: p.n, markers: 1, marker: MARKER, last_ok: true, pages_ok: true });
        }
        if (v !== 'v_open_format_m100') {
          // periods 13 and 14 of the same dates are two outputs, each with its own marker
          const ye = parts.filter((p) => /^2025-1[34]$/.test(p.pc)).map((p) => [p.pc, p.pf, p.pt]).sort();
          expect(ye, v).toEqual([['2025-13', '2025-12-31', '2025-12-31'], ['2025-14', '2025-12-31', '2025-12-31']]);
        }
      }
      // the trial balance shows each account once per fiscal period
      const dup = (await c.query<{ n: number }>(
        `SELECT count(*)::int AS n FROM (SELECT 1 FROM ledger.v_trial_balance GROUP BY tenant_id, period_code, account_id HAVING count(*) > 1) x`)).rows[0]!.n;
      expect(dup).toBe(0);
      // the row order inside an output is still (period_seq, account_no, account_id) (BH-02)
      const bad = (await c.query<{ n: number }>(
        `SELECT count(*)::int AS n FROM (
           SELECT (account_no, account_id::text) AS k,
                  lag((account_no, account_id::text)) OVER (PARTITION BY tenant_id, period_code ORDER BY row_no) AS prev
             FROM ledger.v_trial_balance) x WHERE x.prev IS NOT NULL AND NOT (x.prev < x.k)`)).rows[0]!.n;
      expect(bad).toBe(0);
    });
  });

  it('BH-43: the PCN874 workpaper names its fiscal period in its last column; the column lists keep their order', async () => {
    const cols = await admin(async (c) => (await c.query<{ v: string; cols: string[] }>(
      `SELECT c.relname AS v, array_agg(a.attname::text ORDER BY a.attnum) AS cols
         FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
        WHERE c.relnamespace = 'ledger'::regnamespace AND c.relname = ANY ($1) GROUP BY 1`, [PER_PERIOD_VIEWS])).rows);
    const pcn = cols.find((x) => x.v === 'v_pcn874_workpaper')!.cols;
    expect(pcn.at(-1)).toBe('period_code');
    expect(pcn.slice(0, 15)).toEqual(['tenant_id', 'report_code', 'report_title_he', 'taxpayer_name', 'taxpayer_vat_id', 'period_from',
      'period_to', 'generated_at', 'generated_at_il', 'page_no', 'pages_total', 'row_no', 'rows_total', 'end_of_output_marker', 'vat_report_period']);
    expect(pcn.filter((x) => x === 'period_code')).toHaveLength(1);
    for (const v of ['v_trial_balance', 'v_account_ledger_report', 'v_open_format_m100']) {
      expect(cols.find((x) => x.v === v)!.cols[14], v).toBe('period_code');
    }
  });

  it('BH-43: the readers (console, history-reports) give period 13 and period 14 their own output and file', async () => {
    await tx(async (c) => {
      const raw = { getTypeParser: () => (s: string) => s };
      for (const view of ['v_trial_balance', 'v_account_ledger_report', 'v_pcn874_workpaper']) {
        const def = REPORT_BY_VIEW.get(view)!;
        expect(outputByPeriodCode(def)).toBe(true);
        const keys = (await c.query<OutputKey & { n: string }>({ text: outputKeysSql(def, 40), types: raw })).rows
          .filter((k) => k.pf === '2025-12-31' && k.pt === '2025-12-31');
        expect(keys.map((k) => k.pc), view).toEqual(['2025-14', '2025-13']);
        const files = new Set<string>();
        for (const k of keys) {
          files.add(outputFileName(def, k));
          const r = await c.query<ReportRow>({ ...outputRowsQuery(def, k), types: raw });
          expect(r.rows.length, `${view} ${k.pc}`).toBe(Number(k.n));
          expect(new Set(r.rows.map((x) => x.period_code))).toEqual(new Set([k.pc]));
          expect(r.rows.map((x) => Number(x.row_no))).toEqual(r.rows.map((_, i) => i + 1));
          const html = renderReport(def, r.rows, { taxpayerName: '', taxpayerVatId: '', periodFrom: k.pf, periodTo: k.pt, generatedAtIl: '' });
          expect(html.match(/data-end-of-output="1"/g), `${view} ${k.pc}`).toHaveLength(1);
          expect(html).toContain(`(תקופה ${k.pc})`);
        }
        expect(files.size, view).toBe(2);
      }
      // a per-period report refuses to read an output without its period code (it would merge 13 and 14)
      expect(() => outputRowsQuery(REPORT_BY_VIEW.get('v_trial_balance')!, { pf: '2025-12-31', pt: '2025-12-31', pc: null })).toThrow();
      // a report cut per fiscal year keeps one output per (period_from, period_to) and its file name
      const docsum = REPORT_BY_VIEW.get('v_open_format_doc_summary')!;
      expect(outputByPeriodCode(docsum)).toBe(false);
      expect(outputFileName(docsum, { pf: '2025-01-01', pt: '2025-12-31', pc: null })).toBe('DOCSUM-2025-01-01_2025-12-31.html');
    });
  });

  it('BH-45: a year with every account mapped gives the form; unmapped accounts with no amount there do not raise', async () => {
    const rows = await tx(async (c) => (await c.query<{ form_6111_code: string; amount_agorot: string }>(
      `SELECT form_6111_code, amount_agorot::text FROM ledger.v_form_6111_report('2025-01-01', '2025-12-31')`)).rows);
    const m = new Map(rows.map((r) => [r.form_6111_code, r.amount_agorot]));
    expect(m.get('1010')).toBe('100000');   // revenue
    expect(m.get('3510')).toBe('40000');    // expense 300.00 + 100.00 adjustment (period 13)
  });

  it('BH-45: an account with an amount in the range and no effective 6111 code makes the function refuse (23514, count only)', async () => {
    const err = await tx((c) => c.query(`SELECT * FROM ledger.v_form_6111_report('2026-01-01', '2026-12-31')`)).then(
      () => null, (e: { code?: string; message?: string }) => e);
    expect(err).not.toBeNull();
    expect(err!.code).toBe('23514');
    // the expense with no code and the liability whose debit balance has no code; the account that nets to 0 does not count
    expect(err!.message).toMatch(/^FORM_6111_UNMAPPED_ACCOUNT: 2 account\(s\) /);
    for (const s of ['6901', '2901', '6902', 'חשבון סינתטי']) expect(err!.message).not.toContain(s);
    const p = toProblemError(err);
    expect(p.status).toBe(422);
    // the CPA view keeps its unmapped row (the screen that tells the user what to map)
    const view = await admin(async (c) => (await c.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM ledger.v_form_6111_report WHERE tenant_id = $1 AND tax_year = 2026 AND mapping_status = 'FORM_6111_UNMAPPED_ACCOUNT'`,
      [T.tenantId])).rows[0]!.n);
    expect(view).toBeGreaterThan(0);
    // a range in which the unmapped accounts have no amount still gives the form
    const jan = await tx(async (c) => (await c.query(`SELECT * FROM ledger.v_form_6111_report('2026-01-01', '2026-01-31')`)).rows);
    expect(jan.length).toBeGreaterThan(0);
  });

  it('BH-45: after the accounts are mapped, the form has their amounts and the function answers again', async () => {
    // BH-98: the mapping and the read run in one transaction that is rolled back, so the shared tenant keeps its
    // unmapped accounts and the refusal test above passes in any order (--sequence.shuffle).
    const rows = await admin(async (c) => {
      await c.query('BEGIN');
      try {
        await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [T.tenantId]);
        await c.query(`UPDATE ledger.gl_accounts SET form_6111_code = '3510' WHERE tenant_id = $1 AND id = $2`, [T.tenantId, extra.unmappedExp]);
        await c.query(`UPDATE ledger.gl_accounts SET form_6111_code_debit = '7320' WHERE tenant_id = $1 AND id = $2`, [T.tenantId, extra.creditOnlyLiab]);
        await c.query('SET LOCAL ROLE il_erp_tier3_post');
        return (await c.query<{ form_6111_code: string; amount_agorot: string }>(
          `SELECT form_6111_code, amount_agorot::text FROM ledger.v_form_6111_report('2026-01-01', '2026-12-31')`)).rows;
      } finally {
        await c.query('ROLLBACK');
      }
    });
    // the rollback kept the accounts unmapped
    const still = await admin(async (c) => (await c.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM ledger.gl_accounts WHERE tenant_id = $1 AND id = ANY ($2::uuid[])
          AND form_6111_code IS NULL AND form_6111_code_debit IS NULL`, [T.tenantId, [extra.unmappedExp, extra.creditOnlyLiab]])).rows[0]!.n);
    expect(still).toBe(2);
    const m = new Map(rows.map((r) => [r.form_6111_code, r.amount_agorot]));
    expect(m.get('3510')).toBe('1000');
    expect(m.get('7320')).toBe('2000');
  });

  it('BH-45: the function keeps its guard first, its result, STABLE, its search path, owner and grants', async () => {
    const [f] = await admin(async (c) => (await c.query<{ src: string; result: string; vol: string; secdef: boolean; cfg: string[]; owner: string;
      pub: boolean; t1: boolean; cpa: boolean; worker: boolean }>(
      `SELECT p.prosrc AS src, pg_get_function_result(p.oid) AS result, p.provolatile AS vol, p.prosecdef AS secdef, p.proconfig AS cfg,
              pg_get_userbyid(p.proowner) AS owner, has_function_privilege('public', p.oid, 'EXECUTE') AS pub,
              has_function_privilege('il_erp_tier1_ro', p.oid, 'EXECUTE') AS t1, has_function_privilege('il_erp_cpa_auditor', p.oid, 'EXECUTE') AS cpa,
              has_function_privilege('il_erp_webhook_worker', p.oid, 'EXECUTE') AS worker
         FROM pg_proc p WHERE p.oid = 'ledger.v_form_6111_report(date, date)'::regprocedure`)).rows);
    const first = f!.src.replace(/^[\s\S]*?\n\s*BEGIN\s*\n/, '').trimStart();   // plpgsql: after BEGIN; sql: as is
    expect(first.startsWith(`PERFORM ledger.l6_guard('reports.form_6111'`) || first.startsWith(`SELECT ledger.l6_guard('reports.form_6111'`)).toBe(true);
    expect(f!.result).toBe('TABLE(form_6111_code character, statement_section text, description_he text, amount_agorot bigint, amount_nis bigint)');
    expect([f!.vol, f!.secdef, f!.cfg, f!.owner, f!.pub, f!.t1, f!.cpa, f!.worker])
      .toEqual(['s', false, ['search_path=pg_catalog, ledger'], 'il_erp_owner', false, true, true, false]);
  });
});
