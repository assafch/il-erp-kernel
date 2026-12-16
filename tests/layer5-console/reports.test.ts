// CPA reports (spec 05 §6): 14 security_invoker views for the 9 reports, each carrying the Annex E(a) fields and the
// end-of-output marker; granted to il_erp_cpa_auditor; a CPA sees rows only with an active engagement that has REPORTS.
import { randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { HEADER_COLUMNS, REPORTS } from '../../apps/console/src/reports.js';
import { STATUTORY_REPORT_END_MARKER } from '../../src/compliance/statutory-report-renderer.js';
import { withRequest } from '../../src/layer5/gateway.js';
import { createFreshTestDatabase, dropTestDatabase, withR3 } from '../ring4/db-harness.js';
import { doc, shaamApprove } from '../ring4/pack-a-harness.js';
import { admin, createApiKey, createConsoleSession, gatewayPool, type L5Fixture, LOOPBACK, seedL5Tenant, UA } from '../layer5/l5-harness.js';
import { addCpa, devLogin, get, post, readyPreview, startConsole, type Web, csrfOf } from './console-harness.js';

const DB = 'il_erp_lcon_reports_test';
const LEGAL = 'חברת דוחות סינתטית בע"מ';
let A: L5Fixture;
let pool: Pool;
let web: Web;

/** Reads every view through the gateway as `userId` (console session, tier role), returning row counts per view. */
async function countsAs(userId: string): Promise<Record<string, number>> {
  const s = await createConsoleSession(DB, A, userId);
  return withRequest(pool, { kind: 'CONSOLE_SESSION', sessionToken: s.token, ip: LOOPBACK, userAgent: UA }, 'CONSOLE', {}, async (tx) => {
    const role = { TIER1_READ: 'il_erp_tier1_ro', CPA_AUDITOR: 'il_erp_cpa_auditor', TIER3_POST: 'il_erp_tier3_post' }[tx.ctx.effective_tier];
    await tx.client.query(`SET LOCAL ROLE ${role}`);
    const out: Record<string, number> = {};
    for (const r of REPORTS) out[r.view] = Number((await tx.client.query(`SELECT count(*) n FROM ledger.${r.view}`)).rows[0].n);
    return out;
  });
}

describe('CPA report views (spec 05 §6)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: LEGAL });
    pool = gatewayPool(DB);
    web = await startConsole(pool, DB, true);
    // post something real: an agent-booked supplier invoice (approved in the console) gives TB / GL / VAT / AP rows
    const pv = await readyPreview(DB, A, pool, A.agentKey);
    try {
      const { cookie } = await devLogin(web.base, A.ownerId);
      const review = await get(web.base, `/approvals/review/${pv.previewId}`, { cookie });
      const ok = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha, csrf: csrfOf(review.text) }, { cookie });
      if (ok.status !== 200) throw new Error(ok.text.slice(0, 400));
      const token = (await pv.agent.call('preview_get', { preview_id: pv.previewId })).body.approval_token_id as string;
      const c = await pv.agent.call('ap_booking_commit', { inbox_id: pv.inbox, approval_token_id: token, idempotency_key: randomUUID() });
      if (!c.ok) throw new Error(JSON.stringify(c.body));
    } finally {
      await pv.agent.close();
    }
  }, 240_000);
  afterAll(async () => {
    await web?.close();
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('the catalog view lists exactly the console allowlist', async () => {
    const rows = await admin(DB, async (c) => (await c.query(
      `SELECT report_no, report_code, view_name, title_he, period_cut FROM ledger.cpa_report_catalog ORDER BY report_no, view_order`)).rows);
    expect(rows).toEqual(REPORTS.map((r) => ({ report_no: r.reportNo, report_code: r.code, view_name: r.view, title_he: r.titleHe, period_cut: r.periodCut })));
    expect(new Set(REPORTS.map((r) => r.reportNo))).toEqual(new Set([1, 2, 3, 4, 5, 6, 7, 8, 9]));
  });

  it('every report view is security_invoker, owned by il_erp_owner, not PUBLIC, granted to the CPA role, and starts with the header columns', async () => {
    for (const r of [...REPORTS.map((x) => x.view), 'cpa_report_catalog']) {
      const [c] = await admin(DB, async (cl) => (await cl.query(
        `SELECT c.relkind, c.reloptions, pg_get_userbyid(c.relowner) AS owner, c.relacl::text AS acl,
                has_table_privilege('il_erp_cpa_auditor', c.oid, 'SELECT') AS cpa,
                has_table_privilege('il_erp_tier1_ro', c.oid, 'SELECT') AS t1,
                has_table_privilege('il_erp_webhook_worker', c.oid, 'SELECT') AS worker,
                has_table_privilege('il_erp_tier1_ro', c.oid, 'INSERT') AS t1_insert
           FROM pg_class c WHERE c.oid = ('ledger.' || $1)::regclass`, [r])).rows);
      expect(c.relkind, r).toBe('v');
      expect(c.reloptions, r).toContain('security_invoker=true');
      expect(c.owner, r).toBe('il_erp_owner');
      expect(c.acl, r).not.toMatch(/[{,]=/);           // no PUBLIC entry
      expect([c.cpa, c.t1, c.worker, c.t1_insert], r).toEqual([true, true, false, false]);
      if (r === 'cpa_report_catalog') continue;
      const cols = await admin(DB, async (cl) => (await cl.query(
        `SELECT attname FROM pg_attribute WHERE attrelid = ('ledger.' || $1)::regclass AND attnum > 0 AND NOT attisdropped ORDER BY attnum`, [r])).rows.map((x) => x.attname));
      expect(cols.slice(0, HEADER_COLUMNS.length), r).toEqual([...HEADER_COLUMNS]);
      expect(cols.length, r).toBeGreaterThan(HEADER_COLUMNS.length);
    }
  });

  it('trial balance: the 6 Annex E(a) fields on every row, paging, and the marker only on the last row', async () => {
    const s = await createConsoleSession(DB, A, A.ownerId);
    const rows = await withRequest(pool, { kind: 'CONSOLE_SESSION', sessionToken: s.token, ip: LOOPBACK, userAgent: UA }, 'CONSOLE', {}, async (tx: { client: PoolClient }) => {
      await tx.client.query(`SET LOCAL ROLE il_erp_tier1_ro`);
      return (await tx.client.query(
        `SELECT period_from::text, period_to::text, period_code, taxpayer_name, taxpayer_vat_id, report_title_he, generated_at_il,
                page_no, pages_total, row_no, rows_total, end_of_output_marker, closing_signed_agorot::text
           FROM ledger.v_trial_balance ORDER BY period_from, period_code, row_no`)).rows;
    });
    expect(rows.length).toBeGreaterThan(0);
    // one output = one fiscal period (BH-43: periods 13 and 14 share their dates)
    const byPeriod = new Map<string, typeof rows>();
    for (const r of rows) {
      const k = `${r.period_from}/${r.period_to}/${r.period_code}`;
      byPeriod.set(k, [...(byPeriod.get(k) ?? []), r]);
    }
    let withActivity = 0;
    for (const [, part] of byPeriod) {
      for (const r of part) {
        expect(r.taxpayer_name).toBe(LEGAL);
        expect(r.taxpayer_vat_id).toBe('510000037');
        expect(r.report_title_he).toBe('מאזן בוחן');
        expect(r.generated_at_il).toMatch(/^\d{2}\/\d{2}\/\d{4} \d{2}:\d{2} \(Asia\/Jerusalem\)$/);
        expect(r.page_no).toBeGreaterThanOrEqual(1);
        expect(r.page_no).toBeLessThanOrEqual(r.pages_total);
        expect(r.end_of_output_marker).toBe(r.row_no === r.rows_total ? STATUTORY_REPORT_END_MARKER : null);
      }
      expect(part.filter((r) => r.end_of_output_marker !== null)).toHaveLength(1);
      expect(Number(part[0]!.pages_total)).toBe(Math.ceil(part.length / 40));
      // the trial balance balances: closing balances sum to zero in every period
      expect(part.reduce((a, r) => a + BigInt(r.closing_signed_agorot), 0n)).toBe(0n);
      if (part.some((r) => r.closing_signed_agorot !== '0')) withActivity++;
    }
    expect(withActivity).toBeGreaterThan(0);
    expect(STATUTORY_REPORT_END_MARKER).toBe('*** סוף הפלט ***');
  });

  it('the owner sees rows; the report screen prints the header fields, page numbers and the end marker', async () => {
    const owner = await countsAs(A.ownerId);
    expect(owner.v_trial_balance).toBeGreaterThan(0);
    expect(owner.v_account_ledger_report).toBeGreaterThan(0);
    expect(owner.v_pcn874_workpaper).toBeGreaterThan(0);
    const { cookie } = await devLogin(web.base, A.ownerId);
    const list = await get(web.base, '/reports', { cookie });
    expect(list.status).toBe(200);
    for (const r of REPORTS) expect(list.text).toContain(`href="/reports/${r.view}"`);
    const tb = await get(web.base, '/reports/v_trial_balance', { cookie });
    expect(tb.status).toBe(200);
    for (const f of ['taxpayer', 'period', 'title', 'generated', 'page']) expect(tb.text).toContain(`data-field="${f}"`);
    expect(tb.text).toContain(LEGAL.replace(/"/g, '&quot;'));
    expect(tb.text).toMatch(/עמוד 1 מתוך \d+/);
    expect(tb.text.match(/data-end-of-output="1"/g)).toHaveLength(1);
    expect(tb.text).toContain(STATUTORY_REPORT_END_MARKER);
    // every report screen renders (empty ones still print the header and the marker)
    for (const r of REPORTS) {
      const p = await get(web.base, `/reports/${r.view}`, { cookie });
      expect([200, 422], r.view).toContain(p.status);
      expect(p.text, r.view).toContain(STATUTORY_REPORT_END_MARKER);
      expect(p.text, r.view).toContain('data-field="taxpayer"');
    }
    expect((await get(web.base, '/reports/pg_class', { cookie })).status).toBe(404);
    expect((await get(web.base, '/reports/v_trial_balance?pf=2026-01-01;drop', { cookie })).status).toBe(400);
    expect((await get(web.base, '/reports/v_trial_balance?pf=2026-01-01', { cookie })).status).toBe(400);
    // BH-43: period 13 and period 14 share the dates of 31 December; each is its own screen with its own end marker
    const [ye] = await admin(DB, async (c) => (await c.query<{ d: string; y: string }>(
      `SELECT period_from::text AS d, left(period_code, 4) AS y FROM ledger.v_trial_balance WHERE period_code LIKE '%-13' LIMIT 1`)).rows);
    expect(ye).toBeDefined();
    for (const pc of [`${ye!.y}-13`, `${ye!.y}-14`]) {
      const p = await get(web.base, `/reports/v_trial_balance?pf=${ye!.d}&pt=${ye!.d}&pc=${pc}`, { cookie });
      expect(p.status, pc).toBe(200);
      expect(p.text.match(/data-end-of-output="1"/g), pc).toHaveLength(1);
      expect(p.text, pc).toContain(`(תקופה ${pc})`);
    }
    const noPc = await get(web.base, `/reports/v_trial_balance?pf=${ye!.d}&pt=${ye!.d}`, { cookie });
    expect(noPc.text.match(/data-end-of-output="1"/g)).toHaveLength(1);
    expect(noPc.text).toContain(`(תקופה ${ye!.y}-14)`);
    expect((await get(web.base, `/reports/v_trial_balance?pf=${ye!.d}&pt=${ye!.d}&pc=13;drop`, { cookie })).status).toBe(400);
    expect((await get(web.base, `/reports/v_trial_balance?pc=${ye!.y}-13`, { cookie })).status).toBe(400);
    expect((await get(web.base, `/reports/v_form_6111_report?pf=${ye!.y}-01-01&pt=${ye!.d}&pc=${ye!.y}-13`, { cookie })).status).toBe(400);
  });

  it('#34 / #39 gates: an account without a 6111 mapping makes the 6111 screen fail closed (422); PCN874 shows its 0.00 gate', async () => {
    const unmapped = await admin(DB, async (c) => (await c.query(
      `SELECT count(*)::int n FROM ledger.v_form_6111_report WHERE mapping_status = 'FORM_6111_UNMAPPED_ACCOUNT'`)).rows[0].n as number);
    expect(unmapped).toBeGreaterThan(0);
    const { cookie } = await devLogin(web.base, A.ownerId);
    const f = await get(web.base, '/reports/v_form_6111_report', { cookie });
    expect(f.status).toBe(422);
    expect(f.text).toContain('data-gate="FORM_6111_UNMAPPED_ACCOUNT"');
    expect(f.text).toContain(STATUTORY_REPORT_END_MARKER);
    const gates = await admin(DB, async (c) => (await c.query(
      `SELECT DISTINCT gl_gate_status FROM ledger.v_pcn874_workpaper`)).rows.map((r) => r.gl_gate_status));
    expect(gates).toEqual(['OK']);
    const p = await get(web.base, '/reports/v_pcn874_workpaper', { cookie });
    expect(p.status).toBe(200);
    expect(p.text).not.toContain('data-gate="PCN874_GL_MISMATCH"');
  });

  it('#6 the il_erp_cpa_auditor role itself (CPA_AUDITOR API key) reads rows with REPORTS, none with EXPORTS only', async () => {
    const readAs = async (userId: string) => {
      const k = await createApiKey(DB, A, userId, { keyClass: 'INTEGRATION', tier: 'CPA_AUDITOR', channels: ['REST'], expiresInSec: 3600 });
      return withRequest(pool, { kind: 'API_KEY', bearer: k.token }, 'REST', {}, async (tx) => {
        expect(tx.ctx.effective_tier).toBe('CPA_AUDITOR');
        await tx.client.query('SET LOCAL ROLE il_erp_cpa_auditor');
        const out: Record<string, number> = {};
        for (const r of REPORTS) out[r.view] = Number((await tx.client.query(`SELECT count(*) n FROM ledger.${r.view}`)).rows[0].n);
        return out;
      });
    };
    const withReports = await readAs(await addCpa(DB, A, ['REPORTS']));
    expect(withReports.v_trial_balance).toBeGreaterThan(0);
    expect(withReports.v_account_ledger_report).toBeGreaterThan(0);
    expect(withReports.v_pcn874_workpaper).toBeGreaterThan(0);
    const exportsOnly = await readAs(await addCpa(DB, A, ['EXPORTS']));
    expect(Object.values(exportsOnly).every((n) => n === 0)).toBe(true);
  });

  it('#35 PREPAYBOOK: turnover 100,000 x 5% = 5,000, customer withholding 1,200 offsets the advance -> 3,800 payable', async () => {
    await withR3(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, (c) => c.query(
      `INSERT INTO ledger.tenant_tax_advance_rates (tenant_id, effective_from, advance_mode, rate_bps, ita_notice_ref, created_by)
       VALUES ($1, '2026-01-01', 'PERCENT_OF_TURNOVER', 500, 'SYN-ADV-2026', $2)`, [A.tenantId, A.ownerId]));
    const sale = await doc(DB, A, { type: '305', date: '2026-03-10', lines: [{ qty: 1, total: 10_000_000 }] });   // 100,000.00 net
    if (sale.status === 'PENDING_SHAAM') await shaamApprove(DB, A, sale.docId);
    // a customer receipt (400) of the same month: 1,200.00 withheld at source by the customer, 2,000.00 in cash
    await withR3(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      const d = (await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
           vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
           vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, recipient_signer_name, created_by)
         VALUES ($1,'400',$2,'DRAFT',$3,'2026-03-20','2026-03-20','2026-03-20',$4,200000,0,0,200000,0,200000,120000,'חותם סינתטי',$5) RETURNING id`,
        [A.tenantId, A.series['400'] ?? null, A.customers.b2b1, A.periods2026[3]!, A.ownerId])).rows[0]!.id;
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
         VALUES ($1, $2, 1, '1', 200000)`, [A.tenantId, d]);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [A.tenantId, d, A.ownerId]);
    });
    const [m] = await admin(DB, async (c) => (await c.query(
      `SELECT rate_bps, turnover_net_agorot::text t, gross_advance_agorot::text g, customer_wht_offset_agorot::text o,
              advance_payable_agorot::text p
         FROM ledger.v_prepaybook_advances WHERE month_from = '2026-03-01'`)).rows);
    expect(m).toEqual({ rate_bps: 500, t: '10000000', g: '500000', o: '120000', p: '380000' });
    const { cookie } = await devLogin(web.base, A.ownerId);
    const page = await get(web.base, '/reports/v_prepaybook_advances', { cookie });
    expect(page.status).toBe(200);
    expect(page.text).toContain('₪ 3,800.00');
    expect(page.text).not.toContain('₪ 4,940.00');
  });

  it('a CPA sees rows only with an active engagement that includes REPORTS', async () => {
    // with REPORTS: rows, and the screen works
    const cpaOk = await addCpa(DB, A, ['REPORTS', 'EXPORTS']);
    const ok = await countsAs(cpaOk);
    expect(ok.v_trial_balance).toBeGreaterThan(0);
    const okWeb = await devLogin(web.base, cpaOk);
    const okPage = await get(web.base, '/reports/v_trial_balance', { cookie: okWeb.cookie });
    expect(okPage.status).toBe(200);
    expect(okPage.text).toContain(STATUTORY_REPORT_END_MARKER);

    // active engagement but no REPORTS scope: every view is empty and the screens refuse
    const cpaExports = await addCpa(DB, A, ['EXPORTS']);
    expect(Object.values(await countsAs(cpaExports)).every((n) => n === 0)).toBe(true);
    const exWeb = await devLogin(web.base, cpaExports);
    expect((await get(web.base, '/reports', { cookie: exWeb.cookie })).status).toBe(403);
    const exPage = await get(web.base, '/reports/v_trial_balance', { cookie: exWeb.cookie });
    expect(exPage.status).toBe(403);
    expect(exPage.text).not.toContain(STATUTORY_REPORT_END_MARKER);

    // no engagement at all, or an expired one: begin_request refuses the session, so nothing is read
    for (const cpa of [await addCpa(DB, A, null), await addCpa(DB, A, ['REPORTS'], { expired: true })]) {
      await expect(countsAs(cpa)).rejects.toMatchObject({ status: 401 });
      const w = await devLogin(web.base, cpa);
      const r = await get(web.base, '/reports/v_trial_balance', { cookie: w.cookie });
      expect(r.status).toBe(303);
      expect(r.headers.get('location')).toBe('/login');
    }

    // the CPA database role outside any gateway request sees nothing either
    const zero = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
      await c.query('SET LOCAL ROLE il_erp_cpa_auditor');
      const out: number[] = [];
      for (const r of REPORTS) out.push(Number((await c.query(`SELECT count(*) n FROM ledger.${r.view}`)).rows[0].n));
      await c.query('ROLLBACK');
      return out;
    });
    expect(zero.every((n) => n === 0)).toBe(true);
  });
});
