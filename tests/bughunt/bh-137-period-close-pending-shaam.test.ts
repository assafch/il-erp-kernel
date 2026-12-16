// Bug hunt 2026-12-12, round 7: BH-137 (migration 0930).
//
// A service 305 (no stock line) above the allocation threshold waits in PENDING_SHAAM: it has its number, and the
// entry is posted when the allocation outcome arrives (C-15). Before 0930:
//   (1) ledger.close_period closed the period of its posting date; the approval was then refused 42501 PERIOD_CLOSED;
//   (2) ledger.close_fiscal_year closed the year of its posting date and posted the closing entry; a regular period of a
//       CLOSED year cannot be reopened, so the approval could never post;
//   (3) ledger.lock_vat_period counted waiting documents by vat_period_id only, so a waiting document with no VAT period
//       did not block the lock of the month of its posting date.
// 0860 already held rule (1) for a document with stock lines (PERIOD_CLOSE_PENDING_SHAAM_STOCK); that rule is kept.
// Fix (0930): a REGULAR period cannot leave OPEN and a fiscal year cannot close while a PENDING_SHAAM document has its
// posting date in it (PERIOD_CLOSE_PENDING_SHAAM / FISCAL_YEAR_CLOSE_PENDING_SHAAM, 23514, the message names one waiting
// document); lock_vat_period also counts a waiting document whose posting date is in a month of the VAT report period.
// A FINALIZED or CANCELLED_BEFORE_ISSUE document never blocks.
//
// Synthetic data only: synthetic tenants, customers and invented amounts. Each test seeds its own tenant.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Client } from 'pg';
import { createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { issueApprovalToken } from '../ring2/db-harness.js';
import { seedRing3Tenant, withR3, type Ring3TenantFixture } from '../ring3/db-harness.js';
import { ilId } from '../helpers/il-id.js';

const DB = 'il_erp_bughunt_bh137_test';
type F = Ring3TenantFixture;

const err = async (p: Promise<unknown>): Promise<{ code?: string; message: string }> => {
  try { await p; } catch (e) { return e as { code?: string; message: string }; }
  throw new Error('expected a refusal, the call succeeded');
};
const t3 = <T>(f: F, fn: (c: Client) => Promise<T>) => withR3(DB, 'il_erp_tier3_post', f.tenantId, f.keys.u1, fn);
const one = async <T>(f: F, sql: string, params: unknown[] = []): Promise<T> =>
  t3(f, async (c) => (await c.query(sql, params)).rows[0] as T);

let seq = 0;
const seed = (name: string) => {
  seq += 1;
  return seedRing3Tenant(DB, {
    environment: 'SANDBOX', vatId: ilId(`5113700${seq}`), deductionsFileNo: ilId(`9113700${seq}`),
    legalName: `חברת ${name} סינתטית בע"מ`,
  });
};

/**
 * A service 305 (one line, no item), 18% VAT. pending = true: 20,000 ILS net, allocation forced, it enters PENDING_SHAAM.
 * pending = false: 1,000 ILS net, far below the allocation threshold, it is FINALIZED at once.
 * vatPeriod 'month' = the period of the posting month; null = no VAT period on the draft.
 */
async function pendingService(f: F, date: string, vatPeriod: 'month' | null, pending = true): Promise<{ id: string; docNo: string; status: string }> {
  const month = Number(date.slice(5, 7));
  const net = pending ? 2_000_000 : 100_000;   // agorot
  const vat = net * 18 / 100;
  return t3(f, async (c) => {
    const id = (await c.query<{ id: string }>(
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, force_shaam_allocation,
         doc_date, posting_date, value_date, vat_period_id,
         amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
         amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by)
       VALUES ($1,'305',$2,'DRAFT',$3,$4,$5,$5,$5,$6,$8,0,0,$8,$9,$10,$7) RETURNING id`,
      [f.tenantId, f.series['305'], f.customers.b2b1, pending, date,
       vatPeriod === 'month' ? f.periods2026[month] : null, f.ownerId, net, vat, net + vat])).rows[0]!.id;
    await c.query(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description,
         quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
         vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,1,'2','שירות סינתטי',10000,$4,0,$5,$3,1800,$6)`,
      [f.tenantId, id, f.vatRules.output18, net * 10_000, net, vat]);
    const r = (await c.query<{ final_status: string; doc_no: string }>(
      `SELECT final_status, doc_no FROM ledger.finalize_document($1,$2,$3)`, [f.tenantId, id, f.ownerId])).rows[0]!;
    return { id, docNo: r.doc_no, status: r.final_status };
  });
}

let alloc = 0;
const approve = (f: F, id: string) => t3(f, (c) => c.query(
  `SELECT * FROM ledger.record_shaam_outcome($1,$2,'APPROVED','RESPONDED',$3,$4)`,
  [f.tenantId, id, f.ownerId, `2026091500001370${String(++alloc).padStart(2, '0')}`]));
/** REFUSED_460, then DECISION_CANCEL run by the owner with a document-bound SHAAM_DECISION approval of another user (U3). */
const refuseAndCancel = async (f: F, id: string) => {
  await t3(f, (c) => c.query(
    `SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','סירוב סינתטי')`, [f.tenantId, id, f.ownerId]));
  const tok = await withR3(DB, 'il_erp_tier3_post', f.tenantId, f.keys.u3, (c) =>
    issueApprovalToken(c, f.tenantId, 'SHAAM_DECISION', f.u3Id, id));
  await t3(f, (c) => c.query(
    `SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CANCEL','RESPONDED',$3,NULL,NULL,NULL,NULL,$4)`, [f.tenantId, id, f.ownerId, tok]));
};
const status = async (f: F, id: string) => (await one<{ status: string }>(f, `SELECT status FROM ledger.documents WHERE id = $1`, [id])).status;
const closePeriod = (f: F, month: number, target: 'SOFT_CLOSED' | 'CLOSED') => t3(f, (c) =>
  c.query(`SELECT ledger.close_period($1,$2,$3,$4)`, [f.tenantId, f.periods2026[month], target, f.ownerId]));
const glStatus = async (f: F, month: number) => (await one<{ s: string }>(f,
  `SELECT gl_status s FROM ledger.fiscal_periods WHERE id = $1`, [f.periods2026[month]])).s;
const closeYear = (f: F) => t3(f, async (c) => (await c.query<{ closing_entry_no: string | null }>(
  `SELECT closing_entry_no FROM ledger.close_fiscal_year($1,$2,$3)`, [f.tenantId, f.fy2026Id, f.ownerId])).rows[0]!);
const yearState = async (f: F) => one<{ status: string; closes: number }>(f,
  `SELECT fy.status, (SELECT count(*)::int FROM ledger.journal_entries je
                       WHERE je.tenant_id = fy.tenant_id AND je.fiscal_year_id = fy.id AND je.entry_mode = 'YEAR_END_CLOSE') AS closes
     FROM ledger.fiscal_years fy WHERE fy.id = $1`, [f.fy2026Id]);
const lockVat = async (f: F, period: string) => (await one<{ n: number }>(f,
  `SELECT ledger.lock_vat_period($1,$2,$3) n`, [f.tenantId, period, f.ownerId])).n;
const vatStatus = async (f: F, month: number) => (await one<{ s: string }>(f,
  `SELECT vat_status s FROM ledger.fiscal_periods WHERE id = $1`, [f.periods2026[month]])).s;

describe('BH-137: a period close, a fiscal year close or a VAT lock cannot strand a document that waits for its allocation number', () => {
  beforeAll(async () => { await createFreshTestDatabase(DB); }, 180_000);
  afterAll(async () => { await dropTestDatabase(DB); });

  it('(1) close_period of the posting month is refused while a service 305 waits; accepted after approval and after cancel', async () => {
    const f = await seed('סגירת תקופה');
    const sep = await pendingService(f, '2026-09-15', 'month');
    const aug = await pendingService(f, '2026-08-20', 'month');
    expect([sep.status, aug.status]).toEqual(['PENDING_SHAAM', 'PENDING_SHAAM']);
    // FINALIZED documents of the same months never block
    expect((await pendingService(f, '2026-09-16', 'month', false)).status).toBe('FINALIZED');
    expect((await pendingService(f, '2026-08-21', 'month', false)).status).toBe('FINALIZED');

    for (const target of ['CLOSED', 'SOFT_CLOSED'] as const) {
      const e = await err(closePeriod(f, 9, target));
      expect([e.code, e.message.split(':')[0]]).toEqual(['23514', 'PERIOD_CLOSE_PENDING_SHAAM']);
      expect(e.message).toContain(sep.id);
      expect(e.message).toContain(sep.docNo);
    }
    expect(await glStatus(f, 9)).toBe('OPEN');
    expect((await err(closePeriod(f, 8, 'CLOSED'))).message).toContain(aug.id);
    // a period with no waiting document closes as before
    await closePeriod(f, 7, 'CLOSED');
    expect(await glStatus(f, 7)).toBe('CLOSED');

    // the approval posts (the period is still OPEN), then the close passes
    await approve(f, sep.id);
    expect(await status(f, sep.id)).toBe('FINALIZED');
    await closePeriod(f, 9, 'SOFT_CLOSED');
    await closePeriod(f, 9, 'CLOSED');
    expect(await glStatus(f, 9)).toBe('CLOSED');

    // a refusal followed by the cancel decision releases the period
    await refuseAndCancel(f, aug.id);
    expect(await status(f, aug.id)).toBe('CANCELLED_BEFORE_ISSUE');
    await closePeriod(f, 8, 'CLOSED');
    expect(await glStatus(f, 8)).toBe('CLOSED');
  }, 240_000);

  it('(2) close_fiscal_year is refused while a document of the year waits; no closing entry; accepted after the outcomes', async () => {
    const f = await seed('סגירת שנה');
    const a = await pendingService(f, '2026-11-10', 'month');
    const b = await pendingService(f, '2026-12-31', 'month');
    expect([a.status, b.status]).toEqual(['PENDING_SHAAM', 'PENDING_SHAAM']);
    const before = await yearState(f);
    expect(before.status).not.toBe('CLOSED');

    const e1 = await err(closeYear(f));
    expect([e1.code, e1.message.split(':')[0]]).toEqual(['23514', 'FISCAL_YEAR_CLOSE_PENDING_SHAAM']);
    expect(e1.message).toContain(a.id);
    expect(e1.message).toContain(a.docNo);
    expect(await yearState(f)).toEqual(before);

    await approve(f, a.id);
    const e2 = await err(closeYear(f));
    expect(e2.message.split(':')[0]).toBe('FISCAL_YEAR_CLOSE_PENDING_SHAAM');
    expect(e2.message).toContain(b.id);
    expect(await yearState(f)).toEqual(before);

    await refuseAndCancel(f, b.id);
    expect(await status(f, b.id)).toBe('CANCELLED_BEFORE_ISSUE');
    const r = await closeYear(f);
    expect(r.closing_entry_no).not.toBeNull();
    expect(await yearState(f)).toEqual({ status: 'CLOSED', closes: before.closes + 1 });
  }, 240_000);

  it('(3) lock_vat_period counts a waiting document of a month of the report period whatever its VAT period', async () => {
    const f = await seed('נעילת מעמ');
    const oct = await pendingService(f, '2026-10-15', null);
    const nov = await pendingService(f, '2026-11-15', null);
    expect([oct.status, nov.status]).toEqual(['PENDING_SHAAM', 'PENDING_SHAAM']);

    for (const [period, month, d] of [['202610', 10, oct], ['202611', 11, nov]] as const) {
      const e = await err(lockVat(f, period));
      expect([e.code, e.message.split(':')[0]]).toEqual(['23514', 'PENDING_SHAAM_BLOCKS_VAT_LOCK']);
      expect(e.message).toContain(d.id);
      expect(await vatStatus(f, month)).toBe('OPEN');
    }
    // a month with no waiting document locks as before
    expect(await lockVat(f, '202609')).toBe(1);
    expect(await vatStatus(f, 9)).toBe('LOCKED');

    await approve(f, oct.id);
    expect(await status(f, oct.id)).toBe('FINALIZED');
    await lockVat(f, '202610');
    expect(await vatStatus(f, 10)).toBe('LOCKED');

    await refuseAndCancel(f, nov.id);
    expect(await status(f, nov.id)).toBe('CANCELLED_BEFORE_ISSUE');
    await lockVat(f, '202611');
    expect(await vatStatus(f, 11)).toBe('LOCKED');
  }, 240_000);

  it('(3b) bimonthly: a waiting document of the first month blocks the lock of the two-month report period', async () => {
    seq += 1;
    const f = await seedRing3Tenant(DB, {
      environment: 'SANDBOX', vatId: ilId(`5113700${seq}`), deductionsFileNo: ilId(`9113700${seq}`),
      legalName: 'חברת דו חודשי סינתטית בע"מ', vatFilingFrequency: 'BIMONTHLY',
    });
    const vrp = async (month: number) => (await one<{ v: string }>(f,
      `SELECT vat_report_period::text v FROM ledger.fiscal_periods WHERE id = $1`, [f.periods2026[month]])).v;
    expect([await vrp(9), await vrp(10)]).toEqual(['202610', '202610']);
    const sep = await pendingService(f, '2026-09-10', null);
    expect(sep.status).toBe('PENDING_SHAAM');

    const e = await err(lockVat(f, '202610'));
    expect([e.code, e.message.split(':')[0]]).toEqual(['23514', 'PENDING_SHAAM_BLOCKS_VAT_LOCK']);
    expect(e.message).toContain(sep.id);
    expect([await vatStatus(f, 9), await vatStatus(f, 10)]).toEqual(['OPEN', 'OPEN']);

    await approve(f, sep.id);
    expect(await lockVat(f, '202610')).toBe(2);
    expect([await vatStatus(f, 9), await vatStatus(f, 10)]).toEqual(['LOCKED', 'LOCKED']);
  }, 240_000);
});
