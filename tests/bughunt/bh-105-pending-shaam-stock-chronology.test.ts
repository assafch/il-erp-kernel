// Bug hunt 2026-12-12, round 6: BH-105 (migration 0860).
//
// A stock 305 above the allocation threshold enters PENDING_SHAAM (number taken; the stock exit is written at approval,
// with the document posting date). A later-dated exit of the same item and pool was then FINALIZED, and the approval of
// the first document was refused INV_BACKDATED for good: APPROVED was refused, EMERGENCY_USED needs a pool number and
// DECISION_CANCEL needs a prior refusal, so the document kept its number and stayed PENDING_SHAAM (C-15, C-07, C-02).
// Fix (0860):
//   a. the date conditions of the movement trigger (INV_PERIOD_CLOSED, INV_LOCKED_THROUGH, INV_BACKDATED) run when the
//      document enters PENDING_SHAAM; a refusal rolls back the finalize call, number included;
//   b. while the document is PENDING_SHAAM, a new exit of the same item and pool dated after it is refused
//      INV_PENDING_SHAAM_HOLD (the message names the pending document); a second pending document of that item and pool
//      either shares the posting date or is refused;
//   c. a period close or an inventory lock that would cover the stock date of a pending document is refused.
//
// Synthetic data only: synthetic tenants, items and invented amounts. Every test makes its own item.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { openR3Session, waitUntilBlocked } from '../ring3/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase, withR3 } from '../ring4/db-harness.js';
import {
  adminTx, bal, doc, draftDoc, finalize, finalizeDoc, newItem, PackAFixture, q, s4, seedPackA, shaamApprove, shaamRefuse,
} from '../ring4/pack-a-harness.js';

const DB = 'il_erp_bughunt_bh105_test';
let A: PackAFixture;

const err = async (p: Promise<unknown>): Promise<{ code?: string; message: string }> => {
  try { await p; } catch (e) { return e as { code?: string; message: string }; }
  throw new Error('expected a refusal, the call succeeded');
};
const opening = (f: PackAFixture, item: string, qty: number, date = '2026-01-05') =>
  doc(DB, f, { type: '800', date, lines: [{ item, qty, price: 5_000, wh: f.pa.wh.main }] });
// 8 units x 2,000 ILS = 16,000 ILS net: far above the allocation threshold
const bigSale = (f: PackAFixture, item: string, date: string, finalize = true) =>
  doc(DB, f, { type: '305', date, finalize, lines: [{ item, qty: 8, price: 200_000 }] });
// 1 unit x 10 ILS: far below the threshold
const smallSale = (f: PackAFixture, item: string, date: string, type = '305') =>
  doc(DB, f, { type, date, lines: [{ item, qty: 1, price: 1_000 }] });
const docRow = async (f: PackAFixture, id: string) => (await q<{ status: string; doc_no: string | null }>(DB, f,
  `SELECT status, doc_no FROM ledger.documents WHERE id = $1`, [id]))[0]!;
const moves = async (f: PackAFixture, id: string) => (await q<{ d: string; qty: string }>(DB, f,
  `SELECT movement_date::text d, qty_delta_scaled4 qty FROM ledger.inventory_movements WHERE tenant_id = $1 AND source_document_id = $2`,
  [f.tenantId, id])).map((r) => [r.d, Number(r.qty)]);
const seriesLast = async (f: PackAFixture) => Number((await q<{ n: string }>(DB, f,
  `SELECT last_number n FROM ledger.document_series WHERE id = $1`, [f.series['305']]))[0]!.n);

describe('BH-105: a stock document that waits for its allocation number can always post its stock', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedPackA(DB, { environment: 'LIVE', vatId: '510000094', deductionsFileNo: '910000090', legalName: 'חברת המתנה סינתטית בע"מ' });
  }, 180_000);
  afterAll(async () => { await dropTestDatabase(DB); });

  it('OQ-50 (1005): pend; later exits succeed without blocking sales; approval advances stock movement date to keep chronology valid', async () => {
    const it1 = await newItem(DB, A);
    await opening(A, it1, 100);
    const p = await bigSale(A, it1, '2026-06-10');
    expect(p.status).toBe('PENDING_SHAAM');

    // OQ-50: same-date and later exits are NOT blocked while p waits for SHAAM allocation
    expect((await smallSale(A, it1, '2026-06-10')).status).toBe('FINALIZED');
    expect((await smallSale(A, it1, '2026-06-11')).status).toBe('FINALIZED');
    expect((await opening(A, it1, 5, '2026-06-11')).status).toBe('FINALIZED');
    expect((await smallSale(A, it1, '2026-06-12', '200')).status).toBe('FINALIZED');

    // approval succeeds and advances stock movement date to the latest exit date (2026-06-12)
    await shaamApprove(DB, A, p.docId);
    expect((await docRow(A, p.docId)).status).toBe('FINALIZED');
    expect(await moves(A, p.docId)).toEqual([['2026-06-12', -s4(8)]]);
    expect(await bal(DB, A, it1, A.pa.wh.main)).toEqual({ onHand: s4(100 - 1 - 1 - 1 + 5 - 8), reserved: 0 });
  });

  it('a cancelled pending document releases its reservation cleanly', async () => {
    const it2 = await newItem(DB, A);
    await opening(A, it2, 50);
    const p = await bigSale(A, it2, '2026-06-15');
    expect(p.status).toBe('PENDING_SHAAM');
    expect((await smallSale(A, it2, '2026-06-16')).status).toBe('FINALIZED');
    await shaamRefuse(DB, A, p.docId);
    expect((await docRow(A, p.docId)).status).toBe('CANCELLED_BEFORE_ISSUE');
    expect(await bal(DB, A, it2, A.pa.wh.main)).toEqual({ onHand: s4(49), reserved: 0 });
  });

  it('a pend that a later exit already precedes is refused INV_BACKDATED with no number; the same rule as below the threshold', async () => {
    const it3 = await newItem(DB, A);
    await opening(A, it3, 50);
    expect((await smallSale(A, it3, '2026-07-20')).status).toBe('FINALIZED');

    // below the threshold: refused at finalize (unchanged)
    const small = await err(smallSale(A, it3, '2026-07-19'));
    expect(small.code).toBe('23514');
    expect(small.message).toMatch(/^INV_BACKDATED: 2026-07-19 precedes an existing exit of item /);

    // above the threshold: now refused at PENDING_SHAAM entry, with the same code; the finalize call rolls back
    const d = await bigSale(A, it3, '2026-07-19', false);
    const before = await seriesLast(A);
    const big = await err(finalizeDoc(DB, A, d.docId));
    expect(big.code).toBe('23514');
    expect(big.message).toMatch(/^INV_BACKDATED: 2026-07-19 precedes an existing exit of item /);
    expect(await docRow(A, d.docId)).toEqual({ status: 'DRAFT', doc_no: null });
    expect(await seriesLast(A)).toBe(before);
    expect(await q(DB, A, `SELECT 1 FROM ledger.shaam_allocations WHERE tenant_id = $1 AND document_id = $2`, [A.tenantId, d.docId])).toHaveLength(0);
    expect(await bal(DB, A, it3, A.pa.wh.main)).toEqual({ onHand: s4(49), reserved: 0 });
  });

  it('OQ-50 (1005): multiple pending documents on different dates approve in any order without INV_BACKDATED', async () => {
    const it4 = await newItem(DB, A);
    await opening(A, it4, 100);
    const p1 = await bigSale(A, it4, '2026-08-10');
    const p2 = await bigSale(A, it4, '2026-08-11');
    const p3 = await bigSale(A, it4, '2026-08-09');
    expect([p1.status, p2.status, p3.status]).toEqual(['PENDING_SHAAM', 'PENDING_SHAAM', 'PENDING_SHAAM']);
    // approve latest date first, then earlier dates — earlier ones advance their movement date to 2026-08-11
    await shaamApprove(DB, A, p2.docId);
    await shaamApprove(DB, A, p1.docId);
    await shaamApprove(DB, A, p3.docId);
    for (const p of [p1, p2, p3]) expect(await moves(A, p.docId)).toEqual([['2026-08-11', -s4(8)]]);
    expect(await bal(DB, A, it4, A.pa.wh.main)).toEqual({ onHand: s4(76), reserved: 0 });
  });

  it('a period close and an inventory lock that cover a pending stock date are refused until the outcome is recorded', async () => {
    const T = await seedPackA(DB, { environment: 'SANDBOX', vatId: '510000102', deductionsFileNo: '910000108', legalName: 'חברת סגירה סינתטית בע"מ' });
    const it5 = await newItem(DB, T);
    await opening(T, it5, 20);
    const p = await bigSale(T, it5, '2026-03-10');
    expect(p.status).toBe('PENDING_SHAAM');
    const march = T.periods2026[3]!;
    const close = () => withR3(DB, 'il_erp_tier3_post', T.tenantId, T.keys.u1, (c) =>
      c.query(`SELECT ledger.close_period($1,$2,'SOFT_CLOSED',$3,NULL)`, [T.tenantId, march, T.ownerId]));
    const lock = (through: string) => adminTx(DB, T.tenantId, (c) => c.query(
      `UPDATE ledger.tenant_enabled_packs SET inventory_locked_through = $2 WHERE tenant_id = $1 AND pack_code = 'PACK_INVENTORY_COMMERCE'`,
      [T.tenantId, through]));
    const gl = async () => (await q<{ s: string }>(DB, T, `SELECT gl_status s FROM ledger.fiscal_periods WHERE id = $1`, [march]))[0]!.s;

    const ec = await err(close());
    expect(ec.code).toBe('23514');
    expect(ec.message).toMatch(/^PERIOD_CLOSE_PENDING_SHAAM_STOCK: /);
    expect(ec.message).toContain(p.docId);
    expect(await gl()).toBe('OPEN');
    const el = await err(lock('2026-03-31'));
    expect(el.code).toBe('23514');
    expect(el.message).toMatch(/^INV_LOCK_PENDING_SHAAM_STOCK: /);
    await lock('2026-03-09');   // a lock before the pending date stays possible

    await shaamApprove(DB, T, p.docId);
    expect(await moves(T, p.docId)).toEqual([['2026-03-10', -s4(8)]]);
    await lock('2026-03-31');
    await close();
    expect(await gl()).toBe('SOFT_CLOSED');
  }, 180_000);

  it('OQ-50 (1005) two sessions: a later exit succeeds after pend commits, and pend approval still posts', async () => {
    const it6 = await newItem(DB, A);
    await opening(A, it6, 100);
    const d1 = await bigSale(A, it6, '2026-09-10', false);
    const d2 = await withR3(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, (c) =>
      draftDoc(c, A, { type: '305', date: '2026-09-11', lines: [{ item: it6, qty: 1, price: 1_000 }] }));
    const s1 = await openR3Session(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    const s2 = await openR3Session(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    try {
      expect(await finalize(s1.client, A, d1.docId)).toBe('PENDING_SHAAM');
      const second = finalize(s2.client, A, d2.docId).then(
        (s) => ({ ok: true as const, s }),
        (e: { code?: string; message: string }) => ({ ok: false as const, code: e.code, message: e.message }));
      await waitUntilBlocked(DB, s2.pid, 20_000);
      await s1.client.query('COMMIT');
      const r = await second;
      expect(r).toEqual({ ok: true, s: 'FINALIZED' });
      await s2.client.query('COMMIT');
    } finally {
      await s1.client.end().catch(() => undefined);
      await s2.client.end().catch(() => undefined);
    }
    await shaamApprove(DB, A, d1.docId);
    expect(await moves(A, d1.docId)).toEqual([['2026-09-11', -s4(8)]]);
  }, 60_000);

  it('OQ-50 (1005) two sessions, two series: a delivery note 200 succeeds alongside a pend, and pend approval still posts', async () => {
    const it8 = await newItem(DB, A);
    await opening(A, it8, 100);
    const d1 = await bigSale(A, it8, '2026-11-10', false);
    const d2 = await withR3(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, (c) =>
      draftDoc(c, A, { type: '200', date: '2026-11-11', customer: A.customers.b2b2, lines: [{ item: it8, qty: 1, price: 1_000 }] }));
    const s1 = await openR3Session(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    const s2 = await openR3Session(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    try {
      expect(await finalize(s1.client, A, d1.docId)).toBe('PENDING_SHAAM');
      const second = finalize(s2.client, A, d2.docId).then(
        (s) => ({ ok: true as const, s }),
        (e: { code?: string; message: string }) => ({ ok: false as const, code: e.code, message: e.message }));
      await waitUntilBlocked(DB, s2.pid, 20_000);
      await s1.client.query('COMMIT');
      const r = await second;
      expect(r).toEqual({ ok: true, s: 'FINALIZED' });
      await s2.client.query('COMMIT');
    } finally {
      await s1.client.end().catch(() => undefined);
      await s2.client.end().catch(() => undefined);
    }
    await shaamApprove(DB, A, d1.docId);
    expect(await moves(A, d1.docId)).toEqual([['2026-11-11', -s4(8)]]);
  }, 60_000);

  it('two sessions: a pend that waits for a later exit is refused INV_BACKDATED when the exit commits, with no number', async () => {
    const it7 = await newItem(DB, A);
    await opening(A, it7, 100);
    const d1 = await withR3(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, (c) =>
      draftDoc(c, A, { type: '305', date: '2026-10-11', lines: [{ item: it7, qty: 1, price: 1_000 }] }));
    const d2 = await bigSale(A, it7, '2026-10-10', false);
    const s1 = await openR3Session(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    const s2 = await openR3Session(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    try {
      expect(await finalize(s1.client, A, d1.docId)).toBe('FINALIZED');
      const second = finalize(s2.client, A, d2.docId).then(
        (s) => ({ ok: true as const, s }),
        (e: { code?: string; message: string }) => ({ ok: false as const, code: e.code, message: e.message }));
      await waitUntilBlocked(DB, s2.pid, 20_000);
      await s1.client.query('COMMIT');
      const r = await second;
      expect(r.ok).toBe(false);
      if (!r.ok) {
        expect(r.code).toBe('23514');
        expect(r.message).toMatch(/^INV_BACKDATED: 2026-10-10 precedes an existing exit of item /);
      }
      await s2.client.query('ROLLBACK');
    } finally {
      await s1.client.end().catch(() => undefined);
      await s2.client.end().catch(() => undefined);
    }
    expect(await docRow(A, d2.docId)).toEqual({ status: 'DRAFT', doc_no: null });
  }, 60_000);
});
