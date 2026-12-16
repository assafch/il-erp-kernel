// Ring 4 · Pack A smoke flow on real PostgreSQL 16 — 100% synthetic data.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase } from './db-harness.js';
import { bal, doc, glBal, PackAFixture, poolValue, q, s4, seedPackA } from './pack-a-harness.js';

const DB = 'il_erp_r4pa_smoke_test';
let A: PackAFixture;

describe('Ring 4 Pack A — smoke', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedPackA(DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברה סינתטית מלאי בע"מ' });
  }, 180_000);
  afterAll(async () => { if (!process.env.PA_KEEP_DB) await dropTestDatabase(DB); });

  it('600 receipt then 305 sale: stock, FIFO layers, receipt and COGS entries', async () => {
    const r = await doc(DB, A, { type: '600', date: '2026-06-01', lines: [{ item: A.pa.items.a, qty: 10, price: 1_000 }] });
    expect(r.status).toBe('FINALIZED');
    expect(await bal(DB, A, A.pa.items.a, A.pa.wh.main)).toEqual({ onHand: s4(10), reserved: 0 });
    expect(await poolValue(DB, A, A.pa.items.a)).toEqual({ qty: s4(10), value: 10_000 });
    expect(await glBal(DB, A, A.r4Accounts.inventoryNonBonded)).toBe(10_000);
    expect(await glBal(DB, A, A.r4Accounts.grni)).toBe(-10_000);

    const s = await doc(DB, A, { type: '305', date: '2026-06-02', lines: [{ item: A.pa.items.a, qty: 4, price: 2_500 }] });
    expect(s.status).toBe('FINALIZED');
    expect(await bal(DB, A, A.pa.items.a, A.pa.wh.main)).toEqual({ onHand: s4(6), reserved: 0 });
    expect(await glBal(DB, A, A.r4Accounts.cogs)).toBe(4_000);
    expect(await glBal(DB, A, A.r4Accounts.inventoryNonBonded)).toBe(6_000);
    const mv = await q<{ moved: string }>(DB, A, `SELECT inventory_moved_qty_scaled4 moved FROM ledger.document_lines WHERE id=$1`, [s.lineIds[0]]);
    expect(Number(mv[0]!.moved)).toBe(s4(4));
  });
});
