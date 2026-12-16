// Ring 4 · Pack A — Gate A4 torture tests on documents (real PostgreSQL 16, 100% synthetic data).
// Every document goes through the real finalize_document() / record_shaam_outcome() wrappers as U1.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { createFreshTestDatabase, dropTestDatabase, directSqlDbUrl, gatewayDbUrl } from './db-harness.js';
import {
  adminTx, bal, doc, finalize, finalizeDoc, glBal, negativeStockToken, newItem, PackAFixture, packJe,
  poolValue, q, s4, seedPackA, shaamApprove, shaamRefuse,
} from './pack-a-harness.js';

const DB = 'il_erp_r4pa_docs_test';
let A: PackAFixture; // FIFO, PERPETUAL
let M: PackAFixture; // MOVING_AVERAGE, PERPETUAL

const err = async (p: Promise<unknown>): Promise<{ code?: string; message: string }> => {
  try { await p; } catch (e) { return e as { code?: string; message: string }; }
  throw new Error('expected a refusal, the call succeeded');
};
const opening = (f: PackAFixture, item: string, qty: number, unit: number, wh?: string, date = '2026-01-05') =>
  doc(DB, f, { type: '800', date, lines: [{ item, qty, price: unit, wh: wh ?? f.pa.wh.main }] });
const movements = (f: PackAFixture, docId: string) => q<{ kind: string; qty: string; cost: string; je: string | null; item_id: string; lot_id: string | null; wh: string }>(
  DB, f, `SELECT movement_kind kind, qty_delta_scaled4 qty, total_cost_agorot cost, cogs_je_id je, item_id, lot_id, warehouse_id wh
            FROM ledger.inventory_movements WHERE tenant_id=$1 AND source_document_id=$2 ORDER BY movement_seq`, [f.tenantId, docId]);

describe('Ring 4 Pack A — Gate A4 document torture tests', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedPackA(DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברת מלאי FIFO סינתטית בע"מ' });
    M = await seedPackA(DB, { environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'חברת ממוצע נע סינתטית בע"מ' },
      { inventory_costing_method: 'MOVING_AVERAGE', inventory_gl_mode: 'PERPETUAL' });
  }, 240_000);
  afterAll(async () => { if (!process.env.PA_KEEP_DB) await dropTestDatabase(DB); });

  it('#4 a 305 with 5 stock lines: 5 movements share one cogs_je_id; SALES_INVOICE + INVENTORY_COGS on one source_doc_id', async () => {
    const items = [await newItem(DB, A), await newItem(DB, A), await newItem(DB, A), await newItem(DB, A), await newItem(DB, A)];
    for (const [i, it] of items.entries()) await opening(A, it, 10, 1_000 * (i + 1));
    const s = await doc(DB, A, { type: '305', date: '2026-02-10', lines: items.map((it) => ({ item: it, qty: 2, price: 9_000 })) });
    expect(s.status).toBe('FINALIZED');
    const mv = await movements(A, s.docId);
    expect(mv).toHaveLength(5);
    expect(new Set(mv.map((m) => m.je)).size).toBe(1);
    expect(mv[0]!.je).not.toBeNull();
    expect(mv.map((m) => Number(m.cost))).toEqual([-2_000, -4_000, -6_000, -8_000, -10_000]);
    const jes = await q<{ entry_mode: string; source_system: string }>(DB, A,
      `SELECT entry_mode, source_system FROM ledger.journal_entries WHERE tenant_id=$1 AND source_doc_id=$2 ORDER BY entry_mode`, [A.tenantId, s.docId]);
    expect(jes).toHaveLength(2);
    expect(jes.map((j) => j.entry_mode)).toContain('INVENTORY_COGS');
    expect(String(jes.find((j) => j.entry_mode !== 'INVENTORY_COGS')!.source_system)).not.toMatch(/^PACK:/);
    const je = await packJe(DB, A, s.docId);
    expect(je.INVENTORY_COGS![A.r4Accounts.cogs]).toBe(30_000);
    expect(je.INVENTORY_COGS![A.r4Accounts.inventoryNonBonded]).toBe(-30_000);
  });

  it('#5 PENDING_SHAAM reserves 8 of 10; a 5-unit sale is refused (2 free); cancel releases; approval moves stock + COGS', async () => {
    const it5 = await newItem(DB, A);
    await opening(A, it5, 10, 5_000);
    const a = await doc(DB, A, { type: '305', date: '2026-06-15', lines: [{ item: it5, qty: 8, price: 200_000 }] }); // 16,000 ₪ net
    expect(a.status).toBe('PENDING_SHAAM');
    expect(await bal(DB, A, it5, A.pa.wh.main)).toEqual({ onHand: s4(10), reserved: s4(8) });
    expect((await q(DB, A, `SELECT 1 FROM ledger.inventory_movements WHERE tenant_id=$1 AND source_document_id=$2`, [A.tenantId, a.docId]))).toHaveLength(0);

    const e = await err(doc(DB, A, { type: '305', date: '2026-06-16', lines: [{ item: it5, qty: 5, price: 1_000 }] }));
    expect(e.code).toBe('23514');
    expect(e.message).toMatch(/^INV_NEGATIVE_STOCK/);

    await shaamRefuse(DB, A, a.docId);
    expect((await q<{ status: string }>(DB, A, `SELECT status FROM ledger.documents WHERE id=$1`, [a.docId]))[0]!.status).toBe('CANCELLED_BEFORE_ISSUE');
    expect(await bal(DB, A, it5, A.pa.wh.main)).toEqual({ onHand: s4(10), reserved: 0 });
    expect((await q<{ status: string }>(DB, A, `SELECT status FROM ledger.inventory_reservations WHERE document_id=$1`, [a.docId])).map((r) => r.status)).toEqual(['RELEASED']);

    const b = await doc(DB, A, { type: '305', date: '2026-06-16', lines: [{ item: it5, qty: 5, price: 1_000 }] });
    expect(b.status).toBe('FINALIZED');
    expect(await bal(DB, A, it5, A.pa.wh.main)).toEqual({ onHand: s4(5), reserved: 0 });

    const c = await doc(DB, A, { type: '305', date: '2026-06-17', lines: [{ item: it5, qty: 3, price: 400_000 }] }); // 12,000 ₪
    expect(c.status).toBe('PENDING_SHAAM');
    expect(await bal(DB, A, it5, A.pa.wh.main)).toEqual({ onHand: s4(5), reserved: s4(3) });
    await shaamApprove(DB, A, c.docId);
    expect(await bal(DB, A, it5, A.pa.wh.main)).toEqual({ onHand: s4(2), reserved: 0 });
    const mv = await movements(A, c.docId);
    expect(mv.map((m) => [m.kind, Number(m.qty), Number(m.cost)])).toEqual([['SALES_DIRECT_305_320', -s4(3), -15_000]]);
    expect((await packJe(DB, A, c.docId)).INVENTORY_COGS![A.r4Accounts.cogs]).toBe(15_000);
    expect((await q<{ status: string }>(DB, A, `SELECT status FROM ledger.inventory_reservations WHERE document_id=$1`, [c.docId])).map((r) => r.status)).toEqual(['CONSUMED']);
  });

  it('#6 symmetric quantity ownership: 200(6)->305(10) moves exactly 4; 305->200 and 700->600 move 0 twice; 340 moves 0; a -2 line returns 2', async () => {
    const it6 = await newItem(DB, A);
    await opening(A, it6, 50, 1_000);
    const dn = await doc(DB, A, { type: '200', date: '2026-02-01', lines: [{ item: it6, qty: 6, price: 2_000 }] });
    expect(await bal(DB, A, it6, A.pa.wh.main)).toEqual({ onHand: s4(44), reserved: 0 });
    const inv = await doc(DB, A, { type: '305', date: '2026-02-02', lines: [{ item: it6, qty: 10, price: 2_000 }],
      links: [{ line: 0, source: dn.lineIds[0]!, kind: 'FULFILLMENT', qty: 6 }] });
    expect(await bal(DB, A, it6, A.pa.wh.main)).toEqual({ onHand: s4(40), reserved: 0 });
    expect((await movements(A, inv.docId)).map((m) => Number(m.qty))).toEqual([-s4(4)]);
    const moved = await q<{ m: string }>(DB, A, `SELECT inventory_moved_qty_scaled4 m FROM ledger.document_lines WHERE id = ANY($1) ORDER BY id`, [[dn.lineIds[0], inv.lineIds[0]]]);
    expect(moved.map((r) => Number(r.m)).sort((x, y) => x - y)).toEqual([s4(4), s4(6)]);

    // reverse flow: invoice first, delivery note linked to it
    const inv2 = await doc(DB, A, { type: '305', date: '2026-02-03', lines: [{ item: it6, qty: 10, price: 2_000 }] });
    const dn2 = await doc(DB, A, { type: '200', date: '2026-02-04', lines: [{ item: it6, qty: 10, price: 2_000 }],
      links: [{ line: 0, source: inv2.lineIds[0]!, kind: 'FULFILLMENT', qty: 10 }] });
    expect(await movements(A, dn2.docId)).toHaveLength(0);
    expect(await bal(DB, A, it6, A.pa.wh.main)).toEqual({ onHand: s4(30), reserved: 0 });

    // 700 first, 600 linked to it
    const pi = await doc(DB, A, { type: '700', date: '2026-02-05', lines: [{ item: it6, qty: 10, price: 1_000 }] });
    expect((await movements(A, pi.docId)).map((m) => [m.kind, Number(m.qty), Number(m.cost)])).toEqual([['PURCHASE_DIRECT_700', s4(10), 10_000]]);
    const gr = await doc(DB, A, { type: '600', date: '2026-02-06', lines: [{ item: it6, qty: 10, price: 1_000 }],
      links: [{ line: 0, source: pi.lineIds[0]!, kind: 'FULFILLMENT', qty: 10 }] });
    expect(await movements(A, gr.docId)).toHaveLength(0);
    expect(await bal(DB, A, it6, A.pa.wh.main)).toEqual({ onHand: s4(40), reserved: 0 });
    // the 700's receipt entry reclasses the purchase-line account into inventory
    expect((await packJe(DB, A, pi.docId)).INVENTORY_RECEIPT).toEqual({ [A.r4Accounts.inventoryNonBonded]: 10_000, [A.accounts.expense]: -10_000 });

    const deal = await doc(DB, A, { type: '340', date: '2026-02-07', lines: [{ item: it6, qty: 5, price: 2_000 }] });
    expect(deal.status).toBe('FINALIZED');
    expect(await movements(A, deal.docId)).toHaveLength(0);

    const mix = await doc(DB, A, { type: '305', date: '2026-02-08', lines: [{ item: it6, qty: 3, price: 2_000 }, { item: it6, qty: -2, price: 2_000 }] });
    expect((await movements(A, mix.docId)).map((m) => [m.kind, Number(m.qty), Number(m.cost)]))
      .toEqual([['SALES_DIRECT_305_320', -s4(3), -3_000], ['SALES_RETURN_210', s4(2), 2_000]]);
    expect(await bal(DB, A, it6, A.pa.wh.main)).toEqual({ onHand: s4(39), reserved: 0 });
  });

  it('#7 PERPETUAL 700 linked to a EUR 600: GRNI to 0.00, FX 100 ₪ to FX_DIFF, PPV 410 ₪ split 164 inventory / 246 COGS', async () => {
    const it7 = await newItem(DB, A);
    const gr = await doc(DB, A, { type: '600', date: '2026-03-01', ccy: 'EUR', fxRateMicros: 4_000_000,
      lines: [{ item: it7, qty: 100, price: 4_000, fxMinor: 100_000 }] });                // 100 × 10 EUR × 4.00 = 4,000 ₪
    expect(await glBal(DB, A, A.r4Accounts.grni)).toBeLessThan(0);
    const grniBefore = await glBal(DB, A, A.r4Accounts.grni);
    const fxBefore = await glBal(DB, A, A.pa.acc.fx);
    const cogsBefore = await glBal(DB, A, A.r4Accounts.cogs);
    const invBefore = await glBal(DB, A, A.r4Accounts.inventoryNonBonded);
    const sale = await doc(DB, A, { type: '305', date: '2026-03-05', lines: [{ item: it7, qty: 60, price: 6_000 }] });
    expect((await packJe(DB, A, sale.docId)).INVENTORY_COGS![A.r4Accounts.cogs]).toBe(240_000);       // 2,400 ₪
    const pi = await doc(DB, A, { type: '700', date: '2026-03-10', ccy: 'EUR', fxRateMicros: 4_100_000,
      lines: [{ item: it7, qty: 100, price: 4_510, fxMinor: 110_000 }],                    // 100 × 11 EUR × 4.10 = 4,510 ₪
      links: [{ line: 0, source: gr.lineIds[0]!, kind: 'FULFILLMENT', qty: 100 }] });
    expect(await movements(A, pi.docId)).toHaveLength(0);
    const je = (await packJe(DB, A, pi.docId)).INVENTORY_RECEIPT!;
    expect(je).toEqual({
      [A.r4Accounts.grni]: 400_000, [A.pa.acc.fx]: 10_000, [A.r4Accounts.inventoryNonBonded]: 16_400,
      [A.r4Accounts.cogs]: 24_600, [A.accounts.expense]: -451_000,
    });
    expect(await glBal(DB, A, A.r4Accounts.grni) - grniBefore).toBe(400_000);
    expect(await glBal(DB, A, A.pa.acc.fx) - fxBefore).toBe(10_000);
    expect(await glBal(DB, A, A.r4Accounts.cogs) - cogsBefore).toBe(240_000 + 24_600);
    expect(await glBal(DB, A, A.r4Accounts.inventoryNonBonded) - invBefore).toBe(-240_000 + 16_400);
    const adj = await q<{ kind: string; v: string }>(DB, A, `SELECT source_kind kind, delta_value_agorot v FROM ledger.inventory_layer_cost_adjustments
       WHERE tenant_id=$1 AND source_document_line_id=$2`, [A.tenantId, pi.lineIds[0]]);
    expect(adj.map((r) => [r.kind, Number(r.v)])).toEqual([['PPV', 16_400]]);
    expect(await poolValue(DB, A, it7)).toEqual({ qty: s4(40), value: 160_000 + 16_400 });
  });

  it('#8 MOVING_AVERAGE: 10 @ 100 ₪ + 10 @ 200 ₪, sell 10 -> COGS 1,500 ₪ (never 1,000); avg ledger equals GL to the agora', async () => {
    const it8 = await newItem(DB, M);
    const inv0 = await glBal(DB, M, M.r4Accounts.inventoryNonBonded);
    await doc(DB, M, { type: '600', date: '2026-04-01', lines: [{ item: it8, qty: 10, price: 10_000 }] });
    await doc(DB, M, { type: '600', date: '2026-04-02', lines: [{ item: it8, qty: 10, price: 20_000 }] });
    const s = await doc(DB, M, { type: '305', date: '2026-04-03', lines: [{ item: it8, qty: 10, price: 30_000 }] });
    expect((await packJe(DB, M, s.docId)).INVENTORY_COGS![M.r4Accounts.cogs]).toBe(150_000);
    const avg = await q<{ q: string; v: string }>(DB, M, `SELECT post_qty_scaled4 q, post_value_agorot v FROM ledger.inventory_avg_cost_ledger
       WHERE tenant_id=$1 AND item_id=$2 ORDER BY event_seq DESC LIMIT 1`, [M.tenantId, it8]);
    expect([Number(avg[0]!.q), Number(avg[0]!.v)]).toEqual([s4(10), 150_000]);
    expect(await glBal(DB, M, M.r4Accounts.inventoryNonBonded) - inv0).toBe(150_000);
  });

  it('#9 rounding sweep: 3 units for 10.00 ₪, three single sales cost 3.33, 3.33, 3.34; quantity 0 leaves value 0.00 ₪ (FIFO and MA)', async () => {
    for (const f of [A, M]) {
      const it9 = await newItem(DB, f);
      await doc(DB, f, { type: '600', date: '2026-04-10', lines: [{ item: it9, qty: 3, total: 1_000 }] });
      const costs: number[] = [];
      for (let d = 11; d <= 13; d++) {
        const s = await doc(DB, f, { type: '305', date: `2026-04-${d}`, lines: [{ item: it9, qty: 1, price: 2_000 }] });
        costs.push(-Number((await movements(f, s.docId))[0]!.cost));
      }
      expect(costs).toEqual([333, 333, 334]);
      expect(await poolValue(DB, f, it9)).toEqual({ qty: 0, value: 0 });
    }
  });

  it('#11 negative stock with OVERRIDE_NEGATIVE_STOCK: shortfall 5 at 10 ₪; a receipt of 8 @ 12 ₪ settles it (+10 ₪ COGS) and leaves 3 @ 12 ₪', async () => {
    const it11 = await newItem(DB, A);
    await doc(DB, A, { type: '600', date: '2026-05-01', lines: [{ item: it11, qty: 1, price: 1_000 }] });
    await doc(DB, A, { type: '305', date: '2026-05-02', lines: [{ item: it11, qty: 1, price: 2_000 }] });
    // without a token: refused
    const no = await err(doc(DB, A, { type: '305', date: '2026-05-03', lines: [{ item: it11, qty: 5, price: 2_000 }] }));
    expect(no.message).toMatch(/^INV_NEGATIVE_STOCK/);
    const d = await doc(DB, A, { type: '305', date: '2026-05-03', lines: [{ item: it11, qty: 5, price: 2_000 }], finalize: false });
    const tok = await negativeStockToken(DB, A, d.docId);
    expect(await finalizeDoc(DB, A, d.docId, tok)).toBe('FINALIZED');
    const sq = await q<{ o: string; r: string; p: string }>(DB, A, `SELECT original_deficit_scaled4 o, remaining_deficit_scaled4 r, provisional_unit_cost_micros p
       FROM ledger.inventory_shortfall_queue WHERE tenant_id=$1 AND item_id=$2`, [A.tenantId, it11]);
    expect(sq.map((r) => [Number(r.o), Number(r.r), Number(r.p)])).toEqual([[s4(5), s4(5), 10_000_000]]);
    expect((await packJe(DB, A, d.docId)).INVENTORY_COGS![A.r4Accounts.cogs]).toBe(5_000);
    expect((await q<{ c: string | null }>(DB, A, `SELECT consumed_at c FROM ledger.approval_tokens WHERE id=$1`, [tok]))[0]!.c).not.toBeNull();
    expect(await bal(DB, A, it11, A.pa.wh.main)).toEqual({ onHand: -s4(5), reserved: 0 });

    const r = await doc(DB, A, { type: '600', date: '2026-05-04', lines: [{ item: it11, qty: 8, price: 1_200 }] });
    const je = await packJe(DB, A, r.docId);
    expect(je.INVENTORY_RECEIPT).toEqual({ [A.r4Accounts.inventoryNonBonded]: 9_600, [A.r4Accounts.grni]: -9_600 });
    expect(je.INVENTORY_COGS).toEqual({ [A.r4Accounts.cogs]: 1_000, [A.r4Accounts.inventoryNonBonded]: -1_000 });
    expect((await q<{ r: string }>(DB, A, `SELECT remaining_deficit_scaled4 r FROM ledger.inventory_shortfall_queue WHERE tenant_id=$1 AND item_id=$2`,
      [A.tenantId, it11]))[0]!.r).toBe('0');
    expect(await poolValue(DB, A, it11)).toEqual({ qty: s4(3), value: 3_600 });
    expect(await bal(DB, A, it11, A.pa.wh.main)).toEqual({ onHand: s4(3), reserved: 0 });
  });

  it('#12 two READ COMMITTED sessions each sell 8 of 10 in one warehouse: the second is refused INV_NEGATIVE_STOCK, 0 deadlocks', async () => {
    const it12 = await newItem(DB, A);
    await opening(A, it12, 10, 1_000);
    const s1 = new Client({ connectionString: directSqlDbUrl(DB) });
    const s2 = new Client({ connectionString: directSqlDbUrl(DB) });
    await s1.connect(); await s2.connect();
    const open = async (c: Client) => {
      await c.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await c.query('SET LOCAL ROLE il_erp_tier3_post');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
      await c.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [A.tenantId, A.keys.u1]);
    };
    // drafts are committed first (an open draft holds KEY SHARE on its series row, which finalize locks FOR UPDATE)
    const d1 = await doc(DB, A, { type: '305', date: '2026-06-20', lines: [{ item: it12, qty: 8, price: 1_000 }], finalize: false });
    const d2 = await doc(DB, A, { type: '305', date: '2026-06-20', lines: [{ item: it12, qty: 8, price: 1_000 }], finalize: false });
    try {
      await open(s1); await open(s2);
      await s2.query(`SET LOCAL lock_timeout = '20s'`);
      await finalize(s1, A, d1.docId);                      // s1 holds the tenant / pool / balance locks
      const p2 = finalize(s2, A, d2.docId).then(() => null, (e: { code?: string; message: string }) => e);
      await new Promise((r) => setTimeout(r, 300));
      await s1.query('COMMIT');
      const e2 = await p2;
      await s2.query('ROLLBACK');
      expect(e2).not.toBeNull();
      expect(e2!.code).not.toBe('40P01');
      expect(e2!.message).toMatch(/^INV_NEGATIVE_STOCK/);
    } finally {
      await s1.query('ROLLBACK').catch(() => {}); await s2.query('ROLLBACK').catch(() => {});
      await s1.end(); await s2.end();
    }
    expect(await bal(DB, A, it12, A.pa.wh.main)).toEqual({ onHand: s4(2), reserved: 0 });
  });

  it('#13 backdating: a receipt into a CLOSED period and a receipt dated before a later exit are both refused BEFORE INSERT', async () => {
    const it13 = await newItem(DB, A);
    await opening(A, it13, 5, 1_000, undefined, '2026-07-01');
    await doc(DB, A, { type: '305', date: '2026-07-20', lines: [{ item: it13, qty: 2, price: 2_000 }] });
    const back = await err(doc(DB, A, { type: '810', date: '2026-07-10', lines: [{ item: it13, qty: 1, price: 1_000 }] }));
    expect(back.message).toMatch(/^INV_BACKDATED/);
    await adminTx(DB, A.tenantId, (c) => c.query(`UPDATE ledger.fiscal_periods SET gl_status='CLOSED' WHERE tenant_id=$1 AND period_code='2026-08'`, [A.tenantId]));
    try {
      const closed = await err(doc(DB, A, { type: '810', date: '2026-08-10', lines: [{ item: it13, qty: 1, price: 1_000 }] }));
      expect(closed.message).toMatch(/INV_PERIOD_CLOSED|PERIOD/);
    } finally {
      await adminTx(DB, A.tenantId, (c) => c.query(`UPDATE ledger.fiscal_periods SET gl_status='OPEN' WHERE tenant_id=$1 AND period_code='2026-08'`, [A.tenantId]));
    }
    expect(await bal(DB, A, it13, A.pa.wh.main)).toEqual({ onHand: s4(3), reserved: 0 });
  });

  it('#14 830 transfers: BONDED->REGULAR and CONSIGNMENT_IN->REGULAR refused, no to_warehouse refused; REGULAR->REGULAR keeps the layer, 0 GL', async () => {
    const it14 = await newItem(DB, A);
    await opening(A, it14, 10, 1_500);
    await opening(A, it14, 10, 1_500, A.pa.wh.bonded);
    await opening(A, it14, 10, 0, A.pa.wh.consIn);
    const bonded = await err(doc(DB, A, { type: '830', date: '2026-02-01', lines: [{ item: it14, qty: 1, price: 0, wh: A.pa.wh.bonded, toWh: A.pa.wh.main }] }));
    expect(bonded.message).toMatch(/^INV_TRANSFER_POOL_MISMATCH/);
    const cons = await err(doc(DB, A, { type: '830', date: '2026-02-01', lines: [{ item: it14, qty: 1, price: 0, wh: A.pa.wh.consIn, toWh: A.pa.wh.main }] }));
    expect(cons.message).toMatch(/^INV_TRANSFER_POOL_MISMATCH/);
    const noTo = await err(doc(DB, A, { type: '830', date: '2026-02-01', lines: [{ item: it14, qty: 1, price: 0, wh: A.pa.wh.main }] }));
    expect(noTo.message).toMatch(/^INV_TRANSFER_TO_WAREHOUSE_REQUIRED/);
    const layersBefore = await q(DB, A, `SELECT id, remaining_qty_scaled4 FROM ledger.inventory_cost_layers WHERE tenant_id=$1 AND item_id=$2 ORDER BY id`, [A.tenantId, it14]);
    const t = await doc(DB, A, { type: '830', date: '2026-02-01', lines: [{ item: it14, qty: 4, price: 0, wh: A.pa.wh.main, toWh: A.pa.wh.second }] });
    expect((await movements(A, t.docId)).map((m) => [m.kind, Number(m.qty), Number(m.cost)]))
      .toEqual([['TRANSFER_OUT_830', -s4(4), 0], ['TRANSFER_IN_830', s4(4), 0]]);
    expect(await q(DB, A, `SELECT id, remaining_qty_scaled4 FROM ledger.inventory_cost_layers WHERE tenant_id=$1 AND item_id=$2 ORDER BY id`, [A.tenantId, it14])).toEqual(layersBefore);
    expect(await packJe(DB, A, t.docId)).toEqual({});
    expect(await bal(DB, A, it14, A.pa.wh.main)).toEqual({ onHand: s4(6), reserved: 0 });
    expect(await bal(DB, A, it14, A.pa.wh.second)).toEqual({ onHand: s4(4), reserved: 0 });
  });

  it('#23 VIRTUAL_KIT: info-only components ignored, 1/3 ratio exact; BOM changed 1 Feb, a return of the 15 Jan sale restores the January components at January cost', async () => {
    const { kit, x, y, a } = A.pa.items;
    await opening(A, x, 100, 1_000, undefined, '2026-01-02');
    await opening(A, y, 100, 3_000, undefined, '2026-01-02');
    const aBefore = await bal(DB, A, a, A.pa.wh.main);
    const sale = await doc(DB, A, { type: '305', date: '2026-01-15', lines: [{ item: kit, qty: 3, price: 50_000 }] });
    expect((await movements(A, sale.docId)).map((m) => [m.kind, m.item_id, Number(m.qty), Number(m.cost)]))
      .toEqual([['KIT_COMPONENT_OUT', x, -s4(6), -6_000], ['KIT_COMPONENT_OUT', y, -s4(1), -3_000]]);
    expect(await bal(DB, A, a, A.pa.wh.main)).toEqual(aBefore);            // info-only component never moves
    // overlapping BOM versions are refused (GiST)
    const ov = await err(adminTx(DB, A.tenantId, (c) => c.query(
      `INSERT INTO ledger.item_components (tenant_id, parent_item_id, component_item_id, parent_qty_scaled4, component_qty_scaled4, effective_from, sort_order)
       VALUES ($1,$2,$3,10000,50000,'2026-01-10',9)`, [A.tenantId, kit, x])));
    expect(ov.code).toBe('23P01');
    // new BOM from 1 Feb: 5 X, no Y
    await adminTx(DB, A.tenantId, async (c) => {
      await c.query(`UPDATE ledger.item_components SET effective_to='2026-01-31' WHERE tenant_id=$1 AND parent_item_id=$2`, [A.tenantId, kit]);
      await c.query(`INSERT INTO ledger.item_components (tenant_id, parent_item_id, component_item_id, parent_qty_scaled4, component_qty_scaled4, effective_from, sort_order)
                     VALUES ($1,$2,$3,10000,50000,'2026-02-01',1)`, [A.tenantId, kit, x]);
    });
    await doc(DB, A, { type: '600', date: '2026-01-20', lines: [{ item: x, qty: 10, price: 9_000 }] });   // later, dearer X
    const ret = await doc(DB, A, { type: '330', date: '2026-02-15', lines: [{ item: kit, qty: 3, price: 50_000 }],
      links: [{ line: 0, source: sale.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 3 }] });
    expect((await movements(A, ret.docId)).map((m) => [m.kind, m.item_id, Number(m.qty), Number(m.cost)]))
      .toEqual([['KIT_COMPONENT_RETURN', x, s4(6), 6_000], ['KIT_COMPONENT_RETURN', y, s4(1), 3_000]]);
    expect((await packJe(DB, A, ret.docId)).INVENTORY_COGS).toEqual({ [A.r4Accounts.inventoryNonBonded]: 9_000, [A.r4Accounts.cogs]: -9_000 });
  });

  it('#40 (movements) an expired lot cannot leave to a customer; FEFO picks the nearest released expiry; quarantined lots never ship', async () => {
    const { lot } = A.pa.items;
    const L = A.pa.lots;
    for (const [l, n] of [[L.early, 5], [L.late, 5], [L.expired, 5], [L.held, 5]] as const) {
      await doc(DB, A, { type: '800', date: '2026-01-03', lines: [{ item: lot, qty: n, price: 1_000, lot: l }] });
    }
    const exp = await err(doc(DB, A, { type: '305', date: '2026-02-10', lines: [{ item: lot, qty: 1, price: 2_000, lot: L.expired }] }));
    expect(exp.message).toMatch(/^INV_LOT_EXPIRED/);
    const held = await err(doc(DB, A, { type: '305', date: '2026-02-10', lines: [{ item: lot, qty: 1, price: 2_000, lot: L.held }] }));
    expect(held.message).toMatch(/^INV_LOT_NOT_RELEASED/);
    const s = await doc(DB, A, { type: '305', date: '2026-02-10', lines: [{ item: lot, qty: 7, price: 2_000 }] });
    expect((await movements(A, s.docId)).map((m) => [m.lot_id, Number(m.qty)])).toEqual([[L.early, -s4(5)], [L.late, -s4(2)]]);
  });

  it('#29c GRNI view = GRNI_CLEARING to the agora tenant-wide, after the EUR / FX / PPV flows above (PERPETUAL, non-import lines)', async () => {
    const total = Number((await q<{ s: string }>(DB, A, `SELECT COALESCE(sum(unbilled_value_agorot),0) s FROM ledger.v_grni_unbilled_receipts WHERE tenant_id=$1`, [A.tenantId]))[0]!.s);
    expect(total).toBe(-(await glBal(DB, A, A.r4Accounts.grni)));
    expect(total).not.toBe(0);
  });
});
