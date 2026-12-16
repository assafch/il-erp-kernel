// Ring 4 · Pack A — Gate A4 torture tests on inventory operations (real PostgreSQL 16, 100% synthetic data):
// stock counts (sections 10/26), NRV, periodic closing, warehouse assembly, GL-mode change, M100, cutover gate,
// tenant isolation of the new RPCs and a cross-operation READ COMMITTED race.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { createFreshTestDatabase, dropTestDatabase, issueApprovalToken, t3, withR3 } from './db-harness.js';
import {
  adminTx, bal, doc, draftDoc, finalize, newItem, PackAFixture, packJe, poolValue, q, s4, seedPackA,
} from './pack-a-harness.js';

const DB = 'il_erp_r4pa_ops_test';
let A: PackAFixture; // FIFO, PERPETUAL, LIVE
let M: PackAFixture; // MOVING_AVERAGE, PERPETUAL, SANDBOX
let P: PackAFixture; // FIFO, PERIODIC, SANDBOX
let G: PackAFixture; // FIFO, PERPETUAL, SANDBOX, never sealed (GL-mode change + cutover gate)

/** a valid Israeli 9-digit id from an 8-digit base (check digit appended) */
const ilId = (base8: string) => {
  let s = 0;
  for (let i = 0; i < 8; i++) { let d = Number(base8[i]) * ((i % 2) + 1); if (d > 9) d -= 9; s += d; }
  return base8 + String((10 - (s % 10)) % 10);
};
const err = async (p: Promise<unknown>): Promise<{ code?: string; message: string }> => {
  try { await p; } catch (e) { return e as { code?: string; message: string }; }
  throw new Error('expected a refusal, the call succeeded');
};
const u1 = <T>(f: PackAFixture, fn: (c: Client) => Promise<T>) => withR3(DB, 'il_erp_tier3_post', f.tenantId, f.keys.u1, fn);
const t2 = <T>(f: PackAFixture, fn: (c: Client) => Promise<T>) => withR3(DB, 'il_erp_tier2_draft', f.tenantId, null, fn);
const token = (f: PackAFixture, action: string, target: string) =>
  t3(DB, f, (c) => issueApprovalToken(c, f.tenantId, action, f.u3Id, target), f.keys.u3);
const rpc = async <T = Record<string, unknown>>(f: PackAFixture, sql: string, params: unknown[]) =>
  u1(f, async (c) => (await c.query<T & Record<string, unknown>>(sql, params)).rows[0]!);
const opening = (f: PackAFixture, item: string, qty: number, unit: number, wh?: string, date = '2026-01-05', lot: string | null = null) =>
  doc(DB, f, { type: '800', date, lines: [{ item, qty, price: unit, wh: wh ?? f.pa.wh.main, lot }] });
/** pack journal lines by source table: {accountId: signed amount (+ debit)} */
const srcJe = async (f: PackAFixture, jeId: string) => {
  const rows = await q<{ a: string; v: string }>(DB, f,
    `SELECT jl.account_id a, sum(CASE WHEN jl.side='DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) v
       FROM ledger.journal_lines jl WHERE jl.tenant_id=$1 AND jl.journal_entry_id=$2 GROUP BY 1`, [f.tenantId, jeId]);
  return Object.fromEntries(rows.map((r) => [r.a, Number(r.v)]));
};

let countSeq = 0;
async function newCount(f: PackAFixture, o: { kind: string; date: string; wh: string; fy?: string; bs?: string; notice?: [string, string] }) {
  return t2(f, async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.stock_counts (tenant_id, count_no, count_kind, fiscal_year_id, balance_sheet_date, count_date, warehouse_id,
       counted_by, assessor_notice_ref, assessor_notice_date, status)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'COUNTING') RETURNING id`,
    [f.tenantId, `SYN-C${++countSeq}`, o.kind, o.fy ?? f.fy2026Id, o.bs ?? '2026-12-31', o.date, o.wh, f.operatorId,
     o.notice?.[0] ?? null, o.notice?.[1] ?? null])).rows[0]!.id);
}
async function sheet(f: PackAFixture, countId: string, no: number) {
  return t2(f, async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.stock_count_sheets (tenant_id, stock_count_id, sheet_no, location_desc, counter_names)
     VALUES ($1,$2,$3,$4,$5) RETURNING id`, [f.tenantId, countId, no, `מדף ${no}`, 'סופר סינתטי'])).rows[0]!.id);
}
async function line(f: PackAFixture, countId: string, sheetId: string, no: number, item: string, qty: number,
  o: { lot?: string | null; cond?: string; owner?: [string, string] } = {}) {
  await t2(f, (c) => c.query(
    `INSERT INTO ledger.stock_count_lines (tenant_id, stock_count_id, sheet_id, line_no, item_id, lot_id, condition_code,
       consignment_owner_name, consignment_owner_address, counted_qty_scaled4)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [f.tenantId, countId, sheetId, no, item, o.lot ?? null, o.cond ?? 'GOOD', o.owner?.[0] ?? null, o.owner?.[1] ?? null, s4(qty)]));
}

describe('Ring 4 Pack A — Gate A4 inventory-operation torture tests', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedPackA(DB, { environment: 'LIVE', vatId: ilId('51000003'), deductionsFileNo: ilId('91000003'), legalName: 'חברת ספירות סינתטית בע"מ' });
    M = await seedPackA(DB, { environment: 'SANDBOX', vatId: ilId('51000004'), deductionsFileNo: ilId('91000004'), legalName: 'חברת ממוצע סינתטית בע"מ' },
      { inventory_costing_method: 'MOVING_AVERAGE', inventory_gl_mode: 'PERPETUAL' });
    P = await seedPackA(DB, { environment: 'SANDBOX', vatId: ilId('51000005'), deductionsFileNo: ilId('91000005'), legalName: 'חברת מלאי תקופתי סינתטית בע"מ' },
      { inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERIODIC' });
    G = await seedPackA(DB, { environment: 'SANDBOX', vatId: ilId('51000006'), deductionsFileNo: ilId('91000006'), legalName: 'חברת מעבר סינתטית בע"מ' },
      undefined, true);
  }, 600_000);
  afterAll(async () => { if (!process.env.PA_KEEP_DB) await dropTestDatabase(DB); });

  it('#25 section 26: annual count on 25/11 refused; forged balance_sheet_date overwritten to 31/12; 25 days needs a prior notice; cycle count needs an un-objected notice; close_fiscal_year refused without a statutory count', async () => {
    const it25 = await newItem(DB, A);
    await opening(A, it25, 5, 1_000);
    const e1 = await err(newCount(A, { kind: 'ANNUAL_YEAR_END', date: '2026-11-25', wh: A.pa.wh.main }));
    expect(e1.code).toBe('23514');
    expect(e1.message).toMatch(/^INV_COUNT_WINDOW/);
    const c1 = await newCount(A, { kind: 'ANNUAL_YEAR_END', date: '2026-12-28', wh: A.pa.wh.main, bs: '2026-06-30' });
    expect((await q<{ d: string }>(DB, A, `SELECT balance_sheet_date::text d FROM ledger.stock_counts WHERE id=$1`, [c1]))[0]!.d).toBe('2026-12-31');
    const e2 = await err(newCount(A, { kind: 'ANNUAL_YEAR_END', date: '2026-12-06', wh: A.pa.wh.main }));
    expect(e2.message).toMatch(/^INV_COUNT_WINDOW/);
    const e3 = await err(newCount(A, { kind: 'ANNUAL_YEAR_END', date: '2026-12-06', wh: A.pa.wh.main, notice: ['SYN-NOTICE-1', '2026-12-06'] }));
    expect(e3.message).toMatch(/^INV_COUNT_WINDOW/);   // notice must precede the count
    await newCount(A, { kind: 'ANNUAL_YEAR_END', date: '2026-12-06', wh: A.pa.wh.main, notice: ['SYN-NOTICE-1', '2026-11-01'] });

    const e4 = await err(newCount(A, { kind: 'CYCLE_COUNT', date: '2026-03-01', wh: A.pa.wh.main }));
    expect(e4.code).toBe('23514');
    expect(e4.message).toMatch(/^INV_CYCLE_COUNT_NOT_NOTIFIED/);
    await adminTx(DB, A.tenantId, (c) => c.query(
      `UPDATE ledger.tenant_enabled_packs SET cycle_count_assessor_notice_ref='SYN-CYC-1', cycle_count_notice_date='2026-01-01'
        WHERE tenant_id=$1 AND pack_code='PACK_INVENTORY_COMMERCE'`, [A.tenantId]));
    await newCount(A, { kind: 'CYCLE_COUNT', date: '2026-03-01', wh: A.pa.wh.main });
    await adminTx(DB, A.tenantId, (c) => c.query(
      `UPDATE ledger.tenant_enabled_packs SET cycle_count_assessor_objected_at = now()
        WHERE tenant_id=$1 AND pack_code='PACK_INVENTORY_COMMERCE'`, [A.tenantId]));
    expect((await err(newCount(A, { kind: 'CYCLE_COUNT', date: '2026-03-02', wh: A.pa.wh.main }))).message).toMatch(/^INV_CYCLE_COUNT_NOT_NOTIFIED/);
    await adminTx(DB, A.tenantId, (c) => c.query(
      `UPDATE ledger.tenant_enabled_packs SET cycle_count_assessor_objected_at = NULL
        WHERE tenant_id=$1 AND pack_code='PACK_INVENTORY_COMMERCE'`, [A.tenantId]));

    const e5 = await err(adminTx(DB, A.tenantId, (c) => c.query(
      `UPDATE ledger.fiscal_years SET status='CLOSED', closed_by=$2, closed_at=now() WHERE id=$1`, [A.fy2026Id, A.ownerId])));
    expect(e5.code).toBe('23514');
    expect(e5.message).toMatch(/^INV_FY_STATUTORY_COUNT_MISSING/);
  });

  it('#26 section 10: two sheets merge, an uncounted SKU is added at 0, third-party consignment is recorded but never moved; lines freeze at review; verifier = counter refused; post moves exactly the variances', async () => {
    const i1 = await newItem(DB, A); const i2 = await newItem(DB, A); const i3 = await newItem(DB, A);
    await opening(A, i1, 10, 1_000, A.pa.wh.second);
    await opening(A, i2, 4, 500, A.pa.wh.second);
    const cnt = await newCount(A, { kind: 'ANNUAL_YEAR_END', date: '2026-12-31', wh: A.pa.wh.second });
    const sh1 = await sheet(A, cnt, 1); const sh2 = await sheet(A, cnt, 2);
    await line(A, cnt, sh1, 1, i1, 6);
    await line(A, cnt, sh2, 1, i1, 3);
    await line(A, cnt, sh2, 2, i3, 2, { cond: 'CONSIGNMENT_THIRD_PARTY', owner: ['מפקיד סינתטי בע"מ', 'רחוב הבדיקה 1, עיר סינתטית'] });

    expect((await rpc<{ n: number }>(A, `SELECT ledger.lock_stock_count_for_review($1,$2) n`, [A.tenantId, cnt])).n).toBe(3);
    const rec = await q<{ item_id: string; own: string; counted: string; sys: string; vq: string; unit: string; vv: string | null; ex: string | null }>(DB, A,
      `SELECT item_id, ownership_kind own, total_counted_qty_scaled4 counted, system_qty_at_cutoff_scaled4 sys, variance_qty_scaled4 vq,
              server_unit_cost_micros unit, variance_value_agorot vv, explanation ex
         FROM ledger.stock_count_reconciliations WHERE stock_count_id=$1`, [cnt]);
    const r1 = rec.find((r) => r.item_id === i1)!; const r2 = rec.find((r) => r.item_id === i2)!; const r3 = rec.find((r) => r.item_id === i3)!;
    expect([r1.own, Number(r1.counted), Number(r1.sys), Number(r1.vq), Number(r1.unit), Number(r1.vv)])
      .toEqual(['OWNED', s4(9), s4(10), -s4(1), 10_000_000, -1_000]);
    expect([r2.own, Number(r2.counted), Number(r2.sys), Number(r2.vq), Number(r2.vv), r2.ex])
      .toEqual(['OWNED', 0, s4(4), -s4(4), -2_000, 'AUTO: on no count sheet, counted as 0']);
    expect([r3.own, Number(r3.counted), Number(r3.sys), Number(r3.vv)]).toEqual(['CONSIGNMENT_THIRD_PARTY', s4(2), 0, 0]);

    // frozen at review; server-computed rows; server-only status
    const e1 = await err(t2(A, (c) => c.query(`UPDATE ledger.stock_count_lines SET counted_qty_scaled4=$2 WHERE stock_count_id=$1 AND line_no=1 AND sheet_id=$3`, [cnt, s4(10), sh1])));
    expect([e1.code, e1.message.split(':')[0]]).toEqual(['55000', 'INV_COUNT_LOCKED']);
    const e2 = await err(t2(A, (c) => c.query(
      `INSERT INTO ledger.stock_count_reconciliations (tenant_id, stock_count_id, item_id, ownership_kind, total_counted_qty_scaled4,
         system_qty_at_cutoff_scaled4, server_unit_cost_micros) VALUES ($1,$2,$3,'OWNED',0,0,0)`, [A.tenantId, cnt, i3])));
    expect(e2.code).toBe('42501');   // no tier role may write reconciliations (grant + INV_COUNT_SERVER_COMPUTED trigger)
    const e3 = await err(t2(A, (c) => c.query(`UPDATE ledger.stock_counts SET status='POSTED' WHERE id=$1`, [cnt])));
    expect([e3.code, e3.message.split(':')[0]]).toEqual(['42501', 'INV_COUNT_SERVER_ONLY']);
    const e4 = await err(t2(A, (c) => c.query(`UPDATE ledger.stock_counts SET verified_by=$2 WHERE id=$1`, [cnt, A.operatorId])));
    expect([e4.code, e4.message.split(':')[0]]).toEqual(['42501', 'INV_COUNT_SAME_VERIFIER']);
    const e5 = await err(rpc(A, `SELECT ledger.post_stock_count($1,$2,$3) je`, [A.tenantId, cnt, await token(A, 'POST_STOCK_COUNT', cnt)]));
    expect(e5.message).toMatch(/^INV_COUNT_VERIFIER_REQUIRED/);
    await t2(A, (c) => c.query(`UPDATE ledger.stock_counts SET verified_by=$2 WHERE id=$1`, [cnt, A.ownerId]));

    const je = (await rpc<{ je: string }>(A, `SELECT ledger.post_stock_count($1,$2,$3) je`, [A.tenantId, cnt, await token(A, 'POST_STOCK_COUNT', cnt)])).je;
    const mv = await q<{ item_id: string; kind: string; qty: string; cost: string; je: string }>(DB, A,
      `SELECT item_id, movement_kind kind, qty_delta_scaled4 qty, total_cost_agorot cost, cogs_je_id je FROM ledger.inventory_movements
        WHERE stock_count_id=$1 ORDER BY qty_delta_scaled4 DESC`, [cnt]);
    expect(mv.map((m) => [m.item_id, m.kind, Number(m.qty), Number(m.cost), m.je])).toEqual([
      [i1, 'STOCK_COUNT_ADJ_840', -s4(1), -1_000, je], [i2, 'STOCK_COUNT_ADJ_840', -s4(4), -2_000, je]]);
    expect(await srcJe(A, je)).toEqual({ [A.pa.acc.shrink]: 3_000, [A.r4Accounts.inventoryNonBonded]: -3_000 });
    expect(await bal(DB, A, i1, A.pa.wh.second)).toEqual({ onHand: s4(9), reserved: 0 });
    expect(await bal(DB, A, i2, A.pa.wh.second)).toEqual({ onHand: 0, reserved: 0 });
    expect(await bal(DB, A, i3, A.pa.wh.second)).toEqual({ onHand: 0, reserved: 0 });
    const hdr = (await q<{ status: string; je: string; tok: string }>(DB, A,
      `SELECT status, adjustment_je_id je, approval_token_id tok FROM ledger.stock_counts WHERE id=$1`, [cnt]))[0]!;
    expect([hdr.status, hdr.je]).toEqual(['POSTED', je]);
    const e6 = await err(rpc(A, `SELECT ledger.post_stock_count($1,$2,$3) je`, [A.tenantId, cnt, await token(A, 'POST_STOCK_COUNT', cnt)]));
    expect([e6.code, e6.message.split(':')[0]]).toEqual(['55000', 'INV_COUNT_STATE']);
  });

  it('#26b a cycle count covers only what was counted: other SKUs in the warehouse are not written off', async () => {
    const k1 = await newItem(DB, A); const k2 = await newItem(DB, A);
    await opening(A, k1, 7, 100, A.pa.wh.main);
    await opening(A, k2, 3, 100, A.pa.wh.main);
    const cnt = await newCount(A, { kind: 'CYCLE_COUNT', date: '2026-08-01', wh: A.pa.wh.main });
    await line(A, cnt, await sheet(A, cnt, 1), 1, k1, 8);
    expect((await rpc<{ n: number }>(A, `SELECT ledger.lock_stock_count_for_review($1,$2) n`, [A.tenantId, cnt])).n).toBe(1);
    await t2(A, (c) => c.query(`UPDATE ledger.stock_counts SET verified_by=$2 WHERE id=$1`, [cnt, A.ownerId]));
    await rpc(A, `SELECT ledger.post_stock_count($1,$2,$3) je`, [A.tenantId, cnt, await token(A, 'POST_STOCK_COUNT', cnt)]);
    expect(await bal(DB, A, k1, A.pa.wh.main)).toEqual({ onHand: s4(8), reserved: 0 });
    expect(await bal(DB, A, k2, A.pa.wh.main)).toEqual({ onHand: s4(3), reserved: 0 });
    expect(await poolValue(DB, A, k1)).toEqual({ qty: s4(8), value: 800 });   // the found unit enters at the server unit cost
  });

  for (const which of ['FIFO', 'MOVING_AVERAGE'] as const) {
    it(`#27 NRV (${which}): book 5,000 ₪ written down to 1,200 ₪ posts DR NRV 3,800 / CR INVENTORY 3,800, no quantity change; selling everything costs exactly 1,200 ₪`, async () => {
      const f = which === 'FIFO' ? A : M;
      const it27 = await newItem(DB, f);
      await opening(f, it27, 1, 300_000, undefined, '2026-01-05');
      await opening(f, it27, 1, 200_000, undefined, '2026-01-06');
      const tooHigh = await err(rpc(f, `SELECT ledger.post_inventory_nrv_writedown($1,$2,'NON_BONDED','2026-06-30',500000,'מחיר שוק סינתטי',$3) id`,
        [f.tenantId, it27, await token(f, 'POST_INVENTORY_NRV', it27)]));
      expect([tooHigh.code, tooHigh.message.split(':')[0]]).toEqual(['23514', 'INV_NRV_NOT_BELOW_BOOK']);
      const id = (await rpc<{ id: string }>(f, `SELECT ledger.post_inventory_nrv_writedown($1,$2,'NON_BONDED','2026-06-30',120000,'פריט פגום — הצעת מחיר סינתטית',$3) id`,
        [f.tenantId, it27, await token(f, 'POST_INVENTORY_NRV', it27)])).id;
      const wd = (await q<{ b: string; n: string; w: string; je: string }>(DB, f,
        `SELECT book_value_agorot b, net_realizable_value_agorot n, writedown_agorot w, writedown_je_id je FROM ledger.inventory_nrv_writedowns WHERE id=$1`, [id]))[0]!;
      expect([Number(wd.b), Number(wd.n), Number(wd.w)]).toEqual([500_000, 120_000, 380_000]);
      expect(await srcJe(f, wd.je)).toEqual({ [f.pa.acc.nrv]: 380_000, [f.r4Accounts.inventoryNonBonded]: -380_000 });
      const adj = await q<{ v: string }>(DB, f,
        `SELECT a.delta_value_agorot v FROM ledger.inventory_layer_cost_adjustments a JOIN ledger.inventory_cost_layers l ON l.id = a.cost_layer_id
          WHERE a.nrv_writedown_id=$1 AND a.source_kind='NRV' ORDER BY l.layer_date, l.layer_seq`, [id]);
      expect(adj.map((a) => Number(a.v))).toEqual([-228_000, -152_000]);
      expect(await poolValue(DB, f, it27)).toEqual({ qty: s4(2), value: 120_000 });
      const s = await doc(DB, f, { type: '305', date: '2026-07-01', lines: [{ item: it27, qty: 2, price: 30_000 }] });
      const je = await packJe(DB, f, s.docId);
      expect(je.INVENTORY_COGS![f.r4Accounts.cogs]).toBe(120_000);
      expect(await poolValue(DB, f, it27)).toEqual({ qty: 0, value: 0 });
    });
  }

  it('#28 PERIODIC: year 1 closes 0 -> 100,000 (+100,000), year 2 100,000 -> 120,000 posts only +20,000; open 600s accrue GRNI at 31/12 and reverse on 1/1', async () => {
    const pi = await newItem(DB, P);
    // the accrual debits the 600 line's purchase account: the synthetic chart maps 600 EXPENSE like 700
    await adminTx(DB, P.tenantId, (c) => c.query(
      `INSERT INTO ledger.gl_posting_rules (tenant_id, doc_type, counterparty_tax_class, item_family_code, line_role, target_gl_account_id,
         default_vat_rule_id, effective_from, effective_to, is_active)
       SELECT tenant_id, '600', counterparty_tax_class, item_family_code, line_role, target_gl_account_id, default_vat_rule_id,
              effective_from, effective_to, is_active
         FROM ledger.gl_posting_rules WHERE tenant_id=$1 AND doc_type='700' AND line_role='EXPENSE'`, [P.tenantId]));
    const gr = await doc(DB, P, { type: '600', date: '2025-12-20', lines: [{ item: pi, qty: 2, price: 25_000 }] });
    expect(gr.status).toBe('FINALIZED');
    const notPeriodic = await err(rpc(A, `SELECT ledger.post_periodic_closing_inventory($1,$2,100000,$3) id`,
      [A.tenantId, A.fy2025Id, await token(A, 'POST_PERIODIC_CLOSE', A.fy2025Id)]));
    expect([notPeriodic.code, notPeriodic.message.split(':')[0]]).toEqual(['23514', 'INV_NOT_PERIODIC']);

    const y1 = (await rpc<{ id: string }>(P, `SELECT ledger.post_periodic_closing_inventory($1,$2,100000,$3) id`,
      [P.tenantId, P.fy2025Id, await token(P, 'POST_PERIODIC_CLOSE', P.fy2025Id)])).id;
    const r1 = (await q<{ o: string; c: string; ch: string; acr: string; cl: string; ac: string; rv: string; st: string }>(DB, P,
      `SELECT opening_inventory_agorot o, closing_inventory_agorot c, inventory_change_agorot ch, year_end_grni_accrual_agorot acr,
              closing_je_id cl, grni_accrual_je_id ac, grni_reversal_je_id rv, status st FROM ledger.periodic_inventory_closings WHERE id=$1`, [y1]))[0]!;
    expect([Number(r1.o), Number(r1.c), Number(r1.ch), Number(r1.acr), r1.st]).toEqual([0, 100_000, 100_000, 50_000, 'POSTED']);
    expect(await srcJe(P, r1.cl)).toEqual({ [P.r4Accounts.inventoryNonBonded]: 100_000, [P.pa.acc.changePeriodic]: -100_000 });
    const acr = await srcJe(P, r1.ac);
    expect(acr[P.r4Accounts.grni]).toBe(-50_000);
    expect(Object.values(acr).reduce((a, b) => a + b, 0)).toBe(0);
    const rev = await srcJe(P, r1.rv);
    expect(rev[P.r4Accounts.grni]).toBe(50_000);
    const dates = await q<{ id: string; d: string }>(DB, P, `SELECT id, posting_date::text d FROM ledger.journal_entries WHERE id = ANY($1::uuid[])`, [[r1.ac, r1.rv]]);
    expect(Object.fromEntries(dates.map((d) => [d.id, d.d]))).toEqual({ [r1.ac]: '2025-12-31', [r1.rv]: '2026-01-01' });
    const again = await err(rpc(P, `SELECT ledger.post_periodic_closing_inventory($1,$2,100000,$3) id`,
      [P.tenantId, P.fy2025Id, await token(P, 'POST_PERIODIC_CLOSE', P.fy2025Id)]));
    expect([again.code, again.message.split(':')[0]]).toEqual(['23505', 'INV_PERIODIC_ALREADY_CLOSED']);

    // year 2: the 600 is invoiced by a 700 in 2026, so nothing is open at 31/12/2026
    await doc(DB, P, { type: '700', date: '2026-02-01', lines: [{ item: pi, qty: 2, price: 25_000 }],
      links: [{ line: 0, source: gr.lineIds[0]!, kind: 'FULFILLMENT', qty: 2 }] });
    const y2 = (await rpc<{ id: string }>(P, `SELECT ledger.post_periodic_closing_inventory($1,$2,120000,$3) id`,
      [P.tenantId, P.fy2026Id, await token(P, 'POST_PERIODIC_CLOSE', P.fy2026Id)])).id;
    const r2 = (await q<{ o: string; c: string; ch: string; acr: string; cl: string; ac: string | null }>(DB, P,
      `SELECT opening_inventory_agorot o, closing_inventory_agorot c, inventory_change_agorot ch, year_end_grni_accrual_agorot acr,
              closing_je_id cl, grni_accrual_je_id ac FROM ledger.periodic_inventory_closings WHERE id=$1`, [y2]))[0]!;
    expect([Number(r2.o), Number(r2.c), Number(r2.ch), Number(r2.acr), r2.ac]).toEqual([100_000, 120_000, 20_000, 0, null]);
    expect(await srcJe(P, r2.cl)).toEqual({ [P.r4Accounts.inventoryNonBonded]: 20_000, [P.pa.acc.changePeriodic]: -20_000 });
    // PERIODIC posts no movement entries: the inventory account moved only by the two closings
    const inv = await q<{ b: string }>(DB, P,
      `SELECT COALESCE(sum(CASE WHEN side='DEBIT' THEN base_amount_agorot ELSE -base_amount_agorot END),0) b FROM ledger.journal_lines WHERE account_id=$1`,
      [P.r4Accounts.inventoryNonBonded]);
    expect(Number(inv[0]!.b)).toBe(120_000);
    // the server-only table refuses a client row
    const hostile = await err(u1(P, (c) => c.query(
      `INSERT INTO ledger.periodic_inventory_closings (tenant_id, fiscal_year_id, fiscal_period_id, closing_date, opening_inventory_agorot, closing_inventory_agorot)
       VALUES ($1,$2,$3,'2026-12-31',0,0)`, [P.tenantId, P.fy2026Id, P.periods2026[12]])));
    expect(hostile.code).toBe('42501');
  });

  it('#24 PRE_ASSEMBLED_KIT: a STOCK kit or a BONDED warehouse is refused by composite FK; 100 kits consume lot components (910) and receive them at exactly their cost (900), 0.00 ₪ gap, no GL entry', async () => {
    const kit = await newItem(DB, A, 'PRE_ASSEMBLED_KIT'); const c1 = await newItem(DB, A); const cl = await newItem(DB, A, 'STOCK', true);
    const lotA = await adminTx(DB, A.tenantId, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.inventory_lots (tenant_id, item_id, lot_no, expiry_date, qc_status) VALUES ($1,$2,'L-ASM-1','2027-06-30','RELEASED') RETURNING id`,
      [A.tenantId, cl])).rows[0]!.id);
    await opening(A, c1, 300, 400);
    await opening(A, cl, 100, 333, undefined, '2026-01-05', lotA);
    const asm = (kitItem: string, wh: string, no: string) => t2(A, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.warehouse_assemblies (tenant_id, assembly_no, kit_item_id, warehouse_id, assembly_date, planned_qty_scaled4, created_by)
       VALUES ($1,$2,$3,$4,'2026-06-20',$5,$6) RETURNING id`, [A.tenantId, no, kitItem, wh, s4(100), A.operatorId])).rows[0]!.id);
    expect((await err(asm(c1, A.pa.wh.main, 'SYN-AS-0'))).code).toBe('23503');
    expect((await err(asm(kit, A.pa.wh.bonded, 'SYN-AS-B'))).code).toBe('23503');
    const wa = await asm(kit, A.pa.wh.main, 'SYN-AS-1');
    await t2(A, (c) => c.query(
      `INSERT INTO ledger.warehouse_assembly_lines (tenant_id, assembly_id, line_no, component_item_id, lot_id, planned_qty_scaled4)
       VALUES ($1,$2,1,$3,NULL,$4), ($1,$2,2,$5,$6,$7)`, [A.tenantId, wa, c1, s4(300), cl, lotA, s4(100)]));
    const hostile = await err(t2(A, (c) => c.query(`UPDATE ledger.warehouse_assemblies SET status='COMPLETED' WHERE id=$1`, [wa])));
    expect([hostile.code, hostile.message.split(':')[0]]).toEqual(['42501', 'INV_ASSEMBLY_SERVER_ONLY']);
    const glBefore = await q<{ n: string }>(DB, A, `SELECT count(*) n FROM ledger.journal_entries WHERE tenant_id=$1`, [A.tenantId]);

    const tot = (await rpc<{ t: string }>(A, `SELECT ledger.complete_warehouse_assembly($1,$2,$3,$4) t`,
      [A.tenantId, wa, s4(100), await token(A, 'COMPLETE_ASSEMBLY', wa)])).t;
    expect(Number(tot)).toBe(153_300);
    const mv = await q<{ kind: string; item_id: string; qty: string; cost: string }>(DB, A,
      `SELECT movement_kind kind, item_id, qty_delta_scaled4 qty, total_cost_agorot cost FROM ledger.inventory_movements
        WHERE assembly_order_id=$1 ORDER BY movement_seq`, [wa]);
    expect(mv.map((m) => [m.kind, m.item_id, Number(m.qty), Number(m.cost)])).toEqual([
      ['ASSEMBLY_OUT_910', c1, -s4(300), -120_000], ['ASSEMBLY_OUT_910', cl, -s4(100), -33_300], ['ASSEMBLY_IN_900', kit, s4(100), 153_300]]);
    expect(mv.reduce((a, m) => a + Number(m.cost), 0)).toBe(0);
    expect(await poolValue(DB, A, kit)).toEqual({ qty: s4(100), value: 153_300 });
    const lines = await q<{ c: string; a: string }>(DB, A, `SELECT consumed_cost_agorot c, actual_consumed_qty_scaled4 a FROM ledger.warehouse_assembly_lines WHERE assembly_id=$1 ORDER BY line_no`, [wa]);
    expect(lines.map((l) => [Number(l.c), Number(l.a)])).toEqual([[120_000, s4(300)], [33_300, s4(100)]]);
    const glAfter = await q<{ n: string }>(DB, A, `SELECT count(*) n FROM ledger.journal_entries WHERE tenant_id=$1`, [A.tenantId]);
    expect(glAfter[0]!.n).toBe(glBefore[0]!.n);
    const again = await err(t2(A, (c) => c.query(`UPDATE ledger.warehouse_assemblies SET planned_qty_scaled4=1 WHERE id=$1`, [wa])));
    expect([again.code, again.message.split(':')[0]]).toEqual(['55000', 'INV_ASSEMBLY_STATE']);
  });

  it('#10 M100 for 2025 after 2026 activity returns exactly the 31/12/2025 values; a zero balance costs 0.00; a 9(8)v99 overflow is caught before any row', async () => {
    const m1 = await newItem(DB, M); const m2 = await newItem(DB, M); const m3 = await newItem(DB, M);
    await opening(M, m1, 10, 1_000, undefined, '2025-06-01');
    await opening(M, m2, 2, 700, undefined, '2025-06-01');
    await doc(DB, M, { type: '305', date: '2025-07-01', lines: [{ item: m2, qty: 2, price: 2_000 }] });
    await opening(M, m1, 5, 2_000, undefined, '2026-02-01');
    await doc(DB, M, { type: '305', date: '2026-03-01', lines: [{ item: m1, qty: 3, price: 5_000 }] });
    const rows = await u1(M, async (c) => (await c.query<{ item_id: string; qty_scaled4: string; unit_cost_agorot: string; total_value_agorot: string }>(
      `SELECT * FROM ledger.m100_inventory_rows($1,$2)`, [M.tenantId, M.fy2025Id])).rows);
    const by = Object.fromEntries(rows.map((r) => [r.item_id, [Number(r.qty_scaled4), Number(r.unit_cost_agorot), Number(r.total_value_agorot)]]));
    expect(by[m1]).toEqual([s4(10), 1_000, 10_000]);
    expect(by[m2]).toEqual([0, 0, 0]);
    await opening(M, m3, 1, 10_000_000_000, undefined, '2026-03-02');
    const ov = await err(u1(M, (c) => c.query(`SELECT * FROM ledger.m100_inventory_rows($1,$2)`, [M.tenantId, M.fy2026Id])));
    expect([ov.code, ov.message.split(':')[0]]).toEqual(['22003', 'M100_FIELD_OVERFLOW']);
  });

  it('#2 costing method / GL mode lock: mid-year change refused (update_pack_settings and FY-start RPC); the 1 January switch with a token succeeds; FIFO<->MA with stock refused', async () => {
    const g1 = await newItem(DB, G);
    await opening(G, g1, 1, 100, undefined, '2025-06-01');
    const target = (await q<{ t: string }>(DB, G, `SELECT ledger.pack_token_target($1,'PACK_INVENTORY_COMMERCE') t`, [G.tenantId]))[0]!.t;
    const tokSettings = await token(G, 'UPDATE_PACK_SETTINGS', target);
    const e1 = await err(u1(G, (c) => c.query(`SELECT ledger.update_pack_settings($1,'PACK_INVENTORY_COMMERCE',$2,$3)`,
      [G.tenantId, JSON.stringify({ inventory_gl_mode: 'PERIODIC' }), tokSettings])));
    expect(e1.message).toMatch(/^PACK_SETTING_LOCKED/);
    const e2 = await err(rpc(G, `SELECT ledger.change_inventory_gl_mode_fy_start($1,$2,$3,$4)`,
      [G.tenantId, G.fy2025Id, JSON.stringify({ inventory_gl_mode: 'PERIODIC' }), await token(G, 'CHANGE_INVENTORY_GL_MODE', G.fy2025Id)]));
    expect([e2.code, e2.message.split(':')[0]]).toEqual(['23514', 'INV_GL_MODE_CHANGE_TOO_LATE']);
    const e3 = await err(rpc(G, `SELECT ledger.change_inventory_gl_mode_fy_start($1,$2,$3,$4)`,
      [G.tenantId, G.fy2026Id, JSON.stringify({ inventory_costing_method: 'MOVING_AVERAGE' }), await token(G, 'CHANGE_INVENTORY_GL_MODE', G.fy2026Id)]));
    expect([e3.code, e3.message.split(':')[0]]).toEqual(['23514', 'INV_COSTING_CHANGE_WITH_STOCK']);
    const e4 = await err(rpc(G, `SELECT ledger.change_inventory_gl_mode_fy_start($1,$2,$3,$4)`,
      [G.tenantId, G.fy2026Id, JSON.stringify({ allow_negative_stock: true }), await token(G, 'CHANGE_INVENTORY_GL_MODE', G.fy2026Id)]));
    expect([e4.code, e4.message.split(':')[0]]).toEqual(['22023', 'INV_GL_MODE_CHANGE_KEYS']);
    await rpc(G, `SELECT ledger.change_inventory_gl_mode_fy_start($1,$2,$3,$4)`,
      [G.tenantId, G.fy2026Id, JSON.stringify({ inventory_gl_mode: 'PERIODIC' }), await token(G, 'CHANGE_INVENTORY_GL_MODE', G.fy2026Id)]);
    const p = (await q<{ m: string; g: string }>(DB, G, `SELECT inventory_costing_method m, inventory_gl_mode g FROM ledger.tenant_enabled_packs
       WHERE tenant_id=$1 AND pack_code='PACK_INVENTORY_COMMERCE'`, [G.tenantId]))[0]!;
    expect([p.m, p.g]).toEqual(['FIFO', 'PERIODIC']);
  });

  it('#39 (Pack A part) cutover gate: sealing with OPENING_800 stock that the imported GL opening does not carry is refused with the exact gap', async () => {
    const e = await err(adminTx(DB, G.tenantId, (c) => c.query(`UPDATE ledger.tenants SET migration_sealed_at = now() WHERE id=$1`, [G.tenantId])));
    expect([e.code, e.message]).toEqual(['23514', 'INV_OPENING_GAP: NON_BONDED OPENING_800 value 100 vs imported GL opening 0 agorot (gap 100)']);
  });

  it('#43 (Pack A RPCs) a tenant-A session calling every new Pack A RPC with tenant M\'s UUID is refused 42501; tier-2 cannot execute them', async () => {
    const calls: Array<[string, unknown[]]> = [
      [`SELECT ledger.lock_stock_count_for_review($1,$2)`, [M.tenantId, M.tenantId]],
      [`SELECT ledger.post_stock_count($1,$2,$3)`, [M.tenantId, M.tenantId, M.tenantId]],
      [`SELECT ledger.post_inventory_nrv_writedown($1,$2,'NON_BONDED','2026-06-30',1,'xyz',$3)`, [M.tenantId, M.tenantId, M.tenantId]],
      [`SELECT ledger.post_periodic_closing_inventory($1,$2,1,$3)`, [M.tenantId, M.fy2026Id, M.tenantId]],
      [`SELECT ledger.complete_warehouse_assembly($1,$2,1,$3)`, [M.tenantId, M.tenantId, M.tenantId]],
      [`SELECT ledger.change_inventory_gl_mode_fy_start($1,$2,'{"inventory_gl_mode":"PERIODIC"}',$3)`, [M.tenantId, M.fy2026Id, M.tenantId]],
      [`SELECT * FROM ledger.m100_inventory_rows($1,$2)`, [M.tenantId, M.fy2026Id]],
      [`SELECT * FROM ledger.inventory_valuation_asof($1,'2026-12-31')`, [M.tenantId]],
    ];
    for (const [sql, params] of calls) {
      const e = await err(u1(A, (c) => c.query(sql, params)));
      expect(e.code, sql).toBe('42501');
    }
    const t2e = await err(t2(A, (c) => c.query(`SELECT ledger.post_stock_count($1,$2,$3)`, [A.tenantId, A.tenantId, A.tenantId])));
    expect(t2e.code).toBe('42501');
  });

  it('#44 (Pack A part) READ COMMITTED race: an assembly consuming D1+D2 and two sales finalized in opposite line orders (D1,D2 / D2,D1) run together with 0 deadlocks', async () => {
    const d1 = await newItem(DB, A); const d2 = await newItem(DB, A); const kit = await newItem(DB, A, 'PRE_ASSEMBLED_KIT');
    await opening(A, d1, 20, 100);
    await opening(A, d2, 20, 100);
    const wa = await t2(A, async (c) => {
      const id = (await c.query<{ id: string }>(
        `INSERT INTO ledger.warehouse_assemblies (tenant_id, assembly_no, kit_item_id, warehouse_id, assembly_date, planned_qty_scaled4, created_by)
         VALUES ($1,'SYN-AS-R',$2,$3,'2026-09-01',$4,$5) RETURNING id`, [A.tenantId, kit, A.pa.wh.main, s4(5), A.operatorId])).rows[0]!.id;
      await c.query(`INSERT INTO ledger.warehouse_assembly_lines (tenant_id, assembly_id, line_no, component_item_id, planned_qty_scaled4)
                     VALUES ($1,$2,1,$3,$5), ($1,$2,2,$4,$5)`, [A.tenantId, id, d1, d2, s4(5)]);
      return id;
    });
    const tok = await token(A, 'COMPLETE_ASSEMBLY', wa);
    const drafts = await u1(A, async (c) => [
      (await draftDoc(c, A, { type: '305', date: '2026-09-01', lines: [{ item: d1, qty: 5, price: 500 }, { item: d2, qty: 5, price: 500 }] })).docId,
      (await draftDoc(c, A, { type: '305', date: '2026-09-01', lines: [{ item: d2, qty: 5, price: 500 }, { item: d1, qty: 5, price: 500 }] })).docId,
    ]);
    const lt = async (c: Client) => { await c.query(`SET LOCAL lock_timeout = '20s'`); };
    const results = await Promise.allSettled([
      u1(A, async (c) => { await lt(c); return c.query(`SELECT ledger.complete_warehouse_assembly($1,$2,$3,$4)`, [A.tenantId, wa, s4(5), tok]); }),
      u1(A, async (c) => { await lt(c); return finalize(c, A, drafts[0]!); }),
      u1(A, async (c) => { await lt(c); return finalize(c, A, drafts[1]!); }),
    ]);
    const codes = results.map((r) => (r.status === 'rejected' ? (r.reason as { code?: string }).code : 'ok'));
    expect(codes).not.toContain('40P01');
    expect(codes).toEqual(['ok', 'ok', 'ok']);
    expect(await bal(DB, A, d1, A.pa.wh.main)).toEqual({ onHand: s4(5), reserved: 0 });
    expect(await bal(DB, A, d2, A.pa.wh.main)).toEqual({ onHand: s4(5), reserved: 0 });
    expect(await poolValue(DB, A, kit)).toEqual({ qty: s4(5), value: 1_000 });
  });

  it('as-of valuation at +infinity equals the live pool state for every pool of every tenant (no hidden value outside the ledgers)', async () => {
    for (const f of [A, M, P, G]) {
      const rows = await q<{ item_id: string; pool: string; aq: string; av: string; lq: string; lv: string }>(DB, f,
        `SELECT k.item_id, k.valuation_pool pool, a.qty aq, a.value av, l.qty lq, l.value lv
           FROM (SELECT DISTINCT item_id, valuation_pool FROM ledger.inventory_movements WHERE tenant_id=$1) k
           CROSS JOIN LATERAL ledger._r4a_pool_state_asof($1, k.item_id, k.valuation_pool, 'infinity') a
           CROSS JOIN LATERAL ledger._r4a_pool_state($1, k.item_id, k.valuation_pool) l`, [f.tenantId]);
      for (const r of rows) expect([r.item_id, Number(r.aq), Number(r.av)]).toEqual([r.item_id, Number(r.lq), Number(r.lv)]);
    }
  });
});
