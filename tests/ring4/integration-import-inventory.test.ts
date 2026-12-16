// Ring 4 integration — Pack B (import / landed cost) x Pack A (inventory), 0092. 100% synthetic data.
// One FULL end-to-end flow, run under FIFO and under MOVING_AVERAGE on two tenants:
//   receive (real 600, case stamped) -> case + declaration + estimate -> value rises by exactly the landed cost
//   -> sell part -> close with actual <> estimate: the true-up splits inventory / COGS to the agora
//   -> bonded case: release moves stock BONDED -> NON_BONDED and capitalises duty exactly once; the close walks the
//      released child (FIFO: BONDED_RELEASE_OUT -> child layer; MOVING_AVERAGE: released units still on hand).
// After every step the GL inventory accounts equal the Pack A subledger, pool by pool.
// Also: the MOVING_AVERAGE floor (a negative true-up never drives the pool below 0) and the hook's own contract.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase, expectPgError, withR3 } from './db-harness.js';
import { doc, finalizeDoc, negativeStockToken, PackAFixture } from './pack-a-harness.js';
import {
  adminTx, asU1, consume, Costing, finalize700Line, freshItems, glBal, jeNet, mkCase, mkCostLine, mkDecl, mkLayer, mkRelease,
  nrvWritedown, PackBFixture, poolState, release, scalar, seedPackB, staged, tok,
} from './pack-b-harness.js';

const DB = 'r4ab_int';
const T: Partial<Record<Costing, PackBFixture>> = {};

const est = async (x: PackBFixture, caseId: string, date: string) => asU1(DB, x, async (c) => scalar<string>(c,
  `SELECT ledger.post_estimated_landed_cost($1,$2,$3,$4)`, [x.f.tenantId, caseId, await tok(DB, x, 'POST_ESTIMATED_LANDED_COST', caseId), date]));
const close = async (x: PackBFixture, caseId: string, date = '2026-06-30') => asU1(DB, x, async (c) => scalar<string>(c,
  `SELECT ledger.close_import_case_landed_cost($1,$2,$3,$4)`, [x.f.tenantId, caseId, await tok(DB, x, 'CLOSE_IMPORT_CASE', caseId), date]));
const actual = async (x: PackBFixture, caseId: string, net: number) =>
  mkCostLine(DB, x, { caseId, amount: net, stage: 'ACTUAL_INVOICED', supplierDoc: await finalize700Line(DB, x, { net, date: '2026-06-20' }) });
const layerValue = (x: PackBFixture, layerId: string) =>
  adminTx(DB, x.f.tenantId, async (c) => Number(await scalar(c, `SELECT ledger._r4a_layer_value_asof($1,$2,'infinity')`, [x.f.tenantId, layerId])));
const avgUnit = (x: PackBFixture, item: string, pool = 'NON_BONDED') =>
  adminTx(DB, x.f.tenantId, async (c) => Number(await scalar(c, `SELECT unit_micros FROM ledger._r4a_avg_state($1,$2,$3)`, [x.f.tenantId, item, pool])));

/** GL inventory accounts = Pack A subledger, pool by pool, over the tenant's import items. */
async function expectGlEqualsSubledger(x: PackBFixture, items: string[]) {
  let nb = 0;
  let b = 0;
  for (const i of items) {
    nb += (await poolState(DB, x, i, 'NON_BONDED')).value;
    b += (await poolState(DB, x, i, 'BONDED')).value;
  }
  expect({ nb: await glBal(DB, x, x.acc.invNonBonded), b: await glBal(DB, x, x.acc.invBonded) }).toEqual({ nb, b });
}

describe('Ring 4 integration — import x inventory (0092)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    T.FIFO = await seedPackB(DB, { environment: 'LIVE', vatId: '510000169', deductionsFileNo: '910000074',
      legalName: 'יבואן אינטגרציה FIFO סינתטי בע"מ', brokerVatId: '510000086' }, 'FIFO');
    T.MOVING_AVERAGE = await seedPackB(DB, { environment: 'SANDBOX', vatId: '510000177', deductionsFileNo: '910000082',
      legalName: 'יבואן אינטגרציה ממוצע סינתטי בע"מ', brokerVatId: '510000086' }, 'MOVING_AVERAGE');
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  for (const method of ['FIFO', 'MOVING_AVERAGE'] as const) {
    it(`FULL E2E (${method}): receive -> estimate -> sell -> close (actual <> estimate) -> bonded release + close, GL = subledger at every step`, async () => {
      const x = T[method]!;
      const ma = method === 'MOVING_AVERAGE';
      const I = await freshItems(DB, x);
      const p = I.a;   // home-use path
      const q = I.b;   // bonded path
      const items = [p, q];

      // ---------- 1. receive: 50 units of p outside any case, then 100 units of p on an import case (real 600s)
      await mkLayer(DB, x, { caseId: null, item: p, units: 50, value: 6_000, date: '2026-06-01' });
      const c1 = await mkCase(DB, x);
      const rc = await mkLayer(DB, x, { caseId: c1, item: p, units: 100, value: 10_000, date: '2026-06-05' });
      const stamp = await adminTx(DB, x.f.tenantId, async (c) => (await c.query(
        `SELECT m.import_case_id AS m, l.import_case_id AS l FROM ledger.inventory_movements m
           JOIN ledger.inventory_cost_layers l ON l.source_movement_id = m.id WHERE m.id = $1`, [rc.movementId])).rows[0]);
      expect(stamp).toEqual({ m: c1, l: c1 });                         // the 600 line's case reached movement and layer
      expect(await poolState(DB, x, p)).toEqual({ qty: 1_500_000, value: 16_000 });
      await expectGlEqualsSubledger(x, items);

      // ---------- 2. case + HOME_USE declaration + estimate (freight 40.00)
      const d = await mkDecl(DB, x, { caseId: c1, settlement: 'DIRECT_CUSTOMS_PAYABLE', date: '2026-06-08',
        lines: [{ item: p, value: 11_500, duty: 1_500, vat: 2_070 }] });
      await asU1(DB, x, async (c) => c.query(`SELECT ledger.post_import_vat_declaration($1,$2,$3)`,
        [x.f.tenantId, d, await tok(DB, x, 'POST_IMPORT_VAT', d)]));
      const estLine = await mkCostLine(DB, x, { caseId: c1, amount: 4_000 });
      const unitBefore = await avgUnit(x, p);
      const estJe = await est(x, c1, '2026-06-06');
      expect(await jeNet(DB, x, estJe)).toEqual({ [x.acc.invNonBonded]: 4_000, [x.acc.accrual]: -4_000 });

      // ---------- 3. the layer (FIFO) / the average (MOVING_AVERAGE) rose by exactly the landed cost
      expect(await poolState(DB, x, p)).toEqual({ qty: 1_500_000, value: 20_000 });
      if (ma) {
        expect([unitBefore, await avgUnit(x, p)]).toEqual([1_066_667, 1_333_333]);   // 160.00 / 150 -> 200.00 / 150
      } else {
        expect(await layerValue(x, rc.layerId)).toBe(14_000);
      }
      expect((await staged(DB, x, `EST:${estLine}`)).map((r) => Number(r.delta_value_agorot))).toEqual([4_000]);
      await expectGlEqualsSubledger(x, items);

      // ---------- 4. sell 60 units of p
      await consume(DB, x, { layerId: rc.layerId, units: 60, kind: 'SALES_DELIVERY_200', date: '2026-06-10' });
      // FIFO: 50 old (60.00) + 10 of the case at 1.40 = 74.00 ; MOVING_AVERAGE: 60 x 1.333333 = 80.00
      expect(await poolState(DB, x, p)).toEqual({ qty: 900_000, value: ma ? 12_000 : 12_600 });
      await expectGlEqualsSubledger(x, items);

      // ---------- 5. close: actual freight 50.00 (estimate 40.00) + duty 15.00 -> net +25.00, 90 of the 100 case units on hand
      await actual(x, c1, 5_000);
      const closeJe = await close(x, c1);
      // +50.00 -> 45.00 / 5.00 ; +15.00 duty -> 13.50 / 1.50 ; -40.00 -> -36.00 / -4.00  => stock +22.50, COGS +2.50
      expect(await jeNet(DB, x, closeJe)).toEqual({ [x.acc.invNonBonded]: 2_250, [x.acc.cogs]: 250, [x.acc.accrual]: -2_500 });
      expect(await poolState(DB, x, p)).toEqual({ qty: 900_000, value: (ma ? 12_000 : 12_600) + 2_250 });
      if (!ma) expect(await layerValue(x, rc.layerId)).toBe(12_600 + 2_250);
      expect(await glBal(DB, x, x.acc.accrual)).toBe(0);              // estimate, invoice, declaration and close net out
      await expectGlEqualsSubledger(x, items);

      // ---------- 6. bonded case: 200 units of q into the bonded warehouse at 200.00, estimate freight 20.00
      const c2 = await mkCase(DB, x, { bonded: true });
      const bl = await mkLayer(DB, x, { caseId: c2, item: q, units: 200, value: 20_000, bonded: true, date: '2026-06-05' });
      const est2 = await mkCostLine(DB, x, { caseId: c2, amount: 2_000 });
      expect(await jeNet(DB, x, await est(x, c2, '2026-06-06'))).toEqual({ [x.acc.invBonded]: 2_000, [x.acc.accrual]: -2_000 });
      expect(await poolState(DB, x, q, 'BONDED')).toEqual({ qty: 2_000_000, value: 22_000 });
      await expectGlEqualsSubledger(x, items);

      // release 80 units with 16.00 duty: 220.00 x 80/200 = 88.00 leaves BONDED, 88.00 + 16.00 enters NON_BONDED
      const rel = await mkRelease(DB, x, { caseId: c2, layerId: bl.layerId, item: q, units: 80, duty: 1_600, date: '2026-06-12' });
      const t = await tok(DB, x, 'RELEASE_BONDED_WAREHOUSE', rel);
      const relJe = await release(DB, x, rel, t);
      expect(await jeNet(DB, x, relJe)).toEqual({ [x.acc.invNonBonded]: 10_400, [x.acc.invBonded]: -8_800, [x.acc.brokerAp]: -1_600 });
      expect(await release(DB, x, rel, t)).toBe(relJe);              // replay: same JE
      expect(await poolState(DB, x, q, 'BONDED')).toEqual({ qty: 1_200_000, value: 13_200 });
      expect(await poolState(DB, x, q, 'NON_BONDED')).toEqual({ qty: 800_000, value: 10_400 });
      const moves = await adminTx(DB, x.f.tenantId, async (c) => (await c.query(
        `SELECT movement_kind AS k, count(*)::int AS n, sum(total_cost_agorot)::bigint AS v FROM ledger.inventory_movements
          WHERE tenant_id = $1 AND bonded_release_id = $2 GROUP BY 1 ORDER BY 1`, [x.f.tenantId, rel])).rows);
      expect(moves).toEqual([{ k: 'BONDED_RELEASE_IN', n: 1, v: '10400' }, { k: 'BONDED_RELEASE_OUT', n: 1, v: '-8800' }]);
      // duty capitalised once: one audit row of 16.00, no duty cost line, the release line points at both movements
      expect((await staged(DB, x, `BREL:${rel}`)).map((r) => [r.kind, Number(r.delta_value_agorot)])).toEqual([['BONDED_RELEASE', 1_600]]);
      expect(await adminTx(DB, x.f.tenantId, (c) => scalar(c,
        `SELECT count(*)::int FROM ledger.import_case_cost_lines WHERE import_case_id = $1 AND cost_category IN ('CUSTOMS_DUTY','PURCHASE_TAX')`, [c2])))
        .toBe(0);
      await expectGlEqualsSubledger(x, items);

      // sell 30 released units: 104.00 / 80 = 1.30 each -> 39.00
      const child = await adminTx(DB, x.f.tenantId, (c) => scalar<string>(c,
        `SELECT k.id FROM ledger.inventory_cost_layers k JOIN ledger.bonded_warehouse_release_lines l ON l.out_movement_id = k.parent_outbound_movement_id
          WHERE l.bonded_release_id = $1`, [rel]));
      await consume(DB, x, { layerId: child, units: 30, kind: 'SALES_DELIVERY_200', date: '2026-06-14' });
      expect(await poolState(DB, x, q, 'NON_BONDED')).toEqual({ qty: 500_000, value: 6_500 });
      await expectGlEqualsSubledger(x, items);

      // close the bonded case: actual freight 30.00 vs estimate 20.00. 200 units = 120 still bonded / 50 released on hand / 30 sold
      //   +30.00 -> 18.00 BONDED / 7.50 NON_BONDED / 4.50 COGS ; -20.00 -> -12.00 / -5.00 / -3.00 ; the duty is not loaded again
      await actual(x, c2, 3_000);
      const close2 = await close(x, c2);
      expect(await jeNet(DB, x, close2)).toEqual({ [x.acc.invBonded]: 600, [x.acc.invNonBonded]: 250, [x.acc.cogs]: 150,
        [x.acc.accrual]: -1_000 });
      expect(await poolState(DB, x, q, 'BONDED')).toEqual({ qty: 1_200_000, value: 13_800 });
      expect(await poolState(DB, x, q, 'NON_BONDED')).toEqual({ qty: 500_000, value: 6_750 });
      if (!ma) expect([await layerValue(x, bl.layerId), await layerValue(x, child)]).toEqual([13_800, 6_750]);
      expect(await glBal(DB, x, x.acc.accrual)).toBe(0);
      await expectGlEqualsSubledger(x, items);
      void est2;
    }, 120_000);
  }

  it('MOVING_AVERAGE floor: a negative true-up larger than the pool takes the pool to 0.00, the excess goes to COGS', async () => {
    const x = T.MOVING_AVERAGE!;
    const I = await freshItems(DB, x);
    const cs = await mkCase(DB, x);
    await mkLayer(DB, x, { caseId: cs, item: I.c, units: 10, value: 1_000, date: '2026-06-02' });
    await mkCostLine(DB, x, { caseId: cs, amount: 5_000 });
    await est(x, cs, '2026-06-03');
    expect(await poolState(DB, x, I.c)).toEqual({ qty: 100_000, value: 6_000 });
    const layer = await adminTx(DB, x.f.tenantId, (c) => scalar<string>(c,
      `SELECT id FROM ledger.inventory_cost_layers WHERE tenant_id = $1 AND import_case_id = $2`, [x.f.tenantId, cs]));
    await consume(DB, x, { layerId: layer, units: 5, kind: 'SALES_DELIVERY_200', date: '2026-06-04' });     // 5 x 6.00 = 30.00
    await nrvWritedown(DB, x, { item: I.c, nrv: 100, date: '2026-06-05' });
    expect(await poolState(DB, x, I.c)).toEqual({ qty: 50_000, value: 100 });
    await actual(x, cs, 100);
    const je = await close(x, cs);
    // +1.00 -> 0.50 pool / 0.50 COGS ; -50.00 -> -25.00 pool (floored at -1.50) / -25.00 COGS ; excess -23.50 -> COGS
    expect(await jeNet(DB, x, je)).toEqual({ [x.acc.invNonBonded]: -100, [x.acc.cogs]: -4_800, [x.acc.accrual]: 4_900 });
    expect(await poolState(DB, x, I.c)).toEqual({ qty: 50_000, value: 0 });
    const a = await adminTx(DB, x.f.tenantId, async (c) => (await c.query(
      `SELECT allocated_agorot::bigint AS a, capitalized_to_inventory_agorot::bigint AS cap, expensed_to_cogs_agorot::bigint AS cogs,
              avg_item_id, avg_valuation_pool AS pool
         FROM ledger.import_cost_allocations WHERE tenant_id = $1 AND import_case_id = $2 AND allocation_stage = 'FINAL_TRUEUP' ORDER BY allocated_agorot`,
      [x.f.tenantId, cs])).rows);
    expect(a).toEqual([{ a: '-5000', cap: '-150', cogs: '-4850', avg_item_id: I.c, pool: 'NON_BONDED' },
      { a: '100', cap: '50', cogs: '50', avg_item_id: I.c, pool: 'NON_BONDED' }]);
  });

  it('a release landing on a NON_BONDED shortfall settles it oldest-first and moves (actual - provisional) to COGS (FIFO)', async () => {
    const x = T.FIFO!;
    const f = x.f as unknown as PackAFixture;
    const I = await freshItems(DB, x);
    // 2 units on hand at 1.00 set the provisional cost, then 5 sold under an override: 3 short at the provisional 1.00
    await mkLayer(DB, x, { caseId: null, item: I.c, units: 2, value: 200, date: '2026-06-02' });
    const sale = await doc(DB, f, { type: '200', date: '2026-06-03', finalize: false, lines: [{ item: I.c, qty: 5, price: 500, wh: x.whReg }] });
    await finalizeDoc(DB, f, sale.docId, await negativeStockToken(DB, f, sale.docId));
    const sq = await adminTx(DB, x.f.tenantId, async (c) => (await c.query(
      `SELECT remaining_deficit_scaled4::bigint AS r, provisional_unit_cost_micros::bigint AS p FROM ledger.inventory_shortfall_queue
        WHERE tenant_id = $1 AND item_id = $2`, [x.f.tenantId, I.c])).rows);
    expect(sq).toEqual([{ r: '30000', p: '1000000' }]);
    // the bonded case: 10 units at 3.00, release 5 with 0.50 duty -> 15.50 enters NON_BONDED, 3 units of it settle the shortfall
    const cs = await mkCase(DB, x, { bonded: true });
    const bl = await mkLayer(DB, x, { caseId: cs, item: I.c, units: 10, value: 3_000, bonded: true, date: '2026-06-02' });
    const rel = await mkRelease(DB, x, { caseId: cs, layerId: bl.layerId, item: I.c, units: 5, duty: 50, date: '2026-06-04' });
    await release(DB, x, rel);
    // 15.50 x 3/5 = 9.30 actual vs 3 x 1.00 provisional -> 6.30 to COGS (DR COGS / CR INVENTORY_NON_BONDED)
    const sf = await adminTx(DB, x.f.tenantId, async (c) => (await c.query(
      `SELECT je.id FROM ledger.journal_entries je WHERE je.tenant_id = $1 AND je.external_ref = $2`,
      [x.f.tenantId, `SF:${(await c.query(`SELECT md5($1) AS h`, [`BREL:${rel}`])).rows[0].h}:INVENTORY_COGS`])).rows);
    expect(sf).toHaveLength(1);
    expect(await jeNet(DB, x, sf[0].id)).toEqual({ [x.acc.cogs]: 630, [x.acc.invNonBonded]: -630 });
    expect(await adminTx(DB, x.f.tenantId, (c) => scalar(c,
      `SELECT remaining_deficit_scaled4::bigint FROM ledger.inventory_shortfall_queue WHERE tenant_id = $1 AND item_id = $2`, [x.f.tenantId, I.c])))
      .toBe('0');
    // 2 units left in NON_BONDED: 15.50 - 9.30 = 6.20
    expect(await poolState(DB, x, I.c, 'NON_BONDED')).toEqual({ qty: 20_000, value: 620 });
    expect((await staged(DB, x, `BREL:${rel}`))[0].payload.cogs_trueup_agorot).toBe(630);
  });

  it('the hook: guard-only (no tier role may call it), idempotent per batch_ref, refuses a malformed batch or a release line that does not match', async () => {
    const x = T.FIFO!;
    await expectPgError(withR3(DB, 'il_erp_tier3_post', x.f.tenantId, x.f.keys.u1, (c) => c.query(
      `SELECT ledger.r4_apply_stock_cost_adjustment($1,'{}'::jsonb)`, [x.f.tenantId])), { code: '42501', msg: /permission denied/ });
    const I = await freshItems(DB, x);
    const cs = await mkCase(DB, x, { bonded: true });
    const l = await mkLayer(DB, x, { caseId: cs, item: I.a, units: 10, value: 1_000, bonded: true, date: '2026-06-02' });
    const rel = await mkRelease(DB, x, { caseId: cs, layerId: l.layerId, item: I.a, units: 4, duty: 40, date: '2026-06-03' });
    await adminTx(DB, x.f.tenantId, async (c) => {
      // the hook asserts rank 18 (its callers take it before rank 20); the probe takes it the same way
      await c.query(`SELECT ledger.r4_lock_inventory_pools($1, ARRAY[$2,$2]::uuid[], ARRAY['NON_BONDED','BONDED'])`, [x.f.tenantId, I.a]);
      const call = (batch: object) => c.query(`SELECT ledger.r4_apply_stock_cost_adjustment($1,$2::jsonb) AS r`, [x.f.tenantId, JSON.stringify(batch)]);
      const line = (await c.query(`SELECT id FROM ledger.bonded_warehouse_release_lines WHERE bonded_release_id = $1`, [rel])).rows[0].id;
      const base = { batch_ref: `T:${rel}`, import_case_id: cs, je_id: null, effective_date: '2026-06-03', actor_user_id: x.f.ownerId };
      const entry = { kind: 'BONDED_RELEASE', bonded_release_id: rel, bonded_release_line_id: line, source_cost_layer_id: l.layerId, item_id: I.a,
        lot_id: null, from_warehouse_id: x.whBond, to_warehouse_id: x.whReg, qty_scaled4: 40_000, transferred_value_agorot: 400, capitalized_agorot: 0 };   // line duty is split by the RPC, still 0 here
      await c.query('SAVEPOINT s');
      await expect(call({ ...base, adjustments: 'x' })).rejects.toThrow(/R4_STOCK_ADJ_SHAPE/);
      await c.query('ROLLBACK TO SAVEPOINT s');
      // the payload must be the release line (qty / duty / layer): a 5-unit claim is refused
      await expect(call({ ...base, adjustments: [{ ...entry, qty_scaled4: 50_000 }] })).rejects.toThrow(/R4_STOCK_ADJ_RELEASE_MISMATCH/);
      await c.query('ROLLBACK TO SAVEPOINT s');
      // the value leaving the bonded layer must be what the layer holds (fail closed, never recomputed)
      await expect(call({ ...base, adjustments: [{ ...entry, transferred_value_agorot: 401 }] })).resolves.toBeTruthy();
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expect(call({ ...base, adjustments: [{ ...entry, transferred_value_agorot: 1_001 }] })).rejects.toThrow(/INV_BONDED_RELEASE_VALUE/);
      await c.query('ROLLBACK TO SAVEPOINT s');
      const first = (await call({ ...base, adjustments: [entry] })).rows[0].r;
      expect(first).toMatchObject({ accepted: 1, replay: false });
      expect((await call({ ...base, adjustments: [entry] })).rows[0].r).toEqual({ accepted: 1, replay: true });
      expect(Number(await scalar(c, `SELECT count(*) FROM ledger.inventory_movements WHERE bonded_release_id = $1`, [rel]))).toBe(2);
      // the same line cannot move stock twice under another batch_ref
      await c.query('SAVEPOINT s2');
      await expect(call({ ...base, batch_ref: `T2:${rel}`, adjustments: [entry] })).rejects.toThrow(/R4_STOCK_ADJ_RELEASE_DONE/);
      await c.query('ROLLBACK TO SAVEPOINT s2');
      // ROLLBACK: this transaction only probes the hook; nothing is kept
      throw Object.assign(new Error('probe-rollback'), { probe: true });
    }).catch((e) => { if (!(e as { probe?: boolean }).probe) throw e; });
  });
});
