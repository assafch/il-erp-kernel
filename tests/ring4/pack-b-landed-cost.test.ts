// Ring 4 Pack B — landed cost: estimate, recursive allocation, close / true-up / supplementary, bonded release.
// Torture tests #16, #18, #19, #20, #21, #22 — every case hostile, exact agorot.
// Stock is real: Pack A 600 receipts / 200, 820, 610 exits / NRV and Pack B bonded releases (0092 hook). Each test
// uses its own items (FIFO and chronology are per item). `staged` rows are the hook's audit trail of applied entries.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase, expectPgError } from './db-harness.js';
import {
  adminTx, asTier2, asU1, consume, finalize700Line, freshItems, jeNet, mkCase, mkCostLine, mkDecl, mkLayer, mkRelease, nrvWritedown,
  PackBFixture, poolState, release, scalar, seedPackB, staged, tok, transfer830,
} from './pack-b-harness.js';

const DB = 'r4pb_lc';
let A: PackBFixture;

async function est(x: PackBFixture, caseId: string, date = '2026-06-20'): Promise<string> {
  const t = await tok(DB, x, 'POST_ESTIMATED_LANDED_COST', caseId);
  return asU1(DB, x, (c) => scalar<string>(c, `SELECT ledger.post_estimated_landed_cost($1,$2,$3,$4)`, [x.f.tenantId, caseId, t, date]));
}
async function close(x: PackBFixture, caseId: string, date = '2026-06-30'): Promise<string | null> {
  const t = await tok(DB, x, 'CLOSE_IMPORT_CASE', caseId);
  return asU1(DB, x, (c) => scalar<string | null>(c, `SELECT ledger.close_import_case_landed_cost($1,$2,$3,$4)`, [x.f.tenantId, caseId, t, date]));
}
async function supp(x: PackBFixture, lineId: string, token?: string): Promise<string> {
  const t = token ?? await tok(DB, x, 'POST_SUPPLEMENTARY_IMPORT_COST', lineId);
  return asU1(DB, x, (c) => scalar<string>(c, `SELECT ledger.post_supplementary_import_cost($1,$2,$3,'2026-07-15')`, [x.f.tenantId, lineId, t]));
}
const layerValue = (x: PackBFixture, layerId: string) =>
  adminTx(DB, x.f.tenantId, async (c) => Number(await scalar(c, `SELECT ledger._r4b_layer_value($1,$2)`, [x.f.tenantId, layerId])));
const allocs = (x: PackBFixture, caseId: string, stage: string) => adminTx(DB, x.f.tenantId, async (c) => (await c.query(
  `SELECT cost_line_id, cost_layer_id, allocated_agorot::bigint AS a, capitalized_to_inventory_agorot::bigint AS cap,
          expensed_to_cogs_agorot::bigint AS cogs, expensed_to_other_agorot::bigint AS other
     FROM ledger.import_cost_allocations WHERE tenant_id = $1 AND import_case_id = $2 AND allocation_stage = $3 ORDER BY id`,
  [x.f.tenantId, caseId, stage])).rows.map((r) => ({ ...r, a: Number(r.a), cap: Number(r.cap), cogs: Number(r.cogs), other: Number(r.other) })));

describe('Ring 4 Pack B — landed cost', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedPackB(DB, { environment: 'LIVE', vatId: '510000128', deductionsFileNo: '910000033',
      legalName: 'יבואן עלות נחיתה סינתטי בע"מ', brokerVatId: '510000086' });
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  it('#22 largest remainder: 1,000.01 over layers of 1/2/4 units -> 142.86 / 285.72 / 571.43, one JE, staged 1:1, no replay', async () => {
    const I = await freshItems(DB, A);
    const cs = await mkCase(DB, A);
    const l1 = (await mkLayer(DB, A, { caseId: cs, item: I.a, units: 1, value: 1_000 })).layerId;
    const l2 = (await mkLayer(DB, A, { caseId: cs, item: I.b, units: 2, value: 2_000 })).layerId;
    const l4 = (await mkLayer(DB, A, { caseId: cs, item: I.c, units: 4, value: 4_000 })).layerId;
    const line = await mkCostLine(DB, A, { caseId: cs, amount: 100_001, method: 'BY_QUANTITY' });
    const je = await est(A, cs);
    expect(await jeNet(DB, A, je)).toEqual({ [A.acc.invNonBonded]: 100_001, [A.acc.accrual]: -100_001 });
    const byLayer = Object.fromEntries((await allocs(A, cs, 'ESTIMATED')).map((r) => [r.cost_layer_id, r.a]));
    expect(byLayer).toEqual({ [l1]: 14_286, [l2]: 28_572, [l4]: 57_143 });
    const st = await staged(DB, A, `EST:${line}`);
    expect(st.map((r) => [r.cost_layer_id, Number(r.delta_value_agorot), r.kind, r.stage, r.je_id])).toEqual(
      expect.arrayContaining([[l1, 14_286, 'LANDED_COST', 'ESTIMATED', je], [l2, 28_572, 'LANDED_COST', 'ESTIMATED', je],
        [l4, 57_143, 'LANDED_COST', 'ESTIMATED', je]]));
    expect(st).toHaveLength(3);
    expect([await layerValue(A, l1), await layerValue(A, l2), await layerValue(A, l4)]).toEqual([15_286, 30_572, 61_143]);
    // nothing left to post; a fresh token does not double-load
    await expectPgError(est(A, cs), { code: '23514', msg: /IMPORT_NO_ESTIMATES_TO_POST/ });
    // the split itself: negative amounts truncate toward zero and hand out the remainder by |fraction|
    await adminTx(DB, null, async (c) => {
      expect((await c.query(`SELECT ledger._r4b_lr_split(-100001, ARRAY[1,2,4]::numeric[]) AS s`)).rows[0].s.map(Number)).toEqual([-14_286, -28_572, -57_143]);
      expect((await c.query(`SELECT ledger._r4b_lr_split(2, ARRAY[1,1,1]::numeric[]) AS s`)).rows[0].s.map(Number)).toEqual([1, 1, 0]);
    });
    await expectPgError(adminTx(DB, null, (c) => c.query(`SELECT ledger._r4b_lr_split(5, ARRAY[0,0]::numeric[])`)), { code: '23514', msg: /IMPORT_ALLOC_WEIGHT_INVALID/ });
    await expectPgError(adminTx(DB, null, (c) => c.query(`SELECT ledger._r4b_lr_split(5, ARRAY[]::numeric[])`)), { code: '23514', msg: /IMPORT_ALLOC_TARGET_MISSING/ });
    await expectPgError(adminTx(DB, null, (c) => c.query(`SELECT ledger._r4b_lr_split(5, ARRAY[1,-1]::numeric[])`)), { code: '23514', msg: /IMPORT_ALLOC_WEIGHT_INVALID/ });
  });

  it('#20 recursive graph: 25% sold -> 75/25 split; bonded-release child, 820 write-off, 610 -> INVENTORY / COGS / SHRINKAGE / PPV to the agora', async () => {
    const I = await freshItems(DB, A);
    // simple: 100 units, 25 sold, 40.00 of freight -> 30.00 stays in stock, 10.00 to COGS
    const cs1 = await mkCase(DB, A);
    const s = (await mkLayer(DB, A, { caseId: cs1, item: I.a, units: 100, value: 10_000 })).layerId;
    await consume(DB, A, { layerId: s, units: 25, kind: 'SALES_DELIVERY_200' });
    await mkCostLine(DB, A, { caseId: cs1, amount: 4_000 });
    const je1 = await est(A, cs1);
    expect(await jeNet(DB, A, je1)).toEqual({ [A.acc.invNonBonded]: 3_000, [A.acc.cogs]: 1_000, [A.acc.accrual]: -4_000 });
    expect(await layerValue(A, s)).toBe(10_000 - 2_500 + 3_000);

    // full graph (bonded case): L(100, BONDED) = remain 40 + bonded release 45 (child NON_BONDED: sale 35, remain 10)
    //   + 820 x5 + 610 x10. The child is a real BONDED_RELEASE_IN layer (parent_outbound_movement_id = the OUT).
    const cs2 = await mkCase(DB, A, { bonded: true });
    const l = (await mkLayer(DB, A, { caseId: cs2, item: I.b, units: 100, value: 10_000, bonded: true })).layerId;
    const rel = await mkRelease(DB, A, { caseId: cs2, layerId: l, item: I.b, units: 45, duty: 0, date: '2026-06-17' });
    await release(DB, A, rel);
    const child = await adminTx(DB, A.f.tenantId, (c) => scalar<string>(c,
      `SELECT k.id FROM ledger.inventory_cost_layers k JOIN ledger.bonded_warehouse_release_lines bl ON bl.out_movement_id = k.parent_outbound_movement_id
        WHERE bl.bonded_release_id = $1`, [rel]));
    await consume(DB, A, { layerId: child, units: 35, kind: 'SALES_DELIVERY_200', date: '2026-06-18' });
    await consume(DB, A, { layerId: l, units: 5, kind: 'GENERAL_OUT_820', date: '2026-06-18' });
    await consume(DB, A, { layerId: l, units: 10, kind: 'PURCHASE_RETURN_610', date: '2026-06-18' });
    const line = await mkCostLine(DB, A, { caseId: cs2, amount: 10_000 });
    const je2 = await est(A, cs2);
    // 100.00 over [remain 40, release 45 -> (remain 10, sale 35), 820 5, 610 10]; the bonded remainder stays bonded
    expect(await jeNet(DB, A, je2)).toEqual({ [A.acc.invBonded]: 4_000, [A.acc.invNonBonded]: 1_000, [A.acc.cogs]: 3_500,
      [A.acc.shrinkage]: 500, [A.acc.ppv]: 1_000, [A.acc.accrual]: -10_000 });
    expect(await allocs(A, cs2, 'ESTIMATED')).toEqual([{ cost_line_id: line, cost_layer_id: l, a: 10_000, cap: 5_000, cogs: 3_500, other: 1_500 }]);
    const st = await staged(DB, A, `EST:${line}`);
    expect(Object.fromEntries(st.map((r) => [r.cost_layer_id, Number(r.delta_value_agorot)]))).toEqual({ [l]: 4_000, [child]: 1_000 });
    // the layers really carry it: L 40 units at 40.00 + 40.00 ; child 10 units at 10.00 + 10.00
    expect([await layerValue(A, l), await layerValue(A, child)]).toEqual([4_000 + 4_000, 1_000 + 1_000]);
  });

  it('#20 the walk sees only real stock: an 830 inside one pool leaves the layer whole; a corrupted graph fails closed', async () => {
    const I = await freshItems(DB, A);
    const cs = await mkCase(DB, A);
    const l = (await mkLayer(DB, A, { caseId: cs, item: I.c, units: 10, value: 1_000 })).layerId;
    const t830 = await transfer830(DB, A, { item: I.c, units: 4 });          // WH-REG -> WH-REG2: no consumption, no child layer
    await mkCostLine(DB, A, { caseId: cs, amount: 1_000 });
    const je = await est(A, cs);
    expect(await jeNet(DB, A, je)).toEqual({ [A.acc.invNonBonded]: 1_000, [A.acc.accrual]: -1_000 });
    expect(await layerValue(A, l)).toBe(2_000);
    // the cost rows cannot be edited, not even by the superuser (INV_APPEND_ONLY, ENABLE ALWAYS)
    await expectPgError(adminTx(DB, A.f.tenantId, (c) => c.query(
      `UPDATE ledger.inventory_cost_layers SET remaining_qty_scaled4 = 90000 WHERE tenant_id = $1 AND id = $2`, [A.f.tenantId, l])),
      { code: '42501', msg: /INV_APPEND_ONLY/ });
    // a consumption row slipped in by the superuser (the only raw write left) breaks remain + consumed = original: refused
    const cs2 = await mkCase(DB, A);
    const l2 = (await mkLayer(DB, A, { caseId: cs2, item: I.c, units: 10, value: 1_000, date: '2026-06-19' })).layerId;
    await adminTx(DB, A.f.tenantId, (c) => c.query(
      `INSERT INTO ledger.inventory_cost_consumptions (tenant_id, outbound_movement_id, cost_layer_id, item_id, valuation_pool, consumption_date,
         consumed_qty_scaled4, unit_cost_at_consumption_micros, cost_agorot)
       SELECT $1, m.id, $2, m.item_id, m.valuation_pool, m.movement_date, 40000, 0, 0 FROM ledger.inventory_movements m
        WHERE m.tenant_id = $1 AND m.source_document_id = $3 AND m.qty_delta_scaled4 < 0`, [A.f.tenantId, l2, t830]));
    await mkCostLine(DB, A, { caseId: cs2, amount: 1_000 });
    await expectPgError(est(A, cs2), { code: '23514', msg: /IMPORT_TRUEUP_QTY_GRAPH_MISMATCH/ });
  });

  it('#21 BY_WEIGHT refuses an item with no weight; 1,000.01 by weight 1:3:1 -> 200.00 / 600.01 / 200.00', async () => {
    const I = await freshItems(DB, A);
    const bad = await mkCase(DB, A);
    await mkLayer(DB, A, { caseId: bad, item: I.a, units: 10, value: 1_000 });
    await mkLayer(DB, A, { caseId: bad, item: I.noWeight, units: 10, value: 1_000 });
    await mkCostLine(DB, A, { caseId: bad, amount: 1_000, method: 'BY_WEIGHT' });
    await expectPgError(est(A, bad), { code: '23514', msg: /IMPORT_ALLOC_WEIGHT_MISSING/ });
    const cs = await mkCase(DB, A);
    const la = (await mkLayer(DB, A, { caseId: cs, item: I.a, units: 10, value: 1_000 })).layerId;   // 10 x 500g
    const lb = (await mkLayer(DB, A, { caseId: cs, item: I.b, units: 10, value: 1_000 })).layerId;   // 10 x 1500g
    const lc = (await mkLayer(DB, A, { caseId: cs, item: I.c, units: 20, value: 1_000 })).layerId;   // 20 x 250g
    await mkCostLine(DB, A, { caseId: cs, amount: 100_001, method: 'BY_WEIGHT' });
    await est(A, cs);
    expect(Object.fromEntries((await allocs(A, cs, 'ESTIMATED')).map((r) => [r.cost_layer_id, r.a])))
      .toEqual({ [la]: 20_000, [lb]: 60_001, [lc]: 20_000 });
  });

  it('#21 calc_customs_duty: general 8% + 0.35/unit + 15% purchase tax; UK_FTA in force -> 0% duty; out of force -> general', async () => {
    await adminTx(DB, A.f.tenantId, (c) => c.query(
      `INSERT INTO ledger.customs_tariff_fta_rates (tenant_id, customs_tariff_id, trade_agreement, effective_from, duty_bps)
       SELECT $1, id, 'UK_FTA', '2026-01-01', 0 FROM ledger.customs_tariffs WHERE tenant_id = $1 AND hs_code = '3402900000'`, [A.f.tenantId]));
    const calc = (ta: string, d: string, hs = '3402900000') => asTier2(DB, A, async (c) => (await c.query(
      `SELECT duty_agorot::bigint AS d, purchase_tax_agorot::bigint AS p, applied_rate_source AS s
         FROM ledger.calc_customs_duty($1,$2,$3,$4,1000000,1000000)`, [A.f.tenantId, hs, ta, d])).rows[0]);
    // 10,000.00 x 8% = 800.00 ; 0.35 x 100 units = 35.00 ; PT = (10,000.00 + 835.00) x 15% = 1,625.25
    expect(await calc('NONE', '2026-06-10')).toEqual({ d: '83500', p: '162525', s: 'GENERAL' });
    expect(await calc('UK_FTA', '2026-06-10')).toEqual({ d: '0', p: '150000', s: 'UK_FTA' });
    expect(await calc('UK_FTA', '2025-12-31')).toEqual({ d: '83500', p: '162525', s: 'GENERAL' });
    expect(await calc('EU_EUR1', '2026-06-10')).toEqual({ d: '83500', p: '162525', s: 'GENERAL' });
    await expectPgError(calc('NONE', '2026-06-10', '9999999999'), { code: 'P0002', msg: /CUSTOMS_TARIFF_MISSING/ });
  });

  it('#21 HOME_USE end to end: duty 600.00 / 200.00 -> BY_TARIFF_DUTY by item, then by qty; close JE exact; accrual nets to 0.00', async () => {
    const I = await freshItems(DB, A);
    const cs = await mkCase(DB, A);
    const la1 = (await mkLayer(DB, A, { caseId: cs, item: I.a, units: 10, value: 100_000 })).layerId;
    const la2 = (await mkLayer(DB, A, { caseId: cs, item: I.a, units: 30, value: 300_000 })).layerId;
    const lb = (await mkLayer(DB, A, { caseId: cs, item: I.b, units: 20, value: 200_000 })).layerId;
    // VAT base = CIF + duty: a 4,000.00 + 600.00 ; b 2,000.00 + 200.00 ; VAT 18% = 828.00 + 396.00
    const d = await mkDecl(DB, A, { caseId: cs, settlement: 'DIRECT_CUSTOMS_PAYABLE', lines: [
      { item: I.a, value: 460_000, duty: 60_000, vat: 82_800 }, { item: I.b, value: 220_000, duty: 20_000, vat: 39_600 }] });
    const vatJe = await asU1(DB, A, async (c) => scalar<string>(c, `SELECT ledger.post_import_vat_declaration($1,$2,$3)`,
      [A.f.tenantId, d, await tok(DB, A, 'POST_IMPORT_VAT', d)]));
    expect(await jeNet(DB, A, vatJe)).toEqual({ [A.acc.vatImport]: 122_400, [A.acc.accrual]: 80_000, [A.acc.customsPayable]: -202_400 });
    const je = await close(A, cs);
    expect(await jeNet(DB, A, je!)).toEqual({ [A.acc.invNonBonded]: 80_000, [A.acc.accrual]: -80_000 });
    expect(Object.fromEntries((await allocs(A, cs, 'FINAL_TRUEUP')).map((r) => [r.cost_layer_id, r.a])))
      .toEqual({ [la1]: 15_000, [la2]: 45_000, [lb]: 20_000 });
    const accrualNet = (await jeNet(DB, A, vatJe))[A.acc.accrual]! + (await jeNet(DB, A, je!))[A.acc.accrual]!;
    expect(accrualNet).toBe(0);
    expect(await adminTx(DB, A.f.tenantId, (c) => scalar(c, `SELECT actual_landed_costs_agorot::bigint FROM ledger.import_cases WHERE id = $1`, [cs])))
      .toBe('80000');
  });

  it('#21 BY_TARIFF_DUTY: duty declared for an item with no stock in the case is refused at close (IMPORT_ALLOC_TARGET_MISSING)', async () => {
    const I = await freshItems(DB, A);
    const cs = await mkCase(DB, A);
    await mkLayer(DB, A, { caseId: cs, item: I.a, units: 10, value: 100_000 });
    const d = await mkDecl(DB, A, { caseId: cs, settlement: 'DIRECT_CUSTOMS_PAYABLE', lines: [
      { item: I.a, value: 110_000, duty: 10_000, vat: 19_800 }, { item: I.c, value: 55_000, duty: 5_000, vat: 9_900 }] });
    await asU1(DB, A, async (c) => c.query(`SELECT ledger.post_import_vat_declaration($1,$2,$3)`, [A.f.tenantId, d, await tok(DB, A, 'POST_IMPORT_VAT', d)]));
    await expectPgError(close(A, cs), { code: '23514', msg: /IMPORT_ALLOC_TARGET_MISSING/ });
  });

  it('#18 a supplier line carries its routed amount once across cases (IMPORT_COST_LINE_CAP_EXCEEDED); unrouted / draft refused', async () => {
    const I = await freshItems(DB, A);
    const inv = await finalize700Line(DB, A, { net: 500_000 });    // 5,000.00 freight, IMPCOST -> LANDED_COST_ACCRUAL
    const c1 = await mkCase(DB, A);
    const c2 = await mkCase(DB, A);
    const act = (caseId: string, amount: number, doc = inv) =>
      mkCostLine(DB, A, { caseId, amount, stage: 'ACTUAL_INVOICED', supplierDoc: doc });
    await act(c1, 300_000);
    await expectPgError(act(c2, 250_000), { code: '23514', msg: /IMPORT_COST_LINE_CAP_EXCEEDED/ });
    await act(c2, 200_000);                                         // exactly 5,000.00 in total
    await expectPgError(act(c1, 1), { code: '23514', msg: /IMPORT_COST_LINE_CAP_EXCEEDED/ });
    await expectPgError(act(c1, -1), { code: '23514', msg: /IMPORT_COST_LINE_CAP_EXCEEDED/ });   // |amount| counts
    const unrouted = await finalize700Line(DB, A, { net: 100_000, family: null });
    await expectPgError(act(c1, 100_000, unrouted), { code: '23514', msg: /IMPORT_COST_NOT_ROUTED_TO_ACCRUAL/ });
    const draft = await finalize700Line(DB, A, { net: 100_000, draft: true });
    await expectPgError(act(c1, 100_000, draft), { code: '23514', msg: /IMPORT_COST_SUPPLIER_DOC_INVALID/ });
    // a posted cost line is frozen
    const estLine = await mkCostLine(DB, A, { caseId: c1, amount: 1_000 });
    await mkLayer(DB, A, { caseId: c1, item: I.a, units: 1, value: 100 });
    await est(A, c1);
    await expectPgError(asTier2(DB, A, (c) => c.query(`UPDATE ledger.import_case_cost_lines SET amount_ex_vat_agorot = 2 WHERE id = $1`, [estLine])),
      { code: '42501', msg: /IMPORT_COST_LINE_POSTED_IMMUTABLE/ });
    await expectPgError(asTier2(DB, A, (c) => c.query(`DELETE FROM ledger.import_case_cost_lines WHERE id = $1`, [estLine])),
      { code: '42501', msg: /permission denied/ });                // tier 2 holds no DELETE at all
  });

  it('#19 close: actual 1.00 vs estimate 200.00 floors the layer at 0.00 (excess to COGS); closed case frozen; supplementary reopens', async () => {
    const I = await freshItems(DB, A);
    const cs = await mkCase(DB, A);
    const l = (await mkLayer(DB, A, { caseId: cs, item: I.a, units: 100, value: 1_000 })).layerId;
    const estLine = await mkCostLine(DB, A, { caseId: cs, amount: 20_000 });
    await est(A, cs);
    // half the units sold at the loaded unit cost (210.00 / 100 -> 105.00), then an NRV write-down to 30.00:
    // 30.00 of value left on 50 units (the old fixture forced an 180.00 exit cost Pack A never produces)
    await consume(DB, A, { layerId: l, units: 50, kind: 'SALES_DELIVERY_200', date: '2026-06-22' });
    expect(await layerValue(A, l)).toBe(10_500);
    await nrvWritedown(DB, A, { item: I.a, nrv: 3_000, date: '2026-06-23' });
    expect(await layerValue(A, l)).toBe(3_000);
    const inv = await finalize700Line(DB, A, { net: 100 });
    const actLine = await mkCostLine(DB, A, { caseId: cs, amount: 100, stage: 'ACTUAL_INVOICED', supplierDoc: inv });
    const je = await close(A, cs);
    // +1.00 -> 0.50 stock / 0.50 COGS ; -200.00 -> -100.00 stock (floored at -30.50) / -100.00 COGS ; excess -69.50 -> COGS
    expect(await jeNet(DB, A, je!)).toEqual({ [A.acc.invNonBonded]: -3_000, [A.acc.cogs]: -16_900, [A.acc.accrual]: 19_900 });
    expect(await layerValue(A, l)).toBe(0);
    const tr = await allocs(A, cs, 'FINAL_TRUEUP');
    expect(tr.map(({ cost_line_id, a, cap, cogs, other }) => ({ cost_line_id, a, cap, cogs, other }))).toEqual(expect.arrayContaining([
      { cost_line_id: actLine, a: 100, cap: 50, cogs: 50, other: 0 },
      { cost_line_id: estLine, a: -20_000, cap: -3_050, cogs: -16_950, other: 0 }]));
    const row = await adminTx(DB, A.f.tenantId, async (c) => (await c.query(
      `SELECT status, estimated_landed_costs_agorot::bigint AS e, actual_landed_costs_agorot::bigint AS a, landed_cost_trueup_je_id
         FROM ledger.import_cases WHERE id = $1`, [cs])).rows[0]);
    expect(row).toEqual({ status: 'CLOSED_FINAL', e: '20000', a: '100', landed_cost_trueup_je_id: je });

    // closed: no new estimates, no reopen by status, no second close, no supplementary on an open case
    await expectPgError(mkCostLine(DB, A, { caseId: cs, amount: 1 }), { code: '23514', msg: /IMPORT_CASE_CLOSED/ });
    await expectPgError(asTier2(DB, A, (c) => c.query(`UPDATE ledger.import_cases SET status = 'CLEARED_PROVISIONAL' WHERE id = $1`, [cs])),
      { code: '23514', msg: /IMPORT_CASE_CLOSED/ });
    await expectPgError(close(A, cs), { code: '23514', msg: /IMPORT_CASE_CLOSED/ });
    const open = await mkCase(DB, A);
    const late = await finalize700Line(DB, A, { net: 500 });
    await expectPgError(mkCostLine(DB, A, { caseId: open, amount: 500, stage: 'SUPPLEMENTARY_ACTUAL', supplierDoc: late }),
      { code: '23514', msg: /IMPORT_COST_SUPPLEMENTARY_NEEDS_CLOSED_CASE/ });

    // supplementary: 5.00 -> 2.50 back into the (now 0.00) layer, 2.50 to COGS; replay returns the same JE
    const sl = await mkCostLine(DB, A, { caseId: cs, amount: 500, stage: 'SUPPLEMENTARY_ACTUAL', supplierDoc: late });
    const t = await tok(DB, A, 'POST_SUPPLEMENTARY_IMPORT_COST', sl);
    const sje = await supp(A, sl, t);
    expect(await jeNet(DB, A, sje)).toEqual({ [A.acc.invNonBonded]: 250, [A.acc.cogs]: 250, [A.acc.accrual]: -500 });
    expect(await supp(A, sl, t)).toBe(sje);
    expect(await layerValue(A, l)).toBe(250);
    const after = await adminTx(DB, A.f.tenantId, (c) => scalar(c, `SELECT status FROM ledger.import_cases WHERE id = $1`, [cs]));
    expect(after).toBe('CLOSED_SUPPLEMENTED');
    // an estimate line is not a supplementary line
    await expectPgError(supp(A, estLine), { code: '23514', msg: /IMPORT_COST_NOT_SUPPLEMENTARY/ });
  });

  it('#19 close gates: draft declaration, unposted estimates', async () => {
    const I = await freshItems(DB, A);
    const cs = await mkCase(DB, A);
    await mkLayer(DB, A, { caseId: cs, item: I.a, units: 1, value: 100 });
    await mkCostLine(DB, A, { caseId: cs, amount: 100 });
    await expectPgError(close(A, cs), { code: '23514', msg: /IMPORT_CASE_ESTIMATES_UNPOSTED/ });
    await mkDecl(DB, A, { caseId: cs, lines: [{ item: I.a, value: 10_000, vat: 1_800 }] });
    await expectPgError(close(A, cs), { code: '23514', msg: /IMPORT_CASE_DECL_DRAFT/ });
  });

  it('#16 bonded: duty loads once, at release — 400 of 1,000 units +10.00/unit; no duty estimate, no second capitalisation', async () => {
    const I = await freshItems(DB, A);
    const cs = await mkCase(DB, A, { bonded: true });
    const l = (await mkLayer(DB, A, { caseId: cs, item: I.a, units: 1_000, value: 10_000_000, bonded: true })).layerId;
    await expectPgError(mkCostLine(DB, A, { caseId: cs, amount: 400_000, category: 'CUSTOMS_DUTY' }),
      { code: '23514', msg: /IMPORT_COST_BONDED_DUTY_ESTIMATE_FORBIDDEN/ });
    await expectPgError(mkCostLine(DB, A, { caseId: cs, amount: 400_000, category: 'PURCHASE_TAX' }),
      { code: '23514', msg: /IMPORT_COST_BONDED_DUTY_ESTIMATE_FORBIDDEN/ });

    let relSeq = 0;
    const mkRelease = (o: { units: number; duty: number; pt?: number }) => asTier2(DB, A, async (c) => {
      const id = await scalar<string>(c,
        `INSERT INTO ledger.bonded_warehouse_releases (tenant_id, import_case_id, release_no, release_date, from_warehouse_id, to_warehouse_id,
           duty_settlement_mode, broker_supplier_id, duty_paid_agorot, purchase_tax_paid_agorot)
         VALUES ($1,$2,$3,'2026-06-25',$4,$5,'CUSTOMS_BROKER_AP',$6,$7,$8) RETURNING id`,
        [A.f.tenantId, cs, `REL-${cs.slice(0, 8)}-${++relSeq}`, A.whBond, A.whReg, A.brokerId, o.duty, o.pt ?? 0]);
      await c.query(`INSERT INTO ledger.bonded_warehouse_release_lines (tenant_id, bonded_release_id, import_case_id, line_no, item_id,
          source_cost_layer_id, released_qty_scaled4) VALUES ($1,$2,$3,1,$4,$5,$6)`, [A.f.tenantId, id, cs, I.a, l, o.units * 10_000]);
      return id;
    });
    const release = async (id: string, token?: string) => asU1(DB, A, async (c) => scalar<string>(c,
      `SELECT ledger.release_from_bonded_warehouse($1,$2,$3)`, [A.f.tenantId, id, token ?? await tok(DB, A, 'RELEASE_BONDED_WAREHOUSE', id)]));
    const exBond = (relId: string, o: { units: number; duty: number }) => mkDecl(DB, A, { caseId: cs, kind: 'EX_BOND_RELEASE', releaseId: relId,
      date: '2026-06-25', lines: [{ item: I.a, value: o.units * 10_000 + o.duty, duty: o.duty,
        vat: Math.round(((o.units * 10_000 + o.duty) * 18) / 100) }] });

    const r1 = await mkRelease({ units: 400, duty: 400_000 });
    await expectPgError(release(r1), { code: '23514', msg: /IMPORT_RELEASE_DECL_MISSING/ });
    const d1 = await exBond(r1, { units: 400, duty: 400_000 });   // base 4,400,000 ; VAT 792,000
    const t1 = await tok(DB, A, 'RELEASE_BONDED_WAREHOUSE', r1);
    const je = await release(r1, t1);
    expect(await jeNet(DB, A, je)).toEqual({ [A.acc.invNonBonded]: 4_400_000, [A.acc.invBonded]: -4_000_000, [A.acc.brokerAp]: -400_000 });
    expect(await release(r1, t1)).toBe(je);                      // replay: same JE, nothing new
    const st = await staged(DB, A, `BREL:${r1}`);
    expect(st).toHaveLength(1);
    expect(st[0]).toMatchObject({ kind: 'BONDED_RELEASE', cost_layer_id: l, qty_scaled4: '4000000', delta_value_agorot: '400000' });
    expect(Number(st[0].payload.transferred_value_agorot)).toBe(4_000_000);
    // per unit after release: (4,000,000 + 400,000) / 400 = 110.00 vs 100.00 before
    expect((4_000_000 + Number(st[0].delta_value_agorot)) / 400 - 10_000).toBe(1_000);
    await adminTx(DB, A.f.tenantId, async (c) => {
      const d = (await c.query(`SELECT status, import_vat_je_id FROM ledger.customs_declarations WHERE id = $1`, [d1])).rows[0];
      expect(d.status).toBe('POSTED');
      const vatNet = await jeNet(DB, A, d.import_vat_je_id);
      expect(vatNet).toEqual({ [A.acc.vatImport]: 792_000, [A.acc.brokerAp]: -792_000 });   // no duty in the VAT JE
      expect(Number(await scalar(c, `SELECT count(*) FROM ledger.import_case_cost_lines WHERE customs_declaration_id = $1`, [d1]))).toBe(0);
      const open = (await c.query(`SELECT qty::bigint AS q, val::bigint AS v FROM ledger._r4b_layer_open($1,$2)`, [A.f.tenantId, l])).rows[0];
      expect(open).toEqual({ q: '6000000', v: '6000000' });
    });
    // [0092] the stock really moved: BONDED_RELEASE_OUT of the named layer + BONDED_RELEASE_IN child carrying the duty
    expect(await poolState(DB, A, I.a, 'BONDED')).toEqual({ qty: 6_000_000, value: 6_000_000 });
    expect(await poolState(DB, A, I.a, 'NON_BONDED')).toEqual({ qty: 4_000_000, value: 4_400_000 });
    const mv = await adminTx(DB, A.f.tenantId, async (c) => (await c.query(
      `SELECT o.movement_kind AS ok, o.qty_delta_scaled4::bigint AS oq, o.total_cost_agorot::bigint AS ov, i.movement_kind AS ik,
              i.total_cost_agorot::bigint AS iv, k.parent_outbound_movement_id = o.id AS linked, k.import_case_id = $2 AS in_case
         FROM ledger.bonded_warehouse_release_lines bl
         JOIN ledger.inventory_movements o ON o.id = bl.out_movement_id
         JOIN ledger.inventory_movements i ON i.id = bl.in_movement_id
         JOIN ledger.inventory_cost_layers k ON k.source_movement_id = i.id
        WHERE bl.bonded_release_id = $1`, [r1, cs])).rows);
    expect(mv).toEqual([{ ok: 'BONDED_RELEASE_OUT', oq: '-4000000', ov: '-4000000', ik: 'BONDED_RELEASE_IN', iv: '4400000', linked: true, in_case: true }]);
    // the same duty cannot be capitalised again through a cost line
    await expectPgError(mkCostLine(DB, A, { caseId: cs, amount: 400_000, category: 'CUSTOMS_DUTY', stage: 'ACTUAL_INVOICED', declId: d1,
      method: 'BY_TARIFF_DUTY' }), { code: '23514', msg: /IMPORT_COST_DUTY_CAPITALIZED_BY_RELEASE/ });
    // a released release is frozen
    await expectPgError(asTier2(DB, A, (c) => c.query(`UPDATE ledger.bonded_warehouse_releases SET duty_paid_agorot = 1 WHERE id = $1`, [r1])),
      { code: '42501', msg: /IMPORT_RELEASE_IMMUTABLE/ });
    await expectPgError(asTier2(DB, A, (c) => c.query(`UPDATE ledger.bonded_warehouse_releases SET status = 'RELEASED' WHERE id = $1`, [r1])),
      { code: '42501', msg: /IMPORT_RELEASE_IMMUTABLE/ });

    // 700 more units: only 600 are still bonded
    const r2 = await mkRelease({ units: 700, duty: 0 });
    await exBond(r2, { units: 700, duty: 0 });
    await expectPgError(release(r2), { code: '23514', msg: /IMPORT_RELEASE_QTY_EXCEEDS_LAYER/ });
    // header duty must match the ex-bond declaration
    const r3 = await mkRelease({ units: 100, duty: 100_000 });
    await exBond(r3, { units: 100, duty: 90_000 });
    await expectPgError(release(r3), { code: '23514', msg: /IMPORT_RELEASE_DECL_MISMATCH/ });
  });
});
