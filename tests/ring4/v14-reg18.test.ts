// Ring 4 v1.4 — REG-18 quality: incoming QC, FEFO, recall drill / live freeze < 10 s with an unbypassable RECALL_HOLD,
// token-gated closure, cosmetics fail-closed (spec §5.2 #5, torture test §5.3 #49). 100% synthetic data.
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  disablePack,
  dropTestDatabase,
  enablePack,
  expectPgError,
  issueApprovalToken,
  Ring4TenantFixture,
  t3,
  withGuard,
  withR3,
  withRole,
} from './db-harness.js';
import { doc as packADoc, PackAFixture, seedPackA } from './pack-a-harness.js';

const TEST_DB = 'il_erp_ring4_v14_reg18_test';
let A: PackAFixture;
let B: PackAFixture;
const item = {} as Record<'qc' | 'soap' | 'kit' | 'vkit' | 'cream' | 'ckit', string>;
let wh: string;   // W1, the default warehouse: QC, recall and cosmetics stock
let whF: string;  // W2: the FEFO lots (kept apart so the virtual kit's FEFO pick in W1 is the recalled lot only)
let lotB: string;

async function admin<T>(fn: (c: Client) => Promise<T>, tenantId?: string): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    if (tenantId) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    await c.end();
  }
}
const one = async <T = any>(sql: string, params: unknown[] = [], tenantId = A.tenantId) =>
  admin(async (c) => (await c.query(sql, params)).rows[0] as T, tenantId);
const rows = async <T = any>(sql: string, params: unknown[] = [], tenantId = A.tenantId) =>
  admin(async (c) => (await c.query(sql, params)).rows as T[], tenantId);
const guard = async <T = any>(sql: string, params: unknown[], f: Ring4TenantFixture = A) =>
  (await withGuard(TEST_DB, f.tenantId, (c) => c.query(sql, params))).rows as T[];
const rpc = <T = unknown>(sql: string, params: unknown[], f: Ring4TenantFixture = A, key?: string) =>
  t3(TEST_DB, f, async (c) => (await c.query<{ r: T }>(sql, params)).rows[0]!.r, key);

const lot = async (itemId: string, lotNo: string, o: Record<string, unknown> = {}, f: Ring4TenantFixture = A) => {
  const row: Record<string, unknown> = { tenant_id: f.tenantId, item_id: itemId, lot_no: lotNo, ...o };
  const cols = Object.keys(row);
  return (await guard<{ id: string }>(`INSERT INTO ledger.inventory_lots (${cols.join(',')}) VALUES (${cols.map((_, i) => `$${i + 1}`).join(',')}) RETURNING id`,
    Object.values(row), f))[0]!.id;
};
const lotStatus = async (id: string) => (await one<{ qc_status: string }>(`SELECT qc_status FROM ledger.inventory_lots WHERE id = $1`, [id])).qc_status;
/** Stock arrives through a real Pack A 800 receipt (movement, layer and balance written by the posting); first line returned. */
const receive = async (lines: [string, number, string | null][], whId = wh) => {
  const r = await packADoc(TEST_DB, A, { type: '800', date: '2026-03-10',
    lines: lines.map(([itemId, qty, lotId]) => ({ item: itemId, qty, price: 10, lot: lotId, wh: whId })) });
  return { doc: r.docId, line: r.lineIds[0]! };
};
const qc = (doc: { doc: string; line: string }, lotId: string, decision: 'PASS' | 'FAIL' | 'HOLD') => guard(
  `INSERT INTO ledger.incoming_qc_inspections (tenant_id, grn_document_id, grn_document_line_id, lot_id, inspector_user_id, decision, coa_verified)
   VALUES ($1,$2,$3,$4,$5,$6,true) RETURNING id`, [A.tenantId, doc.doc, doc.line, lotId, A.u3Id, decision]);

/** Finalized Pack A document (drafted as U1, finalize_document); returns the document id and its first line id. */
async function doc(type: '210' | '305' | '500' | '600' | '830', party: { customerId?: string; supplierId?: string },
                   lines: [string, number, (string | null)?][], o: { wh?: string; toWh?: string } = {}): Promise<{ doc: string; line: string }> {
  const r = await packADoc(TEST_DB, A, { type, date: '2026-03-10', customer: party.customerId ?? null, supplier: party.supplierId ?? null,
    lines: lines.map(([itemId, qty, lotId]) => ({ item: itemId, qty, price: type === '830' ? 0 : 10, lot: lotId ?? null, wh: o.wh ?? null,
      toWh: o.toWh ?? null })) });
  return { doc: r.docId, line: r.lineIds[0]! };
}
/** Tier-2 session that first sets the (former) internal release flags — they must not open anything. */
const tier2Spoof = (sql: string, params: unknown[]) => withR3(TEST_DB, 'il_erp_tier2_draft', A.tenantId, A.keys.u2, async (c) => {
  await c.query(`SELECT set_config('ledger.r4r_recall_close', $1, true), set_config('ledger.r4r_qc_pass', $2, true)`, [A.tenantId, String(params[0])]);
  return c.query(sql, params);
});
const qcRpc = (line: string, lotId: string, decision: string) =>
  rpc<string>(`SELECT ledger.r4_record_incoming_qc($1,$2,$3,$4,true,'בדיקה סינתטית') AS r`, [A.tenantId, line, lotId, decision]);
const fefo = (itemId: string, qty: number, asOf = '2026-06-01', whId = whF) => t3(TEST_DB, A, async (c) =>
  (await c.query<{ lot_no: string; allocated_qty_scaled4: string }>(
    `SELECT lot_no, allocated_qty_scaled4 FROM ledger.allocate_fefo_lots($1,$2,$3,$4,$5)`, [A.tenantId, itemId, whId, qty * 10_000, asOf])).rows
    .map((r) => [r.lot_no, Number(r.allocated_qty_scaled4) / 10_000]));
const drill = (lotIds: string[], mode: string, actor = A.ownerId, f: Ring4TenantFixture = A) =>
  rpc<any>(`SELECT ledger.execute_recall_drill($1,$2::uuid[],$3,'בדיקת ריקול סינתטית',$4) AS r`, [f.tenantId, lotIds, mode, actor], f);
const closeRecall = (eventId: string, tokenId: string) => rpc<any>(`SELECT ledger.close_recall_event($1,$2,$3) AS r`, [A.tenantId, eventId, tokenId]);
/** CLOSE_RECALL_EVENT token approved by U3 (minted in U3's own bound session) — U1 then consumes it. */
/** Runs the disable-pack hook alone (as the guard) and returns its refusal text, or 'OK'. */
const disableProbe = () => withGuard(TEST_DB, A.tenantId, (c) => c.query(`SELECT ledger.r4_before_disable_pack($1,'PACK_INVENTORY_COMMERCE')`, [A.tenantId]))
  .then(() => 'OK', (e: Error) => e.message);
const closeToken = (eventId: string, approver: 'u3' | 'u1' = 'u3', action = 'CLOSE_RECALL_EVENT') => t3(TEST_DB, A,
  (c) => issueApprovalToken(c, A.tenantId, action, approver === 'u3' ? A.u3Id : A.ownerId, eventId), approver === 'u3' ? A.keys.u3 : A.keys.u1);

let grnR: { doc: string; line: string };
const lots = {} as Record<'R' | 'K', string>;
let liveId: string;
let nearRecallNo: string;   // the FEFO test's live recall: still open when the main recall closes
let dryId: string;

beforeAll(async () => {
  await createFreshTestDatabase(TEST_DB);
  A = await seedPackA(TEST_DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'איכות סינתטית בע"מ' });
  B = await seedPackA(TEST_DB, { environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'איכות סנדבוקס בע"מ' });
  wh = A.pa.wh.main;
  whF = A.pa.wh.second;
  await admin(async (c) => {
    for (const [k, kind, qcReq, lots] of [['qc', 'STOCK', true, true], ['soap', 'STOCK', false, true], ['kit', 'PRE_ASSEMBLED_KIT', false, true],
                                          ['vkit', 'VIRTUAL_KIT', false, false], ['cream', 'STOCK', false, false], ['ckit', 'VIRTUAL_KIT', false, false]] as const)
      item[k] = (await c.query<{ id: string }>(
        `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, requires_incoming_qc, track_lots) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
        [A.tenantId, `SYN-QA-${k.toUpperCase()}`, `מוצר סינתטי ${k}`, kind, qcReq, lots])).rows[0]!.id;
    // virtual kits: vkit = 1 soap, ckit = 1 cream (their component exits are Pack A KIT_COMPONENT_OUT movements)
    await c.query(`INSERT INTO ledger.item_components (tenant_id, parent_item_id, component_item_id, parent_qty_scaled4, component_qty_scaled4,
         component_rounding_mode, is_info_only, effective_from, sort_order)
       VALUES ($1,$2,$3,10000,10000,'EXACT_SCALED4',false,'2026-01-01',1), ($1,$4,$5,10000,10000,'EXACT_SCALED4',false,'2026-01-01',1)`,
      [A.tenantId, item.vkit, item.soap, item.ckit, item.cream]);
    await c.query(`INSERT INTO ledger.customer_addresses (tenant_id, customer_id, address_kind, street, house_no, city, country_code, is_default)
       VALUES ($1,$2,'SHIPPING','רחוב הבדיקה','7','עיר סינתטית','IL',true)`, [A.tenantId, A.customers.b2b1]);
  }, A.tenantId);
  await receive([[item.cream, 20, null]]);
  const itemB = await admin(async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind) VALUES ($1,'SYN-QA-B','מוצר B','STOCK') RETURNING id`, [B.tenantId])).rows[0]!.id,
  B.tenantId);
  lotB = await lot(itemB, 'B-LOT-1', {}, B);
}, 180_000);

afterAll(async () => {
  await dropTestDatabase(TEST_DB);
});

describe('Ring 4 v1.4 — REG-18 quality and recall (#49)', () => {
  it('#49 incoming QC: a QC-required lot enters QUARANTINE whatever is asked; only a PASS on a 600 line releases it; FAIL rejects', async () => {
    const q1 = await lot(item.qc, 'QC-1', { qc_status: 'RELEASED', expiry_date: '2027-01-01' });
    const q2 = await lot(item.qc, 'QC-2');
    const q3 = await lot(item.qc, 'QC-3');
    expect([await lotStatus(q1), await lotStatus(q2), await lotStatus(q3)]).toEqual(['QUARANTINE', 'QUARANTINE', 'QUARANTINE']);
    await expectPgError(guard(`UPDATE ledger.inventory_lots SET qc_status = 'RELEASED' WHERE id = $1`, [q1]),
      { code: '42501', msg: /QC_PASS_REQUIRED: lot QC-1 of a QC-required item is released only by an incoming_qc_inspections PASS/ });
    // the receipt lands in the QUARANTINE lot; it cannot ship until a PASS
    const grn = await doc('600', { supplierId: A.suppliers.local1 }, [[item.qc, 30, q1]]);
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.qc, 1, q1]]), { code: '23514', msg: /LOT_NOT_RELEASED: lot QC-1 is QUARANTINE/ });
    const opening = await receive([[item.cream, 1, null]]);   // an 800 line is not a goods receipt
    await expectPgError(qc(opening, q1, 'PASS'), { code: '23514', msg: /QC_GRN_INVALID: .* is not a 600 goods-receipt line of this tenant/ });
    await expectPgError(qc(grn, lotB, 'PASS'), { code: '23514', msg: /QC_LOT_NOT_FOUND/ });
    await qc(grn, q1, 'PASS');
    expect(await lotStatus(q1)).toBe('RELEASED');
    await expectPgError(qc(grn, q1, 'PASS'), { code: '23514', msg: /QC_LOT_NOT_IN_QUARANTINE: lot QC-1 is RELEASED; PASS applies only to QUARANTINE/ });
    await qc(grn, q2, 'FAIL');
    const holdId = await qcRpc(grn.line, q3, 'HOLD');
    expect([await lotStatus(q2), await lotStatus(q3)]).toEqual(['REJECTED', 'QUARANTINE']);
    expect(await one(`SELECT inspector_user_id, decision FROM ledger.incoming_qc_inspections WHERE id = $1`, [holdId]))
      .toEqual({ inspector_user_id: A.ownerId, decision: 'HOLD' });
    // no release path outside a PASS: REJECTED -> RELEASED by the guard, or by tier 2 with the session flags set, is refused
    await expectPgError(guard(`UPDATE ledger.inventory_lots SET qc_status = 'RELEASED' WHERE id = $1`, [q2]), { code: '42501', msg: /QC_PASS_REQUIRED: lot QC-2/ });
    await expectPgError(tier2Spoof(`UPDATE ledger.inventory_lots SET qc_status = 'RELEASED' WHERE id = $1`, [q3]), { code: '42501', msg: /QC_PASS_REQUIRED: lot QC-3/ });
    // tier 3 has no direct write on #80
    await expectPgError(t3(TEST_DB, A, (c) => c.query(`INSERT INTO ledger.incoming_qc_inspections (tenant_id, grn_document_id, grn_document_line_id, lot_id,
        inspector_user_id, decision) VALUES ($1,$2,$3,$4,$5,'PASS')`, [A.tenantId, grn.doc, grn.line, q3, A.ownerId])), { code: '42501' });
    const insp = (await guard<{ id: string }>(`SELECT id FROM ledger.incoming_qc_inspections WHERE lot_id = $1`, [q1]))[0]!.id;
    await expectPgError(guard(`UPDATE ledger.incoming_qc_inspections SET decision = 'FAIL' WHERE id = $1`, [insp]),
      { code: '42501', msg: /R4_APPEND_ONLY: incoming_qc_inspections rows are append-only \(UPDATE refused\)/ });
    await expectPgError(admin((c) => c.query(`DELETE FROM ledger.incoming_qc_inspections WHERE id = $1`, [insp])),
      { code: '42501', msg: /R4_APPEND_ONLY/ });
    // a lot never moves to another item or tenant
    await expectPgError(guard(`UPDATE ledger.inventory_lots SET item_id = $2 WHERE id = $1`, [q1, item.soap]),
      { code: '42501', msg: /R4_LOT_IDENTITY_IMMUTABLE/ });
    // the released lot now ships
    const shipped = await doc('305', { customerId: A.customers.b2b1 }, [[item.qc, 1, q1]]);
    expect(await one(`SELECT lot_id, qty_delta_scaled4::int AS q FROM ledger.inventory_movements WHERE source_document_id = $1`, [shipped.doc]))
      .toEqual({ lot_id: q1, q: -10_000 });
  });

  it('#49 FEFO: nearest expiry first; expired, unreleased and recalled lots are skipped; a shortfall is refused', async () => {
    const l = {
      far: await lot(item.soap, 'F-FAR', { expiry_date: '2026-09-30' }),
      near: await lot(item.soap, 'F-NEAR', { expiry_date: '2026-06-15' }),
      gone: await lot(item.soap, 'F-EXPIRED', { expiry_date: '2026-05-31' }),
      none: await lot(item.soap, 'F-NOEXP'),
      held: await lot(item.soap, 'F-QUAR', { expiry_date: '2026-06-02', qc_status: 'QUARANTINE' }),
    };
    const old = await lot(item.soap, 'F-OLD', { expiry_date: '2026-01-31' });
    await receive([...Object.values(l).map((id) => [item.soap, 10, id] as [string, number, string]), [item.soap, 1, old]], whF);
    // a real reservation: a 305 above the SHAAM threshold waits PENDING_SHAAM holding 4 of F-FAR
    const pend = await packADoc(TEST_DB, A, { type: '305', date: '2026-03-10', customer: A.customers.b2b1,
      lines: [{ item: item.soap, qty: 4, price: 500_000, lot: l.far, wh: whF }] });
    expect(pend.status).toBe('PENDING_SHAAM');
    expect(await fefo(item.soap, 25)).toEqual([['F-NEAR', 10], ['F-FAR', 6], ['F-NOEXP', 9]]);
    expect(await fefo(item.soap, 3)).toEqual([['F-NEAR', 3]]);
    // as of 2026-06-16 the 'near' lot is expired too
    expect(await fefo(item.soap, 12, '2026-06-16')).toEqual([['F-FAR', 6], ['F-NOEXP', 6]]);
    await expectPgError(fefo(item.soap, 27), { code: '23514', msg: /FEFO_SHORTFALL: 10000 of 270000 \(scaled4\)/ });
    await expectPgError(fefo(item.soap, 0), { code: '22023', msg: /FEFO_QTY_INVALID/ });
    // a RELEASED lot past its expiry date cannot ship (document date 2026-03-10)
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.soap, 1, old]], { wh: whF }),
      { code: '23514', msg: /LOT_EXPIRED: lot F-OLD expired on 2026-01-31, movement\/document date 2026-03-10/ });
    // spec §5.2 #5: any open #91 row removes the lot from FEFO — a dry-run drill too (it does not set RECALL_HOLD)
    await drill([l.near], 'DRILL_DRY_RUN');
    expect(await lotStatus(l.near)).toBe('RELEASED');
    // a dry run does not hold the pack switch
    expect(await disableProbe()).not.toMatch(/R4_PACK_DISABLE_OPEN_RECALL/);
    expect(await fefo(item.soap, 3)).toEqual([['F-FAR', 3]]);
    const nearLive = await drill([l.near], 'LIVE_RECALL_FREEZE');
    expect(await lotStatus(l.near)).toBe('RECALL_HOLD');
    nearRecallNo = (await one<{ recall_no: string }>(`SELECT recall_no FROM ledger.recall_events WHERE id = $1`, [nearLive.recall_event_id])).recall_no;
    // the inventory pack cannot be switched off under a live recall (0093): its guards would go with it
    await expectPgError(disablePack(TEST_DB, A, 'PACK_INVENTORY_COMMERCE'),
      { code: '23514', msg: new RegExp(`R4_PACK_DISABLE_OPEN_RECALL: live recall ${nearRecallNo} is open; close it before disabling PACK_INVENTORY_COMMERCE`) });
    expect((await one<{ n: number }>(`SELECT count(*)::int AS n FROM ledger.tenant_enabled_packs WHERE tenant_id = $1
        AND pack_code = 'PACK_INVENTORY_COMMERCE' AND disabled_at IS NULL`, [A.tenantId])).n).toBe(1);
    expect(await fefo(item.soap, 3)).toEqual([['F-FAR', 3]]);
  });

  it('#49 recall: forward through partial shipments, assembled and virtual kits, backward to the supplier; DRY_RUN freezes nothing; LIVE holds and QC cannot clear it', async () => {
    lots.R = await lot(item.soap, 'R-0001', { expiry_date: '2027-03-01' });
    lots.K = await lot(item.kit, 'K-0001');
    // 119 received - 12 into kits - 3 - 2 - 1 sold - 1 virtual-kit component = 100 left to freeze
    grnR = await doc('600', { supplierId: A.suppliers.local1 }, [[item.soap, 119, lots.R]]);
    const s1 = await doc('305', { customerId: A.customers.b2b1 }, [[item.soap, 3, lots.R]]);
    const s2 = await doc('305', { customerId: A.customers.b2b1 }, [[item.soap, 2, lots.R], [item.cream, 1]]);
    const s3 = await doc('305', { customerId: A.customers.b2c }, [[item.soap, 1, lots.R]]);
    // assembled kit: a real Pack A assembly (tier 2 drafts, U1 completes with U3's token) turns 12 of lot R into 6 kits of lot K
    const asm = await withR3(TEST_DB, 'il_erp_tier2_draft', A.tenantId, null, async (c) => {
      const id = (await c.query<{ id: string }>(`INSERT INTO ledger.warehouse_assemblies (tenant_id, assembly_no, kit_item_id, warehouse_id, assembly_date,
          planned_qty_scaled4, output_lot_id, created_by) VALUES ($1,'SYN-ASM-1',$2,$3,'2026-03-10',60000,$4,$5) RETURNING id`,
        [A.tenantId, item.kit, wh, lots.K, A.ownerId])).rows[0]!.id;
      await c.query(`INSERT INTO ledger.warehouse_assembly_lines (tenant_id, assembly_id, line_no, component_item_id, lot_id, planned_qty_scaled4)
         VALUES ($1,$2,1,$3,$4,120000)`, [A.tenantId, id, item.soap, lots.R]);
      return id;
    });
    const asmTok = await closeToken(asm, 'u3', 'COMPLETE_ASSEMBLY');
    await rpc(`SELECT ledger.complete_warehouse_assembly($1,$2,60000,$3) AS r`, [A.tenantId, asm, asmTok]);
    expect(await rows(`SELECT movement_kind, item_id, lot_id, qty_delta_scaled4::int AS q FROM ledger.inventory_movements WHERE assembly_order_id = $1
        ORDER BY movement_seq`, [asm])).toEqual([
      { movement_kind: 'ASSEMBLY_OUT_910', item_id: item.soap, lot_id: lots.R, q: -120_000 },
      { movement_kind: 'ASSEMBLY_IN_900', item_id: item.kit, lot_id: lots.K, q: 60_000 }]);
    const s4 = await doc('305', { customerId: A.customers.b2b1 }, [[item.kit, 1, lots.K]]);
    // virtual kit: the line carries no lot; Pack A's FEFO picks the component lot (R is the only soap lot in W1)
    const s5 = await doc('305', { customerId: A.customers.b2c }, [[item.vkit, 1]]);
    expect(await rows(`SELECT item_id, lot_id, qty_delta_scaled4::int AS q FROM ledger.inventory_movements WHERE source_document_id = $1
        AND movement_kind = 'KIT_COMPONENT_OUT'`, [s5.doc])).toEqual([{ item_id: item.soap, lot_id: lots.R, q: -10_000 }]);

    const dry = await drill([lots.R], 'DRILL_DRY_RUN');
    dryId = dry.recall_event_id;
    expect(dry).toMatchObject({ mode: 'DRILL_DRY_RUN', affected_lots_count: 2, affected_customers_count: 2, affected_documents_count: 5,
      frozen_qty_scaled4: 0 });
    expect(dry.execution_ms).toBeGreaterThanOrEqual(0);
    expect(dry.execution_ms).toBeLessThan(10_000);
    expect(dry.trace.lots.map((x: any) => [x.lot_no, x.depth])).toEqual([['R-0001', 0], ['K-0001', 1]]);
    expect(dry.trace.forward.map((x: any) => x.document_id).sort()).toEqual([s1.doc, s2.doc, s3.doc, s4.doc, s5.doc].sort());
    expect(dry.trace.backward).toEqual([{ kind: 'SUPPLIER_DOC_600', id: grnR.doc, supplier_id: A.suppliers.local1 }]);
    const dryLots = await rows<{ lot_id: string; shipped: string; frozen: string; st: string }>(
      `SELECT lot_id, shipped_qty_scaled4 AS shipped, frozen_qty_scaled4 AS frozen, customer_notification_status AS st FROM ledger.recall_event_lots
        WHERE recall_event_id = $1 ORDER BY shipped_qty_scaled4 DESC`, [dry.recall_event_id]);
    // R: 3 + 2 + 1 + 1 (virtual kit component) = 7 shipped; K: 1
    expect(dryLots.map((x) => [x.lot_id, Number(x.shipped), Number(x.frozen), x.st])).toEqual([
      [lots.R, 70_000, 1_000_000, 'PENDING'], [lots.K, 10_000, 50_000, 'PENDING']]);
    // one notification per shipment; with no address on the document the customer's SHIPPING address is used (b2c has none)
    const addr = (await one<{ id: string }>(`SELECT id FROM ledger.customer_addresses WHERE customer_id = $1`, [A.customers.b2b1])).id;
    const nrows = await rows<{ customer_id: string; shipping_address_id: string | null; n: string }>(`SELECT customer_id, shipping_address_id, count(*) AS n
        FROM ledger.recall_notifications WHERE recall_event_id = $1 GROUP BY 1, 2 ORDER BY 3 DESC`, [dry.recall_event_id]);
    expect(nrows).toEqual([{ customer_id: A.customers.b2b1, shipping_address_id: addr, n: '3' }, { customer_id: A.customers.b2c, shipping_address_id: null, n: '2' }]);
    // a drill holds nothing in RECALL_HOLD, but its open #91 rows already block the lot (spec SQL has no mode filter)
    expect([await lotStatus(lots.R), await lotStatus(lots.K)]).toEqual(['RELEASED', 'RELEASED']);
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.soap, 1, lots.R]]),
      { code: '23514', msg: /RECALL_LOT_BLOCKED: lot R-0001 is held by an open recall \(RELEASED\)/ });

    // hostile inputs
    await expectPgError(drill([lots.R, lots.R], 'DRILL_DRY_RUN'), { code: '23514', msg: /RECALL_DUPLICATE_LOT/ });
    await expectPgError(drill([lots.R, lotB], 'DRILL_DRY_RUN'), { code: '23514', msg: new RegExp(`RECALL_LOT_NOT_FOUND: lot ${lotB}`) });
    await expectPgError(drill([], 'DRILL_DRY_RUN'), { code: '23514', msg: /RECALL_LOTS_REQUIRED/ });
    await expectPgError(drill([lots.R], 'PANIC'), { code: '22023', msg: /RECALL_MODE_INVALID/ });
    await expectPgError(drill([lots.R], 'LIVE_RECALL_FREEZE', A.u3Id), { code: '42501', msg: /RECALL_ACTOR_MISMATCH/ });

    const live = await drill([lots.R], 'LIVE_RECALL_FREEZE');
    liveId = live.recall_event_id;
    expect(live).toMatchObject({ affected_lots_count: 2, affected_customers_count: 2, affected_documents_count: 5, frozen_qty_scaled4: 1_050_000 });
    expect(live.execution_ms).toBeLessThan(10_000);
    expect([await lotStatus(lots.R), await lotStatus(lots.K)]).toEqual(['RECALL_HOLD', 'RECALL_HOLD']);
    // two live recalls open now: the pack switch stays refused
    await expectPgError(disablePack(TEST_DB, A, 'PACK_INVENTORY_COMMERCE'), { code: '23514', msg: /R4_PACK_DISABLE_OPEN_RECALL: live recall \S+ is open/ });

    // RECALL_HOLD is unbypassable: QC PASS, a direct status write, a sale and an outbound movement all refuse
    await expectPgError(qc(grnR, lots.R, 'PASS'), { code: '42501', msg: /RECALL_HOLD_CANNOT_BE_CLEARED_BY_QC: lot R-0001 is RECALL_HOLD/ });
    await expectPgError(guard(`UPDATE ledger.inventory_lots SET qc_status = 'RELEASED' WHERE id = $1`, [lots.K]),
      { code: '42501', msg: /RECALL_HOLD_CANNOT_BE_CLEARED_BY_QC: lot K-0001 is on RECALL_HOLD/ });
    await expectPgError(admin((c) => c.query(`UPDATE ledger.inventory_lots SET qc_status = 'QUARANTINE' WHERE id = $1`, [lots.R])),
      { code: '42501', msg: /RECALL_HOLD_CANNOT_BE_CLEARED_BY_QC/ });
    await expectPgError(tier2Spoof(`UPDATE ledger.inventory_lots SET qc_status = 'QUARANTINE' WHERE id = $1`, [lots.R]),
      { code: '42501', msg: /RECALL_HOLD_CANNOT_BE_CLEARED_BY_QC: lot R-0001 is on RECALL_HOLD/ });
    await expectPgError(qcRpc(grnR.line, lots.R, 'PASS'), { code: '42501', msg: /RECALL_HOLD_CANNOT_BE_CLEARED_BY_QC/ });
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.soap, 1, lots.R]]),
      { code: '23514', msg: /RECALL_LOT_BLOCKED: lot R-0001 is held by an open recall \(RECALL_HOLD\)/ });
    // Pack A's own FEFO skips the recalled lot (0093): in W1 it allocates nothing from R-0001 and falls back to another released
    // lot with no stock there, so the virtual kit's component exit is refused as a shortfall
    const pick = await guard<{ lot_id: string; qty: string }>(`SELECT lot_id, qty::text FROM ledger._r4a_fefo($1,$2,$3,10000,'2026-03-10',NULL)`,
      [A.tenantId, item.soap, wh]);
    expect(pick).toHaveLength(1);
    expect(pick[0]!.lot_id).not.toBe(lots.R);
    expect(await lotStatus(pick[0]!.lot_id)).toBe('RELEASED');
    await expectPgError(doc('305', { customerId: A.customers.b2c }, [[item.vkit, 1]]),
      { code: '23514', msg: /INV_NEGATIVE_STOCK: item .* needs 10000, available 0/ });
    // an explicit exit of the held lot that is not a sale (a warehouse transfer) is refused too
    await expectPgError(doc('830', {}, [[item.soap, 1, lots.R]], { wh, toWh: whF }), { code: '23514', msg: /RECALL_LOT_BLOCKED/ });
    // as of 2027-01-01 only R-0001 (held) and F-NOEXP are unexpired: FEFO takes F-NOEXP alone and never R-0001
    expect(await fefo(item.soap, 10, '2027-01-01')).toEqual([['F-NOEXP', 10]]);
    await expectPgError(fefo(item.soap, 11, '2027-01-01'), { code: '23514', msg: /FEFO_SHORTFALL: 10000 of 110000/ });
    // in W1 the held R-0001 is the only soap lot: nothing is allocatable
    await expectPgError(fefo(item.soap, 1, '2026-06-01', wh), { code: '23514', msg: /FEFO_SHORTFALL: 10000 of 10000/ });

    // the event itself: closed only by the RPC, counts never negative, no deletes, tier 3 cannot write it
    await expectPgError(guard(`UPDATE ledger.recall_events SET status = 'RECONCILED_CLOSED', closure_approval_token_id = $2, closed_by = $3, closed_at = now()
        WHERE id = $1`, [liveId, randomUUID(), A.ownerId]), { code: '42501', msg: /RECALL_CLOSE_VIA_RPC/ });
    for (const col of ['affected_lots_count', 'affected_customers_count', 'affected_documents_count', 'frozen_qty_scaled4'])
      await expectPgError(guard(`UPDATE ledger.recall_events SET ${col} = -1 WHERE id = $1`, [liveId]), { code: '23514', msg: /recall_events_check/ });
    await expectPgError(guard(`UPDATE ledger.recall_events SET mode = 'DRILL_DRY_RUN' WHERE id = $1`, [liveId]),
      { code: '42501', msg: /RECALL_EVENT_IMMUTABLE/ });
    await expectPgError(admin((c) => c.query(`DELETE FROM ledger.recall_events WHERE id = $1`, [liveId])), { code: '42501', msg: /R4_APPEND_ONLY/ });
    await expectPgError(guard(`UPDATE ledger.recall_event_lots SET shipped_qty_scaled4 = 0 WHERE recall_event_id = $1`, [liveId]),
      { code: '42501', msg: /RECALL_EVENT_LOT_IMMUTABLE/ });
    await expectPgError(t3(TEST_DB, A, (c) => c.query(`UPDATE ledger.recall_events SET reason = 'x' WHERE id = $1`, [liveId])), { code: '42501' });
    // tenant B cannot see A's event
    expect((await t3(TEST_DB, B, (c) => c.query(`SELECT id FROM ledger.recall_events WHERE id = $1`, [liveId]))).rows).toEqual([]);
    expect((await t3(TEST_DB, A, (c) => c.query(`SELECT id FROM ledger.recall_events WHERE id = $1`, [liveId]))).rows).toEqual([{ id: liveId }]);
  });

  it('#49 closure: every customer notified, returns ≤ shipped backed by a finalized 210, then a CLOSE_RECALL_EVENT token from another user', async () => {
    // the drill closes with a token and no notification work; RECALL_HOLD stays while the live recall is open
    expect(await closeRecall(dryId, await closeToken(dryId))).toEqual({ recall_event_id: dryId, status: 'RECONCILED_CLOSED', lots_to_quarantine: 0 });
    expect(await lotStatus(lots.R)).toBe('RECALL_HOLD');
    await expectPgError(closeRecall(liveId, await closeToken(liveId)), { code: '23514', msg: /RECALL_NOT_ALL_NOTIFIED: lot (R|K)-0001/ });
    await expectPgError(guard(`UPDATE ledger.recall_event_lots SET customer_notification_status = 'ALL_NOTIFIED', notified_at = now()
        WHERE recall_event_id = $1 AND lot_id = $2`, [liveId, lots.R]), { code: '23514', msg: /RECALL_NOTIFICATIONS_PENDING: 4 of 4/ });

    const notes = await rows<{ id: string; lot_id: string }>(`SELECT id, lot_id FROM ledger.recall_notifications WHERE recall_event_id = $1 ORDER BY id`, [liveId]);
    const notify = (id: string, st: string) => rpc(`SELECT ledger.r4_update_recall_notification($1,$2,$3) AS r`, [A.tenantId, id, st]);
    const kNote = notes.find((n) => n.lot_id === lots.K)!;
    await notify(kNote.id, 'NOTIFIED');
    await expectPgError(notify(kNote.id, 'PENDING'), { code: '23514', msg: /RECALL_NOTIFICATION_STATUS_BACKWARDS: NOTIFIED -> PENDING/ });
    const rNotes = notes.filter((n) => n.lot_id === lots.R);
    await notify(rNotes[0]!.id, 'NOTIFIED');
    const rollup = async () => (await rows<{ lot_id: string; st: string }>(`SELECT lot_id, customer_notification_status AS st FROM ledger.recall_event_lots
        WHERE recall_event_id = $1`, [liveId])).reduce((m, r) => ({ ...m, [r.lot_id]: r.st }), {} as Record<string, string>);
    expect(await rollup()).toEqual({ [lots.K]: 'ALL_NOTIFIED', [lots.R]: 'PARTIALLY_NOTIFIED' });
    await expectPgError(closeRecall(liveId, await closeToken(liveId)), { code: '23514', msg: /RECALL_NOT_ALL_NOTIFIED: lot R-0001/ });
    for (const n of rNotes.slice(1)) await notify(n.id, 'NOTIFIED');
    expect(await rollup()).toEqual({ [lots.K]: 'ALL_NOTIFIED', [lots.R]: 'ALL_NOTIFIED' });

    // returns: a finalized 210 backs them, never more than shipped; a partial return (consumed stock) does not block closure
    const recordReturn = (lotId: string, qty: number, credit: string | null) =>
      rpc(`SELECT ledger.r4_record_recall_return($1,$2,$3,$4,$5) AS r`, [A.tenantId, liveId, lotId, qty * 10_000, credit]);
    await expectPgError(recordReturn(lots.R, 5, null), { code: '23514', msg: /RECALL_CREDIT_DOC_INVALID/ });
    await expectPgError(recordReturn(lots.R, 5, grnR.doc), { code: '23514', msg: /RECALL_CREDIT_DOC_INVALID/ });
    const ret = await doc('210', { customerId: A.customers.b2b1 }, [[item.soap, 5, lots.R], [item.kit, 1, lots.K]]);
    await expectPgError(recordReturn(lots.R, 8, ret.doc), { code: '23514' });
    await expectPgError(recordReturn(lotB, 1, ret.doc), { code: '23514', msg: /RECALL_EVENT_LOT_NOT_FOUND/ });
    await recordReturn(lots.R, 5, ret.doc);
    await recordReturn(lots.K, 1, ret.doc);

    // tokens: self-approved, wrong action, wrong target — all refused; nothing changes
    await expectPgError(closeRecall(liveId, await closeToken(liveId, 'u1')), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    await expectPgError(closeRecall(liveId, await closeToken(liveId, 'u3', 'ENABLE_PACK')), { msg: /R3_TOKEN_/ });
    await expectPgError(closeRecall(liveId, await closeToken(randomUUID())), { msg: /R3_TOKEN_/ });
    expect(await lotStatus(lots.R)).toBe('RECALL_HOLD');

    const tok = await closeToken(liveId);
    expect(await closeRecall(liveId, tok)).toEqual({ recall_event_id: liveId, status: 'RECONCILED_CLOSED', lots_to_quarantine: 2 });
    expect(await one(`SELECT status, closed_by, closure_approval_token_id FROM ledger.recall_events WHERE id = $1`, [liveId]))
      .toEqual({ status: 'RECONCILED_CLOSED', closed_by: A.ownerId, closure_approval_token_id: tok });
    expect([await lotStatus(lots.R), await lotStatus(lots.K)]).toEqual(['QUARANTINE', 'QUARANTINE']);
    // the closed recall no longer holds the pack switch; the FEFO test's live recall (still open) does
    const liveNo = (await one<{ recall_no: string }>(`SELECT recall_no FROM ledger.recall_events WHERE id = $1`, [liveId])).recall_no;
    const probe = await disableProbe();
    expect(probe).toMatch(new RegExp(`R4_PACK_DISABLE_OPEN_RECALL: live recall ${nearRecallNo} is open`));
    expect(probe).not.toContain(liveNo);
    expect((await rows<{ event_type: string }>(`SELECT event_type FROM ledger.audit_events WHERE entity_id = $1 ORDER BY event_seq`, [liveId]))
      .map((e) => e.event_type)).toEqual(['RECALL_LIVE_RECALL_FREEZE', 'RECALL_RETURN_RECORDED', 'RECALL_RETURN_RECORDED', 'RECALL_RECONCILED_CLOSED']);
    // replay and post-closure edits refused
    await expectPgError(closeRecall(liveId, tok), { code: '42501', msg: /RECALL_EVENT_CLOSED/ });
    await expectPgError(guard(`UPDATE ledger.recall_events SET reason = 'x' WHERE id = $1`, [liveId]), { code: '42501', msg: /RECALL_EVENT_CLOSED/ });
    await expectPgError(notify(rNotes[0]!.id, 'CLOSED'), { code: '42501', msg: /RECALL_EVENT_CLOSED/ });
    await expectPgError(recordReturn(lots.R, 6, ret.doc), { code: '42501', msg: /RECALL_EVENT_CLOSED/ });
    // after closure a fresh QC PASS (tier-3 RPC) releases the lot
    await qcRpc(grnR.line, lots.R, 'PASS');
    expect(await lotStatus(lots.R)).toBe('RELEASED');
  });

  it('#49 cosmetics fail-closed: route fields, expiry (incl. the administrative extension) and the responsible person gate sale, import and stock moves', async () => {
    const rp = (await guard<{ id: string }>(`INSERT INTO ledger.cosmetic_responsible_persons (tenant_id, full_name, il_id_or_vat, address_he, email, phone, status)
       VALUES ($1,'אחראי סינתטי','123456782','רחוב הבדיקה 1, עיר סינתטית','rp@synthetic.invalid','000-0000000','ACTIVE') RETURNING id`, [A.tenantId]))[0]!.id;
    const ins = (o: Record<string, unknown>) => guard(`INSERT INTO ledger.item_cosmetic_compliance (tenant_id, item_id, cosmetic_route, moh_license_no,
        moh_license_valid_until, admin_extension_until, portal_notification_no, notification_valid_until, responsible_person_id, pif_file_attachment_id)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, [A.tenantId, item.cream, o.route, o.lic ?? null, o.licUntil ?? null, o.ext ?? null, o.notif ?? null,
      o.notifUntil ?? null, rp, randomUUID()]);
    await expectPgError(ins({ route: 'LEGACY_LICENSE', licUntil: '2026-12-31' }), { code: '23514', msg: /COSMETIC_ROUTE_FIELDS_REQUIRED: LEGACY_LICENSE/ });
    await expectPgError(ins({ route: 'LEGACY_LICENSE', lic: ' ', licUntil: '2026-12-31' }), { code: '23514', msg: /COSMETIC_ROUTE_FIELDS_REQUIRED/ });
    await expectPgError(ins({ route: 'EU_NOTIFICATION', notif: 'SYN-CPNP-1' }), { code: '23514', msg: /COSMETIC_ROUTE_FIELDS_REQUIRED: EU_NOTIFICATION/ });
    await ins({ route: 'LEGACY_LICENSE', lic: 'SYN-MOH-1', licUntil: '2026-03-01', ext: '2026-04-01' });
    const check = (d: string) => rpc(`SELECT ledger.r4_check_cosmetic_compliance($1,$2,$3) AS r`, [A.tenantId, item.cream, d]);
    // licence expired 2026-03-01, the administrative extension carries it to 2026-04-01
    await check('2026-03-10');
    const okSale = await doc('305', { customerId: A.customers.b2b1 }, [[item.cream, 1]]);
    await expectPgError(check('2026-04-02'), { code: '23514', msg: /COSMETIC_COMPLIANCE_BLOCKED: SYN-QA-CREAM \(LEGACY_LICENSE\) valid until 2026-04-01/ });

    await guard(`UPDATE ledger.item_cosmetic_compliance SET admin_extension_until = NULL WHERE item_id = $1`, [item.cream]);
    const blocked = /COSMETIC_COMPLIANCE_BLOCKED: SYN-QA-CREAM \(LEGACY_LICENSE\) valid until 2026-03-01, responsible person ACTIVE, on 2026-03-10/;
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.cream, 1]]), { code: '23514', msg: blocked });
    await expectPgError(doc('500', { supplierId: A.suppliers.foreign1 }, [[item.cream, 1]]), { code: '23514', msg: blocked });
    // stock moves: a kit-component exit (the kit itself is not a cosmetic) and a goods receipt are refused
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.ckit, 1]]), { code: '23514', msg: blocked });
    await expectPgError(doc('600', { supplierId: A.suppliers.local1 }, [[item.cream, 1]]), { code: '23514', msg: blocked });
    // returns, counts and openings of a blocked cosmetic are not import/sale: they stay possible
    const back = await doc('210', { customerId: A.customers.b2b1 }, [[item.cream, 1]]);
    await receive([[item.cream, 5, null]]);
    expect(await rows(`SELECT movement_kind, qty_delta_scaled4::int AS q FROM ledger.inventory_movements WHERE source_document_id = $1`, [back.doc]))
      .toEqual([{ movement_kind: 'SALES_RETURN_210', q: 10_000 }]);
    expect(okSale.doc).toBeTruthy();

    // valid dates but the responsible person is suspended
    await guard(`UPDATE ledger.item_cosmetic_compliance SET moh_license_valid_until = '2026-12-31' WHERE item_id = $1`, [item.cream]);
    await check('2026-03-10');
    await guard(`UPDATE ledger.cosmetic_responsible_persons SET status = 'SUSPENDED' WHERE id = $1`, [rp]);
    await expectPgError(check('2026-03-10'), { code: '23514', msg: /COSMETIC_COMPLIANCE_BLOCKED: .*responsible person SUSPENDED/ });
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.cream, 1]]), { code: '23514', msg: /responsible person SUSPENDED/ });
    // tenant B cannot probe A's item
    await expectPgError(rpc(`SELECT ledger.r4_check_cosmetic_compliance($1,$2,'2026-03-10') AS r`, [A.tenantId, item.cream], B));

    // the import side (0093): a case carrying the cream cannot leave DRAFT while the responsible person is suspended
    await enablePack(TEST_DB, A, 'PACK_IMPORT_LANDED_COST');
    await guard(`UPDATE ledger.item_cosmetic_compliance SET moh_license_valid_until = '2099-12-31' WHERE item_id = $1`, [item.cream]);
    await guard(`INSERT INTO ledger.product_compliance_files (tenant_id, item_id, import_group, compliance_route, importer_declaration_kind,
       importer_declaration_attachment_id, manufacturer_name, manufacturer_address, manufacturer_contact, origin_country_code,
       hebrew_label_attachment_id, valid_from) VALUES ($1,$2,3,'TRADITIONAL_DECLARATION','2V_A',$3,'Synthetic','Addr 1','qa@synthetic.invalid','DE',$4,'2026-01-01')`,
      [A.tenantId, item.cream, randomUUID(), randomUUID()]);
    const ic = (await guard<{ id: string }>(`INSERT INTO ledger.import_cases (tenant_id, import_no, supplier_id, incoterms, origin_country_code, currency_code,
       destination_warehouse_id, created_by, transport_doc_kind, transport_doc_no, bl_awb_attachment_id)
       VALUES ($1,'SYN-IMP-CREAM',$2,'FOB','DE','ILS',$3,$4,'BL','BL-SYN-CREAM',$5) RETURNING id`,
      [A.tenantId, A.suppliers.foreign1, wh, A.ownerId, randomUUID()]))[0]!.id;
    await packADoc(TEST_DB, A, { type: '500', date: '2026-03-10', supplier: A.suppliers.foreign1, finalize: false,
      lines: [{ item: item.cream, qty: 2, price: 10, importCase: ic }] });
    const move = (status: string) => withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) =>
      c.query(`UPDATE ledger.import_cases SET status = $3 WHERE tenant_id = $1 AND id = $2`, [A.tenantId, ic, status]));
    const caseStatus = async () => (await one<{ status: string }>(`SELECT status FROM ledger.import_cases WHERE id = $1`, [ic])).status;
    await expectPgError(move('IN_TRANSIT'), { code: '23514', msg: /COSMETIC_COMPLIANCE_BLOCKED: SYN-QA-CREAM .*responsible person SUSPENDED/ });
    expect(await caseStatus()).toBe('DRAFT');
    await guard(`UPDATE ledger.cosmetic_responsible_persons SET status = 'ACTIVE' WHERE id = $1`, [rp]);
    await move('IN_TRANSIT');
    expect(await caseStatus()).toBe('IN_TRANSIT');
  });
});
