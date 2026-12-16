// Ring 4 · Pack A gap closure (0150 / 0151) — blanket orders (#61/#62), RMA (#63), serial numbers (#55),
// below-cost guard (#56). Real PostgreSQL 16, 100% synthetic data, every document through the real
// finalize_document() / record_shaam_outcome() wrappers. The spec has no numbered torture tests for these
// tables; titles carry the table number plus the cross-cutting torture number the case exercises
// (#5 PENDING_SHAAM revert, #6 linked 200<->305, #12/#44 two-session race, #39 typed token, #43 tenant isolation).
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl, createFreshTestDatabase, dropTestDatabase, directSqlDbUrl, gatewayDbUrl, issueApprovalToken, mintPackToken, t3, withR3,
} from '../ring4/db-harness.js';
import { waitUntilBlocked } from '../ring3/db-harness.js';
import {
  adminTx, bal, doc, DocSpec, draftDoc, finalize, finalizeDoc, negativeStockToken, newItem, PackAFixture, q, s4, seedPackA,
  shaamApprove, shaamRefuse,
} from '../ring4/pack-a-harness.js';

const DB = 'il_erp_r4a_gaps_test';
let A: PackAFixture; // LIVE, FIFO, PERPETUAL — SHAAM allocation applies
let B: PackAFixture; // SANDBOX, MOVING_AVERAGE — below-cost guard + isolation

type PgErr = { code?: string; message: string };
const err = async (p: Promise<unknown>): Promise<PgErr> => {
  try { await p; } catch (e) { return e as PgErr; }
  throw new Error('expected a refusal, the call succeeded');
};
const BIG = 2_000_000; // 20,000 ₪ per unit: a 305 this size waits for a SHAAM allocation in LIVE

// ---------------------------------------------------------------- helpers
let skuSeq = 0;
const serialItem = (f: PackAFixture) => adminTx(DB, f.tenantId, async (c) => {
  const sku = `SYN-SER${++skuSeq}`;
  return (await c.query<{ id: string }>(
    `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, track_serials) VALUES ($1,$2,$3,'STOCK',true) RETURNING id`,
    [f.tenantId, sku, `פריט סדרתי ${sku}`])).rows[0]!.id;
});

/** Draft (+ finalize) a document whose lines carry serial numbers, in one U1 transaction. */
const sdoc = (f: PackAFixture, o: DocSpec, serials: Array<string | null>) =>
  withR3(DB, 'il_erp_tier3_post', f.tenantId, o.key ?? f.keys.u1, async (c) => {
    const r = await draftDoc(c, f, o);
    for (const [i, s] of serials.entries()) {
      if (s !== null) await c.query(`UPDATE ledger.document_lines SET serial_number = $1 WHERE id = $2`, [s, r.lineIds[i]]);
    }
    const status = o.finalize === false ? 'DRAFT' : await finalize(c, f, r.docId, o.overrideToken ?? null);
    return { ...r, status };
  });

const receive = (f: PackAFixture, item: string, sns: string[], unit = 10_000, date = '2026-01-05') =>
  sdoc(f, { type: '800', date, lines: sns.map(() => ({ item, qty: 1, price: unit, wh: f.pa.wh.main })) }, sns);

const opening = (f: PackAFixture, item: string, qty: number, unit: number, date = '2026-01-05') =>
  doc(DB, f, { type: '800', date, lines: [{ item, qty, price: unit, wh: f.pa.wh.main }] });

interface SerialRow { status: string; warehouse_id: string; shipped_document_id: string | null; in_movement_id: string | null; out_movement_id: string | null }
const serial = async (f: PackAFixture, item: string, sn: string): Promise<SerialRow> =>
  (await q<SerialRow & Record<string, unknown>>(DB, f,
    `SELECT status, warehouse_id, shipped_document_id, in_movement_id, out_movement_id FROM ledger.inventory_serials
      WHERE tenant_id = $1 AND item_id = $2 AND serial_no = $3`, [f.tenantId, item, sn]))[0]!;

const rpc = (f: PackAFixture, sql: string, params: unknown[], key?: string) =>
  t3(DB, f, async (c) => (await c.query(sql, params)).rows, key ?? f.keys.u1);

const auditCount = async (f: PackAFixture, type: string, entity: string) =>
  Number((await q<{ n: string }>(DB, f, `SELECT count(*) n FROM ledger.audit_events WHERE tenant_id=$1 AND event_type=$2 AND entity_id=$3`,
    [f.tenantId, type, entity]))[0]!.n);

// blanket orders are drafted by tier 2 (the table grants), activated by tier 3
interface BlanketSpec { no: string; side?: 'SALES' | 'PURCHASE'; customer?: string; from?: string; to?: string; max?: number | null; lines: Array<{ item: string; qty: number; price: number }> }
const blanket = (f: PackAFixture, o: BlanketSpec) =>
  withR3(DB, 'il_erp_tier2_draft', f.tenantId, f.keys.u1, async (c) => {
    const id = (await c.query<{ id: string }>(
      `INSERT INTO ledger.blanket_orders (tenant_id, blanket_no, order_side, customer_id, supplier_id, currency_code, valid_from, valid_to,
         max_total_agorot, status, created_by)
       VALUES ($1,$2,$3,$4,$5,'ILS',$6,$7,$8,'DRAFT',$9) RETURNING id`,
      [f.tenantId, o.no, o.side ?? 'SALES', (o.side ?? 'SALES') === 'SALES' ? (o.customer ?? f.customers.b2b1) : null,
       (o.side ?? 'SALES') === 'PURCHASE' ? f.suppliers.local1 : null, o.from ?? '2026-01-01', o.to ?? '2026-12-31', o.max ?? null,
       f.ownerId])).rows[0]!.id;
    const lines: string[] = [];
    for (const [i, l] of o.lines.entries()) {
      lines.push((await c.query<{ id: string }>(
        `INSERT INTO ledger.blanket_order_lines (tenant_id, blanket_order_id, line_no, item_id, committed_qty_scaled4,
           unit_price_ex_vat_micros, fulfilled_qty_scaled4)
         VALUES ($1,$2,$3,$4,$5,$6,0) RETURNING id`, [f.tenantId, id, i + 1, l.item, s4(l.qty), l.price * 10_000])).rows[0]!.id);
    }
    return { id, lines };
  });
const activate = (f: PackAFixture, id: string) => rpc(f, `SELECT ledger.activate_blanket_order($1,$2)`, [f.tenantId, id]);
const link = (f: PackAFixture, docLine: string, blanketLine: string) =>
  rpc(f, `SELECT ledger.link_blanket_release($1,$2,$3) AS id`, [f.tenantId, docLine, blanketLine]);
const bo = async (f: PackAFixture, id: string) =>
  (await q<{ status: string; fulfilled: string }>(DB, f,
    `SELECT o.status, sum(l.fulfilled_qty_scaled4) fulfilled FROM ledger.blanket_orders o
       JOIN ledger.blanket_order_lines l ON l.tenant_id = o.tenant_id AND l.blanket_order_id = o.id
      WHERE o.tenant_id = $1 AND o.id = $2 GROUP BY o.status`, [f.tenantId, id]))[0]!;
const draft = (f: PackAFixture, o: Omit<DocSpec, 'finalize'>) => doc(DB, f, { ...o, finalize: false });

const authorize = (f: PackAFixture, a: { no: string; kind: string; customer?: string; item: string; qty?: number; wh?: string; source?: string | null; sn?: string | null }) =>
  rpc(f, `SELECT ledger.authorize_rma($1,$2,$3,$4,$5,$6,$7,$8,$9,'תקלה סינתטית') AS id`,
    [f.tenantId, a.no, a.kind, a.customer ?? f.customers.b2b1, a.item, s4(a.qty ?? 1), a.wh ?? f.pa.wh.main, a.source ?? null, a.sn ?? null])
    .then((r) => (r[0] as { id: string }).id);
const attach = (f: PackAFixture, rma: string, docId: string) =>
  rpc(f, `SELECT ledger.attach_rma_return_document($1,$2,$3)`, [f.tenantId, rma, docId]);
const advance = (f: PackAFixture, rma: string, st: string) => rpc(f, `SELECT ledger.advance_rma_status($1,$2,$3)`, [f.tenantId, rma, st]);
const rmaRow = async (f: PackAFixture, id: string) =>
  (await q<{ status: string; goods_received_at: Date | null; return_doc_id: string | null; authorized_by: string }>(DB, f,
    `SELECT status, goods_received_at, return_doc_id, authorized_by FROM ledger.rma_orders WHERE tenant_id=$1 AND id=$2`, [f.tenantId, id]))[0]!;

const setGuard = async (f: PackAFixture, mode: string, bps: number | null, tok?: string, enforceSerial = true) =>
  rpc(f, `SELECT ledger.set_inventory_guardrails($1,$2,$3,$5,'WARN',$4)`,
    [f.tenantId, mode, bps, tok ?? await mintPackToken(DB, f, 'UPDATE_PACK_SETTINGS', 'PACK_INVENTORY_COMMERCE'), enforceSerial]);
const belowCostToken = (f: PackAFixture, target: string) =>
  t3(DB, f, (c) => issueApprovalToken(c, f.tenantId, 'OVERRIDE_BELOW_COST', f.u3Id, target), f.keys.u3);

describe('Ring 4 Pack A gaps — blanket / RMA / serials / below-cost', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedPackA(DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברת פערים סינתטית א בע"מ' });
    B = await seedPackA(DB, { environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'חברת פערים סינתטית ב בע"מ' },
      { inventory_costing_method: 'MOVING_AVERAGE', inventory_gl_mode: 'PERPETUAL' });
  }, 240_000);
  afterAll(async () => { if (!process.env.PA_KEEP_DB) await dropTestDatabase(DB); });

  // ===================================================================== #55 serial numbers
  it('#55 receipt assigns serials: an 800 with three one-unit lines creates three IN_STOCK serials tied to their movements; missing, 2-unit, duplicate and re-received serials are refused', async () => {
    const it1 = await serialItem(A);
    const r = await receive(A, it1, ['SN-R1', 'SN-R2', 'SN-R3']);
    expect(r.status).toBe('FINALIZED');
    const rows = await q<{ status: string; wh: string; q: string; doc: string }>(DB, A,
      `SELECT s.status, s.warehouse_id wh, m.qty_delta_scaled4 q, m.source_document_id doc FROM ledger.inventory_serials s
         JOIN ledger.inventory_movements m ON m.tenant_id = s.tenant_id AND m.id = s.in_movement_id
        WHERE s.tenant_id=$1 AND s.item_id=$2 ORDER BY s.serial_no`, [A.tenantId, it1]);
    expect(rows).toHaveLength(3);
    expect(rows.every((x) => x.status === 'IN_STOCK' && x.wh === A.pa.wh.main && Number(x.q) === s4(1) && x.doc === r.docId)).toBe(true);

    const missing = await err(sdoc(A, { type: '800', date: '2026-01-06', lines: [{ item: it1, qty: 1, price: 1_000 }] }, [null]));
    expect(missing.message).toMatch(/^INV_SERIAL_REQUIRED/);
    const two = await err(sdoc(A, { type: '800', date: '2026-01-06', lines: [{ item: it1, qty: 2, price: 1_000 }] }, ['SN-R9']));
    expect(two.message).toMatch(/^INV_SERIAL_LINE_QTY/);
    const dup = await err(sdoc(A, { type: '800', date: '2026-01-06', lines: [{ item: it1, qty: 1, price: 1_000 }, { item: it1, qty: 1, price: 1_000 }] }, ['SN-R7', 'SN-R7']));
    expect(dup.message).toMatch(/^INV_SERIAL_DUPLICATE_IN_DOCUMENT/);
    const again = await err(receive(A, it1, ['SN-R1'], 10_000, '2026-01-06'));
    expect(again.code).toBe('23505');
    expect(again.message).toMatch(/^INV_SERIAL_ALREADY_RECEIVED/);
    expect(await bal(DB, A, it1, A.pa.wh.main)).toEqual({ onHand: s4(3), reserved: 0 });
  });

  it('#55 #6 delivery consumes a serial: a 200 ships SN-D1; a second delivery of SN-D1, an unknown serial, no serial and the wrong warehouse are refused; the 305 billing that 200 moves 0 and needs no serial', async () => {
    const it2 = await serialItem(A);
    await receive(A, it2, ['SN-D1', 'SN-D2']);
    const dn = await sdoc(A, { type: '200', date: '2026-02-01', lines: [{ item: it2, qty: 1, price: 5_000 }] }, ['SN-D1']);
    expect(dn.status).toBe('FINALIZED');
    const s = await serial(A, it2, 'SN-D1');
    expect(s.status).toBe('SHIPPED');
    expect(s.shipped_document_id).toBe(dn.docId);
    expect(s.out_movement_id).not.toBeNull();

    const twice = await err(sdoc(A, { type: '200', date: '2026-02-02', lines: [{ item: it2, qty: 1, price: 5_000 }] }, ['SN-D1']));
    expect(twice.code).toBe('23514');
    expect(twice.message).toMatch(/^INV_SERIAL_NOT_IN_STOCK/);
    expect((await err(sdoc(A, { type: '200', date: '2026-02-02', lines: [{ item: it2, qty: 1, price: 5_000 }] }, ['SN-NONE']))).message).toMatch(/^INV_SERIAL_UNKNOWN/);
    expect((await err(sdoc(A, { type: '200', date: '2026-02-02', lines: [{ item: it2, qty: 1, price: 5_000 }] }, [null]))).message).toMatch(/^INV_SERIAL_REQUIRED/);
    expect((await err(sdoc(A, { type: '200', date: '2026-02-02', lines: [{ item: it2, qty: 1, price: 5_000, wh: A.pa.wh.second }] }, ['SN-D2']))).message)
      .toMatch(/^INV_SERIAL_WRONG_WAREHOUSE/);

    const inv = await sdoc(A, { type: '305', date: '2026-02-03', lines: [{ item: it2, qty: 1, price: 5_000 }],
      links: [{ line: 0, source: dn.lineIds[0]!, kind: 'FULFILLMENT', qty: 1 }] }, [null]);
    expect(inv.status).toBe('FINALIZED');
    expect((await serial(A, it2, 'SN-D1')).shipped_document_id).toBe(dn.docId);
    expect(await bal(DB, A, it2, A.pa.wh.main)).toEqual({ onHand: s4(1), reserved: 0 });
  });

  it('#55 serial state machine holds for every writer: tier 3 cannot write serials; even il_erp_guard cannot create a SHIPPED serial, ship a RETURNED unit, rename or delete one', async () => {
    const it3 = await serialItem(A);
    await receive(A, it3, ['SN-S1']);
    const dn = await sdoc(A, { type: '200', date: '2026-02-01', lines: [{ item: it3, qty: 1, price: 5_000 }] }, ['SN-S1']);
    const direct = await err(t3(DB, A, (c) => c.query(`UPDATE ledger.inventory_serials SET status='IN_STOCK' WHERE item_id=$1`, [it3])));
    expect(direct.code).toBe('42501');
    const guard = (sql: string, p: unknown[]) => adminTx(DB, A.tenantId, async (c) => { await c.query('SET LOCAL ROLE il_erp_guard'); await c.query(sql, p); });
    expect((await err(guard(`INSERT INTO ledger.inventory_serials (tenant_id,item_id,serial_no,warehouse_id,status,shipped_document_id)
      VALUES ($1,$2,'SN-S9',$3,'SHIPPED',$4)`, [A.tenantId, it3, A.pa.wh.main, dn.docId]))).message).toMatch(/^INV_SERIAL_STATE/);
    expect((await err(adminTx(DB, A.tenantId, async (c) => {
      await c.query('SET LOCAL ROLE il_erp_guard');
      await c.query(`UPDATE ledger.inventory_serials SET status='RETURNED' WHERE tenant_id=$1 AND item_id=$2`, [A.tenantId, it3]);
      await c.query(`UPDATE ledger.inventory_serials SET status='SHIPPED' WHERE tenant_id=$1 AND item_id=$2`, [A.tenantId, it3]);
    }))).message).toMatch(/^INV_SERIAL_DOUBLE_SHIP/);
    expect((await err(guard(`UPDATE ledger.inventory_serials SET serial_no='SN-S2' WHERE tenant_id=$1 AND item_id=$2`, [A.tenantId, it3]))).message)
      .toMatch(/^INV_SERIAL_FROZEN/);
    expect((await err(guard(`DELETE FROM ledger.inventory_serials WHERE tenant_id=$1 AND item_id=$2`, [A.tenantId, it3]))).message)
      .toMatch(/^INV_SERIAL_PERMANENT/);
    expect((await serial(A, it3, 'SN-S1')).status).toBe('SHIPPED');
  });

  it('#55 #5 PENDING_SHAAM holds the serial (RESERVED); a second sale of it is refused; the SHAAM refusal releases it; a later approval ships it', async () => {
    const it4 = await serialItem(A);
    await receive(A, it4, ['SN-P1']);
    const p = await sdoc(A, { type: '305', date: '2026-06-15', lines: [{ item: it4, qty: 1, price: BIG }] }, ['SN-P1']);
    expect(p.status).toBe('PENDING_SHAAM');
    expect(await serial(A, it4, 'SN-P1')).toMatchObject({ status: 'RESERVED', shipped_document_id: p.docId });
    const other = await err(sdoc(A, { type: '200', date: '2026-06-15', lines: [{ item: it4, qty: 1, price: 5_000 }] }, ['SN-P1']));
    expect(other.message).toMatch(/^INV_SERIAL_NOT_IN_STOCK/);

    await shaamRefuse(DB, A, p.docId);
    expect(await serial(A, it4, 'SN-P1')).toMatchObject({ status: 'IN_STOCK', shipped_document_id: null });

    const p2 = await sdoc(A, { type: '305', date: '2026-06-16', lines: [{ item: it4, qty: 1, price: BIG }] }, ['SN-P1']);
    expect(p2.status).toBe('PENDING_SHAAM');
    await shaamApprove(DB, A, p2.docId);
    const s = await serial(A, it4, 'SN-P1');
    expect(s).toMatchObject({ status: 'SHIPPED', shipped_document_id: p2.docId });
    expect(s.out_movement_id).not.toBeNull();
    expect(await bal(DB, A, it4, A.pa.wh.main)).toEqual({ onHand: 0, reserved: 0 });
  });

  it('#55 #12 two READ COMMITTED sessions deliver the same serial on two documents: the second blocks, then is refused INV_SERIAL_NOT_IN_STOCK, 0 deadlocks', async () => {
    const it5 = await serialItem(A);
    await receive(A, it5, ['SN-RACE']);
    const d1 = await sdoc(A, { type: '200', date: '2026-03-01', lines: [{ item: it5, qty: 1, price: 5_000 }], finalize: false }, ['SN-RACE']);
    const d2 = await sdoc(A, { type: '200', date: '2026-03-01', lines: [{ item: it5, qty: 1, price: 5_000 }], finalize: false }, ['SN-RACE']);
    const s1 = new Client({ connectionString: directSqlDbUrl(DB) });
    const s2 = new Client({ connectionString: directSqlDbUrl(DB) });
    await s1.connect(); await s2.connect();
    const open = async (c: Client) => {
      await c.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await c.query('SET LOCAL ROLE il_erp_tier3_post');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
      await c.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [A.tenantId, A.keys.u1]);
    };
    try {
      await open(s1); await open(s2);
      await s2.query(`SET LOCAL lock_timeout = '20s'`);
      const pid2 = (await s2.query<{ pid: number }>('SELECT pg_backend_pid() pid')).rows[0]!.pid;
      await finalize(s1, A, d1.docId);
      const p2 = finalize(s2, A, d2.docId).then(() => null, (e: PgErr) => e);
      await waitUntilBlocked(DB, pid2);
      await s1.query('COMMIT');
      const e2 = await p2;
      await s2.query('ROLLBACK');
      expect(e2).not.toBeNull();
      expect(e2!.code).not.toBe('40P01');
      expect(e2!.message).toMatch(/^INV_SERIAL_NOT_IN_STOCK/);
    } finally {
      await s1.query('ROLLBACK').catch(() => {}); await s2.query('ROLLBACK').catch(() => {});
      await s1.end(); await s2.end();
    }
    expect(await serial(A, it5, 'SN-RACE')).toMatchObject({ status: 'SHIPPED', shipped_document_id: d1.docId });
    expect((await q<{ status: string }>(DB, A, `SELECT status FROM ledger.documents WHERE id=$1`, [d2.docId]))[0]!.status).toBe('DRAFT');
  });

  it('#55 a serial follows the unit through an 830 transfer, an 820 scrap and a 610 return to the supplier; a unit returned to the supplier can be received again', async () => {
    const it6 = await serialItem(A);
    await receive(A, it6, ['SN-T1', 'SN-T2', 'SN-T3']);
    const tr = await sdoc(A, { type: '830', date: '2026-02-01', lines: [{ item: it6, qty: 1, price: 0, wh: A.pa.wh.main, toWh: A.pa.wh.second }] }, ['SN-T1']);
    expect(tr.status).toBe('FINALIZED');
    expect(await serial(A, it6, 'SN-T1')).toMatchObject({ status: 'IN_STOCK', warehouse_id: A.pa.wh.second });
    expect((await err(sdoc(A, { type: '200', date: '2026-02-02', lines: [{ item: it6, qty: 1, price: 5_000 }] }, ['SN-T1']))).message)
      .toMatch(/^INV_SERIAL_WRONG_WAREHOUSE/);
    await sdoc(A, { type: '200', date: '2026-02-02', lines: [{ item: it6, qty: 1, price: 5_000, wh: A.pa.wh.second }] }, ['SN-T1']);
    expect((await serial(A, it6, 'SN-T1')).status).toBe('SHIPPED');

    const scrap = await sdoc(A, { type: '820', date: '2026-02-03', lines: [{ item: it6, qty: 1, price: 0 }] }, ['SN-T2']);
    expect(scrap.status).toBe('FINALIZED');
    expect(await serial(A, it6, 'SN-T2')).toMatchObject({ status: 'SCRAPPED', shipped_document_id: scrap.docId });

    const back = await sdoc(A, { type: '610', date: '2026-02-04', lines: [{ item: it6, qty: 1, price: 10_000 }] }, ['SN-T3']);
    expect(await serial(A, it6, 'SN-T3')).toMatchObject({ status: 'SHIPPED', shipped_document_id: back.docId });
    await receive(A, it6, ['SN-T3'], 10_000, '2026-02-05');
    expect(await serial(A, it6, 'SN-T3')).toMatchObject({ status: 'IN_STOCK', shipped_document_id: null });
    expect((await err(receive(A, it6, ['SN-T2'], 10_000, '2026-02-06'))).message).toMatch(/^INV_SERIAL_ALREADY_RECEIVED/);
  });

  it('#55 #56 enforce_serial_on_delivery = false lets a delivery leave without a serial (receipts still need one); R4A_LOCK_RETRY when another transaction holds the serial row', async () => {
    const itB = await serialItem(B);
    await receive(B, itB, ['SN-B1', 'SN-B2']);
    await setGuard(B, 'ALLOW', null, undefined, false);
    try {
      expect((await sdoc(B, { type: '305', date: '2026-02-01', lines: [{ item: itB, qty: 1, price: 50_000 }] }, [null])).status).toBe('FINALIZED');
      expect((await err(sdoc(B, { type: '800', date: '2026-02-02', lines: [{ item: itB, qty: 1, price: 1_000 }] }, [null]))).message).toMatch(/^INV_SERIAL_REQUIRED/);
    } finally {
      await setGuard(B, 'ALLOW', null);
    }
    const holder = new Client({ connectionString: adminDbUrl(DB) });
    await holder.connect();
    try {
      await holder.query('BEGIN');
      await holder.query(`SELECT 1 FROM ledger.inventory_serials WHERE tenant_id=$1 AND item_id=$2 AND serial_no='SN-B2' FOR UPDATE`, [B.tenantId, itB]);
      const e = await err(sdoc(B, { type: '305', date: '2026-02-03', lines: [{ item: itB, qty: 1, price: 50_000 }] }, ['SN-B2']));
      expect(e.code).toBe('40001');
      expect(e.message).toMatch(/^R4A_LOCK_RETRY/);
    } finally {
      await holder.query('ROLLBACK'); await holder.end();
    }
    expect((await sdoc(B, { type: '305', date: '2026-02-03', lines: [{ item: itB, qty: 1, price: 50_000 }] }, ['SN-B2'])).status).toBe('FINALIZED');
  });

  // ===================================================================== #61 / #62 blanket orders
  it('#61 blanket lifecycle: tier 2 drafts it; status and fulfilled quantity are server-only; activate_blanket_order freezes header and lines', async () => {
    const itb = await newItem(DB, A);
    const o = await blanket(A, { no: 'BL-61', lines: [{ item: itb, qty: 10, price: 5_000 }] });
    const t2 = (sql: string, p: unknown[]) => withR3(DB, 'il_erp_tier2_draft', A.tenantId, A.keys.u1, (c) => c.query(sql, p));
    expect((await err(t2(`UPDATE ledger.blanket_orders SET status='ACTIVE' WHERE id=$1`, [o.id]))).message).toMatch(/^BLANKET_STATUS_SERVER_ONLY/);
    expect((await err(t2(`INSERT INTO ledger.blanket_orders (tenant_id, blanket_no, order_side, customer_id, currency_code, valid_from, valid_to, status, created_by)
      VALUES ($1,'BL-61X','SALES',$2,'ILS','2026-01-01','2026-12-31','ACTIVE',$3)`, [A.tenantId, A.customers.b2b1, A.ownerId]))).message).toMatch(/^BLANKET_STATUS_SERVER_ONLY/);
    expect((await err(t2(`UPDATE ledger.blanket_order_lines SET fulfilled_qty_scaled4 = 10000 WHERE id=$1`, [o.lines[0]]))).message).toMatch(/^BLANKET_FULFILLED_SERVER_ONLY/);
    await t2(`UPDATE ledger.blanket_order_lines SET committed_qty_scaled4 = 120000 WHERE id=$1`, [o.lines[0]]);   // DRAFT: editable
    await activate(A, o.id);
    expect((await bo(A, o.id)).status).toBe('ACTIVE');
    expect(await auditCount(A, 'BLANKET_ORDER_ACTIVATED', o.id)).toBe(1);
    expect((await err(activate(A, o.id))).message).toMatch(/^BLANKET_STATE/);
    expect((await err(t2(`UPDATE ledger.blanket_order_lines SET unit_price_ex_vat_micros = 1 WHERE id=$1`, [o.lines[0]]))).message).toMatch(/^BLANKET_FROZEN/);
    expect((await err(t2(`UPDATE ledger.blanket_orders SET valid_to='2027-12-31' WHERE id=$1`, [o.id]))).message).toMatch(/^BLANKET_FROZEN/);
    const t2r = await err(t2(`INSERT INTO ledger.r4a_blanket_releases (tenant_id, blanket_order_id, blanket_order_line_id, document_id, document_line_id, linked_by)
      SELECT $1, $2, $3, d.id, dl.id, $4 FROM ledger.documents d JOIN ledger.document_lines dl ON dl.document_id = d.id WHERE d.tenant_id=$1 LIMIT 1`,
      [A.tenantId, o.id, o.lines[0], A.ownerId]));
    expect(t2r.code).toBe('42501');
  });

  it('#62 call-offs consume quantity and value at finalize: price locked, party / item / quantity checked, utilization view exact, full consumption -> EXHAUSTED; a value cap refuses the call-off that would cross it', async () => {
    const itc = await newItem(DB, A);
    await opening(A, itc, 100, 1_000);
    const o = await blanket(A, { no: 'BL-62', lines: [{ item: itc, qty: 10, price: 5_000 }] });
    await activate(A, o.id);
    const r1 = await draft(A, { type: '305', date: '2026-03-01', lines: [{ item: itc, qty: 4, price: 5_000 }] });
    await link(A, r1.lineIds[0]!, o.lines[0]!);
    expect((await err(link(A, r1.lineIds[0]!, o.lines[0]!))).message).toMatch(/^BLANKET_LINE_ALREADY_LINKED/);
    expect(await finalizeDoc(DB, A, r1.docId)).toBe('FINALIZED');
    const v = (await q<{ remaining: string; cq: string; cv: string; st: string }>(DB, A,
      `SELECT remaining_qty_scaled4 remaining, consumed_qty_scaled4 cq, consumed_value_minor cv, status st
         FROM ledger.v_blanket_order_utilization WHERE tenant_id=$1 AND blanket_order_id=$2`, [A.tenantId, o.id]))[0]!;
    expect({ remaining: Number(v.remaining), cq: Number(v.cq), cv: Number(v.cv), st: v.st }).toEqual({ remaining: s4(6), cq: s4(4), cv: 20_000, st: 'ACTIVE' });

    const over = await draft(A, { type: '305', date: '2026-03-02', lines: [{ item: itc, qty: 7, price: 5_000 }] });
    expect((await err(link(A, over.lineIds[0]!, o.lines[0]!))).message).toMatch(/^BLANKET_QTY_EXCEEDED/);
    const cheap = await draft(A, { type: '305', date: '2026-03-02', lines: [{ item: itc, qty: 1, price: 4_900 }] });
    expect((await err(link(A, cheap.lineIds[0]!, o.lines[0]!))).message).toMatch(/^BLANKET_PRICE_MISMATCH/);
    const otherCust = await draft(A, { type: '305', customer: A.customers.b2b2, date: '2026-03-02', lines: [{ item: itc, qty: 1, price: 5_000 }] });
    expect((await err(link(A, otherCust.lineIds[0]!, o.lines[0]!))).message).toMatch(/^BLANKET_PARTY_MISMATCH/);
    const otherItem = await draft(A, { type: '305', date: '2026-03-02', lines: [{ item: A.pa.items.b, qty: 1, price: 5_000 }] });
    expect((await err(link(A, otherItem.lineIds[0]!, o.lines[0]!))).message).toMatch(/^BLANKET_ITEM_MISMATCH/);
    // unlink a DRAFT call-off; a consumed one cannot be unlinked
    const tmp = await draft(A, { type: '305', date: '2026-03-02', lines: [{ item: itc, qty: 1, price: 5_000 }] });
    await link(A, tmp.lineIds[0]!, o.lines[0]!);
    await rpc(A, `SELECT ledger.unlink_blanket_release($1,$2)`, [A.tenantId, tmp.lineIds[0]]);
    expect((await err(rpc(A, `SELECT ledger.unlink_blanket_release($1,$2)`, [A.tenantId, r1.lineIds[0]]))).message).toMatch(/^BLANKET_DOC_NOT_DRAFT/);

    const r2 = await draft(A, { type: '305', date: '2026-03-03', lines: [{ item: itc, qty: 6, price: 5_000 }] });
    await link(A, r2.lineIds[0]!, o.lines[0]!);
    await finalizeDoc(DB, A, r2.docId);
    expect(await bo(A, o.id)).toEqual({ status: 'EXHAUSTED', fulfilled: String(s4(10)) });
    const late = await draft(A, { type: '305', date: '2026-03-04', lines: [{ item: itc, qty: 1, price: 5_000 }] });
    expect((await err(link(A, late.lineIds[0]!, o.lines[0]!))).message).toMatch(/^BLANKET_NOT_ACTIVE/);

    // value cap 30,000: 25,000 consumed; two 5,000 call-offs both link (each fits), the first finalize exhausts the cap,
    // the second is re-checked at finalize and refused
    const cap = await blanket(A, { no: 'BL-62V', max: 30_000, lines: [{ item: itc, qty: 10, price: 5_000 }] });
    await activate(A, cap.id);
    const c1 = await draft(A, { type: '305', date: '2026-03-05', lines: [{ item: itc, qty: 5, price: 5_000 }] });
    await link(A, c1.lineIds[0]!, cap.lines[0]!);
    await finalizeDoc(DB, A, c1.docId);
    const c2 = await draft(A, { type: '305', date: '2026-03-05', lines: [{ item: itc, qty: 2, price: 5_000 }] });
    expect((await err(link(A, c2.lineIds[0]!, cap.lines[0]!))).message).toMatch(/^BLANKET_VALUE_EXCEEDED/);
    const c3 = await draft(A, { type: '305', date: '2026-03-05', lines: [{ item: itc, qty: 1, price: 5_000 }] });
    const c4 = await draft(A, { type: '305', date: '2026-03-05', lines: [{ item: itc, qty: 1, price: 5_000 }] });
    await link(A, c3.lineIds[0]!, cap.lines[0]!);
    await link(A, c4.lineIds[0]!, cap.lines[0]!);
    await finalizeDoc(DB, A, c3.docId);
    expect((await bo(A, cap.id)).status).toBe('EXHAUSTED');
    expect((await err(finalizeDoc(DB, A, c4.docId))).message).toMatch(/^BLANKET_NOT_ACTIVE/);
    expect(await bo(A, cap.id)).toEqual({ status: 'EXHAUSTED', fulfilled: String(s4(6)) });
  });

  it('#62 expiry: a call-off dated after valid_to or before valid_from is refused; expire_blanket_orders() flips ACTIVE -> EXPIRED and a linked draft is refused at finalize', async () => {
    const ite = await newItem(DB, A);
    await opening(A, ite, 20, 1_000);
    const o = await blanket(A, { no: 'BL-62E', from: '2026-02-01', to: '2026-03-31', lines: [{ item: ite, qty: 10, price: 5_000 }] });
    await activate(A, o.id);
    const late = await draft(A, { type: '305', date: '2026-04-02', lines: [{ item: ite, qty: 1, price: 5_000 }] });
    expect((await err(link(A, late.lineIds[0]!, o.lines[0]!))).message).toMatch(/^BLANKET_EXPIRED/);
    const early = await draft(A, { type: '305', date: '2026-01-20', lines: [{ item: ite, qty: 1, price: 5_000 }] });
    expect((await err(link(A, early.lineIds[0]!, o.lines[0]!))).message).toMatch(/^BLANKET_NOT_YET_VALID/);
    const ok = await draft(A, { type: '305', date: '2026-03-10', lines: [{ item: ite, qty: 1, price: 5_000 }] });
    await link(A, ok.lineIds[0]!, o.lines[0]!);
    const n = await rpc(A, `SELECT ledger.expire_blanket_orders($1,'2026-04-01') n`, [A.tenantId]);
    expect(Number((n[0] as { n: number }).n)).toBeGreaterThanOrEqual(1);
    expect((await bo(A, o.id)).status).toBe('EXPIRED');
    expect((await err(finalizeDoc(DB, A, ok.docId))).message).toMatch(/^BLANKET_NOT_ACTIVE/);
    expect(await bo(A, o.id)).toEqual({ status: 'EXPIRED', fulfilled: '0' });
  });

  it('#62 #6 one call-off per delivery chain: a 200 that called off the blanket, then the 305 billing it (FULFILLMENT link), cannot call it off again', async () => {
    const itd = await newItem(DB, A);
    await opening(A, itd, 20, 1_000);
    const o = await blanket(A, { no: 'BL-62D', lines: [{ item: itd, qty: 10, price: 5_000 }] });
    await activate(A, o.id);
    const dn = await draft(A, { type: '200', date: '2026-03-01', lines: [{ item: itd, qty: 3, price: 5_000 }] });
    await link(A, dn.lineIds[0]!, o.lines[0]!);
    await finalizeDoc(DB, A, dn.docId);
    const inv = await draft(A, { type: '305', date: '2026-03-02', lines: [{ item: itd, qty: 3, price: 5_000 }],
      links: [{ line: 0, source: dn.lineIds[0]!, kind: 'FULFILLMENT', qty: 3 }] });
    expect((await err(link(A, inv.lineIds[0]!, o.lines[0]!))).message).toMatch(/^BLANKET_DOUBLE_RELEASE/);
    expect(await finalizeDoc(DB, A, inv.docId)).toBe('FINALIZED');
    expect(await bo(A, o.id)).toEqual({ status: 'ACTIVE', fulfilled: String(s4(3)) });
  });

  it('#62 #5 a PENDING_SHAAM call-off consumes the blanket; the SHAAM refusal gives the quantity back (EXHAUSTED -> ACTIVE); a later approval consumes it for good', async () => {
    const itp = await newItem(DB, A);
    await opening(A, itp, 10, 1_000);
    const o = await blanket(A, { no: 'BL-62P', lines: [{ item: itp, qty: 2, price: BIG }] });
    await activate(A, o.id);
    const p = await draft(A, { type: '305', date: '2026-06-15', lines: [{ item: itp, qty: 2, price: BIG }] });
    await link(A, p.lineIds[0]!, o.lines[0]!);
    expect(await finalizeDoc(DB, A, p.docId)).toBe('PENDING_SHAAM');
    expect(await bo(A, o.id)).toEqual({ status: 'EXHAUSTED', fulfilled: String(s4(2)) });
    await shaamRefuse(DB, A, p.docId);
    expect(await bo(A, o.id)).toEqual({ status: 'ACTIVE', fulfilled: '0' });
    expect((await q<{ status: string }>(DB, A, `SELECT status FROM ledger.r4a_blanket_releases WHERE document_id=$1`, [p.docId]))[0]!.status).toBe('CANCELLED');

    const p2 = await draft(A, { type: '305', date: '2026-06-16', lines: [{ item: itp, qty: 2, price: BIG }] });
    await link(A, p2.lineIds[0]!, o.lines[0]!);
    expect(await finalizeDoc(DB, A, p2.docId)).toBe('PENDING_SHAAM');
    await shaamApprove(DB, A, p2.docId);
    expect(await bo(A, o.id)).toEqual({ status: 'EXHAUSTED', fulfilled: String(s4(2)) });
    expect((await q<{ status: string }>(DB, A, `SELECT status FROM ledger.r4a_blanket_releases WHERE document_id=$1`, [p2.docId]))[0]!.status).toBe('CONSUMED');
  });

  it('#62 #44 two sessions finalize call-offs of 6 against a blanket of 10: the second blocks, then is refused BLANKET_QTY_EXCEEDED, 0 deadlocks', async () => {
    const itr = await newItem(DB, A);
    await opening(A, itr, 20, 1_000);
    const o = await blanket(A, { no: 'BL-62R', lines: [{ item: itr, qty: 10, price: 5_000 }] });
    await activate(A, o.id);
    const d1 = await draft(A, { type: '305', date: '2026-03-01', lines: [{ item: itr, qty: 6, price: 5_000 }] });
    const d2 = await draft(A, { type: '305', date: '2026-03-01', lines: [{ item: itr, qty: 6, price: 5_000 }] });
    await link(A, d1.lineIds[0]!, o.lines[0]!);
    await link(A, d2.lineIds[0]!, o.lines[0]!);
    const s1 = new Client({ connectionString: directSqlDbUrl(DB) });
    const s2 = new Client({ connectionString: directSqlDbUrl(DB) });
    await s1.connect(); await s2.connect();
    const open = async (c: Client) => {
      await c.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await c.query('SET LOCAL ROLE il_erp_tier3_post');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
      await c.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [A.tenantId, A.keys.u1]);
    };
    try {
      await open(s1); await open(s2);
      await s2.query(`SET LOCAL lock_timeout = '20s'`);
      const pid2 = (await s2.query<{ pid: number }>('SELECT pg_backend_pid() pid')).rows[0]!.pid;
      await finalize(s1, A, d1.docId);
      const p2 = finalize(s2, A, d2.docId).then(() => null, (e: PgErr) => e);
      await waitUntilBlocked(DB, pid2);
      await s1.query('COMMIT');
      const e2 = await p2;
      await s2.query('ROLLBACK');
      expect(e2).not.toBeNull();
      expect(e2!.code).not.toBe('40P01');
      expect(e2!.message).toMatch(/^BLANKET_QTY_EXCEEDED/);
    } finally {
      await s1.query('ROLLBACK').catch(() => {}); await s2.query('ROLLBACK').catch(() => {});
      await s1.end(); await s2.end();
    }
    expect(await bo(A, o.id)).toEqual({ status: 'ACTIVE', fulfilled: String(s4(6)) });
  });

  // ===================================================================== #63 RMA
  it('#63 RETURN_CREDIT end to end: authorize against the sold line, attach a 330, finalize -> stock back at source cost, serial RETURNED, RMA CREDITED; restock, resell, trace_serial shows the whole history', async () => {
    const itm = await serialItem(A);
    await receive(A, itm, ['SN-M1', 'SN-M2'], 10_000);
    const sale = await sdoc(A, { type: '305', date: '2026-03-01', lines: [{ item: itm, qty: 1, price: 25_000 }] }, ['SN-M1']);
    expect((await err(withR3(DB, 'il_erp_tier2_draft', A.tenantId, A.keys.u1, (c) => c.query(
      `INSERT INTO ledger.rma_orders (tenant_id, rma_no, customer_id, warehouse_id, item_id, qty_scaled4, rma_kind, status, created_by)
       VALUES ($1,'RMA-X',$2,$3,$4,10000,'RETURN_CREDIT','RECEIVED',$5)`, [A.tenantId, A.customers.b2b1, A.pa.wh.main, itm, A.ownerId])))).message)
      .toMatch(/^RMA_SERVER_ONLY/);
    const rma = await authorize(A, { no: 'RMA-63A', kind: 'RETURN_CREDIT', item: itm, source: sale.lineIds[0]!, sn: 'SN-M1' });
    expect(await rmaRow(A, rma)).toMatchObject({ status: 'RECEIVED', goods_received_at: null, authorized_by: A.ownerId });
    // clients may edit notes only
    await withR3(DB, 'il_erp_tier2_draft', A.tenantId, A.keys.u1, (c) => c.query(`UPDATE ledger.rma_orders SET notes='הערה סינתטית' WHERE id=$1`, [rma]));
    expect((await err(withR3(DB, 'il_erp_tier2_draft', A.tenantId, A.keys.u1, (c) =>
      c.query(`UPDATE ledger.rma_orders SET status='CREDITED' WHERE id=$1`, [rma])))).message).toMatch(/^RMA_SERVER_ONLY/);

    const credit = await sdoc(A, { type: '330', date: '2026-03-10', lines: [{ item: itm, qty: 1, price: 25_000 }],
      links: [{ line: 0, source: sale.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 1 }], finalize: false }, ['SN-M1']);
    await attach(A, rma, credit.docId);
    expect(await finalizeDoc(DB, A, credit.docId)).toBe('FINALIZED');
    const row = await rmaRow(A, rma);
    expect(row.status).toBe('CREDITED');
    expect(row.goods_received_at).not.toBeNull();
    const s = await serial(A, itm, 'SN-M1');
    expect(s.status).toBe('RETURNED');
    const back = await q<{ q: string; c: string }>(DB, A, `SELECT qty_delta_scaled4 q, total_cost_agorot c FROM ledger.inventory_movements WHERE id=$1`, [s.in_movement_id]);
    expect({ q: Number(back[0]!.q), c: Number(back[0]!.c) }).toEqual({ q: s4(1), c: 10_000 });
    expect(await bal(DB, A, itm, A.pa.wh.main)).toEqual({ onHand: s4(2), reserved: 0 });

    // a RETURNED unit is not sellable until restocked
    expect((await err(sdoc(A, { type: '305', date: '2026-03-12', lines: [{ item: itm, qty: 1, price: 25_000 }] }, ['SN-M1']))).message).toMatch(/^INV_SERIAL_NOT_IN_STOCK/);
    const sid = (await q<{ id: string }>(DB, A, `SELECT id FROM ledger.inventory_serials WHERE tenant_id=$1 AND item_id=$2 AND serial_no='SN-M1'`, [A.tenantId, itm]))[0]!.id;
    await rpc(A, `SELECT ledger.restock_returned_serial($1,$2)`, [A.tenantId, sid]);
    await advance(A, rma, 'CLOSED');
    const resale = await sdoc(A, { type: '305', date: '2026-03-15', lines: [{ item: itm, qty: 1, price: 24_000 }] }, ['SN-M1']);
    expect(await serial(A, itm, 'SN-M1')).toMatchObject({ status: 'SHIPPED', shipped_document_id: resale.docId });

    const tr = await rpc(A, `SELECT event_kind, doc_type, qty_delta_scaled4 q, rma_no, rma_status, current_status FROM ledger.trace_serial($1,$2,'SN-M1') ORDER BY seq`, [A.tenantId, itm]) as
      Array<{ event_kind: string; doc_type: string | null; q: string | null; rma_no: string | null; rma_status: string | null; current_status: string }>;
    expect(tr.filter((x) => x.doc_type).map((x) => `${x.doc_type}:${Number(x.q)}`)).toEqual(['800:10000', '305:-10000', '330:10000', '305:-10000']);
    expect(tr.find((x) => x.rma_no)).toMatchObject({ rma_no: 'RMA-63A', rma_status: 'CLOSED', event_kind: 'RMA_RETURN_CREDIT' });
    expect(tr[0]!.current_status).toBe('SHIPPED');
  });

  it('#63 RMA guards: over-return, another customer\'s line, a serial the source never shipped, a second open RMA, the wrong document type / quantity, and a 330 returning another unit are all refused', async () => {
    const itq = await newItem(DB, A);
    await opening(A, itq, 10, 1_000);
    const saleQ = await doc(DB, A, { type: '305', date: '2026-03-01', lines: [{ item: itq, qty: 3, price: 2_000 }] });
    const rq = await authorize(A, { no: 'RMA-63Q1', kind: 'RETURN_CREDIT', item: itq, qty: 2, source: saleQ.lineIds[0]! });
    expect((await err(authorize(A, { no: 'RMA-63Q2', kind: 'RETURN_CREDIT', item: itq, qty: 2, source: saleQ.lineIds[0]! }))).message).toMatch(/^RMA_QTY_EXCEEDS_SOLD/);
    expect((await err(authorize(A, { no: 'RMA-63Q3', kind: 'RETURN_CREDIT', item: itq, qty: 1 }))).message).toMatch(/^RMA_SOURCE_REQUIRED/);
    expect((await err(authorize(A, { no: 'RMA-63Q4', kind: 'RETURN_CREDIT', customer: A.customers.b2b2, item: itq, qty: 1, source: saleQ.lineIds[0]! }))).message)
      .toMatch(/^RMA_SOURCE_INVALID/);
    const short = await doc(DB, A, { type: '330', date: '2026-03-05', lines: [{ item: itq, qty: 1, price: 2_000 }],
      links: [{ line: 0, source: saleQ.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 1 }], finalize: false });
    expect((await err(attach(A, rq, short.docId))).message).toMatch(/^RMA_RETURN_DOC_MISMATCH/);
    const wrongType = await doc(DB, A, { type: '210', date: '2026-03-05', lines: [{ item: itq, qty: 2, price: 2_000 }],
      links: [{ line: 0, source: saleQ.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 2 }], finalize: false });
    expect((await err(attach(A, rq, wrongType.docId))).message).toMatch(/^RMA_DOC_TYPE/);

    const itg = await serialItem(A);
    await receive(A, itg, ['SN-G1', 'SN-G2', 'SN-G3']);
    const sale1 = await sdoc(A, { type: '305', date: '2026-03-01', lines: [{ item: itg, qty: 1, price: 30_000 }] }, ['SN-G1']);
    await sdoc(A, { type: '305', customer: A.customers.b2b2, date: '2026-03-01', lines: [{ item: itg, qty: 1, price: 30_000 }] }, ['SN-G2']);
    const sale3 = await sdoc(A, { type: '305', date: '2026-03-02', lines: [{ item: itg, qty: 1, price: 30_000 }] }, ['SN-G3']);
    expect((await err(authorize(A, { no: 'RMA-63G0', kind: 'RETURN_CREDIT', item: itg, source: sale1.lineIds[0]!, sn: 'SN-G3' }))).message)
      .toMatch(/^RMA_SERIAL_NOT_SHIPPED_ON_SOURCE/);
    expect((await err(authorize(A, { no: 'RMA-63G9', kind: 'RETURN_CREDIT', item: itg, source: sale1.lineIds[0]! }))).message).toMatch(/^RMA_SERIAL_REQUIRED/);
    const r1 = await authorize(A, { no: 'RMA-63G1', kind: 'RETURN_CREDIT', item: itg, source: sale1.lineIds[0]!, sn: 'SN-G1' });
    expect((await err(authorize(A, { no: 'RMA-63G2', kind: 'RETURN_CREDIT', item: itg, source: sale1.lineIds[0]!, sn: 'SN-G1' }))).message)
      .toMatch(/^(RMA_QTY_EXCEEDS_SOLD|RMA_SERIAL_ALREADY_OPEN)/);
    // a return document for SN-G3 against the line that shipped SN-G1: refused at attach and, unattached, at finalize
    const wrongUnit = await sdoc(A, { type: '330', date: '2026-03-06', lines: [{ item: itg, qty: 1, price: 30_000 }],
      links: [{ line: 0, source: sale1.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 1 }], finalize: false }, ['SN-G3']);
    expect((await err(attach(A, r1, wrongUnit.docId))).message).toMatch(/^RMA_RETURN_DOC_MISMATCH/);
    expect((await err(finalizeDoc(DB, A, wrongUnit.docId))).message).toMatch(/^INV_SERIAL_RETURN_MISMATCH/);
    // SN-G2 went to another customer
    const foreign = await sdoc(A, { type: '330', date: '2026-03-06', lines: [{ item: itg, qty: 1, price: 30_000 }],
      links: [{ line: 0, source: sale3.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 1 }], finalize: false }, ['SN-G2']);
    expect((await err(finalizeDoc(DB, A, foreign.docId))).message).toMatch(/^INV_SERIAL_RETURN_CUSTOMER_MISMATCH/);
    expect((await rmaRow(A, r1)).status).toBe('RECEIVED');
  });

  it('#63 #6 a 200 -> 305 sale: the RMA names the 305 line (it moved 0, the 200 it bills shipped the unit); the 330 credits against the 305 and returns the unit', async () => {
    const it7 = await serialItem(A);
    await receive(A, it7, ['SN-C1']);
    const dn = await sdoc(A, { type: '200', date: '2026-03-01', lines: [{ item: it7, qty: 1, price: 30_000 }] }, ['SN-C1']);
    const inv = await sdoc(A, { type: '305', date: '2026-03-02', lines: [{ item: it7, qty: 1, price: 30_000 }],
      links: [{ line: 0, source: dn.lineIds[0]!, kind: 'FULFILLMENT', qty: 1 }] }, [null]);
    const rma = await authorize(A, { no: 'RMA-63C', kind: 'RETURN_CREDIT', item: it7, source: inv.lineIds[0]!, sn: 'SN-C1' });
    expect((await err(authorize(A, { no: 'RMA-63C2', kind: 'RETURN_CREDIT', item: it7, source: inv.lineIds[0]!, sn: 'SN-C1' }))).message)
      .toMatch(/^(RMA_QTY_EXCEEDS_SOLD|RMA_SERIAL_ALREADY_OPEN)/);
    // the billed 200 line cannot take a credit link (core ck_stock_link_qty): the credit goes against the 305
    expect((await err(sdoc(A, { type: '330', date: '2026-03-05', lines: [{ item: it7, qty: 1, price: 30_000 }],
      links: [{ line: 0, source: dn.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 1 }], finalize: false }, ['SN-C1']))).message).toMatch(/ck_stock_link_qty/);
    const credit = await sdoc(A, { type: '330', date: '2026-03-05', lines: [{ item: it7, qty: 1, price: 30_000 }],
      links: [{ line: 0, source: inv.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 1 }], finalize: false }, ['SN-C1']);
    await attach(A, rma, credit.docId);
    expect(await finalizeDoc(DB, A, credit.docId)).toBe('FINALIZED');
    expect((await rmaRow(A, rma)).status).toBe('CREDITED');
    expect((await serial(A, it7, 'SN-C1')).status).toBe('RETURNED');
    expect(await bal(DB, A, it7, A.pa.wh.main)).toEqual({ onHand: s4(1), reserved: 0 });
  });

  it('#63 WARRANTY_REPLACE: goods come back on a 210 linked to the delivery -> IN_DIAGNOSIS -> REPAIRED -> SHIPPED_BACK -> CLOSED; out-of-order transitions are refused', async () => {
    const itw = await serialItem(A);
    await receive(A, itw, ['SN-W1']);
    const dn = await sdoc(A, { type: '200', date: '2026-03-01', lines: [{ item: itw, qty: 1, price: 30_000 }] }, ['SN-W1']);
    const rma = await authorize(A, { no: 'RMA-63W', kind: 'WARRANTY_REPLACE', item: itw, source: dn.lineIds[0]!, sn: 'SN-W1' });
    expect((await err(advance(A, rma, 'REPAIRED'))).message).toMatch(/^RMA_TRANSITION/);
    const ret = await sdoc(A, { type: '210', date: '2026-03-08', lines: [{ item: itw, qty: 1, price: 30_000 }],
      links: [{ line: 0, source: dn.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 1 }], finalize: false }, ['SN-W1']);
    await attach(A, rma, ret.docId);
    expect(await finalizeDoc(DB, A, ret.docId)).toBe('FINALIZED');
    expect((await rmaRow(A, rma)).status).toBe('IN_DIAGNOSIS');
    expect((await serial(A, itw, 'SN-W1')).status).toBe('RETURNED');
    expect((await err(advance(A, rma, 'CLOSED'))).message).toMatch(/^RMA_TRANSITION/);
    for (const st of ['REPAIRED', 'SHIPPED_BACK', 'CLOSED']) await advance(A, rma, st);
    expect((await rmaRow(A, rma)).status).toBe('CLOSED');
    expect((await err(advance(A, rma, 'REPAIRED'))).message).toMatch(/^RMA_TRANSITION/);
    expect(await auditCount(A, 'RMA_STATUS_CHANGED', rma)).toBe(3);
  });

  it('#63 REPAIR_CUSTOMER_OWNED lives in a CUSTOMER_REWORK warehouse, moves no stock and takes no return document; a RETURN_CREDIT cannot go there', async () => {
    const rework = await adminTx(DB, A.tenantId, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind) VALUES ($1,'WR','מחסן תיקונים סינתטי','CUSTOMER_REWORK') RETURNING id`,
      [A.tenantId])).rows[0]!.id);
    const itx = await newItem(DB, A);
    expect((await err(authorize(A, { no: 'RMA-63X0', kind: 'REPAIR_CUSTOMER_OWNED', item: itx, wh: A.pa.wh.main }))).message).toMatch(/^RMA_WAREHOUSE_KIND/);
    expect((await err(authorize(A, { no: 'RMA-63X1', kind: 'RETURN_CREDIT', item: itx, wh: rework }))).message).toMatch(/^RMA_WAREHOUSE_KIND/);
    const rma = await authorize(A, { no: 'RMA-63X', kind: 'REPAIR_CUSTOMER_OWNED', item: itx, wh: rework });
    expect((await rmaRow(A, rma)).goods_received_at).not.toBeNull();
    const d = await draft(A, { type: '330', date: '2026-03-08', lines: [{ item: itx, qty: 1, price: 1_000 }] });
    expect((await err(attach(A, rma, d.docId))).message).toMatch(/^RMA_KIND_NO_RETURN_DOC/);
    for (const st of ['IN_DIAGNOSIS', 'REPAIRED', 'SHIPPED_BACK', 'CLOSED']) await advance(A, rma, st);
    expect((await rmaRow(A, rma)).status).toBe('CLOSED');
    expect(await bal(DB, A, itx, rework)).toEqual({ onHand: 0, reserved: 0 });
  });

  // ===================================================================== #56 below-cost guard
  it('#56 below-cost guard: no guardrails row = off; settings need an UPDATE_PACK_SETTINGS token; WARN finalizes with an audit warning; BLOCK refuses; min_margin_bps raises the floor; unpriced 200 lines are skipped', async () => {
    const itc = await newItem(DB, B);
    await opening(B, itc, 20, 10_000);   // cost 100.00 ₪ a unit
    const sell = (price: number, type = '305', date = '2026-03-01') => doc(DB, B, { type, date, lines: [{ item: itc, qty: 1, price }] });
    expect((await sell(5_000)).status).toBe('FINALIZED');                           // no row: guard off

    const wrong = await t3(DB, B, (c) => issueApprovalToken(c, B.tenantId, 'OVERRIDE_BELOW_COST', B.u3Id, B.tenantId), B.keys.u3);
    expect((await err(setGuard(B, 'WARN', 0, wrong))).message).toMatch(/^R3_TOKEN_(ACTION|TARGET)_MISMATCH/);
    const tok = await mintPackToken(DB, B, 'UPDATE_PACK_SETTINGS', 'PACK_INVENTORY_COMMERCE');
    await setGuard(B, 'WARN', 0, tok);
    expect((await err(setGuard(B, 'BLOCK', 0, tok))).message).toMatch(/^R3_TOKEN_REPLAY/);

    const w = await sell(5_000);
    expect(w.status).toBe('FINALIZED');
    expect(await auditCount(B, 'INV_BELOW_COST_SALE_WARNING', w.docId)).toBe(1);
    const fine = await sell(12_000);
    expect(await auditCount(B, 'INV_BELOW_COST_SALE_WARNING', fine.docId)).toBe(0);

    await setGuard(B, 'BLOCK', 0);
    const blocked = await err(sell(5_000));
    expect(blocked.code).toBe('23514');
    expect(blocked.message).toMatch(/^INV_BELOW_COST_SALE/);
    expect((await sell(10_000)).status).toBe('FINALIZED');                          // at cost passes with 0 margin
    await setGuard(B, 'BLOCK', 2_000);                                                // floor = cost + 20%
    expect((await err(sell(11_000))).message).toMatch(/^INV_BELOW_COST_SALE/);
    expect((await sell(12_000)).status).toBe('FINALIZED');
    expect((await sell(0, '200')).status).toBe('FINALIZED');                        // unpriced delivery note: not a sale price
    expect((await err(sell(5_000, '200'))).message).toMatch(/^INV_BELOW_COST_SALE/);
    await setGuard(B, 'ALLOW', null);
    expect((await sell(5_000)).status).toBe('FINALIZED');
  });

  it('#56 #39 OVERRIDE_BELOW_COST: a U3 token for this document lets the blocked sale through once (audited); another document\'s, a self-approved, a replayed or an OVERRIDE_NEGATIVE_STOCK token do not', async () => {
    const itt = await newItem(DB, B);
    await opening(B, itt, 20, 10_000);
    await setGuard(B, 'BLOCK', 0);
    try {
      const d = await draft(B, { type: '305', date: '2026-03-02', lines: [{ item: itt, qty: 1, price: 5_000 }] });
      const other = await draft(B, { type: '305', date: '2026-03-02', lines: [{ item: itt, qty: 1, price: 5_000 }] });
      expect((await err(finalizeDoc(DB, B, d.docId, await belowCostToken(B, other.docId)))).message).toMatch(/^R3_TOKEN_TARGET_MISMATCH/);
      const self = await t3(DB, B, (c) => issueApprovalToken(c, B.tenantId, 'OVERRIDE_BELOW_COST', B.ownerId, d.docId));
      expect((await err(finalizeDoc(DB, B, d.docId, self))).message).toMatch(/^R3_SELF_APPROVAL/);
      expect((await err(finalizeDoc(DB, B, d.docId, await negativeStockToken(DB, B, d.docId)))).message).toMatch(/^INV_BELOW_COST_SALE/);

      const tok = await belowCostToken(B, d.docId);
      expect(await finalizeDoc(DB, B, d.docId, tok)).toBe('FINALIZED');
      expect(await auditCount(B, 'INV_BELOW_COST_SALE_OVERRIDE', d.docId)).toBe(1);
      const t = (await q<{ consumed_at: Date | null }>(DB, B, `SELECT consumed_at FROM ledger.approval_tokens WHERE id=$1`, [tok]))[0]!;
      expect(t.consumed_at).not.toBeNull();
      expect((await err(finalizeDoc(DB, B, other.docId, tok))).message).toMatch(/^R3_TOKEN_(REPLAY|TARGET_MISMATCH)/);

      // nothing below cost: the token is not consumed
      const fair = await draft(B, { type: '305', date: '2026-03-03', lines: [{ item: itt, qty: 1, price: 15_000 }] });
      const spare = await belowCostToken(B, fair.docId);
      expect(await finalizeDoc(DB, B, fair.docId, spare)).toBe('FINALIZED');
      expect((await q<{ consumed_at: Date | null }>(DB, B, `SELECT consumed_at FROM ledger.approval_tokens WHERE id=$1`, [spare]))[0]!.consumed_at).toBeNull();
    } finally {
      await setGuard(B, 'ALLOW', null);
    }
  });

  it('#56 #5 a below-cost sale that waits for SHAAM is checked (and its token consumed) once, at DRAFT -> PENDING_SHAAM; the approval does not re-check', async () => {
    const itk = await newItem(DB, A);
    await opening(A, itk, 5, 3_000_000);   // 30,000 ₪ a unit
    await setGuard(A, 'BLOCK', 0);
    try {
      const d = await draft(A, { type: '305', date: '2026-06-20', lines: [{ item: itk, qty: 1, price: BIG }] });
      expect((await err(finalizeDoc(DB, A, d.docId))).message).toMatch(/^INV_BELOW_COST_SALE/);
      const tok = await belowCostToken(A, d.docId);
      expect(await finalizeDoc(DB, A, d.docId, tok)).toBe('PENDING_SHAAM');
      await shaamApprove(DB, A, d.docId);
      expect((await q<{ status: string }>(DB, A, `SELECT status FROM ledger.documents WHERE id=$1`, [d.docId]))[0]!.status).toBe('FINALIZED');
      expect(await auditCount(A, 'INV_BELOW_COST_SALE_OVERRIDE', d.docId)).toBe(1);
    } finally {
      await setGuard(A, 'ALLOW', null);
    }
  });

  // ===================================================================== #43 tenant isolation
  it('#43 tenant isolation: tenant B cannot call A\'s RMA / blanket / serial / guardrail functions, cannot link to A\'s blanket line and sees none of A\'s call-off rows', async () => {
    const itA = await newItem(DB, A);
    await opening(A, itA, 5, 1_000);
    const oA = await blanket(A, { no: 'BL-43', lines: [{ item: itA, qty: 5, price: 5_000 }] });
    await activate(A, oA.id);
    const dA = await draft(A, { type: '305', date: '2026-03-01', lines: [{ item: itA, qty: 1, price: 5_000 }] });
    await link(A, dA.lineIds[0]!, oA.lines[0]!);

    expect((await err(rpc(B, `SELECT ledger.activate_blanket_order($1,$2)`, [A.tenantId, oA.id]))).code).toBe('42501');
    expect((await err(rpc(B, `SELECT ledger.authorize_rma($1,'RMA-43','REPAIR_CUSTOMER_OWNED',$2,$3,10000,$4)`, [A.tenantId, A.customers.b2b1, itA, A.pa.wh.main]))).code).toBe('42501');
    expect((await err(rpc(B, `SELECT ledger.set_inventory_guardrails($1,'BLOCK',0,true,'WARN',NULL)`, [A.tenantId]))).code).toBe('42501');
    expect((await err(rpc(B, `SELECT * FROM ledger.trace_serial($1,$2,'SN-X')`, [A.tenantId, itA]))).message).toMatch(/^TENANT_CONTEXT_MISMATCH/);
    const itB = await newItem(DB, B);
    const dB = await draft(B, { type: '305', date: '2026-03-01', lines: [{ item: itB, qty: 1, price: 5_000 }] });
    expect((await err(link(B, dB.lineIds[0]!, oA.lines[0]!))).message).toMatch(/^BLANKET_REF_INVALID/);
    const seenByB = await rpc(B, `SELECT count(*) n FROM ledger.r4a_blanket_releases`, []);
    expect(Number((seenByB[0] as { n: string }).n)).toBe(0);
    const seenByA = await rpc(A, `SELECT count(*) n FROM ledger.r4a_blanket_releases WHERE document_id = $1`, [dA.docId]);
    expect(Number((seenByA[0] as { n: string }).n)).toBe(1);
    const viewB = await rpc(B, `SELECT count(*) n FROM ledger.v_blanket_order_utilization WHERE blanket_order_id = $1`, [oA.id]);
    expect(Number((viewB[0] as { n: string }).n)).toBe(0);
  });

  it('#46 catalog: r4a_blanket_releases has ENABLE + FORCE RLS, a TRUNCATE block, no PUBLIC grant and no FK into a pack table; no new function is executable by PUBLIC', async () => {
    const t = (await q<{ rls: boolean; force: boolean }>(DB, A,
      `SELECT relrowsecurity rls, relforcerowsecurity force FROM pg_class WHERE oid = 'ledger.r4a_blanket_releases'::regclass`))[0]!;
    expect(t).toEqual({ rls: true, force: true });
    const trunc = await q(DB, A, `SELECT 1 FROM pg_trigger WHERE tgrelid = 'ledger.r4a_blanket_releases'::regclass AND tgname = 'trg_r4a_blanket_releases_no_truncate'`);
    expect(trunc).toHaveLength(1);
    const pub = await q(DB, A, `SELECT 1 FROM information_schema.role_table_grants WHERE table_schema='ledger' AND table_name='r4a_blanket_releases' AND grantee='PUBLIC'`);
    expect(pub).toHaveLength(0);
    const fkToPack = await q(DB, A,
      `SELECT c.conname FROM pg_constraint c JOIN ledger._r4_pack_tables p ON p.table_name = c.confrelid::regclass::text
                                                                           OR 'ledger.' || p.table_name = c.confrelid::regclass::text
        WHERE c.contype = 'f' AND c.conrelid = 'ledger.r4a_blanket_releases'::regclass`);
    expect(fkToPack).toHaveLength(0);
    const pubFns = await q<{ proname: string }>(DB, A,
      `SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'ledger' AND has_function_privilege('public', p.oid, 'EXECUTE')
          AND p.proname IN ('authorize_rma','attach_rma_return_document','advance_rma_status','link_blanket_release','unlink_blanket_release',
                            'activate_blanket_order','close_blanket_order','expire_blanket_orders','set_inventory_guardrails',
                            'restock_returned_serial','trace_serial','_r4a_serial_apply','_r4a_below_cost_check','_r4a_blanket_consume')`);
    expect(pubFns).toEqual([]);
  });
});
