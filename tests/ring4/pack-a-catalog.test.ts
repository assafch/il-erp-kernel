// Ring 4 · Pack A — Gate A4 torture tests on catalog, pricing and cut-off (real PostgreSQL 16, 100% synthetic data):
// master-data freeze after use, catalog graph cycles, resolve_item_price(), EDI tolerance, CONSIGNMENT_OUT,
// v_unbilled_deliveries and v_grni_unbilled_receipts.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { createFreshTestDatabase, dropTestDatabase, issueApprovalToken, t3, withR3 } from './db-harness.js';
import { adminTx, doc, glBal, newItem, PackAFixture, q, s4, seedPackA } from './pack-a-harness.js';

const DB = 'il_erp_r4pa_catalog_test';
let A: PackAFixture; // FIFO, PERPETUAL, LIVE
let B: PackAFixture; // second tenant (isolation)

const ilId = (base8: string) => {
  let s = 0;
  for (let i = 0; i < 8; i++) { let d = Number(base8[i]) * ((i % 2) + 1); if (d > 9) d -= 9; s += d; }
  return base8 + String((10 - (s % 10)) % 10);
};
const err = async (p: Promise<unknown>): Promise<{ code?: string; message: string }> => {
  try { await p; } catch (e) { return e as { code?: string; message: string }; }
  throw new Error('expected a refusal, the call succeeded');
};
const admin = <T>(f: PackAFixture, fn: (c: Client) => Promise<T>) => adminTx(DB, f.tenantId, fn);
const u1 = <T>(f: PackAFixture, fn: (c: Client) => Promise<T>) => withR3(DB, 'il_erp_tier3_post', f.tenantId, f.keys.u1, fn);
const ro = <T>(f: PackAFixture, fn: (c: Client) => Promise<T>) => withR3(DB, 'il_erp_tier1_ro', f.tenantId, null, fn);
const opening = (f: PackAFixture, item: string, qty: number, unit: number, wh?: string, date = '2026-01-05') =>
  doc(DB, f, { type: '800', date, lines: [{ item, qty, price: unit, wh: wh ?? f.pa.wh.main }] });
const M = (ils: number) => Math.round(ils * 1_000_000);           // ILS -> micros

type Price = { unit_price_micros: string | null; list_price_micros: string | null; discount_bps: number | null; price_source: string };
const price = async (f: PackAFixture, customer: string | null, item: string, date: string, qty = 1, uom: string | null = null) => {
  const r = await ro(f, (c) => c.query<Price>(`SELECT * FROM ledger.resolve_item_price($1,$2,$3,$4,$5,$6)`,
    [f.tenantId, customer, item, date, s4(qty), uom]));
  const p = r.rows[0]!;
  return { unit: p.unit_price_micros == null ? null : Number(p.unit_price_micros), list: p.list_price_micros == null ? null : Number(p.list_price_micros),
           bps: p.discount_bps, src: p.price_source };
};

let famSeq = 0;
const family = (f: PackAFixture, parent: string | null = null) => admin(f, async (c) => (await c.query<{ id: string }>(
  `INSERT INTO ledger.item_families (tenant_id, family_code, family_name, parent_family_id) VALUES ($1,$2,$3,$4) RETURNING id`,
  [f.tenantId, `F${++famSeq}`, `משפחה ${famSeq}`, parent])).rows[0]!.id);

describe('Ring 4 Pack A — Gate A4 catalog / pricing / cut-off torture tests', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedPackA(DB, { environment: 'LIVE', vatId: ilId('51000007'), deductionsFileNo: ilId('91000007'), legalName: 'חברת קטלוג סינתטית בע"מ' });
    B = await seedPackA(DB, { environment: 'SANDBOX', vatId: ilId('51000008'), deductionsFileNo: ilId('91000008'), legalName: 'חברת מחירון סינתטית בע"מ' });
  }, 600_000);
  afterAll(async () => { if (!process.env.PA_KEEP_DB) await dropTestDatabase(DB); });

  it('#40 (master data) item_kind / track_lots / base_uom / internal_sku, warehouse_kind and a UOM factor freeze once used; MATCH SIMPLE half-link refused', async () => {
    const fresh = await newItem(DB, A);
    // unused: every attribute may still change
    await admin(A, (c) => c.query(`UPDATE ledger.items SET track_lots=true, base_uom='ק"ג' WHERE id=$1`, [fresh]));
    await admin(A, (c) => c.query(`UPDATE ledger.items SET track_lots=false, base_uom='יחידה' WHERE id=$1`, [fresh]));
    await opening(A, fresh, 5, 1_000);
    for (const [col, val] of [['item_kind', 'SERVICE'], ['track_lots', true], ['base_uom', 'ליטר'], ['internal_sku', 'SYN-RENAMED'], ['track_serials', true]] as const) {
      const e = await err(admin(A, (c) => c.query(`UPDATE ledger.items SET ${col}=$2 WHERE id=$1`, [fresh, val])));
      expect(e.code).toBe('55000');
      expect(e.message).toBe(`ITEM_FROZEN_AFTER_USE: items.${col} cannot change once the item is used`);
    }
    await admin(A, (c) => c.query(`UPDATE ledger.items SET item_name='שם חדש', min_stock_scaled4=$2 WHERE id=$1`, [fresh, s4(2)])); // other columns stay editable

    // an item used only on a draft document line is frozen too
    const drafted = await newItem(DB, A);
    await doc(DB, A, { type: '100', date: '2026-02-01', finalize: false, lines: [{ item: drafted, qty: 1, price: 100 }] });
    expect((await err(admin(A, (c) => c.query(`UPDATE ledger.items SET item_kind='SERVICE' WHERE id=$1`, [drafted])))).code).toBe('55000');

    // warehouses
    const wh = await admin(A, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind) VALUES ($1,'W40','מחסן 40','REGULAR') RETURNING id`, [A.tenantId])).rows[0]!.id);
    await admin(A, (c) => c.query(`UPDATE ledger.warehouses SET warehouse_kind='QUARANTINE_DAMAGED' WHERE id=$1`, [wh]));
    await admin(A, (c) => c.query(`UPDATE ledger.warehouses SET warehouse_kind='REGULAR' WHERE id=$1`, [wh]));
    await opening(A, fresh, 1, 1_000, wh);
    const ew = await err(admin(A, (c) => c.query(`UPDATE ledger.warehouses SET warehouse_kind='BONDED' WHERE id=$1`, [wh])));
    expect(ew.code).toBe('55000');
    expect(ew.message).toBe('WAREHOUSE_FROZEN_AFTER_USE: warehouses.warehouse_kind cannot change once the warehouse is used');
    expect((await q<{ p: string }>(DB, A, `SELECT valuation_pool p FROM ledger.warehouses WHERE id=$1`, [wh]))[0]!.p).toBe('NON_BONDED');

    // UOM conversions
    const uItem = await newItem(DB, A);
    const conv = await admin(A, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.item_uom_conversions (tenant_id, item_id, uom_name, factor_to_base_micros) VALUES ($1,$2,'קרטון',12000000) RETURNING id`,
      [A.tenantId, uItem])).rows[0]!.id);
    await admin(A, (c) => c.query(`UPDATE ledger.item_uom_conversions SET factor_to_base_micros=6000000 WHERE id=$1`, [conv]));  // unused: allowed
    const d = await doc(DB, A, { type: '100', date: '2026-02-02', finalize: false, lines: [{ item: uItem, qty: 1, price: 100 }] });
    await admin(A, (c) => c.query(`UPDATE ledger.document_lines SET trans_uom_desc='קרטון' WHERE id=$1`, [d.lineIds[0]]));
    const eu = await err(admin(A, (c) => c.query(`UPDATE ledger.item_uom_conversions SET factor_to_base_micros=24000000 WHERE id=$1`, [conv])));
    expect(eu.code).toBe('55000');
    expect(eu.message).toBe('UOM_FROZEN_AFTER_USE: item_uom_conversions קרטון cannot change once used by a document line');
    expect((await err(admin(A, (c) => c.query(`DELETE FROM ledger.item_uom_conversions WHERE id=$1`, [conv])))).code).toBe('55000');
    await admin(A, (c) => c.query(`UPDATE ledger.item_uom_conversions SET uom_barcode='7290000000017' WHERE id=$1`, [conv]));  // barcode stays editable

    // MATCH SIMPLE: a movement naming a source line but no source document is refused by the CHECK
    //   (written as il_erp_guard, so the server-only trigger lets it through to the constraint)
    const em = await err(admin(A, async (c) => {
      await c.query(`SET LOCAL ROLE il_erp_guard`);
      await c.query(
        `INSERT INTO ledger.inventory_movements (tenant_id, movement_seq, movement_date, fiscal_period_id, item_id, warehouse_id, valuation_pool,
           movement_kind, qty_delta_scaled4, unit_cost_micros, total_cost_agorot, source_document_line_id, created_by)
         VALUES ($1,0,'2026-02-03',$2,$3,$4,'NON_BONDED','OPENING_800',10000,0,0,$5,$6)`,
        [A.tenantId, A.periods2026[2], fresh, A.pa.wh.main, d.lineIds[0], A.ownerId]);
    }));
    expect(em.code).toBe('23514');
    expect((em as { constraint?: string }).constraint).toBe('inventory_movements_check');
  });

  it('#40b catalog graphs: a family cannot become its own ancestor, a BOM cannot contain itself (direct, deep, any version)', async () => {
    const f1 = await family(A); const f2 = await family(A, f1); const f3 = await family(A, f2);
    const e1 = await err(admin(A, (c) => c.query(`UPDATE ledger.item_families SET parent_family_id=$2 WHERE id=$1`, [f1, f3])));
    expect(e1.code).toBe('23514');
    expect(e1.message).toMatch(/^ITEM_FAMILY_CYCLE: family F\d+ cannot be its own ancestor$/);
    await admin(A, (c) => c.query(`UPDATE ledger.item_families SET parent_family_id=NULL WHERE id=$1`, [f3]));  // detaching is fine

    const k1 = await newItem(DB, A, 'PRE_ASSEMBLED_KIT'); const k2 = await newItem(DB, A, 'PRE_ASSEMBLED_KIT');
    const k3 = await newItem(DB, A, 'PRE_ASSEMBLED_KIT');
    const bom = (parent: string, comp: string, from = '2026-01-01', to: string | null = null) => admin(A, (c) => c.query(
      `INSERT INTO ledger.item_components (tenant_id, parent_item_id, component_item_id, parent_qty_scaled4, component_qty_scaled4,
         effective_from, effective_to, sort_order) VALUES ($1,$2,$3,10000,10000,$4,$5,1)`, [A.tenantId, parent, comp, from, to]));
    await bom(k1, k2); await bom(k2, k3, '2025-01-01', '2025-12-31');          // an old version
    const e2 = await err(bom(k3, k1, '2027-01-01'));                           // closes k1 -> k2 -> k3 -> k1 across versions
    expect(e2.code).toBe('23514');
    expect(e2.message).toBe(`ITEM_COMPONENT_CYCLE: item ${k3} would contain itself`);
    const e3 = await err(bom(k2, k1));
    expect(e3.message).toBe(`ITEM_COMPONENT_CYCLE: item ${k2} would contain itself`);
  });

  it('#40c concurrent half-cycles: two sessions adding A->B and B->A cannot both commit', async () => {
    const x = await newItem(DB, A, 'PRE_ASSEMBLED_KIT'); const y = await newItem(DB, A, 'PRE_ASSEMBLED_KIT');
    const ins = (parent: string, comp: string) => admin(A, async (c) => {
      await c.query(`INSERT INTO ledger.item_components (tenant_id, parent_item_id, component_item_id, parent_qty_scaled4, component_qty_scaled4,
                       effective_from, sort_order) VALUES ($1,$2,$3,10000,10000,'2026-01-01',1)`, [A.tenantId, parent, comp]);
      await c.query(`SELECT pg_sleep(0.3)`);
    });
    const r = await Promise.allSettled([ins(x, y), ins(y, x)]);
    expect(r.filter((s) => s.status === 'fulfilled')).toHaveLength(1);
    const rej = r.find((s) => s.status === 'rejected') as PromiseRejectedResult;
    expect((rej.reason as { code: string }).code).toBe('23514');
  });

  it('#42 price lists and EDI: a PURCHASE list cannot be a customer default; resolve_item_price cascade; EDI tolerance flag exact to the micro', async () => {
    const cust = A.customers.b2b2;
    const fam = await family(A); const sub = await family(A, fam);
    const it42 = await newItem(DB, A);
    await admin(A, (c) => c.query(`UPDATE ledger.items SET family_id=$2 WHERE id=$1`, [it42, sub]));
    const pl = (code: string, kind: string) => admin(A, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.price_lists (tenant_id, price_list_code, price_list_name, list_kind, effective_from)
       VALUES ($1,$2,$3,$4,'2026-01-01') RETURNING id`, [A.tenantId, code, `מחירון ${code}`, kind])).rows[0]!.id);
    await pl('PUR-42', 'PURCHASE');
    const salesId = await pl('SAL-42', 'SALES');
    const ep = await err(admin(A, (c) => c.query(`UPDATE ledger.customers SET default_price_list_code='PUR-42' WHERE id=$1`, [cust])));
    expect(ep.code).toBe('23503');
    expect(ep.message).toMatch(/^R4_PRICE_LIST_CODE_NOT_FOUND/);

    // no list yet -> NONE
    expect(await price(A, cust, it42, '2026-06-01')).toEqual({ unit: null, list: null, bps: null, src: 'NONE' });
    await admin(A, (c) => c.query(`UPDATE ledger.customers SET default_price_list_code='SAL-42', default_discount_bps=0 WHERE id=$1`, [cust]));
    await admin(A, (c) => c.query(
      `INSERT INTO ledger.price_list_items (tenant_id, price_list_id, item_id, min_qty_scaled4, unit_price_micros, discount_bps)
       VALUES ($1,$2,$3,10000,$4,0), ($1,$2,$3,100000,$5,250)`, [A.tenantId, salesId, it42, M(12.34), M(11.00)]));
    expect(await price(A, cust, it42, '2026-06-01', 1)).toEqual({ unit: M(12.34), list: M(12.34), bps: 0, src: 'PRICE_LIST' });
    // quantity break 10+: 11.00 less the list's 2.5% = 10.725
    expect(await price(A, cust, it42, '2026-06-01', 10)).toEqual({ unit: 10_725_000, list: M(11), bps: 250, src: 'PRICE_LIST_DISCOUNT' });
    // customer default discount 3% (no other rule): 12.34 × 0.97 = 11.9698
    await admin(A, (c) => c.query(`UPDATE ledger.customers SET default_discount_bps=300 WHERE id=$1`, [cust]));
    expect(await price(A, cust, it42, '2026-06-01')).toEqual({ unit: 11_969_800, list: M(12.34), bps: 300, src: 'CUSTOMER_DISCOUNT' });
    // family discount on the parent family (7.77%) beats list/customer discounts: 12.34 × 0.9223 = 11.381182
    await admin(A, (c) => c.query(`INSERT INTO ledger.customer_family_discounts (tenant_id, customer_id, family_id, discount_bps, effective_from)
                                   VALUES ($1,$2,$3,777,'2026-01-01')`, [A.tenantId, cust, fam]));
    expect(await price(A, cust, it42, '2026-06-01')).toEqual({ unit: 11_381_182, list: M(12.34), bps: 777, src: 'FAMILY_DISCOUNT' });
    // promotion on the sub-family, June only, 15% -> 10.489; outside the window the family discount returns
    await admin(A, (c) => c.query(`INSERT INTO ledger.promotional_campaigns (tenant_id, promo_code, promo_name, target_family_id, discount_bps, effective_from, effective_to)
                                   VALUES ($1,'JUN42','מבצע יוני',$2,1500,'2026-06-01','2026-06-30'),
                                          ($1,'SEG42','מבצע סגמנט',$2,5000,'2026-06-01','2026-06-30')`, [A.tenantId, sub]));
    await admin(A, (c) => c.query(`UPDATE ledger.promotional_campaigns SET customer_segment_code='VIP' WHERE promo_code='SEG42' AND tenant_id=$1`, [A.tenantId]));
    expect(await price(A, cust, it42, '2026-06-15')).toEqual({ unit: 10_489_000, list: M(12.34), bps: 1500, src: 'PROMOTION' });
    expect((await price(A, cust, it42, '2026-07-01')).src).toBe('FAMILY_DISCOUNT');
    // special discount 20% beats the promotion; a special net price beats everything
    await admin(A, (c) => c.query(`INSERT INTO ledger.customer_special_prices (tenant_id, customer_id, item_id, special_discount_bps, effective_from, effective_to)
                                   VALUES ($1,$2,$3,2000,'2026-06-10','2026-06-20')`, [A.tenantId, cust, it42]));
    expect(await price(A, cust, it42, '2026-06-15')).toEqual({ unit: 9_872_000, list: M(12.34), bps: 2000, src: 'SPECIAL_DISCOUNT' });
    await admin(A, (c) => c.query(`INSERT INTO ledger.customer_special_prices (tenant_id, customer_id, item_id, min_qty_scaled4, special_unit_price_micros, effective_from)
                                   VALUES ($1,$2,$3,50000,$4,'2026-01-01')`, [A.tenantId, cust, it42, M(9.99)]));
    expect(await price(A, cust, it42, '2026-06-15', 5)).toEqual({ unit: M(9.99), list: M(12.34), bps: 0, src: 'SPECIAL_PRICE' });
    expect((await price(A, cust, it42, '2026-06-15', 4)).src).toBe('SPECIAL_DISCOUNT');        // below the special's min qty

    // EDI: expected 9.99 (special price for 5+), tolerance 1.50%
    await admin(A, (c) => c.query(`INSERT INTO ledger.customer_item_codes (tenant_id, customer_id, customer_sku, item_id, price_tolerance_bps)
                                   VALUES ($1,$2,'CUST-SKU-42',$3,150)`, [A.tenantId, cust, it42]));
    const edi = async (unit: number) => (await ro(A, (c) => c.query<{ expected_unit_price_micros: string; expected_source: string; deviation_bps: string; is_price_exception: boolean }>(
      `SELECT * FROM ledger.edi_price_check($1,$2,'CUST-SKU-42',$3,'2026-06-15',$4)`, [A.tenantId, cust, unit, s4(5)]))).rows[0]!;
    // limit = 9.99 × 1.5% = 0.149850 ILS
    const atLimit = await edi(M(9.99) + 149_850);
    expect([Number(atLimit.expected_unit_price_micros), atLimit.expected_source, Number(atLimit.deviation_bps), atLimit.is_price_exception])
      .toEqual([M(9.99), 'SPECIAL_PRICE', 150, false]);
    expect((await edi(M(9.99) + 149_851)).is_price_exception).toBe(true);     // one micro over
    expect((await edi(M(9.99) - 149_850)).is_price_exception).toBe(false);
    expect((await edi(M(9.99) - 149_851)).is_price_exception).toBe(true);
    // a fixed expected price on the code overrides the resolver
    await admin(A, (c) => c.query(`UPDATE ledger.customer_item_codes SET expected_unit_price_micros=$2, price_tolerance_bps=0 WHERE tenant_id=$1 AND customer_sku='CUST-SKU-42'`, [A.tenantId, M(10)]));
    const fixed = await edi(M(10));
    expect([fixed.expected_source, fixed.is_price_exception]).toEqual(['CUSTOMER_ITEM_CODE', false]);
    expect((await edi(M(10) + 1)).is_price_exception).toBe(true);
    const unknown = await err(ro(A, (c) => c.query(`SELECT * FROM ledger.edi_price_check($1,$2,'NOPE',1,'2026-06-15')`, [A.tenantId, cust])));
    expect([unknown.code, unknown.message]).toEqual(['23503', `EDI_SKU_UNKNOWN: customer ${cust} code NOPE`]);
    // tenant isolation: tenant B cannot price tenant A's item
    const iso = await err(ro(B, (c) => c.query(`SELECT * FROM ledger.resolve_item_price($1,$2,$3,'2026-06-15')`, [A.tenantId, cust, it42])));
    expect(iso.code).toBe('42501');
    const iso2 = await err(ro(B, (c) => c.query(`SELECT * FROM ledger.resolve_item_price($1,NULL,$2,'2026-06-15')`, [B.tenantId, it42])));
    expect([iso2.code, iso2.message]).toEqual(['23503', `PRICE_ITEM_UNKNOWN: ${it42}`]);
  });

  it('#15 CONSIGNMENT_OUT: refused without holder; its stock is NON_BONDED in M100; the annual count needs the holder confirmation', async () => {
    const e = await err(admin(A, (c) => c.query(
      `INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind) VALUES ($1,'WCO1','קונסיגנציה','CONSIGNMENT_OUT')`, [A.tenantId])));
    expect(e.code).toBe('23514');
    const wco = await admin(A, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind, holder_name, holder_address)
       VALUES ($1,'WCO2','קונסיגנציה','CONSIGNMENT_OUT','מחזיק סינתטי','רחוב בדוי 1, עיר בדויה') RETURNING id`, [A.tenantId])).rows[0]!.id);
    const it15 = await newItem(DB, A);
    await opening(A, it15, 4, 2_500, wco);
    const m100 = await ro(A, (c) => c.query<{ valuation_pool: string; qty_scaled4: string; total_value_agorot: string }>(
      `SELECT valuation_pool, qty_scaled4, total_value_agorot FROM ledger.m100_inventory_rows($1,$2) WHERE item_id=$3`, [A.tenantId, A.fy2026Id, it15]));
    expect(m100.rows.map((r) => [r.valuation_pool, Number(r.qty_scaled4), Number(r.total_value_agorot)])).toEqual([['NON_BONDED', s4(4), 10_000]]);

    const cnt = await withR3(DB, 'il_erp_tier2_draft', A.tenantId, null, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.stock_counts (tenant_id, count_no, count_kind, fiscal_year_id, balance_sheet_date, count_date, warehouse_id, counted_by, status)
       VALUES ($1,'SYN-C15','ANNUAL_YEAR_END',$2,'2026-12-31','2026-12-31',$3,$4,'COUNTING') RETURNING id`,
      [A.tenantId, A.fy2026Id, wco, A.operatorId])).rows[0]!.id);
    const sh = await withR3(DB, 'il_erp_tier2_draft', A.tenantId, null, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.stock_count_sheets (tenant_id, stock_count_id, sheet_no, location_desc, counter_names) VALUES ($1,$2,1,'אצל המחזיק','סופר סינתטי') RETURNING id`,
      [A.tenantId, cnt])).rows[0]!.id);
    await withR3(DB, 'il_erp_tier2_draft', A.tenantId, null, (c) => c.query(
      `INSERT INTO ledger.stock_count_lines (tenant_id, stock_count_id, sheet_id, line_no, item_id, condition_code, counted_qty_scaled4)
       VALUES ($1,$2,$3,1,$4,'GOOD',$5)`, [A.tenantId, cnt, sh, it15, s4(4)]));
    await u1(A, (c) => c.query(`SELECT ledger.lock_stock_count_for_review($1,$2)`, [A.tenantId, cnt]));
    await withR3(DB, 'il_erp_tier2_draft', A.tenantId, null, (c) => c.query(`UPDATE ledger.stock_counts SET verified_by=$2 WHERE id=$1`, [cnt, A.ownerId]));
    const tok = () => t3(DB, A, (c) => issueApprovalToken(c, A.tenantId, 'POST_STOCK_COUNT', A.u3Id, cnt), A.keys.u3);
    const eh = await err(u1(A, async (c) => c.query(`SELECT ledger.post_stock_count($1,$2,$3)`, [A.tenantId, cnt, await tok()])));
    expect(eh.code).toBe('23514');
    expect(eh.message).toMatch(/^INV_COUNT_HOLDER_CONFIRMATION/);
    await withR3(DB, 'il_erp_tier2_draft', A.tenantId, null, (c) => c.query(`UPDATE ledger.stock_counts SET holder_confirmation_ref='אישור-מחזיק-15' WHERE id=$1`, [cnt]));
    await u1(A, async (c) => c.query(`SELECT ledger.post_stock_count($1,$2,$3)`, [A.tenantId, cnt, await tok()]));
    expect((await q<{ s: string }>(DB, A, `SELECT status s FROM ledger.stock_counts WHERE id=$1`, [cnt]))[0]!.s).toBe('POSTED');
  });

  it('#40d M100 (R4-ADJ-17): a VIRTUAL_KIT sold in the year gets a 0-qty / 0-cost pass-through row; its components carry the value', async () => {
    const { kit, x, y } = A.pa.items;
    await opening(A, x, 10, 1_000); await opening(A, y, 10, 3_000);
    const s = await doc(DB, A, { type: '305', date: '2026-03-03', lines: [{ item: kit, qty: 3, price: 50_000 }] });
    expect(s.status).toBe('FINALIZED');
    const rows = (await ro(A, (c) => c.query<{ item_id: string; valuation_pool: string; qty_scaled4: string; unit_cost_agorot: string; total_value_agorot: string }>(
      `SELECT * FROM ledger.m100_inventory_rows($1,$2) WHERE item_id = ANY($3)`, [A.tenantId, A.fy2026Id, [kit, x, y]]))).rows;
    const by = Object.fromEntries(rows.map((r) => [r.item_id, [r.valuation_pool, Number(r.qty_scaled4), Number(r.unit_cost_agorot), Number(r.total_value_agorot)]]));
    expect(by[kit]).toEqual(['NON_BONDED', 0, 0, 0]);
    expect(by[x]).toEqual(['NON_BONDED', s4(4), 1_000, 4_000]);
    expect(by[y]).toEqual(['NON_BONDED', s4(9), 3_000, 27_000]);
  });

  it('#29 cut-off: NON_SALE_DELIVERY 200 is not unbilled; a 200 part-invoiced by 305 and part-returned by 210 shows the net; GRNI view = GRNI_CLEARING to the agora', async () => {
    const it29 = await newItem(DB, A);
    await opening(A, it29, 100, 1_000);
    const ns = await admin(A, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default)
       VALUES ($1,'200','NS200','NON_SALE_DELIVERY','NS',6,false) RETURNING id`, [A.tenantId])).rows[0]!.id);
    const nonSale = await doc(DB, { ...A, series: { ...A.series, '200': ns } }, { type: '200', date: '2026-05-02', lines: [{ item: it29, qty: 4, price: 3_000 }] });
    const dn = await doc(DB, A, { type: '200', date: '2026-05-03', lines: [{ item: it29, qty: 10, price: 3_333 }] });   // 33,330
    expect([nonSale.status, dn.status]).toEqual(['FINALIZED', 'FINALIZED']);
    const ub = async () => (await ro(A, (c) => c.query<{ document_id: string; delivered_qty_scaled4: string; billed_qty_scaled4: string; unbilled_qty_scaled4: string; unbilled_amount_agorot: string }>(
      `SELECT * FROM ledger.v_unbilled_deliveries WHERE item_id=$1 ORDER BY doc_date`, [it29]))).rows
      .map((r) => [r.document_id, Number(r.delivered_qty_scaled4), Number(r.billed_qty_scaled4), Number(r.unbilled_qty_scaled4), Number(r.unbilled_amount_agorot)]);
    expect(await ub()).toEqual([[dn.docId, s4(10), 0, s4(10), 33_330]]);
    await doc(DB, A, { type: '305', date: '2026-05-10', lines: [{ item: it29, qty: 6, price: 3_333 }],
      links: [{ line: 0, source: dn.lineIds[0]!, kind: 'FULFILLMENT', qty: 6 }] });
    expect(await ub()).toEqual([[dn.docId, s4(10), s4(6), s4(4), 13_332]]);
    const ret = await doc(DB, A, { type: '210', date: '2026-05-12', lines: [{ item: it29, qty: 1, price: 3_333 }],
      links: [{ line: 0, source: dn.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 1 }] });
    expect(ret.status).toBe('FINALIZED');
    expect(await ub()).toEqual([[dn.docId, s4(10), s4(7), s4(3), 9_999]]);
    // a draft invoice does not bill anything
    await doc(DB, A, { type: '305', date: '2026-05-13', finalize: false, lines: [{ item: it29, qty: 3, price: 3_333 }],
      links: [{ line: 0, source: dn.lineIds[0]!, kind: 'FULFILLMENT', qty: 3 }] });
    expect((await ub())[0]![3]).toBe(s4(3));

    // GRNI: receipts with awkward rounding, partial invoicing and a return
    const g1 = await newItem(DB, A); const g2 = await newItem(DB, A);
    const r1 = await doc(DB, A, { type: '600', date: '2026-05-04', lines: [{ item: g1, qty: 3, total: 10_000 }, { item: g2, qty: 7, total: 9_999 }] });
    await doc(DB, A, { type: '700', date: '2026-05-20', lines: [{ item: g1, qty: 1, total: 3_400 }],
      links: [{ line: 0, source: r1.lineIds[0]!, kind: 'FULFILLMENT', qty: 1 }] });             // clears round(10,000 / 3) = 3,333
    await doc(DB, A, { type: '700', date: '2026-05-21', lines: [{ item: g2, qty: 5, total: 7_000 }],
      links: [{ line: 0, source: r1.lineIds[1]!, kind: 'FULFILLMENT', qty: 5 }] });             // clears round(9,999 × 5 / 7) = 7,142
    await doc(DB, A, { type: '610', date: '2026-05-22', lines: [{ item: g1, qty: 1, total: 3_333 }] });
    const rows = (await ro(A, (c) => c.query<{ line_id: string; received_value_agorot: string; invoiced_value_agorot: string; unbilled_value_agorot: string }>(
      `SELECT line_id, received_value_agorot, invoiced_value_agorot, unbilled_value_agorot FROM ledger.v_grni_unbilled_receipts WHERE line_id = ANY($1)`,
      [r1.lineIds]))).rows;
    const byLine = Object.fromEntries(rows.map((r) => [r.line_id, [Number(r.received_value_agorot), Number(r.invoiced_value_agorot), Number(r.unbilled_value_agorot)]]));
    expect(byLine[r1.lineIds[0]!]).toEqual([10_000, 3_333, 6_667]);
    expect(byLine[r1.lineIds[1]!]).toEqual([9_999, 7_142, 2_857]);
    const total = Number((await ro(A, (c) => c.query<{ s: string }>(`SELECT COALESCE(sum(unbilled_value_agorot),0) s FROM ledger.v_grni_unbilled_receipts`))).rows[0]!.s);
    expect(total).toBe(-(await glBal(DB, A, A.r4Accounts.grni)));
  });
});
