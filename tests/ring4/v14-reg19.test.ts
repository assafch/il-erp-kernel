// Ring 4 v1.4 — REG-19 consumer protection (spec §5.2 #6, torture test §5.3 #50).
// 100% synthetic data. The label renderer (POST /v1/labels/hebrew-goods/render, "0 bytes of ZPL/PDF") is a gateway
// concern; here the database refuses the label row itself with CONSUMER_LABEL_SCHEMA_INVALID.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  expectPgError,
  Ring4TenantFixture,
  t3,
  withGuard,
  withR3,
} from './db-harness.js';
import { doc as packADoc, PackAFixture, seedPackA } from './pack-a-harness.js';

const TEST_DB = 'il_erp_ring4_v14_reg19_test';
let A: PackAFixture;
let B: PackAFixture;
let today: string;
let b2cList: string;
const item = {} as Record<'liquid' | 'bottle' | 'litre' | 'powder' | 'bulk' | 'tabs' | 'hygiene' | 'oldShrink', string>;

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
const one = async <T = any>(sql: string, params: unknown[] = [], tenantId?: string) =>
  admin(async (c) => (await c.query(sql, params)).rows[0] as T, tenantId);
const rpc = <T = unknown>(sql: string, params: unknown[], f: Ring4TenantFixture = A) =>
  t3(TEST_DB, f, async (c) => (await c.query<{ r: T }>(sql, params)).rows[0]!.r);
const days = (n: number) => { const d = new Date(`${today}T00:00:00Z`); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };

const LABEL = {
  product_name_he: 'נוזל ניקוי סינתטי', product_category: 'CLEANING', manufacturer_name_he: 'יצרן סינתטי',
  manufacturer_address_he: 'רחוב הדוגמה 1, עיר סינתטית', importer_name_he: 'יבואן סינתטי בע"מ', importer_address_he: 'רחוב הניסוי 2, עיר בדיה',
  country_of_origin_he: 'ארץ סינתטית', net_content_value: 750, net_content_unit: 'ML', ingredients_he: 'מים, חומר פעיל סינתטי',
  usage_instructions_he: 'לשימוש לפי ההוראות', storage_instructions_he: 'לאחסן במקום קריר', safety_warnings_he: 'להרחיק מהישג ידם של ילדים',
  unit_price_basis: 'PER_100ML',
};
const validate = (p: unknown, storage = false) =>
  one<{ e: string[] }>(`SELECT ledger.r4_validate_consumer_label($1::jsonb, $2) AS e`, [JSON.stringify(p), storage]).then((r) => r.e);
const putLabel = (itemId: string, p: unknown) => withGuard(TEST_DB, A.tenantId, (c) => c.query(
  `INSERT INTO ledger.item_consumer_labeling (tenant_id, item_id, hebrew_label_payload) VALUES ($1,$2,$3::jsonb)
   ON CONFLICT (tenant_id, item_id) DO UPDATE SET hebrew_label_payload = EXCLUDED.hebrew_label_payload`, [A.tenantId, itemId, JSON.stringify(p)]));
const price = (p: Record<string, unknown>) => rpc<string>(`SELECT ledger.r4_record_consumer_price($1, $2::jsonb) AS r`,
  [A.tenantId, JSON.stringify({ price_list_id: b2cList, ...p })]);
const shrink = (itemId: string, v: number, fmd: string) =>
  rpc<string>(`SELECT ledger.r4_record_net_content_change($1, $2, $3, $4::date) AS r`, [A.tenantId, itemId, v, fmd]);

/** A real 305 through Pack A (default warehouse W1, stock moved by the posting); 10 ₪ ex VAT per unit. */
async function sale(customerId: string, date: string, lines: [string, number][]): Promise<{ id: string; lineIds: string[] }> {
  const r = await packADoc(TEST_DB, A, { type: '305', date, customer: customerId, lines: lines.map(([item, qty]) => ({ item, qty, price: 1000 })) });
  return { id: r.docId, lineIds: r.lineIds };
}

beforeAll(async () => {
  await createFreshTestDatabase(TEST_DB);
  A = await seedPackA(TEST_DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'צרכנות סינתטית בע"מ' });
  B = await seedPackA(TEST_DB, { environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'צרכנות סנדבוקס בע"מ' });
  today = (await one<{ d: string }>(`SELECT current_date::text AS d`)).d;
  await admin(async (c) => {
    const mk = async (sku: string, v: number | null, unit: string | null, basis: string | null, extra = '') => (await c.query<{ id: string }>(
      `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, net_content_value, net_content_unit, unit_price_basis
         ${extra ? ', statutory_cancel_exception_kind' : ''})
       VALUES ($1,$2,$3,'STOCK',$4,$5,$6${extra ? ',$7' : ''}) RETURNING id`,
      [A.tenantId, sku, `מוצר סינתטי ${sku}`, v, unit, basis, ...(extra ? [extra] : [])])).rows[0]!.id;
    item.liquid = await mk('SYN-C-750ML', 750, 'ML', 'PER_100ML');
    item.bottle = await mk('SYN-C-BOTTLE', 750, 'ML', 'PER_100ML');
    item.litre = await mk('SYN-C-1500ML', 1.5, 'L', 'PER_1L');
    item.powder = await mk('SYN-C-500G', 500, 'G', 'PER_100G');
    item.bulk = await mk('SYN-C-2KG', 2, 'KG', 'PER_1KG');
    item.tabs = await mk('SYN-C-30TABS', 30, 'TABS', 'PER_UNIT');
    item.hygiene = await mk('SYN-C-HYG', 1, 'UNIT', 'PER_UNIT', 'OPENED_SEALED_HYGIENE');
    item.oldShrink = await mk('SYN-C-OLD', 1, 'L', 'PER_1L');
    b2cList = (await c.query<{ id: string }>(
      `INSERT INTO ledger.price_lists (tenant_id, price_list_code, price_list_name, list_kind, currency_code, prices_include_vat, effective_from, is_b2c_consumer)
       VALUES ($1,'SYN-B2C','מחירון צרכן סינתטי','SALES','ILS',true,'2026-01-01',true) RETURNING id`, [A.tenantId])).rows[0]!.id;
    for (const [id, micros] of [[item.liquid, 24_900_000], [item.litre, 19_900_000], [item.powder, 12_900_000], [item.bulk, 39_900_000],
                                [item.tabs, 45_900_000]] as const)
      await c.query(`INSERT INTO ledger.price_list_items (tenant_id, price_list_id, item_id, unit_price_micros) VALUES ($1,$2,$3,$4)`,
        [A.tenantId, b2cList, id, micros]);
  }, A.tenantId);
  // opening stock for the consumer sale (a real 800 receipt; no raw stock rows)
  await packADoc(TEST_DB, A, { type: '800', date: '2026-01-03', lines: [{ item: item.hygiene, qty: 1, price: 500 }, { item: item.tabs, qty: 30, price: 500 }] });
}, 180_000);

afterAll(async () => {
  await dropTestDatabase(TEST_DB);
});

describe('Ring 4 v1.4 — REG-19 consumer protection (#50)', () => {
  it('#50 a consumer price list in USD or without VAT is refused; ML + PER_100G is refused on the item', async () => {
    const ins = (ccy: string, incVat: boolean) => admin((c) => c.query(
      `INSERT INTO ledger.price_lists (tenant_id, price_list_code, price_list_name, list_kind, currency_code, prices_include_vat, effective_from, is_b2c_consumer)
       VALUES ($1,$2,'מחירון שגוי','SALES',$3,$4,'2026-01-01',true)`, [A.tenantId, `SYN-BAD-${ccy}-${incVat}`, ccy, incVat]), A.tenantId);
    await expectPgError(ins('USD', true), { code: '23514', msg: /price_lists_check|check constraint/ });
    await expectPgError(ins('ILS', false), { code: '23514', msg: /check constraint/ });
    await expectPgError(admin((c) => c.query(
      `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, net_content_value, net_content_unit, unit_price_basis)
       VALUES ($1,'SYN-C-BAD','פריט שגוי','STOCK',750,'ML','PER_100G')`, [A.tenantId]), A.tenantId), { code: '23514', msg: /items_check/ });
  });

  it('#50 IsraeliConsumerGoodsLabelV1: missing manufacturer name / address, missing storage on CLEANING, foreign key, blank, ML+PER_100G', async () => {
    expect(await validate(LABEL)).toEqual([]);
    const { manufacturer_name_he: _n, ...noName } = LABEL;
    expect(await validate(noName)).toEqual(['$.manufacturer_name_he: required']);
    const { manufacturer_address_he: _a, ...noAddr } = LABEL;
    expect(await validate(noAddr)).toEqual(['$.manufacturer_address_he: required']);
    const { storage_instructions_he: _s, ...noStorage } = LABEL;
    expect(await validate(noStorage)).toEqual(['$.storage_instructions_he: required for chemical / cleaning / cosmetic products']);
    expect(await validate({ ...noStorage, product_category: 'COSMETICS' })).toHaveLength(1);
    expect(await validate({ ...noStorage, product_category: 'GENERAL' })).toEqual([]);
    expect(await validate({ ...noStorage, product_category: 'GENERAL' }, true)).toHaveLength(1); // a #73 / #83 record forces it
    expect(await validate({ ...LABEL, storage_instructions_he: null })).toEqual(['$.storage_instructions_he: required for chemical / cleaning / cosmetic products']);
    expect(await validate({ ...LABEL, marketing_slogan_he: 'הכי טוב' })).toEqual(['$.marketing_slogan_he: additional property not allowed']);
    expect(await validate({ ...LABEL, manufacturer_name_he: ' ​ ' })).toEqual(['$.manufacturer_name_he: blank']);
    expect(await validate({ ...LABEL, unit_price_basis: 'PER_100G' })).toEqual(['$.unit_price_basis: PER_100G does not fit net_content_unit ML']);
    expect(await validate({ ...LABEL, net_content_value: 0 })).toEqual(['$.net_content_value: number in (0, 1000000] required']);
    // the #84 row itself is refused (the renderer never gets a payload, so 0 bytes are produced)
    await expectPgError(putLabel(item.liquid, noAddr), { code: '23514', msg: /CONSUMER_LABEL_SCHEMA_INVALID: \$\.manufacturer_address_he: required/ });
    await expectPgError(putLabel(item.liquid, { ...LABEL, net_content_value: 700 }), { code: '23514', msg: /differs from the item master/ });
    await putLabel(item.liquid, LABEL);
    // a #73 chemical record makes storage mandatory even for a GENERAL label
    await withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `INSERT INTO ledger.item_chemical_compliance (tenant_id, item_id, storage_incompatibility_group) VALUES ($1,$2,'GENERAL')`, [A.tenantId, item.bottle]));
    await expectPgError(putLabel(item.bottle, { ...noStorage, product_category: 'GENERAL' }), { code: '23514', msg: /storage_instructions_he: required/ });
  });

  it('#50 v_b2c_catalog_prices: consumer price + unit price for ML / L / G / KG / TABS, ROUND_HALF_UP to the agora', async () => {
    const rows = await rpc<any>(`SELECT json_agg(x ORDER BY x.internal_sku) AS r FROM ledger.v_b2c_catalog_prices($1) x`, [A.tenantId]);
    expect(rows.map((r: any) => [r.internal_sku, r.price_inc_vat_agorot, r.unit_price_basis, r.unit_price_agorot])).toEqual([
      ['SYN-C-1500ML', 1990, 'PER_1L', 1327],   // 1990 × 1000 / 1500 = 1326.67
      ['SYN-C-2KG', 3990, 'PER_1KG', 1995],
      ['SYN-C-30TABS', 4590, 'PER_UNIT', 153],
      ['SYN-C-500G', 1290, 'PER_100G', 258],
      ['SYN-C-750ML', 2490, 'PER_100ML', 332],   // 2490 × 100 / 750 = 332.0
    ]);
  });

  it('#50 #93 no fake discounts: SALE_PROMO needs 30-day regular history and must undercut its lowest; append-only; server-side lowest', async () => {
    await expectPgError(price({ item_id: item.powder, price_kind: 'SALE_PROMO', price_inc_vat_agorot: 990, effective_from: `${today}T08:00:00+02:00` }),
      { code: '23514', msg: /CONSUMER_DECEPTIVE_SALE_PRICE: promo 990 agorot vs lowest regular price of the prior 30 days none/ });
    // the classic fake: regular 19.90 for 40 days, "raised" to 29.90 yesterday, "sale" at 24.90 today
    await price({ item_id: item.liquid, price_kind: 'REGULAR', price_inc_vat_agorot: 1990, effective_from: `${days(-40)}T00:00:00+02:00` });
    await price({ item_id: item.liquid, price_kind: 'REGULAR', price_inc_vat_agorot: 2990, effective_from: `${days(-1)}T00:00:00+02:00` });
    await expectPgError(price({ item_id: item.liquid, price_kind: 'SALE_PROMO', price_inc_vat_agorot: 2490, effective_from: `${today}T08:00:00+02:00` }),
      { code: '23514', msg: /CONSUMER_DECEPTIVE_SALE_PRICE: promo 2490 agorot vs lowest regular price of the prior 30 days 1990/ });
    await expectPgError(price({ item_id: item.liquid, price_kind: 'SALE_PROMO', price_inc_vat_agorot: 1990, effective_from: `${today}T08:00:00+02:00` }),
      { code: '23514', msg: /CONSUMER_DECEPTIVE_SALE_PRICE/ });   // equal is not a discount
    const promo = await price({ item_id: item.liquid, price_kind: 'SALE_PROMO', price_inc_vat_agorot: 1890, effective_from: `${today}T00:00:00+02:00`,
                                prior_30d_lowest_regular_agorot: 999999 });
    const row = await one(`SELECT prior_30d_lowest_regular_agorot::int low, prior_regular_days_count n FROM ledger.consumer_price_history WHERE id = $1`, [promo]);
    expect(row.low).toBe(1990);            // the client's 999999 is ignored
    expect(row.n).toBeGreaterThanOrEqual(29); // calendar days with a regular price inside the 30-day window
    const cat = await rpc<any>(`SELECT row_to_json(x) AS r FROM ledger.v_b2c_catalog_prices($1, $2::timestamptz) x WHERE x.internal_sku = 'SYN-C-750ML'`,
      [A.tenantId, `${today}T12:00:00+02:00`]);
    expect(cat).toMatchObject({ price_source: 'PRICE_HISTORY', price_kind: 'SALE_PROMO', price_inc_vat_agorot: 1890, unit_price_agorot: 252,
                                prior_30d_lowest_regular_agorot: 1990, promo_is_lawful: true });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(`UPDATE ledger.consumer_price_history SET price_inc_vat_agorot = 1 WHERE id = $1`, [promo])),
      { code: '42501', msg: /R4_APPEND_ONLY/ });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(`DELETE FROM ledger.consumer_price_history WHERE id = $1`, [promo])),
      { code: '42501', msg: /R4_APPEND_ONLY/ });
    const b2b = await one<{ id: string }>(`INSERT INTO ledger.price_lists (tenant_id, price_list_code, price_list_name, list_kind, effective_from)
      VALUES ($1,'SYN-B2B','מחירון סיטונאי','SALES','2026-01-01') RETURNING id`, [A.tenantId], A.tenantId);
    await expectPgError(rpc(`SELECT ledger.r4_record_consumer_price($1, $2::jsonb) AS r`, [A.tenantId, JSON.stringify({ price_list_id: b2b.id,
      item_id: item.liquid, price_kind: 'REGULAR', price_inc_vat_agorot: 100, effective_from: `${today}T00:00:00+02:00` })]),
      { code: '23514', msg: /CONSUMER_PRICE_LIST_NOT_B2C/ });
  });

  it('#50 #85 shrinkflation: 6-month window anchored to first_market_date, FRONT banner injected, exact bps, "חדש" blocked', async () => {
    await expectPgError(admin((c) => c.query(`UPDATE ledger.items SET net_content_value = 700 WHERE id = $1`, [item.liquid]), A.tenantId),
      { code: '23514', msg: /SHRINKFLATION_FIRST_MARKET_DATE_REQUIRED/ });
    // tier 2 holds UPDATE on items: setting the RPC's session variables itself does not stand in for r4_record_net_content_change()
    await expectPgError(withR3(TEST_DB, 'il_erp_tier2_draft', A.tenantId, A.keys.u2, async (c) => {
      await c.query(`SELECT set_config('ledger.r4r_first_market_date', '2020-01-01', true)`);
      return c.query(`UPDATE ledger.items SET net_content_value = 700 WHERE id = $1`, [item.liquid]);
    }), { code: '23514', msg: /SHRINKFLATION_FIRST_MARKET_DATE_REQUIRED/ });
    const ev = await shrink(item.liquid, 700, days(-10));
    const e = await one(`SELECT old_net_content_scaled4::int o, new_net_content_scaled4::int n, net_content_unit u, disclosed_reduction_pct_bps bps,
      banner_placement b, first_market_date::text f, disclosure_until::text t, disclosure_text_he x FROM ledger.item_shrinkflation_events WHERE id = $1`, [ev]);
    const until = (await one<{ d: string }>(`SELECT (($1::date) + INTERVAL '6 months')::date::text d`, [days(-10)])).d;
    expect(e).toMatchObject({ o: 7_500_000, n: 7_000_000, u: 'ML', bps: 667, b: 'FRONT', f: days(-10), t: until });
    const itm = await one(`SELECT shrinkflation_disclosure_until::text u, previous_net_content_value::numeric p FROM ledger.items WHERE id = $1`, [item.liquid]);
    expect(itm).toEqual({ u: until, p: '750.000' });
    const lbl = await one(`SELECT hebrew_label_payload p FROM ledger.item_consumer_labeling WHERE item_id = $1`, [item.liquid]);
    expect(lbl.p).toMatchObject({ shrinkflation_banner_he: e.x, net_content_value: 700 });
    // "new" is forbidden in the claims and on the label while the window is open; the banner cannot be dropped
    await expectPgError(admin((c) => c.query(`UPDATE ledger.items SET label_marketing_claims = ARRAY['פורמולה חדשה'] WHERE id = $1`, [item.liquid]), A.tenantId),
      { code: '23514', msg: /SHRINKFLATION_NEW_CLAIM_FORBIDDEN/ });
    await expectPgError(putLabel(item.liquid, { ...LABEL, net_content_value: 700, shrinkflation_banner_he: e.x, product_name_he: 'נוזל ניקוי חדש!' }),
      { code: '23514', msg: /CONSUMER_LABEL_SCHEMA_INVALID: .*"חדש" is forbidden/ });
    await expectPgError(putLabel(item.liquid, { ...LABEL, net_content_value: 700 }), { code: '23514', msg: /shrinkflation_banner_he: FRONT disclosure required/ });
    await expectPgError(admin((c) => c.query(`UPDATE ledger.items SET shrinkflation_disclosure_until = current_date WHERE id = $1`, [item.liquid]), A.tenantId),
      { code: '23514', msg: /SHRINKFLATION_WINDOW_SHORTENED/ });
    // the window runs from the launch date, not from the edit date: launched 7 months ago -> already closed, "חדש" allowed
    await shrink(item.oldShrink, 0.9, days(-214));
    await admin((c) => c.query(`UPDATE ledger.items SET label_marketing_claims = ARRAY['חדש'] WHERE id = $1`, [item.oldShrink]), A.tenantId);
    // a replacement SKU in the same unit family with less content is a shrink too (L -> ML)
    const replacement = { internal_sku: 'SYN-C-1400ML', item_name: 'מוצר מחליף', net_content_value: 1400, net_content_unit: 'ML',
      unit_price_basis: 'PER_100ML', replaces_item_id: item.litre };
    // tier 2 holds INSERT on items, but without the RPC the launch date is missing
    await expectPgError(withR3(TEST_DB, 'il_erp_tier2_draft', A.tenantId, A.keys.u2, async (c) => {
      await c.query(`SELECT set_config('ledger.r4r_first_market_date', $1, true)`, [days(-3)]);
      return c.query(`INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, net_content_value, net_content_unit, unit_price_basis, replaces_item_id)
        VALUES ($1,'SYN-C-1400ML','מוצר מחליף','STOCK',1400,'ML','PER_100ML',$2)`, [A.tenantId, item.litre]);
    }), { code: '23514', msg: /SHRINKFLATION_FIRST_MARKET_DATE_REQUIRED/ });
    await t3(TEST_DB, A, (c) => c.query(`SELECT ledger.r4_register_replacement_item($1,$2::jsonb,$3::date)`, [A.tenantId, JSON.stringify(replacement), days(-3)]));
    const rep = await one(`SELECT e.replaced_item_id, e.old_net_content_scaled4::int o, e.new_net_content_scaled4::int n, e.disclosed_reduction_pct_bps bps
      FROM ledger.item_shrinkflation_events e JOIN ledger.items i ON i.id = e.item_id WHERE i.internal_sku = 'SYN-C-1400ML'`);
    expect(rep).toEqual({ replaced_item_id: item.litre, o: 15_000_000, n: 14_000_000, bps: 667 });
    // the #85 CHECKs: wrong bps, BACK banner, window shorter than 6 months
    const raw = (bps: number, banner: string, until2: string) => withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `INSERT INTO ledger.item_shrinkflation_events (tenant_id, item_id, old_net_content_scaled4, new_net_content_scaled4, net_content_unit,
         disclosed_reduction_pct_bps, first_market_date, banner_placement, disclosure_text_he, disclosure_until)
       VALUES ($1,$2,10000,9000,'ML',$3,'2026-06-01',$4,'שימו לב: התכולה הוקטנה',$5)`, [A.tenantId, item.tabs, bps, banner, until2]));
    await expectPgError(raw(999, 'FRONT', '2026-12-01'), { code: '23514' });
    await expectPgError(raw(1000, 'BACK', '2026-12-01'), { code: '23514' });
    await expectPgError(raw(1000, 'FRONT', '2026-11-30'), { code: '23514' });
    await raw(1000, 'FRONT', '2026-12-01');
  });

  it('#50 #92 cancellations: 14 days / 4 months, Asia/Jerusalem deadlines, fee caps, statutory exceptions, refund SLA', async () => {
    const s = await sale(A.customers.b2c, '2026-03-01', [[item.hygiene, 1], [item.tabs, 30]]);
    const deal = 30_000; // ₪300 incl. VAT
    let no = 0;
    const base = (p: Record<string, unknown> = {}) => ({ cancellation_no: `SYN-CN-${++no}`, source_document_id: s.id, customer_id: A.customers.b2c,
      sale_date: '2026-03-01', delivery_or_disclosure_date: '2026-03-02', cancellation_received_at: '2026-03-10T23:30:00Z',
      cancellation_reason_kind: 'REMORSE_NON_DEFECT', deal_total_inc_vat_agorot: deal, refund_amount_agorot: deal, ...p });
    const reg = (p: Record<string, unknown>) => rpc<string>(`SELECT ledger.r4_register_consumer_cancellation($1, $2::jsonb) AS r`, [A.tenantId, JSON.stringify(p)]);
    const decide = (id: string, st: string, p: Record<string, unknown> = {}) =>
      rpc(`SELECT ledger.r4_decide_consumer_cancellation($1, $2, $3, $4::jsonb) AS r`, [A.tenantId, id, st, JSON.stringify(p)]);

    // deadlines: statutory = delivery + 14; refund = received date in Asia/Jerusalem (23:30Z on 10.03 = 11.03 local) + 14
    const c1 = await reg(base({ cancellation_fee_agorot: 1500, refund_amount_agorot: deal - 1500 }));
    expect(await one(`SELECT statutory_cancel_deadline::text s, refund_deadline_date::text r FROM ledger.consumer_cancellation_requests WHERE id = $1`, [c1]))
      .toEqual({ s: '2026-03-16', r: '2026-03-25' });
    // remorse fee cap LEAST(5%, 100 ILS) = 15 ILS here; a defect carries no fee
    await expectPgError(reg(base({ cancellation_fee_agorot: 1501, refund_amount_agorot: deal - 1501 })), { code: '23514', msg: /CONSUMER_CANCEL_FEE_EXCEEDS_CAP/ });
    await expectPgError(reg(base({ cancellation_reason_kind: 'DEFECT_OR_NON_CONFORMITY', cancellation_fee_agorot: 100, refund_amount_agorot: deal - 100 })),
      { code: '23514' });
    // refund SLA: REFUNDED needs refund doc + payment ref + refunded_at on / before the refund deadline
    await decide(c1, 'APPROVED_PENDING_REFUND');
    await expectPgError(decide(c1, 'REFUNDED', { refund_doc_id: s.id, refunded_at: '2026-03-20T10:00:00+02:00' }),
      { code: '23514', msg: /CONSUMER_REFUND_EVIDENCE_OR_SLA/ });
    await expectPgError(decide(c1, 'REFUNDED', { refund_doc_id: s.id, refund_payment_ref: 'SYN-PAY-1', refunded_at: '2026-03-26T10:00:00+02:00' }),
      { code: '23514', msg: /CONSUMER_REFUND_EVIDENCE_OR_SLA/ });
    await decide(c1, 'REFUNDED', { refund_doc_id: s.id, refund_payment_ref: 'SYN-PAY-1', refunded_at: '2026-03-25T23:00:00+02:00' });
    await expectPgError(decide(c1, 'REJECTED', { refund_amount_agorot: 0, cancellation_fee_agorot: 0 }), { code: '42501', msg: /CONSUMER_CANCEL_TERMINAL/ });

    // late request: only REJECTED_OUT_OF_WINDOW, and with zero refund
    const late = { cancellation_received_at: '2026-03-16T22:30:00Z' }; // 17.03 local > 16.03
    await expectPgError(reg(base(late)), { code: '23514', msg: /CONSUMER_CANCEL_OUT_OF_WINDOW/ });
    await expectPgError(reg(base({ ...late, status: 'APPROVED_PENDING_REFUND' })), { code: '23514', msg: /CONSUMER_CANCEL_OUT_OF_WINDOW/ });
    await expectPgError(reg(base({ ...late, status: 'REJECTED_OUT_OF_WINDOW' })), { code: '23514' }); // refund > 0 on a rejection: CHECK
    await reg(base({ ...late, status: 'REJECTED_OUT_OF_WINDOW', refund_amount_agorot: 0 }));
    // 16.03 21:30Z = 16.03 23:30 local: the last minutes of the deadline day are still in time
    await reg(base({ cancellation_received_at: '2026-03-16T21:30:00Z' }));

    // extended 4-month window: conversation record + eligibility proof required; new immigrant within 5 years of aliyah
    const ext = { cancellation_window_kind: 'EXTENDED_4M', extended_eligibility_class: 'SENIOR_65_PLUS', cancellation_received_at: '2026-06-20T09:00:00Z' };
    await expectPgError(reg(base({ ...ext, eligibility_proof_attachment_id: '00000000-0000-4000-8000-0000000000b1' })),
      { code: '23514', msg: /CONSUMER_EXTENDED_WINDOW_EVIDENCE_REQUIRED/ });
    await expectPgError(reg(base({ ...ext, conversation_evidence_ref: 'SYN-CALL-1' })), { code: '23514', msg: /CONSUMER_EXTENDED_WINDOW_EVIDENCE_REQUIRED/ });
    const evid = { conversation_evidence_ref: 'SYN-CALL-1', eligibility_proof_attachment_id: '00000000-0000-4000-8000-0000000000b1' };
    const c4 = await reg(base({ ...ext, ...evid }));
    expect((await one(`SELECT statutory_cancel_deadline::text s, consumer_eligibility_class k FROM ledger.consumer_cancellation_requests WHERE id = $1`, [c4])))
      .toEqual({ s: '2026-07-02', k: 'SENIOR_65_PLUS_4M' });
    await expectPgError(reg(base({ ...ext, ...evid, extended_eligibility_class: 'NEW_IMMIGRANT', aliyah_date: '2021-02-28' })), { code: '23514' });
    await reg(base({ ...ext, ...evid, extended_eligibility_class: 'NEW_IMMIGRANT', aliyah_date: '2021-03-01' }));

    // statutory exception (opened sealed hygiene product), verified against the item on the sale line
    const exc = (p: Record<string, unknown>) => reg(base({ status: 'REJECTED_STATUTORY_EXCEPTION', refund_amount_agorot: 0,
      non_cancellable_exception: 'OPENED_SEALED_HYGIENE', product_statutory_cancel_exception_kind: 'OPENED_SEALED_HYGIENE',
      exception_evidence_ref: 'SYN-PHOTO-1', source_sale_line_id: s.lineIds[0], ...p }));
    await expectPgError(exc({ source_sale_line_id: null }), { code: '23514', msg: /CONSUMER_STATUTORY_EXCEPTION_UNVERIFIED/ });
    await expectPgError(exc({ source_sale_line_id: s.lineIds[1] }), { code: '23514', msg: /CONSUMER_STATUTORY_EXCEPTION_UNVERIFIED/ }); // tabs: no exception
    await expectPgError(exc({ non_cancellable_exception: 'PERISHABLE', product_statutory_cancel_exception_kind: 'PERISHABLE' }),
      { code: '23514', msg: /CONSUMER_STATUTORY_EXCEPTION_UNVERIFIED/ });
    await expectPgError(exc({ exception_evidence_ref: ' ​' }), { code: '23514', msg: /CONSUMER_STATUTORY_EXCEPTION_UNVERIFIED: .*evidence missing/ });
    await exc({});
    // not this customer's sale
    await expectPgError(reg(base({ customer_id: A.customers.b2b1 })), { code: '23514', msg: /CONSUMER_CANCEL_SOURCE_INVALID/ });
    // tier 3 cannot write #92 directly; tenant B cannot use A's RPC
    await expectPgError(t3(TEST_DB, A, (c) => c.query(`UPDATE ledger.consumer_cancellation_requests SET refund_amount_agorot = 1 WHERE id = $1`, [c4])),
      { code: '42501' });
    await expectPgError(t3(TEST_DB, B, (c) => c.query(`SELECT ledger.r4_register_consumer_cancellation($1, '{}'::jsonb)`, [A.tenantId])),
      { code: '42501', msg: /TENANT_CONTEXT_MISMATCH/ });
  });
});
