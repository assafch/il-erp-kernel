// Ring 4 v1.4 — REG-17 chemicals, Hebrew SDS, two-sided poison ledger, WMS segregation, hazardous-waste filing
// (spec §5.2 #4, torture test §5.3 #48). 100% synthetic data: permit numbers, UN rows, manifests and attachments are invented.
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  enablePack,
  dropTestDatabase,
  expectPgError,
  Ring4TenantFixture,
  t3,
  withGuard,
  withRole,
} from './db-harness.js';
import { doc as packADoc, PackAFixture, seedPackA } from './pack-a-harness.js';

const TEST_DB = 'il_erp_ring4_v14_reg17_test';
let A: PackAFixture;
let B: PackAFixture;
let today: string;
const item = {} as Record<'chem' | 'bio' | 'poison' | 'acid' | 'alk' | 'cleaner' | 'food', string>;
const wh = {} as Record<'gen' | 'acid' | 'alk' | 'food' | 'flam', string>;
let poisonB: string;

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
const rows = async <T = any>(sql: string, params: unknown[] = [], tenantId?: string) =>
  admin(async (c) => (await c.query(sql, params)).rows as T[], tenantId);
const guard = (sql: string, params: unknown[], f: Ring4TenantFixture = A) => withGuard(TEST_DB, f.tenantId, (c) => c.query(sql, params));
const rpc = <T = unknown>(sql: string, params: unknown[], f: Ring4TenantFixture = A) =>
  t3(TEST_DB, f, async (c) => (await c.query<{ r: T }>(sql, params)).rows[0]!.r);
const days = (n: number) => { const d = new Date(`${today}T00:00:00Z`); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };

const chem = (itemId: string, o: Record<string, unknown> = {}, f: Ring4TenantFixture = A) => {
  const row: Record<string, unknown> = { tenant_id: f.tenantId, item_id: itemId, ...o };
  const cols = Object.keys(row);
  return guard(`INSERT INTO ledger.item_chemical_compliance (${cols.join(',')}) VALUES (${cols.map((_, i) => `$${i + 1}`).join(',')})`,
    Object.values(row), f);
};
const chemState = (itemId: string) => one<{ sds_version_no: string | null; current_sds_language: string; sds_matches_current_formulation: boolean;
  hebrew_label_verified_for_sds_version: string | null }>(
  `SELECT sds_version_no, current_sds_language, sds_matches_current_formulation, hebrew_label_verified_for_sds_version
     FROM ledger.item_chemical_compliance WHERE item_id = $1`, [itemId], A.tenantId);
const registerSds = (itemId: string, version: string, language: string) => rpc<string>(`SELECT ledger.r4_register_sds_version($1,$2::jsonb) AS r`,
  [A.tenantId, JSON.stringify({ item_id: itemId, version_no: version, version_date: '2026-02-01', language, file_attachment_id: randomUUID(),
    file_sha256_hex: 'ab'.repeat(32), clp_diff_summary: 'שינוי סינתטי' })]);
const verifySds = (id: string) => rpc(`SELECT ledger.r4_verify_sds_hebrew_label($1,$2) AS r`, [A.tenantId, id]);
const release = (itemId: string) => rpc(`SELECT ledger.r4_check_chemical_release($1,$2) AS r`, [A.tenantId, itemId]);
const labelRender = (itemId: string) => rpc(`SELECT ledger.r4_check_chemical_label_render($1,$2) AS r`, [A.tenantId, itemId]);
const headroom = (itemId: string, delta: number) => rpc<any>(`SELECT ledger.check_poison_permit_headroom($1,$2,$3) AS r`, [A.tenantId, itemId, delta]);

// documents go through Pack A (draft as U1, finalize_document): the default warehouse W1 and real stock are required
async function doc(type: '305' | '500' | '600' | '700', party: { customerId?: string; supplierId?: string }, lines: [string, number, string?][],
                   f: PackAFixture = A): Promise<string> {
  return (await packADoc(TEST_DB, f, { type, date: '2026-03-10', customer: party.customerId ?? null, supplier: party.supplierId ?? null,
    lines: lines.map(([item, qty, importCase]) => ({ item, qty, price: 10, importCase: importCase ?? null })) })).docId;
}
// stock arrives through a real Pack A receipt (800 opening / general in): movement, layer and balance written by the posting
const receive = (itemId: string, whId: string, qty: number, type: '800' | '820' = '800', date = '2026-01-03') =>
  packADoc(TEST_DB, A, { type, date, lines: [{ item: itemId, qty, price: 10, wh: whId }] });
const setSupplierPermit = (no: string | null, until: string | null) => admin((c) => c.query(
  `UPDATE ledger.suppliers SET poison_permit_number = $2, poison_permit_valid_until = $3 WHERE id = $1`, [A.suppliers.foreign1, no, until]), A.tenantId);
const setCustomerPermit = (no: string | null, until: string | null) => admin((c) => c.query(
  `UPDATE ledger.customers SET poison_permit_number = $2, poison_permit_valid_until = $3 WHERE id = $1`, [A.customers.b2b1, no, until]), A.tenantId);

beforeAll(async () => {
  await createFreshTestDatabase(TEST_DB);
  A = await seedPackA(TEST_DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'כימיה סינתטית בע"מ' });
  B = await seedPackA(TEST_DB, { environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'כימיה סנדבוקס בע"מ' });
  today = (await one<{ d: string }>(`SELECT current_date::text AS d`)).d;
  await admin(async (c) => {
    for (const k of Object.keys({ chem: 0, bio: 0, poison: 0, acid: 0, alk: 0, cleaner: 0, food: 0 }) as (keyof typeof item)[])
      item[k] = (await c.query<{ id: string }>(
        `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, unit_weight_grams) VALUES ($1,$2,$3,'STOCK',1000) RETURNING id`,
        [A.tenantId, `SYN-CHEM-${k.toUpperCase()}`, `חומר סינתטי ${k}`])).rows[0]!.id;
    for (const [k, zone] of [['gen', 'GENERAL'], ['acid', 'ACID'], ['alk', 'ALKALI_BLEACH'], ['food', 'FOOD'], ['flam', 'FLAMMABLE']] as const)
      wh[k] = (await c.query<{ id: string }>(`INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind, storage_zone_group)
         VALUES ($1,$2,'מחסן סינתטי','REGULAR',$3) RETURNING id`, [A.tenantId, `SYN-WH-${k.toUpperCase()}`, zone])).rows[0]!.id;
    await c.query(`INSERT INTO ledger.customer_addresses (tenant_id, customer_id, address_kind, street, house_no, city, country_code, is_default)
       VALUES ($1,$2,'SHIPPING','רחוב הבדיקה','7','עיר סינתטית','IL',true)`, [A.tenantId, A.customers.b2b1]);
  }, A.tenantId);
  poisonB = await admin(async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, unit_weight_grams) VALUES ($1,'SYN-CHEM-PB','רעל סינתטי B','STOCK',500) RETURNING id`,
    [B.tenantId])).rows[0]!.id, B.tenantId);
  // opening stock for the sales below (before any chemical-compliance row exists)
  await receive(item.chem, A.pa.wh.main, 5);
}, 180_000);

afterAll(async () => {
  await dropTestDatabase(TEST_DB);
});

describe('Ring 4 v1.4 — REG-17 chemicals and poisons (#48)', () => {
  it('#48 biocide without BPR refused; a stale SDS is storable; release/label gate fail-closed until the Hebrew label is VERIFIED', async () => {
    await expectPgError(chem(item.bio, { is_biocide: true }), { code: '23514', msg: /CHEM_BIOCIDE_BPR_MISSING/ });
    await expectPgError(chem(item.bio, { is_biocide: true, biocide_bpr_approval_no: '  ' }), { code: '23514', msg: /CHEM_BIOCIDE_BPR_MISSING/ });
    await chem(item.bio, { is_biocide: true, biocide_bpr_approval_no: 'SYN-BPR-0001' });

    // stale state is storable (no CHECK forcing true); the gate refuses
    await chem(item.chem, { is_hazardous_chemical: true, sds_matches_current_formulation: false, clp_hazard_pictograms: ['GHS05'] });
    await expectPgError(release(item.chem), { code: '23514', msg: /CHEM_SDS_MISSING_OR_STALE: SYN-CHEM-CHEM has no SDS on file/ });
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.chem, 1]]), { code: '23514', msg: /CHEM_SDS_MISSING_OR_STALE/ });
    // the verified state cannot be claimed by hand
    await expectPgError(guard(`UPDATE ledger.item_chemical_compliance SET sds_matches_current_formulation = true WHERE item_id = $1`, [item.chem]),
      { code: '23514', msg: /CHEM_HEBREW_LABEL_UNVERIFIED/ });

    // an English SDS: current but not Hebrew, and it can never be verified for the Hebrew label
    const en = await registerSds(item.chem, '1.0', 'en');
    expect(await chemState(item.chem)).toEqual({ sds_version_no: '1.0', current_sds_language: 'en', sds_matches_current_formulation: false,
      hebrew_label_verified_for_sds_version: null });
    await expectPgError(release(item.chem), { code: '23514', msg: /CHEM_SDS_NOT_HEBREW: SYN-CHEM-CHEM current SDS 1.0 is in en/ });
    await expectPgError(verifySds(en), { code: '23514', msg: /CHEM_SDS_NOT_HEBREW/ });

    // a Hebrew SDS: the SI 2302 task is open until VERIFIED
    const he = await registerSds(item.chem, '2.0', 'he');
    await expectPgError(release(item.chem), { code: '23514', msg: /CHEM_HEBREW_LABEL_UNVERIFIED: SYN-CHEM-CHEM Hebrew label not verified for SDS 2.0/ });
    await expectPgError(labelRender(item.chem), { code: '23514', msg: /CHEM_HEBREW_LABEL_UNVERIFIED/ });
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.chem, 1]]), { code: '23514', msg: /CHEM_HEBREW_LABEL_UNVERIFIED/ });
    const events = await rows<{ event_type: string }>(`SELECT event_type FROM ledger.audit_events WHERE tenant_id = $1 AND entity_id = $2 ORDER BY event_seq`,
      [A.tenantId, he], A.tenantId);
    expect(events.map((e) => e.event_type)).toEqual(['SDS_VERSION_UPDATED', 'CHEM_HEBREW_LABEL_TASK_OPENED']);
    await verifySds(he);
    expect(await chemState(item.chem)).toEqual({ sds_version_no: '2.0', current_sds_language: 'he', sds_matches_current_formulation: true,
      hebrew_label_verified_for_sds_version: '2.0' });
    await release(item.chem);
    await labelRender(item.chem);
    const sold = await doc('305', { customerId: A.customers.b2b1 }, [[item.chem, 1]]);
    expect((await one<{ status: string }>(`SELECT status FROM ledger.documents WHERE id = $1`, [sold], A.tenantId)).status).toBe('FINALIZED');

    // a formulation change (#71) makes the SDS stale again
    const file = (await withGuard(TEST_DB, A.tenantId, (c) => c.query<{ id: string }>(
      `INSERT INTO ledger.product_compliance_files (tenant_id, item_id, import_group, compliance_route, importer_declaration_kind,
         importer_declaration_attachment_id, manufacturer_name, manufacturer_address, manufacturer_contact, origin_country_code,
         hebrew_label_attachment_id, valid_from) VALUES ($1,$2,3,'TRADITIONAL_DECLARATION','2V_A',$3,'Synthetic','Addr 1','qa@synthetic.invalid','DE',$4,'2026-01-01')
       RETURNING id`, [A.tenantId, item.chem, randomUUID(), randomUUID()]))).rows[0]!.id;
    await guard(`UPDATE ledger.product_compliance_files SET formulation_version = 'v2' WHERE id = $1`, [file]);
    expect(await chemState(item.chem)).toMatchObject({ sds_matches_current_formulation: false, hebrew_label_verified_for_sds_version: null });
    await expectPgError(release(item.chem), { code: '23514', msg: /CHEM_SDS_MISSING_OR_STALE: SYN-CHEM-CHEM SDS 2.0 no longer matches/ });

    // #74 is append-only (only the review transition is an update)
    await expectPgError(guard(`UPDATE ledger.item_sds_versions SET version_no = '9.9' WHERE id = $1`, [he]), { code: '42501', msg: /R4_APPEND_ONLY/ });
    await expectPgError(guard(`DELETE FROM ledger.item_sds_versions WHERE id = $1`, [en]), { code: '42501', msg: /R4_APPEND_ONLY/ });
    // a non-hazardous biocide with its BPR number renders
    await labelRender(item.bio);
  });

  it('#48 poison: supplier and customer permits on both sides, headroom counts on-hand + open POs', async () => {
    await chem(item.poison, { poison_permit_required: true, poison_class: 'B', un_number: 'SYN-1791' });
    const permit = (await withGuard(TEST_DB, A.tenantId, (c) => c.query<{ id: string }>(
      `INSERT INTO ledger.tenant_poison_permits (tenant_id, permit_no, permit_class, licensing_regime, valid_from, valid_until, moep_district)
       VALUES ($1,'SYN-PERMIT-77','B','INTEGRATED_2027','2026-01-01',$2,'מחוז סינתטי') RETURNING id`, [A.tenantId, days(365)]))).rows[0]!.id;
    await guard(`INSERT INTO ledger.tenant_poison_permit_limits (tenant_id, permit_id, un_number, substance_name_he, max_warehouse_qty_kg, alert_threshold_pct)
       VALUES ($1,$2,'SYN-1791','חומר רעיל סינתטי',100,80)`, [A.tenantId, permit]);

    // purchase side: no permit / expired permit on the supplier
    await expectPgError(doc('500', { supplierId: A.suppliers.foreign1 }, [[item.poison, 60]]),
      { code: '23514', msg: /POISON_SUPPLIER_PERMIT_INVALID: SYN-CHEM-POISON .*got <NULL>/ });
    await setSupplierPermit('SYN-SUP-PERMIT', '2026-03-09');
    await expectPgError(doc('500', { supplierId: A.suppliers.foreign1 }, [[item.poison, 60]]),
      { code: '23514', msg: /POISON_SUPPLIER_PERMIT_INVALID: .*valid on 2026-03-10 .*valid until 2026-03-09/ });
    await setSupplierPermit('SYN-SUP-PERMIT', '2026-12-31');
    const po1 = await doc('500', { supplierId: A.suppliers.foreign1 }, [[item.poison, 60]]);

    // 60 kg open on PO; +50 more would be 110 > 100 — refused, including the PO still in the pipe
    expect(await headroom(item.poison, 0)).toMatchObject({ open_po_kg: 60, on_hand_kg: 0, in_transit_kg: 0, max_warehouse_qty_kg: 100,
      utilization_pct: 60, severity: 'OK', permit_no: 'SYN-PERMIT-77' });
    await expectPgError(doc('500', { supplierId: A.suppliers.foreign1 }, [[item.poison, 50]]),
      { code: '23514', msg: /POISON_PERMIT_HEADROOM_EXCEEDED: SYN-CHEM-POISON would reach 110(\.000)? kg .* over the 100(\.000)? kg cap of permit SYN-PERMIT-77/ });
    await receive(item.poison, A.pa.wh.main, 25);
    expect(await headroom(item.poison, 10)).toMatchObject({ on_hand_kg: 25, open_po_kg: 60, utilization_pct: 95, severity: 'WARN_THRESHOLD_BREACHED' });
    await expectPgError(headroom(item.poison, 15.001), { code: '23514', msg: /POISON_PERMIT_HEADROOM_EXCEEDED: .*100.001 kg/ });
    expect(await headroom(item.poison, 15)).toMatchObject({ utilization_pct: 100 });

    // GRN against the PO: the link releases the open PO quantity, the receipt itself is the delta
    const poLine = (await one<{ id: string }>(`SELECT id FROM ledger.document_lines WHERE document_id = $1`, [po1], A.tenantId)).id;
    const grn = (await packADoc(TEST_DB, A, { type: '600', date: '2026-03-10', supplier: A.suppliers.foreign1,
      lines: [{ item: item.poison, qty: 60, price: 10 }], links: [{ line: 0, source: poLine, kind: 'FULFILLMENT', qty: 60 }] })).docId;
    // the receipt is real stock now: 60 kg leave the open PO and land on hand, the total does not move
    expect(await headroom(item.poison, 0)).toMatchObject({ open_po_kg: 0, on_hand_kg: 85, in_transit_kg: 0, on_hand_plus_in_transit_kg: 85 });

    // sale side: the customer needs a permit valid on the document date
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.poison, 5]]),
      { code: '23514', msg: /POISON_CUSTOMER_PERMIT_INVALID: SYN-CHEM-POISON needs a customer poison permit valid on 2026-03-10/ });
    await setCustomerPermit('SYN-CUST-PERMIT', '2026-03-01');
    await expectPgError(doc('305', { customerId: A.customers.b2b1 }, [[item.poison, 5]]), { code: '23514', msg: /POISON_CUSTOMER_PERMIT_INVALID/ });
    await setCustomerPermit('SYN-CUST-PERMIT', '2026-12-31');
    const sale = await doc('305', { customerId: A.customers.b2b1 }, [[item.poison, 5]]);

    // the ledger: one PURCHASE_RECEIPT from the GRN, one SALE_DISPATCH, gap-free entry_seq, full counterparty details
    const led = await rows(`SELECT entry_seq::int AS seq, tx_kind, document_id, qty_kg::text AS kg, counterparty_kind, counterparty_name,
        counterparty_address, counterparty_poison_permit_no, counterparty_permit_valid_until::text AS until
        FROM ledger.poison_ledger WHERE tenant_id = $1 ORDER BY entry_seq`, [A.tenantId], A.tenantId);
    expect(led).toEqual([
      { seq: 1, tx_kind: 'PURCHASE_RECEIPT', document_id: grn, kg: '60.000', counterparty_kind: 'SUPPLIER', counterparty_name: expect.any(String),
        counterparty_address: 'הרצל 5, תל אביב', counterparty_poison_permit_no: 'SYN-SUP-PERMIT', until: '2026-12-31' },
      { seq: 2, tx_kind: 'SALE_DISPATCH', document_id: sale, kg: '5.000', counterparty_kind: 'CUSTOMER', counterparty_name: expect.any(String),
        counterparty_address: expect.stringMatching(/\S/), counterparty_poison_permit_no: 'SYN-CUST-PERMIT', until: '2026-12-31' },
    ]);
    // idempotent: a second post of the same document adds nothing; the PO (500) never posts to the ledger
    expect(await rpc<number>(`SELECT ledger.r4_post_poison_ledger_for_document($1,$2) AS r`, [A.tenantId, sale])).toBe(0);
    expect(await rpc<number>(`SELECT ledger.r4_post_poison_ledger_for_document($1,$2) AS r`, [A.tenantId, po1])).toBe(0);
    // append-only, and a SUPPLIER/CUSTOMER row without name/address/permit is refused by CHECK
    await expectPgError(guard(`UPDATE ledger.poison_ledger SET qty_kg = 1 WHERE tenant_id = $1`, [A.tenantId]), { code: '42501', msg: /R4_APPEND_ONLY/ });
    await expectPgError(guard(`DELETE FROM ledger.poison_ledger WHERE tenant_id = $1`, [A.tenantId]), { code: '42501', msg: /R4_APPEND_ONLY/ });
    await expectPgError(guard(`INSERT INTO ledger.poison_ledger (tenant_id, entry_seq, tx_date, tx_kind, document_id, item_id, substance_description, qty_kg,
       intended_use, counterparty_kind, counterparty_id, counterparty_name, counterparty_address, counterparty_poison_permit_no)
       VALUES ($1,99,'2026-03-10','SALE_DISPATCH',$2,$3,'רעל',1,'בדיקה','CUSTOMER',$4,'לקוח',' ',NULL)`, [A.tenantId, sale, item.poison, A.customers.b2b1]),
      { code: '23514', msg: /poison_ledger_check/ });
    // a guard-level insert takes the next gap-free number, whatever entry_seq it claims
    await guard(`INSERT INTO ledger.poison_ledger (tenant_id, entry_seq, tx_date, tx_kind, document_id, item_id, substance_description, qty_kg,
       intended_use, counterparty_kind) VALUES ($1,999,'2026-03-11','TRANSFER',$2,$3,'רעל',1,'העברה','INTERNAL')`, [A.tenantId, sale, item.poison]);
    expect((await one<{ m: number }>(`SELECT max(entry_seq)::int AS m FROM ledger.poison_ledger WHERE tenant_id = $1`, [A.tenantId], A.tenantId)).m).toBe(3);
    // B's counter is its own; B sees none of A's rows
    expect(await t3(TEST_DB, B, async (c) => (await c.query(`SELECT count(*)::int AS n FROM ledger.poison_ledger`)).rows[0]!.n)).toBe(0);
    await chem(poisonB, { poison_permit_required: true, poison_class: 'C' }, B);
    await expectPgError(rpc(`SELECT ledger.check_poison_permit_headroom($1,$2,1) AS r`, [B.tenantId, poisonB], B),
      { code: '23514', msg: /POISON_TENANT_PERMIT_MISSING/ });
  });

  it('#48 poison headroom counts in-transit import cases (0093): a case PO moves from open PO to in transit, never both, and the cap holds', async () => {
    await enablePack(TEST_DB, A, 'PACK_IMPORT_LANDED_COST');
    // imported goods need a compliance file (0093 readiness); the poison is filed so the import-side gates pass
    await guard(`INSERT INTO ledger.product_compliance_files (tenant_id, item_id, import_group, compliance_route, importer_declaration_kind,
       importer_declaration_attachment_id, manufacturer_name, manufacturer_address, manufacturer_contact, origin_country_code,
       hebrew_label_attachment_id, valid_from) VALUES ($1,$2,3,'TRADITIONAL_DECLARATION','2V_A',$3,'Synthetic','Addr 1','qa@synthetic.invalid','DE',$4,'2026-01-01')`,
      [A.tenantId, item.poison, randomUUID(), randomUUID()]);
    // 85 received - 5 sold = 80 kg on hand
    expect(await headroom(item.poison, 0)).toMatchObject({ on_hand_kg: 80, open_po_kg: 0, in_transit_kg: 0, on_hand_plus_in_transit_kg: 80 });
    const ic = (await withGuard(TEST_DB, A.tenantId, (c) => c.query<{ id: string }>(
      `INSERT INTO ledger.import_cases (tenant_id, import_no, supplier_id, incoterms, origin_country_code, currency_code, destination_warehouse_id, created_by)
       VALUES ($1,'SYN-IMP-POISON',$2,'FOB','DE','ILS',$3,$4) RETURNING id`, [A.tenantId, A.suppliers.foreign1, A.pa.wh.main, A.ownerId]))).rows[0]!.id;
    await doc('500', { supplierId: A.suppliers.foreign1 }, [[item.poison, 15, ic]]);
    // DRAFT case: the PO is an ordinary open PO
    expect(await headroom(item.poison, 0)).toMatchObject({ open_po_kg: 15, in_transit_kg: 0, on_hand_plus_in_transit_kg: 95 });
    await withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) => c.query(
      `UPDATE ledger.import_cases SET transport_doc_kind = 'BL', transport_doc_no = 'BL-SYN-POISON', bl_awb_attachment_id = $3
        WHERE tenant_id = $1 AND id = $2`, [A.tenantId, ic, randomUUID()]));
    await withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) => c.query(
      `UPDATE ledger.import_cases SET status = 'IN_TRANSIT' WHERE tenant_id = $1 AND id = $2`, [A.tenantId, ic]));
    // on the water: the same 15 kg are counted once, as in transit
    expect(await headroom(item.poison, 0)).toMatchObject({ on_hand_kg: 80, open_po_kg: 0, in_transit_kg: 15, on_hand_plus_in_transit_kg: 95,
      severity: 'WARN_THRESHOLD_BREACHED' });
    // a new PO that would take on hand + in transit over the cap is refused at finalize(500)
    await expectPgError(doc('500', { supplierId: A.suppliers.foreign1 }, [[item.poison, 6]]),
      { code: '23514', msg: /POISON_PERMIT_HEADROOM_EXCEEDED: SYN-CHEM-POISON would reach 101(\.000)? kg .* over the 100(\.000)? kg cap/ });
    // the supplier invoice (700) on the case supersedes the case PO quantity: 14 kg invoiced -> 14 in transit, not 15 and not 29
    // BH-30: the foreign supplier has no Israeli VAT id, so its invoice carries no Israeli VAT (no T fact)
    const in0Foreign = (await one<{ id: string }>(
      `INSERT INTO ledger.vat_rules (tenant_id, rule_code, description, direction, effective_from, statutory_rate_bps,
         deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, default_input_category)
       VALUES ($1,'IN_0_FOREIGN','ספק חוץ ללא מע"מ','INPUT','2024-01-01',0,1,1,false,NULL,'OTHER') RETURNING id`, [A.tenantId])).id;
    await packADoc(TEST_DB, A, { type: '700', date: '2026-03-10', supplier: A.suppliers.foreign1, vatRule: in0Foreign,
      lines: [{ item: item.poison, qty: 14, price: 10, importCase: ic }] });
    expect(await headroom(item.poison, 0)).toMatchObject({ on_hand_kg: 80, open_po_kg: 0, in_transit_kg: 14, on_hand_plus_in_transit_kg: 94 });
    await doc('500', { supplierId: A.suppliers.foreign1 }, [[item.poison, 6]]);
    expect(await headroom(item.poison, 0)).toMatchObject({ open_po_kg: 6, in_transit_kg: 14, on_hand_plus_in_transit_kg: 100, utilization_pct: 100 });
    await expectPgError(headroom(item.poison, 0.001), { code: '23514', msg: /POISON_PERMIT_HEADROOM_EXCEEDED: .*100.001 kg/ });
  });

  it('#48 WMS: acid/alkali, chemicals out of FOOD, food out of chemical zones, co-storage, and zone changes with stock inside', async () => {
    await chem(item.acid, { storage_incompatibility_group: 'ACID' });
    await chem(item.alk, { storage_incompatibility_group: 'ALKALI_BLEACH' });
    await chem(item.food, { storage_incompatibility_group: 'FOOD' });
    await withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `INSERT INTO ledger.product_compliance_files (tenant_id, item_id, import_group, compliance_route, product_category, importer_declaration_kind,
         importer_declaration_attachment_id, manufacturer_name, manufacturer_address, manufacturer_contact, origin_country_code,
         hebrew_label_attachment_id, valid_from) VALUES ($1,$2,3,'TRADITIONAL_DECLARATION','CLEANING','2V_A',$3,'Synthetic','Addr 1','qa@synthetic.invalid','DE',$4,'2026-01-01')`,
      [A.tenantId, item.cleaner, randomUUID(), randomUUID()]));
    const W = { code: '23514' };
    await expectPgError(receive(item.acid, wh.alk, 1), { ...W, msg: /WMS_SEGREGATION_VIOLATION: .*\(ACID\) cannot be stored in SYN-WH-ALK .*ACID_ALKALI_BLEACH/ });
    await expectPgError(receive(item.alk, wh.acid, 1), { ...W, msg: /ACID_ALKALI_BLEACH/ });
    await expectPgError(receive(item.acid, wh.food, 1), { ...W, msg: /CHEMICAL_IN_FOOD_ZONE/ });
    await expectPgError(receive(item.cleaner, wh.food, 1), { ...W, msg: /\(GENERAL\) cannot be stored in SYN-WH-FOOD .*CHEMICAL_IN_FOOD_ZONE/ });
    for (const z of [wh.acid, wh.alk, wh.flam])
      await expectPgError(receive(item.food, z, 1), { ...W, msg: /FOOD_IN_CHEMICAL_ZONE/ });
    await receive(item.food, wh.food, 3);
    await receive(item.acid, wh.acid, 2);
    await receive(item.acid, wh.gen, 2);
    await expectPgError(receive(item.alk, wh.gen, 1), { ...W, msg: /ACID_ALKALI_BLEACH_CO_STORAGE with SYN-CHEM-ACID/ });
    await receive(item.cleaner, wh.gen, 1);

    // zone change with incompatible stock inside: warehouse_locations (checked against its warehouse's stock) and warehouses
    const loc = (await withGuard(TEST_DB, A.tenantId, (c) => c.query<{ id: string }>(
      `INSERT INTO ledger.warehouse_locations (tenant_id, warehouse_id, location_code) VALUES ($1,$2,'A-01') RETURNING id`, [A.tenantId, wh.gen]))).rows[0]!.id;
    await expectPgError(guard(`UPDATE ledger.warehouse_locations SET storage_zone_group = 'FOOD' WHERE id = $1`, [loc]),
      { ...W, msg: /WMS_INCOMPATIBLE_STOCK_IN_LOCATION: warehouse_locations still holds SYN-CHEM-(ACID|CLEANER) \(CHEMICAL_IN_FOOD_ZONE\)/ });
    await expectPgError(guard(`UPDATE ledger.warehouse_locations SET storage_zone_group = 'ALKALI_BLEACH' WHERE id = $1`, [loc]),
      { ...W, msg: /WMS_INCOMPATIBLE_STOCK_IN_LOCATION: .*SYN-CHEM-ACID \(ACID_ALKALI_BLEACH\)/ });
    await expectPgError(guard(`UPDATE ledger.warehouses SET storage_zone_group = 'FLAMMABLE' WHERE id = $1`, [wh.food]),
      { ...W, msg: /WMS_INCOMPATIBLE_STOCK_IN_LOCATION: warehouses still holds SYN-CHEM-FOOD \(FOOD_IN_CHEMICAL_ZONE\)/ });
    await expectPgError(guard(`UPDATE ledger.warehouses SET incompatible_with_groups = '{FOOD}' WHERE id = $1`, [wh.food]),
      { ...W, msg: /ZONE_EXCLUDES_GROUP/ });
    // once the stock is gone the zone may change
    await receive(item.food, wh.food, 3, '820', '2026-01-04');
    expect((await one<{ n: number }>(`SELECT count(*)::int AS n FROM ledger.inventory_stock_balances WHERE warehouse_id = $1 AND on_hand_qty_scaled4 <> 0`,
      [wh.food], A.tenantId)).n).toBe(0);
    await guard(`UPDATE ledger.warehouses SET storage_zone_group = 'FLAMMABLE' WHERE id = $1`, [wh.food]);
    // a zero balance coming back to life in an incompatible zone is caught too
    await expectPgError(receive(item.food, wh.food, 1, '800', '2026-01-05'), { ...W, msg: /FOOD_IN_CHEMICAL_ZONE/ });
  });

  it('#48 hazardous waste annual filing: due 31 March, 100% of posted hazardous disposals, receipt before SUBMITTED, frozen after', async () => {
    await expectPgError(guard(`INSERT INTO ledger.hazardous_waste_annual_filings (tenant_id, tax_year, reporting_period_from, reporting_period_to, due_date,
       moep_payload_jsonb, disposal_order_ids, total_hazardous_weight_kg) VALUES ($1,2026,'2026-01-01','2026-12-31','2027-04-30','{}','{}',0)`, [A.tenantId]),
      { code: '23514', msg: /hazardous_waste_annual_filings_check1/ });
    let n = 0;
    const disposal = async (date: string, hazardous: boolean, kg: number | null, status: 'POSTED' | 'DRAFT' = 'POSTED') =>
      (await withGuard(TEST_DB, A.tenantId, (c) => c.query<{ id: string }>(
        `INSERT INTO ledger.inventory_disposal_orders (tenant_id, disposal_no, warehouse_id, disposal_date, reason_code, witness_names, status, created_by,
           posted_by, posted_at, is_hazardous_waste, moep_waste_manifest_no, licensed_disposal_facility_name, disposal_facility_permit_no, total_hazardous_weight_kg)
         VALUES ($1,$2,$3,$4,'EXPIRED','עד סינתטי א, עד סינתטי ב',$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
        [A.tenantId, `SYN-DSP-${++n}`, wh.gen, date, status, A.ownerId, status === 'POSTED' ? A.ownerId : null, status === 'POSTED' ? '2026-06-01T10:00:00Z' : null,
         hazardous, hazardous ? `SYN-MAN-${n}` : null, hazardous ? 'מתקן סינתטי מורשה' : null, hazardous ? `SYN-FAC-${n}` : null, kg]))).rows[0]!.id;
    const d1 = await disposal('2026-02-10', true, 120.5);
    const d2 = await disposal('2026-07-01', true, 292);
    await disposal('2026-05-05', false, null);           // not hazardous
    await disposal('2026-08-08', true, 50, 'DRAFT');     // not posted
    await disposal('2025-12-31', true, 77);              // other year

    // a hand-built filing that misses one disposal, or misstates the weight, is refused
    const ins = (ids: string[], kg: number) => guard(`INSERT INTO ledger.hazardous_waste_annual_filings (tenant_id, tax_year, reporting_period_from,
       reporting_period_to, due_date, status, moep_payload_jsonb, disposal_order_ids, total_hazardous_weight_kg)
       VALUES ($1,2026,'2026-01-01','2026-12-31','2027-03-31','VALIDATED','{}',$2::uuid[],$3)`, [A.tenantId, ids, kg]);
    await expectPgError(ins([d1], 120.5), { code: '23514', msg: /HAZWASTE_DISPOSALS_INCOMPLETE: 1 posted hazardous disposals of 2026 missing, 0 foreign/ });
    await expectPgError(ins([d1, d2], 412.499), { code: '23514', msg: /HAZWASTE_DISPOSALS_INCOMPLETE: 0 .* filed 412.499 kg vs 412.500 kg \(diff -0.001 kg\)/ });

    const act = (action: string, receipt: string | null = null) => rpc<any>(`SELECT ledger.r4_hazwaste_filing_action($1,2026,$2,$3,$4) AS r`,
      [A.tenantId, action, receipt, receipt ? 'cd'.repeat(32) : null]);
    const v = await act('VALIDATE');
    expect(v).toMatchObject({ tax_year: 2026, status: 'VALIDATED', due_date: '2027-03-31', disposals_count: 2, total_hazardous_weight_kg: 412.5,
      reporting_period_from: '2026-01-01', reporting_period_to: '2026-12-31', completeness_100pct: true });
    expect((await one<{ kg: string }>(`SELECT total_hazardous_weight_kg::text AS kg FROM ledger.hazardous_waste_annual_filings WHERE tax_year = 2026`, [], A.tenantId)).kg)
      .toBe('412.500');
    // a disposal posted after validation makes the filing incomplete at submit
    await disposal('2026-11-11', true, 10.25);
    await expectPgError(act('SUBMIT', 'SYN-MOEP-0001'), { code: '23514', msg: /HAZWASTE_DISPOSALS_INCOMPLETE: 1 posted hazardous disposals of 2026 missing/ });
    expect(await act('VALIDATE')).toMatchObject({ disposals_count: 3, total_hazardous_weight_kg: 422.75 });
    await expectPgError(act('SUBMIT', null), { code: '23514', msg: /HAZWASTE_RECEIPT_REQUIRED/ });
    await expectPgError(act('SUBMIT', '   '), { code: '23514', msg: /HAZWASTE_RECEIPT_REQUIRED/ });
    expect(await act('SUBMIT', 'SYN-MOEP-0001')).toMatchObject({ status: 'SUBMITTED', submission_receipt_ref: 'SYN-MOEP-0001', file_sha256: 'cd'.repeat(32) });
    await expectPgError(guard(`UPDATE ledger.hazardous_waste_annual_filings SET total_hazardous_weight_kg = 1 WHERE tenant_id = $1`, [A.tenantId]),
      { code: '42501', msg: /HAZWASTE_FILING_IMMUTABLE/ });
    await expectPgError(guard(`UPDATE ledger.hazardous_waste_annual_filings SET status = 'VALIDATED' WHERE tenant_id = $1`, [A.tenantId]),
      { code: '23514', msg: /HAZWASTE_FILING_STATUS_BACKWARDS/ });
    // even the superuser (RLS bypass) cannot delete a submitted filing
    await expectPgError(admin((c) => c.query(`DELETE FROM ledger.hazardous_waste_annual_filings WHERE tenant_id = $1`, [A.tenantId]), A.tenantId),
      { code: '42501', msg: /HAZWASTE_FILING_IMMUTABLE/ });
    await expectPgError(act('VALIDATE'), { code: '42501', msg: /HAZWASTE_FILING_IMMUTABLE/ });
    await guard(`UPDATE ledger.hazardous_waste_annual_filings SET status = 'ACKNOWLEDGED', acknowledged_at = now() WHERE tenant_id = $1`, [A.tenantId]);
    // B's report is empty (tenant isolation through app.tenant_id)
    expect(await t3(TEST_DB, B, async (c) => (await c.query(`SELECT * FROM ledger.v_annual_hazardous_waste_report(2026)`)).rows)).toEqual([]);
  });
});
