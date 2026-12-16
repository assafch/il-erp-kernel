// Ring 4 v1.4 — REG-16 standards reform (spec §5.2 #3, torture test §5.3 #47).
// 100% synthetic data: labs, attachments and approval references are invented; no real lab or approver is seeded.
// The ZIP itself (POST /v1/compliance/standards/audit-zip) is a gateway concern; the database owns the manifest and refuses an
// incomplete package with STANDARDS_AUDIT_PACKAGE_INCOMPLETE.
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  enablePack,
  expectPgError,
  Ring4TenantFixture,
  t3,
  withGuard,
  withRole,
} from './db-harness.js';
import { doc as packADoc, PackAFixture, seedPackA } from './pack-a-harness.js';

const TEST_DB = 'il_erp_ring4_v14_reg16_test';
let A: PackAFixture;
let B: PackAFixture;
let today: string;
let warehouseA: string;
const lab = {} as Record<'l24' | 'l3' | 'dead' | 'off', string>;
const item = {} as Record<'g1' | 'g2' | 'g3' | 'g4' | 'cas' | 'isr' | 'dead' | 'audit' | 'noShip', string>;
let itemB: string;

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
const days = (n: number) => { const d = new Date(`${today}T00:00:00Z`); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };

type FileRow = Record<string, unknown>;
const JSONB = new Set(['fifth_schedule_conditions_jsonb', 'distribution_channels_jsonb']);
// a minimal group-3 TRADITIONAL_DECLARATION file; each case overrides what it tests
const base = (itemId: string, o: FileRow = {}): FileRow => ({
  item_id: itemId, import_group: 3, compliance_route: 'TRADITIONAL_DECLARATION', product_category: 'GENERAL',
  importer_declaration_kind: '2V_A', importer_declaration_attachment_id: randomUUID(),
  manufacturer_name: 'Synthetic Maker GmbH', manufacturer_address: 'Teststrasse 1, Synthstadt', manufacturer_contact: 'qa@synthetic.invalid',
  origin_country_code: 'DE', hebrew_label_attachment_id: randomUUID(), valid_from: '2026-01-01', ...o,
});
// group 1, EU_NO_CODE_65 — everything the route needs
const g1eu = (itemId: string, labId: string, o: FileRow = {}): FileRow => base(itemId, {
  import_group: 1, compliance_route: 'EU', importer_declaration_kind: '2V_B1', approved_lab_id: labId, eu_group1_approver_code: '24',
  lab_test_cert_attachment_id: randomUUID(), matam_approval_ref: 'SYN-MATAM-0001', ...o,
});
async function putFile(f: Ring4TenantFixture, row: FileRow): Promise<string> {
  const cols = ['tenant_id', ...Object.keys(row)];
  const vals = [f.tenantId, ...Object.entries(row).map(([k, v]) => (JSONB.has(k) ? JSON.stringify(v) : v))];
  const ph = cols.map((c, i) => `$${i + 1}${JSONB.has(c) ? '::jsonb' : ''}`).join(',');
  return withGuard(TEST_DB, f.tenantId, async (c) =>
    (await c.query<{ id: string }>(`INSERT INTO ledger.product_compliance_files (${cols.join(',')}) VALUES (${ph}) RETURNING id`, vals)).rows[0]!.id);
}
const setFile = (f: Ring4TenantFixture, id: string, set: string, params: unknown[] = []) =>
  withGuard(TEST_DB, f.tenantId, (c) => c.query(`UPDATE ledger.product_compliance_files SET ${set} WHERE tenant_id = $1 AND id = $2`,
    [f.tenantId, id, ...params]));
const fileState = (id: string, f: Ring4TenantFixture = A) =>
  one<{ status: string; audit_ready: boolean }>(`SELECT status, audit_ready FROM ledger.product_compliance_files WHERE id = $1`, [id], f.tenantId);
const ready = (itemId: string, f: Ring4TenantFixture = A) =>
  t3(TEST_DB, f, async (c) => (await c.query<{ r: string }>(`SELECT ledger.r4_check_compliance_readiness($1,$2,$3::date) AS r`,
    [f.tenantId, itemId, today])).rows[0]!.r);

/** a real Pack A document (default warehouse, stock engine, every finalize gate), dated 10.03.2026 */
async function doc(type: '305' | '500', party: { customerId?: string; supplierId?: string }, lines: [string, number, string?][],
                   f: PackAFixture = A): Promise<string> {
  return (await packADoc(TEST_DB, f, { type, date: '2026-03-10', customer: party.customerId ?? null, supplier: party.supplierId ?? null,
    lines: lines.map(([item, qty, importCase]) => ({ item, qty, price: 10, importCase: importCase ?? null })) })).docId;
}
/** opening stock through a real 800 document (no raw stock rows) */
const openingStock = (items: string[], qty: number) =>
  packADoc(TEST_DB, A, { type: '800', date: '2026-01-03', lines: items.map((item) => ({ item, qty, price: 10 })) });
const importCase = (no: string) => withGuard(TEST_DB, A.tenantId, async (c) => (await c.query<{ id: string }>(
  `INSERT INTO ledger.import_cases (tenant_id, import_no, supplier_id, incoterms, origin_country_code, currency_code, destination_warehouse_id, created_by)
   VALUES ($1,$2,$3,'FOB','DE','ILS',$4,$5) RETURNING id`, [A.tenantId, no, A.suppliers.foreign1, warehouseA, A.ownerId])).rows[0]!.id);
const shipment = (fileId: string, caseId: string) => withGuard(TEST_DB, A.tenantId, async (c) => (await c.query<{ id: string }>(
  `INSERT INTO ledger.product_compliance_shipments (tenant_id, compliance_file_id, import_case_id, commercial_invoice_attachment_id,
     bl_awb_attachment_id, import_declaration_attachment_id, created_by)
   VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`, [A.tenantId, fileId, caseId, randomUUID(), randomUUID(), randomUUID(), A.ownerId])).rows[0]!.id);
const letter = (o: { customerId: string; files: string[]; sources: string[]; status?: string }) =>
  withGuard(TEST_DB, A.tenantId, async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.importer_commitment_letters (tenant_id, customer_id, compliance_file_ids, purchase_source_doc_ids, status, valid_from,
       valid_until, signed_pdf_storage_uri, pdf_sha256, issued_by, issued_at)
     VALUES ($1,$2,$3::uuid[],$4::uuid[],$5,'2026-01-01','2026-12-31','s3://synthetic/letters/l.pdf',sha256('synthetic'::bytea),$6,now())
     RETURNING id`, [A.tenantId, o.customerId, o.files, o.sources, o.status ?? 'ISSUED', A.ownerId])).rows[0]!.id);

beforeAll(async () => {
  await createFreshTestDatabase(TEST_DB);
  A = await seedPackA(TEST_DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'תקינה סינתטית בע"מ' });
  B = await seedPackA(TEST_DB, { environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'תקינה סנדבוקס בע"מ' });
  for (const f of [A, B]) await enablePack(TEST_DB, f, 'PACK_IMPORT_LANDED_COST');
  // BH-146: the Israeli date, as the kernel rules this file feeds (breach-of-trust guard, readiness) read it since 0892.
  // The session CURRENT_DATE is a day ahead east of Israel, and days(-1) was then the Israeli today (still blocked).
  today = (await one<{ d: string }>(`SELECT (now() AT TIME ZONE 'Asia/Jerusalem')::date::text AS d`)).d;
  await admin(async (c) => {
    const mkLab = async (code: string, approver: string, active: boolean) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.approved_standards_labs (lab_code, lab_name, accreditation_authority, approver_code, is_active)
       VALUES ($1,$2,'SYN-ACCREDITOR',$3,$4) RETURNING id`, [code, `מעבדה סינתטית ${code}`, approver, active])).rows[0]!.id;
    lab.l24 = await mkLab('SYN-LAB-24', '24', true);
    lab.l3 = await mkLab('SYN-LAB-3', '3', true);
    lab.dead = await mkLab('SYN-LAB-DEAD', '24', true);
    lab.off = await mkLab('SYN-LAB-OFF', '24', false);
  });
  await admin(async (c) => {
    for (const k of Object.keys({ g1: 0, g2: 0, g3: 0, g4: 0, cas: 0, isr: 0, dead: 0, audit: 0, noShip: 0 }) as (keyof typeof item)[])
      item[k] = (await c.query<{ id: string }>(`INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind) VALUES ($1,$2,$3,'STOCK') RETURNING id`,
        [A.tenantId, `SYN-STD-${k.toUpperCase()}`, `פריט תקינה ${k}`])).rows[0]!.id;
  }, A.tenantId);
  warehouseA = A.pa.wh.main;
  await openingStock([item.g2, item.g4, item.audit], 20);
  itemB = await admin(async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind) VALUES ($1,'SYN-STD-B','פריט תקינה B','STOCK') RETURNING id`,
    [B.tenantId])).rows[0]!.id, B.tenantId);
}, 180_000);

afterAll(async () => {
  await dropTestDatabase(TEST_DB);
});

describe('Ring 4 v1.4 — REG-16 standards reform (#47)', () => {
  it('#47 (א) group 1 EU_NO_CODE_65: active matching lab passes; code 65, missing/inactive lab, approver mismatch, blank matam, no cert refused', async () => {
    const ok = await putFile(A, g1eu(item.g1, lab.l24));
    expect(await ready(item.g1)).toBe(ok);
    const STD = { code: '23514' };
    await expectPgError(putFile(A, g1eu(item.g1, lab.l24, { eu_code_65_used: true })), { ...STD, msg: /STANDARDS_GROUP1_CODE65_FORBIDDEN/ });
    await expectPgError(putFile(A, g1eu(item.g1, lab.l24, { customs_exemption_code: '65' })), { ...STD, msg: /STANDARDS_GROUP1_CODE65_FORBIDDEN/ });
    await expectPgError(putFile(A, g1eu(item.g1, randomUUID())), { ...STD, msg: /STANDARDS_LAB_INACTIVE_OR_CODE_MISMATCH/ });
    await expectPgError(putFile(A, g1eu(item.g1, lab.off)), { ...STD, msg: /STANDARDS_LAB_INACTIVE_OR_CODE_MISMATCH: .*\(active f, approver 24\)/ });
    await expectPgError(putFile(A, g1eu(item.g1, lab.l3)), { ...STD, msg: /STANDARDS_LAB_INACTIVE_OR_CODE_MISMATCH: .*approver 3\) vs file approver 24/ });
    await expectPgError(putFile(A, g1eu(item.g1, lab.l24, { matam_approval_ref: '   ' })), { ...STD, msg: /STANDARDS_MATAM_REF_REQUIRED/ });
    await expectPgError(putFile(A, g1eu(item.g1, lab.l24, { matam_approval_ref: null })), { ...STD, msg: /STANDARDS_MATAM_REF_REQUIRED/ });
    await expectPgError(putFile(A, g1eu(item.g1, lab.l24, { lab_test_cert_attachment_id: null })), { ...STD, msg: /STANDARDS_LAB_CERT_REQUIRED/ });
    // a later UPDATE cannot swap in a mismatching lab either
    await expectPgError(setFile(A, ok, 'approved_lab_id = $3', [lab.l3]), { ...STD, msg: /STANDARDS_LAB_INACTIVE_OR_CODE_MISMATCH/ });

    // lab deactivation invalidates every dependent file, in every tenant, atomically; readiness is blocked at once
    const deadA = await putFile(A, g1eu(item.dead, lab.dead, { model_family_code: 'SYN-FAM-D', product_label_photo_attachment_id: randomUUID(),
      conformity_evidence_attachment_id: randomUUID(), distribution_channels_jsonb: { channels: ['B2B'] }, audit_ready: true }));
    const deadB = await putFile(B, g1eu(itemB, lab.dead));
    expect(await ready(item.dead)).toBe(deadA);
    await admin((c) => c.query(`UPDATE ledger.approved_standards_labs SET is_active = false WHERE id = $1`, [lab.dead]));
    expect(await fileState(deadA)).toEqual({ status: 'REQUIRES_RECERTIFICATION', audit_ready: false });
    expect(await fileState(deadB, B)).toEqual({ status: 'REQUIRES_RECERTIFICATION', audit_ready: false });
    expect(await fileState(ok)).toEqual({ status: 'ACTIVE', audit_ready: false });
    await expectPgError(ready(item.dead), { ...STD, msg: /STANDARDS_COMPLIANCE_NOT_READY: item SYN-STD-DEAD .*REQUIRES_RECERTIFICATION/ });
    // re-activating the file on the dead lab is refused
    await expectPgError(setFile(A, deadA, `status = 'ACTIVE'`), { ...STD, msg: /STANDARDS_LAB_INACTIVE_OR_CODE_MISMATCH/ });
    // B never sees A's file through readiness
    await expectPgError(ready(item.g1, B), { ...STD, msg: /STANDARDS_COMPLIANCE_NOT_READY/ });
  });

  it('#47 (ב) ISRAELI and CASSIS are both refused without a 2V_A/2V_B declaration, its attachment and the test certificate', async () => {
    for (const route of ['ISRAELI', 'CASSIS'] as const) {
      const it_ = route === 'ISRAELI' ? item.isr : item.cas;
      const good = { compliance_route: route, import_group: 2, importer_declaration_kind: '2V_B', israeli_or_cassis_test_cert_id: randomUUID() };
      await expectPgError(putFile(A, base(it_, { ...good, importer_declaration_kind: '2V_B1' })),
        { code: '23514', msg: new RegExp(`STANDARDS_IMPORTER_DECLARATION_INVALID: ${route} route .*got 2V_B1`) });
      await expectPgError(putFile(A, base(it_, { ...good, importer_declaration_kind: null })),
        { code: '23514', msg: /STANDARDS_IMPORTER_DECLARATION_INVALID/ });
      await expectPgError(putFile(A, base(it_, { ...good, importer_declaration_attachment_id: null })),
        { code: '23514', msg: /STANDARDS_IMPORTER_DECLARATION_INVALID/ });
      await expectPgError(putFile(A, base(it_, { ...good, israeli_or_cassis_test_cert_id: null })),
        { code: '23514', msg: /STANDARDS_IMPORTER_DECLARATION_INVALID/ });
      expect(await putFile(A, base(it_, good))).toMatch(/^[0-9a-f-]{36}$/);
      expect(await putFile(A, base(it_, { ...good, importer_declaration_kind: '2V_A' }))).toMatch(/^[0-9a-f-]{36}$/);
    }
    // group 1 Israeli route additionally needs SII code, approver and a non-blank matam
    const g1isr = { import_group: 1, compliance_route: 'ISRAELI', importer_declaration_kind: '2V_A', israeli_or_cassis_test_cert_id: randomUUID(),
      sii_approval_code: 'SYN-SII-1', approver_code: '3' };
    await expectPgError(putFile(A, base(item.isr, { ...g1isr, matam_approval_ref: '​' })), { code: '23514', msg: /STANDARDS_MATAM_REF_REQUIRED/ });
    await expectPgError(putFile(A, base(item.isr, { ...g1isr, sii_approval_code: null, matam_approval_ref: 'SYN-M' })),
      { code: '23514', msg: /product_compliance_files_check3/ });
  });

  it('#47 (ג) EU groups 2-3: 2V_B1 only, CLEANING fifth schedule, group 2 DoC, three code-65 alternatives, breach of trust', async () => {
    const eu = (o: FileRow = {}) => base(item.g2, { import_group: 2, compliance_route: 'EU', importer_declaration_kind: '2V_B1',
      doc_or_alternative_attachment_id: randomUUID(), ...o });
    await expectPgError(putFile(A, eu({ importer_declaration_kind: '2V_A' })),
      { code: '23514', msg: /STANDARDS_IMPORTER_DECLARATION_INVALID: EU route needs a 2V_B1 .*got 2V_A/ });
    await expectPgError(putFile(A, eu({ product_category: 'CLEANING' })), { code: '23514', msg: /product_compliance_files_check7/ });
    expect(await putFile(A, eu({ product_category: 'CLEANING', fifth_schedule_conditions_jsonb: { annex: 'SYN-5', ph_max: 11 } }))).toBeTruthy();
    await expectPgError(putFile(A, eu({ doc_or_alternative_attachment_id: null })), { code: '23514', msg: /product_compliance_files_check8/ });

    const g3 = (o: FileRow) => base(item.g3, { import_group: 3, compliance_route: 'EU', importer_declaration_kind: '2V_B1', eu_code_65_used: true, ...o });
    const alts: [string, string][] = [['EU_MARKET_FREE_CIRCULATION', 'eu_free_circulation_evidence_attachment_id'],
      ['EU_DOC_EN_STANDARD', 'doc_file_attachment_id'], ['PRODUCER_DECLARATION', 'producer_declaration_attachment_id']];
    for (const [alt, col] of alts) {
      expect(await putFile(A, g3({ eu_conformity_alternative: alt, [col]: randomUUID() }))).toBeTruthy();
      await expectPgError(putFile(A, g3({ eu_conformity_alternative: alt })), { code: '23514', msg: /product_compliance_files_check9/ });
    }
    await expectPgError(putFile(A, g3({ eu_conformity_alternative: null })), { code: '23514', msg: /product_compliance_files_check9/ });

    // breach of trust: code 65 is closed for groups 2-3 too, and an existing code-65 file cannot be re-activated
    const parked = await putFile(A, g3({ eu_conformity_alternative: 'EU_DOC_EN_STANDARD', doc_file_attachment_id: randomUUID(), status: 'SUSPENDED' }));
    await admin((c) => c.query(`UPDATE ledger.tenants SET standards_breach_of_trust_until = $2 WHERE id = $1`, [A.tenantId, days(30)]));
    try {
      await expectPgError(putFile(A, g3({ eu_conformity_alternative: 'EU_DOC_EN_STANDARD', doc_file_attachment_id: randomUUID() })),
        { code: '23514', msg: new RegExp(`STANDARDS_BREACH_OF_TRUST_BLOCKED: .*until ${days(30)}`) });
      await expectPgError(putFile(A, eu({ customs_exemption_code: '65' })), { code: '23514', msg: /STANDARDS_BREACH_OF_TRUST_BLOCKED/ });
      await expectPgError(setFile(A, parked, `status = 'ACTIVE'`), { code: '23514', msg: /STANDARDS_BREACH_OF_TRUST_BLOCKED/ });
      expect(await putFile(A, eu())).toBeTruthy(); // the non-65 route stays open
      // tenant B is not affected by A's breach
      expect(await putFile(B, base(itemB, { import_group: 3, compliance_route: 'EU', importer_declaration_kind: '2V_B1', eu_code_65_used: true,
        eu_conformity_alternative: 'PRODUCER_DECLARATION', producer_declaration_attachment_id: randomUUID() }))).toBeTruthy();
    } finally {
      await admin((c) => c.query(`UPDATE ledger.tenants SET standards_breach_of_trust_until = $2 WHERE id = $1`, [A.tenantId, days(-1)]));
    }
    expect(await putFile(A, g3({ eu_conformity_alternative: 'EU_DOC_EN_STANDARD', doc_file_attachment_id: randomUUID() }))).toBeTruthy();
  });

  it('#47 (ד) group 4: consumer-marketable refused by CHECK; B2C walk-in / tourist sales refused at finalize, B2B passes', async () => {
    await expectPgError(putFile(A, base(item.g4, { import_group: 4, is_consumer_marketable: true })),
      { code: '23514', msg: /product_compliance_files_check12/ });
    await putFile(A, base(item.g4, { import_group: 4, is_consumer_marketable: false }));
    await expectPgError(doc('305', { customerId: A.customers.b2c }, [[item.g2, 1], [item.g4, 2]]),
      { code: '23514', msg: /STANDARDS_GROUP4_CONSUMER_SALE_BLOCKED: SYN-STD-G4 .*consumer 305 document/ });
    await expectPgError(doc('305', { customerId: A.customers.tourist }, [[item.g4, 1]]),
      { code: '23514', msg: /STANDARDS_GROUP4_CONSUMER_SALE_BLOCKED: SYN-STD-G4 .*consumer 305/ });
    const b2b = await doc('305', { customerId: A.customers.b2b1 }, [[item.g4, 3]]);
    expect((await one<{ status: string }>(`SELECT status FROM ledger.documents WHERE id = $1`, [b2b], A.tenantId)).status).toBe('FINALIZED');
    // the refused consumer drafts stay drafts (nothing issued)
    expect(Number((await one<{ n: string }>(
      `SELECT count(*) AS n FROM ledger.documents d JOIN ledger.document_lines l ON l.tenant_id = d.tenant_id AND l.document_id = d.id
        WHERE d.tenant_id = $1 AND l.item_id = $2 AND d.doc_type = '305' AND d.status <> 'DRAFT'`, [A.tenantId, item.g4], A.tenantId)).n)).toBe(1);
  });

  it('#47 (ה)+(ו) two shipments of one SKU, audit_ready completeness, #72 letters and the audit manifest in < 5s', async () => {
    // (ו) audit_ready without a label photo or a model family code is refused by CHECK
    const auditCols = { model_family_code: 'SYN-FAM-A', product_label_photo_attachment_id: randomUUID(), conformity_evidence_attachment_id: randomUUID(),
      distribution_channels_jsonb: { channels: ['B2B', 'RETAIL'] }, audit_ready: true };
    await expectPgError(putFile(A, base(item.audit, { ...auditCols, product_label_photo_attachment_id: null })),
      { code: '23514', msg: /product_compliance_files_check13/ });
    await expectPgError(putFile(A, base(item.audit, { ...auditCols, model_family_code: null })), { code: '23514', msg: /product_compliance_files_check13/ });
    const file = await putFile(A, base(item.audit, auditCols));

    // (ה) the same SKU arrives in two import cases: two independent #95 rows, no overwrite; a duplicate pair is refused
    const ic1 = await importCase('SYN-IMP-001');
    const ic2 = await importCase('SYN-IMP-002');
    const s1 = await shipment(file, ic1);
    const s2 = await shipment(file, ic2);
    expect(s1).not.toBe(s2);
    await expectPgError(shipment(file, ic1), { code: '23505' });
    const rows = await admin(async (c) => (await c.query(`SELECT import_case_id, bl_awb_attachment_id FROM ledger.product_compliance_shipments
      WHERE tenant_id = $1 AND compliance_file_id = $2 ORDER BY import_case_id`, [A.tenantId, file])).rows, A.tenantId);
    expect(rows).toHaveLength(2);
    expect(new Set(rows.map((r) => r.bl_awb_attachment_id)).size).toBe(2);

    // #72: empty source docs, group-4 file, sales doc as "purchase source", consumer customer — all refused; issued letter is frozen
    const po = await doc('500', { supplierId: A.suppliers.foreign1 }, [[item.audit, 50]]);
    const sale = await doc('305', { customerId: A.customers.b2b1 }, [[item.audit, 4, ic1]]);
    const g4file = (await one<{ id: string }>(`SELECT id FROM ledger.product_compliance_files WHERE tenant_id = $1 AND item_id = $2`,
      [A.tenantId, item.g4], A.tenantId)).id;
    await expectPgError(letter({ customerId: A.customers.b2b1, files: [file], sources: [] }),
      { code: '23514', msg: /STANDARDS_COMMITMENT_SOURCE_DOCS_REQUIRED/ });
    await expectPgError(letter({ customerId: A.customers.b2b1, files: [file, g4file], sources: [po] }),
      { code: '23514', msg: new RegExp(`STANDARDS_COMMITMENT_FILE_INVALID: compliance file ${g4file} is not an ACTIVE, consumer-marketable`) });
    await expectPgError(letter({ customerId: A.customers.b2b1, files: [file], sources: [sale] }),
      { code: '23514', msg: new RegExp(`STANDARDS_COMMITMENT_SOURCE_DOC_INVALID: ${sale} is not a finalized purchase`) });
    await expectPgError(letter({ customerId: A.customers.b2c, files: [file], sources: [po] }),
      { code: '23514', msg: /STANDARDS_COMMITMENT_B2B_ONLY: .*B2C_PRIVATE/ });

    // manifest before the letter: B2B distribution without a #72 letter is incomplete
    const manifest = (itemId: string, ic: string | null) => t3(TEST_DB, A, async (c) => (await c.query<{ r: any }>(
      `SELECT ledger.r4_standards_audit_manifest($1,$2,$3,'2026-01-01','2026-12-31') AS r`, [A.tenantId, itemId, ic])).rows[0]!.r);
    await expectPgError(manifest(item.audit, null), { code: '23514', msg: /STANDARDS_AUDIT_PACKAGE_INCOMPLETE: commitment_letters/ });

    const l1 = await letter({ customerId: A.customers.b2b1, files: [file], sources: [po] });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `UPDATE ledger.importer_commitment_letters SET valid_until = '2027-12-31' WHERE id = $1`, [l1])), { code: '42501', msg: /STANDARDS_COMMITMENT_IMMUTABLE/ });

    const t0 = Date.now();
    const m = await manifest(item.audit, null);
    const wallMs = Date.now() - t0;
    expect(wallMs).toBeLessThan(5_000);
    expect(m.build_ms).toBeLessThan(5_000);
    expect(m.compliance_file_id).toBe(file);
    expect(m.model_family_code).toBe('SYN-FAM-A');
    expect(m.files.map((f: any) => f.path)).toEqual(['compliance/conformity_evidence', 'compliance/hebrew_label', 'compliance/importer_declaration',
      'compliance/product_label_photo']);
    expect(m.shipments.map((s: any) => s.import_no)).toEqual(['SYN-IMP-001', 'SYN-IMP-002']);
    expect(m.commitment_letters).toHaveLength(1);
    const poNo = (await one<{ n: string }>(`SELECT doc_no AS n FROM ledger.documents WHERE id = $1`, [po], A.tenantId)).n;
    expect(m.commitment_letters[0].purchase_source_docs).toEqual([{ path: `purchase_source_docs/500-${poNo}`, document_id: po }]);
    expect(m.distribution_channels).toHaveLength(1);
    expect(m.distribution_channels[0]).toMatchObject({ document_id: sale, doc_type: '305', customer_kind: 'B2B_DEALER', quantity: 4 });
    // filtered by import case: one shipment, and the sale (linked to case 1) is still there; case 2 has no sale
    const m1 = await manifest(item.audit, ic1);
    expect(m1.shipments.map((s: any) => s.import_case_id)).toEqual([ic1]);
    expect(m1.distribution_channels).toHaveLength(1);
    expect((await manifest(item.audit, ic2)).distribution_channels).toEqual([]);

    // incomplete: audit_ready but no #95 shipment; not audit_ready at all
    await putFile(A, base(item.noShip, { ...auditCols, model_family_code: 'SYN-FAM-N' }));
    await expectPgError(manifest(item.noShip, null), { code: '23514', msg: /STANDARDS_AUDIT_PACKAGE_INCOMPLETE: shipments/ });
    await expectPgError(manifest(item.g2, null), { code: '23514', msg: /STANDARDS_AUDIT_PACKAGE_INCOMPLETE: no ACTIVE audit_ready/ });

    // a formulation change drops the file out of the package (NEEDS_RENEWAL, audit_ready=false) and blocks readiness
    await setFile(A, file, `formulation_version = 'v2'`);
    expect(await fileState(file)).toEqual({ status: 'NEEDS_RENEWAL', audit_ready: false });
    await expectPgError(manifest(item.audit, null), { code: '23514', msg: /STANDARDS_AUDIT_PACKAGE_INCOMPLETE/ });
    await expectPgError(ready(item.audit), { code: '23514', msg: /STANDARDS_COMPLIANCE_NOT_READY/ });

    // revoke is the only change an issued letter accepts
    await withGuard(TEST_DB, A.tenantId, (c) => c.query(`UPDATE ledger.importer_commitment_letters SET status = 'REVOKED' WHERE id = $1`, [l1]));
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `UPDATE ledger.importer_commitment_letters SET status = 'ISSUED' WHERE id = $1`, [l1])), { code: '42501', msg: /STANDARDS_COMMITMENT_IMMUTABLE/ });
  });

  it('#47 tier 3 cannot write the compliance tables directly; B cannot read A through the distribution view', async () => {
    await expectPgError(t3(TEST_DB, A, (c) => c.query(
      `UPDATE ledger.product_compliance_files SET status = 'ACTIVE' WHERE tenant_id = $1`, [A.tenantId])), { code: '42501' });
    const rows = await t3(TEST_DB, B, async (c) => (await c.query(
      `SELECT * FROM ledger.v_standards_distribution_channels($1, NULL, '2026-01-01', '2026-12-31')`, [item.audit])).rows);
    expect(rows).toEqual([]);
  });
  it('#47 readiness is wired (0093): finalize(500) of imported goods and the import case moving IN_TRANSIT / CLEARED_PROVISIONAL', async () => {
    const [bare, filed, svc] = await admin(async (c) => {
      const mk = async (sku: string, kind = 'STOCK') => (await c.query<{ id: string }>(
        `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind) VALUES ($1,$2,$3,$4) RETURNING id`,
        [A.tenantId, sku, `פריט ${sku}`, kind])).rows[0]!.id;
      return [await mk('SYN-STD-BARE'), await mk('SYN-STD-FILED'), await mk('SYN-STD-SVC', 'SERVICE')];
    }, A.tenantId);
    const NOT_READY = (sku: string) => ({ code: '23514', msg: new RegExp(`STANDARDS_COMPLIANCE_NOT_READY: item ${sku} has no ACTIVE compliance file`) });
    // an import PO (FOREIGN supplier) for goods without an ACTIVE file is refused; services are not goods
    await expectPgError(doc('500', { supplierId: A.suppliers.foreign1 }, [[bare, 5], [svc, 1]]), NOT_READY('SYN-STD-BARE'));
    expect(await doc('500', { supplierId: A.suppliers.foreign1 }, [[svc, 1]])).toBeTruthy();
    // a domestic PO: the domestic importer holds the file, not this tenant
    expect(await doc('500', { supplierId: A.suppliers.local1 }, [[bare, 5]])).toBeTruthy();
    // a line tagged to an import case is an import, whoever the supplier
    const ic = await importCase('SYN-IMP-RDY');
    await expectPgError(doc('500', { supplierId: A.suppliers.local1 }, [[bare, 5, ic]]), NOT_READY('SYN-STD-BARE'));
    const fileFiled = await putFile(A, base(filed));
    const po = await doc('500', { supplierId: A.suppliers.foreign1 }, [[filed, 5, ic]]);
    expect((await one<{ status: string }>(`SELECT status FROM ledger.documents WHERE id = $1`, [po], A.tenantId)).status).toBe('FINALIZED');
    // the case also carries a draft line of the bare item: the transition refuses it (tier-2 path, as Pack B drives cases)
    await packADoc(TEST_DB, A, { type: '500', date: '2026-03-10', supplier: A.suppliers.foreign1, finalize: false,
      lines: [{ item: bare, qty: 2, price: 10, importCase: ic }] });
    const move = (status: string) => withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) =>
      c.query(`UPDATE ledger.import_cases SET status = $3 WHERE tenant_id = $1 AND id = $2`, [A.tenantId, ic, status]));
    await withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) => c.query(
      `UPDATE ledger.import_cases SET transport_doc_kind = 'BL', transport_doc_no = 'BL-SYN-RDY', bl_awb_attachment_id = $3
        WHERE tenant_id = $1 AND id = $2`, [A.tenantId, ic, randomUUID()]));
    const caseStatus = async () => (await one<{ status: string }>(`SELECT status FROM ledger.import_cases WHERE id = $1`, [ic], A.tenantId)).status;
    await expectPgError(move('IN_TRANSIT'), NOT_READY('SYN-STD-BARE'));
    expect(await caseStatus()).toBe('DRAFT');
    await putFile(A, base(bare));
    await move('IN_TRANSIT');
    expect(await caseStatus()).toBe('IN_TRANSIT');
    // the file of an item already on the case lapses: CLEARED_PROVISIONAL is refused until it is valid again
    await setFile(A, fileFiled, `status = 'SUSPENDED'`);
    await expectPgError(move('CLEARED_PROVISIONAL'), NOT_READY('SYN-STD-FILED'));
    expect(await caseStatus()).toBe('IN_TRANSIT');
    await setFile(A, fileFiled, `status = 'ACTIVE'`);
    await move('CLEARED_PROVISIONAL');
    expect(await caseStatus()).toBe('CLEARED_PROVISIONAL');
  });
});
