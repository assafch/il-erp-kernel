// Ring 4 v1.4 — REG-20 Packaging Law / Tamir (spec §5.2 #7, torture test §5.3 #51).
// 100% synthetic data: invented SKUs, invented tariff numbers, invented family codes — nothing official.
// The official blank workbook fixture (TAMIR_RECOGNIZED_BODY_XLSX_V2026_1.blank.xlsx) is not in the repo, so the
// golden-file byte round-trip is OPEN; here the pinned template mapping + zero-total shape is asserted instead.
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
import { doc as packADoc, draftDoc, finalize, PackAFixture, seedPackA } from './pack-a-harness.js';

const TEST_DB = 'il_erp_ring4_v14_reg20_test';
let A: PackAFixture;
let B: PackAFixture;
const item = {} as Record<'bottle' | 'jar' | 'bulk' | 'bare', string>;
let exportCustomer: string;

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

const rpc = <T = unknown>(sql: string, params: unknown[], f: Ring4TenantFixture = A) =>
  t3(TEST_DB, f, async (c) => (await c.query<{ r: T }>(sql, params)).rows[0]!.r);
const sheet = (p: Record<string, unknown>, f: Ring4TenantFixture = A) =>
  rpc<string>(`SELECT ledger.r4_register_packaging_sheet($1, $2::jsonb) AS r`, [f.tenantId, JSON.stringify(p)], f);
const profile = (p: Record<string, unknown>, f: Ring4TenantFixture = A) =>
  rpc<string>(`SELECT ledger.r4_set_tamir_profile($1, $2::jsonb) AS r`, [f.tenantId, JSON.stringify(p)], f);
const report = (from: string, to: string, f: Ring4TenantFixture = A) =>
  rpc<any>(`SELECT ledger.v_tamir_packaging_report($1, $2::date, $3::date) AS r`, [f.tenantId, from, to], f);
const fee = (g: string, base: number, bps: number) =>
  admin(async (c) => Number((await c.query<{ f: string }>(`SELECT ledger.r4_tamir_fee_agorot($1::numeric, $2, $3) AS f`, [g, base, bps])).rows[0]!.f));

/** A real FINALIZED Pack A document (drafted as U1, stock moved by finalize_document). lines: [itemId, qty(units)]; ₪0.10 a unit
 *  keeps every document under the SHAAM allocation threshold. `links` ties line n to a source line (FULFILLMENT / CREDIT_AGAINST). */
async function doc(type: '200' | '305' | '210' | '330', customerId: string, date: string, lines: [string, number][],
                   links: Array<{ line: number; source: string; kind: string; qty: number }> = []): Promise<{ id: string; lineIds: string[] }> {
  return withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
    const r = await draftDoc(c, A, { type, date, customer: customerId, lines: lines.map(([item, qty]) => ({ item, qty, price: 10 })), links });
    if (type === '210') await c.query(`UPDATE ledger.documents SET dispatch_timestamp = $2 WHERE id = $1`, [r.docId, `${date}T08:00:00+03:00`]);
    await finalize(c, A, r.docId);
    return { id: r.docId, lineIds: r.lineIds };
  });
}

beforeAll(async () => {
  await createFreshTestDatabase(TEST_DB);
  A = await seedPackA(TEST_DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'אריזות סינתטיות בע"מ' });
  B = await seedPackA(TEST_DB, { environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'תמיר סינתטי ב בע"מ' });
  await admin(async (c) => {
    // invented catalogue rows — the official A.1..Z.10 list is not seeded by the migration
    await c.query(`INSERT INTO ledger.tmir_product_families (family_code, description_he, stream) VALUES
      ('SYN.A1','קבוצה ביתית סינתטית','HOUSEHOLD'), ('SYN.A2','קבוצה ביתית סינתטית 2','HOUSEHOLD'),
      ('SYN.TR','זרם מסחרי סינתטי','COMMERCIAL'), ('SYN.OLD','קבוצה לא פעילה','HOUSEHOLD')`);
    await c.query(`UPDATE ledger.tmir_product_families SET is_active = false WHERE family_code = 'SYN.OLD'`);
    await c.query(`INSERT INTO ledger.tmir_tariff_versions (tax_year, method, family_code, stream, material_type, base_tariff_agorot_per_kg,
                     eco_modulation_category, recyclability_grade, min_recycled_content_pct, eco_bonus_malus_bps) VALUES
      (2026,'DETAILED','SYN.A1','HOUSEHOLD','PLASTIC',300,'STANDARD','B',0,1500),
      (2026,'DETAILED',NULL,'HOUSEHOLD','PLASTIC',250,'STANDARD','B',0,0),
      (2026,'DETAILED',NULL,'HOUSEHOLD','GLASS',120,'STANDARD','A',25,-2000),
      (2026,'DETAILED',NULL,'COMMERCIAL','PAPER_CARDBOARD',90,'STANDARD','B',0,0),
      (2026,'REDUCED',NULL,'HOUSEHOLD','PLASTIC',200,'STANDARD','B',0,0)`);
  });
  await admin(async (c) => {
    const mk = async (sku: string, uom = 'יחידה') => (await c.query<{ id: string }>(
      `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, base_uom) VALUES ($1,$2,$3,'STOCK',$4) RETURNING id`,
      [A.tenantId, sku, `פריט סינתטי ${sku}`, uom])).rows[0]!.id;
    item.bottle = await mk('SYN-T-001');
    item.jar = await mk('SYN-T-002');
    item.bulk = await mk('SYN-T-003');
    item.bare = await mk('SYN-T-004');
    exportCustomer = A.customers.tourist; // synthetic tourist customer: tax_classification = 'EXPORT_0'
  }, A.tenantId);
  // opening stock through a real 800 receipt (not a sale: Tamir ignores it); covers every sale below
  await packADoc(TEST_DB, A, { type: '800', date: '2026-01-03', lines: [
    { item: item.bottle, qty: 150, price: 10 }, { item: item.jar, qty: 10, price: 10 },
    { item: item.bulk, qty: 992, price: 10 }, { item: item.bare, qty: 1, price: 10 }] });
}, 180_000);

afterAll(async () => {
  await dropTestDatabase(TEST_DB);
});

describe('Ring 4 v1.4 — REG-20 Tamir (#51)', () => {
  it('#51 eco-modulated fee: weight_kg × base × (10000 + bps) / 10000, ROUND_HALF_UP to the agora; tariff resolution', async () => {
    expect(await fee('1000', 250, 0)).toBe(250);
    expect(await fee('1000', 250, -2000)).toBe(200);
    expect(await fee('1000', 250, 10000)).toBe(500);
    expect(await fee('2', 250, 0)).toBe(1);        // 0.5 agora -> 1 (half up)
    expect(await fee('1', 250, 0)).toBe(0);        // 0.25 agora -> 0
    expect(await fee('1150', 90, 0)).toBe(104);    // 103.5 -> 104
    expect(await fee('5750', 300, 1500)).toBe(1984); // 1983.75 -> 1984
    await expectPgError(fee('1', 250, -5001), { code: '22023', msg: /TAMIR_FEE_ARGS_INVALID/ });
    await expectPgError(fee('-1', 250, 0), { code: '22023', msg: /TAMIR_FEE_ARGS_INVALID/ });

    const resolve = (fam: string | null, mat: string, grade: string, pct: number) => admin(async (c) => (await c.query<{
      base_tariff_agorot_per_kg: string; eco_bonus_malus_bps: number }>(
      `SELECT * FROM ledger.r4_resolve_tamir_tariff(2026,'DETAILED',$1,'HOUSEHOLD',$2,'STANDARD',$3,$4)`, [fam, mat, grade, pct])).rows[0]!);
    expect(await resolve('SYN.A1', 'PLASTIC', 'B', 0)).toMatchObject({ base_tariff_agorot_per_kg: '300', eco_bonus_malus_bps: 1500 });
    expect(await resolve('SYN.A2', 'PLASTIC', 'B', 0)).toMatchObject({ base_tariff_agorot_per_kg: '250', eco_bonus_malus_bps: 0 });
    expect((await resolve('SYN.A2', 'GLASS', 'A', 30)).eco_bonus_malus_bps).toBe(-2000);
    expect((await resolve('SYN.A2', 'GLASS', 'A', 24)).eco_bonus_malus_bps).toBe(0); // bonus withheld below min recycled %
    await expectPgError(resolve('SYN.A2', 'METAL', 'B', 0), { code: '23514', msg: /TAMIR_TARIFF_VERSION_MISSING/ });
  });

  it('#51 #68 UNIQUE NULLS NOT DISTINCT refuses a second generic (family_code IS NULL) tariff row', async () => {
    await expectPgError(admin((c) => c.query(
      `INSERT INTO ledger.tmir_tariff_versions (tax_year, method, family_code, stream, material_type, base_tariff_agorot_per_kg)
       VALUES (2026,'DETAILED',NULL,'HOUSEHOLD','PLASTIC',999)`)), { code: '23505' });
    // tier 3 cannot write the global tariff at all
    await expectPgError(t3(TEST_DB, A, (c) => c.query(
      `INSERT INTO ledger.tmir_tariff_versions (tax_year, method, stream, material_type, base_tariff_agorot_per_kg)
       VALUES (2031,'DETAILED','HOUSEHOLD','METAL',1)`)), { code: '42501' });
  });

  it('#51 #86 packaging sheets: is_reusable=true -> TAMIR_REUSABLE_FORBIDDEN; TRANSPORT must bill to the commercial stream', async () => {
    const base = { item_id: item.bare, stream: 'HOUSEHOLD', tmir_family_code: 'SYN.A1', level: 'SALES', material_type: 'PLASTIC',
                   disposable_weight_grams: 5, effective_from: '2026-01-01' };
    await expectPgError(sheet({ ...base, is_reusable: true }), { code: '23514', msg: /TAMIR_REUSABLE_FORBIDDEN/ });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `INSERT INTO ledger.item_packaging_sheets (tenant_id, item_id, stream, tmir_family_code, level, material_type, is_reusable,
         disposable_weight_grams, effective_from) VALUES ($1,$2,'HOUSEHOLD','SYN.A1','SALES','PLASTIC',true,5,'2026-01-01')`,
      [A.tenantId, item.bare])), { code: '23514', msg: /TAMIR_REUSABLE_FORBIDDEN/ });
    await expectPgError(sheet({ ...base, level: 'TRANSPORT' }), { code: '23514', msg: /TAMIR_FAMILY_STREAM_MISMATCH/ });
    await expectPgError(sheet({ ...base, tmir_family_code: 'SYN.TR' }), { code: '23514', msg: /TAMIR_FAMILY_STREAM_MISMATCH/ });
    await expectPgError(sheet({ ...base, tmir_family_code: 'SYN.OLD' }), { code: '23514', msg: /TAMIR_FAMILY_INACTIVE/ });
    await expectPgError(t3(TEST_DB, A, (c) => c.query(
      `INSERT INTO ledger.item_packaging_sheets (tenant_id, item_id, stream, tmir_family_code, level, material_type,
         disposable_weight_grams, effective_from) VALUES ($1,$2,'HOUSEHOLD','SYN.A1','SALES','PLASTIC',5,'2026-01-01')`,
      [A.tenantId, item.bare])), { code: '42501' });
  });

  it('#51 #87 profiles: first-year TURNOVER blocked, small importer REDUCED in year 1 allowed, >40M REDUCED blocked, TURNOVER in 2027 blocked', async () => {
    const p = { first_reporting_year: 2026, local_turnover_agorot: 3_000_000_000 };
    await expectPgError(profile({ ...p, reporting_year: 2026, household_method: 'TURNOVER' }), { code: '23514', msg: /TAMIR_FIRST_YEAR_TURNOVER_BLOCKED/ });
    await expectPgError(profile({ ...p, reporting_year: 2026, household_method: 'REDUCED', local_turnover_agorot: 4_000_000_001 }),
      { code: '23514', msg: /TAMIR_DETAILED_REQUIRED_OVER_40M/ });
    await expectPgError(profile({ ...p, reporting_year: 2027, household_method: 'TURNOVER' }), { code: '23514', msg: /TAMIR_RESET_YEAR_TURNOVER_BLOCKED/ });
    await expectPgError(profile({ ...p, reporting_year: 2028, household_method: 'TURNOVER', prior_year_packaging_tons: 300 }),
      { code: '23514', msg: /TAMIR_TURNOVER_TONNAGE_EXCEEDED/ });
    // the eligible small importer: REDUCED in the first reporting year passes (exactly 40M is still eligible)
    await profile({ ...p, reporting_year: 2026, household_method: 'REDUCED', local_turnover_agorot: 4_000_000_000 }, B);
    await profile({ ...p, reporting_year: 2028, household_method: 'TURNOVER', prior_year_packaging_tons: 299.999 }, B);
    // moving the first reporting year to dodge the block is refused
    await expectPgError(profile({ ...p, first_reporting_year: 2025, reporting_year: 2029, household_method: 'TURNOVER' }, B),
      { code: '23514', msg: /TAMIR_FIRST_YEAR_INCONSISTENT/ });
    // the CHECKs exist underneath the friendly trigger
    const defs = await admin(async (c) => (await c.query<{ d: string }>(
      `SELECT pg_get_constraintdef(oid) AS d FROM pg_constraint WHERE conrelid = 'ledger.tenant_tamir_profiles'::regclass AND contype = 'c'`)).rows.map((r) => r.d).join('\n'));
    expect(defs).toMatch(/reporting_year <> first_reporting_year\) OR \(household_method <> 'TURNOVER'/);
    expect(defs).toMatch(/local_turnover_agorot <= '4000000000'::bigint\) OR \(household_method = 'DETAILED'/);
    expect(defs).toMatch(/2027\) % 5\) = 0\) AND \(reporting_year >= 2027\)\)\) OR \(household_method <> 'TURNOVER'/);
  });

  it('#51 report (DETAILED): exact kg / fees, 200->305 not double counted, 210 + 330 + EXPORT_0 deducted, template-exact rows', async () => {
    await profile({ reporting_year: 2026, first_reporting_year: 2026, household_method: 'DETAILED', local_turnover_agorot: 5_000_000_000 });
    await sheet({ item_id: item.bottle, stream: 'HOUSEHOLD', tmir_family_code: 'SYN.A1', level: 'SALES', material_type: 'PLASTIC',
                  disposable_weight_grams: 50, effective_from: '2026-01-01' });
    await sheet({ item_id: item.bottle, stream: 'HOUSEHOLD', tmir_family_code: 'SYN.TR', level: 'TRANSPORT', material_type: 'PAPER_CARDBOARD',
                  disposable_weight_grams: 10, effective_from: '2026-01-01' });
    await sheet({ item_id: item.jar, stream: 'HOUSEHOLD', tmir_family_code: 'SYN.A2', level: 'SALES', material_type: 'GLASS',
                  recyclability_grade: 'A', recycled_content_pct: 30, disposable_weight_grams: 200, effective_from: '2026-01-01' });

    const feb = await doc('305', A.customers.b2b1, '2026-02-10', [[item.bottle, 100], [item.jar, 10]]);
    const dn = await doc('200', A.customers.b2b1, '2026-03-01', [[item.bottle, 20]]);
    // the invoice line is fulfilled from the delivery-note line (link written while the invoice is still a DRAFT)
    await doc('305', A.customers.b2b1, '2026-03-05', [[item.bottle, 20]], [{ line: 0, source: dn.lineIds[0]!, kind: 'FULFILLMENT', qty: 20 }]);
    await doc('305', exportCustomer, '2026-03-10', [[item.bottle, 30]]);
    await doc('210', A.customers.b2b1, '2026-04-01', [[item.bottle, 5]]);
    // the credit note credits the February jar line (original_document_id = feb, set from the link)
    const cr = await doc('330', A.customers.b2b1, '2026-04-02', [[item.jar, 2]], [{ line: 0, source: feb.lineIds[1]!, kind: 'CREDIT_AGAINST', qty: 2 }]);
    expect((await admin(async (c) => (await c.query(`SELECT original_document_id FROM ledger.documents WHERE id = $1`, [cr.id])).rows[0]))).toEqual(
      { original_document_id: feb.id });

    const r = await report('2026-01-01', '2026-06-30');
    const s = r.sheets;
    const SHEETS = ['01_Summary', '02_Household_BOM_Sales', '03_Industrial_Commercial', '04_Returns_Exports_Deductions', '05_EcoModulation_FeeCalc'];
    expect(Object.keys(s).sort()).toEqual(SHEETS);
    // 02: bottle 100+20+30-30(export)-5(return)=115 × 50 g; jar 10-2 = 8 × 200 g
    expect(s['02_Household_BOM_Sales'].map((x: any) => [x.internal_sku, x.units_sold_net, x.total_weight_kg, x.source_doc_count])).toEqual([
      ['SYN-T-001', 115, 5.75, 4], ['SYN-T-002', 8, 1.6, 2]]);
    expect(s['03_Industrial_Commercial'].map((x: any) => [x.internal_sku, x.packaging_level, x.units_sold_net, x.total_weight_kg])).toEqual([
      ['SYN-T-001', 'TRANSPORT', 115, 1.15]]);
    expect(s['04_Returns_Exports_Deductions'].map((x: any) => [x.deduction_kind, x.internal_sku, x.stream, x.deducted_units, x.deducted_weight_kg])).toEqual([
      ['EXPORT_0', 'SYN-T-001', 'COMMERCIAL', 30, 0.3], ['EXPORT_0', 'SYN-T-001', 'HOUSEHOLD', 30, 1.5],
      ['RETURN_210', 'SYN-T-001', 'COMMERCIAL', 5, 0.05], ['RETURN_210', 'SYN-T-001', 'HOUSEHOLD', 5, 0.25],
      ['CREDIT_330', 'SYN-T-002', 'HOUSEHOLD', 2, 0.4]]);
    // 05: plastic 5750 g × 300 → 1725 base, ×1.15 → 1983.75 → 1984; glass 1600 g × 120 → 192, ×0.8 → 153.6 → 154; paper 1150 g × 90 → 103.5 → 104
    expect(s['05_EcoModulation_FeeCalc'].map((x: any) => [x.stream, x.material_type, x.net_weight_kg, x.eco_bonus_malus_bps, x.base_fee_ils, x.ecomod_delta_ils, x.final_fee_ils])).toEqual([
      ['HOUSEHOLD', 'PLASTIC', 5.75, 1500, 17.25, 2.59, 19.84],
      ['HOUSEHOLD', 'GLASS', 1.6, -2000, 1.92, -0.38, 1.54],
      ['COMMERCIAL', 'PAPER_CARDBOARD', 1.15, 0, 1.04, 0, 1.04]]);
    expect(s['01_Summary']).toMatchObject({ reporting_year: 2026, filing_period: 'H1', tenant_vat_id: '510000011', household_method: 'DETAILED',
      exemption_status: 'EXEMPT_UNDER_1000KG', total_household_kg: 7.35, total_commercial_kg: 1.15, total_deductions_kg: 2.5,
      total_base_fee_ils: 20.21, total_ecomod_adj_ils: 2.21, total_payable_fee_ils: 22.42, cpa_signoff_required: false });
    expect(s['01_Summary'].workbook_sha256).toMatch(/^[0-9a-f]{64}$/);
    // every row carries exactly the pinned template's fields, in the template's sheet order
    const tpl = await admin(async (c) => (await c.query<{ t: any }>(`SELECT ledger.r4_tamir_template_v2026_1() AS t`)).rows[0]!.t);
    expect(tpl.sheets.map((x: any) => x.sheet)).toEqual(SHEETS); // workbook order = template order
    for (const sh of tpl.sheets) {
      const fields = sh.columns.map((c: any[]) => c[2]).sort();
      const rows = Array.isArray(s[sh.sheet]) ? s[sh.sheet] : [s[sh.sheet]];
      for (const row of rows) expect(Object.keys(row).sort()).toEqual(fields);
    }
    expect(tpl.sheets[0].columns.map((c: any[]) => c[0]).join('')).toBe('ABCDEFGHIJKLMN');
    // #94 tracker: YTD as of 30.06 = 9.9 kg gross (incl. export), 2.5 kg deducted, matches sheet 04 exactly
    const ex = await admin(async (c) => (await c.query(`SELECT gross_packaging_grams::int g, returns_exports_deduction_grams::int d,
      cumulative_packaging_grams::int n, exemption_status FROM ledger.packaging_exemption_tracking WHERE tenant_id = $1 AND tax_year = 2026`, [A.tenantId])).rows[0]);
    expect(ex).toEqual({ g: 11000, d: 2500, n: 8500, exemption_status: 'EXEMPT_UNDER_1000KG' });
  });

  it('#51 #96 REDUCED: units × grams_per_unit_scaled4; missing factor -> TAMIR_REDUCED_CONVERSION_FACTOR_MISSING; no sheet -> TAMIR_MISSING_PACKAGING_BOM', async () => {
    await profile({ reporting_year: 2025, first_reporting_year: 2026, household_method: 'REDUCED', local_turnover_agorot: 1_000_000_000 })
      .then(() => { throw new Error('expected first_reporting_year <= reporting_year CHECK'); }, (e) => expect(String(e.message)).toMatch(/check/i));
    // switch A's 2026 profile to REDUCED (a small importer) and add the #96 factor for the bottle's plastic sales packaging
    await profile({ reporting_year: 2026, first_reporting_year: 2026, household_method: 'REDUCED', local_turnover_agorot: 1_000_000_000 });
    await expectPgError(report('2026-01-01', '2026-06-30'), { code: '23514', msg: /TAMIR_REDUCED_CONVERSION_FACTOR_MISSING: no #96 factor/ });
    for (const [fam, mat, g] of [['SYN.A1', 'PLASTIC', '42.1234'], ['SYN.A2', 'GLASS', '180.5']] as const)
      await rpc(`SELECT ledger.r4_register_reduced_conversion_factor($1, $2::jsonb) AS r`, [A.tenantId, JSON.stringify(
        { family_code: fam, unit_kind: 'UNIT', packaging_material: mat, grams_per_unit_scaled4: g, valid_from: '2026-01-01' })]);
    await admin((c) => c.query(`INSERT INTO ledger.tmir_tariff_versions (tax_year, method, family_code, stream, material_type,
      base_tariff_agorot_per_kg, recyclability_grade) VALUES (2026,'REDUCED',NULL,'HOUSEHOLD','GLASS',100,'A')`));
    const s = (await report('2026-01-01', '2026-06-30')).sheets;
    // bottle: 115 × 42.1234 g = 4844.191 g -> 4.844 kg; jar: 8 × 180.5 = 1444 g; transport stays on the #86 sheet (1.15 kg)
    expect(s['02_Household_BOM_Sales'].map((x: any) => [x.internal_sku, x.unit_packaging_grams, x.total_weight_kg])).toEqual([
      ['SYN-T-001', 42.1234, 4.844], ['SYN-T-002', 180.5, 1.444]]);
    expect(s['01_Summary']).toMatchObject({ household_method: 'REDUCED', total_household_kg: 6.288, total_commercial_kg: 1.15 });
    // no packaging sheet for an item that was sold -> fail closed before any workbook
    await doc('305', A.customers.b2b1, '2026-05-01', [[item.bare, 1]]);
    await expectPgError(report('2026-01-01', '2026-06-30'), { code: '23514', msg: /TAMIR_MISSING_PACKAGING_BOM: item SYN-T-004/ });
    await sheet({ item_id: item.bare, stream: 'HOUSEHOLD', tmir_family_code: 'SYN.A1', level: 'SALES', material_type: 'PLASTIC',
                  disposable_weight_grams: 5, effective_from: '2026-01-01' });
    await profile({ reporting_year: 2026, first_reporting_year: 2026, household_method: 'DETAILED', local_turnover_agorot: 5_000_000_000 });
  });

  it('#51 #94 1,000 kg exemption: 999.9 kg stays exempt, the next sale crosses mid-year (sticky, audited once, server-side only)', async () => {
    await sheet({ item_id: item.bulk, stream: 'HOUSEHOLD', tmir_family_code: 'SYN.A2', level: 'SALES', material_type: 'GLASS',
                  recyclability_grade: 'A', recycled_content_pct: 30, disposable_weight_grams: 1000, effective_from: '2026-01-01' });
    // A already holds 8.5 kg net + 0.005 kg (bare) in 2026: 991.395 more units of 1 kg -> 999.900 kg
    await doc('305', A.customers.b2b1, '2026-08-03', [[item.bulk, 991.395]]);
    const refresh = (asOf: string) => rpc(`SELECT ledger.r4_refresh_packaging_exemption($1, 2026, $2::date) AS r`, [A.tenantId, asOf]);
    const ex = () => admin(async (c) => (await c.query(`SELECT cumulative_packaging_grams::int n, exemption_status, threshold_crossed_at
      FROM ledger.packaging_exemption_tracking WHERE tenant_id = $1 AND tax_year = 2026`, [A.tenantId])).rows[0]);
    await refresh('2026-08-31');
    expect(await ex()).toMatchObject({ n: 999_900, exemption_status: 'EXEMPT_UNDER_1000KG', threshold_crossed_at: null });
    await doc('305', A.customers.b2b1, '2026-09-14', [[item.bulk, 0.2]]);
    await refresh('2026-09-30');
    const crossed = await ex();
    expect(crossed).toMatchObject({ n: 1_000_100, exemption_status: 'OBLIGATED_MID_YEAR_CROSSING' });
    expect(new Date(crossed.threshold_crossed_at).toISOString()).toBe('2026-09-13T21:00:00.000Z'); // 14.09.2026 00:00 Asia/Jerusalem
    // a 210 return that brings the net back under 1,000 kg does not undo the crossing
    await doc('210', A.customers.b2b1, '2026-09-20', [[item.bulk, 1]]);
    await refresh('2026-09-30');
    expect(await ex()).toMatchObject({ n: 999_100, exemption_status: 'OBLIGATED_MID_YEAR_CROSSING' });
    const audits = await admin(async (c) => (await c.query<{ p: any }>(`SELECT payload AS p FROM ledger.audit_events
      WHERE tenant_id = $1 AND event_type = 'TAMIR_EXEMPTION_THRESHOLD_CROSSED'`, [A.tenantId])).rows);
    expect(audits).toHaveLength(1);
    expect(audits[0]!.p).toMatchObject({ tax_year: 2026, net_grams: 1_000_100, obligation_retroactive_from: '2026-01-01' });
    // the tracker is computed, never typed — not even by the guard role
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `UPDATE ledger.packaging_exemption_tracking SET threshold_crossed_at = NULL, exemption_status = 'EXEMPT_UNDER_1000KG',
         gross_packaging_grams = 0 WHERE tenant_id = $1`, [A.tenantId])), { code: '42501', msg: /TAMIR_EXEMPTION_SERVER_SIDE/ });
    await expectPgError(admin(async (c) => {
      await c.query(`SELECT set_config('ledger.r4r_tamir_refresh', $1, true)`, [A.tenantId]);
      await c.query(`UPDATE ledger.packaging_exemption_tracking SET threshold_crossed_at = NULL WHERE tenant_id = $1`, [A.tenantId]);
    }, A.tenantId), { code: '42501', msg: /TAMIR_EXEMPTION_CROSSING_STICKY/ });
  });

  it('#51 #88 filings: ANNUAL_AUDITED cannot reach SUBMITTED / CPA_AUDITED_FILED without the CPA licence, opinion and signature', async () => {
    const fid = await rpc<string>(`SELECT ledger.r4_prepare_tamir_filing($1, 2026, 'ANNUAL_AUDITED') AS r`, [A.tenantId]);
    const row = await admin(async (c) => (await c.query(`SELECT due_date::text, status, encode(file_sha256,'hex') h,
      summary_jsonb #>> '{sheets,01_Summary,workbook_sha256}' s, (summary_jsonb #>> '{sheets,01_Summary,cpa_signoff_required}')::boolean cpa
      FROM ledger.tamir_filings WHERE id = $1`, [fid])).rows[0]);
    expect(row).toMatchObject({ due_date: '2027-04-30', status: 'DRAFT', cpa: true });
    expect(row.h).toBe(row.s);
    const advance = (st: string, cpa?: Record<string, unknown>) =>
      rpc(`SELECT ledger.r4_advance_tamir_filing($1, $2, $3, $4::jsonb) AS r`, [A.tenantId, fid, st, cpa ? JSON.stringify(cpa) : null]);
    await expectPgError(advance('SUBMITTED'), { code: '23514', msg: /TAMIR_CPA_SIGNOFF_REQUIRED/ });
    await expectPgError(advance('CPA_AUDITED_FILED'), { code: '23514', msg: /TAMIR_CPA_SIGNOFF_REQUIRED/ });
    const opinion = '00000000-0000-4000-8000-0000000000aa';
    await expectPgError(advance('SUBMITTED', { cpa_auditor_user_id: A.ownerId, cpa_license_no: ' ​', cpa_opinion_attachment_id: opinion }),
      { code: '23514', msg: /TAMIR_CPA_SIGNOFF_REQUIRED/ });
    // the raw CHECK also refuses it underneath the trigger
    const chk = await admin(async (c) => (await c.query<{ d: string }>(`SELECT pg_get_constraintdef(oid) d FROM pg_constraint
      WHERE conrelid = 'ledger.tamir_filings'::regclass AND conname = 'tamir_filings_check1'`)).rows[0]!.d);
    expect(chk).toMatch(/cpa_opinion_attachment_id IS NOT NULL\) AND \(cpa_signed_at IS NOT NULL/);
    await advance('PENDING');
    await advance('SUBMITTED', { cpa_auditor_user_id: A.ownerId, cpa_license_no: 'SYN-CPA-0001', cpa_opinion_attachment_id: opinion });
    await expectPgError(advance('PENDING'), { code: '23514', msg: /TAMIR_FILING_STATUS_INVALID/ });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `UPDATE ledger.tamir_filings SET summary_jsonb = '{}'::jsonb WHERE id = $1`, [fid])), { code: '42501', msg: /TAMIR_FILING_IMMUTABLE/ });
    await expectPgError(rpc(`SELECT ledger.r4_prepare_tamir_filing($1, 2026, 'ANNUAL_AUDITED') AS r`, [A.tenantId]),
      { code: '42501', msg: /TAMIR_FILING_IMMUTABLE/ });
    await advance('CPA_AUDITED_FILED');
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(`DELETE FROM ledger.tamir_filings WHERE id = $1`, [fid])),
      { code: '42501', msg: /TAMIR_FILING_IMMUTABLE/ });
    // H1 can never be CPA_AUDITED_FILED; due dates are statutory
    const h1 = await rpc<string>(`SELECT ledger.r4_prepare_tamir_filing($1, 2026, 'H1') AS r`, [A.tenantId]);
    await expectPgError(rpc(`SELECT ledger.r4_advance_tamir_filing($1, $2, 'CPA_AUDITED_FILED', NULL) AS r`, [A.tenantId, h1]),
      { code: '23514', msg: /TAMIR_FILING_STATUS_INVALID/ });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `INSERT INTO ledger.tamir_filings (tenant_id, reporting_year, filing_period, due_date, summary_jsonb) VALUES ($1, 2027, 'H2', '2028-02-28', '{}')`,
      [A.tenantId])), { code: '23514' });
  });

  it('#51 zero-volume workbook shape: 0.000 kg / 0.00 ILS for DETAILED, REDUCED, TURNOVER × H1, H2, ANNUAL_AUDITED; isolation', async () => {
    // B: 2026 REDUCED (first year), 2028 TURNOVER — set above; add 2029 DETAILED
    await profile({ reporting_year: 2029, first_reporting_year: 2026, household_method: 'DETAILED', local_turnover_agorot: 1 }, B);
    const periods: [string, string, string][] = [['01-01', '06-30', 'H1'], ['07-01', '12-31', 'H2'], ['01-01', '12-31', 'ANNUAL_AUDITED']];
    for (const [year, method] of [[2026, 'REDUCED'], [2028, 'TURNOVER'], [2029, 'DETAILED']] as const) {
      for (const [from, to, period] of periods) {
        const txt = await rpc<string>(`SELECT ledger.v_tamir_packaging_report($1, $2::date, $3::date)::text AS r`,
          [B.tenantId, `${year}-${from}`, `${year}-${to}`], B);
        const s = JSON.parse(txt).sheets;
        const raw = txt; // numeric scale survives only in the text form (0.000 / 0.00)
        expect(s['01_Summary']).toMatchObject({ reporting_year: year, filing_period: period, household_method: method,
          exemption_status: 'EXEMPT_UNDER_1000KG', cpa_signoff_required: period === 'ANNUAL_AUDITED' });
        for (const k of ['cumulative_packaging_kg', 'total_household_kg', 'total_commercial_kg', 'total_deductions_kg'])
          expect(raw).toContain(`"${k}": 0.000`);
        for (const k of ['total_base_fee_ils', 'total_ecomod_adj_ils', 'total_payable_fee_ils']) expect(raw).toContain(`"${k}": 0.00`);
        for (const k of ['02_Household_BOM_Sales', '03_Industrial_Commercial', '04_Returns_Exports_Deductions', '05_EcoModulation_FeeCalc'])
          expect(s[k]).toEqual([]);
      }
    }
    await expectPgError(report('2026-01-01', '2026-03-31', B), { code: '22023', msg: /TAMIR_REPORT_PERIOD_INVALID/ });
    await expectPgError(report('2026-07-01', '2027-06-30', B), { code: '22023', msg: /TAMIR_REPORT_PERIOD_INVALID/ });
    await expectPgError(report('2030-01-01', '2030-12-31', B), { code: '23514', msg: /TAMIR_PROFILE_MISSING/ });
    // tenant B cannot read A's report; B's rows are invisible to A
    await expectPgError(t3(TEST_DB, B, (c) => c.query(`SELECT ledger.v_tamir_packaging_report($1,'2026-01-01','2026-06-30')`, [A.tenantId])),
      { code: '42501', msg: /TENANT_CONTEXT_MISMATCH/ });
    const seen = await t3(TEST_DB, A, async (c) => (await c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.tenant_tamir_profiles WHERE tenant_id = $1`, [B.tenantId])).rows[0]!.n);
    expect(Number(seen)).toBe(0);
  });
});
