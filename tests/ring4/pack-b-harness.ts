// Ring 4 Pack B (PACK_IMPORT_LANDED_COST) test harness — 100% synthetic fixtures.
// Builds on seedRing4Tenant + extendForBusiness; enables Pack A (FIFO) then Pack B through the real
// enable_pack() RPC, adds the Pack B control accounts, a customs broker with its own locked AP account,
// R VAT rules (full / reg. 18 2/3 / blocked), importer authorisations, REGULAR + BONDED warehouses,
// items, and seeding helpers for import cases and declarations. Stock exists only through Pack A's real
// documents (600 receipt, 200 / 820 / 610 exits, 830 transfer) and Pack B's real bonded release: no fixture
// writes inventory_movements / cost layers / consumptions directly (the Pack A movement guard forbids it).
import { Client } from 'pg';
import { doc, PackAFixture } from './pack-a-harness.js';
import { BizFixture, extendForBusiness } from '../ring3/business-harness.js';
import {
  adminDbUrl,
  enablePack,
  issueApprovalToken,
  Ring4TenantFixture,
  seedRing4Tenant,
  t3,
  withRole,
} from './db-harness.js';

export type Costing = 'FIFO' | 'MOVING_AVERAGE';

export interface PackBFixture {
  f: Ring4TenantFixture;
  biz: BizFixture;
  acc: {
    invNonBonded: string; invBonded: string; accrual: string; customsPayable: string;
    shrinkage: string; ppv: string; cogs: string; vatImport: string; brokerAp: string; nrv: string; grni: string;
  };
  costing: Costing;
  brokerId: string;
  whReg: string;
  whReg2: string;
  whBond: string;
  items: { a: string; b: string; c: string; noWeight: string };
  vat: { rFull: string; r23: string; rBlocked: string };
}

export async function adminTx<T>(db: string, tenantId: string | null, fn: (c: Client) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(db) });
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

export async function seedPackB(
  db: string,
  opts: { environment: 'LIVE' | 'SANDBOX'; vatId: string; deductionsFileNo: string; legalName: string; brokerVatId: string },
  costing: Costing = 'FIFO',
): Promise<PackBFixture> {
  const f = await seedRing4Tenant(db, opts);
  const biz = await extendForBusiness(db, f);
  await enablePack(db, f, 'PACK_INVENTORY_COMMERCE', { inventory_costing_method: costing, inventory_gl_mode: 'PERPETUAL' });
  await enablePack(db, f, 'PACK_IMPORT_LANDED_COST');
  return adminTx(db, f.tenantId, async (c) => {
    const acct = async (no: string, name: string, cls: string, role: string | null, sub = 'GENERAL', cpVat: string | null = null) => {
      const side = cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT';
      return (await c.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind, system_role,
           trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting, counterparty_vat_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'100','יבוא סינתטי','ILS',false,false,$8) RETURNING id`,
        [f.tenantId, no, name, cls, side, sub, role, cpVat])).rows[0]!.id;
    };
    const invBonded = await acct('1464', 'מלאי בערובה סינתטי', 'ASSET', 'INVENTORY_BONDED');
    const accrual = await acct('2402', 'עלויות יבוא לקבל סינתטי', 'LIABILITY', 'LANDED_COST_ACCRUAL');
    const customsPayable = await acct('2403', 'רשות המכס לשלם סינתטי', 'LIABILITY', 'CUSTOMS_AUTHORITY_PAYABLE');
    const shrinkage = await acct('5102', 'פחת מלאי סינתטי', 'EXPENSE', 'INVENTORY_SHRINKAGE_ADJ');
    const ppv = await acct('5103', 'הפרשי מחיר רכש סינתטי', 'EXPENSE', 'PURCHASE_PRICE_VARIANCE');
    const nrv = await acct('5104', 'ירידת ערך מלאי סינתטית', 'EXPENSE', 'INVENTORY_NRV_WRITEDOWN');
    const brokerAp = await acct('22010', 'עמיל מכס סינתטי', 'LIABILITY', null, 'SUPPLIER', opts.brokerVatId);
    const brokerId = (await c.query<{ id: string }>(
      `INSERT INTO ledger.suppliers (tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind, tax_classification,
         residency_code_856, entity_type_856, legal_name, vat_id, income_tax_file_no, occupation_856, default_deduction_type_856,
         default_system1000_section, assessing_office_name_code, street, house_no, city, country_code)
       VALUES ($1,'S-BRK1','200010',$2,'CUSTOMS_BROKER','IL_STANDARD','0','2','עמיל מכס סינתטי בע"מ',$3,$3,'עמילות','06',1,
               'תל אביב 04','הנמל','1','חיפה','IL') RETURNING id`, [f.tenantId, brokerAp, opts.brokerVatId])).rows[0]!.id;

    const wh = async (code: string, kind: string) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind) VALUES ($1,$2,'מחסן סינתטי',$3) RETURNING id`,
      [f.tenantId, code, kind])).rows[0]!.id;
    const whReg = await wh('WH-REG', 'REGULAR');
    const whReg2 = await wh('WH-REG2', 'REGULAR');
    const whBond = await wh('WH-BOND', 'BONDED');
    // Pack A documents the fixtures use (600 / 200 / 700 come from the Ring 2 seed)
    for (const dt of ['610', '820', '830']) {
      if (f.series[dt]) continue;
      f.series[dt] = (await c.query<{ id: string }>(
        `INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default)
         VALUES ($1,$2::text,'S'||$2::text,'STANDARD',$2::text,6,true) RETURNING id`, [f.tenantId, dt])).rows[0]!.id;
    }
    const item = async (sku: string, grams: number | null) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, unit_weight_grams, unit_volume_cm3)
       VALUES ($1,$2,'פריט יבוא סינתטי','STOCK',$3,1000) RETURNING id`, [f.tenantId, sku, grams])).rows[0]!.id;
    const items = { a: await item('IMP-A', 500), b: await item('IMP-B', 1500), c: await item('IMP-C', 250), noWeight: await item('IMP-NW', null) };

    const vr = async (code: string, num: number, den: number) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.vat_rules (tenant_id, rule_code, description, direction, effective_from, statutory_rate_bps,
         deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, default_input_category)
       VALUES ($1,$2,'רשימון יבוא סינתטי','INPUT','2024-01-01',1800,$3,$4,true,'R','OTHER') RETURNING id`,
      [f.tenantId, code, num, den])).rows[0]!.id;
    const vat = { rFull: f.vatRules.input18ImportR, r23: await vr('IN_18_R_2_3', 2, 3), rBlocked: await vr('IN_18_R_BLK', 0, 1) };

    for (const [kind, broker] of [['ANNUAL_IMPORTER_DECLARATION', null], ['CUSTOMS_BROKER_POA_168', brokerId]] as const) {
      await c.query(
        `INSERT INTO ledger.importer_authorizations (tenant_id, auth_kind, customs_broker_supplier_id, auth_ref_no, smart_card_cert_ref,
           valid_from, valid_to, retain_until)
         VALUES ($1,$2,$3,$4,'CERT-SYN-0001','2026-01-01','2027-12-31','2034-12-31')`,
        [f.tenantId, kind, broker, `AUTH-${kind.slice(0, 6)}`]);
    }
    // a 700 family IMPCOST line routes to LANDED_COST_ACCRUAL (the R4-ADJ-08 routing the cost-line guard checks)
    await c.query(
      `INSERT INTO ledger.gl_posting_rules (tenant_id, doc_type, counterparty_tax_class, item_family_code, line_role, target_gl_account_id, effective_from)
       VALUES ($1,'700','IL_STANDARD','IMPCOST','EXPENSE',$2,'2024-01-01')`, [f.tenantId, accrual]);
    await c.query(
      `INSERT INTO ledger.customs_tariffs (tenant_id, hs_code, description_he, general_duty_bps, purchase_tax_bps, specific_duty_agorot_per_unit)
       VALUES ($1,'3402200000','תכשירי ניקוי סינתטיים',1200,0,0), ($1,'3402900000','תכשיר כביסה סינתטי',800,1500,35)`, [f.tenantId]);


    return {
      f, biz, costing, brokerId, whReg, whReg2, whBond, items, vat,
      acc: { invNonBonded: f.r4Accounts.inventoryNonBonded, invBonded, accrual, customsPayable, shrinkage, ppv, nrv,
             grni: f.r4Accounts.grni, cogs: f.r4Accounts.cogs, vatImport: f.accounts.vatInputImportOther, brokerAp },
    };
  });
}

/** Approval token approved by U3 for an action U1 performs. */
export function tok(db: string, x: PackBFixture, action: string, target: string): Promise<string> {
  return t3(db, x.f, (c) => issueApprovalToken(c, x.f.tenantId, action, x.f.u3Id, target), x.f.keys.u3);
}

/** U1 tier-3 session (bound TIER3 key). */
export function asU1<T>(db: string, x: PackBFixture, fn: (c: Client) => Promise<T>): Promise<T> {
  return t3(db, x.f, fn);
}

export function asTier2<T>(db: string, x: PackBFixture, fn: (c: Client) => Promise<T>): Promise<T> {
  return withRole(db, 'il_erp_tier2_draft', x.f.tenantId, fn);
}

export async function scalar<T = string>(c: Client, sql: string, params: unknown[] = []): Promise<T> {
  const r = await c.query(sql, params);
  return Object.values(r.rows[0] ?? {})[0] as T;
}

let caseSeq = 0;
/** An import case driven to `status` through the tier-2 path (status transitions are trigger-validated). */
export async function mkCase(db: string, x: PackBFixture, o: { bonded?: boolean; status?: string; tradeAgreement?: string } = {}): Promise<string> {
  const n = ++caseSeq;
  return asTier2(db, x, async (c) => {
    const id = await scalar(c,
      `INSERT INTO ledger.import_cases (tenant_id, import_no, supplier_id, customs_broker_supplier_id, incoterms, origin_country_code,
         trade_agreement, transport_doc_kind, transport_doc_no, bl_awb_attachment_id, origin_proof_attachment_id, currency_code,
         destination_warehouse_id, created_by)
       VALUES ($1,$2,$3,$4,'FOB','DE',$5,'BL',$6,gen_random_uuid(),$7,'EUR',$8,$9) RETURNING id`,
      [x.f.tenantId, `IMP-${x.f.env}-${n}`, x.f.suppliers.foreign1, x.brokerId, o.tradeAgreement ?? 'NONE', `BL-SYN-${n}`,
       o.tradeAgreement && o.tradeAgreement !== 'NONE' ? '00000000-0000-4000-8000-000000000001' : null,
       o.bonded ? x.whBond : x.whReg, x.f.ownerId]);
    const target = o.status ?? (o.bonded ? 'BONDED_STORED' : 'CLEARED_PROVISIONAL');
    if (target !== 'DRAFT') {
      await c.query(`UPDATE ledger.import_cases SET status = 'IN_TRANSIT' WHERE tenant_id = $1 AND id = $2`, [x.f.tenantId, id]);
      if (target !== 'IN_TRANSIT') await c.query(`UPDATE ledger.import_cases SET status = $3 WHERE tenant_id = $1 AND id = $2`, [x.f.tenantId, id, target]);
    }
    return id;
  });
}

// ------------------------------------------------------------------ stock through Pack A's real documents
const pa = (x: PackBFixture) => x.f as unknown as PackAFixture;   // doc() reads only tenant / series / periods / vat / parties / keys

let itemSeq = 0;
/** A fresh set of items with the same weights as x.items (FIFO and chronology are per item: tests must not share stock). */
export async function freshItems(db: string, x: PackBFixture): Promise<PackBFixture['items']> {
  return adminTx(db, x.f.tenantId, async (c) => {
    const item = async (grams: number | null) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, unit_weight_grams, unit_volume_cm3)
       VALUES ($1,$2,'פריט יבוא סינתטי','STOCK',$3,1000) RETURNING id`, [x.f.tenantId, `IMP-F${++itemSeq}`, grams])).rows[0]!.id;
    return { a: await item(500), b: await item(1500), c: await item(250), noWeight: await item(null) };
  });
}

const poolWh = (x: PackBFixture, pool: string) => (pool === 'BONDED' ? x.whBond : x.whReg);

/** Movement + layer written by Pack A for one document line. */
async function movementOf(db: string, x: PackBFixture, lineId: string, sign: 1 | -1 = 1): Promise<{ movementId: string; layerId: string | null }> {
  return adminTx(db, x.f.tenantId, async (c) => {
    const r = (await c.query<{ m: string; l: string | null }>(
      `SELECT m.id AS m, l.id AS l FROM ledger.inventory_movements m
         LEFT JOIN ledger.inventory_cost_layers l ON l.tenant_id = m.tenant_id AND l.source_movement_id = m.id
        WHERE m.tenant_id = $1 AND m.source_document_line_id = $2 AND sign(m.qty_delta_scaled4) = $3
        ORDER BY m.movement_seq DESC LIMIT 1`, [x.f.tenantId, lineId, sign])).rows[0];
    if (!r) throw new Error(`no Pack A movement for document line ${lineId}`);
    return { movementId: r.m, layerId: r.l };
  });
}

/**
 * A root layer of an import case (or, with caseId null, plain stock): a real 600 goods receipt (finalize_document as U1) whose line names the case,
 * into the case's warehouse (BONDED or REGULAR). Pack A books DR INVENTORY_<pool> / CR GRNI at `value`.
 * qty in units (scaled x10000 here).
 */
export async function mkLayer(db: string, x: PackBFixture, o: { caseId: string | null; item: string; units: number; value: number; bonded?: boolean;
  date?: string }): Promise<{ layerId: string; movementId: string; docId: string; lineId: string }> {
  const r = await doc(db, pa(x), { type: '600', date: o.date ?? '2026-06-15', finalize: false,
    lines: [{ item: o.item, qty: o.units, total: o.value, wh: o.bonded ? x.whBond : x.whReg }] });
  if (o.caseId) {
    await adminTx(db, x.f.tenantId, (c) => c.query(
      `UPDATE ledger.document_lines SET import_case_id = $3 WHERE tenant_id = $1 AND id = $2`, [x.f.tenantId, r.lineIds[0], o.caseId]));
  }
  await asU1(db, x, (c) => c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [x.f.tenantId, r.docId, x.f.ownerId]));
  const m = await movementOf(db, x, r.lineIds[0]!);
  return { layerId: m.layerId!, movementId: m.movementId, docId: r.docId, lineId: r.lineIds[0]! };
}

const KIND_DOC: Record<string, string> = { SALES_DELIVERY_200: '200', GENERAL_OUT_820: '820', PURCHASE_RETURN_610: '610' };
/**
 * `units` of an item leave the pool of `layerId` through a real Pack A document of `kind` (200 sale, 820 write-off,
 * 610 return). Pack A picks the layers (FIFO by date / seq) and the cost; returns the outbound movement id.
 */
export async function consume(db: string, x: PackBFixture, o: { layerId: string; units: number; kind: keyof typeof KIND_DOC | string;
  date?: string; price?: number }): Promise<string> {
  const l = await adminTx(db, x.f.tenantId, async (c) => (await c.query<{ item_id: string; valuation_pool: string }>(
    `SELECT item_id, valuation_pool FROM ledger.inventory_cost_layers WHERE tenant_id = $1 AND id = $2`, [x.f.tenantId, o.layerId])).rows[0]!);
  const type = KIND_DOC[o.kind];
  if (!type) throw new Error(`consume: no Pack A document for ${o.kind}`);
  const r = await doc(db, pa(x), { type, date: o.date ?? '2026-06-20',
    lines: [{ item: l.item_id, qty: o.units, price: o.price ?? 100, wh: poolWh(x, l.valuation_pool) }] });
  return (await movementOf(db, x, r.lineIds[0]!, -1)).movementId;
}

/** A real 830 transfer between two REGULAR warehouses (same pool: Pack A moves quantity only, no layer, no consumption). */
export async function transfer830(db: string, x: PackBFixture, o: { item: string; units: number; date?: string }): Promise<string> {
  return (await doc(db, pa(x), { type: '830', date: o.date ?? '2026-06-18',
    lines: [{ item: o.item, qty: o.units, price: 0, wh: x.whReg, toWh: x.whReg2 }] })).docId;
}

/** NRV write-down of one (item, pool) to `nrv` agorot (Pack A RPC, U3-approved token). */
export async function nrvWritedown(db: string, x: PackBFixture, o: { item: string; nrv: number; date: string; pool?: string }): Promise<string> {
  const t = await tok(db, x, 'POST_INVENTORY_NRV', o.item);
  return asU1(db, x, (c) => scalar<string>(c, `SELECT ledger.post_inventory_nrv_writedown($1,$2,$3,$4,$5,'מחיר שוק סינתטי',$6)`,
    [x.f.tenantId, o.item, o.pool ?? 'NON_BONDED', o.date, o.nrv, t]));
}

let relSeq = 0;
/** A DRAFT bonded release of one line (tier 2) + its EX_BOND_RELEASE declaration; returns the release id. */
export async function mkRelease(db: string, x: PackBFixture, o: { caseId: string; layerId: string; item: string; units: number; duty: number;
  pt?: number; date?: string; withDecl?: boolean; declDuty?: number }): Promise<string> {
  const date = o.date ?? '2026-06-25';
  const id = await asTier2(db, x, async (c) => {
    const rid = await scalar<string>(c,
      `INSERT INTO ledger.bonded_warehouse_releases (tenant_id, import_case_id, release_no, release_date, from_warehouse_id, to_warehouse_id,
         duty_settlement_mode, broker_supplier_id, duty_paid_agorot, purchase_tax_paid_agorot)
       VALUES ($1,$2,$3,$4,$5,$6,'CUSTOMS_BROKER_AP',$7,$8,$9) RETURNING id`,
      [x.f.tenantId, o.caseId, `RLH-${++relSeq}-${o.caseId.slice(-8)}`, date, x.whBond, x.whReg, x.brokerId, o.duty, o.pt ?? 0]);
    await c.query(`INSERT INTO ledger.bonded_warehouse_release_lines (tenant_id, bonded_release_id, import_case_id, line_no, item_id,
        source_cost_layer_id, released_qty_scaled4) VALUES ($1,$2,$3,1,$4,$5,$6)`, [x.f.tenantId, rid, o.caseId, o.item, o.layerId, o.units * 10_000]);
    return rid;
  });
  if (o.withDecl !== false) {
    const duty = o.declDuty ?? o.duty;
    await mkDecl(db, x, { caseId: o.caseId, kind: 'EX_BOND_RELEASE', releaseId: id, date, lines: [{ item: o.item,
      value: o.units * 10_000 + duty, duty, pt: o.pt ?? 0, vat: Math.round(((o.units * 10_000 + duty + (o.pt ?? 0)) * 18) / 100) }] });
  }
  return id;
}

/** release_from_bonded_warehouse() as U1 with a U3 token; returns the release JE. */
export async function release(db: string, x: PackBFixture, id: string, token?: string): Promise<string> {
  return asU1(db, x, async (c) => scalar<string>(c, `SELECT ledger.release_from_bonded_warehouse($1,$2,$3)`,
    [x.f.tenantId, id, token ?? await tok(db, x, 'RELEASE_BONDED_WAREHOUSE', id)]));
}

/** Pack A subledger state of one (item, pool): {qty, value}. */
export async function poolState(db: string, x: PackBFixture, item: string, pool = 'NON_BONDED'): Promise<{ qty: number; value: number }> {
  return adminTx(db, x.f.tenantId, async (c) => {
    const r = (await c.query<{ qty: string; value: string }>(`SELECT s.qty, s.value FROM ledger._r4a_pool_state($1,$2,$3) s`,
      [x.f.tenantId, item, pool])).rows[0]!;
    return { qty: Number(r.qty), value: Number(r.value) };
  });
}

/** GL balance (debit - credit) of an account. */
export async function glBal(db: string, x: PackBFixture, account: string): Promise<number> {
  return adminTx(db, x.f.tenantId, async (c) => Number(await scalar(c,
    `SELECT COALESCE(sum(CASE WHEN side = 'DEBIT' THEN base_amount_agorot ELSE -base_amount_agorot END), 0)
       FROM ledger.journal_lines WHERE tenant_id = $1 AND account_id = $2`, [x.f.tenantId, account])));
}

let declSeq = 0;
export function declNo(): string {
  declSeq += 1;
  return `2610000${String(declSeq).padStart(4, '0')}`;  // 11 digits, last 9 non-zero
}

/**
 * A real customs evidence scan job (lane D's attachment_scan_jobs, source_kind CUSTOMS_DECLARATION) through the tier-2
 * enqueue path. customs_declarations.attachment_scan_job_id has a composite FK to it since 0250 (L6 integration I3).
 */
export async function mkCustomsScanJob(db: string, x: PackBFixture): Promise<string> {
  return asTier2(db, x, (c) => scalar(c,
    `SELECT ledger.l6d_scan_job_enqueue('CUSTOMS_DECLARATION', NULL, 's3://quarantine-syn/customs/' || gen_random_uuid() || '.pdf',
       'v1', public.digest(gen_random_uuid()::text, 'sha256'), 2048, (CURRENT_DATE + INTERVAL '8 years')::date) ->> 'scan_job_id'`));
}

export interface DeclLine { item: string; value: number; duty?: number; pt?: number; vat?: number; hs?: string }
/** A DRAFT customs declaration (+ HS lines) through the tier-2 path. */
export async function mkDecl(db: string, x: PackBFixture, o: {
  caseId: string; no?: string; kind?: 'HOME_USE' | 'BOND_ENTRY' | 'EX_BOND_RELEASE'; date?: string; vatRuleId?: string | null;
  settlement?: 'CUSTOMS_BROKER_AP' | 'DIRECT_CUSTOMS_PAYABLE'; releaseId?: string | null; lines: DeclLine[];
  base?: number; duty?: number; pt?: number; vat?: number; importerVatId?: string;
}): Promise<string> {
  const sum = (k: keyof DeclLine) => o.lines.reduce((s, l) => s + Number(l[k] ?? 0), 0);
  const settlement = o.settlement ?? 'CUSTOMS_BROKER_AP';
  const scanJobId = await mkCustomsScanJob(db, x);
  return asTier2(db, x, async (c) => {
    const id = await scalar(c,
      `INSERT INTO ledger.customs_declarations (tenant_id, declaration_no, declaration_kind, importer_vat_id, declaration_date, import_case_id,
         transport_doc_kind, transport_doc_no, bl_awb_attachment_id, bonded_release_id, customs_exchange_rate_micros,
         customs_taxable_base_agorot, duty_agorot, purchase_tax_agorot, import_vat_agorot, import_vat_rule_id, input_category,
         settlement_mode, broker_supplier_id, attachment_scan_job_id, retain_until)
       VALUES ($1,$2,$3,$4,$5,$6,'BL','BL-SYN',gen_random_uuid(),$7,3900000,$8,$9,$10,$11,$12,'OTHER',$13,$14,$15,'2033-12-31')
       RETURNING id`,
      [x.f.tenantId, o.no ?? declNo(), o.kind ?? 'HOME_USE', o.importerVatId ?? x.f.vatId, o.date ?? '2026-06-10', o.caseId, o.releaseId ?? null,
       o.base ?? sum('value'), o.duty ?? sum('duty'), o.pt ?? sum('pt'), o.vat ?? sum('vat'),
       o.vatRuleId === undefined ? ((o.vat ?? sum('vat')) > 0 ? x.vat.rFull : null) : o.vatRuleId,
       settlement, settlement === 'CUSTOMS_BROKER_AP' ? x.brokerId : null, scanJobId]);
    let n = 0;
    for (const l of o.lines) {
      await c.query(
        `INSERT INTO ledger.customs_declaration_lines (tenant_id, customs_declaration_id, line_no, item_id, hs_code, customs_value_agorot,
           duty_agorot, purchase_tax_agorot, vat_agorot) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [x.f.tenantId, id, ++n, l.item, l.hs ?? '3402200000', l.value, l.duty ?? 0, l.pt ?? 0, l.vat ?? 0]);
    }
    return id;
  });
}

/** A cost line through the tier-2 path. */
export function mkCostLine(db: string, x: PackBFixture, o: {
  caseId: string; amount: number; category?: string; stage?: 'ESTIMATED_ACCRUAL' | 'ACTUAL_INVOICED' | 'SUPPLEMENTARY_ACTUAL';
  method?: string; supplierDoc?: { id: string; lineId: string } | null; declId?: string | null;
}): Promise<string> {
  return asTier2(db, x, (c) => scalar(c,
    `INSERT INTO ledger.import_case_cost_lines (tenant_id, import_case_id, cost_category, cost_stage, allocation_method,
       supplier_document_id, supplier_document_line_id, customs_declaration_id, amount_ex_vat_agorot, created_by)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
    [x.f.tenantId, o.caseId, o.category ?? 'FREIGHT_SEA_AIR', o.stage ?? 'ESTIMATED_ACCRUAL', o.method ?? 'BY_QUANTITY',
     o.supplierDoc?.id ?? null, o.supplierDoc?.lineId ?? null, o.declId ?? null, o.amount, x.f.ownerId]));
}

let docSeq = 0;
/** A FINALIZED 700 (finalize_document) with one line; family IMPCOST routes it to LANDED_COST_ACCRUAL. */
export async function finalize700Line(db: string, x: PackBFixture, o: { net: number; vat?: number; family?: string | null; supplierId?: string;
  vatRuleId?: string; date?: string; draft?: boolean }): Promise<{ id: string; lineId: string }> {
  const n = ++docSeq;
  const date = o.date ?? '2026-06-12';
  const vat = o.vat ?? 0;
  return asU1(db, x, async (c) => {
    const id = await scalar(c,
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, supplier_id, supplier_doc_no, doc_date, posting_date, value_date,
         vat_period_id, currency_code, fx_rate_unit, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
         amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
       VALUES ($1,'700',$2,'DRAFT',$3,$4,$5,$5,$5,$6,'ILS',1,$7,0,0,$7,$8,$9,0,$10) RETURNING id`,
      [x.f.tenantId, x.f.series['700'] ?? null, o.supplierId ?? x.f.suppliers.local1, `SYN-PB-${n}`, date,
       x.f.periods2026[Number(date.slice(5, 7))], o.net, vat, o.net + vat, x.f.ownerId]);
    const lineId = await scalar(c,
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
         item_family_code)
       VALUES ($1,$2,1,'2','הובלה ימית סינתטית',10000,$3,0,$4,$5,$6,$7,$8) RETURNING id`,
      [x.f.tenantId, id, o.net * 10_000, o.net, o.vatRuleId ?? (vat === 0 ? x.biz.vatInput0 : x.f.vatRules.input18Full), vat === 0 ? 0 : 1800,
       vat, o.family === undefined ? 'IMPCOST' : o.family]);
    if (!o.draft) await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [x.f.tenantId, id, x.f.ownerId]);
    return { id, lineId };
  });
}

/** JE lines of a JE as {account_id: signed debit amount}. */
export async function jeNet(db: string, x: PackBFixture, jeId: string): Promise<Record<string, number>> {
  return adminTx(db, x.f.tenantId, async (c) => {
    const r = await c.query<{ account_id: string; net: string }>(
      `SELECT account_id, sum(CASE side WHEN 'DEBIT' THEN base_amount_agorot ELSE -base_amount_agorot END) AS net
         FROM ledger.journal_lines WHERE tenant_id = $1 AND journal_entry_id = $2 GROUP BY account_id`, [x.f.tenantId, jeId]);
    return Object.fromEntries(r.rows.map((row) => [row.account_id, Number(row.net)]));
  });
}

/** Audit rows r4_apply_stock_cost_adjustment() keeps per batch (one per applied entry). */
export async function staged(db: string, x: PackBFixture, batchRef: string) {
  return adminTx(db, x.f.tenantId, async (c) =>
    (await c.query(`SELECT * FROM ledger.r4b_stock_cost_adjustment_staging WHERE tenant_id = $1 AND batch_ref = $2 ORDER BY seq`,
      [x.f.tenantId, batchRef])).rows);
}
