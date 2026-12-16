// Ring 4 · Pack A (PACK_INVENTORY_COMMERCE) test harness — 100% synthetic fixtures.
// Builds on seedRing4Tenant: the remaining Pack A control accounts, series for 600-910, warehouses,
// items (plain, lot-tracked, virtual kit), and a document builder that goes through the real
// finalize_document() / record_shaam_outcome() wrappers as U1.
import { Client } from 'pg';
import {
  adminDbUrl,
  enablePack,
  issueApprovalToken,
  Ring4TenantFixture,
  seedRing4Tenant,
  t3,
  withR3,
} from './db-harness.js';

export interface PackAFixture extends Ring4TenantFixture {
  pa: {
    acc: { invBonded: string; shrink: string; scrap: string; nrv: string; changePeriodic: string; ppv: string; fx: string };
    wh: { main: string; second: string; bonded: string; consIn: string };
    items: { a: string; b: string; lot: string; kit: string; x: string; y: string; svc: string };
    lots: { early: string; late: string; expired: string; held: string };
  };
}

export async function adminTx<T>(dbName: string, tenantId: string | null, fn: (c: Client) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(dbName) });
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

export async function seedPackA(
  dbName: string,
  opts: { environment: 'LIVE' | 'SANDBOX'; vatId: string; deductionsFileNo: string; legalName: string },
  settings: Record<string, unknown> = { inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERPETUAL' },
  noSeal = false
): Promise<PackAFixture> {
  const base = await seedRing4Tenant(dbName, opts);
  await enablePack(dbName, base, 'PACK_INVENTORY_COMMERCE', settings);
  // LIVE fixtures cut over at seed time (no imported opening balances): the first live posting would otherwise
  // seal the tenant after the test's OPENING_800 receipts and trip the R4-ADJ-19 gap gate.
  if (opts.environment === 'LIVE' && !noSeal) {
    await adminTx(dbName, base.tenantId, (c) =>
      c.query(`UPDATE ledger.tenants SET migration_sealed_at = now() WHERE id = $1 AND migration_sealed_at IS NULL`, [base.tenantId]));
  }
  const pa = await adminTx(dbName, base.tenantId, async (c) => {
    const acct = async (no: string, name: string, cls: string, role: string) => {
      const side = cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT';
      return (await c.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind, system_role,
           trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting)
         VALUES ($1,$2,$3,$4,$5,'GENERAL',$6,'100','מלאי סינתטי','ILS',false,false) RETURNING id`,
        [base.tenantId, no, name, cls, side, role])).rows[0]!.id;
    };
    let fx = (await c.query<{ id: string }>(
      `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND system_role = 'FX_DIFF' AND is_active ORDER BY id LIMIT 1`,
      [base.tenantId])).rows[0]?.id;
    if (!fx) fx = await acct('6901', 'הפרשי שער סינתטיים', 'EXPENSE', 'FX_DIFF');
    const acc = {
      invBonded: await acct('1402', 'מלאי במחסן ערובה סינתטי', 'ASSET', 'INVENTORY_BONDED'),
      shrink: await acct('5201', 'פחת מלאי סינתטי', 'EXPENSE', 'INVENTORY_SHRINKAGE_ADJ'),
      scrap: await acct('5202', 'גריעת מלאי סינתטית', 'EXPENSE', 'INVENTORY_SCRAP_EXPENSE'),
      nrv: await acct('5203', 'ירידת ערך מלאי סינתטית', 'EXPENSE', 'INVENTORY_NRV_WRITEDOWN'),
      changePeriodic: await acct('5204', 'שינוי במלאי סינתטי', 'EXPENSE', 'INVENTORY_CHANGE_PERIODIC'),
      ppv: await acct('5205', 'סטיית מחיר רכש סינתטית', 'EXPENSE', 'PURCHASE_PRICE_VARIANCE'),
      fx,
    };
    const series: Record<string, string> = { ...base.series };
    for (const dt of ['345', '610', '800', '810', '820', '830', '840', '900', '910']) {
      if (series[dt]) continue;
      series[dt] = (await c.query<{ id: string }>(
        `INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default)
         VALUES ($1,$2::text,'S'||$2::text,'STANDARD',$2::text,6,true) RETURNING id`, [base.tenantId, dt])).rows[0]!.id;
    }
    const wh = async (code: string, kind: string, isDefault = false) =>
      (await c.query<{ id: string }>(
        `INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind, is_default)
         VALUES ($1,$2,$3,$4,$5) RETURNING id`, [base.tenantId, code, `מחסן ${code}`, kind, isDefault])).rows[0]!.id;
    const whs = {
      main: await wh('W1', 'REGULAR', true),
      second: await wh('W2', 'REGULAR'),
      bonded: await wh('WB', 'BONDED'),
      consIn: await wh('WC', 'CONSIGNMENT_IN'),
    };
    const item = async (sku: string, kind: string, lots = false) =>
      (await c.query<{ id: string }>(
        `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, track_lots)
         VALUES ($1,$2,$3,$4,$5) RETURNING id`, [base.tenantId, sku, `פריט ${sku}`, kind, lots])).rows[0]!.id;
    const items = {
      a: await item('SYN-A', 'STOCK'),
      b: await item('SYN-B', 'STOCK'),
      lot: await item('SYN-L', 'STOCK', true),
      kit: await item('SYN-K', 'VIRTUAL_KIT'),
      x: await item('SYN-X', 'STOCK'),
      y: await item('SYN-Y', 'STOCK'),
      svc: await item('SYN-S', 'SERVICE'),
    };
    // kit = 2 X + 1/3 Y (rational ratio 1 : 3 parent units)
    await c.query(
      `INSERT INTO ledger.item_components (tenant_id, parent_item_id, component_item_id, parent_qty_scaled4, component_qty_scaled4,
         component_rounding_mode, is_info_only, effective_from, sort_order)
       VALUES ($1,$2,$3,10000,20000,'EXACT_SCALED4',false,'2026-01-01',1),
              ($1,$2,$4,30000,10000,'EXACT_SCALED4',false,'2026-01-01',2),
              ($1,$2,$5,10000,10000,'EXACT_SCALED4',true,'2026-01-01',3)`,
      [base.tenantId, items.kit, items.x, items.y, items.a]);
    const lot = async (no: string, exp: string | null, qc = 'RELEASED') =>
      (await c.query<{ id: string }>(
        `INSERT INTO ledger.inventory_lots (tenant_id, item_id, lot_no, expiry_date, qc_status) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
        [base.tenantId, items.lot, no, exp, qc])).rows[0]!.id;
    const lots = {
      early: await lot('L-EARLY', '2026-09-30'),
      late: await lot('L-LATE', '2027-03-31'),
      expired: await lot('L-OLD', '2026-01-31'),
      held: await lot('L-HELD', '2027-12-31', 'QUARANTINE'),
    };
    return { acc, wh: whs, items, lots, series };
  });
  const { series, ...rest } = pa;
  return { ...base, series, pa: rest };
}

export interface LineSpec {
  item?: string | null;
  qty: number;              // units (may be fractional, scaled4 precision)
  price?: number;           // agorot per unit, ex VAT
  total?: number;           // or the exact line total in agorot (unit price derived)
  wh?: string | null;
  toWh?: string | null;
  lot?: string | null;
  financialOnly?: boolean;
  fxMinor?: number | null;  // line_total_fx_minor (foreign documents)
  docDiscountAlloc?: number;
  importCase?: string | null; // document_lines.import_case_id (Pack B tagging)
}

export interface DocSpec {
  type: string;
  customer?: string | null;
  supplier?: string | null;
  date?: string;
  lines: LineSpec[];
  /** link the new document's lines to earlier lines before finalizing: [targetLineIndex, sourceLineId, kind, qty?] */
  links?: Array<{ line: number; source: string; kind: string; qty?: number | null }>;
  finalize?: boolean;      // default true
  overrideToken?: string | null;
  ccy?: string;
  fxRateMicros?: number | null;
  key?: string;            // API key of the acting user (default U1)
  vatRule?: string | null; // VAT rule of every line (default: output18 / L for a sale, input18Full for a purchase)
}

let supplierDocSeq = 0;
const SALES = new Set(['100', '200', '205', '210', '300', '305', '310', '320', '330', '340', '345']);
const PURCHASES = new Set(['500', '600', '610', '700', '710']);
export const s4 = (q: number) => Math.round(q * 10_000);

export async function draftDoc(c: Client, f: PackAFixture, o: DocSpec): Promise<{ docId: string; lineIds: string[] }> {
  const date = o.date ?? '2026-06-15';
  const month = Number(date.slice(5, 7));
  const year = Number(date.slice(0, 4));
  const period = year === 2025 ? f.periods2025[month]! : f.periods2026[month]!;
  const isSale = SALES.has(o.type);
  const isPurch = PURCHASES.has(o.type);
  const customer = o.customer !== undefined ? o.customer : isSale ? f.customers.b2b1 : null;
  const supplier = o.supplier !== undefined ? o.supplier : isPurch ? f.suppliers.local1 : null;
  // BH-30: the kernel refuses an S / T fact for a party with no VAT id (spec 02 §3.2 field 2). A sale to a customer
  // with no VAT id therefore uses the statutory L rule (same rate). `vatRule` overrides the rule; its rate comes from the rule.
  let vatRule = isSale ? f.vatRules.output18 : isPurch ? f.vatRules.input18Full : null;
  let bps = vatRule ? 1800 : 0;
  if (o.vatRule !== undefined) {
    vatRule = o.vatRule;
    bps = vatRule
      ? (await c.query<{ bps: number }>(`SELECT statutory_rate_bps AS bps FROM ledger.vat_rules WHERE id = $1`, [vatRule])).rows[0]!.bps
      : 0;
  } else if (isSale && customer) {
    const l = (await c.query<{ id: string | null }>(
      `SELECT r.id FROM ledger.customers cu
         LEFT JOIN ledger.vat_rules r ON r.tenant_id = cu.tenant_id AND r.rule_code = 'IL_STATUTORY_OUT_L'
              AND r.effective_from <= $3::date AND (r.effective_to IS NULL OR r.effective_to >= $3::date)
        WHERE cu.tenant_id = $1 AND cu.id = $2 AND COALESCE(cu.vat_union_id, cu.vat_id) IS NULL`,
      [f.tenantId, customer, date])).rows[0];
    if (l?.id) vatRule = l.id;
  }
  const lines = o.lines.map((l) => {
    const total = l.total ?? Math.round(l.qty * (l.price ?? 0));
    return { ...l, total, vat: Math.round((total * bps) / 10_000) };
  });
  const net = lines.reduce((s, l) => s + l.total, 0);
  const vat = lines.reduce((s, l) => s + l.vat, 0);
  const fxTotal = (o.ccy ?? 'ILS') === 'ILS' ? null : lines.reduce((s, l) => {
    const fxNet = l.fxMinor ?? 0;
    return s + fxNet + Math.round((fxNet * bps) / 10_000);
  }, 0);
  const d = (await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, supplier_id, supplier_doc_no,
       doc_date, posting_date, value_date, vat_period_id, dispatch_timestamp, currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
       amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
       vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
     VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$7,$7,$8,$9,$10,$11,1,$16,$12,0,0,$12,$13,$14,0,$15) RETURNING id`,
    [f.tenantId, o.type, f.series[o.type] ?? null, customer, supplier,
     isPurch ? `SYN-PA-${++supplierDocSeq}` : null, date, vatRule ? period : null,
     ['200', '205'].includes(o.type) ? `${date}T10:00:00+03:00` : null,
     o.ccy ?? 'ILS', o.fxRateMicros ?? null, net, vat, net + vat, f.ownerId, fxTotal])).rows[0]!.id;
  if (['330', '331'].includes(o.type)) {
    const orig = o.links?.[0]
      ? (await c.query<{ document_id: string }>(`SELECT document_id FROM ledger.document_lines WHERE id = $1`, [o.links[0].source])).rows[0]!.document_id
      : null;
    await c.query(`UPDATE ledger.documents SET credit_reason = 'החזרת סחורה סינתטית', original_document_id = $2 WHERE id = $1`, [d, orig]);
  }
  const lineIds: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]!;
    lineIds.push((await c.query<{ id: string }>(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, item_id, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
         warehouse_id, to_warehouse_id, lot_id, is_financial_credit_only, line_total_fx_minor, line_doc_discount_alloc_agorot, import_case_id)
       VALUES ($1,$2,$3,'2',$4,'שורה סינתטית',$5,$6,0,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id`,
      [f.tenantId, d, i + 1, l.item ?? null, s4(l.qty), Math.round((l.total * 10_000 * 10_000) / s4(l.qty)), l.total, vatRule, bps, l.vat,
       l.wh ?? null, l.toWh ?? null, l.lot ?? null, l.financialOnly ?? false, l.fxMinor ?? null, l.docDiscountAlloc ?? 0,
       l.importCase ?? null])).rows[0]!.id);
  }
  for (const k of o.links ?? []) {
    const src = (await c.query<{ document_id: string }>(`SELECT document_id FROM ledger.document_lines WHERE id = $1`, [k.source])).rows[0]!;
    await c.query(
      `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id, link_kind,
         is_primary_base_doc, linked_qty_scaled4)
       VALUES ($1,$2,$3,$4,$5,$6,true,$7)`,
      [f.tenantId, src.document_id, k.source, d, lineIds[k.line]!, k.kind, k.qty == null ? null : s4(k.qty)]);
  }
  return { docId: d, lineIds };
}

export async function finalize(c: Client, f: PackAFixture, docId: string, overrideToken: string | null = null): Promise<string> {
  const r = await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`, [f.tenantId, docId, f.ownerId, overrideToken]);
  return (await c.query<{ status: string }>(`SELECT status FROM ledger.documents WHERE id = $1`, [docId])).rows[0]!.status ?? String(r.rowCount);
}

/** Draft + (by default) finalize, in one U1 transaction. */
export async function doc(dbName: string, f: PackAFixture, o: DocSpec): Promise<{ docId: string; lineIds: string[]; status: string }> {
  return withR3(dbName, 'il_erp_tier3_post', f.tenantId, o.key ?? f.keys.u1, async (c) => {
    const r = await draftDoc(c, f, o);
    const status = o.finalize === false ? 'DRAFT' : await finalize(c, f, r.docId, o.overrideToken ?? null);
    return { ...r, status };
  });
}

export async function shaamApprove(dbName: string, f: PackAFixture, docId: string): Promise<void> {
  await withR3(dbName, 'il_erp_tier3_post', f.tenantId, f.keys.u1, (c) =>
    c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'APPROVED','RESPONDED',$3,'202606150000123456')`,
      [f.tenantId, docId, f.ownerId]));
}

export async function shaamRefuse(dbName: string, f: PackAFixture, docId: string): Promise<void> {
  // BH-138 (0940): the decision is approved by U3 and run by the OWNER (approver <> acting user). A bound session may
  // only mint tokens approved by its own actor, so U3's session mints it.
  const tok = await t3(dbName, f, (c) => issueApprovalToken(c, f.tenantId, 'SHAAM_DECISION', f.u3Id, docId), f.keys.u3);
  await withR3(dbName, 'il_erp_tier3_post', f.tenantId, f.keys.u1, async (c) => {
    await c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','סירוב סינתטי')`,
      [f.tenantId, docId, f.ownerId]);
    await c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CANCEL','RESPONDED',$3,NULL,NULL,NULL,NULL,$4)`,
      [f.tenantId, docId, f.ownerId, tok]);
  });
}

/** OVERRIDE_NEGATIVE_STOCK token approved by U3 for `targetId` (the document). */
export function negativeStockToken(dbName: string, f: PackAFixture, targetId: string): Promise<string> {
  return t3(dbName, f, (c) => issueApprovalToken(c, f.tenantId, 'OVERRIDE_NEGATIVE_STOCK', f.u3Id, targetId), f.keys.u3);
}

// ---------------------------------------------------------------- read helpers (admin, bypass RLS)
export interface Bal { onHand: number; reserved: number }
export async function bal(dbName: string, f: PackAFixture, item: string, wh: string, lot: string | null = null): Promise<Bal> {
  return adminTx(dbName, f.tenantId, async (c) => {
    const r = (await c.query<{ o: string; r: string }>(
      `SELECT on_hand_qty_scaled4 o, reserved_qty_scaled4 r FROM ledger.inventory_stock_balances
        WHERE tenant_id=$1 AND item_id=$2 AND warehouse_id=$3 AND lot_id IS NOT DISTINCT FROM $4`, [f.tenantId, item, wh, lot])).rows[0];
    return { onHand: Number(r?.o ?? 0), reserved: Number(r?.r ?? 0) };
  });
}

export async function q<T extends Record<string, unknown>>(dbName: string, f: PackAFixture, sql: string, params: unknown[] = []): Promise<T[]> {
  return adminTx(dbName, f.tenantId, async (c) => (await c.query<T>(sql, params)).rows);
}

/** GL balance (debit - credit, agorot) of an account. */
export async function glBal(dbName: string, f: PackAFixture, account: string): Promise<number> {
  const r = await q<{ b: string }>(dbName, f,
    `SELECT COALESCE(sum(CASE WHEN jl.side='DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END),0) b
       FROM ledger.journal_lines jl WHERE jl.tenant_id=$1 AND jl.account_id=$2`, [f.tenantId, account]);
  return Number(r[0]!.b);
}

/** Subledger value of one (item, pool): open layers at their current value. */
export async function poolValue(dbName: string, f: PackAFixture, item: string, pool = 'NON_BONDED'): Promise<{ qty: number; value: number }> {
  const r = await q<{ qty: string; value: string }>(dbName, f,
    `SELECT s.qty, s.value FROM ledger._r4a_pool_state($1,$2,$3) s`, [f.tenantId, item, pool]);
  return { qty: Number(r[0]!.qty), value: Number(r[0]!.value) };
}

/** Finalize an existing draft as U1 (optionally with an OVERRIDE_NEGATIVE_STOCK token). */
export async function finalizeDoc(dbName: string, f: PackAFixture, docId: string, token: string | null = null): Promise<string> {
  return withR3(dbName, 'il_erp_tier3_post', f.tenantId, f.keys.u1, (c) => finalize(c, f, docId, token));
}

let itemSeq = 0;
/** A fresh catalog item (no history). */
export async function newItem(dbName: string, f: PackAFixture, kind = 'STOCK', lots = false): Promise<string> {
  const sku = `SYN-N${++itemSeq}`;
  return adminTx(dbName, f.tenantId, async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, track_lots) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
    [f.tenantId, sku, `פריט ${sku}`, kind, lots])).rows[0]!.id);
}

/** Journal lines of a document's pack entries: {mode: {accountId: signed amount (+ debit)}}. */
export async function packJe(dbName: string, f: PackAFixture, docId: string): Promise<Record<string, Record<string, number>>> {
  const rows = await q<{ m: string; a: string; v: string }>(dbName, f,
    `SELECT je.entry_mode m, jl.account_id a,
            sum(CASE WHEN jl.side='DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) v
       FROM ledger.journal_entries je JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
      WHERE je.tenant_id = $1 AND je.source_doc_id = $2 AND je.source_system = 'PACK:inventory_movements'
      GROUP BY 1, 2`, [f.tenantId, docId]);
  const out: Record<string, Record<string, number>> = {};
  for (const r of rows) (out[r.m] ??= {})[r.a] = Number(r.v);
  return out;
}
