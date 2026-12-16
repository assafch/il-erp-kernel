// Ring 3 Gate A3 — #36 cash flow without double counting, per currency, + what-if scenarios (100% synthetic data).
// One ILS 700 walks open -> approved run -> dispatched -> settled; an EUR 700 and a JPY forecast item stay in
// their own currencies; scenarios are a pure read.
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  expectPgError,
  issueApprovalToken,
  Ring3TenantFixture,
  seedRing3Tenant,
  withR3,
} from './db-harness.js';
import { BizFixture, extendForBusiness, feedLine, finalize700, giveSupplierBank } from './business-harness.js';

const TEST_DB = 'il_erp_ring3_cashflow_test';
let A: Ring3TenantFixture;
let B: BizFixture;

async function admin<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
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
const t3 = <T>(key: string, fn: (c: Client) => Promise<T>) => withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, key, fn);
const u1 = <T>(fn: (c: Client) => Promise<T>) => t3(A.keys.u1, fn);
const ins = (sql: string, params: unknown[]) => u1(async (c) => (await c.query<{ id: string }>(sql, params)).rows[0]!.id);

const FROM = '2026-06-01', TO = '2026-07-31';
type Line = { k: string; d: string; ccy: string; amt: number };
const lines = (scenario: string | null = null) => u1(async (c) => (await c.query<{ k: string; d: string; ccy: string; amt: string }>(
  `SELECT source_kind k, to_char(cash_date,'YYYY-MM-DD') d, currency_code ccy, signed_minor amt
     FROM ledger.read_cashflow_forecast_lines($1,$2,$3,$4) ORDER BY cash_date, currency_code, source_kind`,
  [A.tenantId, FROM, TO, scenario])).rows.map((r) => ({ ...r, amt: Number(r.amt) })) as Line[]);
const byCcy = (scenario: string | null = null) => u1(async (c) => (await c.query<{ ccy: string; net: string }>(
  `SELECT currency_code ccy, sum(net_minor) net FROM ledger.read_cashflow_forecast_by_currency($1,$2,$3,$4) GROUP BY currency_code ORDER BY 1`,
  [A.tenantId, FROM, TO, scenario])).rows.map((r) => [r.ccy, Number(r.net)]));

let L700 = '', E700 = '', E_DUE = '', CAT_OUT = '', CAT_IN = '', JPY_ITEM = '', ILS_ITEM = '';

describe('Ring 3 Gate A3 — #36 cash flow and scenarios', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    A = await seedRing3Tenant(TEST_DB, {
      environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברת תזרים סינתטית בע"מ',
    });
    B = await extendForBusiness(TEST_DB, A);
    await giveSupplierBank(TEST_DB, A, A.suppliers.local2, { code: '12', branch: '600', account: A.validAccounts12[10] });
    // ILS 700 overdue before the window (lands on its first day); EUR 700 inside the window
    L700 = await finalize700(TEST_DB, A, B, { supplierId: A.suppliers.local2, net: 1_000_000, vat: 0, date: '2026-05-20', vatRuleId: B.vatInput0 });
    E700 = await finalize700(TEST_DB, A, B, { supplierId: A.suppliers.foreign1, net: 3_900_000, vat: 0, date: '2026-06-10',
      ccy: 'EUR', fxRateMicros: 3_900_000, fxTotalMinor: 1_000_000, vatRuleId: B.vatInput0 });
    E_DUE = (await admin((c) => c.query<{ d: string }>(
      `SELECT to_char(greatest(COALESCE(due_date, doc_date), $2::date),'YYYY-MM-DD') d FROM ledger.documents WHERE id=$1`, [E700, FROM]))).rows[0]!.d;
    CAT_OUT = await ins(`INSERT INTO ledger.cashflow_categories (tenant_id, category_code, category_name, direction) VALUES ($1,'CF-OUT','ספקי חו"ל','OUTFLOW') RETURNING id`, [A.tenantId]);
    CAT_IN = await ins(`INSERT INTO ledger.cashflow_categories (tenant_id, category_code, category_name, direction) VALUES ($1,'CF-IN','גבייה','INFLOW') RETURNING id`, [A.tenantId]);
    const item = (cat: string, date: string, ccy: string, amt: number) => ins(
      `INSERT INTO ledger.cashflow_forecast_items (tenant_id, category_id, item_kind, description, expected_date, currency_code, amount_minor)
       VALUES ($1,$2,'ONE_OFF_COMMITMENT','פריט סינתטי',$3,$4,$5) RETURNING id`, [A.tenantId, cat, date, ccy, amt]);
    JPY_ITEM = await item(CAT_OUT, '2026-06-20', 'JPY', 500_000);
    ILS_ITEM = await item(CAT_IN, '2026-07-05', 'ILS', 2_000_015);
    // a superseded item (the EUR 700 replaced it) and a cancelled one are never counted
    const sup = await item(CAT_OUT, '2026-06-12', 'EUR', 999_999);
    const can = await item(CAT_OUT, '2026-06-13', 'ILS', 777);
    await admin(async (c) => {
      await c.query(`UPDATE ledger.cashflow_forecast_items SET status='SUPERSEDED', superseded_by_document_id=$2 WHERE id=$1`, [sup, E700]);
      await c.query(`UPDATE ledger.cashflow_forecast_items SET status='CANCELLED' WHERE id=$1`, [can]);
      // rates: EUR 4.00 on 29/05; JPY 2.40 per 100 yen (rate_unit 100, 0 minor units)
      await c.query(`INSERT INTO ledger.fx_rates (tenant_id, from_currency, to_currency, rate_date, rate_unit, rate_micros, source)
                     VALUES ($1,'EUR','ILS','2026-05-29',1,4000000,'BOI_OFFICIAL'), ($1,'JPY','ILS','2026-05-29',100,2400000,'BOI_OFFICIAL')`, [A.tenantId]);
    });
  }, 120_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('#36 one 700 counted once from open to settled; EUR and JPY never mixed with ILS; consolidated ILS honours rate_unit; scenarios are a pure, exact read', async () => {
    const baseline: Line[] = [
      { k: 'OPEN_700', d: '2026-06-01', ccy: 'ILS', amt: -1_000_000 },
      { k: 'OPEN_700', d: E_DUE, ccy: 'EUR', amt: -1_000_000 },
      { k: 'FORECAST', d: '2026-06-20', ccy: 'JPY', amt: -500_000 },
      { k: 'FORECAST', d: '2026-07-05', ccy: 'ILS', amt: 2_000_015 },
    ].sort((a, b) => (a.d + a.ccy + a.k).localeCompare(b.d + b.ccy + b.k));
    expect(await lines()).toEqual(baseline);
    expect(await byCcy()).toEqual([['EUR', -1_000_000], ['ILS', 1_000_015], ['JPY', -500_000]]);
    // consolidated: ILS 1,000,015 + EUR -1,000,000 c x 4.00 + JPY -500,000 x 2.40/100 (agorot)
    const cons = async (asOf: string) => u1(async (c) => (await c.query<{ s: string }>(
      `SELECT sum(net_ils_agorot) s FROM ledger.read_cashflow_forecast_consolidated_ils($1,$2,$3,$4)`, [A.tenantId, FROM, TO, asOf])).rows[0]!.s);
    expect(Number(await cons('2026-06-01'))).toBe(1_000_015 - 4_000_000 - 1_200_000);
    await expectPgError(cons('2026-05-28'), { code: 'P0002', msg: /R3_FX_RATE_MISSING: .* for EUR,JPY/ });
    // a read-only tier reads the forecast too
    const ro = await withR3(TEST_DB, 'il_erp_tier1_ro', A.tenantId, null, async (c) => (await c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.read_cashflow_forecast_lines($1,$2,$3)`, [A.tenantId, FROM, TO])).rows[0]!.n);
    expect(Number(ro)).toBe(4);

    // the ILS 700 enters a run: PENDING_APPROVAL changes nothing; APPROVED moves it to RUN_ITEM net + RUN_WHT
    const run = await u1(async (c) => {
      const r = (await c.query<{ id: string }>(`INSERT INTO ledger.payment_runs (tenant_id, rail, source_bank_account_id, payment_date, currency_code)
        VALUES ($1,'MASAV_IL',$2,'2026-06-15','ILS') RETURNING id`, [A.tenantId, A.bank.ils])).rows[0]!.id;
      const item = (await c.query<{ id: string }>(
        `INSERT INTO ledger.payment_run_items (tenant_id, payment_run_id, item_seq, masav_seq, supplier_id, wht_system1000_section_no,
           wht_deduction_type_code, wht_withheld_by, wht_base_mode, wht_basis, wht_rate_pct_applied, net_ex_vat_agorot, vat_agorot,
           gross_agorot, wht_agorot, net_payable_agorot, payee_reference_20)
         VALUES ($1,$2,1,1,$3,1,'01','PAYER','INC_VAT','GROSS',30,1000000,0,1000000,300000,700000,'SYNCF0001') RETURNING id`,
        [A.tenantId, r, A.suppliers.local2])).rows[0]!.id;
      await c.query(`INSERT INTO ledger.payment_run_item_allocations (tenant_id, payment_run_item_id, supplier_id, allocation_target_kind, doc_type,
         supplier_document_id, allocated_gross_agorot) VALUES ($1,$2,$3,'SUPPLIER_DOC_700','700',$4,1000000)`, [A.tenantId, item, A.suppliers.local2, L700]);
      await c.query(`SELECT ledger.submit_payment_run($1,$2)`, [A.tenantId, r]);
      return r;
    });
    expect(await lines()).toEqual(baseline);
    const tok = await t3(A.keys.u3, (c) => issueApprovalToken(c, A.tenantId, 'APPROVE_PAYMENT_RUN', A.u3Id, run));
    await t3(A.keys.u3, (c) => c.query(`SELECT ledger.approve_payment_run($1,$2,$3)`, [A.tenantId, run, tok]));
    const approved: Line[] = [
      { k: 'OPEN_700', d: E_DUE, ccy: 'EUR', amt: -1_000_000 },
      { k: 'RUN_ITEM', d: '2026-06-15', ccy: 'ILS', amt: -700_000 },
      { k: 'FORECAST', d: '2026-06-20', ccy: 'JPY', amt: -500_000 },
      { k: 'FORECAST', d: '2026-07-05', ccy: 'ILS', amt: 2_000_015 },
      { k: 'RUN_WHT', d: '2026-07-15', ccy: 'ILS', amt: -300_000 },
    ].sort((a, b) => (a.d + a.ccy + a.k).localeCompare(b.d + b.ccy + b.k));
    expect(await lines()).toEqual(approved);
    expect(await byCcy()).toEqual([['EUR', -1_000_000], ['ILS', 1_000_015], ['JPY', -500_000]]); // same total, counted once

    // dispatched: the 700 is reconciled (closed in the AP subledger) but the cash has not left -> still RUN_ITEM once
    await u1(async (c) => {
      await c.query(
        `INSERT INTO ledger.masav_batches (tenant_id, payment_run_id, file_format, encoding, masav_institution_code, masav_sender_code,
           masav_serial_no, masav_value_date, record_count, control_sum_agorot, file_sha256, storage_uri)
         VALUES ($1,$2,'MASAV_128_IL','CP862_VISUAL','12345678','54321',1,'2026-06-15',1,700000,$3,'s3://worm/masav/cf.dat')`,
        [A.tenantId, run, crypto.randomBytes(32)]);
      await c.query(`SELECT ledger.dispatch_payment_run($1,$2)`, [A.tenantId, run]);
    });
    expect(await lines()).toEqual(approved);

    // settled: the net left the bank (an actual), the withheld 300,000 stays forecast for the 102 on 15/07
    const out = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 700_000, dir: 'OUTFLOW', date: '2026-06-15' });
    await u1((c) => c.query(`SELECT ledger.settle_payment_run($1,$2,$3)`, [A.tenantId, run, out]));
    const settled = approved.filter((l) => l.k !== 'RUN_ITEM');
    expect(await lines()).toEqual(settled);
    const act = await u1(async (c) => (await c.query<{ d: string; ccy: string; n: string; net: string }>(
      `SELECT to_char(cash_date,'YYYY-MM-DD') d, currency_code ccy, tx_count n, net_minor net FROM ledger.read_cashflow_actuals($1,$2,$3)`,
      [A.tenantId, FROM, TO])).rows);
    expect(act).toEqual([{ d: '2026-06-15', ccy: 'ILS', n: '1', net: '-700000' }]);
    // once the month's 102 is a statutory row, RUN_WHT leaves (the statutory row carries it when ACCRUED)
    await admin(async (c) => c.query(`SET LOCAL ROLE il_erp_guard`).then(() => c.query(
      `INSERT INTO ledger.statutory_tax_payments (tenant_id, tax_kind, report_period_code, fiscal_period_id, due_date, amount_due_agorot, created_by)
       VALUES ($1,'WHT_102_SUPPLIER','202606',$2,'2026-07-15',300000,$3)`, [A.tenantId, A.periods2026[6], A.ownerId])));
    expect(await lines()).toEqual(settled.filter((l) => l.k !== 'RUN_WHT'));
    await admin(async (c) => c.query(`SET LOCAL ROLE il_erp_guard`).then(() =>
      c.query(`UPDATE ledger.statutory_tax_payments SET status='ACCRUED' WHERE tax_kind='WHT_102_SUPPLIER'`)));
    expect(await lines()).toEqual(settled.map((l) => (l.k === 'RUN_WHT' ? { ...l, k: 'STATUTORY' } : l)));

    // what-if: shift the EUR 700 +30 days, scale the ILS inflow to 33.33%, drop the JPY item, add a hypothetical outflow,
    // and try to shift the ILS 700 that is already inside an approved run (no effect: committed)
    const scn = await ins(`INSERT INTO ledger.cashflow_scenarios (tenant_id, scenario_name, base_as_of_date) VALUES ($1,'פסימי',$2) RETURNING id`, [A.tenantId, FROM]);
    const adj = (sql: string, p: unknown[]) => ins(`INSERT INTO ledger.cashflow_scenario_adjustments (tenant_id, scenario_id, ${sql} RETURNING id`, [A.tenantId, scn, ...p]);
    await adj(`adjustment_kind, target_document_id, shift_days) VALUES ($1,$2,'SHIFT_DAYS',$3,30)`, [E700]);
    await adj(`adjustment_kind, target_document_id, shift_days) VALUES ($1,$2,'SHIFT_DAYS',$3,10)`, [L700]);
    await adj(`adjustment_kind, target_forecast_item_id, scale_bps) VALUES ($1,$2,'SCALE_PCT',$3,3333)`, [ILS_ITEM]);
    await adj(`adjustment_kind, target_forecast_item_id) VALUES ($1,$2,'EXCLUDE_ITEM',$3)`, [JPY_ITEM]);
    await adj(`adjustment_kind, category_id, currency_code, amount_minor, expected_date) VALUES ($1,$2,'ADD_HYPOTHETICAL_FLOW',$3,'ILS',-50000,'2026-06-25')`, [CAT_OUT]);
    const counts = () => admin(async (c) => (await c.query<{ s: string }>(
      `SELECT (SELECT count(*) FROM ledger.cashflow_scenario_adjustments) || '/' || (SELECT count(*) FROM ledger.journal_entries)
              || '/' || (SELECT count(*) FROM ledger.cashflow_forecast_items) s`)).rows[0]!.s);
    const before = await counts();
    const eurShifted = new Date(Date.parse(`${E_DUE}T00:00:00Z`) + 30 * 86_400_000).toISOString().slice(0, 10);
    expect(await lines(scn)).toEqual([
      { k: 'HYPOTHETICAL', d: '2026-06-25', ccy: 'ILS', amt: -50_000 },
      { k: 'FORECAST', d: '2026-07-05', ccy: 'ILS', amt: 666_605 },          // 2,000,015 x 0.3333 = 666,604.9995 -> 666,605
      { k: 'STATUTORY', d: '2026-07-15', ccy: 'ILS', amt: -300_000 },
      ...(eurShifted <= TO ? [{ k: 'OPEN_700', d: eurShifted, ccy: 'EUR', amt: -1_000_000 }] : []),
    ].sort((a, b) => (a.d + a.ccy + a.k).localeCompare(b.d + b.ccy + b.k)));
    expect(await lines()).toEqual(settled.map((l) => (l.k === 'RUN_WHT' ? { ...l, k: 'STATUTORY' } : l))); // baseline untouched
    expect(await counts()).toBe(before);                                                                     // nothing written
    await expectPgError(lines(crypto.randomUUID()), { code: 'P0002', msg: /R3_SCENARIO_NOT_FOUND/ });
    await expectPgError(u1((c) => c.query(`SELECT * FROM ledger.read_cashflow_forecast_lines($1,'2026-07-01','2026-06-01')`, [A.tenantId])),
      { code: '22023', msg: /R3_CASHFLOW_WINDOW/ });
  });
});
