// Ring 3 Gate A3 — business functions on real PostgreSQL 16 (100% synthetic data).
// Every 700 is a real FINALIZED document (finalize_document), every payee bank detail comes
// through the anti-BEC request/approve path, every feed batch period is the line's own date.
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { createDraftJE } from '../ring1/db-harness.js';
import { generateMasavFile } from '../../src/compliance/masav-and-bank-validator.js';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  expectPgError,
  issueApprovalToken,
  openR3Session,
  Ring3TenantFixture,
  seedRing3Tenant,
  waitUntilBlocked,
  withR3,
} from './db-harness.js';
import { BizFixture, depositChecks, extendForBusiness, feedLine, finalize700, giveSupplierBank } from './business-harness.js';

const TEST_DB = 'il_erp_ring3_business_test';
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
const asGuard = <T>(fn: (c: Client) => Promise<T>) => admin(async (c) => { await c.query('SET LOCAL ROLE il_erp_guard'); return fn(c); });
const t3 = <T>(key: string, fn: (c: Client) => Promise<T>) => withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, key, fn);
const u1 = <T>(fn: (c: Client) => Promise<T>) => t3(A.keys.u1, fn);
const mint = (action: string, target: string) => t3(A.keys.u3, (c) => issueApprovalToken(c, A.tenantId, action, A.u3Id, target));
const fin700 = (supplierId: string, net: number, vat: number, date: string, extra: Partial<Parameters<typeof finalize700>[3]> = {}) =>
  finalize700(TEST_DB, A, B, { supplierId, net, vat, date, ...extra });

/** signed GL balance (DEBIT +) of an account, optionally limited to entries of one source/external_ref prefix */
async function bal(account: string, refPrefix?: string): Promise<number> {
  const r = await admin((c) => c.query<{ b: string }>(
    `SELECT COALESCE(sum(CASE WHEN l.side='DEBIT' THEN l.base_amount_agorot ELSE -l.base_amount_agorot END),0) b
       FROM ledger.journal_lines l JOIN ledger.journal_entries e ON e.id = l.journal_entry_id
      WHERE l.account_id = $1 AND e.status = 'POSTED' AND ($2::text IS NULL OR e.external_ref LIKE $2 || '%')`, [account, refPrefix ?? null]));
  return Number(r.rows[0]!.b);
}
const apOpen = async (doc: string) =>
  Number((await admin((c) => c.query<{ o: string }>(`SELECT ledger._r3_doc_ap_open($1,$2) o`, [A.tenantId, doc]))).rows[0]!.o);

async function newRun(c: Client, date: string, rail = 'MASAV_IL', ccy = 'ILS', bank = A.bank.ils): Promise<string> {
  return (await c.query<{ id: string }>(
    `INSERT INTO ledger.payment_runs (tenant_id, rail, source_bank_account_id, payment_date, currency_code)
     VALUES ($1,$2,$3,$4,$5) RETURNING id`, [A.tenantId, rail, bank, date, ccy])).rows[0]!.id;
}
/** a payer-withheld item on the INC_VAT base (spec #25): wht = round(gross * rate / 100) */
async function addItem(c: Client, run: string, seq: number, sup: string, net: number, vat: number, rate: number,
  extra: { checkId?: string } = {}): Promise<{ id: string; gross: number; wht: number; netPay: number }> {
  const gross = net + vat, wht = Math.round((gross * rate) / 100);
  const id = (await c.query<{ id: string }>(
    `INSERT INTO ledger.payment_run_items (tenant_id, payment_run_id, item_seq, masav_seq, supplier_id, wht_system1000_section_no,
       wht_deduction_type_code, wht_withheld_by, wht_base_mode, wht_basis, wht_rate_pct_applied, net_ex_vat_agorot, vat_agorot,
       gross_agorot, wht_agorot, net_payable_agorot, payee_reference_20, outgoing_check_id)
     VALUES ($1,$2,$3,$3,$4,1,'01','PAYER','INC_VAT','GROSS',$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
    [A.tenantId, run, seq, sup, rate, net, vat, gross, wht, gross - wht, `${String(seq).padStart(4, '0')}${run.replace(/\D/g, '').slice(0, 12)}`,
     extra.checkId ?? null])).rows[0]!.id;
  return { id, gross, wht, netPay: gross - wht };
}
async function allocate(c: Client, item: string, sup: string, doc: string, amount: number, fx: number | null = null): Promise<void> {
  await c.query(
    `INSERT INTO ledger.payment_run_item_allocations (tenant_id, payment_run_item_id, supplier_id, allocation_target_kind, doc_type,
       supplier_document_id, allocated_gross_agorot, allocated_fx_minor) VALUES ($1,$2,$3,'SUPPLIER_DOC_700','700',$4,$5,$6)`,
    [A.tenantId, item, sup, doc, amount, fx]);
}
async function submitApprove(run: string): Promise<void> {
  await u1((c) => c.query(`SELECT ledger.submit_payment_run($1,$2)`, [A.tenantId, run]));
  const tok = await mint('APPROVE_PAYMENT_RUN', run);
  await t3(A.keys.u3, (c) => c.query(`SELECT ledger.approve_payment_run($1,$2,$3)`, [A.tenantId, run, tok]));
}
async function masavFile(c: Client, run: string, day: string): Promise<void> {
  const s = (await c.query<{ n: string; s: string }>(
    `SELECT count(*) n, sum(net_payable_agorot) s FROM ledger.payment_run_items WHERE payment_run_id=$1`, [run])).rows[0]!;
  await c.query(
    `INSERT INTO ledger.masav_batches (tenant_id, payment_run_id, file_format, encoding, masav_institution_code, masav_sender_code,
       masav_serial_no, masav_value_date, record_count, control_sum_agorot, file_sha256, storage_uri)
     VALUES ($1,$2,'MASAV_128_IL','CP862_VISUAL','12345678','54321',1,$3,$4,$5,$6,'s3://worm/masav/biz.dat')`,
    [A.tenantId, run, day, Number(s.n), Number(s.s), crypto.randomBytes(32)]);
}
const dispatch = (run: string) => u1((c) => c.query(`SELECT ledger.dispatch_payment_run($1,$2)`, [A.tenantId, run]));
const lock102 = (y: number, m: number) =>
  u1((c) => c.query(`SELECT ledger.lock_form102_filing($1,'SUPPLIER_WHT',$2::smallint,$3::smallint,$4)`, [A.tenantId, y, m, A.ownerId]));
const whtRows = (item: string) => admin((c) => c.query<{ payment_date: string; gross: string; tax: string; bank: string; rev: string | null; xtok: string | null }>(
  `SELECT to_char(payment_date,'YYYY-MM-DD') payment_date, gross_payment_inc_vat_agorot gross, tax_withheld_agorot tax,
          bank_withheld_tax_agorot bank, reverses_ledger_id rev, cross_year_reversal_token_id xtok
     FROM ledger.withholding_tax_ledger WHERE source_payment_run_item_id = $1 ORDER BY created_at, id`, [item]));

let RATE = 0; // statutory floor for local2 (no certificate)

describe('Ring 3 Gate A3 — business functions', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    A = await seedRing3Tenant(TEST_DB, {
      environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברת עסקים סינתטית בע"מ',
    });
    B = await extendForBusiness(TEST_DB, A);
    await giveSupplierBank(TEST_DB, A, A.suppliers.local1, { code: '12', branch: '600', account: A.validAccounts12[9] });
    await giveSupplierBank(TEST_DB, A, A.suppliers.local2, { code: '12', branch: '600', account: A.validAccounts12[10] });
    await giveSupplierBank(TEST_DB, A, A.suppliers.foreign1, { iban: 'DE89370400440532013000', bic: 'COBADEFFXXX' });
    RATE = (await admin((c) => c.query<{ r: number }>(
      `SELECT r FROM ledger.effective_wht_rate($1,$2,1::smallint,'01','2026-05-01') AS t(r, cert, basis)`, [A.tenantId, A.suppliers.local2]))).rows[0]!.r;
  }, 180_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  // --------------------------------------------------------------------------
  it('#25 dispatch posts the payment: AP closed, WHT 30% on the INC_VAT gross, Masav on 70%, one WHT row, repeat dispatch is a no-op; (e) a payment outside runs lowers the open balance', async () => {
    expect(RATE).toBe(30);
    const doc = await fin700(A.suppliers.local2, 1_000_000, 180_000, '2026-05-04');
    expect(await apOpen(doc)).toBe(1_180_000);
    const run = await u1(async (c) => {
      const r = await newRun(c, '2026-05-11');
      const it = await addItem(c, r, 1, A.suppliers.local2, 1_000_000, 180_000, RATE);
      expect([it.gross, it.wht, it.netPay]).toEqual([1_180_000, 354_000, 826_000]);
      await allocate(c, it.id, A.suppliers.local2, doc, 1_180_000);
      return r;
    });
    await submitApprove(run);
    // spec conflict, recorded: the DB pays a supplier with no WHT certificate at the 30% statutory floor, but the TS REG-12
    // gate refuses a '006' credit file for a payee without a valid certificate unless an exemption/override is passed.
    // The builder never invents that exemption: for this run the TS generator fails closed.
    await admin((c) => c.query(`UPDATE ledger.tenants SET masav_institution_code='12345678', masav_sender_code='54321' WHERE id=$1`, [A.tenantId]));
    const b = (await u1((c) => c.query<{ j: { header: Record<string, string>; txs: { bankCode: number; branchNo: number; accountNo: string;
        payeeVatOrId: string; payeeNameHe: string; amountAgorot: string; reference20: string }[];
        supplierWhtCertChecks: { payeeTaxId: string; certValidUntil: string | null; hasBookkeepingCert: boolean }[] } }>(
      `SELECT ledger.read_masav_credit_file_input($1,$2,'2026-05-10') j`, [A.tenantId, run]))).rows[0]!.j;
    expect(b.supplierWhtCertChecks.map((k) => [k.certValidUntil, k.hasBookkeepingCert])).toEqual([[null, false]]);
    expect(() => generateMasavFile({ ...(b.header as unknown as Parameters<typeof generateMasavFile>[0]), kind: 'CREDITS', supplierWhtCertChecks: b.supplierWhtCertChecks },
      b.txs.map((t) => ({ ...t, amountAgorot: BigInt(t.amountAgorot) })))).toThrow(/MASAV_EXPIRED_SUPPLIER_WHT_CERT/);
    await expectPgError(dispatch(run), { code: '55000', msg: /R3_RUN_NO_MASAV_FILE/ });
    await u1((c) => masavFile(c, run, '2026-05-11'));
    const masavBefore = await bal(A.r3Accounts.masavClearing);
    const whtBefore = await bal(B.acc.whtPayable);
    await dispatch(run);
    await dispatch(run); // repeat: no-op
    const item = (await admin((c) => c.query<{ id: string; item_status: string; internal_recon_id: string }>(
      `SELECT id, item_status, internal_recon_id FROM ledger.payment_run_items WHERE payment_run_id=$1`, [run]))).rows[0]!;
    expect(item.item_status).toBe('DISPATCHED');
    expect(item.internal_recon_id).toBeTruthy();
    expect((await whtRows(item.id)).rows).toEqual([{ payment_date: '2026-05-11', gross: '1180000', tax: '354000', bank: '0', rev: null, xtok: null }]);
    expect(await bal(B.acc.whtPayable) - whtBefore).toBe(-354_000);
    expect(await bal(A.r3Accounts.masavClearing) - masavBefore).toBe(-826_000);
    expect(await apOpen(doc)).toBe(0);
    const ctl = await admin((c) => c.query<{ s: string }>(`SELECT control_sum_agorot s FROM ledger.masav_batches WHERE payment_run_id=$1`, [run]));
    expect(Number(ctl.rows[0]!.s)).toBe(826_000);
    // the system reconciliation cannot be cancelled directly
    await expectPgError(u1((c) => c.query(`SELECT ledger.cancel_reconciliation($1,$2,$3,NULL,NULL,NULL,NULL)`, [A.tenantId, item.internal_recon_id, A.ownerId])),
      { code: '42501', msg: /R3_RECON_SYSTEM_ORIGIN/ });
    // settlement: one bank OUTFLOW for the file total
    const wrong = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 826_001, dir: 'OUTFLOW', date: '2026-05-12' });
    await expectPgError(u1((c) => c.query(`SELECT ledger.settle_payment_run($1,$2,$3)`, [A.tenantId, run, wrong])), { code: '23514', msg: /R3_SETTLE_AMOUNT_MISMATCH/ });
    const tx = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 826_000, dir: 'OUTFLOW', date: '2026-05-12' });
    const bankBefore = await bal(A.r3Accounts.bankIls);
    await u1((c) => c.query(`SELECT ledger.settle_payment_run($1,$2,$3)`, [A.tenantId, run, tx]));
    expect(await bal(A.r3Accounts.bankIls) - bankBefore).toBe(-826_000);
    expect(await bal(A.r3Accounts.masavClearing) - masavBefore).toBe(0);
    const st = await admin((c) => c.query<{ status: string }>(`SELECT status FROM ledger.payment_runs WHERE id=$1`, [run]));
    expect(st.rows[0]!.status).toBe('SETTLED');

    // weakness (e): a payment made OUTSIDE any run (manual JE reconciled to the 700) lowers the open balance
    const doc2 = await fin700(A.suppliers.local2, 100_000, 18_000, '2026-05-04');
    const manual = await asGuard(async (c) => {
      const je = (await c.query<{ id: string }>(
        `SELECT ledger._r3_post_je($1,$2,'CASH_DISBURSEMENT','2026-05-06','תשלום ידני','TREASURY:TEST','MANUAL-1',$3::jsonb,NULL) id`,
        [A.tenantId, A.ownerId, JSON.stringify([
          { account_id: A.r2Accounts.apSupplier2, side: 'DEBIT', amount: 50_000 },
          { account_id: A.r3Accounts.bankIls, side: 'CREDIT', amount: 50_000 }])])).rows[0]!.id;
      return je;
    });
    void manual;
    const lines = await admin((c) => c.query<{ ap: string; pay: string }>(
      `SELECT (SELECT journal_line_id FROM ledger._r3_doc_ap_lines($1,$2) LIMIT 1) ap,
              (SELECT l.id FROM ledger.journal_lines l JOIN ledger.journal_entries e ON e.id=l.journal_entry_id
                WHERE e.external_ref='MANUAL-1' AND l.side='DEBIT') pay`, [A.tenantId, doc2]));
    await u1((c) => c.query(`SELECT ledger.create_reconciliation($1,$2,'2026-05-06',$3::jsonb,$4,NULL,NULL)`,
      [A.tenantId, A.r2Accounts.apSupplier2, JSON.stringify([
        { journal_line_id: lines.rows[0]!.ap, allocated_signed_agorot: -50_000 },
        { journal_line_id: lines.rows[0]!.pay, allocated_signed_agorot: 50_000 }]), A.ownerId]));
    expect(await apOpen(doc2)).toBe(68_000);
    await u1(async (c) => {
      const r = await newRun(c, '2026-05-13');
      const it = await addItem(c, r, 1, A.suppliers.local2, 100_000, 18_000, RATE);
      await c.query('SAVEPOINT s');
      await expectPgError(allocate(c, it.id, A.suppliers.local2, doc2, 118_000), { code: '23514', msg: /R3_ALLOCATION_EXCEEDS_OPEN_BALANCE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await allocate(c, it.id, A.suppliers.local2, doc2, 68_000);
    });
  });
  // --------------------------------------------------------------------------
  it('#26 SWIFT_FX section 170 (code 08, bank withholds): 700 at 3.90 paid at 4.00 -> FX_DIFF 1,000 NIS, WHT payable 0, Form 102 not charged, AP closed', async () => {
    const doc = await fin700(A.suppliers.foreign1, 3_900_000, 0, '2026-06-01',
      { ccy: 'EUR', fxRateMicros: 3_900_000, fxTotalMinor: 1_000_000, vatRuleId: B.vatInput0 });
    expect(await apOpen(doc)).toBe(3_900_000);
    const run = await u1(async (c) => {
      const r = await newRun(c, '2026-06-15', 'SWIFT_FX', 'EUR', A.bank.eur);
      const item = (await c.query<{ id: string }>(
        `INSERT INTO ledger.payment_run_items (tenant_id, payment_run_id, item_seq, supplier_id, wht_system1000_section_no,
           wht_deduction_type_code, wht_withheld_by, wht_base_mode, wht_basis, wht_rate_pct_applied, net_ex_vat_agorot, vat_agorot,
           gross_agorot, wht_agorot, bank_withheld_tax_agorot, net_payable_agorot, fx_currency_code, fx_gross_minor, fx_wht_minor,
           fx_net_minor, fx_rate_micros, payee_reference_20)
         VALUES ($1,$2,1,$3,1,'08','BANK_SEC170','INC_VAT','GROSS',0,4000000,0,4000000,0,1000000,4000000,'EUR',1000000,0,1000000,4000000,'SYN-SWIFT-1')
         RETURNING id`, [A.tenantId, r, A.suppliers.foreign1])).rows[0]!.id;
      // the whole 10,000 EUR against 0.01 NIS of base would leave the 700 open (and payable again): refused
      await c.query('SAVEPOINT s');
      await expectPgError(allocate(c, item, A.suppliers.foreign1, doc, 1, 1_000_000), { code: '23514', msg: /R3_ALLOCATION_FX_BASE_MISMATCH/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(allocate(c, item, A.suppliers.foreign1, doc, 3_900_000, null), { code: '23514', msg: /R3_ALLOCATION_FX_MISMATCH/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await allocate(c, item, A.suppliers.foreign1, doc, 3_900_000, 1_000_000);
      return r;
    });
    await submitApprove(run);
    const fx0 = await bal(A.accounts.fxDiff), wht0 = await bal(B.acc.whtPayable), eur0 = await bal(A.r3Accounts.bankEur);
    await dispatch(run);
    expect(await bal(A.accounts.fxDiff) - fx0).toBe(100_000);
    expect(await bal(B.acc.whtPayable) - wht0).toBe(0);
    expect(await bal(A.r3Accounts.bankEur) - eur0).toBe(-4_000_000);
    expect(await apOpen(doc)).toBe(0);
    const eurLine = await admin((c) => c.query<{ fx: string; ccy: string }>(
      `SELECT l.fx_amount_minor fx, l.fx_currency_code ccy FROM ledger.journal_lines l JOIN ledger.journal_entries e ON e.id=l.journal_entry_id
        WHERE e.external_ref LIKE 'ITEM:%' AND l.account_id=$1`, [A.r3Accounts.bankEur]));
    expect(eurLine.rows).toEqual([{ fx: '1000000', ccy: 'EUR' }]);
    const item = (await admin((c) => c.query<{ id: string }>(`SELECT id FROM ledger.payment_run_items WHERE payment_run_id=$1`, [run]))).rows[0]!.id;
    expect((await whtRows(item)).rows).toEqual([{ payment_date: '2026-06-15', gross: '4000000', tax: '0', bank: '1000000', rev: null, xtok: null }]);
    await lock102(2026, 6);
    const f = await admin((c) => c.query<{ g: string; t: string }>(
      `SELECT filed_gross_non_div_nis g, filed_tax_non_div_nis t FROM ledger.form102_filings WHERE tax_year=2026 AND tax_month=6`));
    expect(f.rows[0]).toEqual({ g: '0', t: '0' });
  });

  // --------------------------------------------------------------------------
  it('#27 Form 102 phantom race (READ COMMITTED): dispatch vs lock of a month with no filing row serialises; dispatch after the lock writes 0 WHT rows', async () => {
    const mkRun = async (date: string) => {
      const doc = await fin700(A.suppliers.local2, 100_000, 18_000, date);
      const run = await u1(async (c) => {
        const r = await newRun(c, date);
        const it = await addItem(c, r, 1, A.suppliers.local2, 100_000, 18_000, RATE);
        await allocate(c, it.id, A.suppliers.local2, doc, 118_000);
        return r;
      });
      await submitApprove(run);
      await u1((c) => masavFile(c, run, date));
      return run;
    };
    // (1) dispatch first, lock waits on the uncommitted month row, then files the dispatched WHT
    const run7 = await mkRun('2026-07-14');
    const a = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    const b = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3);
    try {
      await a.client.query(`SELECT ledger.dispatch_payment_run($1,$2)`, [A.tenantId, run7]);
      const pb = b.client.query(`SELECT ledger.lock_form102_filing($1,'SUPPLIER_WHT',2026::smallint,7::smallint,$2)`, [A.tenantId, A.u3Id]);
      await waitUntilBlocked(TEST_DB, b.pid);
      await a.client.query('COMMIT');
      await pb;
      await b.client.query('COMMIT');
    } finally {
      await a.client.end(); await b.client.end();
    }
    const f7 = await admin((c) => c.query<{ status: string; t: string }>(
      `SELECT status, filed_tax_non_div_nis t FROM ledger.form102_filings WHERE tax_year=2026 AND tax_month=7`));
    expect(f7.rows[0]).toEqual({ status: 'LOCKED', t: '354' }); // 35,400 agorot -> 354 NIS
    // (2) lock first; the dispatch waits, then is refused: zero WHT rows land in the locked month
    const run8 = await mkRun('2026-08-11');
    const c1 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3);
    const c2 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    try {
      await c1.client.query(`SELECT ledger.lock_form102_filing($1,'SUPPLIER_WHT',2026::smallint,8::smallint,$2)`, [A.tenantId, A.u3Id]);
      const p2 = c2.client.query(`SELECT ledger.dispatch_payment_run($1,$2)`, [A.tenantId, run8]);
      await waitUntilBlocked(TEST_DB, c2.pid);
      await c1.client.query('COMMIT');
      await expectPgError(p2, { code: '23514', msg: /FORM102_MONTH_LOCKED/ });
      await c2.client.query('ROLLBACK');
    } finally {
      await c1.client.end(); await c2.client.end();
    }
    const n8 = await admin((c) => c.query<{ n: string }>(`SELECT count(*) n FROM ledger.withholding_tax_ledger WHERE tax_year=2026 AND tax_month=8`));
    expect(n8.rows[0]!.n).toBe('0');
    const s8 = await admin((c) => c.query<{ status: string }>(`SELECT status FROM ledger.payment_runs WHERE id=$1`, [run8]));
    expect(s8.rows[0]!.status).toBe('APPROVED');
  });

  // --------------------------------------------------------------------------
  it('#28 one Masav line of 10 returned across the month (102 March locked): positive reversal, 700 open again, negative WHT in April, 9 stay SETTLED; across the year needs REVERSE_WHT_CROSS_YEAR', async () => {
    const docs: string[] = [];
    for (let i = 0; i < 10; i++) docs.push(await fin700(A.suppliers.local2, 100_000, 18_000, '2026-03-02'));
    const { run, items } = await u1(async (c) => {
      const r = await newRun(c, '2026-03-31');
      const items: string[] = [];
      for (let i = 0; i < 10; i++) {
        const it = await addItem(c, r, i + 1, A.suppliers.local2, 100_000, 18_000, RATE);
        await allocate(c, it.id, A.suppliers.local2, docs[i]!, 118_000);
        items.push(it.id);
      }
      return { run: r, items };
    });
    await submitApprove(run);
    await u1((c) => masavFile(c, run, '2026-03-31'));
    await dispatch(run);
    const out = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 826_000, dir: 'OUTFLOW', date: '2026-03-31' });
    await u1((c) => c.query(`SELECT ledger.settle_payment_run($1,$2,$3)`, [A.tenantId, run, out]));
    await lock102(2026, 3);
    expect(await apOpen(docs[4]!)).toBe(0);
    const back = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 82_600, dir: 'INFLOW', date: '2026-04-02' });
    const bank0 = await bal(A.r3Accounts.bankIls), wht0 = await bal(B.acc.whtPayable);
    const je = (await u1((c) => c.query<{ j: string }>(`SELECT ledger.reject_payment_run_item($1,$2,'2026-04-02','מס"ב 03 חשבון סגור',NULL,$3) j`,
      [A.tenantId, items[4], back]))).rows[0]!.j;
    const e = await admin((c) => c.query<{ entry_mode: string; sign_mode: string; posting_date: string }>(
      `SELECT entry_mode, sign_mode, to_char(posting_date,'YYYY-MM-DD') posting_date FROM ledger.journal_entries WHERE id=$1`, [je]));
    expect(e.rows[0]).toEqual({ entry_mode: 'CASH_DISBURSEMENT_REVERSAL', sign_mode: 'POSITIVE', posting_date: '2026-04-02' });
    expect(await bal(A.r3Accounts.bankIls) - bank0).toBe(82_600);
    expect(await bal(B.acc.whtPayable) - wht0).toBe(35_400);
    expect(await apOpen(docs[4]!)).toBe(118_000);
    expect(await apOpen(docs[3]!)).toBe(0);
    const w = (await whtRows(items[4]!)).rows;
    expect(w.map((r) => [r.payment_date, r.tax, r.rev !== null])).toEqual([['2026-03-31', '35400', false], ['2026-04-02', '-35400', true]]);
    const st = await admin((c) => c.query<{ item_status: string; n: string }>(
      `SELECT item_status, count(*) n FROM ledger.payment_run_items WHERE payment_run_id=$1 GROUP BY 1 ORDER BY 1`, [run]));
    expect(st.rows).toEqual([{ item_status: 'BANK_REJECTED', n: '1' }, { item_status: 'SETTLED', n: '9' }]);
    const rs = await admin((c) => c.query<{ status: string }>(`SELECT status FROM ledger.payment_runs WHERE id=$1`, [run]));
    expect(rs.rows[0]!.status).toBe('PARTIALLY_REJECTED');
    await expectPgError(u1((c) => c.query(`SELECT ledger.reject_payment_run_item($1,$2,'2026-04-03','שוב')`, [A.tenantId, items[4]])),
      { code: '55000', msg: /R3_ITEM_NOT_REJECTABLE/ });

    // across the year: paid 30/12/2026, December filed and locked, returned 04/01/2027
    const dDoc = await fin700(A.suppliers.local2, 100_000, 18_000, '2026-12-01');
    const { dRun, dItem } = await u1(async (c) => {
      const r = await newRun(c, '2026-12-30');
      const it = await addItem(c, r, 1, A.suppliers.local2, 100_000, 18_000, RATE);
      await allocate(c, it.id, A.suppliers.local2, dDoc, 118_000);
      return { dRun: r, dItem: it.id };
    });
    await submitApprove(dRun);
    await u1((c) => masavFile(c, dRun, '2026-12-30'));
    await dispatch(dRun);
    await lock102(2026, 12);
    await expectPgError(u1((c) => c.query(`SELECT ledger.reject_payment_run_item($1,$2,'2027-01-04','החזר')`, [A.tenantId, dItem])),
      { code: '42501', msg: /REVERSE_WHT_CROSS_YEAR_REQUIRED/ });
    const xt = await mint('REVERSE_WHT_CROSS_YEAR', dItem);
    await u1((c) => c.query(`SELECT ledger.reject_payment_run_item($1,$2,'2027-01-04','החזר',$3)`, [A.tenantId, dItem, xt]));
    const xw = (await whtRows(dItem)).rows;
    expect(xw.map((r) => [r.payment_date, r.tax, r.xtok])).toEqual([['2026-12-30', '35400', null], ['2027-01-04', '-35400', xt]]);
    expect(await apOpen(dDoc)).toBe(118_000);
  });

  // --------------------------------------------------------------------------
  it('#29 outgoing check: credits POSTDATED_CHECKS_PAYABLE (not Masav clearing), WHT dated by the check due date, settled per check through a claim', async () => {
    const doc = await fin700(A.suppliers.local2, 100_000, 18_000, '2026-08-03');
    const chk = await asGuard(async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm, issuer_name,
         payee_name_specified, is_non_negotiable, currency_code, amount_minor, base_agorot, due_date, status, supplier_id, payee_name)
       VALUES ($1,'OUTGOING',12,600,$2,'7001','חברת עסקים סינתטית',true,true,'ILS',82600,82600,'2026-09-30','IN_DRAWER',$3,'ספק סינתטי ב')
       RETURNING id`, [A.tenantId, A.validAccounts12[0], A.suppliers.local2])).rows[0]!.id);
    const { run, item } = await u1(async (c) => {
      const r = await newRun(c, '2026-08-20', 'OUTGOING_CHECK');
      const it = await addItem(c, r, 1, A.suppliers.local2, 100_000, 18_000, RATE, { checkId: chk });
      await allocate(c, it.id, A.suppliers.local2, doc, 118_000);
      return { run: r, item: it.id };
    });
    await submitApprove(run);
    const pdc0 = await bal(A.r3Accounts.pdcPayable), mc0 = await bal(A.r3Accounts.masavClearing);
    await dispatch(run);
    expect(await bal(A.r3Accounts.pdcPayable) - pdc0).toBe(-82_600);
    expect(await bal(A.r3Accounts.masavClearing) - mc0).toBe(0);
    expect((await whtRows(item)).rows.map((r) => r.payment_date)).toEqual(['2026-09-30']);
    const tx = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 82_600, dir: 'OUTFLOW', date: '2026-09-30' });
    await expectPgError(u1((c) => c.query(`SELECT ledger.settle_payment_run($1,$2,$3)`, [A.tenantId, run, tx])), { code: '55000', msg: /R3_SETTLE_PER_CHECK/ });
    await u1((c) => c.query(`SELECT ledger.settle_payment_run_item($1,$2,$3)`, [A.tenantId, item, tx]));
    expect(await bal(A.r3Accounts.pdcPayable) - pdc0).toBe(0);
    const cl = await admin((c) => c.query<{ claim_kind: string; m: string }>(
      `SELECT claim_kind, claimed_signed_minor m FROM ledger.bank_feed_tx_claims WHERE bank_feed_tx_id=$1`, [tx]));
    expect(cl.rows).toEqual([{ claim_kind: 'PAYMENT_ITEM_SETTLEMENT', m: '-82600' }]);
    const rs = await admin((c) => c.query<{ status: string }>(`SELECT status FROM ledger.payment_runs WHERE id=$1`, [run]));
    expect(rs.rows[0]!.status).toBe('SETTLED');
  });

  // --------------------------------------------------------------------------
  it('#16 transfers: FX conversion over two days through CASH_IN_TRANSIT (base only) with fee and fx gain; IN_TRANSIT cancel reverses leg 1 and frees the bank line; same-currency fee refused', async () => {
    const cit = A.r3Accounts.cashInTransit;
    const mkTT = (kind: string, src: string, dst: string, sccy: string, samt: number, sbase: number, dccy: string, damt: number, dbase: number, fee = 0) =>
      u1(async (c) => (await c.query<{ id: string }>(
        `INSERT INTO ledger.treasury_transfers (tenant_id, transfer_kind, transfer_date, source_bank_account_id, dest_bank_account_id,
           source_currency_code, source_amount_minor, source_base_agorot, dest_currency_code, dest_amount_minor, dest_base_agorot,
           transfer_fee_agorot, created_by)
         VALUES ($1,$2,'2026-03-02',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
        [A.tenantId, kind, src, dst, sccy, samt, sbase, dccy, damt, dbase, fee, A.ownerId])).rows[0]!.id);
    const start = (tt: string, tx: string | null) => u1((c) => c.query(`SELECT ledger.start_treasury_transfer($1,$2,$3)`, [A.tenantId, tt, tx]));
    const settle = (tt: string, tx: string | null) => u1((c) => c.query(`SELECT ledger.settle_treasury_transfer($1,$2,$3)`, [A.tenantId, tt, tx]));
    const cit0 = await bal(cit), ils0 = await bal(A.r3Accounts.bankIls), eur0 = await bal(A.r3Accounts.bankEur);
    const fee0 = await bal(A.r3Accounts.bankFee), fx0 = await bal(A.accounts.fxDiff);

    // 4,000.00 NIS -> 1,000.00 EUR booked at 3,990.00 NIS, conversion fee 15.00 NIS: fx difference = 3,990 + 15 - 4,000 = +5.00
    const tt = await mkTT('FX_CONVERSION', A.bank.ils, A.bank.eur, 'ILS', 400_000, 400_000, 'EUR', 100_000, 399_000, 1_500);
    await expectPgError(start(tt, null), { code: '23514', msg: /R3_TT_BANK_LINE_REQUIRED/ });
    const bad = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 399_999, dir: 'OUTFLOW', date: '2026-03-02' });
    await expectPgError(start(tt, bad), { code: '23514', msg: /R3_TT_LINE_MISMATCH/ });
    const src = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 400_000, dir: 'OUTFLOW', date: '2026-03-02' });
    const dst = await feedLine(TEST_DB, A, { bank: A.bank.eur, amount: 100_000, dir: 'INFLOW', date: '2026-03-03', ccy: 'EUR', base: 399_000 });
    await expectPgError(settle(tt, dst), { code: '55000', msg: /R3_TT_NOT_IN_TRANSIT/ });
    await start(tt, src);
    expect(await bal(cit) - cit0).toBe(400_000);
    const citFx = await admin((c) => c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.journal_lines WHERE account_id=$1 AND (fx_currency_code IS NOT NULL OR fx_amount_minor IS NOT NULL)`, [cit]));
    expect(citFx.rows[0]!.n).toBe('0');
    // the same bank line cannot fund a second transfer
    const tt2 = await mkTT('FX_CONVERSION', A.bank.ils, A.bank.eur, 'ILS', 400_000, 400_000, 'EUR', 100_000, 399_000, 1_500);
    await expectPgError(start(tt2, src), { code: '23505', msg: /R3_CLAIM_OWNER_CONFLICT/ });
    await settle(tt, dst);
    expect(await bal(cit) - cit0).toBe(0);
    expect(await bal(A.r3Accounts.bankIls) - ils0).toBe(-400_000);
    expect(await bal(A.r3Accounts.bankEur) - eur0).toBe(399_000);
    expect(await bal(A.r3Accounts.bankFee) - fee0).toBe(1_500);
    expect(await bal(A.accounts.fxDiff) - fx0).toBe(-500);
    await expectPgError(settle(tt, dst), { code: '55000', msg: /R3_TT_NOT_IN_TRANSIT/ });
    await expectPgError(u1((c) => c.query(`SELECT ledger.cancel_treasury_transfer($1,$2,'2026-03-04','טעות')`, [A.tenantId, tt])),
      { code: '55000', msg: /R3_TT_FINAL/ });

    // same-currency transfer with a fee: refused (the fee is its own BANK_FEE line)
    const tt3 = await mkTT('SAME_CURRENCY_INTERNAL', A.bank.ils, A.bank.b, 'ILS', 50_000, 50_000, 'ILS', 50_000, 50_000, 100);
    await expectPgError(start(tt3, null), { code: '23514', msg: /R3_TT_FEE_SAME_CCY/ });

    // IN_TRANSIT cancel: leg-1 reversal, claim released, the same bank line then funds another transfer
    const tt4 = await mkTT('SAME_CURRENCY_INTERNAL', A.bank.ils, A.bank.b, 'ILS', 50_000, 50_000, 'ILS', 50_000, 50_000);
    const src4 = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 50_000, dir: 'OUTFLOW', date: '2026-03-05' });
    await start(tt4, src4);
    await expectPgError(u1((c) => c.query(`SELECT ledger.cancel_treasury_transfer($1,$2,'2026-03-06','')`, [A.tenantId, tt4])),
      { code: '23514', msg: /R3_TT_CANCEL_REASON_REQUIRED/ });
    await u1((c) => c.query(`SELECT ledger.cancel_treasury_transfer($1,$2,'2026-03-06','הועבר בטעות')`, [A.tenantId, tt4]));
    const t4 = await admin((c) => c.query<{ status: string; rev: string | null }>(
      `SELECT status, leg1_reversal_je_id rev FROM ledger.treasury_transfers WHERE id=$1`, [tt4]));
    expect(t4.rows[0]!.status).toBe('CANCELLED');
    expect(t4.rows[0]!.rev).not.toBeNull();
    const cl4 = await admin((c) => c.query<{ status: string }>(`SELECT status FROM ledger.bank_feed_tx_claims WHERE treasury_transfer_id=$1`, [tt4]));
    expect(cl4.rows).toEqual([{ status: 'RELEASED' }]);
    const tt5 = await mkTT('SAME_CURRENCY_INTERNAL', A.bank.ils, A.bank.b, 'ILS', 50_000, 50_000, 'ILS', 50_000, 50_000);
    await start(tt5, src4);
    await settle(tt5, await feedLine(TEST_DB, A, { bank: A.bank.b, amount: 50_000, dir: 'INFLOW', date: '2026-03-06' }));
    // tt2 never started: INITIATED cancel needs no journal
    await u1((c) => c.query(`SELECT ledger.cancel_treasury_transfer($1,$2,'2026-03-06','כפול')`, [A.tenantId, tt2]));
    expect(await bal(cit) - cit0).toBe(0);
    expect(await bal(A.r3Accounts.bankIls) - ils0).toBe(-450_000);
    expect(await bal(A.r3Accounts.bankB, 'TT')).toBe(50_000);
  });

  // --------------------------------------------------------------------------
  it('#14 card cycles: 5 installments + 200 NIS refund + 19.90 fee + FX line with markup + reg-6d SaaS; one bank charge pays two cards; card and bank balance to 0.00', async () => {
    const card2 = await asGuard(async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.corporate_cards (tenant_id, card_code, card_label, issuer_name, last4, billing_day_of_month,
         liability_gl_account_id, settlement_bank_account_id)
       VALUES ($1,'CARD-2','כרטיס סינתטי 2','מנפיק סינתטי','4343',10,$2,$3) RETURNING id`,
      [A.tenantId, A.r3Accounts.card2Liab, A.bank.ils])).rows[0]!.id);
    const exp = A.accounts.expense, l1 = A.r3Accounts.card1Liab, l2 = A.r3Accounts.card2Liab;
    // card purchases hit the card liability when they happen (CARD_EXPENSE), not when the bank pays the card
    const cardJe = (ref: string, date: string, liab: string, amount: number) => asGuard((c) => c.query(
      `SELECT ledger._r3_post_je($1,$2,'CARD_EXPENSE',$3::date,'הוצאת כרטיס סינתטית','TREASURY:CARD_EXPENSE',$4,$5::jsonb,NULL)`,
      [A.tenantId, A.ownerId, date, ref, JSON.stringify([
        { account_id: exp, side: 'DEBIT', amount }, { account_id: liab, side: 'CREDIT', amount }])]));
    await cardJe('CX-INST', '2026-01-20', l1, 500_000);   // 5,000 NIS in 5 installments
    await cardJe('CX-FEE', '2026-01-31', l1, 1_990);      // card fee 19.90
    await cardJe('CX-FX', '2026-01-22', l1, 36_500);      // USD purchase incl. 10.95 markup
    await cardJe('CX-SAAS', '2026-01-25', l1, 18_250);    // foreign SaaS (reg. 6d self invoice)
    await cardJe('CX-REF', '2026-01-28', l1, -20_000);    // 200 NIS refund
    await cardJe('CX-C2', '2026-01-26', l2, 30_000);      // card 2
    const bd = (m: number) => `2026-0${m + 1}-10`;
    for (let m = 1; m <= 5; m++) {
      await feedLine(TEST_DB, A, { card: A.card1, amount: 100_000, dir: 'OUTFLOW', date: '2026-01-20', billingDate: bd(m), inst: [m, 5] });
    }
    await feedLine(TEST_DB, A, { card: A.card1, amount: 1_990, dir: 'OUTFLOW', date: '2026-01-31', billingDate: bd(1) });
    await feedLine(TEST_DB, A, { card: A.card1, amount: 36_500, dir: 'OUTFLOW', date: '2026-01-22', billingDate: bd(1), markup: 1_095 });
    await feedLine(TEST_DB, A, { card: A.card1, amount: 18_250, dir: 'OUTFLOW', date: '2026-01-25', billingDate: bd(1), reg6d: true });
    await feedLine(TEST_DB, A, { card: A.card1, amount: 20_000, dir: 'INFLOW', date: '2026-01-28', billingDate: bd(1) });
    await feedLine(TEST_DB, A, { card: card2, amount: 30_000, dir: 'OUTFLOW', date: '2026-01-26', billingDate: bd(1) });
    const cycle = (card: string, m: number, total: number, refunds = 0, markup = 0, fee = 0) =>
      u1(async (c) => (await c.query<{ id: string }>(
        `INSERT INTO ledger.card_billing_cycles (tenant_id, corporate_card_id, cycle_year, cycle_month, billing_date,
           statement_total_agorot, card_fee_agorot, markup_fees_agorot, refunds_agorot)
         VALUES ($1,$2,2026,$3,$4,$5,$6,$7,$8) RETURNING id`, [A.tenantId, card, m + 1, bd(m), total, fee, markup, refunds])).rows[0]!.id);
    const close = (cy: string, tx: string | null) => u1((c) => c.query(`SELECT ledger.close_card_cycle($1,$2,$3)`, [A.tenantId, cy, tx]));
    const ils0 = await bal(A.r3Accounts.bankIls);

    // month 1: 1,000 + 19.90 + 365 + 182.50 - 200 = 1,367.40 on card 1, 300 on card 2, one bank charge of 1,667.40
    const c1 = await cycle(A.card1, 1, 136_000, 20_000, 1_095, 1_990);   // statement typed wrong by 7.40
    const c2 = await cycle(card2, 1, 30_000);
    const charge = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 166_740, dir: 'OUTFLOW', date: bd(1) });
    await expectPgError(close(c1, charge), { code: '23514', msg: /R3_CARD_CYCLE_VARIANCE/ });
    await u1((c) => c.query(`UPDATE ledger.card_billing_cycles SET statement_total_agorot = 136740 WHERE id=$1`, [c1]));
    const wrongBank = await feedLine(TEST_DB, A, { bank: A.bank.b, amount: 166_740, dir: 'OUTFLOW', date: bd(1) });
    await expectPgError(close(c1, wrongBank), { code: '23514', msg: /R3_CARD_CYCLE_BANK_LINE/ });
    await close(c1, charge);
    await close(c2, charge);
    await expectPgError(close(c1, charge), { code: '55000', msg: /R3_CARD_CYCLE_NOT_OPEN/ });
    const cl = await admin((c) => c.query<{ s: string }>(
      `SELECT sum(claimed_signed_minor) s FROM ledger.bank_feed_tx_claims WHERE bank_feed_tx_id=$1 AND claim_kind='CARD_CYCLE' AND status='ACTIVE'`, [charge]));
    expect(cl.rows[0]!.s).toBe('-166740');
    // the charge is fully used: installment 2 cannot ride on it
    const c1m2 = await cycle(A.card1, 2, 100_000);
    await expectPgError(close(c1m2, charge), { code: '23514', msg: /R3_CLAIM_OVER_ALLOCATION/ });
    await close(c1m2, await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 100_000, dir: 'OUTFLOW', date: bd(2) }));
    for (let m = 3; m <= 5; m++) {
      await close(await cycle(A.card1, m, 100_000), await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 100_000, dir: 'OUTFLOW', date: bd(m) }));
    }
    expect(await bal(l1)).toBe(0);
    expect(await bal(l2)).toBe(0);
    expect(await bal(A.r3Accounts.bankIls) - ils0).toBe(-566_740);
    const st = await admin((c) => c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.card_billing_cycles WHERE status='CLOSED_MATCHED' AND settlement_je_id IS NOT NULL AND closed_by=$1`, [A.ownerId]));
    expect(st.rows[0]!.n).toBe('6');
  });

  // --------------------------------------------------------------------------
  it('#18 one 420 of 27 checks to bank A matures in two parts (5 + 22); bank B refused; a CLEARED check returned T+1 credits the bank GL and leaves custody 0.00; a maturity booked in error is reversed', async () => {
    const custody = A.r2Accounts.bankCustody, bankA = A.r3Accounts.bankIls;
    const dues = ['2026-07-15', '2026-08-16'];
    const dep = await depositChecks(TEST_DB, A, { n: 27, amount: 10_000, date: '2026-06-20', dueDates: dues, bank: A.bank.ils });
    // 27 checks: index 0..26; first 5 due 07-15 by choice of the set, not of the dueDates cycle
    const first5 = dep.checkIds.slice(0, 5), rest22 = dep.checkIds.slice(5);
    const cust0 = await bal(custody), bank0 = await bal(bankA);
    const clear = (ids: string[], tx: string) =>
      u1((c) => c.query<{ je: string }>(`SELECT ledger.clear_deposited_checks($1,$2,$3::uuid[],$4) je`, [A.tenantId, dep.depositId, ids, tx]));
    const onB = await feedLine(TEST_DB, A, { bank: A.bank.b, amount: 50_000, dir: 'INFLOW', date: '2026-07-15' });
    await expectPgError(clear(first5, onB), { code: '23514', msg: /R3_CHECK_WRONG_BANK/ });
    const short = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 49_999, dir: 'INFLOW', date: '2026-07-15' });
    await expectPgError(clear(first5, short), { code: '23514', msg: /R3_CHECK_MATURITY_AMOUNT_MISMATCH/ });
    const m1 = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 50_000, dir: 'INFLOW', date: '2026-07-15' });
    await clear(first5, m1);
    await expectPgError(clear([first5[0]!], await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 10_000, dir: 'INFLOW', date: '2026-07-16' })),
      { code: '55000', msg: /R3_CHECK_NOT_IN_CUSTODY/ });
    const m2 = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 220_000, dir: 'INFLOW', date: '2026-08-16' });
    await clear(rest22, m2);
    expect(await bal(custody) - cust0).toBe(-270_000);
    expect(await bal(bankA) - bank0).toBe(270_000);
    const jes = await admin((c) => c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.journal_entries WHERE source_doc_id=$1 AND entry_mode='CHECK_MATURITY' AND status='POSTED'`, [dep.depositId]));
    expect(jes.rows[0]!.n).toBe('2');
    const cmp = await admin((c) => c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.check_maturity_postings WHERE check_id = ANY($1::uuid[]) AND bank_account_id=$2 AND reversal_je_id IS NULL`,
      [dep.checkIds, A.bank.ils]));
    expect(cmp.rows[0]!.n).toBe('27');

    // T+1 return of a CLEARED check: out of the BANK, custody untouched
    const arGl = (await admin((c) => c.query<{ g: string }>(`SELECT gl_account_id g FROM ledger.customers WHERE id=$1`, [A.customers.b2b1]))).rows[0]!.g;
    const ar0 = await bal(arGl), cust1 = await bal(custody), bank1 = await bal(bankA);
    const ret = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 10_000, dir: 'OUTFLOW', date: '2026-07-16' });
    await expectPgError(u1((c) => c.query(`SELECT ledger.bounce_check($1,$2,'2026-07-16',$3,'אין כיסוי',$4)`,
      [A.tenantId, first5[2], A.periods2026[7], A.ownerId])), { code: '23514', msg: /Only DEPOSITED_CUSTODY/ });
    await u1((c) => c.query(`SELECT ledger.bounce_cleared_check($1,$2,$3,'אין כיסוי')`, [A.tenantId, first5[2], ret]));
    expect(await bal(bankA) - bank1).toBe(-10_000);
    expect(await bal(custody) - cust1).toBe(0);
    expect(await bal(arGl) - ar0).toBe(10_000);
    expect(await bal(custody) - cust0 + 270_000).toBe(0);
    const bcl = await admin((c) => c.query<{ claim_kind: string; m: string }>(
      `SELECT claim_kind, claimed_signed_minor m FROM ledger.bank_feed_tx_claims WHERE bank_feed_tx_id=$1`, [ret]));
    expect(bcl.rows).toEqual([{ claim_kind: 'CHECK_BOUNCE', m: '-10000' }]);
    await expectPgError(u1((c) => c.query(`SELECT ledger.bounce_cleared_check($1,$2,$3,'שוב')`, [A.tenantId, first5[2], ret])),
      { code: '55000', msg: /R3_CHECK_NOT_CLEARED/ });

    // CHECK_MATURITY_REVERSAL: maturity booked on the wrong line -> custody back, claim released, re-cleared on the right line
    await u1((c) => c.query(`SELECT ledger.reverse_check_maturity($1,$2,'2026-08-17','שורת בנק שגויה')`, [A.tenantId, rest22[0]]));
    expect(await bal(custody) - cust1).toBe(10_000);
    const rel = await admin((c) => c.query<{ status: string }>(
      `SELECT status FROM ledger.bank_feed_tx_claims WHERE check_id=$1 AND claim_kind='CHECK_MATURITY'`, [rest22[0]]));
    expect(rel.rows).toEqual([{ status: 'RELEASED' }]);
    await clear([rest22[0]!], await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 10_000, dir: 'INFLOW', date: '2026-08-18' }));
    expect(await bal(custody) - cust1).toBe(0);
    const rv = await admin((c) => c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.journal_entries WHERE source_doc_id=$1 AND entry_mode='CHECK_MATURITY_REVERSAL'`, [dep.depositId]));
    expect(rv.rows[0]!.n).toBe('1');
  });

  // --------------------------------------------------------------------------
  it('#19 clear_deposited_checks vs Ring 2 bounce_check on one check (READ COMMITTED, both orders): one final transition, 0 deadlocks', async () => {
    const dep = await depositChecks(TEST_DB, A, { n: 2, amount: 7_000, date: '2026-06-21', dueDates: ['2026-07-20'], bank: A.bank.ils });
    const [x, y] = dep.checkIds as [string, string];
    // (1) clear first: bounce_check waits on the check row, then sees CLEARED and is refused
    const tx1 = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 7_000, dir: 'INFLOW', date: '2026-07-20' });
    const a = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    const b = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3);
    try {
      await a.client.query(`SELECT ledger.clear_deposited_checks($1,$2,$3::uuid[],$4)`, [A.tenantId, dep.depositId, [x], tx1]);
      const pb = b.client.query(`SELECT ledger.bounce_check($1,$2,'2026-07-20',$3,'אין כיסוי',$4)`, [A.tenantId, x, A.periods2026[7], A.u3Id]);
      await waitUntilBlocked(TEST_DB, b.pid);
      await a.client.query('COMMIT');
      await expectPgError(pb, { code: '23514', msg: /Only DEPOSITED_CUSTODY/ });
      await b.client.query('ROLLBACK');
    } finally {
      await a.client.end(); await b.client.end();
    }
    // (2) bounce first: the clearing waits, then sees BOUNCED and is refused
    const tx2 = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 7_000, dir: 'INFLOW', date: '2026-07-20' });
    const c1 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3);
    const c2 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    try {
      await c1.client.query(`SELECT ledger.bounce_check($1,$2,'2026-07-20',$3,'אין כיסוי',$4)`, [A.tenantId, y, A.periods2026[7], A.u3Id]);
      const p2 = c2.client.query(`SELECT ledger.clear_deposited_checks($1,$2,$3::uuid[],$4)`, [A.tenantId, dep.depositId, [y], tx2]);
      await waitUntilBlocked(TEST_DB, c2.pid);
      await c1.client.query('COMMIT');
      await expectPgError(p2, { code: '55000', msg: /R3_CHECK_NOT_IN_CUSTODY/ });
      await c2.client.query('ROLLBACK');
    } finally {
      await c1.client.end(); await c2.client.end();
    }
    const st = await admin((c) => c.query<{ id: string; status: string }>(`SELECT id, status FROM ledger.checks WHERE id = ANY($1::uuid[])`, [[x, y]]));
    expect(Object.fromEntries(st.rows.map((r) => [r.id, r.status]))).toEqual({ [x]: 'CLEARED', [y]: 'BOUNCED' });
    const cl = await admin((c) => c.query<{ n: string }>(`SELECT count(*) n FROM ledger.bank_feed_tx_claims WHERE bank_feed_tx_id=$1`, [tx2]));
    expect(cl.rows[0]!.n).toBe('0');
  });

  // --------------------------------------------------------------------------
  it('#40 full: settle_treasury_transfer, create_external_reconciliation, cancel_reconciliation with contra, close_period, approve_payment_run, request_supplier_bank_change, close_card_cycle on one period / bank GL / supplier, 8 rounds READ COMMITTED: 0 deadlocks', async () => {
    const days = ['2027-01-11', '2027-02-08', '2027-03-08', '2027-04-12', '2027-05-10', '2027-06-14', '2027-07-12', '2027-08-09'];
    const bankGl = A.r3Accounts.bankIls;
    let deadlocks = 0;
    const failures: string[] = [];
    const outcomes: Record<string, number> = {};
    for (let m = 1; m <= days.length; m++) {
      const day = days[m - 1]!, fp = B.periods2027[m]!;
      // ---- setup: everything the seven functions need, all on bank GL 'bankIls' and period fp ----
      const post = (lines: Parameters<typeof createDraftJE>[1]['lines'], entryMode?: string) => u1(async (c) => {
        const je = await createDraftJE(c, { tenantId: A.tenantId, fyId: B.fy2027Id, fpId: fp, postingDate: day, createdBy: A.ownerId, lines,
          ...(entryMode ? { entryMode } : {}) } as Parameters<typeof createDraftJE>[1]);
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [A.tenantId, je.jeId, A.ownerId]);
        return je;
      });
      const j1 = await post([{ accountId: bankGl, side: 'DEBIT', amount: 10_005n }, { accountId: A.accounts.revenue, side: 'CREDIT', amount: 10_005n }]);
      const j2 = await post([{ accountId: A.accounts.revenue, side: 'DEBIT', amount: 10_000n }, { accountId: bankGl, side: 'CREDIT', amount: 10_000n }]);
      const adj = await post([{ accountId: A.accounts.reconAdj, side: 'DEBIT', amount: 5n }, { accountId: bankGl, side: 'CREDIT', amount: 5n }], 'RECON_ADJ');
      const recon = await u1(async (c) => (await c.query<{ reconciliation_id: string }>(
        `SELECT * FROM ledger.create_reconciliation($1,$2,$3,$4::jsonb,$5,$6)`, [A.tenantId, bankGl, day, JSON.stringify([
          { journal_line_id: j1.lineIds[0], allocated_signed_agorot: 10_005 }, { journal_line_id: j2.lineIds[1], allocated_signed_agorot: -10_000 },
          { journal_line_id: adj.lineIds[1], allocated_signed_agorot: -5 }]), A.ownerId, adj.jeId])).rows[0]!.reconciliation_id);
      const extLine = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 10_005, dir: 'INFLOW', date: day });
      const tt = await u1(async (c) => (await c.query<{ id: string }>(
        `INSERT INTO ledger.treasury_transfers (tenant_id, transfer_kind, transfer_date, source_bank_account_id, dest_bank_account_id,
           source_currency_code, source_amount_minor, source_base_agorot, dest_currency_code, dest_amount_minor, dest_base_agorot, created_by)
         VALUES ($1,'SAME_CURRENCY_INTERNAL',$2,$3,$4,'ILS',20000,20000,'ILS',20000,20000,$5) RETURNING id`,
        [A.tenantId, day, A.bank.ils, A.bank.b, A.ownerId])).rows[0]!.id);
      const ttSrc = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 20_000, dir: 'OUTFLOW', date: day });
      await u1((c) => c.query(`SELECT ledger.start_treasury_transfer($1,$2,$3)`, [A.tenantId, tt, ttSrc]));
      const ttDst = await feedLine(TEST_DB, A, { bank: A.bank.b, amount: 20_000, dir: 'INFLOW', date: day });
      await asGuard((c) => c.query(
        `SELECT ledger._r3_post_je($1,$2,'CARD_EXPENSE',$3::date,'הוצאת כרטיס סינתטית','TREASURY:CARD_EXPENSE',$4,$5::jsonb,NULL)`,
        [A.tenantId, A.ownerId, day, `CX40-${m}`, JSON.stringify([
          { account_id: A.accounts.expense, side: 'DEBIT', amount: 3_000 }, { account_id: A.r3Accounts.card1Liab, side: 'CREDIT', amount: 3_000 }])]));
      await feedLine(TEST_DB, A, { card: A.card1, amount: 3_000, dir: 'OUTFLOW', date: day, billingDate: day });
      const cycle = await u1(async (c) => (await c.query<{ id: string }>(
        `INSERT INTO ledger.card_billing_cycles (tenant_id, corporate_card_id, cycle_year, cycle_month, billing_date, statement_total_agorot)
         VALUES ($1,$2,2027,$3,$4,3000) RETURNING id`, [A.tenantId, A.card1, m, day])).rows[0]!.id);
      const charge = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 3_000, dir: 'OUTFLOW', date: day });
      const doc = await fin700(A.suppliers.local2, 10_000, 1_800, day);
      const run = await u1(async (c) => {
        const r = await newRun(c, day);
        const it = await addItem(c, r, 1, A.suppliers.local2, 10_000, 1_800, RATE);
        await allocate(c, it.id, A.suppliers.local2, doc, 11_800);
        return r;
      });
      await u1((c) => c.query(`SELECT ledger.submit_payment_run($1,$2)`, [A.tenantId, run]));
      const tok = await mint('APPROVE_PAYMENT_RUN', run);

      // ---- the race: seven sessions, released together ----
      const jobs: Array<[string, 'u1' | 'u3', (c: Client) => Promise<unknown>]> = [
        ['settle_tt', 'u1', (c) => c.query(`SELECT ledger.settle_treasury_transfer($1,$2,$3)`, [A.tenantId, tt, ttDst])],
        ['ext_recon', 'u1', (c) => c.query(`SELECT * FROM ledger.create_external_reconciliation($1,'EXTERNAL_BANK',$2,$3,$4::jsonb,$5::jsonb,NULL)`,
          [A.tenantId, bankGl, day, JSON.stringify([{ journal_line_id: j1.lineIds[0], allocated_signed_agorot: 10_005 }]),
           JSON.stringify([{ bank_feed_tx_id: extLine, allocated_signed_agorot: 10_005 }])])],
        ['cancel_contra', 'u1', (c) => c.query(`SELECT ledger.cancel_reconciliation($1,$2,$3,$4,$5)`, [A.tenantId, recon, A.ownerId, fp, day])],
        // rounds 1-4 close the period everyone posts into; rounds 5-8 close an unused one so the six posters race each other
        ['close_period', 'u3', (c) => c.query(`SELECT ledger.close_period($1,$2,'CLOSED',$3)`,
          [A.tenantId, m <= 4 ? fp : B.periods2027[m + 4], A.u3Id])],
        ['approve_run', 'u3', (c) => c.query(`SELECT ledger.approve_payment_run($1,$2,$3)`, [A.tenantId, run, tok])],
        ['bank_change', 'u1', (c) => c.query(`SELECT ledger.request_supplier_bank_change($1,$2,'12','600',$3,NULL,NULL,'אימות טלפוני סינתטי')`,
          [A.tenantId, A.suppliers.local2, A.validAccounts12[m]])],
        ['close_card', 'u1', (c) => c.query(`SELECT ledger.close_card_cycle($1,$2,$3)`, [A.tenantId, cycle, charge])],
      ];
      const sessions = await Promise.all(jobs.map(([, who]) => openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, who === 'u1' ? A.keys.u1 : A.keys.u3)));
      const res = await Promise.allSettled(sessions.map(async (s, k) => { await jobs[k]![2](s.client); await s.client.query('COMMIT'); }));
      for (const s of sessions) { await s.client.query('ROLLBACK').catch(() => {}); await s.client.end(); }
      res.forEach((r, k) => {
        const name = jobs[k]![0];
        if (r.status === 'fulfilled') { outcomes[`${name}:ok`] = (outcomes[`${name}:ok`] ?? 0) + 1; return; }
        const e = r.reason as { code?: string; message?: string };
        if (e.code === '40P01') { deadlocks++; failures.push(`${name} 40P01: ${(e as { detail?: string }).detail}`); return; }
        // the only legitimate refusals: the period was closed first, or the bank change landed before the approval
        const allowed = /PERIOD_(NOT_OPEN|CLOSED)|period .* (is )?(CLOSED|SOFT_CLOSED|not open)|R3_RUN_PENDING_BANK_CHANGE|R3_.*BANK_CHANGE_PENDING/i.test(e.message ?? '');
        if (allowed) outcomes[`${name}:refused`] = (outcomes[`${name}:refused`] ?? 0) + 1;
        else failures.push(`${name} ${e.code}: ${e.message}`);
      });
      // cleanup: a pending bank change would block the next round's approval
      await t3(A.keys.u3, (c) => c.query(
        `SELECT ledger.reject_supplier_bank_change($1, r.id, 'ניקוי סבב מרוץ') FROM ledger.supplier_bank_change_requests r
          WHERE r.supplier_id = $2 AND r.status = 'PENDING_APPROVAL'`, [A.tenantId, A.suppliers.local2]));
    }
    expect(deadlocks).toBe(0);
    expect(failures).toEqual([]);
    for (const f of ['settle_tt', 'ext_recon', 'cancel_contra', 'close_period', 'approve_run', 'bank_change', 'close_card']) {
      expect((outcomes[`${f}:ok`] ?? 0) + (outcomes[`${f}:refused`] ?? 0)).toBe(days.length);
    }
    expect(outcomes['close_period:ok']).toBe(days.length);
    // with the period left open every poster committed: settle, card close and the contra STORNO raced on one tenant / bank GL
    for (const f of ['settle_tt', 'ext_recon', 'cancel_contra', 'approve_run', 'close_card']) {
      expect(outcomes[`${f}:ok`] ?? 0).toBeGreaterThanOrEqual(4);
    }
    expect(outcomes['bank_change:ok']).toBe(days.length);
  }, 240_000);

  it('#13 recon rules -> suggestions (spec table recon_suggestions): exact run match, maker-checked fee rule within its limit, ambiguous runs and tax-invoice rules never auto-post, server-side rows, disabled rule supersedes', async () => {
    // two maker-checked fee rules on the ILS account: a plain one (max 20.00) and one that needs a tax invoice
    const ruleIns = (c: Client, name: string, pat: string, max: number, prio: number, inv: boolean) => c.query<{ id: string }>(
      `INSERT INTO ledger.recon_rules (tenant_id, rule_name, priority, feed_scope, bank_account_id, match_direction, match_field, match_operator,
         match_pattern, max_amount_agorot, target_action, target_gl_account_id, requires_tax_invoice, evidence_ref)
       VALUES ($1,$2,$3,'BANK_CHECKING',$4,'OUTFLOW','DESCRIPTION_NORM','CONTAINS',$5,$6,'IDENTIFY_BANK_FEE',$7,$8,'תעריפון בנק סינתטי') RETURNING id`,
      [A.tenantId, name, prio, A.bank.ils, pat, max, A.r3Accounts.bankFee, inv]);
    const [feeRule, invRule] = await u1(async (c) => [
      (await ruleIns(c, 'עמלת פעולה', 'עמלת פעולה', 2_000, 100, false)).rows[0]!.id,
      (await ruleIns(c, 'דמי ניהול', 'דמי ניהול', 5_000, 50, true)).rows[0]!.id]);
    for (const r of [feeRule, invRule]) {
      const tok = await mint('APPROVE_RECON_RULE', r);
      await t3(A.keys.u3, (c) => c.query(`SELECT ledger.approve_recon_rule($1,$2,$3)`, [A.tenantId, r, tok]));
    }
    // three dispatched runs in October: one unique amount, two with the same amount
    const mkRun = async (net: number, vat: number, day: string) => {
      const doc = await fin700(A.suppliers.local2, net, vat, '2026-10-05');
      const r = await u1(async (c) => {
        const r = await newRun(c, day);
        const it = await addItem(c, r, 1, A.suppliers.local2, net, vat, RATE);
        await allocate(c, it.id, A.suppliers.local2, doc, net + vat);
        return { run: r, pay: it.netPay };
      });
      await submitApprove(r.run);
      await u1((c) => masavFile(c, r.run, day));
      await dispatch(r.run);
      return r;
    };
    const solo = await mkRun(100_000, 18_000, '2026-10-12');
    const twinA = await mkRun(50_000, 9_000, '2026-10-12');
    const twinB = await mkRun(50_000, 9_000, '2026-10-13');
    expect([solo.pay, twinA.pay, twinB.pay]).toEqual([82_600, 41_300, 41_300]);
    const line = (amount: number, dir: 'INFLOW' | 'OUTFLOW', desc: string, date = '2026-10-14') =>
      feedLine(TEST_DB, A, { bank: A.bank.ils, amount, dir, date, desc });
    const fRun = await line(82_600, 'OUTFLOW', 'מס"ב ספקים');
    const fTwin = await line(41_300, 'OUTFLOW', 'מס"ב ספקים');
    const fFee = await line(1_290, 'OUTFLOW', 'עמלת פעולה בערוץ ישיר');
    const fOver = await line(2_001, 'OUTFLOW', 'עמלת פעולה בערוץ ישיר');
    const fIn = await line(1_290, 'INFLOW', 'עמלת פעולה זיכוי');
    const fInv = await line(3_000, 'OUTFLOW', 'דמי ניהול חשבון');
    const fLate = await line(82_600, 'OUTFLOW', 'מס"ב ספקים', '2026-10-22'); // 10 days after the run date: outside [-3,+7]
    // clients cannot write suggestions
    await u1(async (c) => {
      await expectPgError(c.query(
        `INSERT INTO ledger.recon_suggestions (tenant_id, feed_tx_id, suggestion_kind, confidence_bps, rationale_jsonb) VALUES ($1,$2,'CREATE_BANK_FEE',10000,'{}')`,
        [A.tenantId, fOver]), { code: '42501', msg: /R3_SUGGESTION_SERVER_SIDE/ });
    });
    const gen = () => withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, A.keys.u1, async (c) =>
      Number((await c.query<{ n: number }>(`SELECT ledger.generate_recon_suggestions($1,$2,'2026-10-11','2026-10-23') n`, [A.tenantId, A.bank.ils])).rows[0]!.n));
    await expectPgError(u1((c) => c.query(`SELECT ledger.generate_recon_suggestions($1,$2,'2026-10-23','2026-10-11')`, [A.tenantId, A.bank.ils])),
      { code: '22023', msg: /R3_SUGGEST_WINDOW/ });
    expect([await gen(), await gen()]).toEqual([3, 0]);
    const sugg = async () => Object.fromEntries((await admin((c) => c.query<{ feed_tx_id: string; k: string }>(
      `SELECT feed_tx_id, suggestion_kind || ':' || status || ':' || COALESCE(suggested_target_id::text, suggested_rule_id::text) || ':' || confidence_bps k
         FROM ledger.recon_suggestions WHERE feed_tx_id = ANY($1)`, [[fRun, fTwin, fFee, fOver, fIn, fInv, fLate]]))).rows.map((r) => [r.feed_tx_id, r.k]));
    expect(await sugg()).toEqual({
      [fRun]: `MATCH_PAYMENT_RUN:PENDING:${solo.run}:9500`,
      [fFee]: `CREATE_BANK_FEE:PENDING:${feeRule}:9000`,
      [fInv]: `CREATE_BANK_FEE:PENDING:${invRule}:9000`,
    }); // twin amount (2 runs), over the rule max, inflow, and the late line get nothing
    const sid = async (feed: string) => (await admin((c) => c.query<{ id: string }>(
      `SELECT id FROM ledger.recon_suggestions WHERE feed_tx_id=$1 ORDER BY created_at DESC, id DESC LIMIT 1`, [feed]))).rows[0]!.id;
    const accept = (id: string) => u1((c) => c.query<{ je: string }>(`SELECT ledger.accept_recon_suggestion($1,$2) je`, [A.tenantId, id]));
    // the fee: DR bank fee / CR bank, the line claimed, decided by U1
    const feeBefore = await bal(A.r3Accounts.bankFee);
    const sFee = await sid(fFee);
    const je = (await accept(sFee)).rows[0]!.je;
    const lines = (await admin((c) => c.query<{ account_id: string; side: string; a: string }>(
      `SELECT account_id, side, base_amount_agorot a FROM ledger.journal_lines WHERE journal_entry_id=$1 ORDER BY side`, [je]))).rows;
    expect(lines.map((l) => `${l.side}:${l.a}:${l.account_id === A.r3Accounts.bankFee ? 'fee' : 'bank'}`)).toEqual(['CREDIT:1290:bank', 'DEBIT:1290:fee']);
    expect(await bal(A.r3Accounts.bankFee) - feeBefore).toBe(1_290);
    const claim = (await admin((c) => c.query<{ k: string; m: string; je: string }>(
      `SELECT claim_kind k, claimed_signed_minor m, journal_entry_id je FROM ledger.bank_feed_tx_claims WHERE bank_feed_tx_id=$1 AND status='ACTIVE'`, [fFee]))).rows;
    expect(claim).toEqual([{ k: 'BANK_FEE', m: '-1290', je }]);
    const dec = (await admin((c) => c.query<{ status: string; decided_by: string }>(`SELECT status, decided_by FROM ledger.recon_suggestions WHERE id=$1`, [sFee]))).rows[0]!;
    expect(dec).toEqual({ status: 'ACCEPTED', decided_by: A.ownerId });
    await expectPgError(accept(sFee), { code: '55000', msg: /R3_SUGGESTION_NOT_PENDING: suggestion is ACCEPTED/ });
    // a rule that needs a tax invoice never auto-posts; dismissing is final
    const sInv = await sid(fInv);
    await expectPgError(accept(sInv), { code: '55000', msg: /R3_SUGGESTION_NEEDS_TAX_INVOICE/ });
    await u1((c) => c.query(`SELECT ledger.dismiss_recon_suggestion($1,$2)`, [A.tenantId, sInv]));
    await expectPgError(u1((c) => c.query(`SELECT ledger.dismiss_recon_suggestion($1,$2)`, [A.tenantId, sInv])), { code: '55000', msg: /R3_SUGGESTION_NOT_PENDING/ });
    expect(await gen()).toBe(0); // a dismissed suggestion is not raised again
    // the run match settles through settle_payment_run: clearing back to 0 for that run, run SETTLED
    const clearBefore = await bal(A.r3Accounts.masavClearing);
    await accept(await sid(fRun));
    expect(await bal(A.r3Accounts.masavClearing) - clearBefore).toBe(82_600);
    const rs = (await admin((c) => c.query<{ status: string }>(`SELECT status FROM ledger.payment_runs WHERE id=$1`, [solo.run]))).rows[0]!.status;
    expect(rs).toBe('SETTLED');
    // a new fee line, then the rule is disabled: the next scan supersedes the pending suggestion and accept refuses it
    const fFee2 = await line(800, 'OUTFLOW', 'עמלת פעולה', '2026-10-15');
    expect(await gen()).toBe(1);
    const sFee2 = await sid(fFee2);
    await u1((c) => c.query(`UPDATE ledger.recon_rules SET status='DISABLED' WHERE id=$1`, [feeRule]));
    await expectPgError(accept(sFee2), { code: '55000', msg: /R3_SUGGESTION_RULE_INACTIVE/ });
    expect(await gen()).toBe(0);
    const st2 = (await admin((c) => c.query<{ status: string }>(`SELECT status FROM ledger.recon_suggestions WHERE id=$1`, [sFee2]))).rows[0]!.status;
    expect(st2).toBe('SUPERSEDED');
    await expectPgError(accept(sFee2), { code: '55000', msg: /R3_SUGGESTION_NOT_PENDING: suggestion is SUPERSEDED/ });
    // one twin settled by hand: the other twin's line is now unique -> it gets the match
    await u1((c) => c.query(`SELECT ledger.settle_payment_run($1,$2,$3)`, [A.tenantId, twinA.run, fTwin]));
    const fTwin2 = await line(41_300, 'OUTFLOW', 'מס"ב ספקים', '2026-10-15');
    expect(await gen()).toBe(1);
    expect((await sugg())[fTwin] ?? 'none').toBe('none');
    const k2 = (await admin((c) => c.query<{ k: string }>(
      `SELECT suggestion_kind || ':' || suggested_target_id k FROM ledger.recon_suggestions WHERE feed_tx_id=$1 AND status='PENDING'`, [fTwin2]))).rows;
    expect(k2).toEqual([{ k: `MATCH_PAYMENT_RUN:${twinB.run}` }]);
  });
});
