// Ring 3 Gate A3 — treasury mechanisms (#13 #15 #16 #17 #22 #23 #24 #25 #33 #34 #37 #41 #43 #44 #45)
// on real PostgreSQL 16. 100% synthetic data.
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { createDraftJE } from '../ring1/db-harness.js';
import { generateMasavFile, parseMasavReturnFile, validateMasavFile } from '../../src/compliance/masav-and-bank-validator.js';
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
type MasavBuild = {
  header: { kind: 'CREDITS'; institutionCode: string; paymentDateYymmdd: string; serialNo: string; creationDateYymmdd: string; senderCode: string; institutionNameHe: string };
  txs: { itemSeq: number; bankCode: number; branchNo: number; accountNo: string; payeeVatOrId: string; payeeNameHe: string; amountAgorot: string; reference20: string }[];
  supplierWhtCertChecks: { payeeTaxId: string; certValidUntil: string | null; hasBookkeepingCert: boolean }[];
  controlCount: number; controlSumAgorot: string;
};
import { BizFixture, extendForBusiness, feedLine, finalize700, giveSupplierBank } from './business-harness.js';

const TEST_DB = 'il_erp_ring3_treasury_test';
let A: Ring3TenantFixture;
let B: BizFixture;
const doc700: Record<string, string> = {};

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

async function adminWhatIf(tenantId: string, fn: (c: Client) => Promise<void>): Promise<void> {
  const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    await fn(c);
  } finally {
    await c.query('ROLLBACK').catch(() => {});
    await c.end();
  }
}

const t3 = <T>(key: string, fn: (c: Client) => Promise<T>) => withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, key, fn);
const mint = (key: string, action: string, approverId: string, target: string) =>
  t3(key, (c) => issueApprovalToken(c, A.tenantId, action, approverId, target));

async function newRun(c: Client, paymentDate: string, rail = 'MASAV_IL'): Promise<string> {
  return (await c.query<{ id: string }>(
    `INSERT INTO ledger.payment_runs (tenant_id, rail, source_bank_account_id, payment_date, currency_code)
     VALUES ($1,$2,$3,$4,'ILS') RETURNING id`, [A.tenantId, rail, A.bank.ils, paymentDate])).rows[0]!.id;
}

/** item: 1,000.00 net ex VAT + 18% VAT, WHT on the INC_VAT gross at `ratePct` (spec #25). */
async function addItem(c: Client, runId: string, seq: number, supplierId: string, ratePct: number, ref: string): Promise<string> {
  const net = 100_000, vat = 18_000, gross = net + vat, wht = Math.round((gross * ratePct) / 100);
  return (await c.query<{ id: string }>(
    `INSERT INTO ledger.payment_run_items (tenant_id, payment_run_id, item_seq, masav_seq, supplier_id, wht_system1000_section_no,
       wht_deduction_type_code, wht_withheld_by, wht_base_mode, wht_basis, wht_rate_pct_applied, net_ex_vat_agorot, vat_agorot,
       expense_reimbursement_agorot, gross_agorot, wht_agorot, wht_gross_up_expense_agorot, net_payable_agorot, payee_reference_20)
     VALUES ($1,$2,$3,$3,$4,1,'01','PAYER','INC_VAT','GROSS',$5,$6,$7,0,$8,$9,0,$10,$11) RETURNING id`,
    [A.tenantId, runId, seq, supplierId, ratePct, net, vat, gross, wht, gross - wht, ref])).rows[0]!.id;
}

async function allocate(c: Client, itemId: string, supplierId: string, docId: string, amount = 118_000): Promise<void> {
  await c.query(
    `INSERT INTO ledger.payment_run_item_allocations (tenant_id, payment_run_item_id, supplier_id, allocation_target_kind, doc_type,
       supplier_document_id, allocated_gross_agorot) VALUES ($1,$2,$3,'SUPPLIER_DOC_700','700',$4,$5)`,
    [A.tenantId, itemId, supplierId, docId, amount]);
}

describe('Ring 3 Gate A3 — treasury mechanisms on PostgreSQL 16', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    A = await seedRing3Tenant(TEST_DB, {
      environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברת אוצר סינתטית בע"מ',
    });
    // Real FINALIZED 700s through finalize_document() (weakness g: no trigger bypass); the DRAFT one is for #15/#23.
    B = await extendForBusiness(TEST_DB, A);
    const mk = (key: string, supplierId: string, draft = false) =>
      finalize700(TEST_DB, A, B, { supplierId, net: 100_000, vat: 18_000, date: '2026-04-15', draft }).then((id) => { doc700[key] = id; });
    for (const k of ['a', 'b', 'c', 'd']) await mk(k, A.suppliers.local1);
    await mk('l2', A.suppliers.local2);
    await mk('l2b', A.suppliers.local2);
    await mk('draft', A.suppliers.local1, true);
    await admin(async (c) => {
      // local1 holds a reduced-rate (5%) System-1000 certificate for H1 2026 only
      await c.query(
        `INSERT INTO ledger.supplier_withholding_certs (tenant_id, supplier_id, system1000_section_no, cert_status, withholding_rate_pct,
           wht_valid_from, wht_valid_to, has_valid_bookkeeping_cert, bookkeeping_valid_from, bookkeeping_valid_to)
         VALUES ($1,$2,1,'REDUCED_RATE',5,'2026-01-01','2026-06-30',true,'2026-01-01','2026-06-30')`, [A.tenantId, A.suppliers.local1]);
      await c.query(
        `INSERT INTO ledger.supplier_withholding_certs (tenant_id, supplier_id, system1000_section_no, cert_status, withholding_rate_pct,
           wht_valid_from, wht_valid_to, has_valid_bookkeeping_cert, bookkeeping_valid_from, bookkeeping_valid_to)
         VALUES ($1,$2,1,'REDUCED_RATE',5,'2026-01-01','2027-12-31',true,'2026-01-01','2027-12-31')`, [A.tenantId, A.suppliers.local2]);
    }, A.tenantId);
    // payee bank details through the anti-BEC path (request by U1, approve by U3)
    await giveSupplierBank(TEST_DB, A, A.suppliers.local1, { code: '12', branch: '600', account: A.validAccounts12[9] });
    await giveSupplierBank(TEST_DB, A, A.suppliers.local2, { code: '12', branch: '600', account: A.validAccounts12[10] });
  }, 120_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  // --------------------------------------------------------------------------
  it('#33 שוטף + X across month lengths', async () => {
    const r = await admin((c) => c.query<{ a: string; b: string; c: string; d: string; e: string }>(
      `SELECT ledger.compute_il_due_date('2026-02-10', 30)::text a, ledger.compute_il_due_date('2026-02-10', 45)::text b,
              ledger.compute_il_due_date('2026-04-10', 45)::text c, ledger.compute_il_due_date('2026-01-31', 30)::text d,
              ledger.compute_il_due_date('2026-01-10', 45, 'EOM_PLUS_CALENDAR_DAYS')::text e`));
    expect(r.rows[0]).toEqual({ a: '2026-03-31', b: '2026-04-15', c: '2026-06-15', d: '2026-02-28', e: '2026-03-17' });
  });

  it('#22 #25 payment run: server-side lifecycle, maker-checker, frozen after DRAFT, WHT certificate gate, bank change after approval breaks dispatch', async () => {
    const { run, item } = await t3(A.keys.u1, async (c) => {
      // forged header fields
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`INSERT INTO ledger.payment_runs (tenant_id, rail, source_bank_account_id, payment_date, currency_code, status)
        VALUES ($1,'MASAV_IL',$2,'2026-05-11','ILS','APPROVED')`, [A.tenantId, A.bank.ils]), { code: '42501', msg: /R3_RUN_STATUS_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const run = await newRun(c, '2026-05-11');
      const item = await addItem(c, run, 1, A.suppliers.local1, 5, 'SYN-REF-0001');
      await allocate(c, item, A.suppliers.local1, doc700.a!);
      // the bank snapshot is server-stamped, whatever the client sends
      await c.query(`UPDATE ledger.payment_run_items SET snapshot_bank_account='999999999' WHERE id=$1`, [item]);
      const snap = await c.query<{ snapshot_bank_account: string }>(`SELECT snapshot_bank_account FROM ledger.payment_run_items WHERE id=$1`, [item]);
      expect(snap.rows[0]!.snapshot_bank_account).toBe(A.validAccounts12[9]);
      await c.query('SAVEPOINT u');
      await expectPgError(c.query(`UPDATE ledger.payment_runs SET status='APPROVED' WHERE id=$1`, [run]), { code: '42501', msg: /R3_RUN_STATUS_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT u');
      return { run, item };
    });
    await t3(A.keys.u1, (c) => c.query(`SELECT ledger.submit_payment_run($1,$2)`, [A.tenantId, run]));
    // frozen after DRAFT: items and allocations
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`UPDATE ledger.payment_run_items SET payee_reference_20='X' WHERE id=$1`, [item]), { code: '42501', msg: /R3_RUN_FROZEN/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(`DELETE FROM ledger.payment_run_item_allocations WHERE payment_run_item_id=$1`, [item]), { code: '42501', msg: /R3_RUN_FROZEN/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(addItem(c, run, 2, A.suppliers.local1, 5, 'SYN-REF-0002'), { code: '42501', msg: /R3_RUN_FROZEN/ });
    });
    // maker-checker: the creator's token is self-approval; a foreign approver works
    const selfTok = await mint(A.keys.u1, 'APPROVE_PAYMENT_RUN', A.ownerId, run);
    await t3(A.keys.u3, async (c) => {
      await expectPgError(c.query(`SELECT ledger.approve_payment_run($1,$2,$3)`, [A.tenantId, run, selfTok]), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    });
    const tok = await mint(A.keys.u3, 'APPROVE_PAYMENT_RUN', A.u3Id, run);
    const runNo = await t3(A.keys.u3, async (c) => (await c.query<{ n: string }>(`SELECT ledger.approve_payment_run($1,$2,$3) n`, [A.tenantId, run, tok])).rows[0]!.n);
    expect(Number(runNo)).toBe(1);
    // a supplier bank change approved between APPROVED and DISPATCHED breaks the payload hash
    const req = await t3(A.keys.u1, async (c) =>
      (await c.query<{ id: string }>(`SELECT ledger.request_supplier_bank_change($1,$2,'12','600',$3,NULL,NULL,'שיחת אימות') id`, [A.tenantId, A.suppliers.local1, A.validAccounts12[11]])).rows[0]!.id);
    const bt = await mint(A.keys.u3, 'APPROVE_SUPPLIER_BANK_CHANGE', A.u3Id, req);
    await t3(A.keys.u3, (c) => c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [A.tenantId, req, bt]));
    await t3(A.keys.u1, async (c) => {
      await expectPgError(c.query(`SELECT ledger.dispatch_payment_run($1,$2)`, [A.tenantId, run]), { code: '40001', msg: /R3_RUN_PAYLOAD_MISMATCH/ });
    });
    // #25: after the certificate lapses (30/06) a 5% rate is blocked; the statutory rate passes
    const lateRun = await t3(A.keys.u1, async (c) => {
      const r = await newRun(c, '2026-08-10');
      const i = await addItem(c, r, 1, A.suppliers.local1, 5, 'SYN-REF-0003');
      await allocate(c, i, A.suppliers.local1, doc700.c!);
      return r;
    });
    await t3(A.keys.u1, async (c) => {
      await expectPgError(c.query(`SELECT ledger.submit_payment_run($1,$2)`, [A.tenantId, lateRun]), { code: '23514', msg: /SUPPLIER_WHT_CERT_EXPIRED_BLOCK/ });
    });
    const floor = await admin((c) => c.query<{ r: number }>(
      `SELECT r FROM ledger.effective_wht_rate($1,$2,1::smallint,'01','2026-08-10') AS t(r, cert, basis)`, [A.tenantId, A.suppliers.local1]), A.tenantId);
    expect(floor.rows[0]!.r).toBeGreaterThan(5);
    await t3(A.keys.u1, async (c) => {
      const r = await newRun(c, '2026-08-10');
      const i = await addItem(c, r, 1, A.suppliers.local1, floor.rows[0]!.r, 'SYN-REF-0004');
      await allocate(c, i, A.suppliers.local1, doc700.d!);
      await c.query(`SELECT ledger.submit_payment_run($1,$2)`, [A.tenantId, r]);
    });
  });

  it('#23 two sessions allocating the same 700 to two runs: the second blocks on the document and is refused; foreign / wrong-type targets refused', async () => {
    const [r1, r2, i1, i2] = await t3(A.keys.u1, async (c) => {
      const r1 = await newRun(c, '2026-05-12');
      const r2 = await newRun(c, '2026-05-12');
      return [r1, r2, await addItem(c, r1, 1, A.suppliers.local2, 5, 'SYN-REF-0101'), await addItem(c, r2, 1, A.suppliers.local2, 5, 'SYN-REF-0102')];
    });
    const s1 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    const s2 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    try {
      await allocate(s1.client, i1, A.suppliers.local2, doc700.l2!);
      const p2 = allocate(s2.client, i2, A.suppliers.local2, doc700.l2!);
      await waitUntilBlocked(TEST_DB, s2.pid);
      await s1.client.query('COMMIT');
      await expectPgError(p2, { code: '23514', msg: /R3_ALLOCATION_EXCEEDS_OPEN_BALANCE/ });
    } finally {
      for (const s of [s1, s2]) { await s.client.query('ROLLBACK').catch(() => {}); await s.client.end(); }
    }
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      // another supplier's 700: composite FK (tenant, doc, type, supplier) or the trigger refuses it
      await expectPgError(allocate(c, i2, A.suppliers.local2, doc700.a!), { code: '23514', msg: /R3_ALLOCATION_SUPPLIER_MISMATCH/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.payment_run_item_allocations (tenant_id, payment_run_item_id, supplier_id, allocation_target_kind, doc_type, supplier_document_id, allocated_gross_agorot)
         VALUES ($1,$2,$3,'SUPPLIER_DOC_700','305',$4,1000)`, [A.tenantId, i2, A.suppliers.local2, doc700.l2b]), { code: '23514' });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(allocate(c, i2, A.suppliers.local1, doc700.draft!), { code: '23514', msg: /R3_ALLOCATION_DOC_NOT_FINAL/ });
    });
    void r2; void r1;
  });

  it('#24 #41 #43 Masav: control totals, business day, no truncation, server serial 1/2, TS byte-level file agrees; return file trailer, code list, 1:1 match, no double ingest', async () => {
    // two approved runs for local2 on the same value date
    const runs: string[] = [];
    for (const [ref, doc] of [['0201', 'l2b']] as const) {
      const r = await t3(A.keys.u1, async (c) => {
        const r = await newRun(c, '2026-05-14');
        const i = await addItem(c, r, 1, A.suppliers.local2, 5, ref);
        await allocate(c, i, A.suppliers.local2, doc700[doc]!, 118_000);
        await c.query(`SELECT ledger.submit_payment_run($1,$2)`, [A.tenantId, r]);
        return r;
      });
      const tk = await mint(A.keys.u3, 'APPROVE_PAYMENT_RUN', A.u3Id, r);
      await t3(A.keys.u3, (c) => c.query(`SELECT ledger.approve_payment_run($1,$2,$3)`, [A.tenantId, r, tk]));
      runs.push(r);
    }
    const run = runs[0]!;
    const net = 118_000 - 5_900;
    // an approved Masav run is not DISPATCHED before its file exists (fail-closed rail check)
    await t3(A.keys.u1, async (c) => {
      await expectPgError(c.query(`SELECT ledger.dispatch_payment_run($1,$2)`, [A.tenantId, run]), { code: '55000', msg: /R3_RUN_NO_MASAV_FILE/ });
    });
    // #41: the TS byte-level generator is fed ONLY from the database builder (tenant codes, run snapshots, supplier id/name, certs)
    const build = (c: Client, creation = '2026-05-13') => c.query<{ j: MasavBuild }>(
      `SELECT ledger.read_masav_credit_file_input($1,$2,$3) j`, [A.tenantId, run, creation]);
    await t3(A.keys.u1, async (c) => {
      await expectPgError(build(c), { code: '55000', msg: /R3_MASAV_TENANT_CODES_MISSING/ });
    });
    await admin((c) => c.query(`UPDATE ledger.tenants SET masav_institution_code='12345678', masav_sender_code='54321' WHERE id=$1`, [A.tenantId]));
    const built = await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(build(c, '2026-05-15'), { code: '22023', msg: /R3_MASAV_CREATION_AFTER_VALUE_DATE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      return (await build(c)).rows[0]!.j;
    });
    const sup = (await admin((c) => c.query<{ vat_id: string; legal_name: string }>(
      `SELECT vat_id, legal_name FROM ledger.suppliers WHERE id=$1`, [A.suppliers.local2]), A.tenantId)).rows[0]!;
    expect(built.header).toEqual({ kind: 'CREDITS', institutionCode: '12345678', paymentDateYymmdd: '260514', serialNo: '001',
      creationDateYymmdd: '260513', senderCode: '54321', institutionNameHe: built.header.institutionNameHe });
    expect(built.txs.map((t) => [t.payeeVatOrId, t.payeeNameHe, t.amountAgorot, t.reference20, t.accountNo]))
      .toEqual([[sup.vat_id, sup.legal_name.slice(0, 16), String(net), '00000000000000000201', A.validAccounts12[10]]]);
    expect([built.controlCount, built.controlSumAgorot]).toEqual([1, String(net)]);
    const refs = (await admin((c) => c.query<{ r: string | null }>(
      `SELECT ledger.masav_ref20(x) r FROM unnest(ARRAY['SYN-REF-0201',' 02-01 ','ee-ab12','1234567890123456789012',NULL]) WITH ORDINALITY t(x,o) ORDER BY o`), A.tenantId)).rows;
    expect(refs.map((r) => r.r)).toEqual([null, '00000000000000000201', 'EEAB12', '12345678901234567890', null]); // same rule as TS formatRef20
    const toTs = (b: MasavBuild) => generateMasavFile(
      { ...b.header, kind: 'CREDITS', supplierWhtCertChecks: b.supplierWhtCertChecks },
      b.txs.map((t) => ({ bankCode: t.bankCode, branchNo: t.branchNo, accountNo: t.accountNo, payeeVatOrId: t.payeeVatOrId,
        payeeNameHe: t.payeeNameHe, amountAgorot: BigInt(t.amountAgorot), reference20: t.reference20 })));
    const file = toTs(built); // no exemptReason: the REG-12 cert gate runs on the DB certificate rows
    const v = validateMasavFile(file);
    expect(v.valid).toBe(true);
    expect([v.txCount, Number(v.totalAgorot)]).toEqual([1, net]);
    // the certificate check is the DB row valid on the value date; the TS REG-12 gate is live on it (no exemption passed)
    const cert = (await admin((c) => c.query<{ until: string }>(
      `SELECT wht_valid_to::text until FROM ledger.supplier_withholding_certs
        WHERE supplier_id=$1 AND DATE '2026-05-14' BETWEEN wht_valid_from AND wht_valid_to`, [A.suppliers.local2]), A.tenantId)).rows;
    expect(built.supplierWhtCertChecks).toEqual([{ payeeTaxId: sup.vat_id, certValidUntil: cert[0]!.until, hasBookkeepingCert: true }]);
    expect(() => toTs({ ...built, supplierWhtCertChecks: built.supplierWhtCertChecks.map((k) => ({ ...k, hasBookkeepingCert: false })) }))
      .toThrow(/MASAV_EXPIRED_SUPPLIER_WHT_CERT/);
    expect(() => toTs({ ...built, supplierWhtCertChecks: [] })).toThrow(/MASAV_MISSING_SUPPLIER_WHT_CERT/);
    const ins = (c: Client, count: number, sum: number, day: string) => c.query<{ masav_serial_no: number }>(
      `INSERT INTO ledger.masav_batches (tenant_id, payment_run_id, file_format, encoding, masav_institution_code, masav_sender_code, masav_serial_no,
         masav_value_date, record_count, control_sum_agorot, file_sha256, storage_uri)
       VALUES ($1,$2,'MASAV_128_IL','CP862_VISUAL','12345678','54321',77,$3,$4,$5,$6,'s3://worm/masav/syn.dat') RETURNING masav_serial_no`,
      [A.tenantId, run, day, count, sum, crypto.createHash('sha256').update(file).digest()]);
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(ins(c, 1, net + 1, '2026-05-14'), { code: '23514', msg: /R3_MASAV_CONTROL_MISMATCH/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(ins(c, 2, net, '2026-05-14'), { code: '23514', msg: /R3_MASAV_CONTROL_MISMATCH/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(ins(c, 1, net, '2026-05-16'), { code: '23514', msg: /R3_MASAV_VALUE_DATE_NOT_BUSINESS_DAY/ }); // Saturday
      await c.query('ROLLBACK TO SAVEPOINT s');
      const ok = await ins(c, v.txCount, Number(v.totalAgorot), '2026-05-14');
      expect(ok.rows[0]!.masav_serial_no).toBe(1); // client sent 77: serial is server-side
      expect(Number(built.header.serialNo)).toBe(ok.rows[0]!.masav_serial_no); // the builder showed the same serial
      expect((await build(c)).rows[0]!.j.header.serialNo).toBe('002'); // next file that value day
      await c.query('SAVEPOINT t');
      await expectPgError(ins(c, 1, net, '2026-05-14'), { code: '23505' }); // second ACTIVE file for the same run
      await c.query('ROLLBACK TO SAVEPOINT t');
      await expectPgError(c.query(`UPDATE ledger.masav_batches SET control_sum_agorot = control_sum_agorot + 1 WHERE payment_run_id=$1`, [run]), { code: '42501', msg: /R3_MASAV_BATCH_IMMUTABLE/ });
      await c.query('ROLLBACK TO SAVEPOINT t'); // keep the ACTIVE file: this transaction must commit
    });
    // a 10-digit account is never truncated into the 9-digit field
    await adminWhatIf(A.tenantId, async (c) => {
      const r2 = (await c.query<{ id: string }>(`SELECT id FROM ledger.payment_runs WHERE status='APPROVED' AND id <> $1 LIMIT 1`, [run])).rows[0];
      await c.query(`SET LOCAL ROLE il_erp_guard`);
      const target = r2?.id ?? run;
      await c.query(`UPDATE ledger.payment_run_items SET snapshot_bank_account='1234567890' WHERE payment_run_id=$1`, [target]);
      const sum = (await c.query<{ s: string; n: string }>(`SELECT sum(net_payable_agorot) s, count(*) n FROM ledger.payment_run_items WHERE payment_run_id=$1`, [target])).rows[0]!;
      await c.query('SAVEPOINT b');
      await expectPgError(c.query(`SELECT ledger.read_masav_credit_file_input($1,$2,'2026-01-01')`, [A.tenantId, target]),
        { code: '40001', msg: /R3_RUN_PAYLOAD_MISMATCH/ }); // a snapshot edited after approval never reaches a file
      await c.query('ROLLBACK TO SAVEPOINT b');
      await c.query(`UPDATE ledger.masav_batches SET batch_status='VOIDED_BEFORE_UPLOAD', void_approval_token_id=gen_random_uuid() WHERE payment_run_id=$1`, [target]).catch(() => {});
      await expectPgError(c.query(
        `INSERT INTO ledger.masav_batches (tenant_id, payment_run_id, file_format, encoding, masav_institution_code, masav_sender_code, masav_serial_no,
           masav_value_date, record_count, control_sum_agorot, file_sha256, storage_uri)
         VALUES ($1,$2,'MASAV_128_IL','CP862_VISUAL','12345678','54321',1,'2026-05-14',$3,$4,$5,'s3://worm/masav/long.dat')`,
        [A.tenantId, target, Number(sum.n), Number(sum.s), crypto.randomBytes(32)]), { code: '23514', msg: /R3_MASAV_ACCOUNT_TOO_LONG/ });
    });
    // dispatch, then a credit return for the single line
    await t3(A.keys.u1, (c) => c.query(`SELECT ledger.dispatch_payment_run($1,$2)`, [A.tenantId, run]));
    await t3(A.keys.u1, async (c) => {
      await expectPgError(build(c), { code: '55000', msg: /R3_RUN_NOT_APPROVED: run \d+ is DISPATCHED/ }); // no file for a dispatched run
    });
    // #41 -> #43 round trip: the bank returns line 1 of OUR file with code 03 (same 128-byte layout, code at pos 109-110);
    // the return line is parsed from those bytes, so it carries the file's padded reference and account, not our DB strings
    const retBytes = Buffer.from(file);
    retBytes.write('03', 130 + 108, 'ascii');
    const parsed = parseMasavReturnFile(retBytes);
    expect(parsed.map((p) => [p.reference20, p.accountNo, Number(p.amountAgorot), p.returnCode]))
      .toEqual([['00000000000000000201', A.validAccounts12[10]!.replace(/^0+/, ''), net, '03']]);
    const line = { value_date: '2026-05-14', bank_code: parsed[0]!.bankCode, branch_no: parsed[0]!.branchNo, account_no_norm: parsed[0]!.accountNo,
      payee_reference_20: parsed[0]!.reference20, masav_seq: 1, amount_agorot: Number(parsed[0]!.amountAgorot), return_code: parsed[0]!.returnCode,
      reason_he: 'חשבון סגור' };
    const sha = crypto.randomBytes(32);
    const ingest = (c: Client, count: number, total: number, items: object[], h = sha) => c.query<{ id: string }>(
      `SELECT ledger.ingest_masav_return_file($1,'CREDIT_RETURN',$2,'s3://worm/masav/ret.dat','12345678','2026-05-18',$3,$4,$5::jsonb) id`,
      [A.tenantId, h, count, total, JSON.stringify(items)]);
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(ingest(c, 2, net, [line]), { code: '23514', msg: /MASAV_TRAILER_TOTAL_MISMATCH/ }); // a line was dropped
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(ingest(c, 1, net, [{ ...line, return_code: 'ZZ' }]), { code: '23514', msg: /MASAV_UNKNOWN_RETURN_CODE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await ingest(c, 1, net, [line]);
      await c.query('SAVEPOINT t');
      await expectPgError(ingest(c, 1, net, [line]), { code: '23505', msg: /MASAV_RETURN_DUPLICATE_FILE/ });
      await c.query('ROLLBACK TO SAVEPOINT t');
    });
    const st = await admin((c) => c.query<{ item_status: string; match_status: string; fstatus: string }>(
      `SELECT i.item_status, ri.match_status, f.status fstatus FROM ledger.masav_return_items ri
         JOIN ledger.masav_return_files f ON f.id = ri.return_file_id JOIN ledger.payment_run_items i ON i.id = ri.payment_run_item_id`));
    expect(st.rows).toEqual([{ item_status: 'BANK_REJECTED', match_status: 'MATCHED', fstatus: 'PROCESSED' }]);
    // weakness (f) / credit side: the import posts the return like reject_payment_run_item (not a bare status flip)
    const post = (await admin((c) => c.query<{ reason: string; rstatus: string; je_date: string; open: string; wht: string; dr: string; cr: string; audit: string }>(
      `SELECT i.rejection_reason reason, r.status rstatus, je.posting_date::text je_date,
              ledger._r3_doc_ap_open(i.tenant_id, $2) open,
              (SELECT sum(w.tax_withheld_agorot) FROM ledger.withholding_tax_ledger w WHERE w.source_payment_run_item_id = i.id) wht,
              (SELECT sum(base_amount_agorot) FROM ledger.journal_lines l WHERE l.journal_entry_id = je.id AND l.side='DEBIT') dr,
              (SELECT sum(base_amount_agorot) FROM ledger.journal_lines l WHERE l.journal_entry_id = je.id AND l.side='CREDIT') cr,
              (SELECT count(*) FROM ledger.audit_events a WHERE a.event_type='MASAV_RETURN_INGESTED') audit
         FROM ledger.payment_run_items i JOIN ledger.payment_runs r ON r.id = i.payment_run_id
         JOIN ledger.journal_entries je ON je.id = i.rejection_reversal_je_id
        WHERE i.payment_run_id = $1`, [run, doc700.l2b]), A.tenantId)).rows[0]!;
    expect(post).toEqual({ reason: 'MASAV 03: חשבון סגור', rstatus: 'FULLY_REJECTED', je_date: '2026-05-18', open: '118000', wht: '0',
      dr: String(118_000), cr: String(118_000), audit: '1' });
  });

  it('#43 weakness (f) Masav customer collections: mandate maker-checker, debit run approve/dispatch/settle posts, debit return file matched and posted, code 03 suspends', async () => {
    const custGl = async (id: string) => (await admin((c) => c.query<{ g: string }>(`SELECT gl_account_id g FROM ledger.customers WHERE id=$1`, [id]), A.tenantId)).rows[0]!.g;
    const gl1 = await custGl(A.customers.b2b1), gl2 = await custGl(A.customers.b2b2);
    const mandate = (c: Client, cust: string, ref: string, acc: string, max: number, status = 'PENDING_BANK') => c.query<{ id: string }>(
      `INSERT INTO ledger.customer_masav_mandates (tenant_id, customer_id, mandate_ref, bank_code, bank_branch, bank_account, max_single_debit_agorot, valid_from, status)
       VALUES ($1,$2,$3,'12','600',$4,$5,'2026-01-01',$6) RETURNING id`, [A.tenantId, cust, ref, acc, max, status]);
    await t3(A.keys.u1, (c) => expectPgError(mandate(c, A.customers.b2b1, 'MND-X', A.validAccounts12[5]!, 1, 'ACTIVE'), { code: '42501', msg: /R3_MANDATE_SERVER_SIDE/ }));
    const [m1, m2] = await t3(A.keys.u1, async (c) => [
      (await mandate(c, A.customers.b2b1, 'MND-1', A.validAccounts12[5]!, 500_000)).rows[0]!.id,
      (await mandate(c, A.customers.b2b2, 'MND-2', A.validAccounts12[6]!, 50_000)).rows[0]!.id]);
    await t3(A.keys.u1, (c) => expectPgError(c.query(`SELECT ledger.activate_masav_mandate($1,$2)`, [A.tenantId, m1]), { code: '42501', msg: /R3_SELF_APPROVAL/ }));
    // the activating user may not rewrite the pending mandate's bank data first (one person would control it)
    await t3(A.keys.u3, (c) => expectPgError(c.query(`UPDATE ledger.customer_masav_mandates SET bank_account=$2 WHERE id=$1`, [m1, A.validAccounts12[7]]),
      { code: '42501', msg: /R3_MANDATE_NOT_FILER/ }));
    await t3(A.keys.u3, async (c) => {
      for (const m of [m1, m2]) await c.query(`SELECT ledger.activate_masav_mandate($1,$2)`, [A.tenantId, m]);
    });
    await t3(A.keys.u1, (c) => expectPgError(c.query(`UPDATE ledger.customer_masav_mandates SET bank_account=$2 WHERE id=$1`, [m1, A.validAccounts12[7]]),
      { code: '42501', msg: /R3_MANDATE_FROZEN/ }));
    // runs are built by U1 (client side), item snapshot = mandate bank data
    let runNo = 100;
    const build = (date: string, items: [string, string, string, number, string][]) => t3(A.keys.u1, async (c) => {
      const r = (await c.query<{ id: string }>(
        `INSERT INTO ledger.masav_debit_runs (tenant_id, run_no, bank_account_id, debit_value_date, masav_institution_code, masav_sender_code, masav_serial_no)
         VALUES ($1,$2,$3,$4,'12345678','54321',77) RETURNING id`, [A.tenantId, ++runNo, A.bank.ils, date])).rows[0]!.id;
      let seq = 0;
      for (const [cust, m, acc, amt, ref] of items) {
        await c.query(
          `INSERT INTO ledger.masav_debit_run_items (tenant_id, masav_debit_run_id, item_seq, customer_id, mandate_id, debit_agorot,
             snapshot_bank_code, snapshot_bank_branch, snapshot_bank_account, payee_reference_20) VALUES ($1,$2,$3,$4,$5,$6,'12','600',$7,$8)`,
          [A.tenantId, r, ++seq, cust, m, amt, acc, ref]);
      }
      const serial = (await c.query<{ s: number }>(`SELECT ledger.submit_masav_debit_run($1,$2) s`, [A.tenantId, r])).rows[0]!.s;
      const no = Number((await c.query<{ n: string }>(`SELECT run_no n FROM ledger.masav_debit_runs WHERE id=$1`, [r])).rows[0]!.n);
      return { r, serial, no };
    });
    const acc5 = A.validAccounts12[5]!, acc6 = A.validAccounts12[6]!;
    const r1 = await build('2026-05-14', [[A.customers.b2b1, m1, acc5, 300_000, '90001'], [A.customers.b2b2, m2, acc6, 60_000, '90002']]);
    const r2 = await build('2026-05-14', [[A.customers.b2b1, m1, acc5, 300_000, '90003'], [A.customers.b2b2, m2, acc6, 40_000, '90004']]);
    expect([r1.serial, r2.serial, r1.no, r2.no]).toEqual([1, 2, 1, 2]); // client sent serial 77 and run_no 101/102: both are server-side
    // an unbound session cannot mint the debit-run approval in an approver's name (0015 §A2 list)
    await expectPgError(withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, null,
      (c) => issueApprovalToken(c, A.tenantId, 'APPROVE_MASAV_DEBIT_RUN', A.u3Id, r2.r)), { code: '42501' });
    const approve = (key: string, run: string, tok: string | null) => t3(key, (c) => c.query(`SELECT ledger.approve_masav_debit_run($1,$2,$3)`, [A.tenantId, run, tok]));
    await expectPgError(approve(A.keys.u3, r1.r, await mint(A.keys.u3, 'APPROVE_MASAV_DEBIT_RUN', A.u3Id, r1.r)), { code: '23514', msg: /R3_MANDATE_LIMIT_EXCEEDED: item 2 debits 60000, mandate MND-2 allows 50000/ });
    await expectPgError(approve(A.keys.u3, r2.r, null), { code: '42501', msg: /R3_TOKEN_REQUIRED/ });
    await expectPgError(approve(A.keys.u1, r2.r, await mint(A.keys.u1, 'APPROVE_MASAV_DEBIT_RUN', A.ownerId, r2.r)), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    await approve(A.keys.u3, r2.r, await mint(A.keys.u3, 'APPROVE_MASAV_DEBIT_RUN', A.u3Id, r2.r));
    const dispatch = (c: Client, run: string, sha: Buffer | null = crypto.randomBytes(32)) =>
      c.query<{ je: string }>(`SELECT ledger.dispatch_masav_debit_run($1,$2,$3,'s3://worm/masav/debit.dat') je`, [A.tenantId, run, sha]);
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(dispatch(c, r2.r, null), { code: '55000', msg: /R3_DEBIT_RUN_NO_FILE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await c.query(`UPDATE ledger.customer_masav_mandates SET status='REVOKED' WHERE id=$1`, [m2]); // the customer revokes after approval
      await expectPgError(dispatch(c, r2.r), { code: '55000', msg: /R3_MANDATE_NOT_ACTIVE: item 2 mandate MND-2 is REVOKED/ });
    });
    const dje = await t3(A.keys.u1, async (c) => (await dispatch(c, r2.r)).rows[0]!.je);
    const lines = async (je: string) => (await admin((c) => c.query<{ a: string; side: string; amt: string }>(
      `SELECT account_id a, side, base_amount_agorot amt FROM ledger.journal_lines WHERE journal_entry_id=$1 ORDER BY side DESC, base_amount_agorot DESC`, [je]), A.tenantId)).rows;
    expect(await lines(dje)).toEqual([{ a: B.acc.masavDebitClearing, side: 'DEBIT', amt: '340000' },
      { a: gl1, side: 'CREDIT', amt: '300000' }, { a: gl2, side: 'CREDIT', amt: '40000' }]);
    // settlement: exact INFLOW of the run total on the collecting account
    const settle = (tx: string) => t3(A.keys.u1, (c) => c.query<{ je: string }>(`SELECT ledger.settle_masav_debit_run($1,$2,$3) je`, [A.tenantId, r2.r, tx]));
    await expectPgError(settle(await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 339_999, dir: 'INFLOW', date: '2026-05-14' })), { code: '23514', msg: /R3_SETTLE_AMOUNT_MISMATCH/ });
    await expectPgError(settle(await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 340_000, dir: 'OUTFLOW', date: '2026-05-14' })), { code: '23514', msg: /R3_SETTLE_AMOUNT_MISMATCH/ });
    const inTx = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 340_000, dir: 'INFLOW', date: '2026-05-14' });
    const sje = (await settle(inTx)).rows[0]!.je;
    expect(await lines(sje)).toEqual([{ a: A.r3Accounts.bankIls, side: 'DEBIT', amt: '340000' }, { a: B.acc.masavDebitClearing, side: 'CREDIT', amt: '340000' }]);
    await expectPgError(settle(inTx), { code: '55000', msg: /R3_DEBIT_RUN_NOT_DISPATCHED/ });
    // debit return file: item 2 came back (code 03) after collection; one line matches nothing
    const ret = { value_date: '2026-05-14', bank_code: 12, branch_no: 600, account_no_norm: acc6, payee_reference_20: '00000000000000090004', // padded as in the bank file
      masav_seq: 2, amount_agorot: 40_000, return_code: '03', reason_he: 'אין הרשאה' };
    const stray = { ...ret, payee_reference_20: '99999', amount_agorot: 1_234, return_code: '01' };
    const ingest = (items: object[]) => t3(A.keys.u1, (c) => c.query<{ id: string }>(
      `SELECT ledger.ingest_masav_return_file($1,'DEBIT_RETURN',$2,'s3://worm/masav/dret.dat','12345678','2026-05-18',$3,$4,$5::jsonb) id`,
      [A.tenantId, crypto.randomBytes(32), items.length, items.reduce((s, x) => s + (x as { amount_agorot: number }).amount_agorot, 0), JSON.stringify(items)]));
    await expectPgError(ingest([stray, ret]), { code: '55000', msg: /R3_DEBIT_RETURN_BANK_LINE_REQUIRED/ });
    const outTx = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 40_000, dir: 'OUTFLOW', date: '2026-05-18' });
    // the unmatched line comes FIRST: line positions and their bank lines must stay aligned
    const file = (await ingest([stray, { ...ret, bank_feed_tx_id: outTx }])).rows[0]!.id;
    const got = (await admin((c) => c.query<{ line_no: number; match_status: string; fstatus: string; item_status: string | null; reason: string | null; mstatus: string | null; je: string | null }>(
      `SELECT ri.line_no, ri.match_status, f.status fstatus, i.item_status, i.rejection_reason reason, m.status mstatus, i.rejection_reversal_je_id je
         FROM ledger.masav_return_items ri JOIN ledger.masav_return_files f ON f.id = ri.return_file_id
         LEFT JOIN ledger.masav_debit_run_items i ON i.id = ri.masav_debit_run_item_id
         LEFT JOIN ledger.customer_masav_mandates m ON m.id = i.mandate_id
        WHERE f.id = $1 ORDER BY ri.line_no`, [file]), A.tenantId)).rows;
    expect(got.map(({ je, ...r }) => r)).toEqual([
      { line_no: 1, match_status: 'UNMATCHED', fstatus: 'PARTIAL_UNMATCHED', item_status: null, reason: null, mstatus: null },
      { line_no: 2, match_status: 'MATCHED', fstatus: 'PARTIAL_UNMATCHED', item_status: 'BANK_REJECTED', reason: 'MASAV 03: אין הרשאה', mstatus: 'SUSPENDED' }]);
    expect(await lines(got[1]!.je!)).toEqual([{ a: gl2, side: 'DEBIT', amt: '40000' }, { a: A.r3Accounts.bankIls, side: 'CREDIT', amt: '40000' }]);
    const claim = (await admin((c) => c.query<{ claim_kind: string; claimed_signed_minor: string }>(
      `SELECT claim_kind, claimed_signed_minor FROM ledger.bank_feed_tx_claims WHERE bank_feed_tx_id=$1`, [outTx]), A.tenantId)).rows;
    expect(claim).toEqual([{ claim_kind: 'MASAV_DEBIT_ITEM_RETURN', claimed_signed_minor: '-40000' }]);
    // a return before collection reverses against clearing; no bank line may be named; nothing left to settle
    const same: [string, string, string, number, string] = [A.customers.b2b1, m1, acc5, 100_000, '90005'];
    const r3 = await build('2026-05-21', [same]);
    const r5 = await build('2026-05-28', [same]);          // next month's identical debit
    const r6 = await build('2026-06-04', [same, same]);    // two identical lines in one run
    for (const r of [r3, r5, r6]) {
      await approve(A.keys.u3, r.r, await mint(A.keys.u3, 'APPROVE_MASAV_DEBIT_RUN', A.u3Id, r.r));
      await t3(A.keys.u1, (c) => dispatch(c, r.r));
    }
    // a return dated 28/05 reverses r5's debit, not the older identical r3 one; an ambiguous line stays UNMATCHED
    const status = async (run: string) => (await admin((c) => c.query<{ s: string }>(
      `SELECT string_agg(item_status, ',' ORDER BY item_seq) s FROM ledger.masav_debit_run_items WHERE masav_debit_run_id=$1`, [run]), A.tenantId)).rows[0]!.s;
    const sameRet = { ...ret, account_no_norm: acc5, payee_reference_20: '00000000000000090005', amount_agorot: 100_000, return_code: '01', reason_he: 'אין כיסוי' };
    await ingest([{ ...sameRet, value_date: '2026-05-28' }, { ...sameRet, value_date: '2026-06-04' }]);
    expect([await status(r3.r), await status(r5.r), await status(r6.r)]).toEqual(['DISPATCHED', 'BANK_REJECTED', 'DISPATCHED,DISPATCHED']);
    const it3 = (await admin((c) => c.query<{ id: string }>(`SELECT id FROM ledger.masav_debit_run_items WHERE masav_debit_run_id=$1`, [r3.r]), A.tenantId)).rows[0]!.id;
    const rej = (tx: string | null) => t3(A.keys.u1, (c) => c.query<{ je: string }>(
      `SELECT ledger.reject_masav_debit_item($1,$2,'2026-05-22','אין כיסוי','01',$3) je`, [A.tenantId, it3, tx]));
    await expectPgError(rej(outTx), { code: '22023', msg: /R3_DEBIT_RETURN_NOT_COLLECTED/ });
    expect(await lines((await rej(null)).rows[0]!.je)).toEqual([{ a: gl1, side: 'DEBIT', amt: '100000' }, { a: B.acc.masavDebitClearing, side: 'CREDIT', amt: '100000' }]);
    await expectPgError(rej(null), { code: '55000', msg: /R3_ITEM_NOT_REJECTABLE/ });
    await expectPgError(t3(A.keys.u1, async (c) => c.query(`SELECT ledger.settle_masav_debit_run($1,$2,$3)`, [A.tenantId, r3.r,
      await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 100_000, dir: 'INFLOW', date: '2026-05-21' })])), { code: '55000', msg: /R3_DEBIT_RUN_NOTHING_TO_SETTLE/ });
    // a suspended mandate cannot be debited again; M1 (code 01) is still ACTIVE
    const r4 = await build('2026-05-21', [[A.customers.b2b2, m2, acc6, 10_000, '90006']]);
    await expectPgError(approve(A.keys.u3, r4.r, await mint(A.keys.u3, 'APPROVE_MASAV_DEBIT_RUN', A.u3Id, r4.r)), { code: '55000', msg: /R3_MANDATE_NOT_ACTIVE: item 1 mandate MND-2 is SUSPENDED/ });
    // a reference the Masav field cannot carry is refused, never rewritten
    const r7 = await build('2026-05-21', [[A.customers.b2b1, m1, acc5, 10_000, 'SYN-DEB-0007']]);
    await expectPgError(approve(A.keys.u3, r7.r, await mint(A.keys.u3, 'APPROVE_MASAV_DEBIT_RUN', A.u3Id, r7.r)),
      { code: '23514', msg: /R3_MASAV_REFERENCE_INVALID: item 1 reference SYN-DEB-0007/ });
    // net effect of everything above, per account (agorot)
    const net = (await admin((c) => c.query<{ a: string; s: string }>(
      `SELECT l.account_id a, sum(CASE WHEN l.side='DEBIT' THEN l.base_amount_agorot ELSE -l.base_amount_agorot END) s
         FROM ledger.journal_lines l JOIN ledger.journal_entries e ON e.id = l.journal_entry_id
        WHERE e.source_system = 'TREASURY:MASAV_DEBIT' GROUP BY l.account_id`), A.tenantId)).rows;
    expect(Object.fromEntries(net.map((r) => [r.a, Number(r.s)]))).toEqual({
      [B.acc.masavDebitClearing]: 200_000, [gl1]: -500_000, [gl2]: 0, [A.r3Accounts.bankIls]: 300_000 }); // r6: 2 x 100,000 still in clearing
  });

  it('#44 PISP state machine: AUTHORIZED only after SCA or exemption, terminal states immutable', async () => {
    const run = await t3(A.keys.u1, (c) => newRun(c, '2026-05-11', 'OPEN_BANKING_PISP'));
    const ins = (c: Client, status = 'RECEIVED', xreq: string | null = null) => c.query<{ id: string }>(
      `INSERT INTO ledger.open_banking_pisp_initiations (tenant_id, connection_id, payment_run_id, berlin_payment_id, consent_id, x_request_id, idempotency_key,
         psu_ip_address, payment_product, sca_approach, lifecycle_status, sca_status, transaction_status, mtls_qwac_thumbprint,
         qseal_signature_ref, expires_at)
       VALUES ($1,$2,$3,gen_random_uuid()::text,'consent-syn-1',COALESCE($6::uuid, gen_random_uuid()),gen_random_uuid()::text,'192.0.2.10','domestic-credit-transfers-il','DECOUPLED',
               $4,'RECEIVED','RCVD',$5,'qseal://synthetic', now() + interval '1 hour') RETURNING id`,
      [A.tenantId, A.conn1, run, status, crypto.randomBytes(32).toString('hex'), xreq]);
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(ins(c, 'AUTHORIZED'), { code: '23514', msg: /PISP_INVALID_STATE_TRANSITION/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const p1 = (await ins(c)).rows[0]!.id;
      await expectPgError(c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='AUTHORIZED' WHERE id=$1`, [p1]), { code: '23514', msg: /PISP_INVALID_STATE_TRANSITION/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const p2 = (await ins(c)).rows[0]!.id;
      await c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='SCA_REQUIRED', sca_status='STARTED' WHERE id=$1`, [p2]);
      await c.query('SAVEPOINT a');
      await expectPgError(c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='REJECTED' WHERE id=$1`, [p2]), { code: '23514', msg: /PISP_INVALID_STATE_TRANSITION/ });
      await c.query('ROLLBACK TO SAVEPOINT a');
      await c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='AUTHORIZED', sca_status='FINALISED' WHERE id=$1`, [p2]);
      await c.query('SAVEPOINT b');
      await expectPgError(c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='EXECUTED', transaction_status='PDNG' WHERE id=$1`, [p2]), { code: '23514', msg: /PISP_INVALID_STATE_TRANSITION/ });
      await c.query('ROLLBACK TO SAVEPOINT b');
      await c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='EXECUTED', transaction_status='ACSC' WHERE id=$1`, [p2]);
      await expectPgError(c.query(`UPDATE ledger.open_banking_pisp_initiations SET transaction_status='RJCT' WHERE id=$1`, [p2]), { code: '42501', msg: /PISP_TERMINAL_STATE_IMMUTABLE/ });
      await c.query('ROLLBACK TO SAVEPOINT b');
      const p3 = (await ins(c)).rows[0]!.id;
      await c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='AUTHORIZED', sca_status='EXEMPTED' WHERE id=$1`, [p3]);
      await expectPgError(c.query(`UPDATE ledger.open_banking_pisp_initiations SET x_request_id=gen_random_uuid() WHERE id=$1`, [p3]), { code: '42501', msg: /PISP_IDENTITY_IMMUTABLE/ });
    });
    // x_request_id is unique; RECEIVED -> REJECTED only on RJCT / SCA FAILED; -> EXPIRED always; both terminal
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, A.keys.u1, async (c) => {
      const xr = crypto.randomUUID();
      const p4 = (await ins(c, 'RECEIVED', xr)).rows[0]!.id;
      await c.query('SAVEPOINT s');
      await expectPgError(ins(c, 'RECEIVED', xr), { code: '23505' });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='REJECTED' WHERE id=$1`, [p4]), { code: '23514', msg: /PISP_INVALID_STATE_TRANSITION/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='REJECTED', transaction_status='RJCT' WHERE id=$1`, [p4]);
      const p5 = (await ins(c)).rows[0]!.id;
      await c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='EXPIRED' WHERE id=$1`, [p5]);
      await c.query('SAVEPOINT t');
      await expectPgError(c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='RECEIVED' WHERE id=$1`, [p4]), { code: '42501', msg: /PISP_TERMINAL_STATE_IMMUTABLE/ });
      await c.query('ROLLBACK TO SAVEPOINT t');
      await expectPgError(c.query(`UPDATE ledger.open_banking_pisp_initiations SET lifecycle_status='AUTHORIZED', sca_status='EXEMPTED' WHERE id=$1`, [p5]), { code: '42501', msg: /PISP_TERMINAL_STATE_IMMUTABLE/ });
      await c.query('ROLLBACK TO SAVEPOINT t');
      const st = (await c.query<{ lifecycle_status: string }>(`SELECT lifecycle_status FROM ledger.open_banking_pisp_initiations WHERE id IN ($1,$2) ORDER BY id`, [p4, p5])).rows;
      expect(st.map((r) => r.lifecycle_status)).toEqual(['REJECTED', 'EXPIRED']);
    });
    // consent expiry alerts 30/14/7 days: one alert per band, stamps are server-side, a renewed consent restarts the cycle
    const alerts = () => withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, A.keys.u1, async (c) =>
      (await c.query<{ connection_id: string; alert_days: number }>(`SELECT connection_id, alert_days FROM ledger.run_consent_expiry_alerts($1)`, [A.tenantId]))
        .rows.filter((r) => r.connection_id === A.conn1).map((r) => r.alert_days));
    const consent = (expr: string) => t3(A.keys.u1, (c) => c.query(`UPDATE ledger.open_banking_connections SET consent_valid_until = ${expr} WHERE id=$1`, [A.conn1]));
    const stamps = async () => {
      const r = (await admin((c) => c.query<{ a30: boolean; a14: boolean; a7: boolean }>(
        `SELECT consent_alert_30d_sent_at IS NOT NULL a30, consent_alert_14d_sent_at IS NOT NULL a14, consent_alert_7d_sent_at IS NOT NULL a7
           FROM ledger.open_banking_connections WHERE id=$1`, [A.conn1]), A.tenantId)).rows[0]!;
      return [r.a30, r.a14, r.a7];
    };
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`UPDATE ledger.open_banking_connections SET consent_alert_7d_sent_at = now() WHERE id=$1`, [A.conn1]), { code: '42501', msg: /R3_CONSENT_ALERT_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
    });
    expect(await alerts()).toEqual([]); // 60 days left
    await consent(`now() + interval '20 days'`);
    expect([await alerts(), await alerts()]).toEqual([[30], []]);
    await consent(`now() + interval '10 days'`);
    expect([await alerts(), await alerts()]).toEqual([[14], []]);
    await consent(`now() + interval '3 days'`);
    expect([await alerts(), await alerts()]).toEqual([[7], []]);
    expect(await stamps()).toEqual([true, true, true]);
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`UPDATE ledger.open_banking_connections SET consent_alert_30d_sent_at = NULL WHERE id=$1`, [A.conn1]), { code: '42501', msg: /R3_CONSENT_ALERT_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
    });
    await consent(`now() + interval '25 days'`); // renewed: new cycle
    expect(await stamps()).toEqual([false, false, false]);
    expect(await alerts()).toEqual([30]);
    await consent(`now() + interval '90 days'`);
    await consent(`now() + interval '5 days'`); // first seen inside 7 days: only the 7-day alert, never a late 30/14
    expect([await alerts(), await alerts()]).toEqual([[7], []]);
    expect(await stamps()).toEqual([false, false, true]);
    await consent(`now() - interval '1 hour'`); // already expired: no expiry alert (status handles it)
    expect(await alerts()).toEqual([]);
    const ev = (await admin((c) => c.query<{ d: string }>(
      `SELECT payload->>'alert_days' d FROM ledger.audit_events WHERE event_type='OPEN_BANKING_CONSENT_EXPIRING' AND entity_id=$1 ORDER BY event_seq`, [A.conn1]), A.tenantId)).rows;
    expect(ev.map((e) => Number(e.d))).toEqual([30, 14, 7, 30, 7]);
    await consent(`now() + interval '60 days'`);
  });

  it('#34 cash count: expected comes from the GL, the counter cannot verify, approved counts are final, EUR cashbox supported', async () => {
    const gl = await admin((c) => c.query<{ s: string }>(
      `SELECT COALESCE(sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END),0) s
         FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.id = jl.journal_entry_id
        WHERE jl.account_id = $1 AND je.status = 'POSTED' AND je.posting_date <= '2026-05-31'`, [A.accounts.cash]));
    const expected = Number(gl.rows[0]!.s);
    const id = await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.cashbox_counts (tenant_id, cashbox_id, count_date, currency_code, expected_minor, counted_minor, expected_balance_agorot, counted_balance_agorot)
         VALUES ($1,$2,'2026-05-31','ILS',0,0,0,0)`, [A.tenantId, A.cashbox.eur]), { code: '23514', msg: /R3_CASHBOX_CURRENCY_MISMATCH/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const r = await c.query<{ id: string; expected_balance_agorot: string; variance_agorot: string }>(
        `INSERT INTO ledger.cashbox_counts (tenant_id, cashbox_id, count_date, currency_code, expected_minor, counted_minor, expected_balance_agorot, counted_balance_agorot)
         VALUES ($1,$2,'2026-05-31','ILS',99999999,$3,99999999,$3) RETURNING id, expected_balance_agorot, variance_agorot`, [A.tenantId, A.cashbox.main, expected]);
      expect(Number(r.rows[0]!.expected_balance_agorot)).toBe(expected); // the cashier's 999,999.99 was overwritten
      expect(Number(r.rows[0]!.variance_agorot)).toBe(0);
      await c.query(`INSERT INTO ledger.cashbox_counts (tenant_id, cashbox_id, count_date, currency_code, expected_minor, counted_minor, expected_balance_agorot, counted_balance_agorot)
         VALUES ($1,$2,'2026-05-31','EUR',0,0,0,0)`, [A.tenantId, A.cashbox.eur]);
      await c.query('SAVEPOINT u');
      await expectPgError(c.query(`UPDATE ledger.cashbox_counts SET status='APPROVED' WHERE id=$1`, [r.rows[0]!.id]), { code: '42501', msg: /R3_SELF_APPROVAL/ });
      await c.query('ROLLBACK TO SAVEPOINT u');
      return r.rows[0]!.id;
    });
    await t3(A.keys.u3, async (c) => {
      await c.query(`UPDATE ledger.cashbox_counts SET status='APPROVED', verified_by=$2 WHERE id=$1`, [id, A.ownerId]);
      const v = await c.query<{ verified_by: string }>(`SELECT verified_by FROM ledger.cashbox_counts WHERE id=$1`, [id]);
      expect(v.rows[0]!.verified_by).toBe(A.u3Id); // the spoofed verifier was replaced by the bound actor
      await expectPgError(c.query(`UPDATE ledger.cashbox_counts SET counted_balance_agorot = counted_balance_agorot + 1 WHERE id=$1`, [id]), { code: '42501', msg: /R3_CASHBOX_COUNT_FINAL/ });
    });
  });

  it('#37 cashflow category tree: concurrent A->B and B->A cannot both land; direction rules', async () => {
    const [a, b] = await t3(A.keys.u1, async (c) => {
      const ins = async (code: string) => (await c.query<{ id: string }>(
        `INSERT INTO ledger.cashflow_categories (tenant_id, category_code, category_name, direction) VALUES ($1,$2,$3,'INFLOW') RETURNING id`,
        [A.tenantId, code, `קטגוריה ${code}`])).rows[0]!.id;
      return [await ins('CF-A'), await ins('CF-B')];
    });
    const s1 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    const s2 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    try {
      await s1.client.query(`UPDATE ledger.cashflow_categories SET parent_id=$2 WHERE id=$1`, [a, b]);
      const p2 = s2.client.query(`UPDATE ledger.cashflow_categories SET parent_id=$2 WHERE id=$1`, [b, a]);
      await waitUntilBlocked(TEST_DB, s2.pid);
      await s1.client.query('COMMIT');
      await expectPgError(p2, { code: '23514', msg: /R3_CATEGORY_CYCLE/ });
    } finally {
      for (const s of [s1, s2]) { await s.client.query('ROLLBACK').catch(() => {}); await s.client.end(); }
    }
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`INSERT INTO ledger.cashflow_categories (tenant_id, category_code, category_name, direction, parent_id) VALUES ($1,'CF-C','ג','OUTFLOW',$2)`, [A.tenantId, b]), { code: '23514', msg: /R3_CATEGORY_DIRECTION_MISMATCH/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(`UPDATE ledger.cashflow_categories SET direction='OUTFLOW' WHERE id=$1`, [b]), { code: '23514', msg: /R3_CATEGORY_DIRECTION_LOCKED/ });
    });
  });

  it('#13 recon rules need an approver other than the author; ACTIVE rules are frozen; VAT facts never come from treasury entries', async () => {
    const ruleSql = (op: string, max: number | null, pattern: string) =>
      `INSERT INTO ledger.recon_rules (tenant_id, rule_name, feed_scope, bank_account_id, match_direction, match_field, match_operator, match_pattern,
         max_amount_agorot, target_action, target_gl_account_id, evidence_ref)
       VALUES ($1,'עמלת ניהול','BANK_CHECKING',$2,'OUTFLOW','DESCRIPTION_NORM','${op}','${pattern}',${max === null ? 'NULL' : max},'IDENTIFY_BANK_FEE',$3,'תעריפון בנק סינתטי') RETURNING id`;
    const rule = await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      for (const [op, max, pat, ck] of [['REGEX', 2000, 'fee.*', /ck_recon_rule_bank_fee/], ['CONTAINS', null, 'עמלה', /ck_recon_rule_bank_fee/],
                                        ['CONTAINS', 2000, '  ', /recon_rules_match_pattern_check/]] as const) {
        await expectPgError(c.query(ruleSql(op, max, pat), [A.tenantId, A.bank.b, A.r3Accounts.bankFee]), { code: '23514', msg: ck });
        await c.query('ROLLBACK TO SAVEPOINT s');
      }
      await expectPgError(c.query(ruleSql('CONTAINS', 2000, 'עמלה').replace("'תעריפון בנק סינתטי')", "'תעריפון בנק סינתטי') ").replace('evidence_ref)', 'evidence_ref)'), [A.tenantId, A.bank.b, A.r3Accounts.bankFee]).then(async (r) => {
        await c.query(`UPDATE ledger.recon_rules SET status='ACTIVE' WHERE id=$1`, [r.rows[0]!.id]);
      }), { code: '42501', msg: /R3_RECON_RULE_APPROVAL_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      return (await c.query<{ id: string }>(ruleSql('CONTAINS', 2000, 'עמלה'), [A.tenantId, A.bank.b, A.r3Accounts.bankFee])).rows[0]!.id;
    });
    const authorTok = await mint(A.keys.u1, 'APPROVE_RECON_RULE', A.ownerId, rule);
    await t3(A.keys.u3, async (c) => {
      await expectPgError(c.query(`SELECT ledger.approve_recon_rule($1,$2,$3)`, [A.tenantId, rule, authorTok]), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    });
    const tok = await mint(A.keys.u3, 'APPROVE_RECON_RULE', A.u3Id, rule);
    await t3(A.keys.u1, async (c) => {
      await expectPgError(c.query(`SELECT ledger.approve_recon_rule($1,$2,$3)`, [A.tenantId, rule, tok]), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    });
    await t3(A.keys.u3, (c) => c.query(`SELECT ledger.approve_recon_rule($1,$2,$3)`, [A.tenantId, rule, tok]));
    await t3(A.keys.u1, async (c) => {
      await expectPgError(c.query(`UPDATE ledger.recon_rules SET max_amount_agorot = 999999 WHERE id=$1`, [rule]), { code: '42501', msg: /R3_RECON_RULE_ACTIVE_IMMUTABLE/ });
    });
    // a VAT fact hung on a bank-fee journal entry
    await adminWhatIf(A.tenantId, async (c) => {
      const je = await createDraftJE(c, { tenantId: A.tenantId, fyId: A.fy2026Id, fpId: A.periods2026[5]!, postingDate: '2026-05-20', createdBy: A.ownerId,
        entryMode: 'BANK_FEE_INTEREST', lines: [{ accountId: A.r3Accounts.bankFee, side: 'DEBIT', amount: 1290n }, { accountId: A.r3Accounts.bankB, side: 'CREDIT', amount: 1290n }] });
      await c.query(`SET LOCAL ROLE il_erp_guard`);
      await expectPgError(c.query(`INSERT INTO ledger.journal_vat_facts (tenant_id, journal_entry_id) VALUES ($1,$2)`, [A.tenantId, je.jeId]), { code: '42501', msg: /R3_VAT_FACT_FROM_FEED_BLOCKED/ });
    });
  });

  it('#16 treasury transfers stay INITIATED for clients; CASH_IN_TRANSIT carries no FX amount', async () => {
    await t3(A.keys.u1, async (c) => {
      const ins = (status: string) => c.query<{ id: string }>(
        `INSERT INTO ledger.treasury_transfers (tenant_id, transfer_kind, transfer_date, source_bank_account_id, dest_bank_account_id,
           source_currency_code, source_amount_minor, source_base_agorot, dest_currency_code, dest_amount_minor, dest_base_agorot, status)
         VALUES ($1,'SAME_CURRENCY_INTERNAL','2026-05-11',$2,$3,'ILS',50000,50000,'ILS',50000,50000,$4) RETURNING id`, [A.tenantId, A.bank.ils, A.bank.b, status]);
      await c.query('SAVEPOINT s');
      await expectPgError(ins('IN_TRANSIT'), { code: '42501', msg: /R3_TT_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const tt = (await ins('INITIATED')).rows[0]!.id;
      await expectPgError(c.query(`UPDATE ledger.treasury_transfers SET status='CANCELLED' WHERE id=$1`, [tt]), { code: '42501', msg: /R3_TT_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(createDraftJE(c, { tenantId: A.tenantId, fyId: A.fy2026Id, fpId: A.periods2026[5]!, postingDate: '2026-05-11', createdBy: A.ownerId,
        lines: [{ accountId: A.r3Accounts.cashInTransit, side: 'DEBIT', amount: 40200n, fxCurrency: 'EUR', fxAmount: 10000n, fxRateMicros: 4020000n },
                { accountId: A.r3Accounts.bankEur, side: 'CREDIT', amount: 40200n, fxCurrency: 'EUR', fxAmount: 10000n, fxRateMicros: 4020000n }] }),
        { code: '23514', msg: /R3_CIT_BASE_ONLY/ });
    });
  });

  it('#15 acquirer settlement: negative chargeback day allowed; fee needs the fee supplier and its own FINALIZED 700', async () => {
    await t3(A.keys.u1, async (c) => {
      const acq0 = (await c.query<{ id: string }>(`INSERT INTO ledger.card_acquirers (tenant_id, acquirer_code, acquirer_name, shva_acquirer_code) VALUES ($1,'ACQ-0','סולק ללא ספק','2') RETURNING id`, [A.tenantId])).rows[0]!.id;
      const acq1 = (await c.query<{ id: string }>(`INSERT INTO ledger.card_acquirers (tenant_id, acquirer_code, acquirer_name, shva_acquirer_code, fee_supplier_id) VALUES ($1,'ACQ-1','סולק סינתטי','3',$2) RETURNING id`, [A.tenantId, A.suppliers.local1])).rows[0]!.id;
      const batch = (acq: string, gross: number, cb: number, fee: number, doc: string | null, status = 'EXPECTED') => c.query(
        `INSERT INTO ledger.acquirer_settlement_batches (tenant_id, card_acquirer_id, settlement_date, batch_ref, gross_sales_agorot, chargebacks_agorot,
           acquirer_fee_deducted_agorot, net_deposit_agorot, fee_invoice_document_id, status)
         VALUES ($1,$2,'2026-05-12',$3,$4,$5,$6,$7,$8,$9)`, [A.tenantId, acq, crypto.randomUUID().slice(0, 12), gross, cb, fee, gross - cb - fee, doc, status]);
      await batch(acq0, 1000, 5000, 0, null); // chargeback day, net < 0
      await c.query('SAVEPOINT s');
      await expectPgError(batch(acq0, 100000, 0, 1990, null), { code: '23514', msg: /R3_ACQ_FEE_SUPPLIER_REQUIRED/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(batch(acq1, 100000, 0, 1990, doc700.l2!), { code: '23514', msg: /R3_ACQ_FEE_DOC_MISMATCH/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(batch(acq1, 100000, 0, 1990, doc700.draft!, 'RECONCILED'), { code: '23514', msg: /R3_ACQ_FEE_VAT_NOT_FINAL/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await batch(acq1, 100000, 0, 1990, doc700.b!, 'RECONCILED');
    });
  });

  it('#17 BOI restricted accounts: no leading-zero rows, no direct reads, is_restricted() normalises, a 400 with such a check cannot be FINALIZED', async () => {
    await admin(async (c) => {
      await c.query(`INSERT INTO ledger.boi_restricted_accounts (bank_code, branch_no, account_no_norm, restriction_end_date, source_file_date, synced_at)
                     VALUES (12, 200, '123456', '2027-12-31', '2026-05-01', now())`);
      await c.query('SAVEPOINT u');
      await expectPgError(c.query(`INSERT INTO ledger.boi_restricted_accounts (bank_code, branch_no, account_no_norm, restriction_end_date, source_file_date, synced_at)
                     VALUES (12, 200, '000123456', '2027-12-31', '2026-05-01', now())`), { code: '23514' });
      await c.query('ROLLBACK TO SAVEPOINT u');
    });
    await withR3(TEST_DB, 'il_erp_tier1_ro', A.tenantId, null, async (c) => {
      await expectPgError(c.query(`SELECT * FROM ledger.boi_restricted_accounts`), { code: '42501' });
    });
    await t3(A.keys.u1, async (c) => {
      const r = await c.query<{ x: boolean; y: boolean }>(`SELECT ledger.is_restricted(12::smallint,200::smallint,'000123456','2026-06-01') x,
                                                                   ledger.is_restricted(12::smallint,200::smallint,'000123457','2026-06-01') y`);
      expect(r.rows[0]).toEqual({ x: true, y: false });
      const ck = (await c.query<{ id: string }>(
        `INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm, issuer_name, payee_name_specified,
           payee_name, is_non_negotiable, amount_minor, base_agorot, due_date, status, customer_id)
         VALUES ($1,'INCOMING',12,200,'000123456','77001','מושך סינתטי',true,'חברה סינתטית',true,5000,5000,'2026-06-25','IN_DRAWER',$2) RETURNING id`,
        [A.tenantId, A.customers.b2b1])).rows[0]!.id;
      const doc = (await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot,
           total_inc_vat_agorot, withholding_tax_agorot, recipient_signer_name, created_by)
         VALUES ($1,'400',$2,'DRAFT',$3,'2026-06-15','2026-06-15','2026-06-15',$4,5000,0,0,5000,0,5000,0,'חותם קבלה',$5) RETURNING id`,
        [A.tenantId, A.series['400'], A.customers.b2b1, A.periods2026[6]!, A.ownerId])).rows[0]!.id;
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, bank_code, bank_branch, bank_account_norm,
           check_no_norm, is_non_negotiable_check, payee_name_specified, payee_name, due_date, amount_agorot, check_id)
         VALUES ($1,$2,1,'2','12','200','000123456','77001',true,true,'חברה סינתטית','2026-06-25',5000,$3)`, [A.tenantId, doc, ck]);
      await expectPgError(c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [A.tenantId, doc, A.ownerId]), { code: '23514', msg: /R3_RESTRICTED_ACCOUNT_CHECK/ });
    });
  });

  it('#45 seam: a Luhn-valid PAN is refused in Ring 2 documents.notes too (0011 guard still live under Ring 3)', async () => {
    await t3(A.keys.u1, async (c) => {
      await expectPgError(c.query(
        `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot,
           total_inc_vat_agorot, withholding_tax_agorot, notes, created_by)
         VALUES ($1,'305',$2,'DRAFT',$3,'2026-06-15','2026-06-15','2026-06-15',$4,1000,0,0,1000,180,1180,0,'כרטיס 4111-1111-1111-1111',$5)`,
        [A.tenantId, A.series['305'], A.customers.b2b1, A.periods2026[6]!, A.ownerId]), { msg: /PCI_ZERO_PAN_VIOLATION/ });
    });
    // 0029: a text column whose NAME ends in _id is scanned too (0011 skipped documents.manual_book_id by name)
    await t3(A.keys.u1, async (c) => {
      await expectPgError(c.query(
        `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot,
           total_inc_vat_agorot, withholding_tax_agorot, manual_book_id, created_by)
         VALUES ($1,'305',$2,'DRAFT',$3,'2026-06-15','2026-06-15','2026-06-15',$4,1000,0,0,1000,180,1180,0,'4111111111111111',$5)`,
        [A.tenantId, A.series['305'], A.customers.b2b1, A.periods2026[6]!, A.ownerId]), { code: '23514', msg: /PCI_ZERO_PAN_VIOLATION: .*documents\.manual_book_id/ });
    });
    // #45 full: every free-text field of document_payments / ap_inbox_invoices, and the psp_card_tokens shape.
    // Run as il_erp_guard (the most privileged kernel role): if the guard cannot store a PAN, no tier can.
    const pans = ['4111111111111111', '5555 5555 5555 4444', '3782-822463-10005', '6011.0009.9013.9424'];
    const doc = doc700.a!;
    for (const pan of pans) {
      await adminWhatIf(A.tenantId, async (c) => {
        await c.query(`SET LOCAL ROLE il_erp_guard`);
        const dp = (col: string, v: string) => c.query(
          `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot, card_last4, ${col})
           VALUES ($1,$2,9001,'3',1000,'1111',$3)`, [A.tenantId, doc, v]);
        const ap = (col: string, v: unknown) => c.query(
          `INSERT INTO ledger.ap_inbox_invoices (tenant_id, source_channel, ${col}) VALUES ($1,'MANUAL_UPLOAD',$2)`, [A.tenantId, v]);
        const cases: [string, () => Promise<unknown>][] = [
          ['document_payments.psp_tx_ref', () => dp('psp_tx_ref', `txn ${pan}`)],
          ['document_payments.shva_auth_code', () => dp('shva_auth_code', pan.replace(/\D/g, '').slice(0, 20))],
          ['document_payments.card_brand_name', () => dp('card_brand_name', pan.replace(/\D/g, ''))],
          ['ap_inbox_invoices.supplier_doc_no_extracted', () => ap('supplier_doc_no_extracted', pan.replace(/\D/g, ''))],
          ['ap_inbox_invoices.shaam_verify_payload', () => ap('shaam_verify_payload', JSON.stringify({ ocr: { card: pan } }))],
        ];
        for (const [, run] of cases) {
          await c.query('SAVEPOINT p');
          await expectPgError(run(), { code: '23514', msg: /PCI_ZERO_PAN_VIOLATION/ });
          await c.query('ROLLBACK TO SAVEPOINT p');
        }
        // UPDATE path too: a clean inbox row cannot be edited to carry a PAN
        const clean = (await c.query<{ id: string }>(
          `INSERT INTO ledger.ap_inbox_invoices (tenant_id, source_channel, supplier_doc_no_extracted) VALUES ($1,'MANUAL_UPLOAD','INV-77') RETURNING id`,
          [A.tenantId])).rows[0]!.id;
        await expectPgError(c.query(`UPDATE ledger.ap_inbox_invoices SET shaam_verify_payload=$2 WHERE id=$1`,
          [clean, JSON.stringify({ note: `card ${pan}` })]), { code: '23514', msg: /PCI_ZERO_PAN_VIOLATION: .*ap_inbox_invoices\.shaam_verify_payload/ });
      });
    }
    // only the PSP token shape is storable: last4 + expiry 1..12 / 2024..2099 + a non-PAN token
    await adminWhatIf(A.tenantId, async (c) => {
      await c.query(`SET LOCAL ROLE il_erp_guard`);
      const tok = (token: string, m: number, y: number) => c.query(
        `INSERT INTO ledger.psp_card_tokens (tenant_id, customer_id, psp_provider_code, psp_card_token, card_last4, card_brand, expiry_month, expiry_year)
         VALUES ($1,$2,'TRANZILA',$3,'1111','VISA',$4,$5)`, [A.tenantId, A.customers.b2b1, token, m, y]);
      for (const [token, m, y] of [['4111111111111111', 12, 2030], ['tok_ok_1', 13, 2030], ['tok_ok_2', 0, 2030], ['tok_ok_3', 12, 2023], ['tok_ok_4', 12, 2100]] as const) {
        await c.query('SAVEPOINT p');
        await expectPgError(tok(token, m, y), { code: '23514' });
        await c.query('ROLLBACK TO SAVEPOINT p');
      }
      await tok('tok_ok_5', 12, 2030);
      // a 16-digit number that fails Luhn is not a PAN (reference numbers stay storable)
      await c.query(`INSERT INTO ledger.ap_inbox_invoices (tenant_id, source_channel, supplier_doc_no_extracted) VALUES ($1,'MANUAL_UPLOAD','4111111111111112')`, [A.tenantId]);
    });
  });
});
