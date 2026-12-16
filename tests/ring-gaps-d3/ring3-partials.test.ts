// Ring 3 partial torture items closed by migrations 0161+ (real PostgreSQL 16, 100% synthetic data).
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { generateMasavFile, parseMasavReturnFile, validateMasavFile } from '../../src/compliance/masav-and-bank-validator.js';
import { createDraftJE } from '../ring1/db-harness.js';
import { BizFixture, extendForBusiness, feedLine } from '../ring3/business-harness.js';
import {
  adminDbUrl, createFreshTestDatabase, dropTestDatabase, expectPgError, issueApprovalToken, Ring4TenantFixture, seedRing4Tenant, withR3,
} from '../ring4/db-harness.js';

const DB = 'il_erp_gaps_d3_r3_test';

let F: Ring4TenantFixture;
let BIZ: BizFixture;

/** Run as il_erp_guard (the most privileged kernel role) inside a transaction that is always rolled back. */
async function asGuardWhatIf<T>(tenantId: string, fn: (c: Client) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    await c.query('SET LOCAL ROLE il_erp_guard');
    return await fn(c);
  } finally {
    await c.query('ROLLBACK').catch(() => {});
    await c.end();
  }
}

async function admin<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [F.tenantId]);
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
const t3 = <T>(key: string, fn: (c: Client) => Promise<T>) => withR3(DB, 'il_erp_tier3_post', F.tenantId, key, fn);
const mint = (action: string, target: string) => t3(F.keys.u3, (c) => issueApprovalToken(c, F.tenantId, action, F.u3Id, target));

interface DebitBuild {
  header: { kind: 'DEBITS'; institutionCode: string; paymentDateYymmdd: string; serialNo: string; creationDateYymmdd: string; senderCode: string; institutionNameHe: string };
  txs: Array<{ itemSeq: number; bankCode: number; branchNo: number; accountNo: string; payeeVatOrId: string; payeeNameHe: string; amountAgorot: string; reference20: string }>;
  controlCount: number;
  controlSumAgorot: string;
}

describe('Ring 3 partial torture items (ring-gaps-d3)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    F = await seedRing4Tenant(DB, { environment: 'SANDBOX', vatId: '510000086', deductionsFileNo: '910000082', legalName: 'חברת פערים סינתטית בע"מ' });
    BIZ = await extendForBusiness(DB, F);
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  // ==========================================================================
  it('#45 the 5 statutory number columns: a value that IS a card number (bare, spaced or hyphenated) is refused; a real 9-digit customs number and an 18-digit allocation number with a PAN-shaped window inside still pass', async () => {
    expect(BIZ.fy2027Id).toBeTruthy();
    const ins = (c: Client, col: 'supplier_allocation_number_full' | 'customs_declaration_no', v: string) => c.query(
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
         amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot,
         total_inc_vat_agorot, withholding_tax_agorot, ${col}, created_by)
       VALUES ($1,'305',$2,'DRAFT',$3,'2026-06-15','2026-06-15','2026-06-15',$4,1000,0,0,1000,180,1180,0,$5,$6) RETURNING id`,
      [F.tenantId, F.series['305'], F.customers.b2b1, F.periods2026[6]!, v, F.ownerId]);
    await asGuardWhatIf(F.tenantId, async (c) => {
      const refused: Array<[Parameters<typeof ins>[1], string]> = [
        ['supplier_allocation_number_full', '4111111111111111'],        // Visa 16
        ['supplier_allocation_number_full', '5555 5555 5555 4444'],     // Mastercard, spaced
        ['supplier_allocation_number_full', '3782-822463-10005'],       // Amex, hyphenated
        ['supplier_allocation_number_full', '6011000990139424'],        // Discover
        ['supplier_allocation_number_full', '4111.1111.1111.1111'],     // dotted: not a bare number -> full scan
        ['supplier_allocation_number_full', 'ref 4111111111111111'],    // text around a PAN -> full scan
        ['customs_declaration_no', '4222222222222'],                    // Visa 13: digits-only, fits the 9-14 customs format
        ['customs_declaration_no', '30569309025904'],                   // Diners 14: fits the customs format too
      ];
      for (const [col, v] of refused) {
        await c.query('SAVEPOINT p');
        await expectPgError(ins(c, col, v), { code: '23514', msg: new RegExp(`PCI_ZERO_PAN_VIOLATION: .*documents\\.${col}`) });
        await c.query('ROLLBACK TO SAVEPOINT p');
      }
      const passed: Array<[Parameters<typeof ins>[1], string]> = [
        ['supplier_allocation_number_full', '202606999888777666'],      // synthetic 18-digit allocation number
        ['supplier_allocation_number_full', '204111111111111111'],      // contains the Visa window 4111111111111111, is not itself a PAN
        ['supplier_allocation_number_full', '4111111111111112'],        // Visa-shaped, Luhn-invalid
        ['supplier_allocation_number_full', 'CONF-700-EXACT'],          // lettered, no PAN inside
        ['customs_declaration_no', '261234567'],                        // 9-digit customs number
        ['customs_declaration_no', '26123456789012'],                   // 14-digit customs number, not a card IIN
      ];
      for (const [col, v] of passed) {
        await c.query('SAVEPOINT p');
        expect((await ins(c, col, v)).rowCount).toBe(1);
        await c.query('ROLLBACK TO SAVEPOINT p');
      }
      // every other text column keeps the 0029 window scan (a PAN anywhere inside the text)
      await expectPgError(c.query(
        `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot,
           total_inc_vat_agorot, withholding_tax_agorot, notes, created_by)
         VALUES ($1,'305',$2,'DRAFT',$3,'2026-06-15','2026-06-15','2026-06-15',$4,1000,0,0,1000,180,1180,0,'ref 204111111111111111',$5)`,
        [F.tenantId, F.series['305'], F.customers.b2b1, F.periods2026[6]!, F.ownerId]), { code: '23514', msg: /PCI_ZERO_PAN_VIOLATION: .*documents\.notes/ });
    });
    // the exact matcher is not callable by application roles
    const c = new Client({ connectionString: adminDbUrl(DB) });
    await c.connect();
    try {
      expect((await c.query(`SELECT has_function_privilege('il_erp_tier3_post', 'ledger.is_card_pan_exact(text)', 'EXECUTE') AS v`)).rows[0].v).toBe(false);
      expect((await c.query(`SELECT has_function_privilege('public', 'ledger.is_card_pan_exact(text)', 'EXECUTE') AS v`)).rows[0].v).toBe(false);
    } finally {
      await c.end();
    }
  });

  // ==========================================================================
  it('#41 Masav debits (\'504\'): the TS byte-level file is fed only from read_masav_debit_file_input (tenant codes, server serial, approved snapshots, payer id); file validates; dispatched with its own hash; the bank return parsed from OUR bytes matches the item and posts', async () => {
    const acc5 = F.validAccounts12[5]!, acc6 = F.validAccounts12[6]!;
    const mandate = (c: Client, cust: string, ref: string, acc: string, holder: string | null) => c.query<{ id: string }>(
      `INSERT INTO ledger.customer_masav_mandates (tenant_id, customer_id, mandate_ref, bank_code, bank_branch, bank_account, account_holder_id,
         max_single_debit_agorot, valid_from, status)
       VALUES ($1,$2,$3,'12','600',$4,$5,500000,'2026-01-01','PENDING_BANK') RETURNING id`, [F.tenantId, cust, ref, acc, holder]);
    const [m1, m2] = await t3(F.keys.u1, async (c) => [
      (await mandate(c, F.customers.b2b1, 'D3-MND-1', acc5, null)).rows[0]!.id,
      (await mandate(c, F.customers.b2b2, 'D3-MND-2', acc6, '000000018')).rows[0]!.id]);  // a synthetic private payer id (valid check digit)
    await t3(F.keys.u3, async (c) => {
      for (const m of [m1, m2]) await c.query(`SELECT ledger.activate_masav_mandate($1,$2)`, [F.tenantId, m]);
    });
    const newRun = (items: Array<[string, string, string, number, string]>, inst = '23456781') => t3(F.keys.u1, async (c) => {
      const r = (await c.query<{ id: string }>(
        `INSERT INTO ledger.masav_debit_runs (tenant_id, run_no, bank_account_id, debit_value_date, masav_institution_code, masav_sender_code, masav_serial_no)
         VALUES ($1,1,$2,'2026-05-14',$3,'65432',1) RETURNING id`, [F.tenantId, F.bank.ils, inst])).rows[0]!.id;
      let seq = 0;
      for (const [cust, m, acc, amt, ref] of items) {
        await c.query(
          `INSERT INTO ledger.masav_debit_run_items (tenant_id, masav_debit_run_id, item_seq, customer_id, mandate_id, debit_agorot,
             snapshot_bank_code, snapshot_bank_branch, snapshot_bank_account, payee_reference_20) VALUES ($1,$2,$3,$4,$5,$6,'12','600',$7,$8)`,
          [F.tenantId, r, ++seq, cust, m, amt, acc, ref]);
      }
      await c.query(`SELECT ledger.submit_masav_debit_run($1,$2)`, [F.tenantId, r]);
      return r;
    });
    const approve = async (run: string) => t3(F.keys.u3, async (c) =>
      c.query(`SELECT ledger.approve_masav_debit_run($1,$2,$3)`, [F.tenantId, run, await mint('APPROVE_MASAV_DEBIT_RUN', run)]));
    const run = await newRun([[F.customers.b2b1, m1, acc5, 120_000, '70001'], [F.customers.b2b2, m2, acc6, 35_000, 'EE-D3X9']]);
    const build = (c: Client, r = run, creation = '2026-05-13') => c.query<{ j: DebitBuild }>(
      `SELECT ledger.read_masav_debit_file_input($1,$2,$3) j`, [F.tenantId, r, creation]);
    // not before approval
    await t3(F.keys.u1, (c) => expectPgError(build(c), { code: '55000', msg: /R3_DEBIT_RUN_NOT_APPROVED: debit run \d+ is SUBMITTED/ }));
    await approve(run);
    await t3(F.keys.u1, (c) => expectPgError(build(c), { code: '55000', msg: /R3_MASAV_TENANT_CODES_MISSING/ }));
    await admin((c) => c.query(`UPDATE ledger.tenants SET masav_institution_code='23456781', masav_sender_code='65432' WHERE id=$1`, [F.tenantId]));
    await t3(F.keys.u1, (c) => expectPgError(build(c, run, '2026-05-15'), { code: '22023', msg: /R3_MASAV_CREATION_AFTER_VALUE_DATE/ }));
    // a run carrying another institution's code is never turned into a file
    const foreign = await newRun([[F.customers.b2b1, m1, acc5, 1_000, '70009']], '87654321');
    await approve(foreign);
    await t3(F.keys.u1, (c) => expectPgError(build(c, foreign), { code: '23514', msg: /R3_MASAV_DEBIT_CODES_MISMATCH/ }));
    // a mandate revoked by the customer after approval -> no file
    await t3(F.keys.u1, async (c) => {
      await c.query('SAVEPOINT r');
      await c.query(`UPDATE ledger.customer_masav_mandates SET status='REVOKED' WHERE id=$1`, [m2]);
      await expectPgError(build(c), { code: '55000', msg: /R3_MANDATE_NOT_ACTIVE: item 2 mandate D3-MND-2 is REVOKED/ });
      await c.query('ROLLBACK TO SAVEPOINT r');
    });
    const built =await t3(F.keys.u1, async (c) => (await build(c)).rows[0]!.j);
    const [c1, c2] = (await admin((c) => c.query<{ vat_id: string; legal_name: string }>(
      `SELECT vat_id, legal_name FROM ledger.customers WHERE id = ANY($1::uuid[]) ORDER BY array_position($1::uuid[], id)`,
      [[F.customers.b2b1, F.customers.b2b2]]))).rows;
    const serial = (await admin((c) => c.query<{ s: number }>(`SELECT masav_serial_no s FROM ledger.masav_debit_runs WHERE id=$1`, [run]))).rows[0]!.s;
    expect(built.header).toEqual({ kind: 'DEBITS', institutionCode: '23456781', paymentDateYymmdd: '260514', serialNo: String(serial).padStart(3, '0'),
      creationDateYymmdd: '260513', senderCode: '65432', institutionNameHe: built.header.institutionNameHe });
    expect(built.txs.map((t) => [t.bankCode, t.branchNo, t.accountNo, t.payeeVatOrId, t.payeeNameHe, t.amountAgorot, t.reference20])).toEqual([
      [12, 600, acc5, c1!.vat_id, c1!.legal_name.slice(0, 16), '120000', '00000000000000070001'],
      [12, 600, acc6, '000000018', c2!.legal_name.slice(0, 16), '35000', 'EED3X9']]);
    expect([built.controlCount, built.controlSumAgorot]).toEqual([2, '155000']);
    // the TS byte-level generator, kind DEBITS ('504'), fed only from the builder
    const file = generateMasavFile(built.header, built.txs.map((t) => ({ bankCode: t.bankCode, branchNo: t.branchNo, accountNo: t.accountNo,
      payeeVatOrId: t.payeeVatOrId, payeeNameHe: t.payeeNameHe, amountAgorot: BigInt(t.amountAgorot), reference20: t.reference20 })));
    const v = validateMasavFile(file);
    expect([v.valid, v.kind, v.txCount, Number(v.totalAgorot)]).toEqual([true, 'DEBITS', 2, 155_000]);
    expect(file.subarray(130 + 105, 130 + 108).toString('ascii')).toBe('504');
    // dispatch with the hash of THIS file; the run then has no file to build again
    const sha = crypto.createHash('sha256').update(file).digest();
    await t3(F.keys.u1, (c) => c.query(`SELECT ledger.dispatch_masav_debit_run($1,$2,$3,'s3://worm/masav/d3-debit.dat')`, [F.tenantId, run, sha]));
    expect((await admin((c) => c.query<{ h: Buffer }>(`SELECT file_sha256 h FROM ledger.masav_debit_runs WHERE id=$1`, [run]))).rows[0]!.h.equals(sha)).toBe(true);
    await t3(F.keys.u1, (c) => expectPgError(build(c), { code: '55000', msg: /R3_DEBIT_RUN_NOT_APPROVED: debit run \d+ is DISPATCHED/ }));
    // settle, then the bank returns line 2 of OUR file with code 01: the return line is parsed from those bytes
    await t3(F.keys.u1, async (c) => c.query(`SELECT ledger.settle_masav_debit_run($1,$2,$3)`, [F.tenantId, run,
      await feedLine(DB, F, { bank: F.bank.ils, amount: 155_000, dir: 'INFLOW', date: '2026-05-14' })]));
    const retBytes = Buffer.from(file);
    retBytes.write('01', 2 * 130 + 108, 'ascii');
    const parsed = parseMasavReturnFile(retBytes).filter((p) => p.returnCode === '01');
    expect(parsed.map((p) => [p.reference20, Number(p.amountAgorot)])).toEqual([['EED3X9', 35_000]]);
    const outTx = await feedLine(DB, F, { bank: F.bank.ils, amount: 35_000, dir: 'OUTFLOW', date: '2026-05-18' });
    const line = { value_date: '2026-05-14', bank_code: parsed[0]!.bankCode, branch_no: parsed[0]!.branchNo, account_no_norm: parsed[0]!.accountNo,
      payee_reference_20: parsed[0]!.reference20, masav_seq: 2, amount_agorot: 35_000, return_code: '01', reason_he: 'אין כיסוי', bank_feed_tx_id: outTx };
    const retFile = await t3(F.keys.u1, async (c) => (await c.query<{ id: string }>(
      `SELECT ledger.ingest_masav_return_file($1,'DEBIT_RETURN',$2,'s3://worm/masav/d3-dret.dat','23456781','2026-05-18',1,35000,$3::jsonb) id`,
      [F.tenantId, crypto.createHash('sha256').update(retBytes).digest(), JSON.stringify([line])])).rows[0]!.id);
    const got = (await admin((c) => c.query<{ match_status: string; item_status: string; je: string | null }>(
      `SELECT ri.match_status, i.item_status, i.rejection_reversal_je_id je FROM ledger.masav_return_items ri
         JOIN ledger.masav_debit_run_items i ON i.id = ri.masav_debit_run_item_id WHERE ri.return_file_id = $1`, [retFile]))).rows;
    expect(got.map((g) => [g.match_status, g.item_status, g.je !== null])).toEqual([['MATCHED', 'BANK_REJECTED', true]]);
  });

  // ==========================================================================
  it('#14 reg. 6d: a foreign SaaS card line (needs_reg6d_self_invoice) blocks the VAT settlement of its period until a SELF_INVOICE entry with M + C facts of the same base and period is linked; wrong line / no M+C / wrong base / second link refused', async () => {
    const ac = F.accounts;
    // the card purchase: 182.50 NIS foreign SaaS, 0 input VAT on the card; a plain card fee next to it
    const saas = await feedLine(DB, F, { card: F.card1, amount: 18_250, dir: 'OUTFLOW', date: '2026-01-25', billingDate: '2026-02-10', reg6d: true });
    const fee = await feedLine(DB, F, { card: F.card1, amount: 1_990, dir: 'OUTFLOW', date: '2026-01-26', billingDate: '2026-02-10' });
    /** a Ring 1 entry with its VAT facts, posted through post_entry() by U1 (the self-invoice recipe) */
    const vatJE = (date: string, lines: Array<{ a: string; s: 'DEBIT' | 'CREDIT'; n: number }>,
      facts: Array<{ line: number; type: string; rule: string; base: number; vat: number; cat?: string; ref: string }>) => t3(F.keys.u1, async (c) => {
      const m = Number(date.slice(5, 7));
      const je = await createDraftJE(c, { tenantId: F.tenantId, fyId: F.fy2026Id, fpId: F.periods2026[m]!, postingDate: date, createdBy: F.ownerId,
        lines: lines.map((l) => ({ accountId: l.a, side: l.s, amount: BigInt(l.n) })) });
      for (const f of facts) {
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id, pcn874_tx_type,
             input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref, base_agorot, vat_total_agorot, vat_deductible_agorot,
             vat_non_deductible_agorot, rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot)
           VALUES ($1,$2,$3,$4,$5,$6,$7,'510000029',$8,$8,$9,$10,$11,$11,0,1800,1,1)`,
          [F.tenantId, je.jeId, je.lineIds[f.line], F.periods2026[m], f.rule, f.type, f.cat ?? null, date, f.ref, f.base, f.vat]);
      }
      await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [F.tenantId, je.jeId, F.ownerId]);
      return je.jeId;
    });
    const selfInv = (date: string, base: number, vat: number, ref: string) => vatJE(date,
      [{ a: ac.vatInputOther, s: 'DEBIT', n: vat }, { a: ac.vatOutput, s: 'CREDIT', n: vat }], [
        { line: 1, type: 'M', rule: F.vatRules.selfInvM, base, vat, ref },
        { line: 0, type: 'C', rule: F.vatRules.selfInvC, base, vat, cat: 'OTHER', ref }]);
    const good = await selfInv('2026-01-31', 18_250, 3_285, 'SYN-6D-1');      // 18% of 182.50 = 32.85
    const wrongBase = await selfInv('2026-01-31', 18_000, 3_240, 'SYN-6D-2');
    const febInv = await selfInv('2026-02-05', 18_250, 3_285, 'SYN-6D-3');   // right amount, wrong VAT period (unless Jan+Feb is one report)
    const saleOnly = await vatJE('2026-01-20', [{ a: ac.arCustomer, s: 'DEBIT', n: 11_800 }, { a: ac.revenue, s: 'CREDIT', n: 10_000 },
      { a: ac.vatOutput, s: 'CREDIT', n: 1_800 }], [{ line: 2, type: 'S', rule: F.vatRules.output18, base: 10_000, vat: 1_800, ref: 'SYN-6D-S' }]);
    const code = (await admin((c) => c.query<{ r: string }>(`SELECT vat_report_period r FROM ledger.fiscal_periods WHERE id=$1`, [F.periods2026[1]]))).rows[0]!.r;
    await t3(F.keys.u1, (c) => c.query(`SELECT ledger.lock_vat_period($1,$2,$3)`, [F.tenantId, code, F.ownerId]));
    const settle = () => t3(F.keys.u1, (c) => c.query<{ id: string }>(`SELECT ledger.close_vat_period_with_settlement($1,$2) id`, [F.tenantId, code]));
    await expectPgError(settle(), { code: '23514', msg: new RegExp(`R3_REG6D_SELF_INVOICE_MISSING: 1 card line\\(s\\) in report ${code}`) });
    const link = (tx: string, je: string) => t3(F.keys.u1, (c) => c.query<{ id: string }>(`SELECT ledger.link_card_reg6d_self_invoice($1,$2,$3) id`, [F.tenantId, tx, je]));
    await expectPgError(link(fee, good), { code: '22023', msg: /R3_REG6D_NOT_APPLICABLE/ });
    await expectPgError(link(saas, saleOnly), { code: '23514', msg: /R3_REG6D_SELF_INVOICE_MISMATCH: the entry carries 0 M and 0 C/ });
    await expectPgError(link(saas, wrongBase), { code: '23514', msg: /R3_REG6D_SELF_INVOICE_MISMATCH: card line base 18250, M base 18000/ });
    await expectPgError(link(saas, febInv), { code: '23514', msg: /R3_REG6D_PERIOD_MISMATCH/ });
    // tier 3 cannot write the link table directly
    await expectPgError(t3(F.keys.u1, (c) => c.query(
      `INSERT INTO ledger.card_reg6d_self_invoices (tenant_id, bank_feed_tx_id, journal_entry_id, linked_by) VALUES ($1,$2,$3,$4)`,
      [F.tenantId, saas, good, F.ownerId])), { code: '42501' });
    await link(saas, good);
    await expectPgError(link(saas, good), { code: '23505' });
    const sp = (await settle()).rows[0]!.id;
    const row = (await admin((c) => c.query<{ status: string; facts: number }>(
      `SELECT status, vat_fact_count facts FROM ledger.statutory_tax_payments WHERE id=$1`, [sp]))).rows[0]!;
    expect(row.status).toBe('ACCRUED');
    expect((await admin((c) => c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.card_reg6d_self_invoices WHERE bank_feed_tx_id=$1 AND journal_entry_id=$2 AND linked_by=$3`, [saas, good, F.ownerId]))).rows[0]!.n).toBe('1');
  });

  // ==========================================================================
  it('#30 FX revaluation of customer AR and supplier credit notes: EUR 305 less EUR 330 on the customer account and an EUR 710 on the supplier account are revalued at the period-end rate and reversed on day 1; the NIS invoice of the same customer is untouched; second run refused', async () => {
    let seq = 0;
    const fxDoc = (type: '305' | '330' | '710', o: { party: string; net: number; fx: number; date: string; ccy?: string; orig?: string }) =>
      t3(F.keys.u1, async (c) => {
        const isSup = type === '710';
        const ils = o.ccy === 'ILS';
        const d = (await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, supplier_id, supplier_doc_no, doc_date, posting_date,
             value_date, vat_period_id, currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
             vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
           VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$7,$7,$8,$9,$10,1,$11,$12,0,0,$12,0,$12,0,$13) RETURNING id`,
          [F.tenantId, type, F.series[type], isSup ? null : o.party, isSup ? o.party : null, isSup ? `SYN-D3-CR-${++seq}` : null,
           o.date, F.periods2026[Number(o.date.slice(5, 7))], o.ccy ?? 'EUR', ils ? null : 3_900_000, ils ? null : o.fx, o.net, F.ownerId])).rows[0]!.id;
        await c.query(
          `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot, line_total_fx_minor)
           VALUES ($1,$2,1,'2','שירות סינתטי',10000,$3,0,$4,$5,0,0,$6)`,
          [F.tenantId, d, o.net * 10_000, o.net, isSup ? BIZ.vatInput0 : F.vatRules.outputExportY, ils ? null : o.fx]);
        if (o.orig) {
          await c.query(`UPDATE ledger.documents SET credit_reason = 'החזרת שירות סינתטית', original_document_id = $2 WHERE id = $1`, [d, o.orig]);
        }
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [F.tenantId, d, F.ownerId]);
        return d;
      });
    const cust = F.customers.tourist, sup = F.suppliers.foreign1;
    const arAcc = (await admin((c) => c.query<{ g: string }>(`SELECT gl_account_id g FROM ledger.customers WHERE id=$1`, [cust]))).rows[0]!.g;
    const apAcc = (await admin((c) => c.query<{ g: string }>(`SELECT gl_account_id g FROM ledger.suppliers WHERE id=$1`, [sup]))).rows[0]!.g;
    // EUR 1,000.00 sale at 3.90, EUR 200.00 credit note at 3.90, EUR 100.00 supplier credit at 3.90, NIS 5,000 sale
    const inv = await fxDoc('305', { party: cust, net: 390_000, fx: 100_000, date: '2026-02-03' });
    await fxDoc('330', { party: cust, net: 78_000, fx: 20_000, date: '2026-02-05', orig: inv });
    await fxDoc('710', { party: sup, net: 39_000, fx: 10_000, date: '2026-02-06' });
    await fxDoc('305', { party: cust, net: 500_000, fx: 0, date: '2026-02-07', ccy: 'ILS' });
    await admin((c) => c.query(
      `INSERT INTO ledger.fx_rates (tenant_id, from_currency, to_currency, rate_date, rate_micros, source) VALUES ($1,'EUR','ILS','2026-02-27',4000000,'BOI_OFFICIAL')`,
      [F.tenantId]));
    const run = (await t3(F.keys.u1, (c) => c.query<{ id: string }>(`SELECT ledger.post_fx_revaluation($1,$2) id`, [F.tenantId, F.periods2026[2]]))).rows[0]!.id;
    const r = (await admin((c) => c.query<{ total: string; br: Array<Record<string, unknown>>; je: string; rje: string }>(
      `SELECT total_unrealized_gain_loss_agorot total, account_breakdown br, reval_je_id je, auto_reverse_je_id rje FROM ledger.fx_revaluation_runs WHERE id=$1`, [run]))).rows[0]!;
    const byAcc = Object.fromEntries(r.br.map((b) => [b.account_id as string, b]));
    // customer: EUR 800.00 open, booked 312,000, worth 320,000 at 4.00 -> +8,000; supplier credit: EUR 100.00, 39,000 -> 40,000 -> +1,000
    expect(byAcc[arAcc]).toMatchObject({ fx_currency_code: 'EUR', fx_balance_minor: 80_000, base_before_agorot: 312_000, base_after_agorot: 320_000, diff_agorot: 8_000 });
    expect(byAcc[apAcc]).toMatchObject({ fx_currency_code: 'EUR', fx_balance_minor: 10_000, base_before_agorot: 39_000, base_after_agorot: 40_000, diff_agorot: 1_000 });
    expect(r.br).toHaveLength(2);
    expect(r.total).toBe('9000');
    const lines = async (je: string) => (await admin((c) => c.query<{ a: string; side: string; amt: string }>(
      `SELECT account_id a, side, base_amount_agorot amt FROM ledger.journal_lines WHERE journal_entry_id=$1 ORDER BY side, account_id`, [je]))).rows;
    const fxd = (await admin((c) => c.query<{ id: string }>(`SELECT id FROM ledger.gl_accounts WHERE system_role='FX_DIFF'`))).rows[0]!.id;
    expect(await lines(r.je)).toEqual(expect.arrayContaining([{ a: fxd, side: 'CREDIT', amt: '9000' }, { a: arAcc, side: 'DEBIT', amt: '8000' }, { a: apAcc, side: 'DEBIT', amt: '1000' }]));
    expect(await lines(r.rje)).toEqual(expect.arrayContaining([{ a: fxd, side: 'DEBIT', amt: '9000' }, { a: arAcc, side: 'CREDIT', amt: '8000' }, { a: apAcc, side: 'CREDIT', amt: '1000' }]));
    // a second run for February is refused (unchanged 0023 rule)
    await expectPgError(t3(F.keys.u1, (c) => c.query(`SELECT ledger.post_fx_revaluation($1,$2)`, [F.tenantId, F.periods2026[2]])), { code: '23505', msg: /R3_FX_REVAL_EXISTS/ });
  });
});
