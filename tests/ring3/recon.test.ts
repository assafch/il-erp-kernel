// Ring 3 Gate A3 — external reconciliation, claims and shut doors
// (#7 #8 #9 #10 #11 #12 full; #14 #18 #19 #26–#32 #36 door-shut) on real PostgreSQL 16. 100% synthetic data.
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { createDraftJE } from '../ring1/db-harness.js';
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

const TEST_DB = 'il_erp_ring3_recon_test';
let A: Ring3TenantFixture;
const sha = (s: string) => crypto.createHash('sha256').update(s).digest();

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
const asGuard = <T>(fn: (c: Client) => Promise<T>) => admin(async (c) => { await c.query('SET LOCAL ROLE il_erp_guard'); return fn(c); }, A.tenantId);
const t3 = <T>(key: string, fn: (c: Client) => Promise<T>) => withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, key, fn);
const worker = <T>(fn: (c: Client) => Promise<T>) => withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, fn);
const mint = (key: string, action: string, approverId: string, target: string) =>
  t3(key, (c) => issueApprovalToken(c, A.tenantId, action, approverId, target));

let batchSeq = 0;
/** one feed line in its own batch; the batch period is the line's own date (weakness g) */
async function feed(o: { bank?: string; card?: string; amount: number; dir: 'INFLOW' | 'OUTFLOW'; date: string;
  ccy?: string; ref?: string | null; status?: 'BOOKED' | 'PENDING' }): Promise<string> {
  const ccy = o.ccy ?? 'ILS';
  const status = o.status ?? 'BOOKED';
  const day = String(++batchSeq).padStart(3, '0');
  return worker(async (c) => {
    const b = (await c.query<{ id: string }>(
      `INSERT INTO ledger.bank_feed_batches (tenant_id, source_kind, bank_account_id, corporate_card_id, period_from, period_to)
       VALUES ($1,$2,$3,$4,$5::date,$5::date) RETURNING id`,
      [A.tenantId, o.card ? 'CARD_CSV' : 'BANK_CSV', o.bank ?? null, o.card ?? null, o.date])).rows[0]!.id;
    void day;
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.bank_feed_transactions (tenant_id, feed_scope, bank_account_id, corporate_card_id, batch_id, dedup_fingerprint,
         tx_status, tx_date, booking_date, value_date, direction, currency_code, amount_minor, base_agorot, entry_reference,
         description_raw, description_norm, billing_cycle_date)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$10,$11,$12,$13,$14,'תנועה סינתטית','תנועה סינתטית',
               CASE WHEN $2 = 'CORPORATE_CARD' THEN $8::date END) RETURNING id`,
      [A.tenantId, o.card ? 'CORPORATE_CARD' : 'BANK_CHECKING', o.bank ?? null, o.card ?? null, b, sha(`${batchSeq}|${o.date}|${o.amount}`),
       status, o.date, status === 'BOOKED' ? o.date : null, o.dir, ccy, o.amount, ccy === 'ILS' ? o.amount : null, o.ref ?? null])).rows[0]!.id;
  });
}

/** posted JE (tier-3 path); returns line ids in the order given */
async function postedJE(month: number, date: string, lines: Parameters<typeof createDraftJE>[1]['lines']): Promise<string[]> {
  return t3(A.keys.u1, async (c) => {
    const je = await createDraftJE(c, { tenantId: A.tenantId, fyId: A.fy2026Id, fpId: A.periods2026[month]!, postingDate: date, createdBy: A.ownerId, lines });
    await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [A.tenantId, je.jeId, A.ownerId]);
    return je.lineIds;
  });
}

const ext = (c: Client, scope: string, gl: string, gls: object[], banks: object[], token: string | null = null) =>
  c.query<{ reconciliation_id: string; recon_no: string }>(
    `SELECT * FROM ledger.create_external_reconciliation($1,$2,$3,'2026-06-30',$4::jsonb,$5::jsonb,$6)`,
    [A.tenantId, scope, gl, JSON.stringify(gls), JSON.stringify(banks), token]);

describe('Ring 3 Gate A3 — external reconciliation, claims, shut doors (PostgreSQL 16)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    A = await seedRing3Tenant(TEST_DB, {
      environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברת התאמות סינתטית בע"מ',
    });
  }, 120_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('#7 one card line: EXTERNAL_CARD against the card feed AND INTERNAL against the settlement both succeed; open items 0; B100 1371 = internal, 1372 = external', async () => {
    // card purchase 1,000 ₪: DR expense / CR card liability; settlement: DR card liability / CR bank
    const [, crCard] = await postedJE(6, '2026-06-03', [
      { accountId: A.accounts.expense, side: 'DEBIT', amount: 100_000n }, { accountId: A.r3Accounts.card1Liab, side: 'CREDIT', amount: 100_000n }]);
    const [drCard] = await postedJE(6, '2026-06-10', [
      { accountId: A.r3Accounts.card1Liab, side: 'DEBIT', amount: 100_000n }, { accountId: A.r3Accounts.bankIls, side: 'CREDIT', amount: 100_000n }]);
    const cardLine = await feed({ card: A.card1, amount: 100_000, dir: 'OUTFLOW', date: '2026-06-03' });
    const extR = await t3(A.keys.u1, (c) => ext(c, 'EXTERNAL_CARD', A.r3Accounts.card1Liab,
      [{ journal_line_id: crCard, allocated_signed_agorot: -100_000 }], [{ bank_feed_tx_id: cardLine, allocated_signed_agorot: -100_000 }]));
    const intR = await t3(A.keys.u1, (c) => c.query<{ reconciliation_id: string; recon_no: string }>(
      `SELECT * FROM ledger.create_reconciliation($1,$2,'2026-06-30',$3::jsonb,$4)`,
      [A.tenantId, A.r3Accounts.card1Liab, JSON.stringify([
        { journal_line_id: crCard, allocated_signed_agorot: -100_000 }, { journal_line_id: drCard, allocated_signed_agorot: 100_000 }]), A.ownerId]));
    const open = await t3(A.keys.u1, (c) => c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.v_open_items WHERE journal_line_id = ANY($1::uuid[])`, [[crCard, drCard]]));
    expect(Number(open.rows[0]!.n)).toBe(0);
    const b100 = await t3(A.keys.u1, (c) => c.query<{ reconciliation_1: string; reconciliation_2: string }>(
      `SELECT reconciliation_1, reconciliation_2 FROM ledger.v_gl_export_b100('2026-01-01','2026-12-31') b
        JOIN ledger.journal_lines jl ON jl.tenant_id = b.tenant_id AND jl.journal_entry_id IN (SELECT journal_entry_id FROM ledger.journal_lines WHERE id=$1)
       WHERE jl.id = $1 AND b.line_no = jl.line_no AND b.account_no = (SELECT account_no FROM ledger.gl_accounts WHERE id=$2)`,
      [crCard, A.r3Accounts.card1Liab]));
    expect(b100.rows[0]).toEqual({ reconciliation_1: String(intR.rows[0]!.recon_no), reconciliation_2: String(extR.rows[0]!.recon_no) });
    const tri = await admin((c) => c.query<{ triage_status: string }>(`SELECT triage_status FROM ledger.bank_feed_transactions WHERE id=$1`, [cardLine]));
    expect(tri.rows[0]!.triage_status).toBe('RECONCILED');
  });

  it('#8 EXTERNAL_BANK refuses: bank B line on bank A, a one-agora gap, PENDING, SUSPECTED_OVERLAP, quarantined; direct writes refused', async () => {
    const [drA] = await postedJE(6, '2026-06-04', [
      { accountId: A.r3Accounts.bankIls, side: 'DEBIT', amount: 50_000n }, { accountId: A.accounts.revenue, side: 'CREDIT', amount: 50_000n }]);
    const lineB = await feed({ bank: A.bank.b, amount: 50_000, dir: 'INFLOW', date: '2026-06-04' });
    const pending = await feed({ bank: A.bank.ils, amount: 50_000, dir: 'INFLOW', date: '2026-06-04', status: 'PENDING' });
    const lineA = await feed({ bank: A.bank.ils, amount: 50_000, dir: 'INFLOW', date: '2026-06-04' });
    const suspect = await feed({ bank: A.bank.ils, amount: 50_000, dir: 'INFLOW', date: '2026-06-05' });
    const quar = await feed({ bank: A.bank.ils, amount: 50_000, dir: 'INFLOW', date: '2026-06-06' });
    await asGuard(async (c) => {
      await c.query(`UPDATE ledger.bank_feed_transactions SET overlap_status='SUSPECTED_OVERLAP' WHERE id=$1`, [suspect]);
      await c.query(`UPDATE ledger.bank_feed_transactions SET quarantined=true WHERE id=$1`, [quar]);
    });
    const gl = [{ journal_line_id: drA, allocated_signed_agorot: 50_000 }];
    await t3(A.keys.u1, async (c) => {
      for (const [tx, re] of [[lineB, /R3_EXT_RECON_WRONG_ACCOUNT/], [pending, /R3_EXT_RECON_LINE_NOT_CLEAN/],
                              [suspect, /R3_EXT_RECON_LINE_NOT_CLEAN/], [quar, /R3_EXT_RECON_LINE_NOT_CLEAN/]] as const) {
        await c.query('SAVEPOINT s');
        await expectPgError(ext(c, 'EXTERNAL_BANK', A.r3Accounts.bankIls, gl, [{ bank_feed_tx_id: tx, allocated_signed_agorot: 50_000 }]), { code: '23514', msg: re });
        await c.query('ROLLBACK TO SAVEPOINT s');
      }
      // direct writes: no tier role may touch the external layer
      await expectPgError(c.query(`INSERT INTO ledger.external_recon_bank_lines (tenant_id, reconciliation_id, bank_feed_tx_id, allocated_signed_agorot)
        VALUES ($1, gen_random_uuid(), $2, 50000)`, [A.tenantId, lineA]), { code: '42501' });
    });
    // one agora short on the bank side: refused AT THE CALL (weakness c), not only when the transaction commits
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(ext(c, 'EXTERNAL_BANK', A.r3Accounts.bankIls, gl, [{ bank_feed_tx_id: lineA, allocated_signed_agorot: 49_999 }]),
        { code: '23514', msg: /R3_EXT_RECON_UNBALANCED/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
    });
    await t3(A.keys.u1, (c) => ext(c, 'EXTERNAL_BANK', A.r3Accounts.bankIls, gl, [{ bank_feed_tx_id: lineA, allocated_signed_agorot: 50_000 }]));
  });

  it('#9 two READ COMMITTED sessions each match 600 of one 1,000 bank line: the second blocks on the line and is refused', async () => {
    const [g1] = await postedJE(6, '2026-06-08', [
      { accountId: A.r3Accounts.bankIls, side: 'DEBIT', amount: 60_000n }, { accountId: A.accounts.revenue, side: 'CREDIT', amount: 60_000n }]);
    const [g2] = await postedJE(6, '2026-06-08', [
      { accountId: A.r3Accounts.bankIls, side: 'DEBIT', amount: 60_000n }, { accountId: A.accounts.revenue, side: 'CREDIT', amount: 60_000n }]);
    const line = await feed({ bank: A.bank.ils, amount: 100_000, dir: 'INFLOW', date: '2026-06-08' });
    const s1 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    const s2 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    try {
      await ext(s1.client, 'EXTERNAL_BANK', A.r3Accounts.bankIls, [{ journal_line_id: g1, allocated_signed_agorot: 60_000 }], [{ bank_feed_tx_id: line, allocated_signed_agorot: 60_000 }]);
      const p2 = ext(s2.client, 'EXTERNAL_BANK', A.r3Accounts.bankIls, [{ journal_line_id: g2, allocated_signed_agorot: 60_000 }], [{ bank_feed_tx_id: line, allocated_signed_agorot: 60_000 }]);
      await waitUntilBlocked(TEST_DB, s2.pid);
      await s1.client.query('COMMIT');
      await expectPgError(p2, { code: '23514', msg: /R3_EXT_RECON_OVER_ALLOCATION/ });
    } finally {
      for (const s of [s1, s2]) { await s.client.query('ROLLBACK').catch(() => {}); await s.client.end(); }
    }
    const tri = await admin((c) => c.query<{ triage_status: string }>(`SELECT triage_status FROM ledger.bank_feed_transactions WHERE id=$1`, [line]));
    expect(tri.rows[0]!.triage_status).toBe('PARTIALLY_RECONCILED');
  });

  it('#10 EUR bank account balances on EUR only (feed at 4.02, GL at 4.00); 1,200 EUR on a 1,000 EUR line is refused', async () => {
    const [eurGl] = await postedJE(6, '2026-06-11', [
      { accountId: A.r3Accounts.bankEur, side: 'DEBIT', amount: 400_000n, fxCurrency: 'EUR', fxAmount: 100_000n, fxRateMicros: 4_000_000n },
      { accountId: A.accounts.revenue, side: 'CREDIT', amount: 400_000n }]);
    const [eurGl2] = await postedJE(6, '2026-06-12', [
      { accountId: A.r3Accounts.bankEur, side: 'DEBIT', amount: 480_000n, fxCurrency: 'EUR', fxAmount: 120_000n, fxRateMicros: 4_000_000n },
      { accountId: A.accounts.revenue, side: 'CREDIT', amount: 480_000n }]);
    const eurLine = await feed({ bank: A.bank.eur, amount: 100_000, dir: 'INFLOW', date: '2026-06-11', ccy: 'EUR' });
    const eurLine2 = await feed({ bank: A.bank.eur, amount: 100_000, dir: 'INFLOW', date: '2026-06-12', ccy: 'EUR' });
    await t3(A.keys.u1, (c) => ext(c, 'EXTERNAL_BANK', A.r3Accounts.bankEur,
      [{ journal_line_id: eurGl, allocated_fx_signed_minor: 100_000 }], [{ bank_feed_tx_id: eurLine, allocated_fx_signed_minor: 100_000 }]));
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(ext(c, 'EXTERNAL_BANK', A.r3Accounts.bankEur,
        [{ journal_line_id: eurGl2, allocated_fx_signed_minor: 120_000 }], [{ bank_feed_tx_id: eurLine2, allocated_fx_signed_minor: 120_000 }]),
        { code: '23514', msg: /R3_EXT_RECON_OVER_ALLOCATION/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      // an ILS-shaped allocation on the EUR account is refused too (no artificial ILS equality)
      await expectPgError(ext(c, 'EXTERNAL_BANK', A.r3Accounts.bankEur,
        [{ journal_line_id: eurGl2, allocated_fx_signed_minor: 100_000 }], [{ bank_feed_tx_id: eurLine2, allocated_signed_agorot: 402_000 }]),
        { code: '23514', msg: /R3_EXT_RECON_FX_SHAPE/ });
    });
  });

  it('#11 one-sided match: +500/-500 two days apart with one reference passes; 23,400 eighteen days apart is refused; different references need a foreign override token', async () => {
    const p = await feed({ bank: A.bank.b, amount: 50_000, dir: 'INFLOW', date: '2026-06-15', ref: 'SYN-REF-77' });
    const m = await feed({ bank: A.bank.b, amount: 50_000, dir: 'OUTFLOW', date: '2026-06-17', ref: 'SYN-REF-77' });
    await t3(A.keys.u1, (c) => ext(c, 'EXTERNAL_BANK_ONESIDED', A.r3Accounts.bankB, [],
      [{ bank_feed_tx_id: p, allocated_signed_agorot: 50_000 }, { bank_feed_tx_id: m, allocated_signed_agorot: -50_000 }]));
    // a slice of each line is not a one-sided match: refused at the call (weakness c)
    const sp = await feed({ bank: A.bank.b, amount: 80_000, dir: 'INFLOW', date: '2026-06-15', ref: 'SYN-REF-79' });
    const sm = await feed({ bank: A.bank.b, amount: 80_000, dir: 'OUTFLOW', date: '2026-06-16', ref: 'SYN-REF-79' });
    await t3(A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(ext(c, 'EXTERNAL_BANK_ONESIDED', A.r3Accounts.bankB, [],
        [{ bank_feed_tx_id: sp, allocated_signed_agorot: 30_000 }, { bank_feed_tx_id: sm, allocated_signed_agorot: -30_000 }]),
        { code: '23514', msg: /R3_EXT_ONESIDED_PARTIAL/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
    });
    const bigP = await feed({ bank: A.bank.b, amount: 2_340_000, dir: 'INFLOW', date: '2026-06-01', ref: 'SYN-REF-88' });
    const bigM = await feed({ bank: A.bank.b, amount: 2_340_000, dir: 'OUTFLOW', date: '2026-06-19', ref: 'SYN-REF-88' });
    const big = [{ bank_feed_tx_id: bigP, allocated_signed_agorot: 2_340_000 }, { bank_feed_tx_id: bigM, allocated_signed_agorot: -2_340_000 }];
    await expectPgError(t3(A.keys.u1, (c) => ext(c, 'EXTERNAL_BANK_ONESIDED', A.r3Accounts.bankB, [], big)), { code: '23514', msg: /R3_EXT_ONESIDED_WINDOW/ });
    // close in time, different references
    const x = await feed({ bank: A.bank.b, amount: 70_000, dir: 'INFLOW', date: '2026-06-20', ref: 'SYN-A' });
    const y = await feed({ bank: A.bank.b, amount: 70_000, dir: 'OUTFLOW', date: '2026-06-21', ref: 'SYN-B' });
    const pair = [{ bank_feed_tx_id: x, allocated_signed_agorot: 70_000 }, { bank_feed_tx_id: y, allocated_signed_agorot: -70_000 }];
    await expectPgError(t3(A.keys.u1, (c) => ext(c, 'EXTERNAL_BANK_ONESIDED', A.r3Accounts.bankB, [], pair)), { code: '42501', msg: /R3_EXT_ONESIDED_NEEDS_OVERRIDE/ });
    const target = [x, y].sort()[0]!;
    const own = await mint(A.keys.u1, 'MANUAL_BANK_MATCH_OVERRIDE', A.ownerId, target);
    await expectPgError(t3(A.keys.u1, (c) => ext(c, 'EXTERNAL_BANK_ONESIDED', A.r3Accounts.bankB, [], pair, own)), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    const foreign = await mint(A.keys.u3, 'MANUAL_BANK_MATCH_OVERRIDE', A.u3Id, target);
    await t3(A.keys.u1, (c) => ext(c, 'EXTERNAL_BANK_ONESIDED', A.r3Accounts.bankB, [], pair, foreign));
    // even with a token, the 5-day window stays (R3-ADJ-19)
    const tok2 = await mint(A.keys.u3, 'MANUAL_BANK_MATCH_OVERRIDE', A.u3Id, [bigP, bigM].sort()[0]!);
    await expectPgError(t3(A.keys.u1, (c) => ext(c, 'EXTERNAL_BANK_ONESIDED', A.r3Accounts.bankB, [], big, tok2)), { code: '23514', msg: /R3_EXT_ONESIDED_WINDOW/ });
  });

  it('#12 a bank line has one business owner: two runs, run + bank fee, over-claim refused; clients cannot claim; a CHECK_MATURITY reconciliation cannot be cancelled directly', async () => {
    const line = await feed({ bank: A.bank.ils, amount: 100_000, dir: 'OUTFLOW', date: '2026-06-22' });
    const [r1, r2, cy1, cy2] = await t3(A.keys.u1, async (c) => {
      const run = async () => (await c.query<{ id: string }>(
        `INSERT INTO ledger.payment_runs (tenant_id, rail, source_bank_account_id, payment_date, currency_code) VALUES ($1,'MASAV_IL',$2,'2026-06-22','ILS') RETURNING id`,
        [A.tenantId, A.bank.ils])).rows[0]!.id;
      const cyc = async (m: number) => (await c.query<{ id: string }>(
        `INSERT INTO ledger.card_billing_cycles (tenant_id, corporate_card_id, cycle_year, cycle_month, billing_date, statement_total_agorot)
         VALUES ($1,$2,2026,$3,'2026-06-22',60000) RETURNING id`, [A.tenantId, A.card1, m])).rows[0]!.id;
      return [await run(), await run(), await cyc(7), await cyc(8)];
    });
    const claim = (c: Client, col: string, kind: string, id: string, amt = -100_000) => c.query(
      `INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, ${col}, claimed_signed_minor, claimed_signed_base_agorot)
       VALUES ($1,$2,$3,$4,$5,$5)`, [A.tenantId, line, kind, id, amt]);
    await t3(A.keys.u1, async (c) => {
      await expectPgError(claim(c, 'payment_run_id', 'PAYMENT_RUN_SETTLEMENT', r1), { code: '42501', msg: /R3_CLAIM_SERVER_SIDE/ });
    });
    await asGuard((c) => claim(c, 'payment_run_id', 'PAYMENT_RUN_SETTLEMENT', r1));
    await asGuard(async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(claim(c, 'payment_run_id', 'PAYMENT_RUN_SETTLEMENT', r2), { code: '23505', msg: /R3_CLAIM_OWNER_CONFLICT/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const fee = (await c.query<{ id: string }>(`SELECT id FROM ledger.journal_entries WHERE tenant_id=$1 LIMIT 1`, [A.tenantId])).rows[0]!.id;
      await expectPgError(claim(c, 'journal_entry_id', 'BANK_FEE', fee), { code: '23505', msg: /R3_CLAIM_OWNER_CONFLICT/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(`DELETE FROM ledger.bank_feed_tx_claims WHERE bank_feed_tx_id=$1`, [line]), { code: '42501', msg: /R3_CLAIM_APPEND_ONLY/ });
    });
    // one bank charge for two cards: two CARD_CYCLE owners share a line up to its amount
    const line2 = await feed({ bank: A.bank.ils, amount: 100_000, dir: 'OUTFLOW', date: '2026-06-23' });
    await asGuard(async (c) => {
      const cc = (id: string, amt: number) => c.query(
        `INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, card_billing_cycle_id, claimed_signed_minor, claimed_signed_base_agorot)
         VALUES ($1,$2,'CARD_CYCLE',$3,$4,$4)`, [A.tenantId, line2, id, amt]);
      await cc(cy1, -60_000);
      await c.query('SAVEPOINT s');
      await expectPgError(cc(cy2, -60_000), { code: '23514', msg: /R3_CLAIM_OVER_ALLOCATION/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(cc(cy2, 40_000), { code: '23514', msg: /R3_CLAIM_SIGN/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await cc(cy2, -40_000);
    });
    // a system-origin reconciliation is not cancellable through the generic Ring 1 function
    const recon = await asGuard(async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.reconciliations (tenant_id, recon_scope, recon_no, account_id, recon_date, created_by, origin_kind, origin_id)
       VALUES ($1,'INTERNAL',999001,$2,'2026-06-30',$3,'CHECK_MATURITY',gen_random_uuid()) RETURNING id`,
      [A.tenantId, A.r3Accounts.bankIls, A.ownerId])).rows[0]!.id);
    await t3(A.keys.u1, async (c) => {
      await expectPgError(c.query(`SELECT ledger.cancel_reconciliation($1,$2,$3)`, [A.tenantId, recon, A.ownerId]), { code: '42501', msg: /R3_RECON_SYSTEM_ORIGIN/ });
    });
    await asGuard(async (c) => {
      await expectPgError(c.query(`UPDATE ledger.reconciliations SET status='CANCELLED', cancelled_by=$2, cancelled_at=now() WHERE id=$1`, [recon, A.ownerId]),
        { code: '42501', msg: /R3_RECON_SYSTEM_ORIGIN/ });
    });
  });

  it('#7b cancelling a MANUAL external match re-opens its feed line', async () => {
    const [g] = await postedJE(6, '2026-06-24', [
      { accountId: A.r3Accounts.bankIls, side: 'DEBIT', amount: 30_000n }, { accountId: A.accounts.revenue, side: 'CREDIT', amount: 30_000n }]);
    const line = await feed({ bank: A.bank.ils, amount: 30_000, dir: 'INFLOW', date: '2026-06-24' });
    const r = await t3(A.keys.u1, (c) => ext(c, 'EXTERNAL_BANK', A.r3Accounts.bankIls,
      [{ journal_line_id: g, allocated_signed_agorot: 30_000 }], [{ bank_feed_tx_id: line, allocated_signed_agorot: 30_000 }]));
    await t3(A.keys.u1, (c) => c.query(`SELECT ledger.cancel_reconciliation($1,$2,$3)`, [A.tenantId, r.rows[0]!.reconciliation_id, A.ownerId]));
    const tri = await admin((c) => c.query<{ triage_status: string }>(`SELECT triage_status FROM ledger.bank_feed_transactions WHERE id=$1`, [line]));
    expect(tri.rows[0]!.triage_status).toBe('OPEN');
  });

  it('#40 (reduced) external match + internal match + cancel on the same journal entries, 12 concurrent rounds: no 40P01', async () => {
    let deadlocks = 0;
    const failures: string[] = [];
    for (let i = 0; i < 12; i++) {
      const day = `2026-07-${String(i + 1).padStart(2, '0')}`;
      const [g] = await postedJE(7, day, [
        { accountId: A.r3Accounts.bankIls, side: 'DEBIT', amount: 10_000n }, { accountId: A.accounts.revenue, side: 'CREDIT', amount: 10_000n }]);
      const [, cr] = await postedJE(7, day, [
        { accountId: A.accounts.revenue, side: 'DEBIT', amount: 10_000n }, { accountId: A.r3Accounts.bankIls, side: 'CREDIT', amount: 10_000n }]);
      const line = await feed({ bank: A.bank.ils, amount: 10_000, dir: 'INFLOW', date: day });
      const prev = await t3(A.keys.u1, (c) => c.query<{ reconciliation_id: string }>(
        `SELECT * FROM ledger.create_reconciliation($1,$2,$3,$4::jsonb,$5)`, [A.tenantId, A.r3Accounts.bankIls, day,
          JSON.stringify([{ journal_line_id: g, allocated_signed_agorot: 5_000 }, { journal_line_id: cr, allocated_signed_agorot: -5_000 }]), A.ownerId]));
      const jobs: Array<(c: Client) => Promise<unknown>> = [
        (c) => ext(c, 'EXTERNAL_BANK', A.r3Accounts.bankIls, [{ journal_line_id: g, allocated_signed_agorot: 10_000 }], [{ bank_feed_tx_id: line, allocated_signed_agorot: 10_000 }]),
        (c) => c.query(`SELECT * FROM ledger.create_reconciliation($1,$2,$3,$4::jsonb,$5)`, [A.tenantId, A.r3Accounts.bankIls, day,
          JSON.stringify([{ journal_line_id: cr, allocated_signed_agorot: -5_000 }, { journal_line_id: g, allocated_signed_agorot: 5_000 }]), A.ownerId]),
        (c) => c.query(`SELECT ledger.cancel_reconciliation($1,$2,$3)`, [A.tenantId, prev.rows[0]!.reconciliation_id, A.ownerId]),
      ];
      const sessions = await Promise.all(jobs.map(() => openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1)));
      const res = await Promise.allSettled(sessions.map(async (s, k) => { await jobs[k]!(s.client); await s.client.query('COMMIT'); }));
      for (const s of sessions) { await s.client.query('ROLLBACK').catch(() => {}); await s.client.end(); }
      for (const r of res) {
        if (r.status === 'rejected') {
          const e = r.reason as { code?: string; message?: string };
          if (e.code === '40P01') deadlocks++; else failures.push(`${e.code}: ${e.message}`);
        }
      }
    }
    expect(deadlocks).toBe(0);
    expect(failures).toEqual([]);
  }, 120_000);

  it('doors shut (#14 #18 #19 #26–#32 #36): kernel-only treasury tables refuse every tier role; card cycles and debit runs cannot be settled from the client', async () => {
    await t3(A.keys.u1, async (c) => {
      for (const tbl of ['check_maturity_postings', 'fx_revaluation_runs', 'statutory_tax_payments', 'vat_filings', 'withholding_tax_ledger']) {
        await c.query('SAVEPOINT s');
        await expectPgError(c.query(`INSERT INTO ledger.${tbl} (tenant_id) VALUES ($1)`, [A.tenantId]), { code: '42501', msg: /permission denied/ });
        await c.query('ROLLBACK TO SAVEPOINT s');
      }
      // #14: a card cycle is opened by the client but only close_card_cycle() (not in this build) may close it
      const cyc = (await c.query<{ id: string }>(
        `INSERT INTO ledger.card_billing_cycles (tenant_id, corporate_card_id, cycle_year, cycle_month, billing_date, statement_total_agorot)
         VALUES ($1,$2,2026,9,'2026-09-10',12345) RETURNING id`, [A.tenantId, A.card1])).rows[0]!.id;
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`UPDATE ledger.card_billing_cycles SET status='CLOSED_MATCHED', closed_by=$2, closed_at=now() WHERE id=$1`, [cyc, A.ownerId]),
        { code: '42501', msg: /R3_CARD_CYCLE_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.card_billing_cycles (tenant_id, corporate_card_id, cycle_year, cycle_month, billing_date, statement_total_agorot, status, closed_by, closed_at)
         VALUES ($1,$2,2026,10,'2026-10-10',1,'CLOSED_MATCHED',$3,now())`, [A.tenantId, A.card1, A.ownerId]), { code: '42501', msg: /R3_CARD_CYCLE_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      // WP-1 debit runs: born DRAFT, approval/dispatch are kernel-only
      const run = (await c.query<{ id: string }>(
        `INSERT INTO ledger.masav_debit_runs (tenant_id, run_no, bank_account_id, debit_value_date, masav_institution_code, masav_sender_code, masav_serial_no, created_by)
         VALUES ($1,1,$2,'2026-07-01','12345678','54321',1,$3) RETURNING id`, [A.tenantId, A.bank.ils, A.ownerId])).rows[0]!.id;
      await expectPgError(c.query(`UPDATE ledger.masav_debit_runs SET status='APPROVED' WHERE id=$1`, [run]), { code: '42501', msg: /R3_DEBIT_RUN_SERVER_SIDE/ });
    });
    // #31-table / #36: forecast never on an INTERNAL_TRANSFER category; #32-table: an advance rate in effect is not rewritten
    await t3(A.keys.u1, async (c) => {
      const cat = (await c.query<{ id: string }>(
        `INSERT INTO ledger.cashflow_categories (tenant_id, category_code, category_name, direction) VALUES ($1,'CF-IT','העברה פנימית','INTERNAL_TRANSFER') RETURNING id`,
        [A.tenantId])).rows[0]!.id;
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.cashflow_forecast_items (tenant_id, category_id, item_kind, description, expected_date, currency_code, amount_minor)
         VALUES ($1,$2,'ONE_OFF_COMMITMENT','העברה','2026-07-01','ILS',1000)`, [A.tenantId, cat]), { code: '23514', msg: /R3_FORECAST_INTERNAL_TRANSFER/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const rate = (await c.query<{ id: string }>(
        `INSERT INTO ledger.tenant_tax_advance_rates (tenant_id, effective_from, advance_mode, rate_bps, ita_notice_ref) VALUES ($1,'2026-01-01','PERCENT_OF_TURNOVER',250,'SYN-ITA-1') RETURNING id`,
        [A.tenantId])).rows[0]!.id;
      await expectPgError(c.query(`UPDATE ledger.tenant_tax_advance_rates SET rate_bps=300 WHERE id=$1`, [rate]), { code: '42501', msg: /R3_ADVANCE_RATE_RETROACTIVE/ });
    });
  });

  it('views: v_open_banking_health is readable by TIER1_RO; v_cashflow_actuals ignores suspected duplicates and quarantined lines', async () => {
    await withR3(TEST_DB, 'il_erp_tier1_ro', A.tenantId, null, async (c) => {
      const h = await c.query(`SELECT connection_id, is_stale FROM ledger.v_open_banking_health`);
      expect(h.rows.length).toBeGreaterThan(0);
      await expectPgError(c.query(`SELECT * FROM ledger.open_banking_credentials`), { code: '42501' });
    });
    const day = '2026-08-03';
    const ok = await feed({ bank: A.bank.b, amount: 11_100, dir: 'INFLOW', date: day });
    const dup = await feed({ bank: A.bank.b, amount: 22_200, dir: 'INFLOW', date: day });
    const q = await feed({ bank: A.bank.b, amount: 44_400, dir: 'INFLOW', date: day });
    await asGuard(async (c) => {
      await c.query(`UPDATE ledger.bank_feed_transactions SET overlap_status='SUSPECTED_OVERLAP' WHERE id=$1`, [dup]);
      await c.query(`UPDATE ledger.bank_feed_transactions SET quarantined=true WHERE id=$1`, [q]);
    });
    void ok;
    const v = await t3(A.keys.u1, (c) => c.query<{ net_minor: string }>(
      `SELECT sum(net_minor) net_minor FROM ledger.v_cashflow_actuals WHERE cash_date=$1 AND currency_code='ILS'`, [day]));
    expect(Number(v.rows[0]!.net_minor)).toBe(11_100);
  });
});
