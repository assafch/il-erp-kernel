// Ring 3 Gate A3 — statutory taxes, VAT filings, FX revaluation (100% synthetic data).
// Bimonthly VAT tenant: report 202602 = January + February 2026. Sales and self-invoice facts are posted
// through Ring 1 post_entry() with their journal_vat_facts; supplier 700s go through finalize_document().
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
  Ring3TenantFixture,
  seedRing3Tenant,
  withR3,
} from './db-harness.js';
import { BizFixture, extendForBusiness, feedLine, finalize700, giveSupplierBank } from './business-harness.js';

const TEST_DB = 'il_erp_ring3_statutory_test';
let A: Ring3TenantFixture;
let B: BizFixture;
let WHT_RECV = '';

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
const mint = (action: string, target: string) => t3(A.keys.u3, (c) => issueApprovalToken(c, A.tenantId, action, A.u3Id, target));
const one = async <T>(sql: string, params: unknown[]): Promise<T> => (await u1((c) => c.query(sql, params))).rows[0] as T;

async function bal(account: string, refPrefix?: string): Promise<number> {
  const r = await admin((c) => c.query<{ b: string }>(
    `SELECT COALESCE(sum(CASE WHEN l.side='DEBIT' THEN l.base_amount_agorot ELSE -l.base_amount_agorot END),0) b
       FROM ledger.journal_lines l JOIN ledger.journal_entries e ON e.id = l.journal_entry_id
      WHERE l.account_id = $1 AND e.status = 'POSTED' AND ($2::text IS NULL OR e.external_ref LIKE $2 || '%')`, [account, refPrefix ?? null]));
  return Number(r.rows[0]!.b);
}

/** a Ring 1 entry with its VAT facts, posted through post_entry() by U1 */
async function vatJE(date: string, lines: Array<{ a: string; s: 'DEBIT' | 'CREDIT'; n: number }>,
  facts: Array<{ line: number; type: string; rule: string; base: number; vat: number; cat?: string; ref: string }>): Promise<string> {
  const m = Number(date.slice(5, 7));
  return u1(async (c) => {
    const je = await createDraftJE(c, {
      tenantId: A.tenantId, fyId: A.fy2026Id, fpId: A.periods2026[m]!, postingDate: date, createdBy: A.ownerId,
      lines: lines.map((l) => ({ accountId: l.a, side: l.s, amount: BigInt(l.n) })),
    });
    for (const f of facts) {
      await c.query(
        `INSERT INTO ledger.journal_vat_facts (tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id, pcn874_tx_type,
           input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref, base_agorot, vat_total_agorot, vat_deductible_agorot,
           vat_non_deductible_agorot, rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'510000029',$8,$8,$9,$10,$11,$11,0,1800,1,1)`,
        [A.tenantId, je.jeId, je.lineIds[f.line], A.periods2026[m], f.rule, f.type, f.cat ?? null, date, f.ref, f.base, f.vat]);
    }
    await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [A.tenantId, je.jeId, A.ownerId]);
    return je.jeId;
  });
}
const sale = (date: string, base: number, vat: number, ref: string) => {
  const ac = A.accounts;
  return vatJE(date, [{ a: ac.arCustomer, s: 'DEBIT', n: base + vat }, { a: ac.revenue, s: 'CREDIT', n: base }, { a: ac.vatOutput, s: 'CREDIT', n: vat }],
    [{ line: 2, type: 'S', rule: A.vatRules.output18, base, vat, ref }]);
};
const lockVat = (code: string) => u1((c) => c.query(`SELECT ledger.lock_vat_period($1,$2,$3)`, [A.tenantId, code, A.ownerId]));
const settleVat = (code: string) =>
  one<{ id: string }>(`SELECT ledger.close_vat_period_with_settlement($1,$2) id`, [A.tenantId, code]).then((r) => r.id);
const sp = (id: string) => admin((c) => c.query<{ status: string; amount: string; due: string; diff: string; facts: number | null;
  turnover: string | null; rate: number | null; offset: string; je: string | null; pay: string | null; tok: string | null }>(
  `SELECT status, amount_due_agorot amount, to_char(due_date,'YYYY-MM-DD') due, vat_rounding_diff_agorot diff, vat_fact_count facts,
          calculated_turnover_base_agorot turnover, rate_bps_applied rate, wht_receivable_offset_agorot "offset",
          accrual_je_id je, payment_je_id pay, approval_token_id tok
     FROM ledger.statutory_tax_payments WHERE id = $1`, [id])).then((r) => r.rows[0]!);
let expSeq = 0;
const pcnExport = (from: string, to: string) => admin(async (c) => (await c.query<{ id: string }>(
  `INSERT INTO ledger.statutory_exports (tenant_id, export_type, primary_id_15, period_from, period_to, registered_edition, build_id,
     record_counts, summary_totals, file_sha256_map, audit_chain_head_hash, exported_by)
   VALUES ($1,'PCN874',$2,$3,$4,'v1.4','syn','{}','{}','{}',$5,$6) RETURNING id`,
  [A.tenantId, `3${String(++expSeq).padStart(14, '0')}`, from, to, crypto.randomBytes(32), A.ownerId])).rows[0]!.id);
const ins = (sql: string, params: unknown[]) => u1(async (c) => (await c.query<{ id: string }>(sql, params)).rows[0]!.id);

let RATE = 0;
let VAT_0226 = '';

describe('Ring 3 Gate A3 — statutory taxes, VAT filings, FX revaluation', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    A = await seedRing3Tenant(TEST_DB, {
      environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברת מסים סינתטית בע"מ',
      vatFilingFrequency: 'BIMONTHLY',
    });
    B = await extendForBusiness(TEST_DB, A);
    WHT_RECV = A.r2Accounts.whtReceivable;
    await admin((c) => c.query(`UPDATE ledger.gl_accounts SET system_role = 'WITHHOLDING_RECEIVABLE' WHERE id = $1`, [WHT_RECV]));
    await giveSupplierBank(TEST_DB, A, A.suppliers.local2, { code: '12', branch: '600', account: A.validAccounts12[10] });
    RATE = (await admin((c) => c.query<{ r: number }>(
      `SELECT r FROM ledger.effective_wht_rate($1,$2,1::smallint,'01','2026-05-01') AS t(r, cert, basis)`, [A.tenantId, A.suppliers.local2]))).rows[0]!.r;
    await admin((c) => c.query(
      `INSERT INTO ledger.fx_rates (tenant_id, from_currency, to_currency, rate_date, rate_micros, source) VALUES
         ($1,'EUR','ILS','2026-01-29',3950000,'BOI_OFFICIAL'), ($1,'EUR','ILS','2026-01-30',4000000,'BOI_OFFICIAL'),
         ($1,'USD','ILS','2026-01-30',3600000,'BOI_OFFICIAL'), ($1,'EUR','ILS','2026-01-30',4100000,'MANUAL_OVERRIDE')`, [A.tenantId]));
  }, 180_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  // --------------------------------------------------------------------------
  it('#30 FX revaluation: Saturday 31/01 uses Friday 30/01, EUR only, ILS of the same supplier untouched, reversal on 01/02 matched INTERNAL, second run blocked, MANUAL_OVERRIDE needs a token, void frees the period, closed next period blocks', async () => {
    // foreign supplier: 10,000 EUR at 3.90 and 50,000 NIS on the same AP account
    await finalize700(TEST_DB, A, B, { supplierId: A.suppliers.foreign1, net: 3_900_000, vat: 0, date: '2026-01-05',
      ccy: 'EUR', fxRateMicros: 3_900_000, fxTotalMinor: 1_000_000, vatRuleId: B.vatInput0 });
    await finalize700(TEST_DB, A, B, { supplierId: A.suppliers.foreign1, net: 5_000_000, vat: 0, date: '2026-01-06', vatRuleId: B.vatInput0 });
    const ap = A.r2Accounts.apForeign;
    expect(await bal(ap)).toBe(-8_900_000);
    const jan = A.periods2026[1]!;

    await expectPgError(u1((c) => c.query(`SELECT ledger.post_fx_revaluation($1,$2,'MANUAL_OVERRIDE',NULL)`, [A.tenantId, jan])),
      { code: '42501', msg: /R3_TOKEN_REQUIRED/ });
    const run = (await one<{ id: string }>(`SELECT ledger.post_fx_revaluation($1,$2) id`, [A.tenantId, jan])).id;
    const r = (await admin((c) => c.query<{ status: string; total: string; as_of: string; rev: string; br: Array<Record<string, unknown>>;
      d1: string; d2: string }>(
      `SELECT r.status, r.total_unrealized_gain_loss_agorot total, to_char(r.as_of_date,'YYYY-MM-DD') as_of,
              to_char(r.auto_reverse_on_date,'YYYY-MM-DD') rev, r.account_breakdown br,
              to_char(j1.posting_date,'YYYY-MM-DD') d1, to_char(j2.posting_date,'YYYY-MM-DD') d2
         FROM ledger.fx_revaluation_runs r
         JOIN ledger.journal_entries j1 ON j1.id = r.reval_je_id JOIN ledger.journal_entries j2 ON j2.id = r.auto_reverse_je_id
        WHERE r.id = $1`, [run]))).rows[0]!;
    expect(r).toMatchObject({ status: 'POSTED', total: '-100000', as_of: '2026-01-31', rev: '2026-02-01', d1: '2026-01-31', d2: '2026-02-01' });
    expect(r.br).toHaveLength(1); // EUR only: no USD exposure, the NIS 50,000 has no FX line
    expect(r.br[0]).toMatchObject({ account_id: ap, fx_currency_code: 'EUR', fx_balance_minor: -1_000_000, base_before_agorot: -3_900_000,
      rate_micros: 4_000_000, rate_date: '2026-01-30', base_after_agorot: -4_000_000, diff_agorot: -100_000 });
    expect(await bal(ap, 'FXREVAL:')).toBe(-100_000);
    expect(await bal(ap, 'FXREVALREV:')).toBe(100_000);
    expect(await bal(A.accounts.fxDiff)).toBe(0);
    expect(await bal(ap)).toBe(-8_900_000);
    const recons = await admin((c) => c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.reconciliations WHERE origin_kind='FX_REVAL' AND origin_id=$1 AND status='ACTIVE' AND account_id=$2`, [run, ap]));
    expect(recons.rows[0]!.n).toBe('1');

    await expectPgError(u1((c) => c.query(`SELECT ledger.post_fx_revaluation($1,$2)`, [A.tenantId, jan])), { code: '23505', msg: /R3_FX_REVAL_EXISTS/ });
    const tokM = await mint('APPROVE_FX_REVAL', jan);
    await expectPgError(u1((c) => c.query(`SELECT ledger.post_fx_revaluation($1,$2,'MANUAL_OVERRIDE',$3)`, [A.tenantId, jan, tokM])),
      { code: '23505', msg: /R3_FX_REVAL_EXISTS/ });

    // void (token), then the corrected manual-rate run
    await expectPgError(u1((c) => c.query(`SELECT ledger.void_fx_revaluation($1,$2,NULL)`, [A.tenantId, run])), { code: '42501', msg: /R3_TOKEN_REQUIRED/ });
    const tokV = await mint('VOID_FX_REVAL', run);
    await u1((c) => c.query(`SELECT ledger.void_fx_revaluation($1,$2,$3)`, [A.tenantId, run, tokV]));
    expect(await bal(ap, 'FXREVAL')).toBe(0);
    const run2 = (await one<{ id: string }>(`SELECT ledger.post_fx_revaluation($1,$2,'MANUAL_OVERRIDE',$3) id`, [A.tenantId, jan, tokM])).id;
    const r2 = (await admin((c) => c.query<{ total: string; tok: string; st1: string }>(
      `SELECT r.total_unrealized_gain_loss_agorot total, r.approval_token_id tok, (SELECT status FROM ledger.fx_revaluation_runs WHERE id=$2) st1
         FROM ledger.fx_revaluation_runs r WHERE r.id = $1`, [run2, run]))).rows[0]!;
    expect(r2).toEqual({ total: '-200000', tok: tokM, st1: 'VOIDED_SAME_PERIOD' });
    expect(await bal(ap, 'FXREVAL:')).toBe(-300_000);   // both runs' 31/01 entries (-100,000 voided, -200,000 live)
    expect(await bal(ap, 'FXREVALVOID:')).toBe(100_000); // the void of the first
    expect(await bal(ap, 'FXREVAL')).toBe(0);            // every reval is reversed on 01/02
    expect(await bal(ap)).toBe(-8_900_000);

    // November: no rate within 10 days -> refused; December with January 2027 CLOSED -> refused before anything is read
    await expectPgError(u1((c) => c.query(`SELECT ledger.post_fx_revaluation($1,$2)`, [A.tenantId, A.periods2026[11]])), { code: 'P0002', msg: /R3_FX_RATE_MISSING: .*EUR/ });
    await u1((c) => c.query(`SELECT ledger.close_period($1,$2,'CLOSED',$3)`, [A.tenantId, B.periods2027[1], A.ownerId]));
    await expectPgError(u1((c) => c.query(`SELECT ledger.post_fx_revaluation($1,$2)`, [A.tenantId, A.periods2026[12]])),
      { code: '55000', msg: /R3_FX_REVAL_NEXT_PERIOD_CLOSED/ });
  });

  // --------------------------------------------------------------------------
  it('#31 VAT 202602 (Jan+Feb, bimonthly): one VAT_PERIODIC row from journal_vat_facts only, whole shekels with the agorot to VAT_ROUNDING, due on the first tax business day >= 23/03; ORIGINAL then AMENDMENT filing; manual VAT postings and unlocked periods refused', async () => {
    await sale('2026-01-15', 10_000_000, 1_800_000, 'SYN-S-1');
    await sale('2026-02-10', 5_000_349, 900_063, 'SYN-S-2');
    await finalize700(TEST_DB, A, B, { supplierId: A.suppliers.local1, net: 1_000_000, vat: 180_000, date: '2026-02-12' });
    // reverse-charge self invoice: M on output, C on input, same document
    const ac = A.accounts;
    await vatJE('2026-02-20', [{ a: ac.vatInputOther, s: 'DEBIT', n: 180_000 }, { a: ac.vatOutput, s: 'CREDIT', n: 180_000 }], [
      { line: 1, type: 'M', rule: A.vatRules.selfInvM, base: 1_000_000, vat: 180_000, ref: 'SYN-M-1' },
      { line: 0, type: 'C', rule: A.vatRules.selfInvC, base: 1_000_000, vat: 180_000, cat: 'OTHER', ref: 'SYN-M-1' },
    ]);

    await expectPgError(settleVat('202602'), { code: '55000', msg: /R3_VAT_PERIOD_NOT_LOCKED: 2 period/ });
    await lockVat('202602');
    const facts = (await admin((c) => c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.journal_vat_facts f JOIN ledger.journal_entries e ON e.id = f.journal_entry_id
        WHERE e.status='POSTED' AND f.vat_period_id = ANY($1)`, [[A.periods2026[1], A.periods2026[2]]]))).rows[0]!.n;
    VAT_0226 = await settleVat('202602');
    // output 1,800,000 + 900,063 + 180,000 = 2,880,063; input 180,000 + 180,000 = 360,000; net 2,520,063 -> 2,520,100 (+37)
    expect(await sp(VAT_0226)).toMatchObject({ status: 'ACCRUED', amount: '2520100', due: '2026-03-23', diff: '37', facts: Number(facts) });
    expect(await bal(ac.vatOutput, 'VAT:202602')).toBe(2_880_063);
    expect(await bal(ac.vatOutput)).toBe(0);
    expect(await bal(ac.vatInputOther)).toBe(0);
    expect(await bal(B.acc.vatClearing)).toBe(-2_520_100);
    expect(await bal(B.acc.vatRounding)).toBe(37);
    await expectPgError(settleVat('202602'), { code: '23505', msg: /R3_STATUTORY_EXISTS/ });

    // 202604: three invoices with 10.60 NIS VAT each. Per record (PCN874) 11 + 11 + 11 = 33 NIS, not round(31.80) = 32.
    // Due 23/05/2026 is a Saturday -> Sunday 24/05.
    for (const n of [1, 2, 3]) await sale(`2026-04-1${n}`, 5_889, 1_060, `SYN-S-4${n}`);
    await lockVat('202604');
    const v0426 = await settleVat('202604');
    expect(await sp(v0426)).toMatchObject({ status: 'ACCRUED', amount: '3300', due: '2026-05-24', diff: '120', facts: 3 });
    expect(await bal(B.acc.vatRounding)).toBe(37 + 120);
    expect(await bal(B.acc.vatClearing)).toBe(-2_520_100 - 3_300);

    // 202608: a manual posting to VAT_OUTPUT without facts
    await u1(async (c) => {
      const je = await createDraftJE(c, { tenantId: A.tenantId, fyId: A.fy2026Id, fpId: A.periods2026[7]!, postingDate: '2026-07-10', createdBy: A.ownerId,
        lines: [{ accountId: ac.expense, side: 'DEBIT', amount: 5_000n }, { accountId: ac.vatOutput, side: 'CREDIT', amount: 5_000n }] });
      await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [A.tenantId, je.jeId, A.ownerId]);
    });
    await lockVat('202608');
    await expectPgError(settleVat('202608'), { code: '23514', msg: /R3_VAT_GL_FACTS_MISMATCH: 1 VAT-account line\(s\) in report 202608 carry no/ });
    // a fact that says 0.01 NIS of VAT on a 50 NIS VAT line never posts (Ring 1 binds facts to lines; the settlement
    // re-checks every line against its facts as a second layer)
    await expectPgError(vatJE('2026-12-03', [{ a: ac.arCustomer, s: 'DEBIT', n: 32_778 }, { a: ac.revenue, s: 'CREDIT', n: 27_778 },
      { a: ac.vatOutput, s: 'CREDIT', n: 5_000 }], [{ line: 2, type: 'S', rule: A.vatRules.output18, base: 6, vat: 1, ref: 'SYN-S-FORGED' }]),
      { msg: /VAT_GL_RECON_MISMATCH/ });

    // filings: the export must cover exactly 01/01..28/02; amendment needs a new export and supersedes the original
    const wrong = await pcnExport('2026-01-01', '2026-01-31');
    const e1 = await pcnExport('2026-01-01', '2026-02-28');
    const e2 = await pcnExport('2026-01-01', '2026-02-28');
    const file = (exp: string, ref: string) => one<{ id: string }>(`SELECT ledger.record_vat_filing($1,'202602',$2,$3) id`, [A.tenantId, exp, ref]).then((x) => x.id);
    await expectPgError(file(wrong, 'RCPT-SYN-0'), { code: '23514', msg: /R3_VAT_FILING_EXPORT/ });
    await expectPgError(u1((c) => c.query(`SELECT ledger.record_vat_filing($1,'202606',$2,'X')`, [A.tenantId, e1])), { code: '55000', msg: /R3_VAT_PERIOD_NOT_LOCKED/ });
    const f1 = await file(e1, 'RCPT-SYN-1');
    await expectPgError(file(e1, 'RCPT-SYN-1B'), { code: '23505', msg: /R3_VAT_AMENDMENT_SAME_EXPORT/ });
    const f2 = await file(e2, 'RCPT-SYN-2');
    const fl = (await admin((c) => c.query<{ id: string; seq: number; kind: string; status: string; net: string; cf: string; sp: string }>(
      `SELECT id, filing_seq seq, filing_kind kind, status, net_vat_payable_agorot net, carry_forward_credit_agorot cf, statutory_tax_payment_id sp
         FROM ledger.vat_filings WHERE report_period_code='202602' ORDER BY filing_seq`))).rows;
    expect(fl).toEqual([
      { id: f1, seq: 1, kind: 'ORIGINAL', status: 'SUPERSEDED_BY_AMENDMENT', net: '2520100', cf: '0', sp: VAT_0226 },
      { id: f2, seq: 2, kind: 'AMENDMENT', status: 'FILED', net: '2520100', cf: '0', sp: VAT_0226 },
    ]);
    // tier 3 cannot write the filing table directly
    await expectPgError(u1((c) => c.query(`UPDATE ledger.vat_filings SET status='FILED' WHERE id=$1`, [f1])), { code: '42501' });
  });

  // --------------------------------------------------------------------------
  it('#32 income-tax advances: 2.5% of net turnover ex VAT without M, a later rate notice never reaches back, WHT offset only with a token, offset above the advance -> CARRIED_FORWARD, FIXED_AMOUNT', async () => {
    const rate = (from: string, to: string | null, mode: string, bps: number | null, fixed: number | null, ref: string) =>
      ins(`INSERT INTO ledger.tenant_tax_advance_rates (tenant_id, effective_from, effective_to, advance_mode, rate_bps, fixed_amount_agorot, ita_notice_ref)
           VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`, [A.tenantId, from, to, mode, bps, fixed, ref]);
    await rate('2026-01-01', '2026-02-28', 'PERCENT_OF_TURNOVER', 250, null, 'ITA-SYN-1');
    await rate('2026-03-01', '2026-08-31', 'PERCENT_OF_TURNOVER', 300, null, 'ITA-SYN-2');
    await rate('2026-09-01', null, 'FIXED_AMOUNT', null, 12_345, 'ITA-SYN-3');
    const adv = (code: string, offset: number, tok: string | null) =>
      one<{ id: string }>(`SELECT ledger.post_tax_advance_accrual($1,$2,$3,$4) id`, [A.tenantId, code, offset, tok]).then((x) => x.id);

    await expectPgError(adv('202602', 100_000, null), { code: '42501', msg: /R3_TOKEN_REQUIRED/ });
    const selfTok = await t3(A.keys.u1, (c) => issueApprovalToken(c, A.tenantId, 'POST_TAX_ADVANCE_ACCRUAL', A.ownerId, A.periods2026[2]!));
    await expectPgError(adv('202602', 100_000, selfTok), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    await expectPgError(adv('202602', -1, null), { code: '22023', msg: /R3_TAX_ADVANCE_OFFSET_NEGATIVE/ });
    const tok = await mint('POST_TAX_ADVANCE_ACCRUAL', A.periods2026[2]!);
    const a0226 = await adv('202602', 100_000, tok);
    // turnover 10,000,000 + 5,000,349 (M 1,000,000 excluded) at 2.5% = 375,008.725 -> 375,009
    expect(await sp(a0226)).toMatchObject({ status: 'ACCRUED', turnover: '15000349', rate: 250, offset: '100000', amount: '275009',
      due: '2026-03-15', tok });
    expect(await bal(B.acc.taxAdv)).toBe(375_009);
    expect(await bal(WHT_RECV, 'TAXADV:')).toBe(-100_000);
    expect(await bal(B.acc.taxAdvPayable)).toBe(-275_009);
    await expectPgError(adv('202602', 0, null), { code: '23505', msg: /R3_STATUTORY_EXISTS/ });

    // 202604: turnover 3 x 5,889 = 17,667 at the March notice (3%) = 530.01 -> 530; offset 1,000 > 530 -> CARRIED_FORWARD
    const tok2 = await mint('POST_TAX_ADVANCE_ACCRUAL', A.periods2026[4]!);
    const a0426 = await adv('202604', 1_000, tok2);
    expect(await sp(a0426)).toMatchObject({ status: 'CARRIED_FORWARD', turnover: '17667', rate: 300, offset: '530', amount: '0' });
    expect(await bal(WHT_RECV, 'TAXADV:')).toBe(-100_530);
    expect(await bal(B.acc.taxAdvPayable)).toBe(-275_009);

    // 202610: FIXED_AMOUNT 12,345 regardless of turnover
    await lockVat('202610');
    const a1026 = await adv('202610', 0, null);
    expect(await sp(a1026)).toMatchObject({ status: 'ACCRUED', turnover: '0', rate: null, amount: '12345', due: '2026-11-15' });
    // 202606 is not VAT-locked
    await expectPgError(adv('202606', 0, null), { code: '55000', msg: /R3_VAT_PERIOD_NOT_LOCKED/ });
    // the 202604 VAT payable is accrued and not CARRIED_FORWARD; an advance with nothing payable cannot be paid
    const zero = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 1, dir: 'OUTFLOW', date: '2026-05-24' });
    await expectPgError(u1((c) => c.query(`SELECT ledger.record_statutory_tax_payment($1,$2,$3)`, [A.tenantId, a0426, zero])),
      { code: '55000', msg: /R3_STATUTORY_NOT_ACCRUED: INCOME_TAX_ADVANCE 202604 is CARRIED_FORWARD/ });
  });

  // --------------------------------------------------------------------------
  it('#12 statutory payments from bank lines: exact amount, one owner per line (a payment run on the VAT line is refused), liability closed, PAID_RECONCILED', async () => {
    const pay = (id: string, tx: string) => u1((c) => c.query(`SELECT ledger.record_statutory_tax_payment($1,$2,$3)`, [A.tenantId, id, tx]));
    const short = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 2_520_063, dir: 'OUTFLOW', date: '2026-05-25' });
    await expectPgError(pay(VAT_0226, short), { code: '23514', msg: /R3_STATUTORY_AMOUNT_MISMATCH/ });
    const inflow = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 2_520_100, dir: 'INFLOW', date: '2026-05-25' });
    await expectPgError(pay(VAT_0226, inflow), { code: '23514', msg: /R3_STATUTORY_AMOUNT_MISMATCH/ });
    const line = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 2_520_100, dir: 'OUTFLOW', date: '2026-05-25' });
    await pay(VAT_0226, line);
    expect(await sp(VAT_0226)).toMatchObject({ status: 'PAID_RECONCILED' });
    expect(await bal(B.acc.vatClearing)).toBe(-3_300); // 202604 still open
    expect(await bal(A.r3Accounts.bankIls, 'STATPAY:')).toBe(-2_520_100);
    await expectPgError(pay(VAT_0226, line), { code: '55000', msg: /R3_STATUTORY_NOT_ACCRUED/ });

    // a payment run whose net payable is exactly the same 2,520,100 cannot settle on the VAT line
    expect(RATE).toBe(30);
    const doc = await finalize700(TEST_DB, A, B, { supplierId: A.suppliers.local2, net: 3_600_143, vat: 0, date: '2026-05-04', vatRuleId: B.vatInput0 });
    const run = await u1(async (c) => {
      const r = (await c.query<{ id: string }>(`INSERT INTO ledger.payment_runs (tenant_id, rail, source_bank_account_id, payment_date, currency_code)
        VALUES ($1,'MASAV_IL',$2,'2026-05-25','ILS') RETURNING id`, [A.tenantId, A.bank.ils])).rows[0]!.id;
      const gross = 3_600_143, wht = Math.round((gross * RATE) / 100);
      expect(gross - wht).toBe(2_520_100);
      const item = (await c.query<{ id: string }>(
        `INSERT INTO ledger.payment_run_items (tenant_id, payment_run_id, item_seq, masav_seq, supplier_id, wht_system1000_section_no,
           wht_deduction_type_code, wht_withheld_by, wht_base_mode, wht_basis, wht_rate_pct_applied, net_ex_vat_agorot, vat_agorot,
           gross_agorot, wht_agorot, net_payable_agorot, payee_reference_20)
         VALUES ($1,$2,1,1,$3,1,'01','PAYER','INC_VAT','GROSS',$4,3600143,0,$5,$6,$7,'SYNSTAT0001') RETURNING id`,
        [A.tenantId, r, A.suppliers.local2, RATE, gross, wht, gross - wht])).rows[0]!.id;
      await c.query(`INSERT INTO ledger.payment_run_item_allocations (tenant_id, payment_run_item_id, supplier_id, allocation_target_kind, doc_type,
         supplier_document_id, allocated_gross_agorot) VALUES ($1,$2,$3,'SUPPLIER_DOC_700','700',$4,$5)`, [A.tenantId, item, A.suppliers.local2, doc, gross]);
      await c.query(`SELECT ledger.submit_payment_run($1,$2)`, [A.tenantId, r]);
      return r;
    });
    const tok = await mint('APPROVE_PAYMENT_RUN', run);
    await t3(A.keys.u3, (c) => c.query(`SELECT ledger.approve_payment_run($1,$2,$3)`, [A.tenantId, run, tok]));
    await u1(async (c) => {
      await c.query(
        `INSERT INTO ledger.masav_batches (tenant_id, payment_run_id, file_format, encoding, masav_institution_code, masav_sender_code,
           masav_serial_no, masav_value_date, record_count, control_sum_agorot, file_sha256, storage_uri)
         VALUES ($1,$2,'MASAV_128_IL','CP862_VISUAL','12345678','54321',1,'2026-05-25',1,2520100,$3,'s3://worm/masav/stat.dat')`,
        [A.tenantId, run, crypto.randomBytes(32)]);
      await c.query(`SELECT ledger.dispatch_payment_run($1,$2)`, [A.tenantId, run]);
    });
    await expectPgError(u1((c) => c.query(`SELECT ledger.settle_payment_run($1,$2,$3)`, [A.tenantId, run, line])),
      { code: '23505', msg: /R3_CLAIM_OWNER_CONFLICT/ });
    const own = await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 2_520_100, dir: 'OUTFLOW', date: '2026-05-25' });
    await u1((c) => c.query(`SELECT ledger.settle_payment_run($1,$2,$3)`, [A.tenantId, run, own]));
    const claims = (await admin((c) => c.query<{ k: string }>(
      `SELECT claim_kind k FROM ledger.bank_feed_tx_claims WHERE bank_feed_tx_id = $1 AND status='ACTIVE'`, [line]))).rows;
    expect(claims).toEqual([{ k: 'STATUTORY_PAYMENT' }]);

    // the advance: payable closed by its own line
    const a0226 = (await admin((c) => c.query<{ id: string }>(
      `SELECT id FROM ledger.statutory_tax_payments WHERE tax_kind='INCOME_TAX_ADVANCE' AND report_period_code='202602'`))).rows[0]!.id;
    await pay(a0226, await feedLine(TEST_DB, A, { bank: A.bank.ils, amount: 275_009, dir: 'OUTFLOW', date: '2026-03-15' }));
    expect(await bal(B.acc.taxAdvPayable)).toBe(-12_345);
    expect(await sp(a0226)).toMatchObject({ status: 'PAID_RECONCILED' });
  });

  it('#30 JPY (0 minor units, rate per 100 yen): revaluation converts with convert_fx_to_base, exact agorot, next to EUR', async () => {
    // 1,000,000 JPY booked at 0.024 NIS/yen = 24,000.00 NIS; month-end BOI rate 2.50 per 100 yen -> 25,000.00 NIS
    await finalize700(TEST_DB, A, B, { supplierId: A.suppliers.foreign1, net: 2_400_000, vat: 0, date: '2026-03-05',
      ccy: 'JPY', fxRateMicros: 24_000, fxTotalMinor: 1_000_000, vatRuleId: B.vatInput0 });
    await admin((c) => c.query(
      `INSERT INTO ledger.fx_rates (tenant_id, from_currency, to_currency, rate_date, rate_unit, rate_micros, source)
       VALUES ($1,'JPY','ILS','2026-03-31',100,2500000,'BOI_OFFICIAL'), ($1,'EUR','ILS','2026-03-31',1,4100000,'BOI_OFFICIAL')`, [A.tenantId]));
    const ap = A.r2Accounts.apForeign;
    const run = (await one<{ id: string }>(`SELECT ledger.post_fx_revaluation($1,$2) id`, [A.tenantId, A.periods2026[3]])).id;
    const r = (await admin((c) => c.query<{ total: string; br: Array<Record<string, unknown>> }>(
      `SELECT total_unrealized_gain_loss_agorot total, account_breakdown br FROM ledger.fx_revaluation_runs WHERE id=$1`, [run]))).rows[0]!;
    const byCcy = Object.fromEntries(r.br.map((b) => [b.fx_currency_code as string, b]));
    expect(byCcy.JPY).toMatchObject({ account_id: ap, fx_balance_minor: -1_000_000, base_before_agorot: -2_400_000, rate_micros: 2_500_000,
      rate_date: '2026-03-31', base_after_agorot: -2_500_000, diff_agorot: -100_000 }); // a naive minor-unit formula gives -25,000
    expect(byCcy.EUR).toMatchObject({ fx_balance_minor: -1_000_000, base_before_agorot: -3_900_000, base_after_agorot: -4_100_000, diff_agorot: -200_000 });
    expect(r.total).toBe('-300000');
    expect(await bal(ap, 'FXREVAL:')).toBe(-600_000); // January's two 31/01 entries (-300,000) + March 31/03 (-300,000)
  });
});
