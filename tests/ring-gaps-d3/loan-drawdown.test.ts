// Ring 4 Pack D — loan drawdown (migration 0160) on real PostgreSQL 16, 100% synthetic data.
// No spec torture item names the drawdown; these extend #34 (loan postings), #35 (loan bank claims) and #36 (cash flow).
// Since 0171 every drawdown needs a human console approval (POST_LOAN_DRAWDOWN): gateway preview -> console mint -> post.
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { BizFixture, extendForBusiness, feedLine } from '../ring3/business-harness.js';
import { openR3Session, waitUntilBlocked } from '../ring3/db-harness.js';
import {
  adminDbUrl, createFreshTestDatabase, dropTestDatabase, enablePack, expectPgError, Ring4TenantFixture, seedRing4Tenant, t3, withRole,
} from '../ring4/db-harness.js';
import { createApiKey, createConsoleSession, createUser, sha } from '../layer5/l5-harness.js';

const DB = 'il_erp_gaps_d3_drawdown_test';

interface Env { f: Ring4TenantFixture; biz: BizFixture; acc: Record<string, string> }
let A: Env;
/** the u3 INTEGRATION key that asks for previews, the console approver (a third user) and their session */
let L5: { previewKeyId: string; approver: string; session: string; agentUser: string; agentKeyId: string };
const l5env = () => ({ tenantId: A.f.tenantId, env: 'SANDBOX' as const });

async function admin<T>(fn: (c: Client) => Promise<T>, tenantId?: string): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(DB) });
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
const u1 = <T>(fn: (c: Client) => Promise<T>) => t3(DB, A.f, fn);                 // the owner (author of every loan card here)
const u3 = <T>(fn: (c: Client) => Promise<T>) => t3(DB, A.f, fn, A.f.keys.u3);    // a second tier-3 user (the checker)
const tier2 = <T>(fn: (c: Client) => Promise<T>) => withRole(DB, 'il_erp_tier2_draft', A.f.tenantId, fn);
const val = async (sql: string, args: unknown[]) => admin(async (c) => (await c.query(sql, args)).rows[0]?.v, A.f.tenantId);

async function mint(action: string, target: string, params: Record<string, unknown> = {}): Promise<string> {
  return t3(DB, A.f, async (c) => {
    const p = (await c.query<{ p: Buffer }>(`SELECT ledger.pack_cd_token_payload($1,$2,$3,$4::jsonb) AS p`,
      [A.f.tenantId, action, target, JSON.stringify(params)])).rows[0]!.p;
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
       VALUES ($1,$2,$3,$4,$5, now() + INTERVAL '1 hour') RETURNING id`, [A.f.tenantId, action, target, p, A.f.u3Id])).rows[0]!.id;
  }, A.f.keys.u3);
}

const bal = (account: string) => val(
  `SELECT COALESCE(sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END), 0)::bigint AS v
     FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
    WHERE jl.tenant_id = $1 AND jl.account_id = $2 AND je.status = 'POSTED'`, [A.f.tenantId, account]).then(Number);
const jeLines = (je: string) => admin(async (c) => (await c.query<{ no: string; side: string; amt: string; fx: string | null }>(
  `SELECT a.account_no AS no, jl.side, jl.base_amount_agorot AS amt, jl.fx_amount_minor AS fx
     FROM ledger.journal_lines jl JOIN ledger.gl_accounts a ON a.tenant_id = jl.tenant_id AND a.id = jl.account_id
    WHERE jl.tenant_id = $1 AND jl.journal_entry_id = $2 ORDER BY jl.line_no`, [A.f.tenantId, je])).rows
  .map((r) => [r.no, r.side, Number(r.amt), r.fx === null ? null : Number(r.fx)]), A.f.tenantId);

let loanSeq = 0;
const newLoan = (o: { kind?: string; ccy?: string; principal: number; opening?: number | null; principalAcc: string; feeAcc?: string | null;
  interestAcc: string; bank: string | null; start?: string; maturity?: string; no?: string }) => tier2(async (c) => (await c.query<{ id: string }>(
  `INSERT INTO ledger.loans (tenant_id, loan_no, loan_kind, loan_name, lender_name, bank_account_id, currency_code, principal_original_minor,
     opening_remaining_principal_minor, principal_gl_account_id, interest_expense_gl_account_id, fee_gl_account_id, linkage_type,
     start_date, maturity_date, created_by)
   VALUES ($1,$2,$3,'הלוואה סינתטית','מלווה סינתטי',$4,$5,$6,$7,$8,$9,$10,'FIXED_ILS',$11,$12,$13) RETURNING id`,
  [A.f.tenantId, o.no ?? `DD-${++loanSeq}`, o.kind ?? 'BANK_LOAN', o.bank, o.ccy ?? 'ILS', o.principal, o.opening ?? null, o.principalAcc,
   o.interestAcc, o.feeAcc ?? null, o.start ?? '2026-01-01', o.maturity ?? '2027-12-31', A.f.ownerId])).rows[0]!.id);
const addLine = (loan: string, no: number, due: string, p: number, i: number) => tier2(async (c) => (await c.query<{ id: string }>(
  `INSERT INTO ledger.loan_amortization_lines (tenant_id, loan_id, installment_no, due_date, principal_minor, interest_minor)
   VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, [A.f.tenantId, loan, no, due, p, i])).rows[0]!.id);
// the token defaults to an unknown id: every argument / state refusal fires before the token is read
const drawdown = (who: typeof u1, loan: string, date: string, amount: number, fee: number, rate: number | null = null, unit: number | null = null,
  token: string | null = randomUUID()) =>
  who(async (c) => (await c.query<{ je: string }>(`SELECT ledger.post_loan_drawdown($1,$2,$3,$4,$5,$6,$7,$8) AS je`,
    [A.f.tenantId, loan, date, amount, fee, rate, unit, token])).rows[0]!.je);

/** gateway preview (u3's INTEGRATION key, role il_erp_preview) of one drawdown */
const previewDrawdown = (loan: string, date: string, amount: number, fee: number, rate: number | null = null, unit: number | null = null) =>
  admin(async (c) => {
    await c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'REST', NULL, NULL, '127.0.0.1'::inet)`, [L5.previewKeyId, randomUUID()]);
    await c.query('SET LOCAL ROLE il_erp_preview');
    return (await c.query<{ v: { preview_id: string; payload_sha256: string; target_revision: number } }>(
      `SELECT ledger.loan_drawdown_preview($1,$2,$3,$4,$5,$6) AS v`, [loan, date, amount, fee, rate, unit])).rows[0]!.v;
  });
/** console mint (role il_erp_gateway, like the console server) by the session `session` */
const consoleMint = (previewId: string, session = L5.session) => admin(async (c) => {
  await c.query(`SELECT * FROM ledger.begin_request('CONSOLE_SESSION', $1, $2, 'CONSOLE', NULL, NULL, '127.0.0.1'::inet)`, [session, randomUUID()]);
  await c.query('SET LOCAL ROLE il_erp_gateway');
  return (await c.query<{ v: { approval_token_id: string; approval_mode: string } }>(
    `SELECT ledger.mint_approval_token($1, 600) AS v`, [previewId])).rows[0]!.v.approval_token_id;
});
/** preview + human approval of exactly these drawdown arguments */
const approveDrawdown = async (loan: string, date: string, amount: number, fee: number, rate: number | null = null, unit: number | null = null) =>
  consoleMint((await previewDrawdown(loan, date, amount, fee, rate, unit)).preview_id);
/** a statement inside an AGENT-key request (MCP channel), rolled back */
const asAgent = <T>(role: string, fn: (c: Client) => Promise<T>) => admin(async (c) => {
  await c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'MCP', 'synthetic-agent', NULL, '127.0.0.1'::inet)`, [L5.agentKeyId, randomUUID()]);
  await c.query(`SET LOCAL ROLE ${role}`);
  return fn(c);
});
async function payInstallment(line: string, date: string, p: number, i: number, rate: number | null = null, unit: number | null = null) {
  const params = { payment_date: date, actual_principal_minor: p, actual_interest_minor: i, actual_linkage_diff_minor: 0,
    actual_fee_minor: 0, fx_rate_micros: rate, fx_rate_unit: unit };
  const tok = await mint('POST_LOAN_INSTALLMENT', line, params);
  return u1(async (c) => (await c.query<{ je: string }>(`SELECT ledger.post_loan_installment($1,$2,$3,$4,$5,0,0,$6,$7,$8) AS je`,
    [A.f.tenantId, line, date, p, i, rate, unit, tok])).rows[0]!.je);
}

describe('Ring 4 Pack D — loan drawdown (0160)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    const f = await seedRing4Tenant(DB, { environment: 'SANDBOX', vatId: '510000078', deductionsFileNo: '910000074', legalName: 'חברת משיכה סינתטית בע"מ' });
    const biz = await extendForBusiness(DB, f);
    await enablePack(DB, f, 'PACK_FINANCE_OPS');
    A = { f, biz, acc: {} };
    A.acc = await admin(async (c) => {
      const out: Record<string, string> = {};
      for (const [key, no, name, cls, ccy] of [
        ['loanIls', '2335', 'הלוואה שקלית סינתטית', 'LIABILITY', 'ILS'], ['loanIls2', '2336', 'הלוואה שקלית ב', 'LIABILITY', 'ILS'],
        ['loanEur', '2325', 'הלוואת יורו סינתטית', 'LIABILITY', 'EUR'], ['interest', '6915', 'הוצאות ריבית', 'EXPENSE', 'ILS'],
        ['loanFee', '6935', 'עמלות העמדה', 'EXPENSE', 'ILS'], ['empLoan', '1325', 'הלוואות לעובדים', 'ASSET', 'ILS'],
        ['empInt', '4915', 'ריבית מעובדים', 'REVENUE', 'ILS'],
      ] as const) {
        out[key] = (await c.query<{ id: string }>(
          `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind,
             trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting)
           VALUES ($1,$2,$3,$4,$5,'GENERAL','300','מימון סינתטי',$6,false,false) RETURNING id`,
          [f.tenantId, no, name, cls, cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT', ccy])).rows[0]!.id;
      }
      return out;
    }, f.tenantId);
    const env = { tenantId: f.tenantId, env: 'SANDBOX' as const };
    const approver = await createUser(DB, f, 'BOOKKEEPER', 'checker');
    const agentUser = await createUser(DB, f, 'BOOKKEEPER', 'agent');
    L5 = {
      previewKeyId: (await createApiKey(DB, env, f.u3Id, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' })).id,
      approver,
      session: (await createConsoleSession(DB, env, approver)).id,
      agentUser,
      agentKeyId: (await createApiKey(DB, env, agentUser, { keyClass: 'AGENT', tier: 'TIER3_POST' })).id,
    };
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  // ==========================================================================
  it('#34 (drawdown) ILS loan: schedule must repay the draw, maker-checker, exact amount and term; DR bank net / DR fee / CR principal gross; one drawdown; instalments only after it; paid off to 0.00', async () => {
    const loan = await newLoan({ principal: 1_000_000, principalAcc: A.acc.loanIls!, feeAcc: A.acc.loanFee!, interestAcc: A.acc.interest!, bank: A.f.bank.ils, no: 'DD-ILS' });
    // no schedule yet
    await expectPgError(drawdown(u3, loan, '2026-02-01', 1_000_000, 5_000), { code: '23514', msg: /R4D_DRAWDOWN_SCHEDULE_INCOMPLETE: .* repays 0 of the 1000000/ });
    const l1 = await addLine(loan, 1, '2026-08-01', 500_000, 25_000);
    await expectPgError(drawdown(u3, loan, '2026-02-01', 1_000_000, 5_000), { code: '23514', msg: /R4D_DRAWDOWN_SCHEDULE_INCOMPLETE: .* repays 500000 of/ });
    const l2 = await addLine(loan, 2, '2027-02-01', 500_000, 12_500);
    // an instalment of a loan that was never drawn cannot post (and the token is not consumed: the whole call rolls back)
    await expectPgError(payInstallment(l1, '2026-08-01', 500_000, 25_000), { code: '55000', msg: /R4D_LOAN_NOT_DRAWN/ });
    // the loan card's author cannot post its drawdown (maker-checker, kept next to the 0171 POST_LOAN_DRAWDOWN approval)
    await expectPgError(drawdown(u1, loan, '2026-02-01', 1_000_000, 5_000), { code: '42501', msg: /R4D_DRAWDOWN_SELF_APPROVAL/ });
    await expectPgError(drawdown(u3, loan, '2026-02-01', 999_999, 5_000), { code: '23514', msg: /R4D_DRAWDOWN_AMOUNT/ });
    await expectPgError(drawdown(u3, loan, '2025-12-31', 1_000_000, 5_000), { code: '23514', msg: /R4D_DRAWDOWN_DATE/ });
    await expectPgError(drawdown(u3, loan, '2026-08-01', 1_000_000, 5_000), { code: '23514', msg: /R4D_DRAWDOWN_SCHEDULE_DATE/ });
    await expectPgError(drawdown(u3, loan, '2026-02-01', 1_000_000, 1_000_000), { code: '22023', msg: /R4D_DRAWDOWN_ARGS/ });
    await expectPgError(drawdown(u3, loan, '2026-02-01', 1_000_000, -1), { code: '22023', msg: /R4D_DRAWDOWN_ARGS/ });
    await expectPgError(drawdown(u3, loan, '2026-02-01', 1_000_000, 0, 3_900_000, 1), { code: '22023', msg: /R4D_LOAN_FX_RATE_UNEXPECTED/ });
    // a client cannot set the origination entry itself
    await expectPgError(tier2((c) => c.query(`UPDATE ledger.loans SET origination_je_id = gen_random_uuid() WHERE id = $1`, [loan])),
      { code: '42501', msg: /R4D_LOAN_STATE_RPC_ONLY/ });

    const bank0 = await bal(A.f.r3Accounts.bankIls);
    const tok = await approveDrawdown(loan, '2026-02-01', 1_000_000, 5_000);
    const je = await drawdown(u3, loan, '2026-02-01', 1_000_000, 5_000, null, null, tok);
    expect(await val(`SELECT jsonb_build_object('a', action_type, 'by', consumed_by, 'x', consumed_in_xid IS NOT NULL) AS v
      FROM ledger.approval_tokens WHERE id = $1`, [tok])).toEqual({ a: 'POST_LOAN_DRAWDOWN', by: A.f.u3Id, x: true });
    // 10,000.00 borrowed, 50.00 arrangement fee withheld: bank receives 9,950.00
    expect(await jeLines(je)).toEqual([['1101', 'DEBIT', 995_000, null], ['6935', 'DEBIT', 5_000, null], ['2335', 'CREDIT', 1_000_000, null]]);
    expect(await val(`SELECT jsonb_build_object('o', origination_je_id, 'r', revision, 'm', (SELECT entry_mode FROM ledger.journal_entries WHERE id = origination_je_id)) AS v
      FROM ledger.loans WHERE id = $1`, [loan])).toEqual({ o: je, r: 1, m: 'GENERAL' });
    expect(await bal(A.acc.loanIls!)).toBe(-1_000_000);
    expect(await bal(A.f.r3Accounts.bankIls) - bank0).toBe(995_000);
    // a second drawdown of the same card is refused (a further tranche is a new loan card)
    await expectPgError(drawdown(u3, loan, '2026-03-01', 1_000_000, 0), { code: '55000', msg: /R4D_LOAN_ALREADY_DRAWN/ });
    // the schedule cannot grow beyond the drawn principal afterwards
    await expectPgError(addLine(loan, 3, '2027-06-01', 1, 0), { code: '23514', msg: /R4D_LOAN_PRINCIPAL_EXCEEDS_ORIGINAL/ });
    // repaid before the money arrived
    await expectPgError(payInstallment(l1, '2026-01-15', 500_000, 25_000), { code: '23514', msg: /R4D_LOAN_PAID_BEFORE_DRAWDOWN/ });

    await payInstallment(l1, '2026-08-01', 500_000, 25_000);
    await payInstallment(l2, '2027-02-01', 500_000, 12_500);
    expect(await bal(A.acc.loanIls!)).toBe(0);
    expect(await bal(A.acc.interest!)).toBe(37_500);
    expect(await bal(A.acc.loanFee!)).toBe(5_000);
    expect(await bal(A.f.r3Accounts.bankIls) - bank0).toBe(995_000 - 525_000 - 512_500);
    expect(await val(`SELECT status AS v FROM ledger.loans WHERE id = $1`, [loan])).toBe('PAID_OFF');
    await expectPgError(drawdown(u3, loan, '2027-03-01', 1_000_000, 0), { code: '55000', msg: /R4D_LOAN_NOT_ACTIVE/ });
  });

  // ==========================================================================
  it('#35 (drawdown) bank claim: one LOAN_DRAWDOWN owner per loan, exact net INFLOW on the loan bank account; wrong amount / direction / bank refused; a second claim refused', async () => {
    const loan = await newLoan({ principal: 300_000, principalAcc: A.acc.loanIls2!, feeAcc: A.acc.loanFee!, interestAcc: A.acc.interest!, bank: A.f.bank.ils, no: 'DD-CLAIM' });
    await addLine(loan, 1, '2026-12-01', 300_000, 9_000);
    const txIn = await feedLine(DB, A.f, { bank: A.f.bank.ils, amount: 299_000, dir: 'INFLOW', date: '2026-04-01' });
    const match = (tx: string) => u1((c) => c.query<{ id: string }>(`SELECT ledger.match_loan_drawdown_bank_line($1,$2,$3) AS id`, [A.f.tenantId, loan, tx]));
    await expectPgError(match(txIn), { code: '55000', msg: /R4D_LOAN_NOT_DRAWN/ });
    await drawdown(u3, loan, '2026-04-01', 300_000, 1_000, null, null, await approveDrawdown(loan, '2026-04-01', 300_000, 1_000));
    const wrongAmt = await feedLine(DB, A.f, { bank: A.f.bank.ils, amount: 300_000, dir: 'INFLOW', date: '2026-04-01' });
    const wrongDir = await feedLine(DB, A.f, { bank: A.f.bank.ils, amount: 299_000, dir: 'OUTFLOW', date: '2026-04-01' });
    const wrongBank = await feedLine(DB, A.f, { bank: A.f.bank.b, amount: 299_000, dir: 'INFLOW', date: '2026-04-01' });
    for (const tx of [wrongAmt, wrongDir, wrongBank]) await expectPgError(match(tx), { code: '23514', msg: /R4D_DRAWDOWN_MATCH_MISMATCH/ });
    const claim = (await match(txIn)).rows[0]!.id;
    expect(await val(`SELECT jsonb_build_object('k', claim_kind, 'm', claimed_signed_minor, 'b', claimed_signed_base_agorot,
        'n', num_nonnulls(payment_run_id, payment_run_item_id, card_billing_cycle_id, acquirer_batch_id, treasury_transfer_id, statutory_payment_id,
                          check_id, journal_entry_id, masav_debit_run_id, masav_debit_run_item_id, loan_amortization_line_id, loan_id, payroll_batch_id)) AS v
      FROM ledger.bank_feed_tx_claims WHERE id = $1`, [claim])).toEqual({ k: 'LOAN_DRAWDOWN', m: 299_000, b: 299_000, n: 1 });
    // the same drawdown on a second (identical) bank line: one active owner per loan
    const twin = await feedLine(DB, A.f, { bank: A.f.bank.ils, amount: 299_000, dir: 'INFLOW', date: '2026-04-02' });
    await expectPgError(match(twin), { code: '23505' });
    // a client cannot write a drawdown claim directly
    await expectPgError(tier2((c) => c.query(`INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, loan_id, claimed_signed_minor, claimed_signed_base_agorot)
      VALUES ($1,$2,'LOAN_DRAWDOWN',$3,299000,299000)`, [A.f.tenantId, twin, loan])), { code: '42501' });
  });

  // ==========================================================================
  it('#34 (drawdown) EUR loan: principal carries the EUR amount at the value-date rate; the instalment relieves it at that carrying value with realised FX_DIFF; employee 3(ט) loan pays out; cutover loans cannot be drawn', async () => {
    const eur = await newLoan({ ccy: 'EUR', principal: 1_000_000, principalAcc: A.acc.loanEur!, feeAcc: A.acc.loanFee!, interestAcc: A.acc.interest!,
      bank: A.f.bank.eur, no: 'DD-EUR' });
    const e1 = await addLine(eur, 1, '2026-09-30', 500_000, 10_000);
    const e2 = await addLine(eur, 2, '2027-03-31', 500_000, 5_000);
    await expectPgError(drawdown(u3, eur, '2026-03-02', 1_000_000, 2_000), { code: '22023', msg: /R4D_LOAN_FX_RATE_REQUIRED/ });
    await expectPgError(drawdown(u3, eur, '2026-03-02', 1_000_000, 2_000, 3_900_000, 7), { code: '22023', msg: /R4D_LOAN_FX_RATE_REQUIRED/ });
    // EUR 10,000.00 at 3.9 (unit 1), fee EUR 20.00: principal 3,900,000; bank EUR 9,980.00 = 3,892,200; fee 7,800
    const je = await drawdown(u3, eur, '2026-03-02', 1_000_000, 2_000, 3_900_000, 1,
      await approveDrawdown(eur, '2026-03-02', 1_000_000, 2_000, 3_900_000, 1));
    expect(await jeLines(je)).toEqual([['1102', 'DEBIT', 3_892_200, 998_000], ['6935', 'DEBIT', 7_800, null], ['2325', 'CREDIT', 3_900_000, 1_000_000]]);
    // instalment 1 at 4.0: principal relieved at its 3.9 carrying value (1,950,000), FX loss 50,000; interest 40,000; bank 2,040,000
    const p1 = await payInstallment(e1, '2026-09-30', 500_000, 10_000, 4_000_000, 1);
    expect(await jeLines(p1)).toEqual([['2325', 'DEBIT', 1_950_000, 500_000], ['6915', 'DEBIT', 40_000, null],
      ['6210', 'DEBIT', 50_000, null], ['1102', 'CREDIT', 2_040_000, 510_000]]);
    // instalment 2 at 3.8: FX gain 50,000 (CREDIT)
    const p2 = await payInstallment(e2, '2027-03-31', 500_000, 5_000, 3_800_000, 1);
    expect(await jeLines(p2)).toEqual([['2325', 'DEBIT', 1_950_000, 500_000], ['6915', 'DEBIT', 19_000, null],
      ['6210', 'CREDIT', 50_000, null], ['1102', 'CREDIT', 1_919_000, 505_000]]);
    expect(await bal(A.acc.loanEur!)).toBe(0);

    // employee loan (3(ט)): the company pays out — DR loan asset / CR bank, matched to an OUTFLOW; no lender fee
    const emp = await newLoan({ kind: 'EMPLOYEE_LOAN_3T', principal: 120_000, principalAcc: A.acc.empLoan!, interestAcc: A.acc.empInt!, bank: A.f.bank.ils, no: 'DD-EMP' });
    await addLine(emp, 1, '2026-07-31', 60_000, 0);
    await addLine(emp, 2, '2026-08-31', 60_000, 0);
    await expectPgError(drawdown(u3, emp, '2026-06-15', 120_000, 100), { code: '22023', msg: /R4D_DRAWDOWN_ARGS: an employee loan/ });
    const jeEmp = await drawdown(u3, emp, '2026-06-15', 120_000, 0, null, null, await approveDrawdown(emp, '2026-06-15', 120_000, 0));
    expect(await jeLines(jeEmp)).toEqual([['1101', 'CREDIT', 120_000, null], ['1325', 'DEBIT', 120_000, null]]);
    const out = await feedLine(DB, A.f, { bank: A.f.bank.ils, amount: 120_000, dir: 'OUTFLOW', date: '2026-06-15' });
    const cl = await u1(async (c) => (await c.query<{ id: string }>(`SELECT ledger.match_loan_drawdown_bank_line($1,$2,$3) AS id`, [A.f.tenantId, emp, out])).rows[0]!.id);
    expect(await val(`SELECT claimed_signed_minor AS v FROM ledger.bank_feed_tx_claims WHERE id = $1`, [cl])).toBe('-120000');

    // a cutover loan (opening_remaining) was drawn before the books opened
    const cut = await newLoan({ principal: 50_000, opening: 50_000, principalAcc: A.acc.loanIls2!, interestAcc: A.acc.interest!, bank: A.f.bank.ils, no: 'DD-CUT' });
    await addLine(cut, 1, '2026-12-31', 50_000, 0);
    await expectPgError(drawdown(u3, cut, '2026-02-01', 50_000, 0), { code: '55000', msg: /R4D_LOAN_CUTOVER_NO_DRAWDOWN/ });
    // the pack gate: tier 2 cannot call the drawdown at all (either signature)
    await expectPgError(tier2((c) => c.query(`SELECT ledger.post_loan_drawdown($1,$2,'2026-02-01',50000,0,NULL,NULL)`, [A.f.tenantId, cut])), { code: '42501' });
    await expectPgError(tier2((c) => c.query(`SELECT ledger.post_loan_drawdown($1,$2,'2026-02-01',50000,0,NULL,NULL,$3)`, [A.f.tenantId, cut, randomUUID()])),
      { code: '42501' });
  });

  // ==========================================================================
  it('#36 (drawdown) cash flow: the drawn loan\'s PLANNED instalments are forecast once; READ COMMITTED race of two drawdowns of one loan: the second blocks on the loan and is refused', async () => {
    const loan = await newLoan({ principal: 200_000, principalAcc: A.acc.loanIls2!, feeAcc: A.acc.loanFee!, interestAcc: A.acc.interest!, bank: A.f.bank.ils, no: 'DD-RACE' });
    const ln = await addLine(loan, 1, '2026-11-30', 200_000, 4_000);
    const s1 = await openR3Session(DB, 'il_erp_tier3_post', A.f.tenantId, A.f.keys.u3);
    const s2 = await openR3Session(DB, 'il_erp_tier3_post', A.f.tenantId, A.f.keys.u3);
    // two separately approved drawdowns of the same loan (two previews, two console tokens)
    const tok1 = await approveDrawdown(loan, '2026-05-01', 200_000, 0);
    const tok2 = await approveDrawdown(loan, '2026-05-01', 200_000, 0);
    try {
      const sql = `SELECT ledger.post_loan_drawdown($1,$2,'2026-05-01',200000,0,NULL,NULL,$3) AS je`;
      await s1.client.query(sql, [A.f.tenantId, loan, tok1]);
      const p2 = s2.client.query(sql, [A.f.tenantId, loan, tok2]);
      await waitUntilBlocked(DB, s2.pid);
      await s1.client.query('COMMIT');
      await expectPgError(p2, { code: '55000', msg: /R4D_LOAN_ALREADY_DRAWN/ });
    } finally {
      await s2.client.query('ROLLBACK').catch(() => {});
      await s1.client.end(); await s2.client.end();
    }
    expect(await val(`SELECT count(*)::int AS v FROM ledger.journal_entries WHERE tenant_id = $1 AND external_ref = $2`, [A.f.tenantId, `LOANDRAW:${loan}`])).toBe(1);
    // the loser's token was not consumed (its transaction rolled back)
    expect(await val(`SELECT jsonb_agg(consumed_at IS NOT NULL ORDER BY array_position($1::uuid[], id)) AS v FROM ledger.approval_tokens WHERE id = ANY($1::uuid[])`,
      [[tok1, tok2]])).toEqual([true, false]);
    const cf = await u1(async (c) => (await c.query<{ id: string; v: string }>(
      `SELECT source_id AS id, signed_minor AS v FROM ledger.read_cashflow_forecast_lines($1,'2026-11-01','2026-11-30')
        WHERE source_kind = 'LOAN_LINE'`, [A.f.tenantId])).rows.map((r) => [r.id, Number(r.v)]));
    expect(cf.filter(([id]) => id === ln)).toEqual([[ln, -204_000]]);
  });

  // ==========================================================================
  it('0171 POST_LOAN_DRAWDOWN human approval: no token / unknown / wrong loan / changed payload / expired / replayed refused; an AGENT key cannot mint; author and requester cannot approve', async () => {
    const loan = await newLoan({ principal: 400_000, principalAcc: A.acc.loanIls2!, feeAcc: A.acc.loanFee!, interestAcc: A.acc.interest!, bank: A.f.bank.ils, no: 'DD-APPR' });
    await addLine(loan, 1, '2026-12-15', 400_000, 8_000);
    const other = await newLoan({ principal: 250_000, principalAcc: A.acc.loanIls2!, feeAcc: A.acc.loanFee!, interestAcc: A.acc.interest!, bank: A.f.bank.ils, no: 'DD-APPR-B' });
    await addLine(other, 1, '2026-12-20', 250_000, 5_000);
    const args = [loan, '2026-06-01', 400_000, 2_000] as const;

    // no token: refused for every caller and on both signatures, before anything is read or locked
    const noTok = { code: 'L5403', msg: /^APPROVAL_TOKEN_REQUIRED/ };
    await expectPgError(u3((c) => c.query(`SELECT ledger.post_loan_drawdown($1,$2,$3,$4,$5,NULL,NULL)`, [A.f.tenantId, ...args])), noTok);
    await expectPgError(drawdown(u3, ...args, null, null, null), noTok);
    await expectPgError(asAgent('il_erp_tier3_post', (c) => c.query(`SELECT ledger.post_loan_drawdown($1,$2,$3,$4,$5,NULL,NULL)`, [A.f.tenantId, ...args])), noTok);
    await expectPgError(asAgent('il_erp_tier3_post', (c) => c.query(`SELECT ledger.post_loan_drawdown($1,$2,$3,$4,$5,NULL,NULL,NULL)`, [A.f.tenantId, ...args])), noTok);
    // an id that is no console-minted token
    await expectPgError(drawdown(u3, ...args), { code: 'L5403', msg: /^APPROVAL_TOKEN_INVALID/ });
    // a legacy (non-console) token row of the same action and target is not an approval either
    const legacy = await t3(DB, A.f, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
       VALUES ($1,'POST_LOAN_DRAWDOWN',$2,$3,$4, now() + INTERVAL '10 minutes') RETURNING id`, [A.f.tenantId, loan, sha('legacy'), A.f.u3Id])).rows[0]!.id,
      A.f.keys.u3);
    await expectPgError(drawdown(u3, ...args, null, null, legacy), { code: 'L5403', msg: /^APPROVAL_TOKEN_INVALID/ });

    // the AGENT key cannot mint: the tier role has no EXECUTE, and the function refuses an API-key context
    const pv = await previewDrawdown(...args);
    expect(pv.target_revision).toBe(0);
    await expectPgError(asAgent('il_erp_tier3_post', (c) => c.query(`SELECT ledger.mint_approval_token($1)`, [pv.preview_id])), { code: '42501' });
    await expectPgError(asAgent('il_erp_gateway', (c) => c.query(`SELECT ledger.mint_approval_token($1)`, [pv.preview_id])),
      { code: 'L5403', msg: /^APPROVAL_MINT_CONSOLE_ONLY/ });
    // neither the loan author (owner) nor the requester (u3) may approve (DUAL control)
    for (const user of [A.f.ownerId, A.f.u3Id]) {
      const s = await createConsoleSession(DB, l5env(), user);
      await expectPgError(consoleMint(pv.preview_id, s.id), { code: 'L5403', msg: /^APPROVAL_DUAL_CONTROL_VIOLATION/ });
    }
    const tok = await consoleMint(pv.preview_id);

    // wrong loan: a token approved for `loan` does not open `other`
    await expectPgError(drawdown(u3, other, '2026-06-01', 250_000, 0, null, null, tok), { code: 'L5403', msg: /^APPROVAL_TOKEN_SCOPE_MISMATCH/ });
    // other arguments than the approved ones (fee) and a loan-card edit that keeps the revision
    await expectPgError(drawdown(u3, loan, '2026-06-01', 400_000, 3_000, null, null, tok), { code: 'L5409', msg: /^APPROVAL_PAYLOAD_MISMATCH/ });
    await tier2((c) => c.query(`UPDATE ledger.loans SET lender_name = 'מלווה אחר סינתטי' WHERE id = $1`, [loan]));
    try {
      await expectPgError(drawdown(u3, ...args, null, null, tok), { code: 'L5409', msg: /^APPROVAL_PAYLOAD_MISMATCH/ });
    } finally {
      await tier2((c) => c.query(`UPDATE ledger.loans SET lender_name = 'מלווה סינתטי' WHERE id = $1`, [loan]));
    }
    // expired: minted 20 minutes ago from a fresh preview, expired 6 minutes ago
    const pvOld = await previewDrawdown(...args);
    const expired = await admin(async (c) => {
      await c.query(`SELECT * FROM ledger.begin_request('CONSOLE_SESSION', $1, $2, 'CONSOLE', NULL, NULL, '127.0.0.1'::inet)`, [L5.session, randomUUID()]);
      await c.query('SET LOCAL ROLE il_erp_guard');
      return (await c.query<{ id: string }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, created_at, expires_at, preview_id,
           target_revision, requested_by, approved_via_console_session_id, approval_mode, mfa_challenge_sha256)
         SELECT tenant_id, action_type, target_id, payload_sha256, $2, now() - interval '20 minutes', now() - interval '6 minutes', id,
                target_revision, requested_by, $3, 'DUAL', $4 FROM ledger.approval_previews WHERE id = $1 RETURNING id`,
        [pvOld.preview_id, L5.approver, L5.session, sha('expired')])).rows[0]!.id;
    });
    await expectPgError(drawdown(u3, ...args, null, null, expired), { code: 'L5403', msg: /^APPROVAL_TOKEN_EXPIRED/ });
    // nothing above consumed the token or touched the loan
    expect(await val(`SELECT jsonb_build_object('c', (SELECT consumed_at FROM ledger.approval_tokens WHERE id = $2), 'o', origination_je_id) AS v
      FROM ledger.loans WHERE id = $1`, [loan, tok])).toEqual({ c: null, o: null });

    // the approved drawdown posts once
    const je = await drawdown(u3, ...args, null, null, tok);
    expect(await val(`SELECT origination_je_id AS v FROM ledger.loans WHERE id = $1`, [loan])).toBe(je);
    // replay: the consumed token is refused on another, still undrawn loan (replay is checked before scope)
    await expectPgError(drawdown(u3, other, '2026-06-01', 250_000, 0, null, null, tok), { code: 'L5409', msg: /^APPROVAL_TOKEN_REPLAYED/ });
    expect(await val(`SELECT origination_je_id AS v FROM ledger.loans WHERE id = $1`, [other])).toBeNull();
  });
});
