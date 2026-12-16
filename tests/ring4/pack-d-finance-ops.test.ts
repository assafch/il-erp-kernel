// Ring 4 Pack D (PACK_FINANCE_OPS) hostile torture tests on real PostgreSQL 16 — 100% synthetic data.
// #34 FX / CPI loans + current maturities, #35 loan & payroll bank claims (split, cap race, cancel block),
// #36 multi-currency cashflow without double counting, #37 deferrals (net cap, one per source, accelerate),
// #38 multi-batch payroll + Form 102 PAYROLL + reversal, #41 (Pack D part) cutover 0.00 gap,
// #45 REG-13 payroll normaliser for the 7 vendors / 5 formats + side-aware reconciliation + 15/16/19 due dates.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { Client } from 'pg';
import { BizFixture, extendForBusiness, feedLine } from '../ring3/business-harness.js';
import { openR3Session, waitUntilBlocked } from '../ring3/db-harness.js';
import {
  adminDbUrl,
  createFreshTestDatabase,
  disablePack,
  dropTestDatabase,
  enablePack,
  expectPgError,
  Ring4TenantFixture,
  seedRing4Tenant,
  t3,
  withRole,
} from './db-harness.js';

const DB = 'il_erp_ring4_pack_d_test';

type AccKey = 'deferredRev' | 'dim' | 'empLoan' | 'empLoanId' | 'empLoanInt' | 'insurance' | 'interest' | 'linkage' | 'loan' | 'loanEur' | 'loanFee' | 'loanIls' | 'loanIlsCur' | 'niExp' | 'otherDed' | 'penExp' | 'penPay' | 'prepaid' | 'rent' | 'serviceRev' | 'sevExp' | 'sevPay' | 'ssPay' | 'studyExp' | 'studyPay' | 'taxPay';
/** Accounts a test tenant adds (each tenant fills only the keys it uses). */
type Acc = Record<AccKey, string>;
interface Env {
  f: Ring4TenantFixture;
  biz: BizFixture;
  acc: Acc;
}
let A: Env; // SANDBOX: loans (#34 #35-loan #36), deferrals (#37)
let B: Env; // LIVE:    payroll (#35-payroll #38 #45)
let C: Env; // SANDBOX: cutover (#41 Pack D part), never sealed before the test

// ---------------------------------------------------------------------------- helpers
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
const u1 = <T>(e: Env, fn: (c: Client) => Promise<T>) => t3(DB, e.f, fn);
const tier2 = <T>(e: Env, fn: (c: Client) => Promise<T>) => withRole(DB, 'il_erp_tier2_draft', e.f.tenantId, fn);
const q1 = async <R>(e: Env, sql: string, args: unknown[]) => u1(e, async (c) => (await c.query(sql, args)).rows[0] as R);
const val = async (e: Env, sql: string, args: unknown[]) => admin(async (c) => (await c.query(sql, args)).rows[0]?.v, e.f.tenantId);

/** U3 signs a C/D token over the server's digest of the target state + call params; U1 then acts. */
async function mint(e: Env, action: string, target: string, params: Record<string, unknown> = {}): Promise<string> {
  return t3(DB, e.f, async (c) => {
    const p = (await c.query<{ p: Buffer }>(`SELECT ledger.pack_cd_token_payload($1,$2,$3,$4::jsonb) AS p`,
      [e.f.tenantId, action, target, JSON.stringify(params)])).rows[0]!.p;
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
       VALUES ($1,$2,$3,$4,$5, now() + INTERVAL '1 hour') RETURNING id`, [e.f.tenantId, action, target, p, e.f.u3Id])).rows[0]!.id;
  }, e.f.keys.u3);
}

async function addAccounts(f: Ring4TenantFixture, rows: Array<[key: AccKey, no: string, name: string, cls: string, role: string | null, manual: boolean, ccy?: string]>) {
  return admin(async (c) => {
    const out = {} as Acc;
    for (const [key, no, name, cls, role, manual, ccy] of rows) {
      out[key] = (await c.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind, system_role,
           trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting)
         VALUES ($1,$2,$3,$4,$5,'GENERAL',$6,'300','מימון ושכר סינתטי',$7,false,$8) RETURNING id`,
        [f.tenantId, no, name, cls, cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT', role, ccy ?? 'ILS', manual])).rows[0]!.id;
    }
    return out;
  }, f.tenantId);
}

/** Debit-positive POSTED balance of an account (optionally up to a date). */
const bal = (e: Env, account: string, upTo = '2099-12-31') => val(e,
  `SELECT COALESCE(sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END), 0)::bigint AS v
     FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
    WHERE jl.tenant_id = $1 AND jl.account_id = $2 AND je.status = 'POSTED' AND je.posting_date <= $3`,
  [e.f.tenantId, account, upTo]).then(Number);

/** The lines of one entry as [account_no, side, base, fx] sorted by line_no. */
const jeLines = (e: Env, je: string) => admin(async (c) => (await c.query<{ no: string; side: string; amt: string; fx: string | null }>(
  `SELECT a.account_no AS no, jl.side, jl.base_amount_agorot AS amt, jl.fx_amount_minor AS fx
     FROM ledger.journal_lines jl JOIN ledger.gl_accounts a ON a.tenant_id = jl.tenant_id AND a.id = jl.account_id
    WHERE jl.tenant_id = $1 AND jl.journal_entry_id = $2 ORDER BY jl.line_no`, [e.f.tenantId, je])).rows
  .map((r) => [r.no, r.side, Number(r.amt), r.fx === null ? null : Number(r.fx)]), e.f.tenantId);

async function openingBatch(e: Env): Promise<(lines: Array<[string, 'DEBIT' | 'CREDIT', number, ({ ccy: string; fx: number; rate: number })?]>) => Promise<unknown>> {
  const batch = await admin(async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
     VALUES ($1,'LEGACY_131','opening-d.zip',$2,'UTF8',$3) RETURNING id`, [e.f.tenantId, crypto.randomBytes(32), e.f.ownerId])).rows[0]!.id, e.f.tenantId);
  return (lines) => admin((c) => c.query(
    `SELECT * FROM ledger.import_journal_entry($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7)`,
    [e.f.tenantId, batch, e.f.fy2026Id, e.f.periods2026[0], JSON.stringify({ posting_date: '2026-01-01', entry_mode: 'GENERAL', description: 'יתרות פתיחה סינתטיות' }),
     JSON.stringify(lines.map(([a, s, v, fx], i) => ({ line_no: i + 1, account_id: a, side: s, base_amount_agorot: v,
       ...(fx ? { fx_currency_code: fx.ccy, fx_amount_minor: fx.fx, fx_rate_micros: fx.rate } : {}) }))), e.f.ownerId]), e.f.tenantId);
}

let loanSeq = 0;
async function newLoan(e: Env, o: { kind?: string; ccy?: string; principal: number; opening?: number | null; acc: [string, string | null, string, string | null, string | null];
  linkage: string; bank?: string | null; start?: string; no?: string }): Promise<string> {
  return tier2(e, async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.loans (tenant_id, loan_no, loan_kind, loan_name, lender_name, bank_account_id, currency_code, principal_original_minor,
       opening_remaining_principal_minor, principal_gl_account_id, short_term_maturity_gl_account_id, interest_expense_gl_account_id,
       linkage_income_gl_account_id, fee_gl_account_id, linkage_type, start_date, maturity_date, created_by)
     VALUES ($1,$2,$3,'הלוואה סינתטית','בנק סינתטי',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'2030-12-31',$15) RETURNING id`,
    [e.f.tenantId, o.no ?? `LN-${++loanSeq}`, o.kind ?? 'BANK_LOAN', o.bank ?? null, o.ccy ?? 'ILS', o.principal, o.opening ?? null,
     ...o.acc, o.linkage, o.start ?? '2025-01-01', e.f.ownerId])).rows[0]!.id);
}
const addLine = (e: Env, loan: string, no: number, due: string, p: number, i: number, l = 0, fee = 0) => tier2(e, async (c) =>
  (await c.query<{ id: string }>(
    `INSERT INTO ledger.loan_amortization_lines (tenant_id, loan_id, installment_no, due_date, principal_minor, interest_minor, linkage_diff_minor, fee_minor)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`, [e.f.tenantId, loan, no, due, p, i, l, fee])).rows[0]!.id);

async function payInstallment(e: Env, line: string, date: string, p: number, i: number, l: number, fee: number, rate: number | null, unit: number | null) {
  const params = { payment_date: date, actual_principal_minor: p, actual_interest_minor: i, actual_linkage_diff_minor: l,
    actual_fee_minor: fee, fx_rate_micros: rate, fx_rate_unit: unit };
  const tok = await mint(e, 'POST_LOAN_INSTALLMENT', line, params);
  return (await q1<{ je: string }>(e, `SELECT ledger.post_loan_installment($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS je`,
    [e.f.tenantId, line, date, p, i, l, fee, rate, unit, tok])).je;
}

let docSeq = 0;
async function doc(e: Env, o: { type: '700' | '305' | '710' | '330'; net: number; vat: number; date: string; rule: string; override?: string | null }) {
  const seq = ++docSeq;
  const m = Number(o.date.slice(5, 7));
  const fp = o.date.startsWith('2027') ? e.biz.periods2027[m]! : e.f.periods2026[m]!;
  const supplier = o.type === '700' || o.type === '710';
  return u1(e, async (c) => {
    const d = (await c.query<{ id: string }>(
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, supplier_id, customer_id, supplier_doc_no, doc_date,
         posting_date, value_date, vat_period_id, currency_code, amount_before_discount_agorot, doc_discount_agorot,
         rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
       VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$7,$7,$8,'ILS',$9,0,0,$9,$10,$11,0,$12) RETURNING id`,
      [e.f.tenantId, o.type, e.f.series[o.type] ?? null, supplier ? e.f.suppliers.local1 : null, supplier ? null : e.f.customers.b2b1,
       supplier ? `SYN-D-${seq}` : null, o.date, fp, o.net, o.vat, o.net + o.vat, e.f.ownerId])).rows[0]!.id;
    const l = (await c.query<{ id: string }>(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
         gl_account_override_id)
       VALUES ($1,$2,1,'2','שירות שנתי סינתטי',10000,$3,0,$4,$5,$6,$7,$8) RETURNING id`,
      [e.f.tenantId, d, o.net * 10_000, o.net, o.rule, o.vat === 0 ? 0 : 1800, o.vat, o.override ?? null])).rows[0]!.id;
    await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [e.f.tenantId, d, e.f.ownerId]);
    return { doc: d, line: l };
  });
}

let schedSeq = 0;
const newSchedule = (e: Env, o: { kind: 'PREPAID_EXPENSE' | 'DEFERRED_REVENUE'; total: number; from: string; to: string; n: number; bs: string; pnl: string;
  doc?: string | null; line?: string | null; cutover?: boolean; recognized?: number; no?: string }) => tier2(e, async (c) =>
  (await c.query<{ id: string }>(
    `INSERT INTO ledger.deferral_schedules (tenant_id, schedule_no, deferral_kind, is_opening_cutover, source_document_id, source_document_line_id,
       balance_sheet_gl_account_id, pnl_gl_account_id, total_amount_agorot, opening_recognized_agorot, start_date, end_date, periods_count, created_by)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id`,
    [e.f.tenantId, o.no ?? `DF-${++schedSeq}`, o.kind, o.cutover ?? false, o.doc ?? null, o.line ?? null, o.bs, o.pnl, o.total, o.recognized ?? 0,
     o.from, o.to, o.n, e.f.ownerId])).rows[0]!.id);
const schedLines = (e: Env, s: string) => admin(async (c) => (await c.query<{ id: string; seq: number; amt: string; fp: string | null; d: string; status: string }>(
  `SELECT id, line_seq AS seq, amount_agorot AS amt, fiscal_period_id AS fp, to_char(recognition_date,'YYYY-MM-DD') AS d, status
     FROM ledger.deferral_schedule_lines WHERE tenant_id = $1 AND deferral_schedule_id = $2 ORDER BY line_seq`, [e.f.tenantId, s])).rows, e.f.tenantId);
async function postDeferral(e: Env, line: string) {
  const tok = await mint(e, 'POST_DEFERRAL_LINE', line);
  return (await q1<{ je: string }>(e, `SELECT ledger.post_deferral_line($1,$2,$3) AS je`, [e.f.tenantId, line, tok])).je;
}

// ---- payroll
type Comp = 'GROSS_WAGES' | 'NET_WAGES' | 'EMPLOYER_NI' | 'EMPLOYEE_NI' | 'EMPLOYEE_HEALTH' | 'INCOME_TAX_102' | 'EMPLOYER_PENSION'
  | 'EMPLOYEE_PENSION' | 'EMPLOYER_SEVERANCE' | 'EMPLOYEE_STUDY_FUND' | 'EMPLOYER_STUDY_FUND' | 'EMPLOYEE_LOAN_3T' | 'OTHER_DEDUCTION';
interface Header { gross: number; erNi: number; eeNi: number; health: number; tax: number; erPen: number; eePen: number; sev: number; eeStudy: number;
  erStudy: number; loan: number; other: number; net: number }
let batchSeq = 0;
async function newBatch(e: Env, y: number, m: number, kind: string, h: Header, seq = 1): Promise<string> {
  return tier2(e, async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.payroll_batches (tenant_id, fiscal_period_id, payroll_year, payroll_month, batch_kind, batch_seq, source_payroll_system,
       employee_count, gross_wages_agorot, employer_ni_agorot, employee_ni_agorot, employee_health_agorot, employee_income_tax_102_agorot,
       employer_pension_agorot, employee_pension_agorot, employer_severance_agorot, employee_study_fund_agorot, employer_study_fund_agorot,
       employee_loan_3t_agorot, other_deductions_agorot, other_deductions_gl_account_id, net_wages_payable_agorot, file_sha256, created_by)
     VALUES ($1,$2,$3,$4,$5,$6,'SYN',2,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22) RETURNING id`,
    [e.f.tenantId, y === 2027 ? e.biz.periods2027[m] : e.f.periods2026[m], y, m, kind, seq, h.gross, h.erNi, h.eeNi, h.health, h.tax, h.erPen, h.eePen,
     h.sev, h.eeStudy, h.erStudy, h.loan, h.other, h.other === 0 ? null : e.acc.otherDed, h.net,
     crypto.createHash('sha256').update(`batch|${++batchSeq}|${e.f.tenantId}`).digest(), e.f.operatorId])).rows[0]!.id);
}
/** Side-aware lines for a header (employer contributions: expense DEBIT + liability CREDIT). */
function linesFor(e: Env, h: Header, o: { dim?: string; loan?: string } = {}) {
  const L: Array<Record<string, unknown>> = [];
  const add = (comp: Comp, acct: string, side: 'DEBIT' | 'CREDIT', amt: number, extra: Record<string, unknown> = {}) => {
    if (amt !== 0) L.push({ payroll_component: comp, gl_account_id: acct, side, amount_agorot: amt, ...extra });
  };
  add('GROSS_WAGES', e.f.r4Accounts.payrollWagesExpense, 'DEBIT', h.gross, o.dim ? { dimension_value_id: o.dim } : {});
  add('EMPLOYER_NI', e.acc.niExp, 'DEBIT', h.erNi, o.dim ? { dimension_value_id: o.dim } : {}); add('EMPLOYER_NI', e.acc.ssPay, 'CREDIT', h.erNi);
  add('EMPLOYEE_NI', e.acc.ssPay, 'CREDIT', h.eeNi);
  add('EMPLOYEE_HEALTH', e.acc.ssPay, 'CREDIT', h.health);
  add('INCOME_TAX_102', e.acc.taxPay, 'CREDIT', h.tax);
  add('EMPLOYER_PENSION', e.acc.penExp, 'DEBIT', h.erPen); add('EMPLOYER_PENSION', e.acc.penPay, 'CREDIT', h.erPen);
  add('EMPLOYEE_PENSION', e.acc.penPay, 'CREDIT', h.eePen);
  add('EMPLOYER_SEVERANCE', e.acc.sevExp, 'DEBIT', h.sev); add('EMPLOYER_SEVERANCE', e.acc.sevPay, 'CREDIT', h.sev);
  add('EMPLOYEE_STUDY_FUND', e.acc.studyPay, 'CREDIT', h.eeStudy);
  add('EMPLOYER_STUDY_FUND', e.acc.studyExp, 'DEBIT', h.erStudy); add('EMPLOYER_STUDY_FUND', e.acc.studyPay, 'CREDIT', h.erStudy);
  if (h.loan) add('EMPLOYEE_LOAN_3T', e.acc.empLoan, 'CREDIT', h.loan, { employee_loan_id: o.loan });
  if (h.other) add('OTHER_DEDUCTION', e.acc.otherDed, h.other > 0 ? 'CREDIT' : 'DEBIT', Math.abs(h.other));
  add('NET_WAGES', e.f.r4Accounts.payrollWagesPayable, 'CREDIT', h.net);
  return L;
}
const setLines = (e: Env, batch: string, lines: unknown[]) =>
  q1<{ n: number }>(e, `SELECT ledger.set_payroll_batch_lines($1,$2,$3::jsonb) AS n`, [e.f.tenantId, batch, JSON.stringify(lines)]);
async function postBatch(e: Env, batch: string) {
  const tok = await mint(e, 'POST_PAYROLL_BATCH', batch);
  return (await q1<{ je: string }>(e, `SELECT ledger.post_payroll_batch($1,$2,$3) AS je`, [e.f.tenantId, batch, tok])).je;
}

// ---------------------------------------------------------------------------- fixture
describe('Ring 4 Pack D (PACK_FINANCE_OPS) torture', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    const seed = async (vat: string, file: string, name: string, environment: 'LIVE' | 'SANDBOX'): Promise<Env> => {
      const f = await seedRing4Tenant(DB, { environment, vatId: vat, deductionsFileNo: file, legalName: name });
      const biz = await extendForBusiness(DB, f);
      await enablePack(DB, f, 'PACK_FINANCE_OPS');
      return { f, biz, acc: {} as Acc };
    };
    A = await seed('510000045', '910000041', 'חברת מימון סינתטית א בע"מ', 'SANDBOX');
    B = await seed('510000052', '910000058', 'חברת שכר סינתטית ב בע"מ', 'LIVE');
    C = await seed('510000060', '910000066', 'חברת מעבר סינתטית ג בע"מ', 'SANDBOX');
    A.acc = await addAccounts(A.f, [
      ['loanIls', '2330', 'הלוואת מדד סינתטית', 'LIABILITY', null, false],
      ['loanIlsCur', '2331', 'חלויות שוטפות מדד', 'LIABILITY', null, false],
      ['loanEur', '2320', 'הלוואת יורו סינתטית', 'LIABILITY', null, false, 'EUR'],
      ['interest', '6910', 'הוצאות ריבית', 'EXPENSE', null, false],
      ['linkage', '6920', 'הפרשי הצמדה', 'EXPENSE', null, false],
      ['loanFee', '6930', 'עמלות הלוואה', 'EXPENSE', null, false],
      ['prepaid', '1250', 'הוצאות מראש', 'ASSET', null, true],
      ['insurance', '6950', 'ביטוח', 'EXPENSE', null, true],
      ['deferredRev', '2450', 'הכנסות מראש', 'LIABILITY', null, true],
      ['serviceRev', '4150', 'הכנסות שירות', 'REVENUE', null, true],
    ]);
    B.acc = await addAccounts(B.f, [
      ['ssPay', '2120', 'ביטוח לאומי לשלם', 'LIABILITY', 'SOCIAL_SECURITY_PAYABLE', false],
      ['taxPay', '2130', 'ניכויים 102 לשלם', 'LIABILITY', 'PAYROLL_TAX_102_PAYABLE', false],
      ['penPay', '2140', 'קופות גמל לשלם', 'LIABILITY', 'PAYROLL_PENSION_PAYABLE', false],
      ['sevPay', '2145', 'פיצויים לשלם', 'LIABILITY', 'PAYROLL_SEVERANCE_PAYABLE', false],
      ['studyPay', '2150', 'קרן השתלמות לשלם', 'LIABILITY', 'PAYROLL_STUDY_FUND_PAYABLE', false],
      ['otherDed', '2160', 'ניכויים אחרים', 'LIABILITY', 'PAYROLL_OTHER_DEDUCTIONS_CLEARING', false],
      ['empLoan', '1320', 'הלוואות לעובדים', 'ASSET', null, false],
      ['empLoanInt', '4910', 'ריבית מעובדים', 'REVENUE', null, false],
      ['niExp', '5120', 'ביטוח לאומי מעביד', 'EXPENSE', 'PAYROLL_EMPLOYER_NI_EXPENSE', false],
      ['penExp', '5130', 'פנסיה מעביד', 'EXPENSE', 'PAYROLL_PENSION_EXPENSE', false],
      ['sevExp', '5140', 'פיצויים מעביד', 'EXPENSE', 'PAYROLL_SEVERANCE_EXPENSE', false],
      ['studyExp', '5150', 'קה"ש מעביד', 'EXPENSE', 'PAYROLL_STUDY_FUND_EXPENSE', false],
    ]);
    C.acc = await addAccounts(C.f, [
      ['loan', '2340', 'הלוואה פתיחה', 'LIABILITY', null, false],
      ['interest', '6911', 'ריבית', 'EXPENSE', null, false],
      ['prepaid', '1260', 'הוצאות מראש פתיחה', 'ASSET', null, false],
      ['rent', '6960', 'שכירות', 'EXPENSE', null, false],
      // BH-102 (0871): the seal of a PACK_FINANCE_OPS tenant needs every payroll payable role
      ['ssPay', '2120', 'ביטוח לאומי לשלם', 'LIABILITY', 'SOCIAL_SECURITY_PAYABLE', false],
      ['taxPay', '2130', 'ניכויים 102 לשלם', 'LIABILITY', 'PAYROLL_TAX_102_PAYABLE', false],
      ['penPay', '2140', 'קופות גמל לשלם', 'LIABILITY', 'PAYROLL_PENSION_PAYABLE', false],
      ['sevPay', '2145', 'פיצויים לשלם', 'LIABILITY', 'PAYROLL_SEVERANCE_PAYABLE', false],
      ['studyPay', '2150', 'קרן השתלמות לשלם', 'LIABILITY', 'PAYROLL_STUDY_FUND_PAYABLE', false],
    ]);
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  // ==========================================================================
  it('#34 FX (EUR) loan at the payment rate with realised FX_DIFF (units 1 and 100, loss and gain), CPI loan with a negative linkage CREDIT, current maturities reversed on 01.01, principal cap', async () => {
    const e = A;
    const opening = await openingBatch(e);
    // OPENING_800: EUR 10,000.00 borrowed at 3.90 => 3,900,000 agorot; CPI loan 500,000 agorot
    await opening([[e.acc.loanEur, 'CREDIT', 3_900_000, { ccy: 'EUR', fx: 1_000_000, rate: 3_900_000 }],
                   [e.acc.loanIls, 'CREDIT', 500_000], [e.f.accounts.retainedEarnings, 'DEBIT', 4_400_000]]);
    const eur = await newLoan(e, { ccy: 'EUR', principal: 1_000_000, opening: 1_000_000, linkage: 'UNLINKED_PRIME', bank: e.f.bank.eur,
      acc: [e.acc.loanEur, null, e.acc.interest, null, e.acc.loanFee], no: 'EUR-1' });
    const e1 = await addLine(e, eur, 1, '2026-03-31', 250_000, 5_000);
    const e2 = await addLine(e, eur, 2, '2026-06-30', 250_000, 3_750);
    const e3 = await addLine(e, eur, 3, '2026-09-30', 250_000, 2_500);
    const e4 = await addLine(e, eur, 4, '2026-12-31', 250_000, 1_250);
    // a linkage difference on an unlinked loan is refused
    await expectPgError(addLine(e, eur, 9, '2027-03-31', 0, 100, -1), { code: '23514', msg: /R4D_LOAN_LINKAGE_NOT_LINKED/ });
    // an FX instalment needs its payment rate
    await expectPgError(q1(e, `SELECT ledger.post_loan_installment($1,$2,'2026-03-31',250000,5000,0,0,NULL,NULL,NULL)`, [e.f.tenantId, e1]),
      { code: '22023', msg: /R4D_LOAN_FX_RATE_REQUIRED/ });
    // out of order
    await expectPgError(payInstallment(e, e2, '2026-03-31', 250_000, 3_750, 0, 0, 4_000_000, 1), { code: '55000', msg: /R4D_LOAN_INSTALLMENT_ORDER/ });

    // instalment 1 at 4.000000 (unit 1): bank 255,000 c => 1,020,000; interest 20,000; principal carried at 3.90 = 975,000; FX loss 25,000
    const je1 = await payInstallment(e, e1, '2026-03-31', 250_000, 5_000, 0, 0, 4_000_000, 1);
    expect(await jeLines(e, je1)).toEqual([['2320', 'DEBIT', 975_000, 250_000], ['6910', 'DEBIT', 20_000, null],
      ['6210', 'DEBIT', 25_000, null], ['1102', 'CREDIT', 1_020_000, 255_000]].map((r) => r));
    // instalment 2 at 395.000000 per 100 EUR (unit 100): bank 253,750 c => 1,002,312.5 -> 1,002,313 (half up); interest 14,812.5 -> 14,813
    // principal at payment rate 987,500, carrying 975,000 => loss 12,500 (the rounding agora stays inside the bank/interest pair)
    const je2 = await payInstallment(e, e2, '2026-06-30', 250_000, 3_750, 0, 0, 395_000_000, 100);
    expect(await jeLines(e, je2)).toEqual([['2320', 'DEBIT', 975_000, 250_000], ['6910', 'DEBIT', 14_813, null],
      ['6210', 'DEBIT', 12_500, null], ['1102', 'CREDIT', 1_002_313, 253_750]]);
    // instalment 3 at 3.80 (unit 1): bank 252,500 c => 959,500; interest 9,500; principal 950,000 vs carrying 975,000 => FX GAIN 25,000 (CREDIT)
    const je3 = await payInstallment(e, e3, '2026-09-30', 250_000, 2_500, 0, 0, 3_800_000, 1);
    expect(await jeLines(e, je3)).toEqual([['2320', 'DEBIT', 975_000, 250_000], ['6910', 'DEBIT', 9_500, null],
      ['6210', 'CREDIT', 25_000, null], ['1102', 'CREDIT', 959_500, 252_500]]);
    const row = await val(e, `SELECT jsonb_build_object('st', status, 'fx', fx_diff_agorot, 'unit', fx_rate_unit, 'pb', principal_base_agorot) AS v
      FROM ledger.loan_amortization_lines WHERE tenant_id = $1 AND id = $2`, [e.f.tenantId, e2]);
    expect(row).toEqual({ st: 'POSTED', fx: 12_500, unit: 100, pb: 987_500 });
    expect(await bal(e, e.acc.loanEur)).toBe(-(3_900_000 - 3 * 975_000));
    // instalment 4 at 3,950.000000 per 1000 EUR (unit 1000): bank 251,250 c => 992,437.5 -> 992,438; interest 4,937.5 -> 4,938;
    // principal 987,500 vs the last 975,000 carried => loss 12,500; the loan is paid off and its EUR account is flat
    const je4 = await payInstallment(e, e4, '2026-12-31', 250_000, 1_250, 0, 0, 3_950_000_000, 1000);
    expect(await jeLines(e, je4)).toEqual([['2320', 'DEBIT', 975_000, 250_000], ['6910', 'DEBIT', 4_938, null],
      ['6210', 'DEBIT', 12_500, null], ['1102', 'CREDIT', 992_438, 251_250]]);
    expect(await bal(e, e.acc.loanEur)).toBe(0);
    expect(await val(e, `SELECT status AS v FROM ledger.loans WHERE id = $1`, [eur])).toBe('PAID_OFF');
    // a posted instalment is frozen
    // even the ledger owner cannot rewrite a posted instalment
    await expectPgError(admin(async (c) => { await c.query('SET LOCAL ROLE il_erp_guard'); return c.query(`UPDATE ledger.loan_amortization_lines SET principal_minor = 1 WHERE id = $1`, [e1]); }, e.f.tenantId),
      { code: '55000', msg: /R4D_LOAN_LINE_FROZEN/ });
    await expectPgError(tier2(e, (c) => c.query(`UPDATE ledger.loan_amortization_lines SET status = 'POSTED' WHERE id = $1`, [e3])),
      { code: '42501', msg: /R4D_LOAN_LINE_STATE_RPC_ONLY/ });

    // CPI loan: linkage difference -1,500 => CREDIT linkage (every line positive under sign_mode POSITIVE)
    const cpi = await newLoan(e, { principal: 500_000, opening: 500_000, linkage: 'CPI_LINKED', bank: e.f.bank.ils,
      acc: [e.acc.loanIls, e.acc.loanIlsCur, e.acc.interest, e.acc.linkage, null], no: 'CPI-1' });
    const c1 = await addLine(e, cpi, 1, '2026-02-28', 100_000, 2_000, -1_500);
    await addLine(e, cpi, 2, '2026-08-31', 100_000, 1_600);
    await addLine(e, cpi, 3, '2027-02-28', 100_000, 1_200);
    await addLine(e, cpi, 4, '2027-08-31', 100_000, 800);
    await addLine(e, cpi, 5, '2028-02-29', 100_000, 400);
    // SUM(principal) 500,001 > 500,000
    await expectPgError(addLine(e, cpi, 6, '2028-08-31', 1, 0), { code: '23514', msg: /R4D_LOAN_PRINCIPAL_EXCEEDS_ORIGINAL: schedule principal 500001 exceeds the loan's 500000/ });
    const jc1 = await payInstallment(e, c1, '2026-02-28', 100_000, 2_000, -1_500, 0, null, null);
    expect(await jeLines(e, jc1)).toEqual([['2330', 'DEBIT', 100_000, null], ['6910', 'DEBIT', 2_000, null],
      ['6920', 'CREDIT', 1_500, null], ['1101', 'CREDIT', 100_500, null]]);
    expect(await val(e, `SELECT sign_mode AS v FROM ledger.journal_entries WHERE id = $1`, [jc1])).toBe('POSITIVE');

    // current maturities: 31.12.2026 moves the 2027 principal (200,000) to 2331; STORNO on 01.01.2027
    const r = await q1<{ reclass_je_id: string; storno_je_id: string }>(e,
      `SELECT * FROM ledger.post_loan_current_portion_reclass($1,$2)`, [e.f.tenantId, e.f.fy2026Id]);
    expect(await jeLines(e, r.reclass_je_id)).toEqual([['2330', 'DEBIT', 200_000, null], ['2331', 'CREDIT', 200_000, null]]);
    const st = await val(e, `SELECT jsonb_build_object('d', to_char(posting_date,'YYYY-MM-DD'), 'm', entry_mode) AS v FROM ledger.journal_entries WHERE id = $1`, [r.storno_je_id]);
    expect(st.d).toBe('2027-01-01');
    expect(await bal(e, e.acc.loanIlsCur, '2026-12-31')).toBe(-200_000);
    expect(await bal(e, e.acc.loanIlsCur, '2027-01-01')).toBe(0);
    expect(await bal(e, e.acc.loanIls, '2026-12-31')).toBe(-(500_000 - 100_000 - 200_000));
    expect(await bal(e, e.acc.loanIls, '2027-01-01')).toBe(-400_000);
    await expectPgError(q1(e, `SELECT * FROM ledger.post_loan_current_portion_reclass($1,$2)`, [e.f.tenantId, e.f.fy2026Id]),
      { code: '55000', msg: /R4D_RECLASS_DONE/ });
    await expectPgError(q1(e, `SELECT * FROM ledger.post_loan_current_portion_reclass($1,$2)`, [e.f.tenantId, e.biz.fy2027Id]),
      { code: 'P0002', msg: /R4D_RECLASS_NEXT_YEAR_MISSING/ });
  });

  // ==========================================================================
  it('#36 cashflow by currency and consolidated: PLANNED and POSTED-unmatched loan lines and unpaid POSTED payroll appear once; a forecast item superseded by a loan line is not counted twice', async () => {
    const e = A;
    const cpi = await val(e, `SELECT id AS v FROM ledger.loans WHERE tenant_id = $1 AND loan_no = 'CPI-1'`, [e.f.tenantId]);
    const lines = async (from: string, to: string) => u1(e, async (c) => (await c.query<{ source_kind: string; source_id: string; cash_date: string; currency_code: string; signed_minor: string }>(
      `SELECT source_kind, source_id, to_char(cash_date,'YYYY-MM-DD') AS cash_date, currency_code, signed_minor
         FROM ledger.read_cashflow_forecast_lines($1,$2,$3) WHERE source_kind IN ('LOAN_LINE','FORECAST','PAYROLL') ORDER BY 3, 1`,
      [e.f.tenantId, from, to])).rows.map((x) => [x.source_kind, x.cash_date, x.currency_code, Number(x.signed_minor)]));
    // CPI instalment 1 is POSTED (2026-02-28) and not matched yet: it is still cash to leave the bank (actual 100,500)
    // EUR instalments 1-3 are POSTED, unmatched; CPI 2-5 PLANNED
    expect(await lines('2026-01-01', '2026-12-31')).toEqual([
      ['LOAN_LINE', '2026-02-28', 'ILS', -100_500],
      ['LOAN_LINE', '2026-03-31', 'EUR', -255_000],
      ['LOAN_LINE', '2026-06-30', 'EUR', -253_750],
      ['LOAN_LINE', '2026-08-31', 'ILS', -101_600],
      ['LOAN_LINE', '2026-09-30', 'EUR', -252_500],
      ['LOAN_LINE', '2026-12-31', 'EUR', -251_250]]);
    // a manual forecast for the same instalment, then superseded by the loan line: counted once
    const cat = await admin(async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.cashflow_categories (tenant_id, category_code, category_name, direction) VALUES ($1,'LOANS','החזרי הלוואות','OUTFLOW') RETURNING id`,
      [e.f.tenantId])).rows[0]!.id, e.f.tenantId);
    const l2 = await val(e, `SELECT id AS v FROM ledger.loan_amortization_lines WHERE tenant_id = $1 AND loan_id = $2 AND installment_no = 2`, [e.f.tenantId, cpi]);
    const fi = await q1<{ id: string }>(e, `INSERT INTO ledger.cashflow_forecast_items (tenant_id, category_id, item_kind, description, expected_date, currency_code, amount_minor, created_by)
      VALUES ($1,$2,'LOAN_INSTALLMENT','תשלום הלוואה ידני','2026-08-31','ILS',101600,$3) RETURNING id`, [e.f.tenantId, cat, e.f.ownerId]);
    // an unmatched POSTED instalment is still cash to leave the bank: in a later window it rolls to the window start (base overdue rule)
    const overdue = [['LOAN_LINE', '2026-08-01', 'EUR', -255_000], ['LOAN_LINE', '2026-08-01', 'EUR', -253_750], ['LOAN_LINE', '2026-08-01', 'ILS', -100_500]];
    const byKey = (r: unknown[][]) => [...r].sort((x, y) => JSON.stringify(x).localeCompare(JSON.stringify(y)));
    let aug = await lines('2026-08-01', '2026-08-31');
    expect(byKey(aug)).toEqual(byKey([...overdue, ['FORECAST', '2026-08-31', 'ILS', -101_600], ['LOAN_LINE', '2026-08-31', 'ILS', -101_600]]));   // the double count a human made
    await u1(e, (c) => c.query(`UPDATE ledger.cashflow_forecast_items SET status = 'SUPERSEDED', superseded_by_loan_line_id = $2 WHERE id = $1`, [fi.id, l2]));
    aug = await lines('2026-08-01', '2026-08-31');
    expect(byKey(aug)).toEqual(byKey([...overdue, ['LOAN_LINE', '2026-08-31', 'ILS', -101_600]]));
    const byCcy = await u1(e, async (c) => (await c.query<{ currency_code: string; net_minor: string }>(
      `SELECT currency_code, sum(net_minor)::bigint AS net_minor FROM ledger.read_cashflow_forecast_by_currency($1,'2026-08-01','2026-09-30')
        GROUP BY 1 ORDER BY 1`, [e.f.tenantId])).rows.map((x) => [x.currency_code, Number(x.net_minor)]));
    expect(byCcy).toEqual([['EUR', -(255_000 + 253_750 + 252_500)], ['ILS', -(100_500 + 101_600)]]);
    // consolidated ILS at EUR 4.10 (as of 01.08): EUR converted once, ILS rows not doubled
    await admin((c) => c.query(`INSERT INTO ledger.fx_rates (tenant_id, from_currency, to_currency, rate_date, rate_unit, rate_micros, source)
      VALUES ($1,'EUR','ILS','2026-08-01',1,4100000,'BOI_OFFICIAL')`, [e.f.tenantId]), e.f.tenantId);
    const cons = await u1(e, async (c) => (await c.query<{ d: string; v: string }>(
      `SELECT to_char(cash_date,'YYYY-MM-DD') AS d, net_ils_agorot AS v FROM ledger.read_cashflow_forecast_consolidated_ils($1,'2026-08-01','2026-09-30','2026-08-01')
        ORDER BY 1`, [e.f.tenantId])).rows.map((x) => [x.d, Number(x.v)]));
    expect(cons).toEqual([['2026-08-01', -(508_750 * 41 / 10) - 100_500], ['2026-08-31', -101_600], ['2026-09-30', -(252_500 * 41 / 10)]]);
    // matching the posted CPI instalment to its bank line removes it (the bank balance now holds it) — no double count
    const tx = await feedLine(DB, e.f, { bank: e.f.bank.ils, amount: 100_500, dir: 'OUTFLOW', date: '2026-02-28' });
    const c1 = await val(e, `SELECT id AS v FROM ledger.loan_amortization_lines WHERE tenant_id = $1 AND loan_id = $2 AND installment_no = 1`, [e.f.tenantId, cpi]);
    await q1(e, `SELECT ledger.match_loan_installment_bank_line($1,$2,$3)`, [e.f.tenantId, c1, tx]);
    expect((await lines('2026-02-01', '2026-02-28'))).toEqual([]);
  });

  // ==========================================================================
  it('#35 bank claims: LOAN_REPAYMENT and a 2-transfer PAYROLL_WAGES_BATCH split pass the single-owner check, the running total is capped at net wages (race-tested), and the system reconciliation cannot be cancelled', async () => {
    // loan side (tenant A): the CPI instalment matched in #36 holds exactly one owner column
    const claim = await val(A, `SELECT jsonb_build_object('k', claim_kind, 'n', num_nonnulls(c.payment_run_id, c.payment_run_item_id, c.card_billing_cycle_id,
        c.acquirer_batch_id, c.treasury_transfer_id, c.statutory_payment_id, c.check_id, c.journal_entry_id, c.masav_debit_run_id, c.masav_debit_run_item_id,
        c.loan_amortization_line_id, c.loan_id, c.payroll_batch_id), 'm', c.claimed_signed_minor, 'st', l.status) AS v
      FROM ledger.bank_feed_tx_claims c JOIN ledger.loan_amortization_lines l ON l.tenant_id = c.tenant_id AND l.id = c.loan_amortization_line_id
     WHERE c.tenant_id = $1`, [A.f.tenantId]);
    expect(claim).toEqual({ k: 'LOAN_REPAYMENT', n: 1, m: -100_500, st: 'RECONCILED' });
    // a feed line of another amount cannot be matched to an instalment
    const cpi = await val(A, `SELECT id AS v FROM ledger.loans WHERE tenant_id = $1 AND loan_no = 'CPI-1'`, [A.f.tenantId]);
    const eur1 = await val(A, `SELECT l.id AS v FROM ledger.loan_amortization_lines l JOIN ledger.loans lo ON lo.id = l.loan_id
      WHERE l.tenant_id = $1 AND lo.loan_no = 'EUR-1' AND installment_no = 1`, [A.f.tenantId]);
    const txBad = await feedLine(DB, A.f, { bank: A.f.bank.eur, amount: 254_999, dir: 'OUTFLOW', date: '2026-03-31', ccy: 'EUR', base: 1_019_996 });
    await expectPgError(q1(A, `SELECT ledger.match_loan_installment_bank_line($1,$2,$3)`, [A.f.tenantId, eur1, txBad]),
      { code: '23514', msg: /R4D_LOAN_MATCH_MISMATCH/ });
    void cpi;

    // payroll side (tenant B): batch net 749,000 paid by two transfers 500,000 + 249,000
    const e = B;
    const h: Header = { gross: 1_000_000, erNi: 76_000, eeNi: 35_000, health: 31_000, tax: 100_000, erPen: 65_000, eePen: 60_000, sev: 83_300,
      eeStudy: 25_000, erStudy: 75_000, loan: 0, other: 0, net: 749_000 };
    const b = await newBatch(e, 2026, 4, 'REGULAR', h);
    await setLines(e, b, linesFor(e, h));
    await postBatch(e, b);
    // #36 payroll arm: the unpaid net of a POSTED batch is expected on the 9th of the next month, shrinking as transfers are claimed
    const payrollCf = () => u1(e, async (c) => (await c.query<{ d: string; v: string }>(
      `SELECT to_char(cash_date,'YYYY-MM-DD') AS d, signed_minor AS v FROM ledger.read_cashflow_forecast_lines($1,'2026-05-01','2026-05-31')
        WHERE source_kind = 'PAYROLL' AND source_id = $2`, [e.f.tenantId, b])).rows.map((x) => [x.d, Number(x.v)]));
    expect(await payrollCf()).toEqual([['2026-05-09', -749_000]]);
    const t1 = await feedLine(DB, e.f, { bank: e.f.bank.ils, amount: 500_000, dir: 'OUTFLOW', date: '2026-05-09' });
    const t2 = await feedLine(DB, e.f, { bank: e.f.bank.ils, amount: 249_000, dir: 'OUTFLOW', date: '2026-05-09' });
    const t3x = await feedLine(DB, e.f, { bank: e.f.bank.ils, amount: 1, dir: 'OUTFLOW', date: '2026-05-10' });
    await q1(e, `SELECT ledger.pay_payroll_wages($1,$2,$3)`, [e.f.tenantId, b, t1]);
    expect(await payrollCf()).toEqual([['2026-05-09', -249_000]]);
    expect(await val(e, `SELECT count(*)::int AS v FROM ledger.reconciliations WHERE tenant_id = $1 AND origin_kind = 'PAYROLL_WAGES_BATCH'`, [e.f.tenantId])).toBe(0);
    await q1(e, `SELECT ledger.pay_payroll_wages($1,$2,$3)`, [e.f.tenantId, b, t2]);
    expect(await payrollCf()).toEqual([]);
    // one agora above net is refused by the base cap
    await expectPgError(q1(e, `SELECT ledger.pay_payroll_wages($1,$2,$3)`, [e.f.tenantId, b, t3x]),
      { code: '23514', msg: /R4_PAYROLL_CLAIM_CAP: claims 749001 exceed net wages payable 749000/ });
    const claims = await val(e, `SELECT jsonb_agg(jsonb_build_object('k', claim_kind, 'n', num_nonnulls(payment_run_id, payment_run_item_id, card_billing_cycle_id,
        acquirer_batch_id, treasury_transfer_id, statutory_payment_id, check_id, journal_entry_id, masav_debit_run_id, masav_debit_run_item_id,
        loan_amortization_line_id, loan_id, payroll_batch_id), 'm', claimed_signed_minor) ORDER BY claimed_signed_minor) AS v
      FROM ledger.bank_feed_tx_claims WHERE tenant_id = $1 AND payroll_batch_id = $2`, [e.f.tenantId, b]);
    expect(claims).toEqual([{ k: 'PAYROLL_WAGES_BATCH', n: 1, m: -500_000 }, { k: 'PAYROLL_WAGES_BATCH', n: 1, m: -249_000 }]);
    // fully paid: wages payable of this batch reconciled by a system reconciliation that cannot be cancelled around its function
    const recon = await val(e, `SELECT id AS v FROM ledger.reconciliations WHERE tenant_id = $1 AND origin_kind = 'PAYROLL_WAGES_BATCH' AND origin_id = $2`, [e.f.tenantId, b]);
    expect(recon).toBeTruthy();
    expect(await bal(e, e.f.r4Accounts.payrollWagesPayable)).toBe(0);
    await expectPgError(u1(e, (c) => c.query(`SELECT ledger.cancel_reconciliation($1,$2,$3)`, [e.f.tenantId, recon, e.f.ownerId])),
      { code: '42501', msg: /R3_RECON_SYSTEM_ORIGIN: reconciliation .* was created by PAYROLL_WAGES_BATCH/ });

    // race: two sessions each try to pay 400,000 of a 749,000 batch at once — the second waits on the batch row, then hits the cap
    const b2 = await newBatch(e, 2026, 4, 'BONUS_SEVERANCE', h);
    await setLines(e, b2, linesFor(e, h));
    await postBatch(e, b2);
    const r1 = await feedLine(DB, e.f, { bank: e.f.bank.ils, amount: 400_000, dir: 'OUTFLOW', date: '2026-05-11' });
    const r2 = await feedLine(DB, e.f, { bank: e.f.bank.ils, amount: 400_000, dir: 'OUTFLOW', date: '2026-05-11' });
    const s1 = await openR3Session(DB, 'il_erp_tier3_post', e.f.tenantId, e.f.keys.u1);
    const s2 = await openR3Session(DB, 'il_erp_tier3_post', e.f.tenantId, e.f.keys.u1);
    try {
      await s1.client.query(`SELECT ledger.pay_payroll_wages($1,$2,$3)`, [e.f.tenantId, b2, r1]);
      const p2 = s2.client.query(`SELECT ledger.pay_payroll_wages($1,$2,$3)`, [e.f.tenantId, b2, r2]).then(() => 'OK', (err: { message: string }) => err.message);
      await waitUntilBlocked(DB, s2.pid);
      await s1.client.query('COMMIT');
      expect(await p2).toMatch(/R4_PAYROLL_CLAIM_CAP: claims 800000 exceed net wages payable 749000/);
      await s2.client.query('ROLLBACK');
    } finally {
      await s1.client.end();
      await s2.client.end();
    }
    expect(await val(e, `SELECT sum(claimed_signed_minor)::bigint AS v FROM ledger.bank_feed_tx_claims WHERE tenant_id = $1 AND payroll_batch_id = $2 AND status = 'ACTIVE'`,
      [e.f.tenantId, b2]).then(Number)).toBe(-400_000);
  });

  // ==========================================================================
  it('#37 deferrals: VAT-inclusive amount (118,000 on a 100,000 net 700) and a second schedule on one source are refused; future-year lines carry no period; ordered recognition; ACCELERATE_TO_PNL zeroes the balance sheet', async () => {
    const e = A;
    const src = await doc(e, { type: '700', net: 100_000, vat: 18_000, date: '2026-01-15', rule: e.f.vatRules.input18Full, override: e.acc.prepaid });
    const base = { kind: 'PREPAID_EXPENSE' as const, from: '2026-01-01', to: '2026-12-31', n: 12, bs: e.acc.prepaid, pnl: e.acc.insurance, doc: src.doc, line: src.line };
    await expectPgError(newSchedule(e, { ...base, total: 118_000 }), { code: '23514', msg: /R4D_DEFERRAL_EXCEEDS_NET: .* 118000 agorot exceeds the source net \(ex-VAT\) 100000/ });
    await expectPgError(newSchedule(e, { ...base, total: 100_000, n: 11 }), { code: '22023', msg: /R4D_DEFERRAL_PERIODS_MISMATCH/ });
    const s = await newSchedule(e, { ...base, total: 100_000 });
    // a second schedule on the same source — the whole document or the same line — is refused
    await expectPgError(newSchedule(e, { ...base, total: 1 }), { code: '23505', msg: /R4D_DEFERRAL_SOURCE_TAKEN/ });
    await expectPgError(newSchedule(e, { ...base, total: 1, line: null }), { code: '23505', msg: /R4D_DEFERRAL_SOURCE_TAKEN/ });
    // a source that never reached the balance-sheet account (an expense-charged 700) cannot be deferred
    const exp = await doc(e, { type: '700', net: 50_000, vat: 9_000, date: '2026-01-16', rule: e.f.vatRules.input18Full });
    await expectPgError(newSchedule(e, { ...base, total: 50_000, doc: exp.doc, line: exp.line }),
      { code: '23514', msg: /R4D_DEFERRAL_SOURCE_NOT_ON_BALANCE_SHEET/ });
    // lines are server-made: 100,000 / 12 = 8,333 r 4 => the first four months carry 8,334
    const L = await schedLines(e, s);
    expect(L.map((x) => Number(x.amt))).toEqual([8334, 8334, 8334, 8334, 8333, 8333, 8333, 8333, 8333, 8333, 8333, 8333]);
    expect(L[0]!.d).toBe('2026-01-31');
    await expectPgError(tier2(e, (c) => c.query(`UPDATE ledger.deferral_schedule_lines SET amount_agorot = 1 WHERE id = $1`, [L[0]!.id])),
      { code: '42501', msg: /R4D_DEFERRAL_STATE_RPC_ONLY/ });
    // deferred revenue across years not opened yet (2028): those lines have no fiscal period until posted
    const sale = await doc(e, { type: '305', net: 240_000, vat: 43_200, date: '2026-12-01', rule: e.f.vatRules.output18, override: e.acc.deferredRev });
    const sr = await newSchedule(e, { kind: 'DEFERRED_REVENUE', total: 240_000, from: '2026-12-01', to: '2028-11-30', n: 24, bs: e.acc.deferredRev,
      pnl: e.acc.serviceRev, doc: sale.doc, line: sale.line });
    const R = await schedLines(e, sr);
    expect(R.length).toBe(24);
    expect(R.filter((x) => x.fp === null).map((x) => x.d.slice(0, 4))).toEqual(Array(11).fill('2028'));
    expect(R.filter((x) => x.fp !== null).length).toBe(13);

    // recognition in order only
    await expectPgError(postDeferral(e, L[2]!.id), { code: '55000', msg: /R4D_DEFERRAL_ORDER/ });
    const j1 = await postDeferral(e, L[0]!.id);
    expect(await jeLines(e, j1)).toEqual([['6950', 'DEBIT', 8_334, null], ['1250', 'CREDIT', 8_334, null]]);
    await postDeferral(e, L[1]!.id);
    expect(await bal(e, e.acc.prepaid)).toBe(100_000 - 2 * 8_334);
    // accelerate the remainder: 83,332 to P&L, balance sheet to 0
    const params = { mode: 'ACCELERATE_TO_PNL', cancel_date: '2026-03-15', credit_document_id: null };
    const tok = await mint(e, 'CANCEL_DEFERRAL', s, params);
    // the approver signed ACCELERATE on 15.03 — a different date is a different payload
    await expectPgError(q1(e, `SELECT ledger.cancel_deferral_schedule($1,$2,'ACCELERATE_TO_PNL','2026-03-16',NULL,$3)`, [e.f.tenantId, s, tok]),
      { code: '42501', msg: /R4CD_TOKEN_PAYLOAD_MISMATCH/ });
    const cj = (await q1<{ je: string }>(e, `SELECT ledger.cancel_deferral_schedule($1,$2,'ACCELERATE_TO_PNL','2026-03-15',NULL,$3) AS je`, [e.f.tenantId, s, tok])).je;
    expect(await jeLines(e, cj)).toEqual([['6950', 'DEBIT', 83_332, null], ['1250', 'CREDIT', 83_332, null]]);
    expect(await bal(e, e.acc.prepaid)).toBe(0);
    const sch = await val(e, `SELECT jsonb_build_object('st', status, 'je', cancellation_je_id, 'm', cancellation_mode,
        'planned', (SELECT count(*) FROM ledger.deferral_schedule_lines WHERE deferral_schedule_id = s.id AND status = 'PLANNED'),
        'cancelled', (SELECT count(*) FROM ledger.deferral_schedule_lines WHERE deferral_schedule_id = s.id AND status = 'CANCELLED')) AS v
      FROM ledger.deferral_schedules s WHERE id = $1`, [s]);
    expect(sch).toEqual({ st: 'CANCELLED', je: cj, m: 'ACCELERATE_TO_PNL', planned: 0, cancelled: 10 });
    await expectPgError(postDeferral(e, L[2]!.id), { code: '55000', msg: /R4D_DEFERRAL_NOT_PLANNED/ });
  });

  // ==========================================================================
  it('#38 payroll: REGULAR + BONUS_SEVERANCE in one month post, a second REGULAR is refused, a negative other deduction is a DEBIT, SOCIAL_SECURITY_PAYABLE and PAYROLL_TAX_102_PAYABLE credited without touching 856 / SUPPLIER_WHT, reversal blocked by an ACTIVE claim and allowed when unpaid', async () => {
    const e = B;
    const dim = await admin(async (c) => {
      const d = (await c.query<{ id: string }>(`INSERT INTO ledger.dimensions (tenant_id, dim_code, dim_name) VALUES ($1,'DEPT','מחלקה') RETURNING id`, [e.f.tenantId])).rows[0]!.id;
      return (await c.query<{ id: string }>(`INSERT INTO ledger.dimension_values (tenant_id, dimension_id, value_code, value_name) VALUES ($1,$2,'OPS','תפעול') RETURNING id`,
        [e.f.tenantId, d])).rows[0]!.id;
    }, e.f.tenantId);
    e.acc.dim = dim;
    const empLoan = await newLoan(e, { kind: 'EMPLOYEE_LOAN_3T', principal: 100_000, linkage: 'FIXED_ILS', acc: [e.acc.empLoan, null, e.acc.empLoanInt, null, null], no: 'EL-1' });
    e.acc.empLoanId = empLoan;
    const ss0 = await bal(e, e.acc.ssPay);
    const tax0 = await bal(e, e.acc.taxPay);
    const wht0 = await val(e, `SELECT count(*)::int AS v FROM ledger.withholding_tax_ledger WHERE tenant_id = $1`, [e.f.tenantId]);
    const h: Header = { gross: 1_000_000, erNi: 76_000, eeNi: 35_000, health: 31_000, tax: 100_000, erPen: 65_000, eePen: 60_000, sev: 83_300,
      eeStudy: 25_000, erStudy: 75_000, loan: 20_000, other: -5_000, net: 734_000 };
    const reg = await newBatch(e, 2026, 5, 'REGULAR', h);
    // the header CHECK (#47): one agora off is refused by the table
    await expectPgError(newBatch(e, 2026, 5, 'REGULAR', { ...h, net: 734_001 }, 2), { code: '23514', msg: /payroll_batches_check/ });
    // only the server posts
    await expectPgError(tier2(e, (c) => c.query(`UPDATE ledger.payroll_batches SET status = 'POSTED' WHERE id = $1`, [reg])), { code: '42501', msg: /R4D_PAYROLL_STATE_RPC_ONLY/ });
    await setLines(e, reg, linesFor(e, h, { dim, loan: empLoan }));
    const je = await postBatch(e, reg);
    const L = await jeLines(e, je);
    expect(L).toContainEqual(['2160', 'DEBIT', 5_000, null]);          // expense refund: DR other deductions
    expect(L).toContainEqual(['1320', 'CREDIT', 20_000, null]);        // employee loan repayment 3T
    expect(L.filter((x) => x[1] === 'DEBIT').reduce((s, x) => s + (x[2] as number), 0))
      .toBe(L.filter((x) => x[1] === 'CREDIT').reduce((s, x) => s + (x[2] as number), 0));
    expect(await bal(e, e.acc.ssPay)).toBe(ss0 - (76_000 + 35_000 + 31_000));
    expect(await bal(e, e.acc.taxPay)).toBe(tax0 - 100_000);
    expect(await val(e, `SELECT entry_mode AS v FROM ledger.journal_entries WHERE id = $1`, [je])).toBe('PAYROLL');
    // dimension propagated to journal_line_dimensions (gross + employer NI debit lines)
    expect(await val(e, `SELECT count(*)::int AS v FROM ledger.journal_line_dimensions d JOIN ledger.journal_lines jl ON jl.id = d.journal_line_id
      WHERE jl.journal_entry_id = $1 AND d.dimension_value_id = $2`, [je, dim])).toBe(2);

    // BONUS_SEVERANCE in the same month: allowed
    const hb: Header = { gross: 200_000, erNi: 15_200, eeNi: 7_000, health: 6_200, tax: 40_000, erPen: 0, eePen: 0, sev: 0, eeStudy: 0, erStudy: 0,
      loan: 0, other: 0, net: 146_800 };
    const bonus = await newBatch(e, 2026, 5, 'BONUS_SEVERANCE', hb);
    await setLines(e, bonus, linesFor(e, hb));
    await postBatch(e, bonus);
    // a second REGULAR for May: refused
    const reg2 = await newBatch(e, 2026, 5, 'REGULAR', h, 2);
    await setLines(e, reg2, linesFor(e, h, { loan: empLoan }));
    await expectPgError(postBatch(e, reg2), { code: '23505', msg: /R4D_PAYROLL_DUPLICATE_REGULAR/ });

    // Form 102 PAYROLL: whole shekels of both batches; nothing in withholding_tax_ledger (856) or SUPPLIER_WHT
    const f102 = await val(e, `SELECT jsonb_agg(jsonb_build_object('k', filing_kind, 'g', filed_payroll_gross_nis, 't', filed_payroll_tax_nis, 's', status)) AS v
      FROM ledger.form102_filings WHERE tenant_id = $1 AND tax_year = 2026 AND tax_month = 5`, [e.f.tenantId]);
    expect(f102).toEqual([{ k: 'PAYROLL', g: 12_000, t: 1_400, s: 'OPEN' }]);
    expect(await val(e, `SELECT count(*)::int AS v FROM ledger.withholding_tax_ledger WHERE tenant_id = $1`, [e.f.tenantId])).toBe(wht0);

    // reversal: blocked while a wages claim is ACTIVE, allowed for the unpaid bonus batch (STORNO + Form 102 recomputed)
    const tx = await feedLine(DB, e.f, { bank: e.f.bank.ils, amount: 300_000, dir: 'OUTFLOW', date: '2026-06-09' });
    await q1(e, `SELECT ledger.pay_payroll_wages($1,$2,$3)`, [e.f.tenantId, reg, tx]);
    const rt = await mint(e, 'REVERSE_PAYROLL_BATCH', reg);
    await expectPgError(q1(e, `SELECT ledger.reverse_payroll_batch($1,$2,$3)`, [e.f.tenantId, reg, rt]), { code: '55000', msg: /R4D_PAYROLL_HAS_ACTIVE_CLAIM/ });
    const bt = await mint(e, 'REVERSE_PAYROLL_BATCH', bonus);
    const storno = (await q1<{ je: string }>(e, `SELECT ledger.reverse_payroll_batch($1,$2,$3) AS je`, [e.f.tenantId, bonus, bt])).je;
    expect(await val(e, `SELECT jsonb_build_object('st', status, 'rev', reversal_je_id) AS v FROM ledger.payroll_batches WHERE id = $1`, [bonus]))
      .toEqual({ st: 'REVERSED', rev: storno });
    expect(await val(e, `SELECT filed_payroll_gross_nis AS v FROM ledger.form102_filings WHERE tenant_id = $1 AND filing_kind = 'PAYROLL' AND tax_year = 2026 AND tax_month = 5`,
      [e.f.tenantId]).then(Number)).toBe(10_000);
    expect(await bal(e, e.acc.ssPay)).toBe(ss0 - 142_000);   // May REGULAR stays; the bonus batch's 28,400 is reversed
    expect(await bal(e, e.acc.taxPay)).toBe(tax0 - 100_000);
  });

  // ==========================================================================
  it('#45 REG-13 payroll normaliser: PayrollColumnMapV1 refuses foreign keys / missing slices / non-standard components / unknown accounts; 7 vendor fixtures across 5 formats give balanced side-aware batches; employer provisions without a CREDIT or one agora off are refused; post with pension, severance, study fund, 3T loan and dimensions; 15/16/19 due dates for WHT_102_PAYROLL + SOCIAL_SECURITY only', async () => {
    const e = B;
    // one import path (0094): the 7 built-in v1.4 templates, seeded for this tenant
    expect(await q1<{ n: number }>(e, `SELECT ledger.r4_seed_payroll_import_templates($1) AS n`, [e.f.tenantId]).then((r) => r.n)).toBe(7);
    const builtin = async (code: string) => val(e, `SELECT column_map_jsonb AS v FROM ledger.payroll_import_templates WHERE tenant_id = $1 AND template_code = $2`,
      [e.f.tenantId, code]) as Promise<Record<string, unknown>>;
    const tpl = (code: string, vendor: string, fmt: string, enc: string, map: Record<string, unknown>, gl: Record<string, unknown> = {}) =>
      admin((c) => c.query(`INSERT INTO ledger.payroll_import_templates (tenant_id, template_code, vendor_name, file_format, encoding, column_map_jsonb, component_gl_map_jsonb)
        VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb)`, [e.f.tenantId, code, vendor, fmt, enc, JSON.stringify(map), JSON.stringify(gl)]), e.f.tenantId);
    const synelMap = await builtin('SYNEL_CSV_V1');
    const malamMap = await builtin('MALAM_TXT_FIXED_V1');
    const hilanMap = await builtin('HILAN_FNC_V1');
    // schema: additionalProperties false, slices required for fixed width, standard component keys only, accounts must exist
    await expectPgError(tpl('BAD1', 'Synel', 'CSV', 'UTF8', { ...synelMap, extra: 1 }), { code: '23514', msg: /PAYROLL_COLUMN_MAP_INVALID: .*\$\.extra: additional property not allowed/ });
    await expectPgError(tpl('BAD2', 'Malam', 'TXT_FIXED', 'CP862_VISUAL', { ...malamMap, fixed_width_slices: null }),
      { code: '23514', msg: /PAYROLL_COLUMN_MAP_INVALID: TXT_FIXED: fixed_width_slices must be an object/ });
    await expectPgError(tpl('BAD3', 'Synel', 'CSV', 'UTF8', { ...synelMap, component_code_map: { BONUS: 'BONUS' } }), { code: '23514', msg: /component_code_map\.BONUS: not a payroll_component/ });
    await expectPgError(tpl('BAD4', 'Synel', 'CSV', 'UTF8', synelMap, { TIPS: { DEBIT: '6101' } }), { code: '23514', msg: /PAYROLL_GL_MAP_INVALID: component_gl_map_jsonb\.TIPS/ });
    await expectPgError(tpl('BAD5', 'Hilan', 'FNC', 'WINDOWS_1255', { ...hilanMap,
      fixed_width_slices: { ...(hilanMap.fixed_width_slices as object), amount_col: { start: 21, length: 12, width: 2 } } }),
      { code: '23514', msg: /fixed_width_slices\.amount_col\.width: additional property not allowed/ });
    await expectPgError(tpl('BAD6', 'Synel', 'CSV', 'UTF8', synelMap, { GROSS_WAGES: { DEBIT: '9999' } }),
      { code: '23503', msg: /PAYROLL_TEMPLATE_ACCOUNT_UNKNOWN: component_gl_map_jsonb\.GROSS_WAGES\.DEBIT names unknown account 9999/ });

    // two synthetic employees (agorot); the files carry the month's journal (one row per component and side)
    const comps: Comp[] = ['GROSS_WAGES', 'INCOME_TAX_102', 'EMPLOYEE_NI', 'EMPLOYEE_HEALTH', 'EMPLOYEE_PENSION', 'EMPLOYEE_STUDY_FUND',
      'EMPLOYER_NI', 'EMPLOYER_PENSION', 'EMPLOYER_SEVERANCE', 'EMPLOYER_STUDY_FUND', 'NET_WAGES'];
    const emp = [[1_200_000, 150_000, 42_000, 37_200, 72_000, 30_000, 91_200, 78_000, 99_960, 90_000, 868_800],
                 [800_000, 60_000, 28_000, 24_800, 48_000, 0, 60_800, 52_000, 66_640, 0, 639_200]];
    const total = (k: Comp) => emp.reduce((s, r) => s + r[comps.indexOf(k)]!, 0);
    // vendor-neutral component keys added to every built-in map (each vendor keeps its own keys too)
    const key: Partial<Record<Comp, string>> = { GROSS_WAGES: '1101', NET_WAGES: '1102', EMPLOYER_NI: '1103', EMPLOYEE_NI: '1104', EMPLOYEE_HEALTH: '1105',
      INCOME_TAX_102: '1106', EMPLOYER_PENSION: '1107', EMPLOYEE_PENSION: '1108', EMPLOYER_SEVERANCE: '1109', EMPLOYEE_STUDY_FUND: '1110',
      EMPLOYER_STUDY_FUND: '1111', EMPLOYEE_LOAN_3T: '1112' };
    type Row = { comp: Comp; gl: string; side: 'DEBIT' | 'CREDIT'; amt: number; dim: string };
    const journal = (loan: number, dim: string): Row[] => {
      const R: Row[] = [];
      const add = (comp: Comp, gl: string, side: 'DEBIT' | 'CREDIT', amt: number, d = '') => R.push({ comp, gl, side, amt, dim: d });
      add('GROSS_WAGES', '6101', 'DEBIT', total('GROSS_WAGES'), dim);
      add('EMPLOYER_NI', '5120', 'DEBIT', total('EMPLOYER_NI'), dim); add('EMPLOYER_NI', '2120', 'CREDIT', total('EMPLOYER_NI'));
      add('EMPLOYEE_NI', '2120', 'CREDIT', total('EMPLOYEE_NI')); add('EMPLOYEE_HEALTH', '2120', 'CREDIT', total('EMPLOYEE_HEALTH'));
      add('INCOME_TAX_102', '2130', 'CREDIT', total('INCOME_TAX_102'));
      add('EMPLOYER_PENSION', '5130', 'DEBIT', total('EMPLOYER_PENSION'), dim); add('EMPLOYER_PENSION', '2140', 'CREDIT', total('EMPLOYER_PENSION'));
      add('EMPLOYEE_PENSION', '2140', 'CREDIT', total('EMPLOYEE_PENSION'));
      add('EMPLOYER_SEVERANCE', '5140', 'DEBIT', total('EMPLOYER_SEVERANCE'), dim); add('EMPLOYER_SEVERANCE', '2145', 'CREDIT', total('EMPLOYER_SEVERANCE'));
      add('EMPLOYEE_STUDY_FUND', '2150', 'CREDIT', total('EMPLOYEE_STUDY_FUND'));
      add('EMPLOYER_STUDY_FUND', '5150', 'DEBIT', total('EMPLOYER_STUDY_FUND'), dim); add('EMPLOYER_STUDY_FUND', '2150', 'CREDIT', total('EMPLOYER_STUDY_FUND'));
      if (loan) add('EMPLOYEE_LOAN_3T', '1320', 'CREDIT', loan);
      add('NET_WAGES', '2501', 'CREDIT', total('NET_WAGES') - loan);
      return R;
    };
    const pad = (n: number | string, w: number, c = '0') => String(n).padStart(w, c);
    const nis = (a: number) => (a / 100).toFixed(2);
    const dimCode = await val(e, `SELECT value_code AS v FROM ledger.dimension_values WHERE id = $1`, [e.acc.dim]) as string;
    const vendors: Array<{ code: string; fmt: string; text: string | null; rows: unknown[] | null }> = [];
    // 1 Hilan FNC (fixed width, D/C side codes) — with a 3T loan row; the debit rows carry the cost-centre dimension
    vendors.push({ code: 'HILAN_FNC_V1', fmt: 'FNC', rows: null, text: ['H20260731HILAN-SYNTHETIC', ...journal(10_000, dimCode).map((r) =>
      'D20260731' + pad(r.gl, 6) + key[r.comp] + (r.side === 'DEBIT' ? 'D' : 'C') + pad(r.amt, 12) + r.dim.padEnd(6) + 'Jul')].join('\r\n') });
    // 2 Malam TXT_FIXED (1/2 side codes, DDMMYY)
    vendors.push({ code: 'MALAM_TXT_FIXED_V1', fmt: 'TXT_FIXED', rows: null, text: journal(0, '').map((r) =>
      '1' + pad(r.gl, 8) + key[r.comp] + (r.side === 'DEBIT' ? '1' : '2') + pad(r.amt, 11) + '310726' + 'CC0001').join('\r\n') + '\r\n' });
    // 3 Michpal MOVEIN: a header record that is not a movement
    vendors.push({ code: 'MICHPAL_MOVEIN_V1', fmt: 'MOVEIN', rows: null, text: ['1310726MICHPAL-BATCH-HEADER', ...journal(0, '').map((r) =>
      '2310726' + pad(r.gl, 8) + key[r.comp] + (r.side === 'DEBIT' ? '1' : '2') + pad(r.amt, 12) + 'DEPT01  ' + 'Jul')].join('\n') });
    // 4 Synel CSV, separate debit / credit columns in shekels
    vendors.push({ code: 'SYNEL_CSV_V1', fmt: 'CSV', rows: null, text: 'comp_code,gl_acct,debit_ils,credit_ils,cost_center,memo\r\n' + journal(0, '').map((r) =>
      [key[r.comp], r.gl, r.side === 'DEBIT' ? nis(r.amt) : '0.00', r.side === 'CREDIT' ? nis(r.amt) : '0.00', '', 'Jul'].join(',')).join('\r\n') });
    // 5 Har-Gal XLSX (sheet rows already extracted), signed amounts
    vendors.push({ code: 'HARGAL_XLSX_V1', fmt: 'XLSX', text: null, rows: [['component', 'gl', 'amount', 'dim', 'desc'],
      ...journal(0, '').map((r) => [key[r.comp], r.gl, (r.side === 'DEBIT' ? 1 : -1) * r.amt / 100, null, 'Jul'])] });
    // 6 Oketz CSV
    vendors.push({ code: 'OKETZ_CSV_V1', fmt: 'CSV', rows: null, text: 'component,account_no,debit,credit,dept,details\n' + journal(0, '').map((r) =>
      [key[r.comp], r.gl, r.side === 'DEBIT' ? nis(r.amt) : '0.00', r.side === 'CREDIT' ? nis(r.amt) : '0.00', '', 'Jul'].join(',')).join('\n') });
    // 7 Shiklulit CSV
    vendors.push({ code: 'SHIKLULIT_CSV_V1', fmt: 'CSV', rows: null, text: 'item_code,gl_account,debit_amt,credit_amt,branch_cc,remarks\n' + journal(0, '').map((r) =>
      [key[r.comp], r.gl, r.side === 'DEBIT' ? nis(r.amt) : '0.00', r.side === 'CREDIT' ? nis(r.amt) : '0.00', '', 'Jul'].join(',')).join('\n') });
    expect(new Set(vendors.map((v) => v.fmt))).toEqual(new Set(['CSV', 'TXT_FIXED', 'XLSX', 'MOVEIN', 'FNC']));

    const ids: Record<string, string> = {};
    let seq = 0;
    for (const v of vendors) {
      await admin((c) => c.query(`UPDATE ledger.payroll_import_templates
          SET column_map_jsonb = jsonb_set(column_map_jsonb, '{component_code_map}', (column_map_jsonb->'component_code_map') || $3::jsonb)
        WHERE tenant_id = $1 AND template_code = $2`, [e.f.tenantId, v.code, JSON.stringify(Object.fromEntries(Object.entries(key).map(([c, k]) => [k, c])))]), e.f.tenantId);
      const header = { fiscal_period_id: e.f.periods2026[7], payroll_year: 2026, payroll_month: 7, employee_count: 2, batch_kind: 'SUPPLEMENTARY',
        batch_seq: ++seq, file_sha256_hex: crypto.createHash('sha256').update(`${v.code}|${v.text ?? JSON.stringify(v.rows)}`).digest('hex') };
      ids[v.code] = (await q1<{ id: string }>(e, `SELECT ledger.r4_import_payroll_file($1,$2,$3::jsonb,$4,$5::jsonb) AS id`,
        [e.f.tenantId, v.code, JSON.stringify(header), v.text, v.rows === null ? null : JSON.stringify(v.rows)])).id;
    }
    for (const v of vendors) {
      const hdr = await val(e, `SELECT to_jsonb(b) AS v FROM ledger.payroll_batches b WHERE id = $1`, [ids[v.code]]);
      const loan = v.code === 'HILAN_FNC_V1' ? 10_000 : 0;
      // header #47: gross - employee deductions = net, exactly
      expect([v.code, Number(hdr.gross_wages_agorot), Number(hdr.net_wages_payable_agorot), Number(hdr.employee_loan_3t_agorot), hdr.employee_count, hdr.status])
        .toEqual([v.code, total('GROSS_WAGES'), total('NET_WAGES') - loan, loan, 2, 'DRAFT']);
      expect(Number(hdr.gross_wages_agorot) - Number(hdr.employee_income_tax_102_agorot) - Number(hdr.employee_ni_agorot) - Number(hdr.employee_health_agorot)
        - Number(hdr.employee_pension_agorot) - Number(hdr.employee_study_fund_agorot) - Number(hdr.employee_loan_3t_agorot) - Number(hdr.other_deductions_agorot))
        .toBe(Number(hdr.net_wages_payable_agorot));
      const sides = await val(e, `SELECT jsonb_build_object('dr', sum(amount_agorot) FILTER (WHERE side = 'DEBIT'), 'cr', sum(amount_agorot) FILTER (WHERE side = 'CREDIT'),
          'grossCr', count(*) FILTER (WHERE payroll_component = 'GROSS_WAGES' AND side = 'CREDIT'),
          'eeDr', count(*) FILTER (WHERE (payroll_component LIKE 'EMPLOYEE\\_%' OR payroll_component IN ('NET_WAGES','INCOME_TAX_102')) AND side = 'DEBIT'),
          'erPairs', count(*) FILTER (WHERE payroll_component LIKE 'EMPLOYER\\_%')) AS v
        FROM ledger.payroll_batch_lines WHERE payroll_batch_id = $1`, [ids[v.code]]);
      expect([v.code, Number(sides.dr), Number(sides.cr), sides.grossCr, sides.eeDr, sides.erPairs]).toEqual([v.code, 2_538_600, 2_538_600, 0, 0, 8]);
      // the staging row is the audit trace of exactly this batch
      expect(await val(e, `SELECT count(*)::int AS v FROM ledger.r4r_payroll_import_staging WHERE payroll_batch_id = $1`, [ids[v.code]])).toBe(1);
    }
    // the dropped Pack D importer is gone; there is one way in
    expect(await val(e, `SELECT count(*)::int AS v FROM pg_proc WHERE proname IN ('import_payroll_batch','tg_r4d_payroll_template_validate')`, [])).toBe(0);
    // side-aware reconciliation refuses an employer provision without its liability CREDIT, and a one-agora excess
    const drft = ids.SYNEL_CSV_V1!;
    const cur = await admin(async (c) => (await c.query(`SELECT payroll_component, gl_account_id, side, amount_agorot::bigint AS amount_agorot, employee_loan_id
      FROM ledger.payroll_batch_lines WHERE payroll_batch_id = $1 ORDER BY line_seq`, [drft])).rows.map((r) => ({ ...r, amount_agorot: Number(r.amount_agorot) })), e.f.tenantId);
    await expectPgError(setLines(e, drft, cur.filter((r) => !(r.payroll_component === 'EMPLOYER_PENSION' && r.side === 'CREDIT'))),
      { code: '23514', msg: /R4D_PAYROLL_RECONCILE: EMPLOYER_PENSION CREDIT lines total 0 agorot, header says 130000/ });
    await expectPgError(setLines(e, drft, cur.map((r) => r.payroll_component === 'EMPLOYER_SEVERANCE' && r.side === 'DEBIT' ? { ...r, amount_agorot: r.amount_agorot + 1 } : r)),
      { code: '23514', msg: /R4D_PAYROLL_RECONCILE: EMPLOYER_SEVERANCE DEBIT lines total 166601 agorot, header says 166600/ });
    await expectPgError(setLines(e, drft, cur.map((r) => r.payroll_component === 'INCOME_TAX_102' ? { ...r, side: 'DEBIT' } : r)),
      { code: '23514', msg: /R4D_PAYROLL_ROUTING: line \d+ INCOME_TAX_102 DEBIT/ });
    await expectPgError(setLines(e, drft, cur.map((r) => r.payroll_component === 'NET_WAGES' ? { ...r, gl_account_id: e.acc.taxPay } : r)),
      { code: '23514', msg: /R4D_PAYROLL_ROUTING: line \d+ NET_WAGES CREDIT may not use account 2130/ });

    // post the Hilan batch straight from its lines: pension, severance, study fund, 3T loan, dimension on the debit lines
    const je = await postBatch(e, ids.HILAN_FNC_V1!);
    const L = await jeLines(e, je);
    expect(L.filter((x) => x[1] === 'DEBIT').reduce((s, x) => s + (x[2] as number), 0)).toBe(2_538_600);
    expect(L.filter((x) => x[1] === 'CREDIT').reduce((s, x) => s + (x[2] as number), 0)).toBe(2_538_600);
    expect(L).toContainEqual(['5140', 'DEBIT', 166_600, null]);
    expect(L).toContainEqual(['2145', 'CREDIT', 166_600, null]);
    expect(L).toContainEqual(['1320', 'CREDIT', 10_000, null]);
    expect(await val(e, `SELECT count(*)::int AS v FROM ledger.journal_line_dimensions d JOIN ledger.journal_lines jl ON jl.id = d.journal_line_id
      WHERE jl.journal_entry_id = $1 AND d.dimension_value_id = $2`, [je, e.acc.dim])).toBe(5);

    // statutory due dates (May 2026: REGULAR posted, bonus reversed): tax 100,000; social security 76,000 + 35,000 + 31,000
    const supplierBefore = await val(e, `SELECT count(*)::int AS v FROM ledger.statutory_tax_payments WHERE tenant_id = $1 AND tax_kind = 'WHT_102_SUPPLIER'`, [e.f.tenantId]);
    const due = async (d: number) => u1(e, async (c) => (await c.query<{ tax_kind: string; amount_due_agorot: string; due_date: Date }>(
      `SELECT tax_kind, amount_due_agorot, to_char(due_date,'YYYY-MM-DD') AS due_date FROM ledger.accrue_payroll_statutory_due_dates($1,'202605',$2::smallint)`,
      [e.f.tenantId, d])).rows.map((r) => [r.tax_kind, Number(r.amount_due_agorot), r.due_date]));
    expect(await due(15)).toEqual([['WHT_102_PAYROLL', 100_000, '2026-06-15'], ['SOCIAL_SECURITY', 142_000, '2026-06-15']]);
    expect(await due(16)).toEqual([['WHT_102_PAYROLL', 100_000, '2026-06-16'], ['SOCIAL_SECURITY', 142_000, '2026-06-16']]);
    // the 19th of June 2026 is a Friday: moved to the next tax business day (Sunday 21.06)
    expect(await due(19)).toEqual([['WHT_102_PAYROLL', 100_000, '2026-06-21'], ['SOCIAL_SECURITY', 142_000, '2026-06-21']]);
    await expectPgError(due(23), { code: '22023', msg: /R4D_PAYROLL_DUE_DAY/ });
    expect(await val(e, `SELECT jsonb_agg(jsonb_build_object('k', tax_kind, 's', status, 'r', due_day_rule) ORDER BY tax_kind) AS v
      FROM ledger.statutory_tax_payments WHERE tenant_id = $1 AND report_period_code = '202605'`, [e.f.tenantId]))
      .toEqual([{ k: 'SOCIAL_SECURITY', s: 'ACCRUED', r: 19 }, { k: 'WHT_102_PAYROLL', s: 'ACCRUED', r: 19 }]);
    // the one reconcile function (spec signature, read-only) agrees with what the writer recorded
    expect(await u1(e, async (c) => (await c.query<{ tax_kind: string; recorded: string; reconcile_status: string }>(
      `SELECT tax_kind, to_char(recorded_due_date,'YYYY-MM-DD') AS recorded, reconcile_status FROM ledger.reconcile_payroll_statutory_due_dates($1, 2026, 5)`,
      [e.f.tenantId])).rows.map((r) => [r.tax_kind, r.recorded, r.reconcile_status])))
      .toEqual([['WHT_102_PAYROLL', '2026-06-21', 'MATCH'], ['SOCIAL_SECURITY', '2026-06-21', 'MATCH']]);
    expect(await val(e, `SELECT count(*)::int AS v FROM ledger.statutory_tax_payments WHERE tenant_id = $1 AND tax_kind = 'WHT_102_SUPPLIER'`, [e.f.tenantId])).toBe(supplierBefore);
  });

  // ==========================================================================
  it('#41 (Pack D part) Cutover 1.1: cutover loans (opening_remaining) and deferrals (opening_recognized) vs the period-0 GL — a 0.01 ILS gap blocks seal_migration(), 0.00 seals; no cutover row after the seal', async () => {
    const e = C;
    expect(await val(e, `SELECT migration_sealed_at AS v FROM ledger.tenants WHERE id = $1`, [e.f.tenantId])).toBeNull();
    await newLoan(e, { principal: 500_000, opening: 300_000, linkage: 'FIXED_ILS', bank: e.f.bank.ils, acc: [e.acc.loan, null, e.acc.interest, null, null], no: 'OPEN-L1' });
    // cutover rent prepaid: 120,000 over 12 months, 30,000 recognised before the cutover => 90,000 open, 9 lines left
    const s = await newSchedule(e, { kind: 'PREPAID_EXPENSE', total: 120_000, recognized: 30_000, from: '2025-10-01', to: '2026-09-30', n: 12,
      bs: e.acc.prepaid, pnl: e.acc.rent, cutover: true, no: 'OPEN-D1' });
    const L = await schedLines(e, s);
    expect(L.map((x) => [x.seq, Number(x.amt)])).toEqual([4, 5, 6, 7, 8, 9, 10, 11, 12].map((n) => [n, 10_000]));
    const opening = await openingBatch(e);
    // loan principal booked at 2,999.99 ILS instead of 3,000.00
    await opening([[e.acc.loan, 'CREDIT', 299_999], [e.acc.prepaid, 'DEBIT', 90_000], [e.f.accounts.retainedEarnings, 'DEBIT', 209_999]]);
    const seal = () => admin((c) => c.query(`SELECT ledger.seal_migration($1,$2)`, [e.f.tenantId, e.f.ownerId]), e.f.tenantId);
    await expectPgError(seal(), { code: '23514', msg: /R4D_CUTOVER_GAP: account 2340 opens at -299999 \(agorot\), cutover loans\/deferrals claim -300000/ });
    await opening([[e.f.accounts.retainedEarnings, 'DEBIT', 1], [e.acc.loan, 'CREDIT', 1]]);
    await seal();
    expect(await val(e, `SELECT migration_sealed_at AS v FROM ledger.tenants WHERE id = $1`, [e.f.tenantId])).not.toBeNull();
    await expectPgError(newLoan(e, { principal: 1_000, opening: 1_000, linkage: 'FIXED_ILS', acc: [e.acc.loan, null, e.acc.interest, null, null], no: 'OPEN-L2' }),
      { code: '55000', msg: /R4D_LOAN_OPENING_AFTER_SEAL/ });
    await expectPgError(newSchedule(e, { kind: 'PREPAID_EXPENSE', total: 12_000, recognized: 1_000, from: '2025-10-01', to: '2026-09-30', n: 12,
      bs: e.acc.prepaid, pnl: e.acc.rent, cutover: true, no: 'OPEN-D2' }), { code: '55000', msg: /R4D_DEFERRAL_OPENING_AFTER_SEAL/ });
  });
  // ==========================================================================
  it('pack off (#34/#41 D hardening): disable refuses open work; with the pack off a new row is refused for every role (il_erp_guard included) while freeze checks still hold', async () => {
    // tenant C has an ACTIVE cutover loan and deferral
    await expectPgError(disablePack(DB, C.f, 'PACK_FINANCE_OPS'), { code: '55000', msg: /R4D_DISABLE_OPEN_WORK/ });
    // simulate the pack being off inside one rolled-back transaction on tenant A
    const e = A;
    const posted = await val(e, `SELECT l.id AS v FROM ledger.loan_amortization_lines l JOIN ledger.loans lo ON lo.id = l.loan_id
      WHERE l.tenant_id = $1 AND lo.loan_no = 'EUR-1' AND l.installment_no = 1`, [e.f.tenantId]);
    const off = async (fn: (c: Client) => Promise<unknown>) => {
      const c = new Client({ connectionString: adminDbUrl(DB) });
      await c.connect();
      try {
        await c.query('BEGIN');
        await c.query(`SET LOCAL session_replication_role = replica`);
        await c.query(`UPDATE ledger.tenant_enabled_packs SET disabled_at = now(), disabled_by = $2 WHERE tenant_id = $1 AND pack_code = 'PACK_FINANCE_OPS'`, [e.f.tenantId, e.f.ownerId]);
        await c.query(`SET LOCAL session_replication_role = origin`);
        await c.query('SET LOCAL ROLE il_erp_guard');
        await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [e.f.tenantId]);
        return await fn(c);
      } finally {
        await c.query('ROLLBACK').catch(() => {});
        await c.end();
      }
    };
    await expectPgError(off((c) => c.query(
      `INSERT INTO ledger.loans (tenant_id, loan_no, loan_kind, loan_name, lender_name, currency_code, principal_original_minor,
         principal_gl_account_id, interest_expense_gl_account_id, linkage_type, start_date, maturity_date, created_by)
       VALUES ($1,'OFF-1','BANK_LOAN','x','y','ILS',1000,$2,$3,'FIXED_ILS','2026-01-01','2027-01-01',$4)`,
      [e.f.tenantId, e.acc.loanIls, e.acc.interest, e.f.ownerId])), { code: '42501', msg: /R4_PACK_DISABLED: new row violates row-level security policy for table "loans"/ });
    await expectPgError(off((c) => c.query(`UPDATE ledger.loan_amortization_lines SET principal_minor = 1 WHERE id = $1`, [posted])),
      { code: '55000', msg: /R4D_LOAN_LINE_FROZEN/ });
    expect(await val(e, `SELECT disabled_at AS v FROM ledger.tenant_enabled_packs WHERE tenant_id = $1 AND pack_code = 'PACK_FINANCE_OPS'`, [e.f.tenantId])).toBeNull();
  });
});
