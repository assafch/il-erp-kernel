// Ring 4 v1.4 — REG-13 payroll import (spec §5.2 #1, torture test §5.3 #45). 100% synthetic data.
// Proves: PayrollColumnMapV1 validation, the 7 built-in vendor templates across all 5 formats, side-aware
// validation, and the hand-off into Pack D: every import is a real DRAFT #47 batch with #66 lines (0094), whose
// header and lines equal the normalised payload kept in the staging audit trace.
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  enablePack,
  expectPgError,
  Ring4TenantFixture,
  seedRing4Tenant,
  t3,
  withRole,
} from './db-harness.js';

const TEST_DB = 'il_erp_ring4_v14_reg13_test';
let A: Ring4TenantFixture;
let B: Ring4TenantFixture; // PACK_FINANCE_OPS never enabled
let periodJun: string;
const gl: Record<string, string> = {};
let loan3t: string;

async function admin<T>(fn: (c: Client) => Promise<T>, tenantId?: string, commit = true): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    if (tenantId) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    const r = await fn(c);
    await c.query(commit ? 'COMMIT' : 'ROLLBACK');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    await c.end();
  }
}

const sha = (s: string) => crypto.createHash('sha256').update(s).digest('hex');

interface Payload {
  payload_version: string;
  payroll_batch_id: string;
  template_code: string;
  file_sha256_hex: string;
  batch: Record<string, number | string | null>;
  lines: { line_seq: number; payroll_component: string; gl_account_id: string; dimension_value_id: string | null;
           employee_loan_id: string | null; side: string; amount_agorot: number; description: string | null }[];
  totals: { debit_agorot: number; credit_agorot: number; line_count: number };
}

/** Imports through the real RPC as the bound tier-3 owner; returns the payload kept with the batch it created. */
async function importFile(template: string, text: string | null, rows: unknown[] | null = null,
                          header: Record<string, unknown> = {}): Promise<Payload> {
  const h = { fiscal_period_id: periodJun, payroll_year: 2026, payroll_month: 6, employee_count: 3,
              file_sha256_hex: sha(`${template}|${text ?? JSON.stringify(rows)}|${JSON.stringify(header)}`), ...header };
  const id = await t3(TEST_DB, A, async (c) =>
    (await c.query<{ id: string }>(`SELECT ledger.r4_import_payroll_file($1, $2, $3::jsonb, $4, $5::jsonb) AS id`,
      [A.tenantId, template, JSON.stringify(h), text, rows === null ? null : JSON.stringify(rows)])).rows[0]!.id);
  return admin(async (c) =>
    (await c.query<{ payload: Payload }>(`SELECT payload FROM ledger.r4r_payroll_import_staging WHERE payroll_batch_id = $1`, [id])).rows[0]!.payload,
    A.tenantId);
}

const tryImport = (template: string, text: string | null, rows: unknown[] | null = null, header: Record<string, unknown> = {}) =>
  importFile(template, text, rows, header);

/** account_no of a line, for readable assertions */
const glNo = (id: string) => Object.entries(gl).find(([, v]) => v === id)?.[0];
const shape = (p: Payload) => p.lines.map((l) => `${l.payroll_component} ${l.side} ${l.amount_agorot} @${glNo(l.gl_account_id)}`);

/** the hand-off really created the DRAFT #47 batch and its #66 lines, equal to the normalised payload */
async function provesBatch(p: Payload) {
  const { hdr, lines } = await admin(async (c) => ({
    hdr: (await c.query<Record<string, unknown>>(`SELECT * FROM ledger.payroll_batches WHERE id = $1`, [p.payroll_batch_id])).rows[0]!,
    lines: (await c.query<{ payroll_component: string; side: string; amount_agorot: string; gl_account_id: string; employee_loan_id: string | null;
                            dimension_value_id: string | null }>(
      `SELECT payroll_component, side, amount_agorot, gl_account_id, employee_loan_id, dimension_value_id
         FROM ledger.payroll_batch_lines WHERE payroll_batch_id = $1 ORDER BY line_seq`, [p.payroll_batch_id])).rows }), A.tenantId);
  expect(hdr.status).toBe('DRAFT');
  expect(Buffer.from(hdr.file_sha256 as Buffer).toString('hex')).toBe(p.file_sha256_hex);
  for (const k of ['fiscal_period_id', 'batch_kind', 'source_payroll_system', 'other_deductions_gl_account_id', 'created_by'] as const) {
    expect([k, hdr[k] ?? null]).toEqual([k, p.batch[k] ?? null]);
  }
  for (const k of ['payroll_year', 'payroll_month', 'batch_seq', 'employee_count', 'gross_wages_agorot', 'employer_ni_agorot', 'employee_ni_agorot',
    'employee_health_agorot', 'employee_income_tax_102_agorot', 'employer_pension_agorot', 'employee_pension_agorot', 'employer_severance_agorot',
    'employee_study_fund_agorot', 'employer_study_fund_agorot', 'employee_loan_3t_agorot', 'other_deductions_agorot', 'net_wages_payable_agorot'] as const) {
    expect([k, Number(hdr[k])]).toEqual([k, Number(p.batch[k])]);
  }
  expect(lines.map((l) => [l.payroll_component, l.side, Number(l.amount_agorot), l.gl_account_id, l.employee_loan_id, l.dimension_value_id]))
    .toEqual(p.lines.map((l) => [l.payroll_component, l.side, Number(l.amount_agorot), l.gl_account_id, l.employee_loan_id, l.dimension_value_id]));
}

/** spec §5.3 #45 asserts for every fixture: #47 equation, DR = CR, side-aware rule set */
function assertBalancedSideAware(p: Payload) {
  const b = p.batch as unknown as Record<'gross_wages_agorot' | 'employee_income_tax_102_agorot' | 'employee_ni_agorot' | 'employee_health_agorot'
    | 'employee_pension_agorot' | 'employee_study_fund_agorot' | 'employee_loan_3t_agorot' | 'other_deductions_agorot'
    | 'net_wages_payable_agorot', number>;
  expect(b.gross_wages_agorot - b.employee_income_tax_102_agorot - b.employee_ni_agorot - b.employee_health_agorot
    - b.employee_pension_agorot - b.employee_study_fund_agorot - b.employee_loan_3t_agorot - b.other_deductions_agorot)
    .toBe(b.net_wages_payable_agorot);
  const dr = p.lines.filter((l) => l.side === 'DEBIT').reduce((s, l) => s + Number(l.amount_agorot), 0);
  const cr = p.lines.filter((l) => l.side === 'CREDIT').reduce((s, l) => s + Number(l.amount_agorot), 0);
  expect(dr).toBe(cr);
  expect(p.totals.debit_agorot).toBe(dr);
  for (const comp of ['EMPLOYER_NI', 'EMPLOYER_PENSION', 'EMPLOYER_SEVERANCE', 'EMPLOYER_STUDY_FUND']) {
    const sum = (side: string) => p.lines.filter((l) => l.payroll_component === comp && l.side === side)
      .reduce((s, l) => s + Number(l.amount_agorot), 0);
    expect(sum('DEBIT')).toBe(sum('CREDIT'));
  }
}

// --------------------------------------------------------------------------- fixtures (spec §5.2 #1 table)
const HILAN = [
  'H20260630HILAN-SYNTHETIC',
  'D202606300051001001D000001000000000100Gross',
  'D202606300021102001C000000750000000100Net',
  'D202606300021202002C000000250000000100Tax102',
].join('\r\n');
// CP862 visual descriptions: "רכש" / "ןוכיב" are display-order Hebrew; the payload must carry logical order
const MALAM = [
  '1000051000100100001000000300626CC0001רכש ',
  '1000051200200100000075000300626CC0001',
  '1000021300201200000075000300626CC0001',
  '1000021300510200000125000300626CC0001ןוכיב',
  '1000021100500200000875000300626CC0001',
].join('\n');
const MICHPAL = [
  '1300626MICHPAL-BATCH-HEADER',
  '23006260000510000101000000800000DEPT01  Salary',
  '23006260000513000201000000052000DEPT01  PenER',
  '23006260000214000212000000052000DEPT01  PenERLiab',
  '23006260000214000912000000100000DEPT01  PenEE',
  '23006260000211000902000000700000DEPT01  Net',
].join('\r\n');
const SYNEL = '﻿comp_code,gl_acct,debit_ils,credit_ils,cost_center,memo\r\n' + [
  'WAGE,5100,12000.00,0.00,OPS,Jun', 'SEV_DR,5140,720.00,0.00,OPS,Jun', 'SEV_CR,2145,0.00,720.00,OPS,Jun',
  'HLTH,2130,0.00,600.00,OPS,Jun', 'NET,2110,0.00,11400.00,OPS,"Jun, ""net"""'].join('\r\n') + '\r\n';
const HARGAL: unknown[] = [
  ['component', 'gl', 'amount', 'dim', 'desc'],
  ['GROSS', '5100', 10000.0, 'B2B', 'Salary'],
  ['SF_ER_EXP', '5150', 750.0, 'B2B', 'StudyER_Exp'],
  ['SF_ER_LIAB', '2150', -750.0, 'B2B', 'StudyER_Liab'],
  ['SF_EE', '2150', -1000.0, 'B2B', 'StudyEE'],
  ['NET', '2110', -9000.0, 'B2B', 'NetPay'],
  [null, null, 0, null, 'TOTAL'],   // summary row: skipped
];
const OKETZ = 'component,account_no,debit,credit,dept,details\n' + [
  'GROSS_WAGES,5100,15000.00,0.00,HQ,Pay06', 'NET_WAGES,2110,0.00,12550.00,HQ,Pay06',
  'INCOME_TAX_102,2120,0.00,2225.00,HQ,Pay06', 'EMPLOYEE_LOAN_3T,1320,0.00,225.00,HQ,Loan3T'].join('\n');
const SHIKLULIT_ROWS = [
  'SH_GROSS,5100,20000.00,0.00,MAIN,Pay06', 'SH_NI_ER_DR,5120,1520.00,0.00,MAIN,NI_ER_Exp',
  'SH_NI_ER_CR,2130,0.00,1520.00,MAIN,NI_ER_Liab', 'SH_PEN_ER_DR,5130,1300.00,0.00,MAIN,Pen_ER_Exp',
  'SH_PEN_ER_CR,2140,0.00,1300.00,MAIN,Pen_ER_Liab', 'SH_TAX102,2120,0.00,3200.00,MAIN,Tax102',
  'SH_NI_EE,2130,0.00,1400.00,MAIN,NI_EE', 'SH_PEN_EE,2140,0.00,1200.00,MAIN,Pen_EE', 'SH_NET,2110,0.00,14200.00,MAIN,NetPay'];
const shiklulit = (rows: string[]) => 'item_code,gl_account,debit_amt,credit_amt,branch_cc,remarks\n' + rows.join('\n');

describe('Ring 4 v1.4 — REG-13 payroll import', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    A = await seedRing4Tenant(TEST_DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברה סינתטית שכר בע"מ' });
    B = await seedRing4Tenant(TEST_DB, { environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'חברת סנדבוקס שכר בע"מ' });
    await enablePack(TEST_DB, A, 'PACK_FINANCE_OPS');
    await admin(async (c) => {
      periodJun = (await c.query<{ id: string }>(
        `SELECT id FROM ledger.fiscal_periods WHERE tenant_id = $1 AND period_kind = 'REGULAR' AND start_date = '2026-06-01'`,
        [A.tenantId])).rows[0]!.id;
      const accts: [string, string, string][] = [
        ['5100', 'EXPENSE', 'שכר ברוטו'], ['5120', 'EXPENSE', 'ב"ל מעביד'], ['5130', 'EXPENSE', 'פנסיה מעביד'],
        ['5140', 'EXPENSE', 'פיצויים מעביד'], ['5150', 'EXPENSE', 'קה"ש מעביד'], ['2110', 'LIABILITY', 'שכר נטו לשלם'],
        ['2120', 'LIABILITY', 'מס הכנסה 102'], ['2130', 'LIABILITY', 'ב"ל לשלם'], ['2140', 'LIABILITY', 'פנסיה לשלם'],
        ['2145', 'LIABILITY', 'פיצויים לשלם'], ['2150', 'LIABILITY', 'קה"ש לשלם'], ['1320', 'ASSET', 'הלוואות עובדים'],
        ['6900', 'REVENUE', 'הכנסות ריבית סינתטיות']];   // an employee loan earns interest: Pack D requires a REVENUE account
      for (const [no, cls, name] of accts) {
        const ex = await c.query<{ id: string }>(`SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND account_no = $2`, [A.tenantId, no]);
        gl[no] = ex.rows[0]?.id ?? (await c.query<{ id: string }>(
          `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind,
             trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting)
           VALUES ($1,$2,$3,$4,$5,'GENERAL','100','שכר סינתטי','ILS',false,false) RETURNING id`,
          [A.tenantId, no, name, cls, cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT'])).rows[0]!.id;
      }
      loan3t = (await c.query<{ id: string }>(
        `INSERT INTO ledger.loans (tenant_id, loan_no, loan_kind, loan_name, lender_name, principal_original_minor,
           principal_gl_account_id, interest_expense_gl_account_id, linkage_type, start_date, maturity_date, created_by)
         VALUES ($1,'EL-001','EMPLOYEE_LOAN_3T','הלוואת עובד סינתטית','החברה',500000,$2,$3,'FIXED_ILS','2026-01-01','2027-01-01',$4)
         RETURNING id`, [A.tenantId, gl['1320'], gl['6900'], A.ownerId])).rows[0]!.id;
    }, A.tenantId);
    expect(await t3(TEST_DB, A, async (c) =>
      (await c.query<{ n: number }>(`SELECT ledger.r4_seed_payroll_import_templates($1) AS n`, [A.tenantId])).rows[0]!.n)).toBe(7);
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('#45 PayrollColumnMapV1: built-ins valid; foreign key, missing fixed_width_slices, bad slice, bad component and row mismatch refused', async () => {
    // idempotent seed
    expect(await t3(TEST_DB, A, async (c) =>
      (await c.query<{ n: number }>(`SELECT ledger.r4_seed_payroll_import_templates($1) AS n`, [A.tenantId])).rows[0]!.n)).toBe(0);
    const base = (await admin(async (c) => (await c.query<{ m: Record<string, unknown> }>(
      `SELECT column_map_jsonb AS m FROM ledger.payroll_import_templates WHERE tenant_id = $1 AND template_code = 'MALAM_TXT_FIXED_V1'`,
      [A.tenantId])).rows[0]!.m, A.tenantId));
    const ins = (code: string, map: unknown, glMap: unknown = {}) => admin((c) => c.query(
      `INSERT INTO ledger.payroll_import_templates (tenant_id, template_code, vendor_name, file_format, encoding, column_map_jsonb, component_gl_map_jsonb)
       VALUES ($1, $2, 'Malam', 'TXT_FIXED', 'CP862_VISUAL', $3::jsonb, $4::jsonb)`, [A.tenantId, code, JSON.stringify(map), JSON.stringify(glMap)]), A.tenantId);
    await expectPgError(ins('X1', { ...base, rogue_key: 1 }), { code: '23514', msg: /PAYROLL_COLUMN_MAP_INVALID: .*\$\.rogue_key: additional property not allowed/ });
    await expectPgError(ins('X2', { ...base, fixed_width_slices: null }), { code: '23514', msg: /PAYROLL_COLUMN_MAP_INVALID: TXT_FIXED: fixed_width_slices must be an object/ });
    const { fixed_width_slices: _drop, ...noSlices } = base;
    await expectPgError(ins('X3', noSlices), { code: '23514', msg: /\$\.fixed_width_slices: required/ });
    const badSlice = { ...base, fixed_width_slices: { ...(base.fixed_width_slices as object), amount_col: { start: 15, length: 11, end: 26 } } };
    await expectPgError(ins('X4', badSlice), { code: '23514', msg: /fixed_width_slices\.amount_col\.end: additional property not allowed/ });
    await expectPgError(ins('X5', { ...base, component_code_map: { '0100': 'BONUS' } }), { code: '23514', msg: /component_code_map\.0100: not a payroll_component/ });
    await expectPgError(ins('X6', { ...base, vendor: 'Hilan' }), { code: '23514', msg: /differ from the template row/ });
    await expectPgError(ins('X7', base, { GROSS_WAGES: { DR: '5100' } }), { code: '23514', msg: /PAYROLL_GL_MAP_INVALID/ });
    await expectPgError(ins('X8', { ...base, decimal_scale: 3 }), { code: '23514', msg: /\$\.decimal_scale: 0 or 2/ });
    // the CSV allOf branch: a CSV map with slices instead of columns
    expect(await admin(async (c) => (await c.query<{ e: string[] }>(
      `SELECT ledger.r4_validate_payroll_column_map(column_map_jsonb || '{"columns":null,"fixed_width_slices":{}}'::jsonb) AS e
         FROM ledger.payroll_import_templates WHERE tenant_id = $1 AND template_code = 'SYNEL_CSV_V1'`, [A.tenantId])).rows[0]!.e, A.tenantId))
      .toEqual(['CSV: columns must be an object', 'CSV: fixed_width_slices must be null']);
    // a Pack-B-only tenant cannot even seed
    await expectPgError(t3(TEST_DB, B, (c) => c.query(`SELECT ledger.r4_seed_payroll_import_templates($1)`, [B.tenantId])),
      { msg: /PACK_NOT_ENABLED: PACK_FINANCE_OPS/ });
    // ...nor slip a template in as a BYPASSRLS session (pack-off refusal ported from Pack D's dropped validator, 0094)
    await expectPgError(admin((c) => c.query(
      `INSERT INTO ledger.payroll_import_templates (tenant_id, template_code, vendor_name, file_format, encoding, column_map_jsonb, component_gl_map_jsonb)
       VALUES ($1, 'MALAM_TXT_FIXED_V1', 'Malam', 'TXT_FIXED', 'CP862_VISUAL', $2::jsonb, '{}'::jsonb)`, [B.tenantId, JSON.stringify(base)]), B.tenantId),
      { code: '42501', msg: /R4_PACK_DISABLED: .*PACK_FINANCE_OPS is not enabled/ });
    // a fallback account must exist in the tenant's chart (also ported)
    await expectPgError(ins('X9', base, { GROSS_WAGES: { DEBIT: '9999' } }), { code: '23503', msg: /PAYROLL_TEMPLATE_ACCOUNT_UNKNOWN/ });
  });

  it('#45 all 7 vendor fixtures across 5 formats -> balanced side-aware #66 lines and a #47 header that inserts', async () => {
    const hilan = await importFile('HILAN_FNC_V1', HILAN);
    expect(shape(hilan)).toEqual(['GROSS_WAGES DEBIT 1000000 @5100', 'NET_WAGES CREDIT 750000 @2110', 'INCOME_TAX_102 CREDIT 250000 @2120']);
    expect(hilan.batch).toMatchObject({ gross_wages_agorot: 1000000, employee_income_tax_102_agorot: 250000, net_wages_payable_agorot: 750000,
      source_payroll_system: 'Hilan', fiscal_period_id: periodJun, created_by: A.ownerId });

    const malam = await importFile('MALAM_TXT_FIXED_V1', MALAM);
    expect(shape(malam)).toEqual(['GROSS_WAGES DEBIT 1000000 @5100', 'EMPLOYER_NI DEBIT 75000 @5120', 'EMPLOYER_NI CREDIT 75000 @2130',
      'EMPLOYEE_NI CREDIT 125000 @2130', 'NET_WAGES CREDIT 875000 @2110']);
    expect(malam.lines[0]!.description).toBe('שכר');      // visual -> logical
    expect(malam.lines[3]!.description).toBe('ביכון');
    expect(malam.totals).toEqual({ debit_agorot: 1075000, credit_agorot: 1075000, line_count: 5 });

    const michpal = await importFile('MICHPAL_MOVEIN_V1', MICHPAL);
    expect(shape(michpal)).toEqual(['GROSS_WAGES DEBIT 800000 @5100', 'EMPLOYER_PENSION DEBIT 52000 @5130', 'EMPLOYER_PENSION CREDIT 52000 @2140',
      'EMPLOYEE_PENSION CREDIT 100000 @2140', 'NET_WAGES CREDIT 700000 @2110']);
    expect(michpal.totals.debit_agorot).toBe(852000);

    const synel = await importFile('SYNEL_CSV_V1', SYNEL);
    expect(shape(synel)).toEqual(['GROSS_WAGES DEBIT 1200000 @5100', 'EMPLOYER_SEVERANCE DEBIT 72000 @5140', 'EMPLOYER_SEVERANCE CREDIT 72000 @2145',
      'EMPLOYEE_HEALTH CREDIT 60000 @2130', 'NET_WAGES CREDIT 1140000 @2110']);
    expect(synel.lines[4]!.description).toBe('Jun, "net"');   // RFC 4180 quoting
    expect(synel.totals.debit_agorot).toBe(1272000);

    const hargal = await importFile('HARGAL_XLSX_V1', null, HARGAL);
    expect(shape(hargal)).toEqual(['GROSS_WAGES DEBIT 1000000 @5100', 'EMPLOYER_STUDY_FUND DEBIT 75000 @5150', 'EMPLOYER_STUDY_FUND CREDIT 75000 @2150',
      'EMPLOYEE_STUDY_FUND CREDIT 100000 @2150', 'NET_WAGES CREDIT 900000 @2110']);
    expect(hargal.totals.debit_agorot).toBe(1075000);

    const oketz = await importFile('OKETZ_CSV_V1', OKETZ);
    expect(shape(oketz)).toEqual(['GROSS_WAGES DEBIT 1500000 @5100', 'NET_WAGES CREDIT 1255000 @2110', 'INCOME_TAX_102 CREDIT 222500 @2120',
      'EMPLOYEE_LOAN_3T CREDIT 22500 @1320']);
    expect(oketz.lines[3]!.employee_loan_id).toBe(loan3t);
    expect(oketz.batch).toMatchObject({ employee_loan_3t_agorot: 22500, net_wages_payable_agorot: 1255000 });

    const shik = await importFile('SHIKLULIT_CSV_V1', shiklulit(SHIKLULIT_ROWS));
    expect(shik.batch).toMatchObject({ gross_wages_agorot: 2000000, employer_ni_agorot: 152000, employer_pension_agorot: 130000,
      employee_income_tax_102_agorot: 320000, employee_ni_agorot: 140000, employee_pension_agorot: 120000, net_wages_payable_agorot: 1420000 });
    expect(shik.totals).toEqual({ debit_agorot: 2282000, credit_agorot: 2282000, line_count: 9 });

    for (const p of [hilan, malam, michpal, synel, hargal, oketz, shik]) {
      expect(p.payload_version).toBe('R4_PAYROLL_IMPORT_V1');
      assertBalancedSideAware(p);
      await provesBatch(p);
    }
    expect(new Set([hilan, malam, michpal, synel, hargal, oketz, shik].map((p) => p.template_code)).size).toBe(7);
    // seven files into one month: each is its own REGULAR batch, numbered 1..7 in import order
    expect([hilan, malam, michpal, synel, hargal, oketz, shik].map((p) => Number(p.batch.batch_seq))).toEqual([1, 2, 3, 4, 5, 6, 7]);
  });

  it('#45 hostile files: unknown key, employer provision without its liability CR (and 1 agora off), wrong sides, both sides, imbalance', async () => {
    await expectPgError(tryImport('SHIKLULIT_CSV_V1', shiklulit([...SHIKLULIT_ROWS, 'SH_BONUS,5100,1.00,0.00,MAIN,x'])),
      { code: '23514', msg: /PAYROLL_UNKNOWN_COMPONENT_KEY: row 11: key "SH_BONUS"/ });
    // employer NI expense with no liability line: rebalance by moving it into net so only the side-aware rule can catch it
    const noLiab = SHIKLULIT_ROWS.filter((r) => !r.startsWith('SH_NI_ER_CR')).map((r) => r.startsWith('SH_NET') ? 'SH_NET,2110,0.00,15720.00,MAIN,NetPay' : r);
    await expectPgError(tryImport('SHIKLULIT_CSV_V1', shiklulit(noLiab)),
      { code: '23514', msg: /PAYROLL_IMPORT_EMPLOYER_SIDE_MISMATCH: EMPLOYER_NI expense DR 152000 <> liability CR 0 agorot/ });
    const oneAgora = SHIKLULIT_ROWS.map((r) => r.startsWith('SH_NI_ER_CR') ? 'SH_NI_ER_CR,2130,0.00,1520.01,MAIN,NI_ER_Liab' : r)
      .map((r) => r.startsWith('SH_GROSS') ? 'SH_GROSS,5100,20000.01,0.00,MAIN,Pay06' : r);
    await expectPgError(tryImport('SHIKLULIT_CSV_V1', shiklulit(oneAgora)),
      { code: '23514', msg: /PAYROLL_IMPORT_EMPLOYER_SIDE_MISMATCH: EMPLOYER_NI expense DR 152000 <> liability CR 152001 agorot/ });
    await expectPgError(tryImport('OKETZ_CSV_V1', OKETZ.replace('NET_WAGES,2110,0.00,12550.00', 'NET_WAGES,2110,12550.00,0.00')),
      { code: '23514', msg: /PAYROLL_IMPORT_SIDE_INVALID: NET_WAGES is credit-only \(debit 1255000 agorot\)/ });
    await expectPgError(tryImport('OKETZ_CSV_V1', OKETZ.replace('GROSS_WAGES,5100,15000.00,0.00', 'GROSS_WAGES,5100,15000.00,1.00')),
      { code: '22023', msg: /PAYROLL_IMPORT_BOTH_SIDES: row 2/ });
    await expectPgError(tryImport('HILAN_FNC_V1', HILAN.replace('C000000750000', 'C000000749999')),
      { code: '23514', msg: /PAYROLL_IMPORT_UNBALANCED: debits 1000000 <> credits 999999 agorot/ });
    await expectPgError(tryImport('HILAN_FNC_V1', HILAN.replace('D202606300051001001D', 'D202606300051001001X')),
      { code: '22023', msg: /PAYROLL_SIDE_CODE_INVALID: line 2: side code "X"/ });
  });

  it('#45 hostile formats and headers: short fixed line, out-of-period date, XLSX error cell, bad amounts, duplicate file, wrong period', async () => {
    await expectPgError(tryImport('MALAM_TXT_FIXED_V1', MALAM.replace('1000021100500200000875000300626CC0001', '10000211005002000008750003006')),
      { code: '22023', msg: /PAYROLL_FIXED_LINE_TOO_SHORT: line 5 has 29 characters, slices need 37/ });
    await expectPgError(tryImport('HILAN_FNC_V1', HILAN.replace('D20260630002120', 'D20260701002120')),
      { code: '23514', msg: /PAYROLL_LINE_DATE_OUT_OF_PERIOD: row 4 is dated 2026-07-01/ });
    await expectPgError(tryImport('HILAN_FNC_V1', HILAN.replace('D20260630002120', 'D20260231002120')),
      { code: '22023', msg: /PAYROLL_DATE_INVALID: row 4: "20260231"/ });
    const errRows = HARGAL.map((r, i) => (i === 2 ? ['SF_ER_EXP', '5150', '#REF!', 'B2B', 'x'] : r));
    await expectPgError(tryImport('HARGAL_XLSX_V1', null, errRows), { code: '22023', msg: /PAYROLL_XLSX_ERROR_CELL: row 3/ });
    await expectPgError(tryImport('SYNEL_CSV_V1', SYNEL.replace('12000.00', '1.2e4')), { code: '22023', msg: /PAYROLL_AMOUNT_INVALID: row 2: amount "1.2e4"/ });
    await expectPgError(tryImport('SYNEL_CSV_V1', SYNEL.replace('"Jun, ""net"""', '"Jun')), { code: '22023', msg: /PAYROLL_CSV_MALFORMED: unterminated/ });
    // ROUND_HALF_UP on exact decimals: 0.005 ILS -> 1 agora (both sides, so the file still balances)
    const half = await importFile('SYNEL_CSV_V1', SYNEL.replace('WAGE,5100,12000.00', 'WAGE,5100,12000.005').replace('11400.00', '11400.005'));
    expect(half.batch).toMatchObject({ gross_wages_agorot: 1200001, net_wages_payable_agorot: 1140001 });
    // the same bytes twice
    const h = { file_sha256_hex: sha('dup-file') };
    const first = await importFile('HILAN_FNC_V1', HILAN, null, h);
    await expectPgError(tryImport('HILAN_FNC_V1', HILAN, null, h), { code: '23505', msg: /PAYROLL_IMPORT_DUPLICATE_FILE/ });
    expect(await admin(async (c) => (await c.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM ledger.payroll_batches WHERE tenant_id = $1 AND file_sha256 = decode($2, 'hex')`,
      [A.tenantId, first.file_sha256_hex])).rows[0]!.n, A.tenantId)).toBe(1);
    // period must be the REGULAR month of the payroll
    const opening = await admin(async (c) => (await c.query<{ id: string }>(
      `SELECT id FROM ledger.fiscal_periods WHERE tenant_id = $1 AND period_kind = 'OPENING' AND start_date = '2026-01-01'`, [A.tenantId])).rows[0]!.id, A.tenantId);
    await expectPgError(tryImport('HILAN_FNC_V1', HILAN, null, { fiscal_period_id: opening, payroll_month: 1 }),
      { code: '22023', msg: /PAYROLL_PERIOD_MISMATCH/ });
    await expectPgError(tryImport('HILAN_FNC_V1', HILAN, null, { file_sha256_hex: 'abc' }), { code: '22023', msg: /PAYROLL_FILE_SHA256_REQUIRED/ });
  });

  it('#45 authority: tier-2 cannot import, the hook is guard-only, staging is append-only, tenant B cannot import', async () => {
    await expectPgError(withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) =>
      c.query(`SELECT ledger.r4_import_payroll_file($1, 'HILAN_FNC_V1', '{}'::jsonb, 'x', NULL)`, [A.tenantId])), { code: '42501' });
    await expectPgError(t3(TEST_DB, A, (c) =>
      c.query(`SELECT ledger.r4_payroll_import_handoff($1, '{}'::jsonb)`, [A.tenantId])), { code: '42501' });
    await expectPgError(admin((c) => c.query(`UPDATE ledger.r4r_payroll_import_staging SET payload = payload WHERE tenant_id = $1`, [A.tenantId]), A.tenantId),
      { code: '42501', msg: /R4_APPEND_ONLY/ });
    await expectPgError(admin((c) => c.query(`DELETE FROM ledger.r4r_payroll_import_staging WHERE tenant_id = $1`, [A.tenantId]), A.tenantId),
      { code: '42501', msg: /R4_APPEND_ONLY/ });
    await expectPgError(t3(TEST_DB, B, (c) => c.query(`SELECT ledger.r4_import_payroll_file($1, 'HILAN_FNC_V1', '{}'::jsonb, 'x', NULL)`, [B.tenantId])),
      { msg: /PACK_NOT_ENABLED: PACK_FINANCE_OPS/ });
    // tenant B sees none of A's staged payloads
    expect(await t3(TEST_DB, B, async (c) => (await c.query(`SELECT 1 FROM ledger.r4r_payroll_import_staging`)).rowCount)).toBe(0);
  });

  it('#45 reconcile_payroll_statutory_due_dates: 15/16/19 shifted to the next tax business day; WHT_102_SUPPLIER untouched', async () => {
    await admin(async (c) => {
      // July 2026 calendar: Fri/Sat off, and the 15th is a synthetic holiday
      await c.query(`INSERT INTO ledger.business_calendar (day, is_bank_business_day, is_tax_business_day, holiday_name_he)
                     SELECT d::date, extract(isodow FROM d) NOT IN (5,6) AND d <> '2026-07-15',
                            extract(isodow FROM d) NOT IN (5,6) AND d <> '2026-07-15',
                            CASE WHEN d = '2026-07-15' THEN 'חג סינתטי' END
                       FROM generate_series('2026-07-01'::date, '2026-07-31'::date, interval '1 day') d
                     ON CONFLICT (day) DO UPDATE SET is_bank_business_day = EXCLUDED.is_bank_business_day,
                       is_tax_business_day = EXCLUDED.is_tax_business_day, holiday_name_he = EXCLUDED.holiday_name_he`);
    });
    const reconcile = () => t3(TEST_DB, A, async (c) => (await c.query<{ tax_kind: string; expected_due_date: string; recorded_due_date: string | null;
                                                                         reconcile_status: string }>(
      `SELECT tax_kind, to_char(expected_due_date, 'YYYY-MM-DD') AS expected_due_date, to_char(recorded_due_date, 'YYYY-MM-DD') AS recorded_due_date,
              reconcile_status FROM ledger.reconcile_payroll_statutory_due_dates($1, 2026, 6)`, [A.tenantId])).rows);
    expect(await reconcile()).toEqual([
      { tax_kind: 'WHT_102_PAYROLL', expected_due_date: '2026-07-16', recorded_due_date: null, reconcile_status: 'MISSING' },
      { tax_kind: 'SOCIAL_SECURITY', expected_due_date: '2026-07-16', recorded_due_date: null, reconcile_status: 'MISSING' },
    ]);
    // Pack D's writer (renamed accrue_* in 0094) records the obligations; the one reconcile function then sees them MATCH
    await t3(TEST_DB, A, (c) => c.query(`SELECT * FROM ledger.accrue_payroll_statutory_due_dates($1, '202606', 15::smallint)`, [A.tenantId]));
    expect(await reconcile()).toEqual([
      { tax_kind: 'WHT_102_PAYROLL', expected_due_date: '2026-07-16', recorded_due_date: '2026-07-16', reconcile_status: 'MATCH' },
      { tax_kind: 'SOCIAL_SECURITY', expected_due_date: '2026-07-16', recorded_due_date: '2026-07-16', reconcile_status: 'MATCH' },
    ]);
    // the read-only reconcile is open to the CPA auditor; the writer is not
    expect((await withRole(TEST_DB, 'il_erp_cpa_auditor', A.tenantId, async (c) =>
      (await c.query(`SELECT 1 FROM ledger.reconcile_payroll_statutory_due_dates($1, 2026, 6)`, [A.tenantId])).rowCount))).toBe(2);
    await expectPgError(withRole(TEST_DB, 'il_erp_cpa_auditor', A.tenantId, (c) =>
      c.query(`SELECT * FROM ledger.accrue_payroll_statutory_due_dates($1, '202606', 15::smallint)`, [A.tenantId])), { code: '42501' });
  });
});
