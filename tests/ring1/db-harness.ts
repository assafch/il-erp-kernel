import crypto from 'node:crypto';
import { Client } from 'pg';
import { runMigrations } from '../../scripts/migrate.js';

export const PG_HOST = process.env.PGHOST ?? 'localhost';
export const PG_PORT = Number(process.env.PGPORT ?? '5439');

// TEST_DB_SUFFIX lets several checkouts (parallel agents / worktrees) run the suite against the same
// PostgreSQL without colliding: every test database name gets "_<suffix>" appended.
const TEST_DB_SUFFIX = (process.env.TEST_DB_SUFFIX ?? '').replace(/[^a-z0-9_]/gi, '').toLowerCase();

export function physicalDbName(dbName: string): string {
  return TEST_DB_SUFFIX && dbName !== 'postgres' ? `${dbName}_${TEST_DB_SUFFIX}` : dbName;
}

export function adminDbUrl(dbName: string): string {
  return `postgresql://postgres@${PG_HOST}:${PG_PORT}/${physicalDbName(dbName)}`;
}

/**
 * Legacy direct-SQL login for the Ring 1-4 harnesses that SET LOCAL ROLE <tier> without a gateway request.
 * Since Layer 6 phase 2 (0299) a context-less call from the gateway login is refused (REQUEST_CONTEXT_REQUIRED), so
 * these harnesses log in as the admin session instead. The tier role's grants and RLS still apply after SET ROLE;
 * permission checks for real users are tested through the gateway (tests/layer6-*).
 */
export function directSqlDbUrl(dbName: string): string {
  return adminDbUrl(dbName);
}

export function gatewayDbUrl(dbName: string): string {
  return `postgresql://il_erp_gateway:il_erp_gateway_dev@${PG_HOST}:${PG_PORT}/${physicalDbName(dbName)}`;
}

export function workerDbUrl(dbName: string): string {
  return `postgresql://il_erp_worker:il_erp_worker_dev@${PG_HOST}:${PG_PORT}/${physicalDbName(dbName)}`;
}

export async function createFreshTestDatabase(dbName: string): Promise<void> {
  const maint = new Client({ connectionString: adminDbUrl('postgres') });
  await maint.connect();
  try {
    await maint.query(
      `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
      [physicalDbName(dbName)]
    );
    await maint.query(`DROP DATABASE IF EXISTS ${physicalDbName(dbName)}`);
    await maint.query(`CREATE DATABASE ${physicalDbName(dbName)}`);
  } finally {
    await maint.end();
  }
  await runMigrations(adminDbUrl(dbName));
}

export async function dropTestDatabase(dbName: string): Promise<void> {
  const maint = new Client({ connectionString: adminDbUrl('postgres') });
  await maint.connect();
  try {
    await maint.query(
      `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
      [physicalDbName(dbName)]
    );
    await maint.query(`DROP DATABASE IF EXISTS ${physicalDbName(dbName)}`);
  } finally {
    await maint.end();
  }
}

export type RuntimeRole =
  | 'il_erp_tier1_ro'
  | 'il_erp_tier2_draft'
  | 'il_erp_tier3_post'
  | 'il_erp_cpa_auditor';

export async function withRoleTx<T>(
  dbName: string,
  role: RuntimeRole,
  tenantId: string | null,
  fn: (client: Client) => Promise<T>
): Promise<T> {
  const client = new Client({ connectionString: directSqlDbUrl(dbName) });
  await client.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL ROLE ${role}`);
    if (tenantId !== null) {
      await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    }
    const res = await fn(client);
    await client.query('COMMIT');
    return res;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    await client.end();
  }
}

export interface TenantFixture {
  tenantId: string;
  ownerId: string;
  cpaId: string;
  operatorId: string;
  apiKeyTier3Id: string;
  apiKeyTier2Id: string;
  fy2025Id: string;
  fy2026Id: string;
  periods2025: Record<number, string>;
  periods2026: Record<number, string>;
  accounts: {
    cash: string;
    bank: string;
    arCustomer: string;
    apSupplier: string;
    vatOutput: string;
    vatInputOther: string;
    vatInputEquip: string;
    vatInputImportOther: string;
    vatInputImportEquip: string;
    retainedEarnings: string;
    revenue: string;
    expense: string;
    vehicleExpense: string;
    reconAdj: string;
    fxDiff: string;
    accruedLiab: string;
    jpyBank: string;
  };
  vatRules: {
    output18: string;
    input18Full: string;
    input18Reg18TwoThirds: string;
    input18Equip: string;
    input18ImportR: string;
    outputExportY: string;
    selfInvM: string;
    selfInvC: string;
  };
}

export async function seedSyntheticTenant(
  dbName: string,
  opts: {
    environment: 'LIVE' | 'SANDBOX';
    vatId: string;
    companyRegId?: string;
    legalName: string;
    vatFilingFrequency?: 'MONTHLY' | 'BIMONTHLY';
  }
): Promise<TenantFixture> {
  const admin = new Client({ connectionString: adminDbUrl(dbName) });
  await admin.connect();
  try {
    await admin.query('BEGIN');

    // Create tenant as il_erp_owner / admin (bypasses RLS only during initial tenant provisioning)
    const tRes = await admin.query<{ id: string }>(
      `INSERT INTO ledger.tenants (
         environment, vat_id, company_reg_id, legal_name, vat_filing_frequency,
         street, house_no, city, zip
       ) VALUES ($1, $2, $3, $4, $5, 'הרצל', '10', 'תל אביב', '6100001')
       RETURNING id`,
      [
        opts.environment,
        opts.vatId,
        opts.companyRegId ?? opts.vatId,
        opts.legalName,
        opts.vatFilingFrequency ?? 'MONTHLY',
      ]
    );
    const tenantId = tRes.rows[0]!.id;
    await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);

    // Users
    const ownerRes = await admin.query<{ id: string }>(
      `INSERT INTO ledger.users (tenant_id, username, full_name, email, role)
       VALUES ($1, 'owner1', 'Synthetic Owner', 'owner@synthetic.example', 'OWNER') RETURNING id`,
      [tenantId]
    );
    const ownerId = ownerRes.rows[0]!.id;

    const cpaRes = await admin.query<{ id: string }>(
      `INSERT INTO ledger.users (tenant_id, username, full_name, email, role)
       VALUES ($1, 'cpa1', 'Synthetic CPA', 'cpa@synthetic.example', 'CPA_AUDITOR') RETURNING id`,
      [tenantId]
    );
    const cpaId = cpaRes.rows[0]!.id;

    const opRes = await admin.query<{ id: string }>(
      `INSERT INTO ledger.users (tenant_id, username, full_name, email, role)
       VALUES ($1, 'oper1', 'Synthetic Operator', 'oper@synthetic.example', 'OPERATOR') RETURNING id`,
      [tenantId]
    );
    const operatorId = opRes.rows[0]!.id;

    // API Keys
    const prefixBase = opts.environment === 'LIVE' ? 'sk_live_' : 'sk_test_';
    const randSuffix = crypto.randomBytes(4).toString('hex');
    const k3Hash = crypto.createHash('sha256').update(`${prefixBase}t3_${randSuffix}`).digest();
    const k2Hash = crypto.createHash('sha256').update(`${prefixBase}t2_${randSuffix}`).digest();

    const k3Res = await admin.query<{ id: string }>(
      `INSERT INTO ledger.api_keys (tenant_id, environment, actor_user_id, tier, key_prefix, key_hash)
       VALUES ($1, $2, $3, 'TIER3_POST', $4, $5) RETURNING id`,
      [tenantId, opts.environment, ownerId, `${prefixBase}3${randSuffix}`, k3Hash]
    );
    const apiKeyTier3Id = k3Res.rows[0]!.id;

    const k2Res = await admin.query<{ id: string }>(
      `INSERT INTO ledger.api_keys (tenant_id, environment, actor_user_id, tier, key_prefix, key_hash)
       VALUES ($1, $2, $3, 'TIER2_DRAFT', $4, $5) RETURNING id`,
      [tenantId, opts.environment, operatorId, `${prefixBase}2${randSuffix}`, k2Hash]
    );
    const apiKeyTier2Id = k2Res.rows[0]!.id;

    // Fiscal Years 2025 & 2026 + periods 0..14
    const createFiscalYear = async (year: number) => {
      const fyRes = await admin.query<{ id: string }>(
        `INSERT INTO ledger.fiscal_years (tenant_id, tax_year, start_date, end_date, status)
         VALUES ($1, $2, $3, $4, 'OPEN') RETURNING id`,
        [tenantId, year, `${year}-01-01`, `${year}-12-31`]
      );
      const fyId = fyRes.rows[0]!.id;
      const periods: Record<number, string> = {};

      // seq 0: OPENING
      const p0 = await admin.query<{ id: string }>(
        `INSERT INTO ledger.fiscal_periods (tenant_id, fiscal_year_id, period_kind, period_seq, period_code, start_date, end_date, gl_status)
         VALUES ($1, $2, 'OPENING', 0, $3, $4, $4, 'OPEN') RETURNING id`,
        [tenantId, fyId, `${year}-00`, `${year}-01-01`]
      );
      periods[0] = p0.rows[0]!.id;

      // seq 1..12: REGULAR months
      for (let m = 1; m <= 12; m++) {
        const mm = String(m).padStart(2, '0');
        const lastDay = new Date(Date.UTC(year, m, 0)).getUTCDate();
        const vatMonth =
          (opts.vatFilingFrequency ?? 'MONTHLY') === 'BIMONTHLY'
            ? String(m % 2 === 1 ? m + 1 : m).padStart(2, '0')
            : mm;
        const pm = await admin.query<{ id: string }>(
          `INSERT INTO ledger.fiscal_periods (
             tenant_id, fiscal_year_id, period_kind, period_seq, period_code,
             vat_report_period, start_date, end_date, gl_status
           ) VALUES ($1, $2, 'REGULAR', $3, $4, $5, $6, $7, 'OPEN') RETURNING id`,
          [
            tenantId,
            fyId,
            m,
            `${year}-${mm}`,
            `${year}${vatMonth}`,
            `${year}-${mm}-01`,
            `${year}-${mm}-${String(lastDay).padStart(2, '0')}`,
          ]
        );
        periods[m] = pm.rows[0]!.id;
      }

      // seq 13: ADJUSTMENT (CPA period)
      const p13 = await admin.query<{ id: string }>(
        `INSERT INTO ledger.fiscal_periods (tenant_id, fiscal_year_id, period_kind, period_seq, period_code, start_date, end_date, gl_status)
         VALUES ($1, $2, 'ADJUSTMENT', 13, $3, $4, $4, 'OPEN') RETURNING id`,
        [tenantId, fyId, `${year}-13`, `${year}-12-31`]
      );
      periods[13] = p13.rows[0]!.id;

      // seq 14: CLOSING
      const p14 = await admin.query<{ id: string }>(
        `INSERT INTO ledger.fiscal_periods (tenant_id, fiscal_year_id, period_kind, period_seq, period_code, start_date, end_date, gl_status)
         VALUES ($1, $2, 'CLOSING', 14, $3, $4, $4, 'OPEN') RETURNING id`,
        [tenantId, fyId, `${year}-14`, `${year}-12-31`]
      );
      periods[14] = p14.rows[0]!.id;

      return { fyId, periods };
    };

    const y25 = await createFiscalYear(2025);
    const y26 = await createFiscalYear(2026);

    // GL Accounts
    const mkAcct = async (params: {
      no: string;
      name: string;
      cls: string;
      side: string;
      sub?: string;
      sysRole?: string | null;
      tbCode: string;
      tbDesc: string;
      f6111?: string | null;
      f6111Cr?: string | null;
      f6111Dr?: string | null;
      ccy?: string;
      singleFx?: boolean;
      vatId?: string | null;
      manual?: boolean;
    }) => {
      const r = await admin.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (
           tenant_id, account_no, account_name, account_class, normal_side,
           subledger_kind, system_role, trial_balance_code, trial_balance_desc,
           form_6111_code, form_6111_code_credit, form_6111_code_debit,
           default_currency, is_single_fx_currency, counterparty_vat_id, allow_manual_posting
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
         RETURNING id`,
        [
          tenantId,
          params.no,
          params.name,
          params.cls,
          params.side,
          params.sub ?? 'GENERAL',
          params.sysRole ?? null,
          params.tbCode,
          params.tbDesc,
          params.f6111 ?? null,
          params.f6111Cr ?? null,
          params.f6111Dr ?? null,
          params.ccy ?? 'ILS',
          params.singleFx ?? false,
          params.vatId ?? null,
          params.manual ?? true,
        ]
      );
      return r.rows[0]!.id;
    };

    const accounts = {
      cash: await mkAcct({ no: '1010', name: 'קופת מזומן', cls: 'ASSET', side: 'DEBIT', sub: 'CASH_BOX', tbCode: '100', tbDesc: 'מזומנים', f6111: '7120' }),
      bank: await mkAcct({ no: '1020', name: 'בנק עסקי ש"ח', cls: 'ASSET', side: 'DEBIT', sub: 'BANK', tbCode: '100', tbDesc: 'בנקים', f6111: '7110', f6111Cr: '8110' }),
      arCustomer: await mkAcct({ no: '12001', name: 'לקוח סינתטי א', cls: 'ASSET', side: 'DEBIT', sub: 'CUSTOMER', tbCode: '120', tbDesc: 'לקוחות', f6111: '7210', vatId: '510000029' }),
      apSupplier: await mkAcct({ no: '22001', name: 'ספק סינתטי א', cls: 'LIABILITY', side: 'CREDIT', sub: 'SUPPLIER', tbCode: '220', tbDesc: 'ספקים', f6111: '8210', f6111Dr: '7320', vatId: '510000037' }),
      vatOutput: await mkAcct({ no: '2410', name: 'מע"מ עסקאות', cls: 'LIABILITY', side: 'CREDIT', sysRole: 'VAT_OUTPUT', tbCode: '240', tbDesc: 'מוסדות מע"מ', f6111: '8420', f6111Dr: '7420' }),
      vatInputOther: await mkAcct({ no: '1410', name: 'מע"מ תשומות אחרות', cls: 'ASSET', side: 'DEBIT', sysRole: 'VAT_INPUT_OTHER', tbCode: '140', tbDesc: 'מוסדות מע"מ', f6111: '7420' }),
      vatInputEquip: await mkAcct({ no: '1420', name: 'מע"מ תשומות ציוד', cls: 'ASSET', side: 'DEBIT', sysRole: 'VAT_INPUT_EQUIPMENT', tbCode: '140', tbDesc: 'מוסדות מע"מ', f6111: '7420' }),
      vatInputImportOther: await mkAcct({ no: '1430', name: 'מע"מ יבוא אחרות', cls: 'ASSET', side: 'DEBIT', sysRole: 'VAT_INPUT_IMPORT_OTHER', tbCode: '140', tbDesc: 'מוסדות מע"מ', f6111: '7420' }),
      vatInputImportEquip: await mkAcct({ no: '1440', name: 'מע"מ יבוא ציוד', cls: 'ASSET', side: 'DEBIT', sysRole: 'VAT_INPUT_IMPORT_EQUIPMENT', tbCode: '140', tbDesc: 'מוסדות מע"מ', f6111: '7420' }),
      retainedEarnings: await mkAcct({ no: '3200', name: 'עודפים', cls: 'EQUITY', side: 'CREDIT', sysRole: 'RETAINED_EARNINGS', tbCode: '300', tbDesc: 'הון ועודפים', f6111: '9210', manual: false }),
      revenue: await mkAcct({ no: '4010', name: 'הכנסות ממכירות', cls: 'REVENUE', side: 'CREDIT', tbCode: '400', tbDesc: 'הכנסות', f6111: '1010' }),
      expense: await mkAcct({ no: '6010', name: 'הוצאות תפעול', cls: 'EXPENSE', side: 'DEBIT', tbCode: '600', tbDesc: 'הוצאות', f6111: '3510' }),
      vehicleExpense: await mkAcct({ no: '6110', name: 'אחזקת רכב תקנה 18', cls: 'EXPENSE', side: 'DEBIT', tbCode: '600', tbDesc: 'הוצאות רכב', f6111: '3410' }),
      reconAdj: await mkAcct({ no: '6220', name: 'הפרשי התאמה ועיגול', cls: 'EXPENSE', side: 'DEBIT', sysRole: 'RECON_ADJ', tbCode: '620', tbDesc: 'מימון והתאמה', f6111: '3640' }),
      fxDiff: await mkAcct({ no: '6210', name: 'הפרשי שער', cls: 'EXPENSE', side: 'DEBIT', sysRole: 'FX_DIFF', tbCode: '620', tbDesc: 'מימון והתאמה', f6111: '3630' }),
      accruedLiab: await mkAcct({ no: '2510', name: 'הוצאות לשלם', cls: 'LIABILITY', side: 'CREDIT', tbCode: '250', tbDesc: 'זכאים', f6111: '8310' }),
      jpyBank: await mkAcct({ no: '1029', name: 'בנק ין יפני', cls: 'ASSET', side: 'DEBIT', sub: 'BANK', tbCode: '100', tbDesc: 'בנקים מט"ח', f6111: '7110', ccy: 'JPY', singleFx: true }),
    };

    // VAT Rules
    const mkVat = async (
      code: string,
      desc: string,
      dir: 'OUTPUT' | 'INPUT',
      bps: number,
      num: number,
      den: number,
      txType: string | null,
      cat: 'OTHER' | 'EQUIPMENT' | null,
      report = true
    ) => {
      const r = await admin.query<{ id: string }>(
        `INSERT INTO ledger.vat_rules (
           tenant_id, rule_code, description, direction, effective_from,
           statutory_rate_bps, deductible_num, deductible_den,
           report_in_pcn874, pcn874_tx_type, default_input_category
         ) VALUES ($1,$2,$3,$4,'2024-01-01',$5,$6,$7,$8,$9,$10) RETURNING id`,
        [tenantId, code, desc, dir, bps, num, den, report, txType, cat]
      );
      return r.rows[0]!.id;
    };

    const vatRules = {
      output18: await mkVat('OUT_18_S', 'עסקה רגילה 18%', 'OUTPUT', 1800, 1, 1, 'S', null),
      input18Full: await mkVat('IN_18_T_FULL', 'תשומה רגילה 100%', 'INPUT', 1800, 1, 1, 'T', 'OTHER'),
      input18Reg18TwoThirds: await mkVat('IN_18_T_2_3', 'תשומת רכב תקנה 18 (2/3)', 'INPUT', 1800, 2, 3, 'T', 'OTHER'),
      input18Equip: await mkVat('IN_18_T_EQP', 'תשומת ציוד 100%', 'INPUT', 1800, 1, 1, 'T', 'EQUIPMENT'),
      input18ImportR: await mkVat('IN_18_R_IMP', 'רשימון יבוא 18%', 'INPUT', 1800, 1, 1, 'R', 'OTHER'),
      outputExportY: await mkVat('OUT_0_Y', 'ייצוא 0%', 'OUTPUT', 0, 1, 1, 'Y', null),
      selfInvM: await mkVat('OUT_18_M', 'חשבונית עצמית עסקאות', 'OUTPUT', 1800, 1, 1, 'M', null),
      selfInvC: await mkVat('IN_18_C', 'חשבונית עצמית תשומות', 'INPUT', 1800, 1, 1, 'C', 'OTHER'),
    };

    await admin.query('COMMIT');
    return {
      tenantId,
      ownerId,
      cpaId,
      operatorId,
      apiKeyTier3Id,
      apiKeyTier2Id,
      fy2025Id: y25.fyId,
      fy2026Id: y26.fyId,
      periods2025: y25.periods,
      periods2026: y26.periods,
      accounts,
      vatRules,
    };
  } catch (err) {
    await admin.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    await admin.end();
  }
}

export async function createDraftJE(
  client: Client,
  params: {
    tenantId: string;
    fyId: string;
    fpId: string;
    postingDate: string;
    createdBy: string;
    signMode?: 'POSITIVE' | 'NEGATIVE';
    entryMode?: string;
    label?: string;
    description?: string;
    reversesEntryId?: string | null;
    lines: Array<{
      accountId: string;
      side: 'DEBIT' | 'CREDIT';
      amount: bigint;
      fxCurrency?: string | null;
      fxAmount?: bigint | null;
      fxRateMicros?: bigint | null;
    }>;
  }
): Promise<{ jeId: string; lineIds: string[] }> {
  const jeRes = await client.query<{ id: string }>(
    `INSERT INTO ledger.journal_entries (
       tenant_id, fiscal_year_id, fiscal_period_id,
       status, sign_mode, entry_mode, entry_type_label,
       posting_date, doc_date, value_date, description,
       reverses_entry_id, created_by
     ) VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$7,$7,$8,$9,$10)
     RETURNING id`,
    [
      params.tenantId,
      params.fyId,
      params.fpId,
      params.signMode ?? 'POSITIVE',
      params.entryMode ?? 'GENERAL',
      params.label ?? 'פקודת יומן',
      params.postingDate,
      params.description ?? 'Synthetic test entry',
      params.reversesEntryId ?? null,
      params.createdBy,
    ]
  );
  const jeId = jeRes.rows[0]!.id;
  const lineIds: string[] = [];

  for (let i = 0; i < params.lines.length; i++) {
    const l = params.lines[i]!;
    const lr = await client.query<{ id: string }>(
      `INSERT INTO ledger.journal_lines (
         tenant_id, journal_entry_id, line_no, account_id, side,
         base_amount_agorot, fx_currency_code, fx_amount_minor, fx_rate_micros
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       RETURNING id`,
      [
        params.tenantId,
        jeId,
        i + 1,
        l.accountId,
        l.side,
        l.amount.toString(),
        l.fxCurrency ?? null,
        l.fxAmount !== undefined && l.fxAmount !== null ? l.fxAmount.toString() : null,
        l.fxRateMicros !== undefined && l.fxRateMicros !== null ? l.fxRateMicros.toString() : null,
      ]
    );
    lineIds.push(lr.rows[0]!.id);
  }

  return { jeId, lineIds };
}
