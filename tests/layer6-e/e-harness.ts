// Layer 6 lane E (privacy) test helpers. 100% synthetic data. Master rows (customers, suppliers, checks, payroll
// headers, AP inbox files, DLP policies) are written the way the existing ring harnesses write them: as the admin or
// as il_erp_guard, because the kernel has no guard function for creating them. Everything lane E owns goes through
// the lane E functions only.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { Client, Pool } from 'pg';
import type { ExecResult } from '../../src/layer5/gateway.js';
import type { Operation } from '../../src/layer5/operations.js';
import { MemoryQuarantineStore, type ScanSql, ScanWorker, StubScanner } from '../../src/layer6/d-kms-network/scanner.js';
import { PRIVACY_OPERATIONS } from '../../src/layer6/e-privacy/routes.js';
import { adminTx } from '../ring4/pack-a-harness.js';
import { asRole } from '../layer6-d/l6d-harness.js';
import { admin, call, type ConsoleSession, consoleCred, consoleSession, createUser, type L6Tenant } from '../layer6/l6-harness.js';

export const P = PRIVACY_OPERATIONS;
export { adminTx };

let seq = 0;
const next = () => ++seq;

export interface Sessions {
  owner: ConsoleSession;          // OWNER, fresh step-up -> TIER3_POST
  ownerRead: ConsoleSession;      // OWNER, no step-up -> TIER1_READ
  bookkeeper: ConsoleSession;     // BOOKKEEPER, fresh step-up
  operator: ConsoleSession;       // OPERATOR, fresh step-up (role refused by every privacy permission except downloads)
  readonly: ConsoleSession;       // READONLY
  readonlyId: string;
}

export async function sessions(db: string, t: L6Tenant): Promise<Sessions> {
  const readonlyId = await createUser(db, t, 'READONLY', 'ro');
  return {
    owner: await consoleSession(db, t, t.ownerId, { stepup: true }),
    ownerRead: await consoleSession(db, t, t.ownerId),
    bookkeeper: await consoleSession(db, t, t.approverId, { stepup: true }),
    operator: await consoleSession(db, t, t.operatorId, { stepup: true }),
    readonly: await consoleSession(db, t, readonlyId),
    readonlyId,
  };
}

/** One console call; returns the body. */
export async function run<T = Record<string, unknown>>(pool: Pool, s: ConsoleSession, op: Operation, input: Record<string, unknown>): Promise<T> {
  const r: ExecResult = await call(pool, consoleCred(s), 'CONSOLE', op, input);
  return r.body as T;
}

export const refusal = async (p: Promise<unknown>): Promise<{ status?: number; code?: string; message: string }> => {
  try {
    await p;
  } catch (e) {
    return e as { status?: number; code?: string; message: string };
  }
  throw new Error('expected a refusal, the call succeeded');
};

/** n valid Israeli ids (check digit OK), distinct, from a seed offset. */
export async function validIlIds(db: string, n: number, from = 100_000_000): Promise<string[]> {
  return admin(db, async (c) => (await c.query<{ a: string }>(
    `SELECT lpad(a::text, 9, '0') a FROM generate_series($1::bigint, $1::bigint + 5000) a
      WHERE ledger.is_valid_il_id(lpad(a::text, 9, '0')) LIMIT $2`, [from, n])).rows.map((r) => r.a));
}

export async function validBankAccounts(db: string, n: number): Promise<string[]> {
  return admin(db, async (c) => (await c.query<{ a: string }>(
    `SELECT a::text a FROM generate_series(100000, 900000) a
      WHERE ledger.is_valid_il_bank_account(12::smallint, 600::smallint, a::text) LIMIT $1`, [n])).rows.map((r) => r.a));
}

async function glAccount(c: Client, tenantId: string, sub: 'CUSTOMER' | 'SUPPLIER', vat: string | null): Promise<string> {
  const no = `${sub === 'CUSTOMER' ? 'C' : 'S'}E${next()}`;
  return (await c.query<{ id: string }>(
    `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, trial_balance_code,
       trial_balance_desc, subledger_kind, form_6111_code, counterparty_vat_id)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
    [tenantId, no, `חשבון סינתטי ${no}`, sub === 'CUSTOMER' ? 'ASSET' : 'LIABILITY', sub === 'CUSTOMER' ? 'DEBIT' : 'CREDIT',
      sub === 'CUSTOMER' ? '120' : '220', sub === 'CUSTOMER' ? 'לקוחות' : 'ספקים', sub, sub === 'CUSTOMER' ? '7210' : null,
      sub === 'SUPPLIER' ? vat : null])).rows[0]!.id;
}

export async function mkCustomer(
  db: string,
  t: L6Tenant,
  o: { kind?: 'B2C_PRIVATE' | 'TOURIST' | 'B2B_DEALER'; vatId?: string | null; email?: string | null; phone?: string | null;
       passport?: string | null; name?: string; active?: boolean } = {},
): Promise<string> {
  return adminTx(db, t.tenantId, async (c) => {
    const gl = await glAccount(c, t.tenantId, 'CUSTOMER', null);
    await c.query('SET LOCAL ROLE il_erp_guard');
    const id = (await c.query<{ id: string }>(
      `INSERT INTO ledger.customers (tenant_id, customer_no, gl_account_id, customer_kind, is_walkin_b2c_pool, tax_classification,
         legal_name, vat_id, passport_no_for_tourist, phone, email, is_active)
       VALUES ($1,$2,$3,$4,false,'IL_STANDARD',$5,$6,$7,$8,$9,$10) RETURNING id`,
      [t.tenantId, `CE-${next()}`, gl, o.kind ?? 'B2C_PRIVATE', o.name ?? 'לקוח פרטי סינתטי', o.vatId ?? null, o.passport ?? null,
        o.phone ?? null, o.email ?? null, o.active ?? true])).rows[0]!.id;
    await c.query('RESET ROLE');
    return id;
  });
}

export async function mkSupplier(db: string, t: L6Tenant, vatId: string, bankAccount: string | null): Promise<string> {
  return adminTx(db, t.tenantId, async (c) => {
    const gl = await glAccount(c, t.tenantId, 'SUPPLIER', vatId);
    const n = next();
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.suppliers (tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind, tax_classification,
         entity_type_856, legal_name, vat_id, bank_code, bank_branch, bank_account)
       VALUES ($1,$2,$3,$4,'LOCAL','IL_STANDARD','2',$5,$6,$7,$8,$9) RETURNING id`,
      [t.tenantId, `SE-${n}`, String(300000 + n), gl, `ספק סינתטי ${n}`, vatId, bankAccount ? '12' : null, bankAccount ? '600' : null,
        bankAccount])).rows[0]!.id;
  });
}

export async function mkCheck(db: string, t: L6Tenant, customerId: string, dueDate: string, bankAccount: string): Promise<string> {
  return adminTx(db, t.tenantId, async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm, issuer_name,
       payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot, due_date, status, customer_id)
     VALUES ($1,'INCOMING',12,600,$2,$3,'לקוח שיקים סינתטי',true,'חברה סינתטית',true,10000,10000,$4::date,'CLEARED',$5) RETURNING id`,
    [t.tenantId, bankAccount, String(70000 + next()), dueDate, customerId])).rows[0]!.id);
}

export async function mkEsignConsent(db: string, t: L6Tenant, customerId: string, email: string): Promise<void> {
  await adminTx(db, t.tenantId, async (c) => {
    await c.query(
      `INSERT INTO ledger.customer_esign_consents (tenant_id, customer_id, event_kind, consent_method, consented_email, evidence_ref,
         effective_at, recorded_by, retention_until, consent_proof_sha256)
       VALUES ($1,$2,'GRANTED','PORTAL_CLICK',$3,$4,now(),$5,(now() + interval '7 years')::date,$6)`,
      [t.tenantId, customerId, email, `ev-${next()}`, t.ownerId, randomBytes(32)]);
  });
}

export async function mkPayrollBatch(db: string, t: L6Tenant, month: number): Promise<string> {
  return adminTx(db, t.tenantId, async (c) => {
    const period = (await c.query<{ id: string }>(
      `SELECT p.id FROM ledger.fiscal_periods p JOIN ledger.fiscal_years y ON y.tenant_id = p.tenant_id AND y.id = p.fiscal_year_id
        WHERE p.tenant_id = $1 AND y.tax_year = 2026 AND p.period_seq = $2`, [t.tenantId, month])).rows[0]!.id;
    await c.query('SET LOCAL ROLE il_erp_guard');
    const id = (await c.query<{ id: string }>(
      `INSERT INTO ledger.payroll_batches (tenant_id, fiscal_period_id, payroll_year, payroll_month, batch_kind, batch_seq, source_payroll_system,
         employee_count, gross_wages_agorot, employer_ni_agorot, employee_ni_agorot, employee_health_agorot, employee_income_tax_102_agorot,
         employer_pension_agorot, employee_pension_agorot, employer_severance_agorot, employee_study_fund_agorot, employer_study_fund_agorot,
         employee_loan_3t_agorot, other_deductions_agorot, other_deductions_gl_account_id, net_wages_payable_agorot, file_sha256, created_by)
       VALUES ($1,$2,2026,$3,'REGULAR',1,'SYN',2,1000000,0,0,0,0,0,0,0,0,0,0,0,NULL,1000000,$4,$5) RETURNING id`,
      [t.tenantId, period, month, randomBytes(32), t.operatorId])).rows[0]!.id;
    await c.query('RESET ROLE');
    return id;
  });
}

export async function mkInboxFile(db: string, t: L6Tenant): Promise<string> {
  // Lane D (0213) owns ap_inbox_files.scan_status: a new file is QUARANTINED and only the scan pipeline clears it.
  // So the file goes the real way: upload -> enqueue -> one scan-worker pass (stub scanner, in-memory buckets).
  const bytes = Buffer.from(`%PDF-1.7\n% synthetic ${randomUUID()}\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n` +
    `2 0 obj << /Type /Pages /Count 1 >> endobj\n3 0 obj << /Type /Page /Parent 2 0 R >> endobj\n%%EOF\n`, 'latin1');
  const sha = createHash('sha256').update(bytes).digest();
  const uri = `s3://quarantine-bucket/${t.tenantId}/${randomUUID()}.pdf`;
  const fileId = await adminTx(db, t.tenantId, async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.ap_inbox_files (tenant_id, environment, source_channel, file_sha256, quarantine_uri, uploaded_by)
     VALUES ($1,$2,'EMAIL',$3,$4,$5) RETURNING id`, [t.tenantId, t.env, sha, uri, t.ownerId])).rows[0]!.id);
  const store = new MemoryQuarantineStore();
  store.put(uri, bytes, 'v1');
  await asRole(db, 'il_erp_tier2_draft', t.tenantId, (c) => c.query(
    `SELECT ledger.l6d_scan_job_enqueue('AP_INBOX_FILE', $1, $2, 'v1', $3, $4)`, [fileId, uri, sha, bytes.length]));
  const sql: ScanSql = (q, params) => asRole(db, 'il_erp_cdr_worker', null, async (c) => (await c.query(q, params)).rows);
  const done = await new ScanWorker(sql, new StubScanner(), store, 'l6e-fixture').runOnce();
  if (!done.some((r) => (r as { scan_status?: string }).scan_status === 'CLEAN_CDR_READY')) {
    throw new Error(`mkInboxFile: scan did not end CLEAN_CDR_READY: ${JSON.stringify(done)}`);
  }
  return fileId;
}

/** Rows of a lane E table for one tenant, read as the admin inside the tenant context. */
export async function rows<T = Record<string, unknown>>(db: string, tenantId: string, sql: string, params: unknown[] = []): Promise<T[]> {
  return adminTx(db, tenantId, async (c) => (await c.query(sql, params)).rows as T[]);
}

/** A platform-role call (no request context): sets the tenant context, switches role, runs one statement. */
export async function asPlatform<T = Record<string, unknown>>(
  db: string, tenantId: string | null, role: string, sql: string, params: unknown[] = [],
): Promise<T> {
  return adminTx(db, tenantId, async (c) => {
    await c.query(`SET LOCAL ROLE ${role}`);
    return (await c.query(sql, params)).rows[0] as T;
  });
}

/** Synthetic bank 12 / branch 600 in the global bank directory (same idempotent insert as tests/ring3/db-harness.ts). */
export async function seedBankDirectory(db: string): Promise<void> {
  await admin(db, (c) => c.query(
    `INSERT INTO ledger.il_bank_directory (bank_code, branch_no, bank_name_he, branch_name_he, synced_at)
     VALUES (12, 600, 'בנק סינתטי 12', 'סניף סינתטי 600', now()) ON CONFLICT DO NOTHING`));
}
