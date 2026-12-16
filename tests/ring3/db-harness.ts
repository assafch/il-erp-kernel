// Ring 3 (Open Banking & Treasury) test harness — 100% synthetic fixtures.
// Builds on the Ring 2 seed; adds known-plaintext API keys (verified actor binding),
// a synthetic BOI bank directory + business calendar, treasury GL accounts and
// bank / card / cashbox / Open Banking master rows.
import crypto from 'node:crypto';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  directSqlDbUrl,
  gatewayDbUrl,
  workerDbUrl,
  issueApprovalToken,
  Ring2TenantFixture,
  seedRing2Tenant,
} from '../ring2/db-harness.js';

export { adminDbUrl, createFreshTestDatabase, dropTestDatabase, directSqlDbUrl, gatewayDbUrl, workerDbUrl, issueApprovalToken };

export type Ring3Role =
  | 'il_erp_tier1_ro'
  | 'il_erp_tier2_draft'
  | 'il_erp_tier2_issue'
  | 'il_erp_tier3_post'
  | 'il_erp_cpa_auditor'
  | 'il_erp_treasury_worker'
  | 'il_erp_guard';

/** Synthetic bank directory rows (codes real-shaped, names synthetic). */
export const SYNTH_DIRECTORY: Array<[number, number]> = [
  [10, 800], [11, 100], [12, 600], [13, 50], [14, 70], [17, 30], [20, 400],
  [31, 10], [46, 20], [52, 160], [54, 40],
];

export interface Ring3TenantFixture extends Ring2TenantFixture {
  env: 'LIVE' | 'SANDBOX';
  /** U1 = owner (TIER3_POST), U2 = operator (TIER2_DRAFT), U3 = synthetic bookkeeper (TIER3_POST). */
  keys: { u1: string; u2: string; u3: string };
  u3Id: string;
  r3Accounts: {
    bankIls: string; bankEur: string; bankUsd: string; bankGbp: string; bankB: string;
    cashboxEur: string; card1Liab: string; card2Liab: string; cashInTransit: string;
    masavClearing: string; bankFee: string; cashOverShort: string; pdcPayable: string;
  };
  validAccounts12: string[];
  validAccounts10: string[];
  bank: { ils: string; eur: string; b: string };
  cashbox: { main: string; eur: string };
  card1: string;
  conn1: string;
  ext1: string;
}

export async function withR3<T>(
  dbName: string,
  role: Ring3Role,
  tenantId: string | null,
  apiKey: string | null,
  fn: (client: Client) => Promise<T>
): Promise<T> {
  const client = new Client({ connectionString: directSqlDbUrl(dbName) });
  await client.connect();
  try {
    await client.query('BEGIN');
    if (apiKey !== null && tenantId !== null) {
      // bind as tier3 (has EXECUTE), then switch to the requested role
      await client.query(`SET LOCAL ROLE il_erp_tier3_post`);
      await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
      await client.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [tenantId, apiKey]);
    }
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

/** An open transaction for two-session race tests; caller must COMMIT/ROLLBACK and end(). */
export async function openR3Session(
  dbName: string,
  role: Ring3Role,
  tenantId: string,
  apiKey: string | null
): Promise<{ client: Client; pid: number }> {
  const client = new Client({ connectionString: directSqlDbUrl(dbName) });
  await client.connect();
  await client.query('BEGIN');
  if (apiKey !== null) {
    await client.query(`SET LOCAL ROLE il_erp_tier3_post`);
    await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    await client.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [tenantId, apiKey]);
  }
  await client.query(`SET LOCAL ROLE ${role}`);
  await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
  const pid = (await client.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]!.pid;
  return { client, pid };
}

/** Wait until backend `pid` is blocked on a lock (proves the race is real, not sequential). */
export async function waitUntilBlocked(dbName: string, pid: number, timeoutMs = 5000): Promise<void> {
  const admin = new Client({ connectionString: adminDbUrl(dbName) });
  await admin.connect();
  try {
    const t0 = Date.now();
    for (;;) {
      const r = await admin.query<{ w: string | null }>(
        `SELECT wait_event_type AS w FROM pg_stat_activity WHERE pid = $1`,
        [pid]
      );
      if (r.rows[0]?.w === 'Lock') return;
      if (Date.now() - t0 > timeoutMs) throw new Error(`backend ${pid} never blocked on a lock`);
      await new Promise((res) => setTimeout(res, 25));
    }
  } finally {
    await admin.end();
  }
}

export async function expectPgError(
  p: Promise<unknown>,
  opts: { code?: string; msg?: RegExp } = {}
): Promise<{ code: string; message: string }> {
  try {
    await p;
  } catch (e) {
    const err = e as { code?: string; message: string };
    if (opts.code && err.code !== opts.code) {
      throw new Error(`expected SQLSTATE ${opts.code}, got ${err.code}: ${err.message}`);
    }
    if (opts.msg && !opts.msg.test(err.message)) {
      throw new Error(`expected message ${opts.msg}, got: ${err.message}`);
    }
    return { code: err.code ?? '', message: err.message };
  }
  throw new Error('expected a PostgreSQL error, but the statement succeeded');
}

export function sha256(buf: string | Buffer): Buffer {
  return crypto.createHash('sha256').update(buf).digest();
}

export async function seedRing3Tenant(
  dbName: string,
  opts: { environment: 'LIVE' | 'SANDBOX'; vatId: string; deductionsFileNo: string; legalName: string;
          vatFilingFrequency?: 'MONTHLY' | 'BIMONTHLY' }
): Promise<Ring3TenantFixture> {
  const base = await seedRing2Tenant(dbName, opts);
  const admin = new Client({ connectionString: adminDbUrl(dbName) });
  await admin.connect();
  try {
    await admin.query('BEGIN');
    await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [base.tenantId]);

    // ---- global synthetic reference data (idempotent across tenants) ----
    for (const [bank, branch] of SYNTH_DIRECTORY) {
      await admin.query(
        `INSERT INTO ledger.il_bank_directory (bank_code, branch_no, bank_name_he, branch_name_he, synced_at)
         VALUES ($1, $2, $3, $4, now()) ON CONFLICT DO NOTHING`,
        [bank, branch, `בנק סינתטי ${bank}`, `סניף סינתטי ${branch}`]
      );
    }
    await admin.query(
      `INSERT INTO ledger.business_calendar (day, is_bank_business_day, is_tax_business_day)
       SELECT d::date, EXTRACT(ISODOW FROM d) NOT IN (5, 6), EXTRACT(ISODOW FROM d) NOT IN (5, 6)
         FROM generate_series('2025-01-01'::date, '2027-12-31'::date, INTERVAL '1 day') d
       ON CONFLICT DO NOTHING`
    );

    // ---- U3 + known-plaintext TIER3 keys for U1/U2/U3 ----
    const u3 = await admin.query<{ id: string }>(
      `INSERT INTO ledger.users (tenant_id, username, full_name, email, role)
       VALUES ($1, 'treas1', 'Synthetic Bookkeeper', 'treas@synthetic.example', 'BOOKKEEPER') RETURNING id`,
      [base.tenantId]
    );
    const u3Id = u3.rows[0]!.id;
    const rand = crypto.randomBytes(5).toString('hex');
    const pre = opts.environment === 'LIVE' ? 'sk_live_' : 'sk_test_';
    const keys = { u1: `${pre}r3u1_${rand}`, u2: `${pre}r3u2_${rand}`, u3: `${pre}r3u3_${rand}` };
    // OPERATOR may only hold TIER1/TIER2 keys (Ring 1 rule), so U2's key is TIER2_DRAFT
    for (const [k, uid, tier] of [[keys.u1, base.ownerId, 'TIER3_POST'], [keys.u2, base.operatorId, 'TIER2_DRAFT'], [keys.u3, u3Id, 'TIER3_POST']] as const) {
      await admin.query(
        `INSERT INTO ledger.api_keys (tenant_id, environment, actor_user_id, tier, key_prefix, key_hash)
         VALUES ($1, $2, $3, $6, $4, $5)`,
        [base.tenantId, opts.environment, uid, k.slice(0, 12) + crypto.randomBytes(4).toString('hex'), sha256(k), tier]
      );
    }

    // ---- treasury GL accounts ----
    const acct = async (no: string, name: string, cls: string, sub: string, sysRole: string | null, ccy = 'ILS') => {
      const side = cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT';
      const r = await admin.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (
           tenant_id, account_no, account_name, account_class, normal_side, subledger_kind, system_role,
           trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,'100','בנקים ותזרים',$8,$9) RETURNING id`,
        [base.tenantId, no, name, cls, side, sub, sysRole, ccy, ccy !== 'ILS']
      );
      return r.rows[0]!.id;
    };
    const r3Accounts = {
      bankIls: await acct('1101', 'בנק סינתטי ש"ח', 'ASSET', 'BANK', null),
      bankEur: await acct('1102', 'בנק סינתטי יורו', 'ASSET', 'BANK', null, 'EUR'),
      bankUsd: await acct('1103', 'בנק סינתטי דולר', 'ASSET', 'BANK', null, 'USD'),
      bankGbp: await acct('1104', 'בנק סינתטי לישט', 'ASSET', 'BANK', null, 'GBP'),
      bankB: await acct('1105', 'בנק סינתטי ב', 'ASSET', 'BANK', null),
      cashboxEur: await acct('1013', 'קופה יורו', 'ASSET', 'CASH_BOX', null, 'EUR'),
      card1Liab: await acct('2301', 'כרטיס חברה 1', 'LIABILITY', 'CREDIT_CARD', null),
      card2Liab: await acct('2302', 'כרטיס חברה 2', 'LIABILITY', 'CREDIT_CARD', null),
      cashInTransit: await acct('1150', 'כספים בהעברה', 'ASSET', 'GENERAL', 'CASH_IN_TRANSIT'),
      masavClearing: await acct('2350', 'מסלקת מס"ב', 'LIABILITY', 'GENERAL', 'MASAV_CLEARING'),
      bankFee: await acct('6230', 'עמלות בנק', 'EXPENSE', 'GENERAL', 'BANK_FEE_EXPENSE'),
      cashOverShort: await acct('6240', 'הפרשי קופה', 'EXPENSE', 'GENERAL', 'CASH_OVER_SHORT'),
      pdcPayable: await acct('2360', 'שיקים לפירעון', 'LIABILITY', 'GENERAL', 'POSTDATED_CHECKS_PAYABLE'),
    };

    const validAcc = async (bank: number, branch: number, n: number) =>
      (
        await admin.query<{ a: string }>(
          `SELECT a::text AS a FROM generate_series(100000, 900000) a
            WHERE ledger.is_valid_il_bank_account($1::smallint, $2::smallint, a::text) LIMIT $3`,
          [bank, branch, n]
        )
      ).rows.map((r) => r.a);
    const validAccounts12 = await validAcc(12, 600, 12);
    const validAccounts10 = await validAcc(10, 800, 6);

    // ---- guarded master rows: written as il_erp_guard (the kernel's own path) ----
    await admin.query(`SET LOCAL ROLE il_erp_guard`);
    const ba = async (code: string, ccy: string, gl: string, bank: number, branch: number, acc: string) =>
      (
        await admin.query<{ id: string }>(
          `INSERT INTO ledger.bank_accounts (tenant_id, bank_account_code, account_label, institution_kind,
             bank_code, branch_no, account_no_norm, currency_code, gl_account_id)
           VALUES ($1,$2,$3,'ISRAELI_BANK',$4,$5,$6,$7,$8) RETURNING id`,
          [base.tenantId, code, `חשבון ${code}`, bank, branch, acc, ccy, gl]
        )
      ).rows[0]!.id;
    const bank = {
      ils: await ba('BA-ILS', 'ILS', r3Accounts.bankIls, 12, 600, validAccounts12[0]!),
      eur: await ba('BA-EUR', 'EUR', r3Accounts.bankEur, 12, 600, validAccounts12[0]!),
      b: await ba('BA-B', 'ILS', r3Accounts.bankB, 10, 800, validAccounts10[0]!),
    };
    const cbx = async (code: string, ccy: string, gl: string) =>
      (
        await admin.query<{ id: string }>(
          `INSERT INTO ledger.cashboxes (tenant_id, cashbox_code, cashbox_name, currency_code, cash_gl_account_id)
           VALUES ($1,$2,$3,$4,$5) RETURNING id`,
          [base.tenantId, code, `קופה ${code}`, ccy, gl]
        )
      ).rows[0]!.id;
    const cashbox = { main: await cbx('CB-MAIN', 'ILS', base.accounts.cash), eur: await cbx('CB-EUR', 'EUR', r3Accounts.cashboxEur) };
    const card1 = (
      await admin.query<{ id: string }>(
        `INSERT INTO ledger.corporate_cards (tenant_id, card_code, card_label, issuer_name, last4,
           billing_day_of_month, liability_gl_account_id, settlement_bank_account_id)
         VALUES ($1,'CARD-1','כרטיס סינתטי','מנפיק סינתטי','4242',10,$2,$3) RETURNING id`,
        [base.tenantId, r3Accounts.card1Liab, bank.ils]
      )
    ).rows[0]!.id;
    const conn1 = (
      await admin.query<{ id: string }>(
        `INSERT INTO ledger.open_banking_connections (tenant_id, environment, provider_kind, provider_connection_id,
           institution_code, declared_business_vat_id, allow_business, connection_status, consent_valid_until,
           last_successful_sync_at)
         VALUES ($1,$2,'FINANCY_PSD2',$3,'SYNTH-BANK-12',$4,true,'ACTIVE', now() + INTERVAL '60 days', now())
         RETURNING id`,
        [base.tenantId, opts.environment, `conn-${rand}`, opts.vatId]
      )
    ).rows[0]!.id;
    const ext1 = (
      await admin.query<{ id: string }>(
        `INSERT INTO ledger.open_banking_external_accounts (tenant_id, connection_id, provider_account_id,
           provider_account_kind, masked_account_no, currency_code, account_holder_vat_id, allow_business_flag,
           binding_status, bank_account_id, approved_by, approved_at)
         VALUES ($1,$2,'ext-acc-1','CHECKING','XXX-1234','ILS',$3,true,'LINKED_BANK',$4,$5,now()) RETURNING id`,
        [base.tenantId, conn1, opts.vatId, bank.ils, base.ownerId]
      )
    ).rows[0]!.id;

    await admin.query('COMMIT');
    return {
      ...base,
      env: opts.environment,
      keys,
      u3Id,
      r3Accounts,
      validAccounts12,
      validAccounts10,
      bank,
      cashbox,
      card1,
      conn1,
      ext1,
    };
  } catch (err) {
    await admin.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    await admin.end();
  }
}
