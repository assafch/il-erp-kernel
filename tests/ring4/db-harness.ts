// Ring 4 (optional packs) test harness — 100% synthetic fixtures.
// Builds on the Ring 3 seed; adds the Ring 4 control GL accounts and helpers to enable packs
// through the real enable_pack() RPC (approval token minted by a second user) and to run as il_erp_guard.
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  expectPgError,
  directSqlDbUrl,
  gatewayDbUrl,
  workerDbUrl,
  issueApprovalToken,
  Ring3TenantFixture,
  seedRing3Tenant,
  withR3,
} from '../ring3/db-harness.js';

export { adminDbUrl, createFreshTestDatabase, directSqlDbUrl, dropTestDatabase, expectPgError, gatewayDbUrl, issueApprovalToken, withR3, workerDbUrl };

export const PACKS = [
  'PACK_INVENTORY_COMMERCE',
  'PACK_IMPORT_LANDED_COST',
  'PACK_FIXED_ASSETS',
  'PACK_FINANCE_OPS',
] as const;
export type PackCode = (typeof PACKS)[number];

/** Minimal valid settings per pack (CHECKs on tenant_enabled_packs). */
export const DEFAULT_PACK_SETTINGS: Record<PackCode, Record<string, unknown>> = {
  PACK_INVENTORY_COMMERCE: { inventory_costing_method: 'MOVING_AVERAGE', inventory_gl_mode: 'PERPETUAL' },
  PACK_IMPORT_LANDED_COST: { import_receipt_rate_source: 'CUSTOMS_DECLARATION' },
  PACK_FIXED_ASSETS: { depreciation_proration_mode: 'WHOLE_MONTHS', disposal_vat_policy: 'PRO_RATA_PARTIAL' },
  PACK_FINANCE_OPS: {},
};

export interface Ring4TenantFixture extends Ring3TenantFixture {
  r4Accounts: {
    inventoryNonBonded: string; // INVENTORY_NON_BONDED, allow_manual_posting = false
    cogs: string;               // COGS_DEFAULT,         allow_manual_posting = false
    grni: string;               // GRNI_CLEARING,        allow_manual_posting = false
    payrollWagesPayable: string; // PAYROLL_WAGES_PAYABLE, allow_manual_posting = false
    payrollWagesExpense: string; // PAYROLL_WAGES_EXPENSE, allow_manual_posting = false
  };
}

export async function seedRing4Tenant(
  dbName: string,
  opts: { environment: 'LIVE' | 'SANDBOX'; vatId: string; deductionsFileNo: string; legalName: string }
): Promise<Ring4TenantFixture> {
  const base = await seedRing3Tenant(dbName, opts);
  const admin = new Client({ connectionString: adminDbUrl(dbName) });
  await admin.connect();
  try {
    await admin.query('BEGIN');
    await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [base.tenantId]);
    const acct = async (no: string, name: string, cls: string, sysRole: string) => {
      const side = cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT';
      const r = await admin.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (
           tenant_id, account_no, account_name, account_class, normal_side, subledger_kind, system_role,
           trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting
         ) VALUES ($1,$2,$3,$4,$5,'GENERAL',$6,'100','מלאי ושכר סינתטי','ILS',false,false) RETURNING id`,
        [base.tenantId, no, name, cls, side, sysRole]
      );
      return r.rows[0]!.id;
    };
    const r4Accounts = {
      inventoryNonBonded: await acct('1401', 'מלאי סינתטי', 'ASSET', 'INVENTORY_NON_BONDED'),
      cogs: await acct('5101', 'עלות מכר סינתטית', 'EXPENSE', 'COGS_DEFAULT'),
      grni: await acct('2401', 'סחורה בדרך סינתטית', 'LIABILITY', 'GRNI_CLEARING'),
      payrollWagesPayable: await acct('2501', 'שכר לשלם סינתטי', 'LIABILITY', 'PAYROLL_WAGES_PAYABLE'),
      payrollWagesExpense: await acct('6101', 'הוצאות שכר סינתטיות', 'EXPENSE', 'PAYROLL_WAGES_EXPENSE'),
    };
    await admin.query('COMMIT');
    return { ...base, r4Accounts };
  } catch (e) {
    await admin.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    await admin.end();
  }
}

/** Tier-3 session bound to `key` (owner u1 by default). */
export function t3<T>(dbName: string, f: Ring4TenantFixture, fn: (c: Client) => Promise<T>, key = f.keys.u1): Promise<T> {
  return withR3(dbName, 'il_erp_tier3_post', f.tenantId, key, fn);
}

/** Approval token for a pack-level action, approved by U3 (the acting user is U1). */
export function mintPackToken(dbName: string, f: Ring4TenantFixture, action: 'ENABLE_PACK' | 'DISABLE_PACK' | 'UPDATE_PACK_SETTINGS', pack: PackCode): Promise<string> {
  // a bound session may only mint tokens approved by its own actor, so U3 mints (and approves) it
  return t3(dbName, f, async (c) => {
    const target = (await c.query<{ t: string }>(`SELECT ledger.pack_token_target($1, $2) AS t`, [f.tenantId, pack])).rows[0]!.t;
    return issueApprovalToken(c, f.tenantId, action, f.u3Id, target);
  }, f.keys.u3);
}

export async function enablePack(dbName: string, f: Ring4TenantFixture, pack: PackCode, settings = DEFAULT_PACK_SETTINGS[pack]): Promise<string> {
  const tok = await mintPackToken(dbName, f, 'ENABLE_PACK', pack);
  return t3(dbName, f, async (c) =>
    (await c.query<{ id: string }>(`SELECT ledger.enable_pack($1, $2, $3::jsonb, $4) AS id`,
      [f.tenantId, pack, JSON.stringify(settings), tok])).rows[0]!.id);
}

export async function disablePack(dbName: string, f: Ring4TenantFixture, pack: PackCode): Promise<void> {
  const tok = await mintPackToken(dbName, f, 'DISABLE_PACK', pack);
  await t3(dbName, f, (c) => c.query(`SELECT ledger.disable_pack($1, $2, $3)`, [f.tenantId, pack, tok]));
}

/** A transaction as il_erp_guard (BYPASSRLS) with the tenant context set — how pack RPCs run. */
export async function withGuard<T>(dbName: string, tenantId: string, fn: (c: Client) => Promise<T>): Promise<T> {
  // the gateway may not assume il_erp_guard; pack RPCs reach it as SECURITY DEFINER, tests reach it from the admin login
  const client = new Client({ connectionString: adminDbUrl(dbName) });
  await client.connect();
  try {
    await client.query('BEGIN');
    await client.query('SET LOCAL ROLE il_erp_guard');
    await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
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

/** A transaction as a runtime role with only the tenant context (no bound API key). */
export async function withRole<T>(
  dbName: string,
  role: 'il_erp_tier1_ro' | 'il_erp_tier2_draft' | 'il_erp_tier2_issue' | 'il_erp_tier3_post' | 'il_erp_cpa_auditor',
  tenantId: string,
  fn: (c: Client) => Promise<T>
): Promise<T> {
  return withR3(dbName, role, tenantId, null, fn);
}
