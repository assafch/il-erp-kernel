// Layer 5 infrastructure lane — test harness. 100% synthetic fixtures (no real names,
// VAT ids, bank accounts, phones, e-mails or addresses).
import crypto from 'node:crypto';
import { Client } from 'pg';
import { adminDbUrl, createFreshTestDatabase, directSqlDbUrl, dropTestDatabase, gatewayDbUrl, workerDbUrl } from '../ring1/db-harness.js';

export { adminDbUrl, createFreshTestDatabase, dropTestDatabase, gatewayDbUrl, workerDbUrl };

export interface L5Tenant {
  tenantId: string;
  env: 'LIVE' | 'SANDBOX';
  ownerId: string;
  bookkeeperId: string;
  cpaId: string;
  /** known-plaintext TIER3_POST keys */
  ownerKey: string;
  bookkeeperKey: string;
}

export function sha256(b: string | Buffer): Buffer {
  return crypto.createHash('sha256').update(b).digest();
}

export async function seedL5Tenant(
  dbName: string,
  opts: { env: 'LIVE' | 'SANDBOX'; vatId: string; legalName: string; soloOwnerMode: boolean }
): Promise<L5Tenant> {
  const admin = new Client({ connectionString: adminDbUrl(dbName) });
  await admin.connect();
  try {
    await admin.query('BEGIN');
    const t = await admin.query<{ id: string }>(
      `INSERT INTO ledger.tenants (environment, vat_id, company_reg_id, legal_name, solo_owner_mode)
       VALUES ($1, $2, $2, $3, $4) RETURNING id`,
      [opts.env, opts.vatId, opts.legalName, opts.soloOwnerMode]
    );
    const tenantId = t.rows[0]!.id;
    await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    const user = async (username: string, role: string) =>
      (
        await admin.query<{ id: string }>(
          `INSERT INTO ledger.users (tenant_id, username, full_name, email, role)
           VALUES ($1, $2, $3, $4, $5) RETURNING id`,
          [tenantId, username, `Synthetic ${role}`, `${username}@synthetic.example`, role]
        )
      ).rows[0]!.id;
    const ownerId = await user('owner1', 'OWNER');
    const bookkeeperId = await user('books1', 'BOOKKEEPER');
    const cpaId = await user('cpa1', 'CPA_AUDITOR');
    const rand = crypto.randomBytes(5).toString('hex');
    const pre = opts.env === 'LIVE' ? 'sk_live_' : 'sk_test_';
    const ownerKey = `${pre}l5own_${rand}`;
    const bookkeeperKey = `${pre}l5bk_${rand}`;
    for (const [k, uid] of [[ownerKey, ownerId], [bookkeeperKey, bookkeeperId]] as const) {
      await admin.query(
        `INSERT INTO ledger.api_keys (tenant_id, environment, actor_user_id, tier, key_prefix, key_hash)
         VALUES ($1, $2, $3, 'TIER3_POST', $4, $5)`,
        [tenantId, opts.env, uid, k.slice(0, 12) + crypto.randomBytes(4).toString('hex'), sha256(k)]
      );
    }
    await admin.query('COMMIT');
    return { tenantId, env: opts.env, ownerId, bookkeeperId, cpaId, ownerKey, bookkeeperKey };
  } catch (e) {
    await admin.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    await admin.end();
  }
}

export type L5Role =
  | 'il_erp_tier1_ro'
  | 'il_erp_tier2_draft'
  | 'il_erp_tier3_post'
  | 'il_erp_cpa_auditor'
  | 'il_erp_webhook_worker'
  | 'il_erp_backup_verifier'
  | 'il_erp_vendor_admin';

/**
 * Open a direct-SQL transaction in `role`. With `bindKey`, a verified TIER3 actor is bound first
 * (the kernel's identity path). Caller must COMMIT / ROLLBACK and end().
 * L6 phase 2 (S5): the login is the admin direct-SQL login (directSqlDbUrl), not il_erp_gateway: the 0299 seam refuses
 * a context-less call from the gateway login, and these legacy tests open no request context. A bound key is still a
 * real permission check of that key's user (0299 rule 4).
 */
export async function openSession(
  dbName: string,
  role: L5Role,
  tenantId: string | null,
  bindKey: string | null = null
): Promise<Client> {
  const c = new Client({ connectionString: directSqlDbUrl(dbName) });
  await c.connect();
  await c.query('BEGIN');
  if (bindKey !== null && tenantId !== null) {
    await c.query(`SET LOCAL ROLE il_erp_tier3_post`);
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    await c.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [tenantId, bindKey]);
  }
  await c.query(`SET LOCAL ROLE ${role}`);
  if (tenantId !== null) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
  return c;
}

export async function withSession<T>(
  dbName: string,
  role: L5Role,
  tenantId: string | null,
  bindKey: string | null,
  fn: (c: Client) => Promise<T>
): Promise<T> {
  const c = await openSession(dbName, role, tenantId, bindKey);
  try {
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

/** Superuser / guard transaction (guard = the kernel's own write path). */
export async function withAdmin<T>(
  dbName: string,
  fn: (c: Client) => Promise<T>,
  opts: { asGuard?: boolean; tenantId?: string | null; commit?: boolean } = {}
): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(dbName) });
  await c.connect();
  try {
    await c.query('BEGIN');
    if (opts.tenantId) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [opts.tenantId]);
    if (opts.asGuard) await c.query(`SET LOCAL ROLE il_erp_guard`);
    const r = await fn(c);
    await c.query(opts.commit === false ? 'ROLLBACK' : 'COMMIT');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    await c.end();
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

/** Run `fn` inside a SAVEPOINT so an expected error does not abort the outer transaction. */
export async function inSavepoint<T>(c: Client, fn: () => Promise<T>): Promise<T> {
  await c.query('SAVEPOINT l5i_sp');
  try {
    const r = await fn();
    await c.query('RELEASE SAVEPOINT l5i_sp');
    return r;
  } catch (e) {
    await c.query('ROLLBACK TO SAVEPOINT l5i_sp');
    throw e;
  }
}

/** Mint an approval token bound to (url, events) inside a bound tier-3 session `c`. */
export async function mintWebhookToken(
  c: Client,
  tenantId: string,
  approverId: string,
  action: string,
  url: string,
  events: string[]
): Promise<string> {
  const r = await c.query<{ id: string }>(
    `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
     VALUES ($1, $2, $1, ledger.webhook_registration_payload_sha256($3, $4::text[]), $5, now() + INTERVAL '10 minutes')
     RETURNING id`,
    [tenantId, action, url, events, approverId]
  );
  return r.rows[0]!.id;
}

/** Synthetic "encrypted" secret blob: the test KMS is an XOR with a fixed synthetic key. */
export const TEST_KMS_KEY = Buffer.alloc(48, 0x5a);
export function testEncrypt(plain: Buffer): Buffer {
  const out = Buffer.alloc(48);
  plain.copy(out);
  for (let i = 0; i < out.length; i++) out[i]! ^= TEST_KMS_KEY[i]!;
  return out;
}
export function testDecrypt(enc: Buffer): Buffer {
  const out = Buffer.from(enc);
  for (let i = 0; i < out.length; i++) out[i]! ^= TEST_KMS_KEY[i]!;
  return out.subarray(0, 32);
}
