// Layer 6 lane D test helpers (KMS, IP allowlists, attachment scan). 100% synthetic data; no network, no cloud.
//   The client address is real: the gateway passes it to begin_request() (lane I1). Actors carry the address their
//   console sessions are bound to and send from (actors(db, t, ip)); there is no test seam on request_context any more.
//   installStubMfaFactors() TEST DB ONLY: a minimal ledger.user_mfa_factors (lane A's table) so the bypass-grant
//                           hardware-key check has something to read. Fail-closed without it.
//   asTenant() / asWorker() admin transaction with app.tenant_id + SET LOCAL ROLE (tier role / scan worker role)
//   kmsPreview / kmsCommit / ipalPreview / ipalCommit   the console flow through the real gateway
import type { Client, Pool } from 'pg';
import { type ExecResult } from '../../src/layer5/gateway.js';
import { KMS_NETWORK_MODULE } from '../../src/layer6/d-kms-network/routes.js';
import {
  admin, approveEndToEnd, call, consoleCred, consoleSession, type ConsoleSession, type L6Tenant, LOOPBACK,
} from '../layer6/l6-harness.js';

export const M = KMS_NETWORK_MODULE.operations;

export async function installStubMfaFactors(db: string): Promise<void> {
  await admin(db, async (c) => {
    // Lane A (0181) owns the real table. Use it when it exists.
    if ((await c.query(`SELECT to_regclass('ledger.user_mfa_factors') AS r`)).rows[0].r) return;
    await c.query(`
      CREATE TABLE ledger.user_mfa_factors (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, user_id uuid NOT NULL,
        factor_kind text NOT NULL, attestation_verified boolean NOT NULL, backup_eligible boolean NOT NULL,
        mds_status text NOT NULL, revoked_at timestamptz, UNIQUE (tenant_id, id))`);
    await c.query(`ALTER TABLE ledger.user_mfa_factors ENABLE ROW LEVEL SECURITY`);
    await c.query(`ALTER TABLE ledger.user_mfa_factors FORCE ROW LEVEL SECURITY`);
    await c.query(`CREATE POLICY p_tenant_iso ON ledger.user_mfa_factors FOR ALL USING (tenant_id = ledger.current_tenant_id())`);
    await c.query(`REVOKE ALL ON ledger.user_mfa_factors FROM PUBLIC`);
    await c.query(`GRANT SELECT ON ledger.user_mfa_factors TO il_erp_guard`);
  });
}

export async function addMfaFactor(
  db: string, t: L6Tenant, userId: string,
  o: { kind?: string; backupEligible?: boolean; attested?: boolean; mds?: string } = {},
): Promise<string> {
  return admin(db, async (c) => {
    const real = (await c.query(`SELECT 1 FROM pg_attribute WHERE attrelid = 'ledger.user_mfa_factors'::regclass
                                  AND attname = 'enrolled_via' AND NOT attisdropped`)).rowCount;
    const base = [t.tenantId, userId, o.kind ?? 'WEBAUTHN_ROAMING_HW', o.attested ?? true, o.backupEligible ?? false, o.mds ?? 'FIDO_CERTIFIED'];
    if (!real) {
      return (await c.query<{ id: string }>(
        `INSERT INTO ledger.user_mfa_factors (tenant_id, user_id, factor_kind, attestation_verified, backup_eligible, mds_status)
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, base)).rows[0]!.id;
    }
    // Lane A's real table. Its CHECK allows a WEBAUTHN_ROAMING_HW row only when attested, not backup-eligible and
    // FIDO-certified. Any other key is a synced passkey in real life, so store it as WEBAUTHN_PLATFORM.
    const hwOk = base[3] === true && base[4] === false && base[5] === 'FIDO_CERTIFIED';
    if (base[2] === 'WEBAUTHN_ROAMING_HW' && !hwOk) base[2] = 'WEBAUTHN_PLATFORM';
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.user_mfa_factors (tenant_id, user_id, factor_kind, attestation_verified, backup_eligible, mds_status,
                                            environment, friendly_name, enrolled_via, enrolled_by,
                                            rp_id, credential_id, public_key_cose)
       SELECT $1, $2, $3, $4, $5, $6, t.environment, 'test key', 'BOOTSTRAP_OWNER', $2,
              'erp.test', gen_random_bytes(16), gen_random_bytes(32)
         FROM ledger.tenants t WHERE t.id = $1 RETURNING id`, base)).rows[0]!.id;
  });
}

/** One admin transaction with the tenant GUC set and a role assumed. Commits on success. */
export async function asRole<T>(db: string, role: string, tenantId: string | null, fn: (c: Client) => Promise<T>): Promise<T> {
  return admin(db, async (c) => {
    await c.query('BEGIN');
    try {
      if (tenantId) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
      await c.query(`SET LOCAL ROLE ${role}`);
      const out = await fn(c);
      await c.query('COMMIT');
      return out;
    } catch (e) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw e;
    }
  });
}

export const asGuard = <T>(db: string, tenantId: string | null, fn: (c: Client) => Promise<T>) =>
  asRole(db, 'il_erp_guard', tenantId, fn);

export async function expectSqlError(p: Promise<unknown>, re: RegExp, code?: string): Promise<void> {
  try {
    await p;
  } catch (e) {
    const err = e as { message: string; code?: string };
    if (!re.test(err.message)) throw new Error(`expected ${re}, got: ${err.message}`);
    if (code && err.code !== code) throw new Error(`expected SQLSTATE ${code}, got ${err.code}: ${err.message}`);
    return;
  }
  throw new Error(`expected ${re}, the statement succeeded`);
}

export const refusal = async (p: Promise<unknown>): Promise<{ status?: number; code?: string; message: string }> => {
  try {
    await p;
  } catch (e) {
    return e as { status?: number; code?: string; message: string };
  }
  throw new Error('expected a refusal, the call succeeded');
};

export interface Actors {
  /** BOOKKEEPER requester (step-up: TIER3_POST) */
  requester: ConsoleSession;
  /** OWNER approver (the only role allowed to approve ROTATE_KMS_KEY / MANAGE_IP_ALLOWLIST) */
  owner: ConsoleSession;
  /** the client address both sessions are bound to and every request of these actors comes from */
  ip: string;
}

export async function actors(db: string, t: L6Tenant, ip: string = LOOPBACK): Promise<Actors> {
  return {
    requester: await consoleSession(db, t, t.approverId, { stepup: true, ip }),
    owner: await consoleSession(db, t, t.ownerId, { stepup: true, ip }),
    ip,
  };
}

/** preview by the BOOKKEEPER -> OWNER mints -> BOOKKEEPER commits, all from the actors' address. */
export async function kmsChange(pool: Pool, a: Actors, change: Record<string, unknown>): Promise<ExecResult> {
  const r = await approveEndToEnd(pool, {
    preview: { cred: consoleCred(a.requester, a.ip), channel: 'CONSOLE', op: M.l6d_kms_preview!, input: { change } },
    approver: a.owner,
    approverIp: a.ip,
    commit: { cred: consoleCred(a.requester, a.ip), channel: 'CONSOLE', op: M.l6d_kms_commit!, input: { change } },
  });
  return r.commit;
}

export async function ipalChange(pool: Pool, a: Actors, change: Record<string, unknown>): Promise<ExecResult> {
  const r = await approveEndToEnd(pool, {
    preview: { cred: consoleCred(a.requester, a.ip), channel: 'CONSOLE', op: M.l6d_ipal_preview!, input: { change } },
    approver: a.owner,
    approverIp: a.ip,
    commit: { cred: consoleCred(a.requester, a.ip), channel: 'CONSOLE', op: M.l6d_ipal_commit!, input: { change } },
  });
  return r.commit;
}

/** a console call from `ip` (default: the session's LOOPBACK binding) */
export const consoleCall = (pool: Pool, s: ConsoleSession, opName: string, input: Record<string, unknown>, ip: string = LOOPBACK) =>
  call(pool, consoleCred(s, ip), 'CONSOLE', M[opName]!, input);

export async function kmsKeys(db: string, tenantId: string) {
  return admin(db, async (c) => (await c.query<{
    id: string; key_purpose: string; key_version: number; status: string; kms_provider: string; retention_tax_year: number | null;
    wrapped_dek: Buffer | null; shredded_at: string | null;
  }>(`SELECT id, key_purpose, key_version, status, kms_provider, retention_tax_year, wrapped_dek, shredded_at
        FROM ledger.tenant_kms_keys WHERE tenant_id = $1 ORDER BY key_purpose, key_version`, [tenantId])).rows);
}
