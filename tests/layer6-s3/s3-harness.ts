// Layer 6 phase 2, lane S3 test harness. 100% synthetic data; no network.
//   enableS3Packs()      PACK_INVENTORY_COMMERCE, PACK_IMPORT_LANDED_COST, PACK_FINANCE_OPS on an L6 tenant (legacy bound
//                        session: the approver mints, the OWNER integration key enables; both pass the 0320 guard)
//   lightApprover()      a user moved to the LIGHT_APPROVER system role through a real IAM change set (holds neither
//                        pricing.read nor standards.read: the non-holder of the all-tier read codes)
//   guardOutcome()       runs one statement in a rawInRequest transaction and classifies the result
import { randomBytes, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import type { OpenBreakGlassInput } from '../../src/layer6/c-security/break-glass.js';
import { DEFAULT_PACK_SETTINGS, issueApprovalToken, withR3 } from '../ring4/db-harness.js';
import {
  admin, call, type ConsoleSession, consoleCred, consoleSession, createApiKey, createUser, type L6Tenant, mintToken, rawInRequest,
} from '../layer6/l6-harness.js';

type Pack = 'PACK_INVENTORY_COMMERCE' | 'PACK_IMPORT_LANDED_COST' | 'PACK_FINANCE_OPS';

export async function enableS3Packs(db: string, t: L6Tenant): Promise<void> {
  const bkKey = await createApiKey(db, t, t.approverId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
  for (const pack of ['PACK_INVENTORY_COMMERCE', 'PACK_IMPORT_LANDED_COST', 'PACK_FINANCE_OPS'] as Pack[]) {
    const tok = await withR3(db, 'il_erp_tier3_post', t.tenantId, bkKey.token, async (c) => {
      const target = (await c.query<{ t: string }>(`SELECT ledger.pack_token_target($1, $2) AS t`, [t.tenantId, pack])).rows[0]!.t;
      return issueApprovalToken(c, t.tenantId, 'ENABLE_PACK', t.approverId, target);
    });
    await withR3(db, 'il_erp_tier3_post', t.tenantId, t.keys.integration.token, (c) =>
      c.query(`SELECT ledger.enable_pack($1, $2, $3::jsonb, $4)`, [t.tenantId, pack, JSON.stringify(DEFAULT_PACK_SETTINGS[pack]), tok]));
  }
}

/** a new OPERATOR-class user moved to LIGHT_APPROVER: preview (BOOKKEEPER) -> OWNER console mint -> commit */
export async function lightApprover(db: string, pool: Pool, t: L6Tenant, owner: ConsoleSession, bk: ConsoleSession): Promise<string> {
  const ops = RBAC_MODULE.operations;
  const uid = await createUser(db, t, 'OPERATOR', 'lightap');
  const role = await admin(db, async (c) => (await c.query<{ id: string }>(
    `SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = 'LIGHT_APPROVER'`, [t.tenantId])).rows[0]!.id);
  const pv = (await call(pool, consoleCred(bk), 'CONSOLE', ops.iam_change_set_preview!, {
    request_kind: 'USER_ROLE_CHANGE', target_role_id: role, beneficiary_user_id: uid, spec: {},
  })).body as Record<string, string>;
  const tok = await mintToken(pool, owner, pv.preview_id!);
  const r = await call(pool, consoleCred(bk), 'CONSOLE', ops.iam_change_set_commit!, {
    change_request_id: pv.change_request_id, approval_token_id: tok,
  });
  if (r.status !== 200 || (r.body as { committed?: boolean }).committed !== true) throw new Error(`fixture: role change failed ${JSON.stringify(r.body)}`);
  return uid;
}

export const lightApproverSession = (db: string, t: L6Tenant, uid: string) => consoleSession(db, t, uid, { stepup: true });

export type Outcome = { kind: 'OK' } | { kind: 'DENIED'; code: string; message: string } | { kind: 'BUSINESS'; code: string; message: string };

/**
 * One statement inside a gateway request (always rolled back).
 * DENIED   = refused by the permission check (SQLSTATE L5403: PERMISSION_DENIED / SCOPE_DENIED / OWNER_APPROVAL_REQUIRED)
 * BUSINESS = the guard passed and the function body refused later (unknown id, unbound Ring 3 actor, state, ...)
 */
export async function guardOutcome(pool: Pool, s: ConsoleSession, role: string, sql: string, args: unknown[]): Promise<Outcome> {
  try {
    await rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s }, 'CONSOLE', role, (c) => c.query(sql, args));
    return { kind: 'OK' };
  } catch (e) {
    const err = e as { code?: string; message: string };
    if (err.code === 'L5403') return { kind: 'DENIED', code: err.code, message: err.message };
    return { kind: 'BUSINESS', code: err.code ?? '', message: err.message };
  }
}

// ------------------------------------------------------------------------------------------------ break-glass fixture
const OPS: string[] = [];

export async function seedPlatformOperators(db: string, n: number): Promise<void> {
  await admin(db, async (c) => {
    await c.query(`INSERT INTO ledger.oidc_issuers (issuer, jwks_uri)
                   VALUES ('https://idp.synthetic.example', 'https://idp.synthetic.example/jwks') ON CONFLICT DO NOTHING`);
    for (let i = 0; i < n; i++) {
      const g = (await c.query<{ id: string }>(
        `INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
         VALUES ('https://idp.synthetic.example', $1, $2, true) RETURNING id`, [`op-${randomUUID()}`, `s3op${i}@synthetic.example`])).rows[0]!.id;
      OPS.push((await c.query<{ id: string }>(
        `INSERT INTO ledger.platform_operators (global_identity_id, operator_code, full_name, operator_role, hw_webauthn_credential_id,
                                                hw_public_key_cose, hw_aaguid)
         VALUES ($1, $2, 'מפעיל סינתטי', 'PLATFORM_SECOPS', $3, $4, $5) RETURNING id`,
        [g, `OP-S3-${i}`, randomBytes(32), randomBytes(64), randomUUID()])).rows[0]!.id);
    }
  });
}

export async function appointPlatformOfficer(db: string): Promise<string> {
  return admin(db, async (c) => {
    await c.query('BEGIN');
    await c.query('SET LOCAL ROLE il_erp_security_officer');
    const r = (await c.query<{ r: { id: string } }>(
      `SELECT ledger.privacy_platform_officer_appoint('ממונה פלטפורמה סינתטי','dpo@platform.example','03-0000000','2026-01-01') r`)).rows[0]!.r.id;
    await c.query('COMMIT');
    return r;
  });
}

export const bgInput = (t: L6Tenant): OpenBreakGlassInput => {
  const op = OPS.shift();
  const co = OPS.shift();
  if (!op || !co) throw new Error('fixture: no platform operator left');
  return {
    targetTenantId: t.tenantId,
    scopeKind: 'TENANT_EMERGENCY_WRITE',
    operatorId: op,
    coApproverId: co,
    operatorChallengeSha256: randomBytes(32),
    coApproverChallengeSha256: randomBytes(32),
    incidentTicketRef: 'SOC-TICKET-0320',
    justification: 'synthetic emergency: lane S3 break-glass test',
    ttlMinutes: 15,
    clientIp: '198.51.100.20',
  };
};
