// Layer 6 lane B — unified RBAC, fail-closed ABAC, IAM change sets, approval revoke, tenant modes, access reviews.
// Synthetic data only. Own database (il_erp_l6b_rbac_test + TEST_DB_SUFFIX).
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Pool, PoolClient } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { OPERATIONS } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import {
  createFreshTestDatabase, DEFAULT_PACK_SETTINGS, dropTestDatabase, issueApprovalToken, withR3,
} from '../ring4/db-harness.js';
import {
  admin, allowTestActionTypes, call, type ConsoleSession, consoleCred, consoleSession, createApiKey, createUser, DUMMY_RESOLVER,
  dummyRouteModule, dummyTarget, gatewayPool, http, installDummyApprovalTarget, keyCred, type L6Key, type L6Tenant, LOOPBACK,
  mintToken, rawInRequest, registerApprovalAction, seedL6Tenants, sha,
} from '../layer6/l6-harness.js';

const DB = 'il_erp_l6b_rbac_test';
const OPS = RBAC_MODULE.operations;
const DUMMY = dummyRouteModule();
const TEST_TYPE = 'L6T_B_CONSOLE';

let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let ownerS: ConsoleSession;
let bkS: ConsoleSession;
let opS: ConsoleSession;
let wh1: string;
let wh2: string;

type Refusal = { status?: number; code?: string; message: string };
const refusal = async (p: Promise<unknown>): Promise<Refusal> => {
  try {
    await p;
  } catch (e) {
    return e as Refusal;
  }
  throw new Error('expected a refusal, the call succeeded');
};

const q = <T = Record<string, unknown>>(sql: string, params: unknown[] = []) =>
  admin(DB, async (c) => (await c.query(sql, params)).rows as T[]);

/** a transaction as il_erp_guard with the tenant context (always rolled back) */
async function asGuard<T>(tenantId: string, fn: (c: import('pg').Client) => Promise<T>): Promise<T> {
  return admin(DB, async (c) => {
    await c.query('BEGIN');
    try {
      await c.query('SET LOCAL ROLE il_erp_guard');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
      return await fn(c);
    } finally {
      await c.query('ROLLBACK');
    }
  });
}

async function iamPreview(s: ConsoleSession, input: Record<string, unknown>) {
  return (await call(pool, consoleCred(s), 'CONSOLE', OPS.iam_change_set_preview!, input)).body as Record<string, string>;
}
async function iamCommit(s: ConsoleSession, changeRequestId: string, tokenId: string) {
  return (await call(pool, consoleCred(s), 'CONSOLE', OPS.iam_change_set_commit!, {
    change_request_id: changeRequestId, approval_token_id: tokenId,
  })).body as Record<string, unknown>;
}
/** preview (requester) -> OWNER mint -> commit (requester) */
async function iamChange(input: Record<string, unknown>, o: { requester?: ConsoleSession; approver?: ConsoleSession } = {}) {
  const requester = o.requester ?? bkS;
  const pv = await iamPreview(requester, input);
  const tok = await mintToken(pool, o.approver ?? ownerS, pv.preview_id!);
  return { pv, tok, commit: await iamCommit(requester, pv.change_request_id!, tok) };
}
const roleId = async (t: L6Tenant, code: string) =>
  (await q<{ id: string }>(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = $2`, [t.tenantId, code]))[0]!.id;
const hasPerm = async (t: L6Tenant, user: string, perm: string, scope: Record<string, unknown> = {}) =>
  (await q<{ ok: boolean }>(`SELECT ledger.has_permission($1, $2, $3, $4::jsonb) ok`, [t.tenantId, user, perm, JSON.stringify(scope)]))[0]!.ok;
const evaluate = async (t: L6Tenant, user: string, perm: string, a: { wh?: string[]; doc?: string; amt?: number; cp?: string } = {}) =>
  (await q<{ d: Record<string, unknown> }>(`SELECT ledger.iam_evaluate_access($1,$2,$3,NULL,$4::uuid[],$5,$6,$7) d`,
    [t.tenantId, user, perm, a.wh ?? null, a.doc ?? null, a.amt ?? null, a.cp ?? null]))[0]!.d;

/** SAVEPOINT-wrapped statement inside a rawInRequest transaction: returns the error instead of aborting the transaction */
async function attempt(c: PoolClient, sql: string, params: unknown[]): Promise<{ code: string; message: string } | null> {
  await c.query('SAVEPOINT a');
  try {
    await c.query(sql, params);
    await c.query('RELEASE SAVEPOINT a');
    return null;
  } catch (e) {
    await c.query('ROLLBACK TO SAVEPOINT a');
    return e as { code: string; message: string };
  }
}
const ASSERT = `SELECT ledger.assert_permission_and_scope($1, NULL, $2::uuid[], $3, $4::bigint, $5)`;

/** an open gateway transaction for an API key (the caller COMMITs or ROLLBACKs and releases it) */
async function openRequest(key: L6Key, role: string): Promise<PoolClient> {
  const c = await pool.connect();
  await c.query('BEGIN');
  const prefix = key.token.slice(0, key.token.lastIndexOf('_'));
  const id = (await c.query<{ api_key_id: string }>(`SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)`,
    [prefix, sha(key.token)])).rows[0]!.api_key_id;
  await c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'REST', NULL, NULL, '127.0.0.1'::inet)`, [id, randomUUID()]);
  await c.query(`SET LOCAL ROLE ${role}`);
  return c;
}

/** a Ring 3 (legacy) approval token minted the legacy way: a tier-3 session bound to the approver's own key */
async function legacyPackToken(t: L6Tenant, approverId: string, approverKey: string, pack: string): Promise<string> {
  return withR3(DB, 'il_erp_tier3_post', t.tenantId, approverKey, async (c) => {
    const target = (await c.query<{ t: string }>(`SELECT ledger.pack_token_target($1, $2) AS t`, [t.tenantId, pack])).rows[0]!.t;
    return issueApprovalToken(c, t.tenantId, 'ENABLE_PACK', approverId, target);
  });
}
const enablePackWith = (t: L6Tenant, pack: 'PACK_INVENTORY_COMMERCE', tok: string) =>
  withR3(DB, 'il_erp_tier3_post', t.tenantId, t.keys.integration.token, (c) =>
    c.query(`SELECT ledger.enable_pack($1, $2, $3::jsonb, $4)`, [t.tenantId, pack, JSON.stringify(DEFAULT_PACK_SETTINGS[pack]), tok]));

describe('Layer 6 lane B — RBAC, ABAC, IAM change sets, approval revoke, tenant modes, access reviews', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    await installDummyApprovalTarget(DB);
    await allowTestActionTypes(DB, [TEST_TYPE]);
    await registerApprovalAction(DB, { actionType: TEST_TYPE, resolver: DUMMY_RESOLVER, consoleOnly: true });
    pool = gatewayPool(DB, 4);
    ownerS = await consoleSession(DB, S, S.ownerId, { stepup: true });
    bkS = await consoleSession(DB, S, S.approverId, { stepup: true });
    opS = await consoleSession(DB, S, S.operatorId);
  }, 300_000);
  afterAll(async () => {
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ bootstrap / backfill
  it('bootstrap: every user has an active system role mirrored in users.role; each tenant has 9 system roles and one INITIAL_PROVISIONING row', async () => {
    const [u] = await q<{ missing: number; mismatched: number }>(
      `SELECT count(*) FILTER (WHERE u.tenant_role_id IS NULL)::int missing,
              count(*) FILTER (WHERE r.legacy_role_class IS DISTINCT FROM u.role)::int mismatched
         FROM ledger.users u LEFT JOIN ledger.tenant_roles r ON r.tenant_id = u.tenant_id AND r.id = u.tenant_role_id`);
    expect(u).toEqual({ missing: 0, mismatched: 0 });
    const roles = await q<{ n: number }>(`SELECT count(*)::int n FROM ledger.tenant_roles WHERE tenant_id = $1 AND is_system_role`, [S.tenantId]);
    expect(roles[0]!.n).toBe(9);
    const modes = await q<{ from_mode: string; to_mode: string; transition_reason: string }>(
      `SELECT from_mode, to_mode, transition_reason FROM ledger.tenant_mode_transitions WHERE tenant_id = $1`, [S.tenantId]);
    expect(modes).toEqual([{ from_mode: 'PROVISIONING', to_mode: 'DUAL', transition_reason: 'INITIAL_PROVISIONING' }]);
    // the OWNER role holds iam.manage, the BOOKKEEPER role does not; both were seeded by the 2 BOOTSTRAP_SEED change sets
    expect(await hasPerm(S, S.ownerId, 'iam.manage')).toBe(true);
    expect(await hasPerm(S, S.approverId, 'iam.manage')).toBe(false);
    const boot = await q<{ n: number }>(`SELECT count(*)::int n FROM ledger.iam_change_sets WHERE tenant_id = $1 AND change_kind = 'BOOTSTRAP_SEED'`, [S.tenantId]);
    expect(boot[0]!.n).toBe(2);
  });

  // ------------------------------------------------------------------------------------------------ #3 no direct IAM DML
  it('#3 IAM tables change only inside a change set: direct DML is refused for every role, and a forged GUC is not a credential', async () => {
    const own = await roleId(S, 'OWNER');
    for (const sql of [
      `INSERT INTO ledger.tenant_roles (tenant_id, role_code, role_name, base_pg_tier, legacy_role_class) VALUES ('${S.tenantId}','HACK','x','TIER3_POST','BOOKKEEPER')`,
      `UPDATE ledger.tenant_roles SET role_name = 'x' WHERE id = '${own}'`,
      `UPDATE ledger.users SET tenant_role_id = '${own}' WHERE id = '${S.operatorId}'`,
      `DELETE FROM ledger.tenant_role_permissions WHERE tenant_role_id = '${own}'`,
      `UPDATE ledger.users SET last_access_review_at = now() WHERE id = '${S.operatorId}'`,
    ]) {
      const e = await refusal(admin(DB, (c) => c.query(sql)));
      expect(e.code, sql).toBe('42501');
      expect(e.message, sql).toMatch(/IAM_CHANGE_SET_REQUIRED|IAM_|R3_/);
    }
    // a new user may only get the system role of its own users.role outside a change set (same path as createUser)
    const insUser = (name: string, rid: string) => `INSERT INTO ledger.users (tenant_id, username, full_name, email, role, tenant_role_id)
       VALUES ('${S.tenantId}', '${name}', 'Synthetic Sneak', '${name}@synthetic.example', 'OPERATOR', '${rid}')`;
    const eIns = await refusal(admin(DB, (c) => c.query(insUser('sneak1', own))));
    expect(eIns.code).toBe('42501');
    expect(eIns.message).toMatch(/^IAM_CHANGE_SET_REQUIRED: a new user gets the system role of users\.role/);
    const opRole = await roleId(S, 'OPERATOR');
    const ok = await admin(DB, async (c) => {                  // positive control: the matching system role is accepted
      await c.query('BEGIN');
      try {
        return (await c.query<{ tenant_role_id: string }>(`${insUser('sneak2', opRole)} RETURNING tenant_role_id`)).rows[0]!.tenant_role_id;
      } finally {
        await c.query('ROLLBACK');
      }
    });
    expect(ok).toBe(opRole);
    // even il_erp_guard: a change-set id in the GUC that was not opened in THIS transaction is refused
    const [cs] = await q<{ id: string }>(`SELECT id FROM ledger.iam_change_sets WHERE tenant_id = $1 LIMIT 1`, [S.tenantId]);
    const e = await refusal(asGuard(S.tenantId, async (c) => {
      await c.query(`SELECT set_config('app.iam_change_set_id', $1, true)`, [cs!.id]);
      await c.query(`UPDATE ledger.tenant_roles SET role_name = 'x' WHERE id = $1`, [own]);
    }));
    expect(e.code).toBe('42501');
    expect(e.message).toMatch(/IAM_CHANGE_SET_REQUIRED/);
    // a tier-3 gateway session cannot write users.tenant_role_id either
    const e2 = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: ownerS }, 'CONSOLE', 'il_erp_tier3_post',
      (c) => c.query(`UPDATE ledger.users SET tenant_role_id = $1 WHERE id = $2`, [own, S.operatorId])));
    expect(e2.code).toBe('42501');
    // the direct legacy role change still meets the Ring 3 dual-approver floor first (tests/ring3 contract)
    const e3 = await refusal(admin(DB, (c) => c.query(`UPDATE ledger.users SET role = 'OPERATOR' WHERE id = $1`, [S.approverId])));
    expect(e3.message).toMatch(/R3_DUAL_APPROVER_FLOOR|IAM_CHANGE_SET_REQUIRED/);
  });

  it('#3 #40 only an OWNER approves MANAGE_IAM; an OPERATOR cannot request; an AGENT / MCP caller is refused (console-only)', async () => {
    const op = await roleId(S, 'READONLY');
    // the OPERATOR lacks iam.request_change
    const e = await refusal(iamPreview(opS, { request_kind: 'USER_ROLE_CHANGE', target_role_id: op, beneficiary_user_id: S.operatorId, spec: {} }));
    expect(e).toMatchObject({ status: 403, code: 'PERMISSION_DENIED' });
    // a BOOKKEEPER approver (registry allowed_approver_roles = {OWNER}) cannot mint
    const pv = await iamPreview(bkS, { request_kind: 'USER_ROLE_CHANGE', target_role_id: op, beneficiary_user_id: S.operatorId, spec: {} });
    const bk2 = await consoleSession(DB, S, S.keys.agentUserId, { stepup: true });
    const m = await refusal(mintToken(pool, bk2, pv.preview_id!));
    expect(m.status).toBe(403);
    // AGENT key / MCP channel
    const a = await refusal(call(pool, keyCred(S.keys.agent), 'MCP', OPS.iam_change_set_preview!, {
      request_kind: 'USER_ROLE_CHANGE', target_role_id: op, beneficiary_user_id: S.operatorId, spec: {} }));
    expect(a).toMatchObject({ status: 403, code: 'CONSOLE_ONLY_OPERATION' });
    // every lane-B operation is console-only and never an MCP tool
    for (const o of Object.values(OPS)) expect([o.name, o.consoleOnly, o.mcp]).toEqual([o.name, true, false]);
  });

  it('#3 self-elevation: in DUAL mode the OWNER approver may not be the beneficiary of the change', async () => {
    const bk = await roleId(S, 'BOOKKEEPER');
    const pv = await iamPreview(bkS, { request_kind: 'USER_ROLE_CHANGE', target_role_id: bk, beneficiary_user_id: S.ownerId, spec: {} });
    const tok = await mintToken(pool, ownerS, pv.preview_id!);
    const e = await refusal(iamCommit(bkS, pv.change_request_id!, tok));
    expect(e).toMatchObject({ status: 403, code: 'IAM_SELF_ELEVATION_BLOCKED' });
    // rolled back as a whole: the token is still unconsumed and the owner is still OWNER
    const [r] = await q<{ consumed_at: string | null; role: string }>(
      `SELECT t.consumed_at, u.role FROM ledger.approval_tokens t, ledger.users u WHERE t.id = $1 AND u.id = $2`, [tok, S.ownerId]);
    expect(r).toEqual({ consumed_at: null, role: 'OWNER' });
  });

  // ------------------------------------------------------------------------------------------------ #2 lattice
  it('#2 tier lattice: a role never holds a permission outside its tier, at create, at tier change and at catalog narrowing', async () => {
    const e = await refusal(iamChange({ request_kind: 'ROLE_CREATE', spec: {
      role_code: 'DRAFTER_BAD', role_name: 'מנסח', base_pg_tier: 'TIER2_DRAFT', legacy_role_class: 'OPERATOR',
      permissions: ['docs.read', 'payments.approve_masav'] } }));
    // 23514 IAM_TIER_LATTICE_VIOLATION -> 422 VALIDATION_FAILED at the gateway
    expect(e).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    expect(e.message).toMatch(/payments\.approve_masav allows tiers \{TIER3_POST\}, not TIER2_DRAFT/);
    // a valid role, then an UPDATE that would lower its tier below a held permission
    await iamChange({ request_kind: 'ROLE_CREATE', spec: {
      role_code: 'ISSUER', role_name: 'מפיק', base_pg_tier: 'TIER3_POST', legacy_role_class: 'BOOKKEEPER',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions: ['docs.read', 'docs.finalize_invoice'] } });
    const issuer = await roleId(S, 'ISSUER');
    const e2 = await refusal(iamChange({ request_kind: 'ROLE_UPDATE', target_role_id: issuer, spec: { base_pg_tier: 'TIER2_DRAFT' } }));
    expect(e2).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    expect(e2.message).toMatch(/tier TIER2_DRAFT does not allow permission\(s\) .*docs\.finalize_invoice/);
    // narrowing the global catalog must not strand an existing grant
    const e3 = await refusal(admin(DB, (c) => c.query(
      `UPDATE ledger.permission_catalog SET allowed_pg_tiers = ARRAY['TIER2_ISSUE'] WHERE permission_code = 'docs.finalize_invoice'`)));
    expect([e3.code, e3.message]).toEqual(['23514', expect.stringMatching(/^IAM_TIER_LATTICE_VIOLATION: narrowing/)]);
    // system roles are immutable through change sets
    const e4 = await refusal(iamPreview(bkS, { request_kind: 'ROLE_UPDATE', target_role_id: await roleId(S, 'OWNER'), spec: { role_name: 'x' } }));
    expect(e4).toMatchObject({ status: 403, code: 'IAM_SYSTEM_ROLE_IMMUTABLE' });
  });

  // ------------------------------------------------------------------------------------------------ end to end
  it('change set end to end: create a role, assign it, the authority follows; iam_revision grows; a stale approval is refused', async () => {
    const before = (await q<{ iam_revision: string }>(`SELECT iam_revision FROM ledger.tenants WHERE id = $1`, [S.tenantId]))[0]!.iam_revision;
    const { commit } = await iamChange({ request_kind: 'ROLE_CREATE', spec: {
      role_code: 'PAY_CLERK', role_name: 'פקיד תשלומים', base_pg_tier: 'TIER2_DRAFT', legacy_role_class: 'OPERATOR',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'RESTRICTED_LIST', default_max_doc_agorot: 100_000,
      default_max_payment_run_agorot: 50_000, default_max_payments_daily_agorot: 80_000,
      permissions: ['docs.read', 'docs.draft_invoice', 'payments.prepare_run', 'inventory.read', 'inventory.move'] } });
    expect(commit).toMatchObject({ committed: true, request_kind: 'ROLE_CREATE' });
    const clerk = await roleId(S, 'PAY_CLERK');
    // two previews for the same user; the first commit makes the second approval stale
    const readonly = await roleId(S, 'READONLY');
    const pvStale = await iamPreview(bkS, { request_kind: 'USER_ROLE_CHANGE', target_role_id: readonly, beneficiary_user_id: S.operatorId, spec: {} });
    const tokStale = await mintToken(pool, ownerS, pvStale.preview_id!);
    const { commit: c2 } = await iamChange({ request_kind: 'USER_ROLE_CHANGE', target_role_id: clerk, beneficiary_user_id: S.operatorId, spec: {} });
    expect(Number(c2.iam_revision)).toBe(Number(before) + 2);
    const stale = await refusal(iamCommit(bkS, pvStale.change_request_id!, tokStale));
    expect(stale).toMatchObject({ status: 409, code: 'REVISION_CONFLICT' });
    // the authority follows the new role
    const [u] = await q<{ role: string; tenant_role_id: string; revision: string }>(
      `SELECT role, tenant_role_id, revision FROM ledger.users WHERE id = $1`, [S.operatorId]);
    expect([u!.role, u!.tenant_role_id]).toEqual(['OPERATOR', clerk]);
    expect(await hasPerm(S, S.operatorId, 'payments.prepare_run')).toBe(true);
    expect(await hasPerm(S, S.operatorId, 'ledger.post_je')).toBe(false);
    expect(await hasPerm(S, S.operatorId, 'no.such_permission')).toBe(false);
    expect(await hasPerm(S, S.operatorId, 'docs.read', { surprise: 1 })).toBe(false);   // unknown scope key -> deny
    // the console reads
    const roles = (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_roles_list!, {})).body as { roles: Array<{ role_code: string }> };
    expect(roles.roles.map((r) => r.role_code)).toContain('PAY_CLERK');
    const sim = (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_check_access!, {
      user_id: S.operatorId, permission_code: 'payments.prepare_run', scope: { doc_type: 'PAYMENT', amount_agorot: 60_000 } })).body;
    expect(sim).toMatchObject({ allowed: false, code: 'OWNER_APPROVAL_REQUIRED', limit_kind: 'MAX_PAYMENT_RUN_AGOROT' });
  });

  // ------------------------------------------------------------------------------------------------ revoke
  it('approval revoke: an IAM change revokes the affected user\'s pending previews and unconsumed tokens — a revoked token is refused at commit for a registry type AND a legacy type', async () => {
    const x = await createUser(DB, S, 'BOOKKEEPER', 'revx');
    const xKey = await createApiKey(DB, S, x, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
    const xS = await consoleSession(DB, S, x, { stepup: true });
    // registry type: X previews, the OWNER mints (token unconsumed); a second preview of X stays PENDING
    const t1 = await dummyTarget(DB, S, S.operatorId, 'A');
    const t2 = await dummyTarget(DB, S, S.operatorId, 'B');
    const pv1 = (await call(pool, consoleCred(xS), 'CONSOLE', DUMMY.operations.l6t_dummy_preview!, { action_type: TEST_TYPE, target_id: t1 })).body as Record<string, string>;
    const regTok = await mintToken(pool, ownerS, pv1.preview_id!);
    const pv2 = (await call(pool, consoleCred(xS), 'CONSOLE', DUMMY.operations.l6t_dummy_preview!, { action_type: TEST_TYPE, target_id: t2 })).body as Record<string, string>;
    // legacy type: X mints a Ring 3 ENABLE_PACK token the legacy way
    const legacyTok = await legacyPackToken(S, x, xKey.token, 'PACK_INVENTORY_COMMERCE');
    // the IAM change on X
    const { commit } = await iamChange({ request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: x, spec: {
      add: [{ scope_kind: 'ALLOWED_DOC_TYPES', allowed_values: ['305', '320'] }] } });
    expect(Number(commit.previews_revoked)).toBeGreaterThanOrEqual(1);
    expect(Number(commit.tokens_revoked)).toBeGreaterThanOrEqual(2);
    const st = await q<{ id: string; status: string }>(`SELECT id, status FROM ledger.approval_previews WHERE id = ANY ($1::uuid[]) ORDER BY id`, [[pv2.preview_id]]);
    expect(st[0]!.status).toBe('REVOKED');
    const tk = await q<{ id: string; revoked: boolean; consumed: boolean }>(
      `SELECT id, revoked_at IS NOT NULL revoked, consumed_at IS NOT NULL consumed FROM ledger.approval_tokens WHERE id = ANY ($1::uuid[])`, [[regTok, legacyTok]]);
    expect(tk.every((r) => r.revoked && !r.consumed)).toBe(true);
    // registry commit with the revoked token
    const e1 = await refusal(call(pool, consoleCred(xS), 'CONSOLE', DUMMY.operations.l6t_dummy_commit!, { action_type: TEST_TYPE, target_id: t1, approval_token_id: regTok }));
    expect(e1).toMatchObject({ status: 403, code: 'APPROVAL_TOKEN_REVOKED' });
    // legacy commit (Ring 3 _r3_consume_token inside enable_pack) with the revoked token
    const e2 = await refusal(enablePackWith(S, 'PACK_INVENTORY_COMMERCE', legacyTok));
    expect(e2.message).toMatch(/APPROVAL_TOKEN_REVOKED/);
    // a REVOKED preview can never be minted, and revocation is one-way and guard-only
    const e3 = await refusal(mintToken(pool, ownerS, pv2.preview_id!));
    expect(e3.status).toBeGreaterThanOrEqual(400);
    const e4 = await refusal(admin(DB, (c) => c.query(`UPDATE ledger.approval_tokens SET revoked_at = NULL WHERE id = $1`, [regTok])));
    expect(e4.message).toMatch(/APPROVAL_TOKEN_REVOKED/);
    // a fresh legacy token by a non-affected approver still works (and enables the pack for the warehouse tests)
    const bkKey = await createApiKey(DB, S, S.approverId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
    await enablePackWith(S, 'PACK_INVENTORY_COMMERCE', await legacyPackToken(S, S.approverId, bkKey.token, 'PACK_INVENTORY_COMMERCE'));
  });

  // ------------------------------------------------------------------------------------------------ #22 scope limits
  it('#22 user_scope_limits: discriminator CHECK, no overlapping caps (GiST), an expired cap falls back to the role default, warehouses need the pack', async () => {
    const z = await createUser(DB, S, 'OPERATOR', 'scopez');
    const whs = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [S.tenantId]);
      const ids: string[] = [];
      for (const code of ['L6B-W1', 'L6B-W2']) {
        ids.push((await c.query<{ id: string }>(
          `INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind) VALUES ($1,$2,'מחסן סינתטי','REGULAR') RETURNING id`,
          [S.tenantId, code])).rows[0]!.id);
      }
      await c.query('COMMIT');
      return ids;
    });
    wh1 = whs[0]!;
    wh2 = whs[1]!;
    // discriminator: a WAREHOUSE row with an amount
    const commitRaw = async (crId: string, tok: string) => rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: bkS }, 'CONSOLE',
      'il_erp_tier3_post', (c) => c.query(`SELECT ledger.iam_commit_change_set($1, $2)`, [crId, tok]));
    const bad = async (add: unknown[]) => {
      const pv = await iamPreview(bkS, { request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: z, spec: { add } });
      return refusal(commitRaw(pv.change_request_id!, await mintToken(pool, ownerS, pv.preview_id!)));
    };
    expect((await bad([{ scope_kind: 'WAREHOUSE', warehouse_id: wh1, max_amount_agorot: 5 }])).code).toBe('23514');
    expect((await bad([{ scope_kind: 'MAX_DOC_AGOROT' }])).code).toBe('23514');
    expect((await bad([{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 1000, effective_from: '2026-01-01' },
                       { scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 2000, effective_from: '2026-06-01' }])).code).toBe('23P01');
    expect((await bad([{ scope_kind: 'WAREHOUSE', warehouse_id: randomUUID() }])).code).toBe('23503');   // not a warehouse of the tenant
    // an expired cap: the user falls back to the role default (OPERATOR system role: 0)
    await iamChange({ request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: z, spec: { add: [
      { scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 500_000, effective_from: '2020-01-01', effective_to: '2020-12-31' }] } });
    const d = await evaluate(S, z, 'docs.draft_invoice', { doc: '305', amt: 1 });
    expect(d).toMatchObject({ allowed: false, code: 'OWNER_APPROVAL_REQUIRED', limit_agorot: 0 });
    // a live cap lifts it; ending it (effective_to only, never re-opened) drops it again
    const { commit } = await iamChange({ request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: z, spec: { add: [
      { scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 500_000 }] } });
    expect((await evaluate(S, z, 'docs.draft_invoice', { doc: '305', amt: 400_000 })).allowed).toBe(true);
    const [live] = await q<{ id: string }>(`SELECT id FROM ledger.user_scope_limits WHERE change_set_id = $1`, [commit.change_set_id]);
    const e = await refusal(admin(DB, (c) => c.query(`UPDATE ledger.user_scope_limits SET max_amount_agorot = 1 WHERE id = $1`, [live!.id])));
    expect(e.code).toBe('42501');
  });

  // ------------------------------------------------------------------------------------------------ #23 smurfing
  it('#23 anti-smurfing: |amount| caps (credit notes too), a rolling 24h payment cap, a 30-day per-counterparty cap, every warehouse checked', async () => {
    // the operator holds PAY_CLERK (doc 100k, run 50k, daily 80k, warehouses RESTRICTED); give it wh1 and a 30-day cap of 60k
    await iamChange({ request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: S.operatorId, spec: { add: [
      { scope_kind: 'WAREHOUSE', warehouse_id: wh1 },
      { scope_kind: 'MAX_PAYMENTS_PER_COUNTERPARTY_30D_AGOROT', max_amount_agorot: 60_000 }] } });
    const cpA = randomUUID();
    const cpB = randomUUID();
    await rawInRequest(pool, { kind: 'API_KEY', key: S.keys.operatorIntegration }, 'REST', 'il_erp_tier2_draft', async (c) => {
      // daily: 30k + 30k pass, the third 30k (90k > 80k in 24h) escalates to the OWNER
      expect(await attempt(c, ASSERT, ['payments.prepare_run', null, 'PAYMENT', 30_000, cpA])).toBeNull();
      expect(await attempt(c, ASSERT, ['payments.prepare_run', null, 'PAYMENT', 30_000, cpB])).toBeNull();
      const e = await attempt(c, ASSERT, ['payments.prepare_run', null, 'PAYMENT', 30_000, cpB]);
      expect([e?.code, e?.message]).toEqual(['L5403', expect.stringMatching(/^OWNER_APPROVAL_REQUIRED: .*MAX_PAYMENTS_DAILY_AGOROT/)]);
      // a negative amount is judged by |amount|
      const n = await attempt(c, ASSERT, ['payments.prepare_run', null, 'PAYMENT', -30_000, cpB]);
      expect(n?.message).toMatch(/MAX_PAYMENTS_DAILY_AGOROT/);
      // a credit note above the document cap
      const cn = await attempt(c, ASSERT, ['docs.draft_invoice', null, '330', -150_000, null]);
      expect(cn?.message).toMatch(/^OWNER_APPROVAL_REQUIRED: .*MAX_DOC_AGOROT/);
      // a multi-warehouse movement: every warehouse must be in scope
      expect(await attempt(c, ASSERT, ['inventory.move', [wh1], null, null, null])).toBeNull();
      const w = await attempt(c, ASSERT, ['inventory.move', [wh1, wh2], null, null, null]);
      expect(w?.message).toMatch(/^SCOPE_DENIED: warehouse/);
      // a permission the role does not hold, and an unknown one
      expect((await attempt(c, ASSERT, ['ledger.post_je', null, null, null, null]))?.message).toMatch(/^PERMISSION_DENIED/);
      expect((await attempt(c, ASSERT, ['x.unknown', null, null, null, null]))?.message).toMatch(/^PERMISSION_DENIED/);
    });
    await rawInRequest(pool, { kind: 'API_KEY', key: S.keys.operatorIntegration }, 'REST', 'il_erp_tier2_draft', async (c) => {
      // 30 days per counterparty: 40k + 30k to A (70k > 60k) escalates; 30k to B still passes
      expect(await attempt(c, ASSERT, ['payments.prepare_run', null, 'PAYMENT', 40_000, cpA])).toBeNull();
      const e = await attempt(c, ASSERT, ['payments.prepare_run', null, 'PAYMENT', 30_000, cpA]);
      expect(e?.message).toMatch(/MAX_PAYMENTS_PER_COUNTERPARTY_30D_AGOROT/);
      expect(await attempt(c, ASSERT, ['payments.prepare_run', null, 'PAYMENT', 30_000, cpB])).toBeNull();
      // usage rows are server-stamped and guard-only
      const ins = await attempt(c, `INSERT INTO ledger.user_scope_usage (tenant_id, user_id, usage_kind, amount_agorot) VALUES ($1,$2,'PAYMENT',0)`,
        [S.tenantId, S.operatorId]);
      expect(ins?.code).toBe('42501');
    });
  });

  it('#23 FX: a foreign amount uses GREATEST(manual, BOI official); no BOI rate fails closed', async () => {
    const FX = `SELECT ledger.assert_permission_and_scope($1, NULL, NULL, 'PAYMENT', $2::char(3), $3::bigint, $4::bigint, $5::date, $6)`;
    await rawInRequest(pool, { kind: 'API_KEY', key: S.keys.operatorIntegration }, 'REST', 'il_erp_tier2_draft', async (c) => {
      const none = await attempt(c, FX, ['payments.prepare_run', 'USD', 1_000, 1, '2026-12-01', null]);
      expect(none?.message).toMatch(/^OWNER_APPROVAL_REQUIRED: no BOI official USD rate/);
    });
    await admin(DB, (c) => c.query(
      `INSERT INTO ledger.fx_rates (tenant_id, from_currency, to_currency, rate_date, rate_unit, rate_micros, source)
       VALUES ($1, 'USD', 'ILS', '2026-12-01', 1, 3700000, 'BOI_OFFICIAL')`, [S.tenantId]));
    // each case in its own (rolled-back) transaction, so the 24h payment cap never mixes into the FX result
    const fx = (args: unknown[]) => rawInRequest(pool, { kind: 'API_KEY', key: S.keys.operatorIntegration }, 'REST',
      'il_erp_tier2_draft', (c) => attempt(c, FX, ['payments.prepare_run', 'USD', ...args, '2026-12-01', null]));
    // 10,000 cents USD at BOI 3.70 = 37,000 agorot: passes the 50k run cap even with a tiny manual rate (BOI wins)
    expect(await fx([10_000, 1])).toBeNull();
    // 15,000 cents: manual 1.0 would give 15,000 agorot (pass) but BOI gives 55,500 > 50,000 -> escalates
    expect((await fx([15_000, 1_000_000]))?.message).toMatch(/MAX_PAYMENT_RUN_AGOROT/);
    // a manual rate ABOVE the BOI rate is used: 5.00 x 10,000 cents = 50,000 agorot (exactly the cap) passes, 10,001 does not
    expect(await fx([10_000, 5_000_000])).toBeNull();
    expect((await fx([10_001, 5_000_000]))?.message).toMatch(/MAX_PAYMENT_RUN_AGOROT/);
  });

  it('#23 the 24h payment cap holds across COMMITTED requests and serializes CONCURRENT ones (per-user advisory lock)', async () => {
    const k = S.keys.operatorIntegration;
    const c1 = await openRequest(k, 'il_erp_tier2_draft');
    const c2 = await openRequest(k, 'il_erp_tier2_draft');
    try {
      await c1.query(ASSERT, ['payments.prepare_run', null, 'PAYMENT', 50_000, randomUUID()]);   // holds the user lock
      let settled = false;
      const p2 = c2.query(ASSERT, ['payments.prepare_run', null, 'PAYMENT', 50_000, randomUUID()]).finally(() => { settled = true; });
      p2.catch(() => undefined);
      await new Promise((r) => setTimeout(r, 300));
      expect(settled).toBe(false);                       // the second request waits for the first
      await c1.query('COMMIT');
      const e = await refusal(p2);                       // and then sees its committed usage: 50k + 50k > 80k
      expect(e.message).toMatch(/^OWNER_APPROVAL_REQUIRED: .*MAX_PAYMENTS_DAILY_AGOROT/);
    } finally {
      await c2.query('ROLLBACK').catch(() => undefined);
      c1.release();
      c2.release();
    }
    const c3 = await openRequest(k, 'il_erp_tier2_draft');
    try {
      await c3.query(ASSERT, ['payments.prepare_run', null, 'PAYMENT', 25_000, randomUUID()]);   // 75k: still under 80k
      await c3.query('COMMIT');
    } finally {
      c3.release();
    }
    const c4 = await openRequest(k, 'il_erp_tier2_draft');
    try {
      const e = await refusal(c4.query(ASSERT, ['payments.prepare_run', null, 'PAYMENT', 10_000, randomUUID()]));
      expect(e.message).toMatch(/75000 \+ 10000 agorot in 24h exceeds MAX_PAYMENTS_DAILY_AGOROT/);
    } finally {
      await c4.query('ROLLBACK').catch(() => undefined);
      c4.release();
    }
    const [u] = await q<{ n: number; total: string }>(
      `SELECT count(*)::int n, sum(amount_agorot)::text total FROM ledger.user_scope_usage WHERE user_id = $1`, [S.operatorId]);
    expect(u).toEqual({ n: 2, total: '75000' });
  });

  // ------------------------------------------------------------------------------------------------ #24 OWNER escalation
  it('#24 an over-limit preview needs an OWNER: required_approver_role = OWNER refuses a BOOKKEEPER mint; the marker is one-way and guard-only', async () => {
    const t = await dummyTarget(DB, S, S.operatorId, 'big');
    const reqS = await consoleSession(DB, S, S.keys.agentUserId, { stepup: true });   // requester: neither creator nor approver
    const pv = (await call(pool, consoleCred(reqS), 'CONSOLE', DUMMY.operations.l6t_dummy_preview!, { action_type: TEST_TYPE, target_id: t })).body as Record<string, string>;
    // the over-limit decision the guard would act on
    expect(await evaluate(S, S.operatorId, 'docs.draft_invoice', { doc: '305', amt: 150_000 }))
      .toMatchObject({ allowed: false, code: 'OWNER_APPROVAL_REQUIRED' });
    const e0 = await refusal(admin(DB, (c) => c.query(`UPDATE ledger.approval_previews SET required_approver_role = 'OWNER' WHERE id = $1`, [pv.preview_id])));
    expect(e0.code).toBe('42501');
    await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_guard');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [S.tenantId]);
      await c.query(`SELECT ledger.iam_mark_preview_owner_required($1)`, [pv.preview_id]);
      await c.query('COMMIT');
    });
    const e1 = await refusal(asGuard(S.tenantId, (c) => c.query(`UPDATE ledger.approval_previews SET required_approver_role = 'BOOKKEEPER' WHERE id = $1`, [pv.preview_id])));
    expect(e1.code).toBe('42501');
    const m = await refusal(mintToken(pool, bkS, pv.preview_id!));
    expect(m).toMatchObject({ status: 403, code: 'APPROVAL_APPROVER_INVALID' });
    const tok = await mintToken(pool, ownerS, pv.preview_id!);
    const done = await call(pool, consoleCred(reqS), 'CONSOLE', DUMMY.operations.l6t_dummy_commit!, { action_type: TEST_TYPE, target_id: t, approval_token_id: tok });
    expect((done.body as Record<string, unknown>).committed).toBe(true);
  });

  // ------------------------------------------------------------------------------------------------ #4 key downgrade
  it('#4 (PARTIAL) a role downgrade revokes the user\'s API keys above the new role in the same transaction', async () => {
    const y = await createUser(DB, S, 'BOOKKEEPER', 'keyy');
    const k3 = await createApiKey(DB, S, y, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
    const k1 = await createApiKey(DB, S, y, { keyClass: 'INTEGRATION', tier: 'TIER1_READ', channels: ['REST'] });
    const { commit } = await iamChange({ request_kind: 'USER_ROLE_CHANGE', target_role_id: await roleId(S, 'READONLY'), beneficiary_user_id: y, spec: {} });
    expect(commit.api_keys_revoked).toBe(1);
    const keys = await q<{ id: string; revoked: boolean }>(`SELECT id, revoked_at IS NOT NULL revoked FROM ledger.api_keys WHERE actor_user_id = $1 ORDER BY tier DESC`, [y]);
    expect(Object.fromEntries(keys.map((k) => [k.id, k.revoked]))).toEqual({ [k3.id]: true, [k1.id]: false });
    const e = await refusal(call(pool, keyCred(k3), 'REST', OPERATIONS.ap_inbox_list, {}));
    expect(e.status).toBe(401);
  });

  it('Ring 3 dual-approver floor still fires on a role change made by a change set', async () => {
    // tenant L: OWNER + 2 BOOKKEEPERs. Downgrade one (ok), then the last one (floor: DUAL needs a second approver)
    const lOwner = await consoleSession(DB, L, L.ownerId, { stepup: true });
    const lBk = await consoleSession(DB, L, L.approverId, { stepup: true });
    const ro = await roleId(L, 'READONLY');
    await iamChange({ request_kind: 'USER_ROLE_CHANGE', target_role_id: ro, beneficiary_user_id: L.keys.agentUserId, spec: {} },
      { requester: lBk, approver: lOwner });
    const pv = await iamPreview(lBk, { request_kind: 'USER_ROLE_CHANGE', target_role_id: ro, beneficiary_user_id: L.approverId, spec: {} });
    const tok = await mintToken(pool, lOwner, pv.preview_id!);
    const e = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: lBk }, 'CONSOLE', 'il_erp_tier3_post',
      (c) => c.query(`SELECT ledger.iam_commit_change_set($1, $2)`, [pv.change_request_id, tok])));
    expect(e.message).toMatch(/R3_DUAL_APPROVER_FLOOR/);
  });

  // ------------------------------------------------------------------------------------------------ #9 tenant modes
  it('#9 (PARTIAL) tenant modes: SOLO_OWNER -> DUAL only when a second approver identity is activated; downgrades wait for lane A / Ring 3', async () => {
    const tenantId = (await q<{ id: string }>(
      `INSERT INTO ledger.tenants (environment, vat_id, company_reg_id, legal_name, vat_filing_frequency, street, house_no, city, zip, solo_owner_mode)
       VALUES ('SANDBOX','510000052','510000052','עסק יחיד סינתטי בע"מ','MONTHLY','הרצל','12','חיפה','3100001', true) RETURNING id`))[0]!.id;
    const T = { tenantId, env: 'SANDBOX' as const };
    const owner = await createUser(DB, T, 'OWNER', 'solo');
    const op = await createUser(DB, T, 'OPERATOR', 'solop');
    const cpa = await createUser(DB, T, 'OPERATOR', 'solocpa');
    const own = await consoleSession(DB, T as unknown as L6Tenant, owner, { stepup: true });
    const role = async (code: string) => (await q<{ id: string }>(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = $2`, [tenantId, code]))[0]!.id;
    const solo = async (input: Record<string, unknown>) => iamChange(input, { requester: own, approver: own });
    // a CPA never switches the tenant to DUAL
    const c1 = await solo({ request_kind: 'USER_ROLE_CHANGE', target_role_id: await role('CPA_AUDITOR'), beneficiary_user_id: cpa, spec: {} });
    expect(c1.commit.tenant_mode).toBeNull();
    // the solo OWNER may change its own scope, never its own role
    const selfRole = await iamPreview(own, { request_kind: 'USER_ROLE_CHANGE', target_role_id: await role('BOOKKEEPER'), beneficiary_user_id: owner, spec: {} });
    const selfTok = await mintToken(pool, own, selfRole.preview_id!);
    expect(await refusal(iamCommit(own, selfRole.change_request_id!, selfTok))).toMatchObject({ code: 'IAM_SELF_ELEVATION_BLOCKED' });
    await solo({ request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: owner, spec: { add: [{ scope_kind: 'ALLOWED_DOC_TYPES', allowed_values: ['305'] }] } });
    // a second approver: SOLO_OWNER -> DUAL, recorded with the MANAGE_IAM token
    const c2 = await solo({ request_kind: 'USER_ROLE_CHANGE', target_role_id: await role('BOOKKEEPER'), beneficiary_user_id: op, spec: {} });
    expect(c2.commit.tenant_mode).toBe('DUAL');
    const modes = await q<{ from_mode: string; to_mode: string; transition_reason: string; token: boolean }>(
      `SELECT from_mode, to_mode, transition_reason, approval_token_id IS NOT NULL token FROM ledger.tenant_mode_transitions WHERE tenant_id = $1 ORDER BY created_at, id`, [tenantId]);
    expect(modes).toEqual([
      { from_mode: 'PROVISIONING', to_mode: 'SOLO_OWNER', transition_reason: 'INITIAL_PROVISIONING', token: false },
      { from_mode: 'SOLO_OWNER', to_mode: 'DUAL', transition_reason: 'SECOND_APPROVER_ACTIVATED', token: true }]);
    expect((await q<{ s: boolean }>(`SELECT solo_owner_mode s FROM ledger.tenants WHERE id = $1`, [tenantId]))[0]!.s).toBe(false);
    // the history is append-only and guard-only; a downgrade has no path yet (INTEGRATION NEEDED)
    const e1 = await refusal(admin(DB, (c) => c.query(`DELETE FROM ledger.tenant_mode_transitions WHERE tenant_id = $1`, [tenantId])));
    expect(e1.code).toBe('42501');
    const e2 = await refusal(asGuard(tenantId, (c) => c.query(
      `SELECT ledger._iam_record_mode_transition($1, 'SOLO_OWNER', 'OWNER_REQUESTED_DOWNGRADE', NULL, NULL, NULL, $2)`, [tenantId, owner])));
    expect(e2.message).toMatch(/TENANT_MODE_DOWNGRADE_UNAVAILABLE/);
    const hist = (await call(pool, consoleCred(own), 'CONSOLE', OPS.iam_tenant_mode!, {})).body as { current_mode: string; transitions: unknown[] };
    expect([hist.current_mode, hist.transitions.length]).toEqual(['DUAL', 2]);
  });

  // ------------------------------------------------------------------------------------------------ #41 access review
  it('#41 access review: users not reviewed for 180 days are flagged; the attestation needs an OWNER MANAGE_IAM token and stamps last_access_review_at', async () => {
    const dueBefore = (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_access_review_due!, {})).body as { users: Array<{ user_id: string }> };
    const due = dueBefore.users.map((u) => u.user_id);
    expect(due).toEqual(expect.arrayContaining([S.ownerId, S.approverId, S.operatorId]));
    const gone = await createUser(DB, S, 'OPERATOR', 'gone');
    await admin(DB, (c) => c.query(`UPDATE ledger.users SET is_active = false WHERE id = $1`, [gone]));
    const active = await createUser(DB, S, 'OPERATOR', 'stay');
    const reviewed = [S.ownerId, S.approverId, S.operatorId, gone, active];
    // a revoked user must already be inactive
    const e0 = await refusal(call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_access_review_preview!, {
      review_period_label: '2026-H2', reviewed_user_ids: reviewed, revoked_user_ids: [active] }));
    expect(e0).toMatchObject({ status: 409, code: 'IAM_REVIEW_REVOKED_USER_ACTIVE' });
    const pv = (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_access_review_preview!, {
      review_period_label: '2026-H2', reviewed_user_ids: reviewed, revoked_user_ids: [gone] })).body as Record<string, string>;
    // BOOKKEEPER cannot attest; the OWNER can
    expect((await refusal(mintToken(pool, bkS, pv.preview_id!))).status).toBe(403);
    const tok = await mintToken(pool, ownerS, pv.preview_id!);
    const r = (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_access_review_commit!, { change_request_id: pv.change_request_id, approval_token_id: tok })).body;
    expect(r).toMatchObject({ committed: true, reviewed_user_count: 5, revoked_user_count: 1, attested_by: S.ownerId });
    const [a] = await q<{ n: number; label: string; sha: number }>(
      `SELECT count(*)::int n, max(review_period_label) label, max(octet_length(snapshot_sha256)) sha FROM ledger.access_review_attestations WHERE tenant_id = $1`, [S.tenantId]);
    expect(a).toEqual({ n: 1, label: '2026-H2', sha: 32 });
    const stamped = await q<{ n: number }>(`SELECT count(*)::int n FROM ledger.users WHERE id = ANY ($1::uuid[]) AND last_access_review_at > now() - interval '1 minute'`, [reviewed]);
    expect(stamped[0]!.n).toBe(5);
    const dueAfter = ((await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_access_review_due!, {})).body as { users: Array<{ user_id: string }> }).users.map((u) => u.user_id);
    expect(dueAfter).not.toContain(S.ownerId);
    // the same period twice, and an attestation row changed afterwards
    const e1 = await refusal(call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_access_review_preview!, { review_period_label: '2026-H2', reviewed_user_ids: [S.ownerId] }));
    expect(e1).toMatchObject({ status: 409, code: 'IAM_REVIEW_PERIOD_CLOSED' });
    const e2 = await refusal(admin(DB, (c) => c.query(`UPDATE ledger.access_review_attestations SET revoked_user_count = 0 WHERE tenant_id = $1`, [S.tenantId])));
    expect(e2.code).toBe('42501');
  });

  // ------------------------------------------------------------------------------------------------ #1 / #45
  it('#1 (PARTIAL) the single authority denies payroll.read to a warehouse clerk role (the payroll read wiring is INTEGRATION NEEDED)', async () => {
    await iamChange({ request_kind: 'ROLE_CREATE', spec: {
      role_code: 'WH_CLERK', role_name: 'מחסנאי', base_pg_tier: 'TIER2_DRAFT', legacy_role_class: 'OPERATOR',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions: ['inventory.read', 'inventory.move'] } });
    const clerk = await createUser(DB, S, 'OPERATOR', 'clerk');
    await iamChange({ request_kind: 'USER_ROLE_CHANGE', target_role_id: await roleId(S, 'WH_CLERK'), beneficiary_user_id: clerk, spec: {} });
    expect(await evaluate(S, clerk, 'payroll.read')).toMatchObject({ allowed: false, code: 'PERMISSION_DENIED' });
    expect(await hasPerm(S, clerk, 'inventory.move')).toBe(true);
    // the BOOKKEEPER system role holds it (tier TIER3_POST is in its lattice)
    expect(await hasPerm(S, S.approverId, 'payroll.read')).toBe(true);
  });

  it('#45 (PARTIAL) no foreign-key cycle passes through a lane-B table', async () => {
    const [r] = await q<{ n: number }>(`
      WITH RECURSIVE e AS (
        SELECT DISTINCT k.conrelid::regclass::text src, k.confrelid::regclass::text dst FROM pg_constraint k
         WHERE k.contype = 'f' AND k.connamespace = 'ledger'::regnamespace AND k.conrelid <> k.confrelid),
      walk(start, node, path) AS (
        SELECT src, dst, ARRAY[src, dst] FROM e
         WHERE src = ANY (ARRAY['ledger.tenant_roles','ledger.iam_change_requests','ledger.iam_change_sets',
               'ledger.tenant_role_permissions','ledger.user_scope_limits','ledger.user_scope_usage',
               'ledger.tenant_mode_transitions','ledger.access_review_attestations','ledger.users'])
        UNION ALL
        SELECT w.start, e.dst, w.path || e.dst FROM walk w JOIN e ON e.src = w.node
         WHERE NOT (e.dst = ANY (w.path[2:])) AND cardinality(w.path) < 12)
      SELECT count(*)::int n FROM walk WHERE node = start`);
    expect(r!.n).toBe(0);
  });

  // ------------------------------------------------------------------------------------------------ #38 / #39
  it('#38 server timestamps: client-supplied created_at / applied_at are replaced; a future approval created_at is clamped', async () => {
    const rows = await q<{ t: string; skew: number }>(
      `SELECT 'iam_change_requests' t, max(abs(extract(epoch FROM created_at - now())))::float skew FROM ledger.iam_change_requests
        UNION ALL SELECT 'iam_change_sets', max(abs(extract(epoch FROM applied_at - now())))::float FROM ledger.iam_change_sets`);
    for (const r of rows) expect(r.skew, r.t).toBeLessThan(3600);
    // a token "minted" with created_at one hour in the future is stored with created_at <= now()
    const bkKey = await createApiKey(DB, S, S.approverId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
    const [row] = await withR3(DB, 'il_erp_tier3_post', S.tenantId, bkKey.token, async (c) => (await c.query<{ future: boolean }>(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, created_at, expires_at)
       VALUES ($1, 'ENABLE_PACK', $2, $3, $4, now() + interval '1 hour', now() + interval '10 minutes')
       RETURNING created_at > now() future`, [S.tenantId, randomUUID(), Buffer.alloc(32, 7), S.approverId])).rows);
    expect(row!.future).toBe(false);
  });

  it('#39 every lane-B tenant table: tenant_id, UNIQUE (tenant_id, id), ENABLE + FORCE RLS with p_tenant_iso, no PUBLIC grant, no TRUNCATE; reads never cross tenants', async () => {
    const tables = ['tenant_roles', 'iam_change_requests', 'iam_change_sets', 'tenant_role_permissions', 'user_scope_limits',
      'user_scope_usage', 'tenant_mode_transitions', 'access_review_attestations'];
    const rows = await q<{ t: string; forced: boolean; policy: boolean; pub: boolean; trunc: boolean }>(
      `SELECT c.relname t, c.relrowsecurity AND c.relforcerowsecurity forced,
              EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'ledger' AND p.tablename = c.relname AND p.policyname = 'p_tenant_iso') policy,
              has_table_privilege('public', c.oid, 'SELECT') pub,
              EXISTS (SELECT 1 FROM pg_trigger g WHERE g.tgrelid = c.oid AND (g.tgtype & 32) <> 0) trunc
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'ledger'
        WHERE c.relname = ANY ($1::text[]) ORDER BY 1`, [tables]);
    expect(rows.length).toBe(tables.length);
    for (const r of rows) expect([r.t, r.forced, r.policy, r.pub, r.trunc]).toEqual([r.t, true, true, false, true]);
    const fns = await q<{ n: number }>(
      `SELECT count(*)::int n FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace
          AND (p.proname LIKE 'iam\\_%' OR p.proname LIKE '\\_iam\\_%' OR p.proname IN ('has_permission','assert_permission_and_scope'))
          AND (has_function_privilege('public', p.oid, 'EXECUTE') OR pg_get_userbyid(p.proowner) <> 'il_erp_guard')`);
    expect(fns[0]!.n).toBe(0);
    // tenant L's console never sees tenant S's custom roles or users
    const lBk = await consoleSession(DB, L, L.approverId, { stepup: true });
    const roles = (await call(pool, consoleCred(lBk), 'CONSOLE', OPS.iam_roles_list!, {})).body as { roles: Array<{ role_code: string }> };
    expect(roles.roles.map((r) => r.role_code)).not.toContain('PAY_CLERK');
    const e = await refusal(call(pool, consoleCred(lBk), 'CONSOLE', OPS.iam_user_scope!, { user_id: S.operatorId }));
    expect(e.status).toBe(404);
    expect(await hasPerm(L, S.operatorId, 'docs.read')).toBe(false);
  });

  it('console routes: REST paths and query mapping, a 201 preview, a commit by path id; AGENT keys (channel) and unknown query keys are refused', async () => {
    const rest = createRestServer({ pool, modules: [RBAC_MODULE] });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, r));
    const base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
    try {
      const g = await http(base, 'GET', '/v1/iam/change-requests?status=COMMITTED&limit=3', { cookie: bkS.cookie });
      expect(g.status).toBe(200);
      const items = g.body.items as Array<{ status: string }>;
      expect(items.length).toBe(3);
      expect(items.every((i) => i.status === 'COMMITTED')).toBe(true);
      expect((await http(base, 'GET', '/v1/iam/roles?x=1', { cookie: bkS.cookie })).status).toBe(400);
      const w = await createUser(DB, S, 'OPERATOR', 'restw');
      const pv = await http(base, 'POST', '/v1/previews/iam-change-set', { cookie: bkS.cookie, body: {
        request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: w, spec: { add: [{ scope_kind: 'ALLOWED_DOC_TYPES', allowed_values: ['305'] }] } } });
      expect(pv.status).toBe(201);
      const tok = await mintToken(pool, ownerS, pv.body.preview_id as string);
      const cm = await http(base, 'POST', `/v1/iam/change-requests/${pv.body.change_request_id as string}/commit`, {
        cookie: bkS.cookie, body: { approval_token_id: tok } });
      expect([cm.status, cm.body.committed, cm.body.beneficiary_user_id]).toEqual([200, true, w]);
      const scope = await http(base, 'GET', `/v1/iam/users/${w}/scope`, { cookie: bkS.cookie });
      expect((scope.body.scope_limits as unknown[]).length).toBe(1);
      // an AGENT key cannot hold the REST channel (chk_api_keys_agent_firewall), so REST refuses it before consoleOnly
      const ag = await http(base, 'GET', '/v1/iam/roles', { bearer: S.keys.agent.token });
      expect([ag.status, ag.body.code]).toEqual([403, 'CHANNEL_FORBIDDEN']);
      expect(Object.values(OPS).every((o) => o.consoleOnly === true && o.mcp === false)).toBe(true);   // and MCP never lists them
    } finally {
      await new Promise<void>((r) => rest.close(() => r()));
    }
  });
});
