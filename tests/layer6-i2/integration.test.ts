// Layer 6 integration lane I2 — approvals and the IAM lifecycle (migrations 0240-0242). Synthetic data only.
// Torture items (06-iam spec §4) touched by I2: #3, #7, #12, #15, #17, #19, #24, #38, #40 and the trigger interplay
// review (item 11). See TORTURE-MAP.md.
import { createHash, randomBytes } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Credential } from '../../src/layer5/gateway.js';
import { OPERATIONS } from '../../src/layer5/operations.js';
import type { IdentityService } from '../../src/layer6/a-identity/identity-service.js';
import { IDENTITY_OPERATIONS as IO } from '../../src/layer6/a-identity/routes.js';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import { KMS_NETWORK_MODULE } from '../../src/layer6/d-kms-network/routes.js';
import { seedSyntheticTenant } from '../ring1/db-harness.js';
import { type Ring3TenantFixture, seedRing3Tenant, withR3 } from '../ring3/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, call, consoleCred, consoleSession, type ConsoleSession, createApiKey, createUser, gatewayPool, type L6Tenant,
  mintToken, rawInRequest, seedL6Tenant, seedL6Tenants,
} from '../layer6/l6-harness.js';
import {
  asRole, bindAndEnroll, expectProblem, ISSUER, login, makeService, ORIGIN, registerIssuers, RP_ID, syntheticVat,
} from '../layer6-a/l6a-harness.js';

const DB = 'il_erp_l6i2_integration_test';
const OPS = RBAC_MODULE.operations;
const D = KMS_NETWORK_MODULE.operations;
let S: L6Tenant;       // DUAL: OWNER + BOOKKEEPER approver (IAM, offboarding, created_at, console-only)
let R: L6Tenant;       // recovery cooldown on the session-less path
let K: L6Tenant;       // one active OWNER (owner step-up)
let A: Ring3TenantFixture;   // Ring 3 tenant with suppliers (supplier bank change)
let AT: L6Tenant;      // A seen through the L6 helpers
let pool: Pool;
let svc: IdentityService;
let ownerS: ConsoleSession;
let bkS: ConsoleSession;
let x: string;         // S user with the custom role I2_ISSUER (no treasury permission)
let xKey: { id: string; token: string };
let boot: { tenantId: string; ownerId: string };   // tenant of #15: seeded OWNER + bootstrapped OWNER, no other approver

const sha = (b: Buffer | string) => createHash('sha256').update(b).digest();
const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) =>
  admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const guard = <T = unknown>(sql: string, args: unknown[] = []) => asRole<T>(DB, 'il_erp_guard', sql, args);
const mintCred = async (cred: Credential, previewId: string) =>
  (await call(pool, cred, 'CONSOLE', OPERATIONS.approval_mint, { preview_id: previewId })).body as Record<string, string>;
const roleId = async (t: { tenantId: string }, code: string) =>
  (await q<{ id: string }>(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = $2`, [t.tenantId, code]))[0]!.id;

/** Ring 3 path: a token inserted by a bound API-key actor (no console session). Always rolled back. */
async function r3Insert(t: { tenantId: string }, keyToken: string, action: string, approvedBy: string, createdAt?: string) {
  try {
    await withR3(DB, 'il_erp_tier3_post', t.tenantId, keyToken, async (c) => {
      const r = await c.query<{ created_at: Date }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at${createdAt ? ', created_at' : ''})
         VALUES ($1, $2, gen_random_uuid(), $3, $4, now() + interval '10 minutes'${createdAt ? `, ${createdAt}` : ''}) RETURNING created_at`,
        [t.tenantId, action, sha('i2'), approvedBy]);
      throw Object.assign(new Error('I2_ROLLED_BACK'), { createdAt: r.rows[0]!.created_at });
    });
  } catch (e) {
    const err = e as Error & { createdAt?: Date };
    if (err.message === 'I2_ROLLED_BACK') return { ok: true as const, createdAt: err.createdAt!, message: '' };
    return { ok: false as const, createdAt: null, message: err.message };
  }
  throw new Error('unreachable');
}

/** lane B change set: BOOKKEEPER requests, OWNER approves, BOOKKEEPER commits */
async function iamChange(input: Record<string, unknown>) {
  const pv = (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_change_set_preview!, input)).body as Record<string, string>;
  const tok = await mintToken(pool, ownerS, pv.preview_id!);
  return (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_change_set_commit!, {
    change_request_id: pv.change_request_id, approval_token_id: tok })).body as Record<string, unknown>;
}

describe('Layer 6 integration lane I2 — approvals and the IAM lifecycle', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: R } = await seedL6Tenants(DB));
    K = await seedL6Tenant(DB, 'SANDBOX', syntheticVat('51000013'), 'חברה סינתטית בעלים יחיד בע"מ');
    A = await seedRing3Tenant(DB, { environment: 'SANDBOX', vatId: '510000011', deductionsFileNo: '910000017',
      legalName: 'חברה סינתטית ספקים בע"מ' });
    AT = { ...S, tenantId: A.tenantId, env: 'SANDBOX', ownerId: A.ownerId, approverId: A.u3Id, operatorId: A.operatorId };
    await registerIssuers(DB);
    pool = gatewayPool(DB, 4);
    ({ svc } = makeService(pool));
    ownerS = await consoleSession(DB, S, S.ownerId, { stepup: true });
    bkS = await consoleSession(DB, S, S.approverId, { stepup: true });
  }, 300_000);
  afterAll(async () => {
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ item 1
  it('#12 #24 the approver must hold a permission that approves the action type (mint trigger, consume re-check, OWNER-only previews)', async () => {
    // a BOOKKEEPER-class custom role WITHOUT treasury.supplier_bank_change, assigned through lane B change sets
    await iamChange({ request_kind: 'ROLE_CREATE', spec: {
      role_code: 'I2_ISSUER', role_name: 'מפיק סינתטי', base_pg_tier: 'TIER3_POST', legacy_role_class: 'BOOKKEEPER',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions: ['docs.read', 'docs.finalize_invoice'] } });
    x = await createUser(DB, S, 'BOOKKEEPER', 'i2x');
    await iamChange({ request_kind: 'USER_ROLE_CHANGE', target_role_id: await roleId(S, 'I2_ISSUER'), beneficiary_user_id: x, spec: {} });
    expect((await q(`SELECT u.role, r.role_code FROM ledger.users u JOIN ledger.tenant_roles r ON r.tenant_id = u.tenant_id
        AND r.id = u.tenant_role_id WHERE u.id = $1`, [x]))[0]).toEqual({ role: 'BOOKKEEPER', role_code: 'I2_ISSUER' });

    const permitted = (u: string, a: string) => guard<boolean>('ledger._approval_approver_permitted($1, $2, $3)', [S.tenantId, u, a]);
    expect(await permitted(x, 'APPROVE_SUPPLIER_BANK_CHANGE')).toBe(false);   // catalog: treasury.supplier_bank_change
    expect(await permitted(x, 'APPROVE_PAYMENT_RUN')).toBe(false);            // catalog: payments.approve_masav
    expect(await permitted(x, 'FINALIZE_DOCUMENT')).toBe(true);               // catalog: docs.finalize_invoice (held)
    expect(await permitted(x, 'ENABLE_PACK')).toBe(false);                    // migration 1002 mapped ENABLE_PACK in permission_catalog
    expect(await permitted(S.ownerId, 'ENABLE_PACK')).toBe(true);
    expect(await permitted(S.approverId, 'MANAGE_IAM')).toBe(false);          // system BOOKKEEPER lacks iam.manage
    expect(await permitted(S.ownerId, 'MANAGE_IAM')).toBe(true);
    expect(await permitted(S.approverId, 'APPROVE_SUPPLIER_BANK_CHANGE')).toBe(true);

    // the Ring 3 bound-actor insert is refused by the approval_tokens trigger
    xKey = await createApiKey(DB, S, x, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
    expect((await r3Insert(S, xKey.token, 'APPROVE_SUPPLIER_BANK_CHANGE', x)).message).toMatch(/^APPROVAL_PERMISSION_DENIED/);
    expect((await r3Insert(S, xKey.token, 'APPROVE_PAYMENT_RUN', x)).message).toMatch(/^APPROVAL_PERMISSION_DENIED/);
    expect((await r3Insert(S, xKey.token, 'ENABLE_PACK', x)).message).toMatch(/^APPROVAL_PERMISSION_DENIED/);

    // consume re-check: every consume function calls the same assertion, so a role change after the mint still counts
    const e = await expectProblem(guard(`ledger._approval_assert_approver_permitted($1, $2, 'APPROVE_SUPPLIER_BANK_CHANGE')`, [S.tenantId, x]));
    expect(e.message).toMatch(/^APPROVAL_PERMISSION_DENIED/);
    const defs = await q<{ f: string; d: string }>(`SELECT p.oid::regprocedure::text f, pg_get_functiondef(p.oid) d FROM pg_proc p
       WHERE p.pronamespace = 'ledger'::regnamespace AND p.proname IN ('_r3_consume_token','_l5_consume_approval_token',
         '_l5_consume_console_token','require_human_approval') ORDER BY 1`);
    const consumers = defs.filter((r) => /UPDATE ledger\.approval_tokens/i.test(r.d) && /consumed_at\s*=\s*now\(\)/i.test(r.d));
    expect(consumers.length).toBeGreaterThanOrEqual(4);
    for (const f of consumers) expect(f.d, f.f).toContain('_approval_assert_approver_permitted');

    // #24: an OWNER-only registry action opens its preview locked to an OWNER approver; a BOOKKEEPER mint is refused
    const pv = (await call(pool, consoleCred(ownerS), 'CONSOLE', IO.identity_offboard_preview,
      { target_user_id: x, reason: 'synthetic contract ended early', force_revoke_integration_keys: true })).body as { preview_id: string };
    expect((await q(`SELECT required_approver_role FROM ledger.approval_previews WHERE id = $1`, [pv.preview_id]))[0])
      .toEqual({ required_approver_role: 'OWNER' });
    expect((await expectProblem(mintToken(pool, bkS, pv.preview_id))).status).toBe(403);
  });

  // ------------------------------------------------------------------------------------------------ item 2
  it('#3 l6a_assert_can_manage_iam follows lane B tenant roles (iam.manage) and keeps the fresh WebAuthn step-up', async () => {
    const check = (u: string, s: string) => guard(`ledger.l6a_assert_can_manage_iam($1, $2, $3)`, [S.tenantId, u, s])
      .then(() => 'ok', (e: Error) => e.message);
    expect(await check(S.ownerId, ownerS.id)).toBe('ok');
    expect(await check(S.approverId, bkS.id)).toMatch(/^IAM_FORBIDDEN/);                  // BOOKKEEPER: no iam.manage
    const noStep = await consoleSession(DB, S, S.ownerId);
    expect(await check(S.ownerId, noStep.id)).toMatch(/^IAM_FORBIDDEN/);                  // OWNER without step-up
    expect(await check(S.ownerId, bkS.id)).toMatch(/^IAM_FORBIDDEN/);                     // someone else's session
    const def = (await q<{ d: string }>(`SELECT pg_get_functiondef('ledger.l6a_assert_can_manage_iam(uuid,uuid,uuid)'::regprocedure) d`))[0]!.d;
    expect(def).toMatch(/iam_evaluate_access\(\s*p_tenant_id,\s*p_actor_user_id,\s*'iam\.manage'/);
  });

  // ------------------------------------------------------------------------------------------------ item 10
  it('#40 IAM approvals are console-session only in SQL: an INTEGRATION key on REST is refused (CONSOLE_ONLY_ACTION)', async () => {
    const ro = await roleId(S, 'READONLY');
    const preview = (c: import('pg').PoolClient) => c.query(`SELECT ledger.iam_preview_change_set('USER_ROLE_CHANGE', $1, $2, '{}'::jsonb)`,
      [ro, S.operatorId]);
    const viaKey = await rawInRequest(pool, { kind: 'API_KEY', key: S.keys.integration }, 'REST', 'il_erp_preview', preview)
      .then(() => 'ok', (e: Error) => e.message);
    expect(viaKey).toMatch(/^CONSOLE_ONLY_ACTION: MANAGE_IAM needs a console session/);
    const viaConsole = await rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: ownerS }, 'CONSOLE', 'il_erp_preview', preview)
      .then(() => 'ok', (e: Error) => e.message);
    expect(viaConsole).toBe('ok');
    // the commit side: a real MANAGE_IAM token minted in the console, presented with the INTEGRATION key -> refused
    const pv = (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_change_set_preview!, { request_kind: 'USER_ROLE_CHANGE',
      target_role_id: ro, beneficiary_user_id: S.operatorId, spec: {} })).body as Record<string, string>;
    const tok = await mintToken(pool, ownerS, pv.preview_id!);
    const commitViaKey = await rawInRequest(pool, { kind: 'API_KEY', key: S.keys.integration }, 'REST', 'il_erp_tier3_post', (c) =>
      c.query(`SELECT ledger.iam_commit_change_set($1, $2)`, [pv.change_request_id, tok])).then(() => 'ok', (e: Error) => e.message);
    expect(commitViaKey).toMatch(/^CONSOLE_ONLY_ACTION: MANAGE_IAM needs a console session \(refused for credential INTEGRATION on channel REST\)/);
    expect((await q(`SELECT consumed_at FROM ledger.approval_tokens WHERE id = $1`, [tok]))[0]).toEqual({ consumed_at: null });
    expect(await guard<string[]>('ledger._approval_iam_action_types()')).toEqual(['MANAGE_IAM', 'OFFBOARD_USER', 'ENROLL_MFA_RECOVERY']);
  });

  // ------------------------------------------------------------------------------------------------ item 6
  it('#38 approval_tokens.created_at is set by the server: a past or future client value is ignored', async () => {
    const key = await createApiKey(DB, S, S.approverId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
    for (const forged of [`now() - interval '2 hours'`, `now() + interval '30 days'`]) {
      const r = await r3Insert(S, key.token, 'ENABLE_PACK', S.approverId, forged);
      expect(r.message, forged).toBe('');
      expect(Math.abs(r.createdAt!.getTime() - Date.now()), forged).toBeLessThan(60_000);
    }
  });

  // ------------------------------------------------------------------------------------------------ item 3
  it('#15 owner bootstrap seeds roles, then the initial mode, then the permissions, once, in a fixed order', async () => {
    const t = await seedSyntheticTenant(DB, { environment: 'SANDBOX', vatId: syntheticVat('51000021'), legalName: 'חברה סינתטית אתחול בע"מ' });
    boot = t;
    const counts = async () => (await q<Record<string, number>>(`SELECT
        (SELECT count(*)::int FROM ledger.tenant_roles WHERE tenant_id = $1 AND is_system_role) roles,
        (SELECT count(*)::int FROM ledger.tenant_mode_transitions WHERE tenant_id = $1) modes,
        (SELECT count(*)::int FROM ledger.iam_change_sets WHERE tenant_id = $1) change_sets,
        (SELECT count(*)::int FROM ledger.tenant_role_permissions WHERE tenant_id = $1) perms`, [t.tenantId]))[0]!;
    const before = await counts();
    const r = await asRole<Record<string, unknown>>(DB, 'il_erp_vendor_admin',
      'ledger.l6a_bootstrap_tenant_owner($1, $2, $3, $4, true, $5, $6, $7, $8, $9, $10)',
      [t.tenantId, ISSUER, 'sub-i2-boot', 'boot@synthetic.example', 'i2boot', 'Synthetic Boot', 'WEBAUTHN_ROAMING_HW',
        sha(randomBytes(32)), RP_ID, ORIGIN]);
    expect(r.enroll_via).toBe('BOOTSTRAP_OWNER');
    const after = await counts();
    expect(after).toEqual(before);                 // seeded once (tenant INSERT); the bootstrap calls are no-ops
    expect(after.roles).toBeGreaterThanOrEqual(5);
    expect(after.modes).toBe(1);
    expect(after.perms).toBeGreaterThan(10);
    // the seeding functions are idempotent
    expect(await guard<number>('ledger.iam_seed_tenant_roles($1)', [t.tenantId])).toBe(0);
    expect(await guard<number>('ledger.iam_seed_system_role_permissions($1, $2)', [t.tenantId, r.user_id])).toBe(0);
    expect(await counts()).toEqual(before);
    // the fixed order inside l6a_bootstrap_tenant_owner: roles -> initial mode -> OWNER row -> permissions
    const def = (await q<{ d: string }>(`SELECT pg_get_functiondef(p.oid) d FROM pg_proc p
       WHERE p.oid = 'ledger.l6a_bootstrap_tenant_owner'::regproc`))[0]!.d;
    const at = (s: string) => def.indexOf(s);
    expect(at('iam_seed_tenant_roles(')).toBeGreaterThan(0);
    expect(at('iam_seed_tenant_roles(')).toBeLessThan(at('iam_record_initial_mode('));
    expect(at('iam_record_initial_mode(')).toBeLessThan(at('INSERT INTO ledger.users'));
    expect(at('INSERT INTO ledger.users')).toBeLessThan(at('iam_seed_system_role_permissions('));
    // the new OWNER has iam.manage through the seeded system role
    expect((await q<{ a: boolean }>(`SELECT (ledger.iam_evaluate_access($1, $2, 'iam.manage') ->> 'allowed')::boolean a`,
      [t.tenantId, r.user_id]))[0]!.a).toBe(true);
    // a tenant with zero users: the bootstrap is the first OWNER and every IAM seed is in place after it
    const empty = (await q<{ id: string }>(`INSERT INTO ledger.tenants (environment, vat_id, company_reg_id, legal_name,
        vat_filing_frequency, street, house_no, city, zip) VALUES ('SANDBOX', $1, $1, 'חברה סינתטית ריקה בע"מ', 'MONTHLY',
        'הרצל', '12', 'תל אביב', '6100001') RETURNING id`, [syntheticVat('51000039')]))[0]!.id;
    expect(await q(`SELECT 1 FROM ledger.users WHERE tenant_id = $1`, [empty])).toHaveLength(0);
    const r2 = await asRole<Record<string, unknown>>(DB, 'il_erp_vendor_admin',
      'ledger.l6a_bootstrap_tenant_owner($1, $2, $3, $4, true, $5, $6, $7, $8, $9, $10)',
      [empty, ISSUER, 'sub-i2-empty', 'empty@synthetic.example', 'i2empty', 'Synthetic Empty', 'WEBAUTHN_ROAMING_HW',
        sha(randomBytes(32)), RP_ID, ORIGIN]);
    const e = (await q<Record<string, number>>(`SELECT
        (SELECT count(*)::int FROM ledger.tenant_mode_transitions WHERE tenant_id = $1) modes,
        (SELECT count(*)::int FROM ledger.iam_change_sets WHERE tenant_id = $1 AND change_kind = 'BOOTSTRAP_SEED') seed_sets,
        (SELECT count(*)::int FROM ledger.iam_change_sets WHERE tenant_id = $1) change_sets,
        (SELECT count(*)::int FROM ledger.tenant_role_permissions WHERE tenant_id = $1) perms,
        (SELECT count(*)::int FROM ledger.users WHERE tenant_id = $1 AND role = 'OWNER') owners`, [empty]))[0]!;
    // one BOOTSTRAP_SEED change set for the roles, one for the permissions; nothing else
    expect(e).toMatchObject({ modes: 1, seed_sets: 2, change_sets: 2, owners: 1 });
    expect(e.perms).toBeGreaterThan(10);
    expect((await q<{ a: boolean }>(`SELECT (ledger.iam_evaluate_access($1, $2, 'iam.manage') ->> 'allowed')::boolean a`,
      [empty, r2.user_id]))[0]!.a).toBe(true);
  });

  // ------------------------------------------------------------------------------------------------ item 4
  it('#7 offboarding revokes the target\'s unconsumed tokens (revoked_at) and closes its previews; the offboarding FK exists', async () => {
    const y = await createUser(DB, S, 'BOOKKEEPER', 'i2y');
    const yKey = await createApiKey(DB, S, y, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
    // an unconsumed Ring 3 token approved by y (committed)
    const tokY = await withR3(DB, 'il_erp_tier3_post', S.tenantId, yKey.token, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
       VALUES ($1, 'ENABLE_PACK', gen_random_uuid(), $2, $3, now() + interval '10 minutes') RETURNING id`,
      [S.tenantId, sha('y'), y])).rows[0]!.id);
    // a PENDING preview requested by y
    const yS = await consoleSession(DB, S, y, { stepup: true });
    const yPv = (await call(pool, consoleCred(yS), 'CONSOLE', OPS.iam_change_set_preview!, { request_kind: 'USER_ROLE_CHANGE',
      target_role_id: await roleId(S, 'READONLY'), beneficiary_user_id: S.operatorId, spec: {} })).body as { preview_id: string };
    // OFFBOARD_USER is OWNER-only: a second OWNER approves
    const owner2 = await createUser(DB, S, 'OWNER', 'i2own');
    const o2S = await consoleSession(DB, S, owner2, { stepup: true });
    const input = { target_user_id: y, reason: 'synthetic contract ended', force_revoke_integration_keys: true };
    const pv = (await call(pool, consoleCred(ownerS), 'CONSOLE', IO.identity_offboard_preview, input)).body as { preview_id: string };
    const tok = await mintToken(pool, o2S, pv.preview_id);
    const r = (await call(pool, consoleCred(ownerS), 'CONSOLE', IO.identity_offboard_commit, { ...input, approval_token_id: tok }))
      .body as { revoked: Record<string, number> };
    expect(r.revoked).toMatchObject({ approval_tokens_revoked: 1, approval_previews_revoked: 1 });   // lane P2: REVOKED
    expect((await q(`SELECT revoked_at IS NOT NULL revoked, revoked_reason, consumed_at FROM ledger.approval_tokens WHERE id = $1`, [tokY]))[0])
      .toEqual({ revoked: true, revoked_reason: 'OFFBOARDED', consumed_at: null });
    expect((await q(`SELECT status FROM ledger.approval_previews WHERE id = $1`, [yPv.preview_id]))[0]).toEqual({ status: 'REVOKED' });
    // the offboarding token itself is consumed, never revoked
    expect((await q(`SELECT consumed_at IS NOT NULL c, revoked_at FROM ledger.approval_tokens WHERE id = $1`, [tok]))[0])
      .toEqual({ c: true, revoked_at: null });
    // the composite FK tenant_mode_transitions -> user_offboardings
    expect(await q(`SELECT pg_get_constraintdef(oid) d, convalidated v FROM pg_constraint
        WHERE conname = 'tenant_mode_transitions_trigger_offboarding_fkey'`)).toEqual([{
      d: 'FOREIGN KEY (tenant_id, trigger_offboarding_id) REFERENCES ledger.user_offboardings(tenant_id, id) ON DELETE RESTRICT', v: true }]);
  });

  // ------------------------------------------------------------------------------------------------ item 8
  it('owner step-up: the sole OWNER self-approves ROTATE_KMS_KEY / MANAGE_IP_ALLOWLIST with a hardware-key grant, a cooldown and security events', async () => {
    const owner = await bindAndEnroll(DB, svc, K.tenantId, K.ownerId, 'WEBAUTHN_ROAMING_HW');
    const os = await login(svc, owner, K.tenantId, 'SANDBOX', { stepup: true });
    const change = { op: 'ADD', channel: 'REST', cidr: '198.51.100.0/24', label: 'synthetic branch' };
    const p = (await call(pool, os.cred, 'CONSOLE', D.l6d_ipal_preview!, { change })).body as { preview_id: string };
    // no grant: the plain dual-control refusal
    expect((await expectProblem(mintCred(os.cred, p.preview_id))).code).toBe('APPROVAL_DUAL_CONTROL_VIOLATION');
    // a BOOKKEEPER never opens a grant
    const bk = await consoleSession(DB, K, K.approverId, { stepup: true });
    expect((await expectProblem(call(pool, consoleCred(bk), 'CONSOLE', OPS.iam_owner_stepup_preview!,
      { for_action_type: 'MANAGE_IP_ALLOWLIST', reason: 'emergency allowlist fix' }))).status).toBe(403);
    const g = (await call(pool, os.cred, 'CONSOLE', OPS.iam_owner_stepup_preview!,
      { for_action_type: 'MANAGE_IP_ALLOWLIST', reason: 'emergency allowlist fix' })).body as { preview_id: string };
    // without a fresh hardware step-up the grant is refused
    const plain = await login(svc, owner, K.tenantId, 'SANDBOX');
    expect((await expectProblem(mintCred(plain.cred, g.preview_id))).code).toBe('OWNER_STEPUP_HW_KEY_REQUIRED');
    const grant = await mintCred(os.cred, g.preview_id);
    expect(grant).toMatchObject({ action_type: 'OWNER_STEPUP_SELF_APPROVAL', approval_mode: 'SOLO_OWNER_STEPUP', security_event: 'OWNER_STEPUP_GRANTED' });
    // the grant is used by the action's own mint, then the commit runs
    const t = await mintCred(os.cred, p.preview_id);
    expect(t).toMatchObject({ approval_mode: 'SOLO_OWNER_STEPUP', security_event: 'OWNER_STEPUP_SELF_APPROVAL' });
    expect((await q(`SELECT consumed_at IS NOT NULL c FROM ledger.approval_tokens WHERE id = $1`, [grant.approval_token_id]))[0]).toEqual({ c: true });
    await call(pool, os.cred, 'CONSOLE', D.l6d_ipal_commit!, { change, approval_token_id: t.approval_token_id });
    expect((await q(`SELECT consumed_at IS NOT NULL c FROM ledger.approval_tokens WHERE id = $1`, [t.approval_token_id]))[0]).toEqual({ c: true });
    // single use: the next self-approval needs a new grant, and the cooldown refuses a second grant within 24 h
    const p2 = (await call(pool, os.cred, 'CONSOLE', D.l6d_ipal_preview!,
      { change: { ...change, cidr: '203.0.113.0/24' } })).body as { preview_id: string };
    expect((await expectProblem(mintCred(os.cred, p2.preview_id))).code).toBe('APPROVAL_DUAL_CONTROL_VIOLATION');
    const g2 = (await call(pool, os.cred, 'CONSOLE', OPS.iam_owner_stepup_preview!,
      { for_action_type: 'MANAGE_IP_ALLOWLIST', reason: 'second emergency fix' })).body as { preview_id: string };
    expect((await expectProblem(mintCred(os.cred, g2.preview_id))).code).toBe('OWNER_STEPUP_COOLDOWN');
    // security events staged in the same transaction as the state change
    expect((await q<{ event_type: string; severity: string }>(`SELECT event_type, severity FROM ledger.security_event_outbox
        WHERE tenant_id = $1 AND event_type LIKE 'OWNER_STEPUP%' ORDER BY staged_seq`, [K.tenantId])))
      .toEqual([{ event_type: 'OWNER_STEPUP_GRANTED', severity: 'HIGH' }, { event_type: 'OWNER_STEPUP_SELF_APPROVAL', severity: 'HIGH' }]);
    // registered through the 0175 recipe
    expect(await q(`SELECT action_type, console_only, allowed_approver_roles FROM ledger.approval_action_registry
        WHERE action_type IN ('OWNER_STEPUP_SELF_APPROVAL','SOLO_OWNER_STEPUP')`))
      .toEqual([{ action_type: 'OWNER_STEPUP_SELF_APPROVAL', console_only: true, allowed_approver_roles: ['OWNER'] }]);
    // with a second active OWNER the step-up path is closed (normal dual control applies)
    await createUser(DB, K, 'OWNER', 'k2own');
    const g3 = (await call(pool, os.cred, 'CONSOLE', OPS.iam_owner_stepup_preview!,
      { for_action_type: 'ROTATE_KMS_KEY', reason: 'rotation by the owner' })).body as { preview_id: string };
    expect((await expectProblem(mintCred(os.cred, g3.preview_id))).code).toBe('OWNER_STEPUP_NOT_SOLE_OWNER');
  });

  // ------------------------------------------------------------------------------------------------ item 9
  it('#17 supplier bank change approval through the console mint: dual control, payload binding; the Ring 3 path still needs a session', async () => {
    const req = await withR3(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) =>
      (await c.query<{ id: string }>(`SELECT ledger.request_supplier_bank_change($1,$2,'12','600',$3,NULL,NULL,'אימות טלפוני סינתטי') id`,
        [A.tenantId, A.suppliers.local1, A.validAccounts12[3]])).rows[0]!.id);
    const aOwner = await consoleSession(DB, AT, A.ownerId, { stepup: true });
    const aOp = await consoleSession(DB, AT, A.operatorId);
    expect((await expectProblem(call(pool, consoleCred(aOp), 'CONSOLE', OPS.treasury_bank_change_preview!, { request_id: req }))).code)
      .toBe('PERMISSION_DENIED');
    const pv = (await call(pool, consoleCred(aOwner), 'CONSOLE', OPS.treasury_bank_change_preview!, { request_id: req })).body as
      { preview_id: string };
    // the requester of the bank change never approves it
    expect((await expectProblem(mintToken(pool, aOwner, pv.preview_id))).code).toBe('APPROVAL_DUAL_CONTROL_VIOLATION');
    // the BOOKKEEPER approves with a hardware key
    const u3 = await bindAndEnroll(DB, svc, A.tenantId, A.u3Id, 'WEBAUTHN_ROAMING_HW');
    const u3s = await login(svc, u3, A.tenantId, 'SANDBOX', { stepup: true });
    const tok = await mintCred(u3s.cred, pv.preview_id);
    expect(tok).toMatchObject({ action_type: 'APPROVE_SUPPLIER_BANK_CHANGE', approval_mode: 'DUAL' });
    const done = (await call(pool, consoleCred(aOwner), 'CONSOLE', OPS.treasury_bank_change_approve!,
      { request_id: req, approval_token_id: tok.approval_token_id })).body;
    expect(done).toMatchObject({ ok: true, status: 'APPROVED', approved_by: A.u3Id });
    expect((await q(`SELECT bank_code, bank_branch, bank_account FROM ledger.suppliers WHERE id = $1`, [A.suppliers.local1]))[0])
      .toEqual({ bank_code: '12', bank_branch: '600', bank_account: A.validAccounts12[3] });
    // replay refused
    expect((await expectProblem(call(pool, consoleCred(aOwner), 'CONSOLE', OPS.treasury_bank_change_approve!,
      { request_id: req, approval_token_id: tok.approval_token_id }))).status).toBeGreaterThanOrEqual(400);
    // the Ring 3 path (no session) is unchanged: refused once the approver has a factor
    expect((await r3Insert(A, A.keys.u3, 'APPROVE_SUPPLIER_BANK_CHANGE', A.u3Id)).message).toMatch(/L6A_HW_KEY_REQUIRED/);
    // 0243 opens the Ring 3 trigger only for the real mint: a raw insert in a console request that copies the mint's
    // columns (own session id, self as approver, no preview) is refused
    const u3Session = { id: u3s.sessionId, token: u3s.token, cookie: '' };
    const forged = await rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: u3Session }, 'CONSOLE', 'il_erp_tier3_post', (c) =>
      c.query(`INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at,
                 approved_via_console_session_id, approval_mode)
               VALUES ($1, 'APPROVE_SUPPLIER_BANK_CHANGE', $2, $3, $4, now() + interval '10 minutes', $5, 'DUAL')`,
        [A.tenantId, req, sha('forged'), A.u3Id, u3s.sessionId])).then(() => 'inserted', (e: Error) => e.message);
    expect(forged).toMatch(/^(APPROVAL_TOKEN_FORGERY_BLOCKED|R3_TOKEN_MINT_NOT_APPROVER)/);
  });

  it('#19 the recovery mint cooldown applies on every path: an open MFA recovery request blocks a session-less mint', async () => {
    const z = R.approverId;
    const zKey = await createApiKey(DB, R, z, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
    expect(await r3Insert(R, zKey.token, 'ENABLE_PACK', z)).toMatchObject({ ok: true });
    await asRole(DB, 'il_erp_vendor_admin', 'ledger.l6a_migrate_legacy_user_to_oidc($1, $2, $3, $4, $5, true, $6, $7, $8, $9)',
      [R.tenantId, z, ISSUER, 'sub-i2-z', 'i2z@synthetic.example', 'WEBAUTHN_PLATFORM', sha(randomBytes(32)), RP_ID, ORIGIN]);
    const rOwner = await consoleSession(DB, R, R.ownerId, { stepup: true });
    const rBk2 = await consoleSession(DB, R, R.keys.agentUserId, { stepup: true });
    const pv = (await call(pool, consoleCred(rOwner), 'CONSOLE', IO.identity_recovery_preview, { target_user_id: z })).body as { preview_id: string };
    const tok = await mintToken(pool, rBk2, pv.preview_id);
    expect((await call(pool, consoleCred(rOwner), 'CONSOLE', IO.identity_recovery_commit, { target_user_id: z, approval_token_id: tok })).body)
      .toMatchObject({ ok: true });
    expect((await r3Insert(R, zKey.token, 'ENABLE_PACK', z)).message).toMatch(/^L6A_MINT_COOLDOWN/);
  });

  // ------------------------------------------------------------------------------------------------ item 11
  const trg = async (t: string) => (await q<{ n: string }>(`SELECT tgname || '/' || (CASE WHEN tgtype & 2 = 2 THEN 'B' ELSE 'A' END)
      || ':' || tgenabled::text n FROM pg_trigger WHERE tgrelid = $1::regclass AND NOT tgisinternal ORDER BY tgname`, [t])).map((r) => r.n);

  it('trigger interplay — approval_tokens: name order puts the I2 permission check before lane A, the revocation guard holds', async () => {
    expect(await trg('ledger.approval_tokens')).toEqual([
      'trg_approval_tokens_guard/B:A', 'trg_approval_tokens_i2_approver_permission/B:A', 'trg_approval_tokens_no_truncate/B:A',
      'trg_approval_tokens_required_approver/B:A', 'trg_approval_tokens_revocation_guard/B:A',
      'trg_approval_tokens_server_created_at/B:A', 'trg_l5_approval_token_insert_gate/B:A',
      'trg_l6a_approval_token_mint_checks/B:A', 'trg_r3_token_mint_by_approver/B:A']);
    expect(await trg('ledger.approval_previews')).toEqual([
      'trg_approval_previews_l6b_guard/B:A', 'trg_approval_previews_no_truncate/B:A', 'trg_approval_previews_registry_gate/B:A',
      'trg_approval_previews_server_created_at/B:A']);
    // a session-less bank change approval by a user with a factor: lane A refuses it (hardware key in a session) ...
    const bk2 = S.keys.agentUserId;
    const bk2Key = await createApiKey(DB, S, bk2, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
    await bindAndEnroll(DB, svc, S.tenantId, bk2, 'WEBAUTHN_ROAMING_HW');
    expect((await r3Insert(S, bk2Key.token, 'APPROVE_SUPPLIER_BANK_CHANGE', bk2)).message).toMatch(/^L6A_HW_KEY_REQUIRED/);
    // ... but for an approver without the permission the I2 check (earlier by name) answers first
    await bindAndEnroll(DB, svc, S.tenantId, x, 'WEBAUTHN_ROAMING_HW');
    expect((await r3Insert(S, xKey.token, 'APPROVE_SUPPLIER_BANK_CHANGE', x)).message).toMatch(/^APPROVAL_PERMISSION_DENIED/);
    // a token revoked by offboarding can never be revived or consumed
    const revoked = (await q<{ id: string }>(`SELECT id FROM ledger.approval_tokens
        WHERE tenant_id = $1 AND revoked_reason = 'OFFBOARDED' LIMIT 1`, [S.tenantId]))[0]!;
    // as il_erp_guard (the only role that may consume), inside a rolled-back transaction
    const asGuard = (sql: string) => admin(DB, async (c) => {
      await c.query('BEGIN');
      try {
        await c.query('SET LOCAL ROLE il_erp_guard');
        await c.query(sql, [revoked.id]);
      } finally {
        await c.query('ROLLBACK');
      }
    });
    expect((await expectProblem(asGuard(`UPDATE ledger.approval_tokens SET consumed_at = now() WHERE id = $1`))).message)
      .toMatch(/^APPROVAL_TOKEN_REVOKED/);
    expect((await expectProblem(asGuard(`UPDATE ledger.approval_tokens SET revoked_at = NULL, revoked_reason = NULL WHERE id = $1`))).message)
      .toMatch(/^APPROVAL_TOKEN_REVOKED/);
  });

  it('trigger interplay — tenants: every AFTER INSERT seed lands once; on UPDATE the Ring 3 one-way rule answers before lane B', async () => {
    expect(await trg('ledger.tenants')).toEqual([
      'trg_l6a_tenants_identity_columns/B:O', 'trg_l6d_ipal_mode_no_lockout/A:A', 'trg_l6d_tenants_policy_guard/B:A',
      'trg_l6d_tenants_seed_kms/A:A', 'trg_r3_tenants_solo_owner/B:A', 'trg_r4_seal_migration_gate/B:A', 'trg_tenants_bootstrap/A:O',
      'trg_tenants_guard/B:A', 'trg_tenants_l6b_iam_revision/B:A', 'trg_tenants_l6b_iam_seed/A:A', 'trg_tenants_no_truncate/B:A',
      'trg_tenants_seed_statutory_vat_rules/A:A']);
    const seeds = (await q<Record<string, number>>(`SELECT
        (SELECT count(*)::int FROM ledger.tenant_kms_keys WHERE tenant_id = $1) kms,
        (SELECT count(*)::int FROM ledger.audit_chain_heads WHERE tenant_id = $1) heads,
        (SELECT count(*)::int FROM ledger.sequence_counters WHERE tenant_id = $1) seqs,
        (SELECT count(*)::int FROM ledger.tenant_roles WHERE tenant_id = $1 AND is_system_role) roles,
        (SELECT count(*)::int FROM ledger.tenant_mode_transitions WHERE tenant_id = $1) modes,
        (SELECT count(*)::int FROM ledger.vat_rules WHERE tenant_id = $1) vat`, [K.tenantId]))[0]!;
    for (const [k, v] of Object.entries(seeds)) expect(v, k).toBeGreaterThan(0);
    expect(seeds.modes).toBe(1);
    // S is a DUAL tenant (solo_owner_mode false): re-enabling solo AND bumping iam_revision -> the Ring 3 trigger answers
    const both = await expectProblem(q(`UPDATE ledger.tenants SET solo_owner_mode = true, iam_revision = iam_revision + 1 WHERE id = $1`, [S.tenantId]));
    expect(both.message).toMatch(/^R3_SOLO_OWNER_ONE_WAY/);
    const rev = await expectProblem(q(`UPDATE ledger.tenants SET iam_revision = iam_revision + 1 WHERE id = $1`, [S.tenantId]));
    expect(rev.message).toMatch(/^IAM_GUARD_ONLY/);
  });

  it('trigger interplay — users: INSERT maps the system role, a raw role UPDATE needs a change set, the dual floor still judges first', async () => {
    expect(await trg('ledger.users')).toEqual([
      'trg_l6a_users_identity_guard/B:O', 'trg_r3_users_dual_floor/B:A', 'trg_users_national_id_guard/B:A',
      'trg_users_tenant_role_authority/B:A', 'trg_users_tenant_role_seed_perms/A:A']);
    const u = await createUser(DB, K, 'READONLY', 'i2ro');
    expect((await q(`SELECT r.role_code FROM ledger.users u JOIN ledger.tenant_roles r
        ON r.tenant_id = u.tenant_id AND r.id = u.tenant_role_id WHERE u.id = $1`, [u]))[0]).toEqual({ role_code: 'READONLY' });
    expect((await expectProblem(q(`UPDATE ledger.users SET role = 'OPERATOR' WHERE id = $1`, [u]))).message).toMatch(/^IAM_CHANGE_SET_REQUIRED/);
    // the #15 tenant is DUAL with exactly two approvers: demoting one breaks the Ring 3 floor AND skips the change set;
    // the floor trigger (earlier by name) answers first
    const floor = await expectProblem(q(`UPDATE ledger.users SET role = 'READONLY' WHERE id = $1`, [boot.ownerId]));
    expect(floor.message).toMatch(/^R3_DUAL_APPROVER_FLOOR/);
  });
});
