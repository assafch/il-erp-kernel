// Layer 6 lane A — identity, onboarding, MFA / WebAuthn, recovery, offboarding, kill-switch, money freeze.
// Torture items of 06-iam spec §4 owned by lane A: #7-#21, #38, #40 (see TORTURE-MAP.md). Synthetic data only.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Credential } from '../../src/layer5/gateway.js';
import { mcpToolOperations } from '../../src/layer5/operation-registry.js';
import { OPERATIONS } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import type { IdentityService } from '../../src/layer6/a-identity/identity-service.js';
import { IDENTITY_MODULE, IDENTITY_OPERATIONS as IO } from '../../src/layer6/a-identity/routes.js';
import { b64u, LocalStubKeyring, type LocalStubOobSender, timestepOf, totpAt } from '../../src/layer6/a-identity/verifiers.js';
import { withR3 } from '../ring3/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, call, consoleCred, consoleSession, createUser, gatewayPool, http, keyCred, type L6Tenant, LOOPBACK, rawInRequest,
  seedL6Tenant, seedL6Tenants, UA,
} from '../layer6/l6-harness.js';
import { seedSyntheticTenant } from '../ring1/db-harness.js';
import {
  asRole, bindAndEnroll, expectProblem, FakeKey, idToken, ISSUER, ISSUER2, login, makeService, ORIGIN, type Person,
  registerIssuers, RP_ID, sessionCred, stepUp, syntheticVat,
} from './l6a-harness.js';

const DB = 'il_erp_l6a_identity_test';
let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let svc: IdentityService;
let oob: LocalStubOobSender;
let keyring: LocalStubKeyring;
let rest: Server;
let base: string;
let owner: Person;      // S OWNER, hardware key
let approver: Person;   // S BOOKKEEPER, hardware key
let operator: Person;   // S OPERATOR, platform passkey

const sha = (b: Buffer | string) => createHash('sha256').update(b).digest();
const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) =>
  admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const run = (cred: Credential, op: (typeof IO)[keyof typeof IO], input: Record<string, unknown>) => svc.run(cred, op, input);
const cookie = (token: string) => `__Host-il_erp_session=${token}`;

async function mint(approverCred: Credential, previewId: string): Promise<string> {
  const r = await call(pool, approverCred, 'CONSOLE', OPERATIONS.approval_mint, { preview_id: previewId });
  return (r.body as { approval_token_id: string }).approval_token_id;
}

describe('Layer 6 lane A — identity and kill-switch', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    await registerIssuers(DB);
    pool = gatewayPool(DB, 4);
    ({ svc, oob, keyring } = makeService(pool));
    rest = createRestServer({ pool });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, r));
    base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
    owner = await bindAndEnroll(DB, svc, S.tenantId, S.ownerId, 'WEBAUTHN_ROAMING_HW');
    approver = await bindAndEnroll(DB, svc, S.tenantId, S.approverId, 'WEBAUTHN_ROAMING_HW');
    operator = await bindAndEnroll(DB, svc, S.tenantId, S.operatorId, 'WEBAUTHN_PLATFORM');
  }, 300_000);
  afterAll(async () => {
    if (rest) await new Promise<void>((r) => rest.close(() => r()));
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ structure
  it('structure: lane-A tables FORCE RLS, no PUBLIC / Tier grants; lane-A functions guard-owned, no PUBLIC execute', async () => {
    const tenantTables = ['user_mfa_factors', 'trusted_devices', 'mfa_recovery_requests', 'mfa_recovery_batches',
      'user_recovery_codes', 'user_invitations', 'user_offboardings', 'webauthn_challenges', 'identity_auth_locks'];
    const rows = await q<{ relname: string; force: boolean; rls: boolean; acl: string }>(
      `SELECT relname, relforcerowsecurity force, relrowsecurity rls, COALESCE(relacl::text, '') acl FROM pg_class
        WHERE relnamespace = 'ledger'::regnamespace AND relname = ANY ($1)`,
      [[...tenantTables, 'oidc_issuers', 'global_identities', 'platform_operators']]);
    expect(rows).toHaveLength(12);
    for (const r of rows) {
      expect(r.acl, r.relname).not.toMatch(/(^|[{,])=/);                 // no PUBLIC entry
      expect(r.acl, r.relname).not.toMatch(/il_erp_tier|il_erp_cpa_auditor|il_erp_preview/);
      if (tenantTables.includes(r.relname)) expect(r.force && r.rls, r.relname).toBe(true);
    }
    const truncate = await q(`SELECT tgrelid::regclass::text t FROM pg_trigger WHERE tgtype & 32 = 32
       AND tgrelid::regclass::text = ANY ($1)`, [tenantTables.map((t) => `ledger.${t}`)]);
    expect(truncate).toHaveLength(9);
    const fns = await q<{ f: string; owner: string; acl: string; secdef: boolean }>(
      `SELECT p.oid::regprocedure::text f, pg_get_userbyid(p.proowner) owner, COALESCE(p.proacl::text, '') acl, p.prosecdef secdef
         FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace AND p.proname LIKE 'l6a\\_%'`);
    expect(fns.length).toBeGreaterThan(40);
    for (const f of fns) {
      expect(f.owner, f.f).toBe('il_erp_guard');
      expect(f.acl, f.f).not.toMatch(/(^|[{,])=X/);
      expect(f.acl, f.f).not.toBe('');                                    // '' = default ACL = PUBLIC execute
    }
    const reg = await q<{ action_type: string; console_only: boolean; allowed_approver_roles: string[] | null }>(
      `SELECT action_type, console_only, allowed_approver_roles FROM ledger.approval_action_registry
        WHERE action_type IN ('OFFBOARD_USER','ENROLL_MFA_RECOVERY') ORDER BY 1`);
    expect(reg).toEqual([
      { action_type: 'ENROLL_MFA_RECOVERY', console_only: true, allowed_approver_roles: null },
      { action_type: 'OFFBOARD_USER', console_only: true, allowed_approver_roles: ['OWNER'] },
    ]);
  });

  // ------------------------------------------------------------------------------------------------ #11
  it('#11 one OIDC authority + anti-SSRF: metadata IP / localhost / http issuers refused; an unknown issuer never binds or logs in', async () => {
    for (const iss of ['https://169.254.169.254', 'https://localhost', 'http://login.synthetic-idp.example',
      'https://10.0.0.7', 'https://metadata.google.internal']) {
      const e = await expectProblem(asRole(DB, 'il_erp_vendor_admin', 'ledger.l6a_register_oidc_issuer($1, $2, NULL, NULL)',
        [iss, `${ISSUER}/jwks`]));
      expect(e.message, iss).toMatch(/check|violates|NOT_ALLOWED|issuer/i);
    }
    const e2 = await expectProblem(q(`INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
       VALUES ('https://unknown-idp.example', 'x', 'x@synthetic.example', true)`));
    expect(e2.message).toMatch(/foreign key|L6A_OIDC_ISSUER_NOT_ALLOWED/);
    const e3 = await expectProblem(svc.loginBegin({
      idToken: idToken(owner.sub, owner.email, { iss: 'https://unknown-idp.example' }), tenantId: S.tenantId, environment: 'SANDBOX' }));
    expect(e3.status).toBe(401);
    // bound by (issuer, subject), never by email: same email + another subject is a different person
    const e4 = await expectProblem(svc.loginBegin({ idToken: idToken('another-subject', owner.email), tenantId: S.tenantId,
      environment: 'SANDBOX' }));
    expect(e4.status).toBe(401);
  });

  // ------------------------------------------------------------------------------------------------ #15 bootstrap
  it('#15 bootstrap_tenant_owner works exactly once (owner_bootstrapped_at); the new OWNER enrols a hardware key and logs in', async () => {
    const ch = randomBytes(32);
    const r = await asRole<Record<string, unknown>>(DB, 'il_erp_vendor_admin',
      'ledger.l6a_bootstrap_tenant_owner($1, $2, $3, $4, true, $5, $6, $7, $8, $9, $10)',
      [L.tenantId, ISSUER, 'sub-boss-live', 'boss@synthetic.example', 'boss', 'Synthetic Boss', 'WEBAUTHN_ROAMING_HW', sha(ch), RP_ID, ORIGIN]);
    expect(r.enroll_via).toBe('BOOTSTRAP_OWNER');
    const again = await expectProblem(asRole(DB, 'il_erp_vendor_admin',
      'ledger.l6a_bootstrap_tenant_owner($1, $2, $3, $4, true, $5, $6, $7, $8, $9, $10)',
      [L.tenantId, ISSUER, 'sub-boss-2', 'boss2@synthetic.example', 'boss2', 'Synthetic Boss 2', 'WEBAUTHN_ROAMING_HW', sha(randomBytes(32)), RP_ID, ORIGIN]));
    expect(again.message).toMatch(/L6A_OWNER_ALREADY_BOOTSTRAPPED/);
    const key = new FakeKey('WEBAUTHN_ROAMING_HW');
    const en = await svc.enrollComplete({ challenge: b64u(ch), registration: key.register(b64u(ch)), friendlyName: 'boss key' });
    expect(en).toMatchObject({ ok: true, enrolled_via: 'BOOTSTRAP_OWNER', is_primary: true });
    const boss: Person = { userId: r.user_id as string, sub: 'sub-boss-live', email: 'boss@synthetic.example', key, factorId: en.factor_id as string };
    const s = await login(svc, boss, L.tenantId, 'LIVE');
    expect(s.token).toBeTruthy();
    const t = await q<{ b: Date | null }>(`SELECT owner_bootstrapped_at b FROM ledger.tenants WHERE id = $1`, [L.tenantId]);
    expect(t[0]!.b).not.toBeNull();
  });

  // ------------------------------------------------------------------------------------------------ #14 #38 onboarding
  it('#14 closed onboarding: GET never consumes; wrong issuer / unverified / other email refused; 5 wrong OOB codes revoke; reuse refused', async () => {
    const os = await login(svc, owner, S.tenantId, 'SANDBOX', { stepup: true });
    const email = 'new.bookkeeper@synthetic.example';
    const inv = await svc.invite(os.cred, { email, oidcIssuer: ISSUER, targetRole: 'BOOKKEEPER', targetUsername: 'newbk', targetFullName: 'Synthetic New BK' });
    const code = oob.sent.at(-1)!.code;
    expect(oob.sent.at(-1)!.email).toBe(email);
    // GET (peek) does not consume or count
    const peek = await svc.invitationPeek(inv.token);
    expect(peek.status).toBe('PENDING');
    await svc.invitationPeek(inv.token);
    const row = (await q<{ status: string; oob_attempts: number }>(`SELECT status, oob_attempts FROM ledger.user_invitations WHERE id = $1`,
      [inv.invitation_id]))[0]!;
    expect(row).toEqual({ status: 'PENDING', oob_attempts: 0 });
    const accept = (tok: string, oobCode: string) => svc.invitationAccept({ token: inv.token, idToken: tok, oobCode, factorKind: 'WEBAUTHN_PLATFORM' });
    expect((await accept(idToken('sub-newbk', email, { iss: ISSUER2 }), code)).reason).toBe('OIDC_ISSUER_MISMATCH');
    expect((await accept(idToken('sub-newbk', email, { verified: false }), code)).reason).toBe('EMAIL_NOT_VERIFIED');
    expect((await accept(idToken('sub-newbk', 'someone.else@synthetic.example'), code)).reason).toBe('EMAIL_MISMATCH');
    for (let i = 1; i <= 4; i++) expect((await accept(idToken('sub-newbk', email), '000000' === code ? '111111' : '000000')).reason).toBe('OOB_CODE_WRONG');
    expect((await accept(idToken('sub-newbk', email), code === '999999' ? '888888' : '999999')).reason).toBe('INVITATION_REVOKED_OOB_LIMIT');
    expect((await accept(idToken('sub-newbk', email), code)).reason).toBe('INVITATION_REVOKED');

    // a fresh invitation is accepted once: the user binds to (issuer, subject) and enrols a passkey
    const inv2 = await svc.invite(os.cred, { email, oidcIssuer: ISSUER, targetRole: 'BOOKKEEPER', targetUsername: 'newbk2', targetFullName: 'Synthetic New BK' });
    const code2 = oob.sent.at(-1)!.code;
    const ok = await svc.invitationAccept({ token: inv2.token, idToken: idToken('sub-newbk', email), oobCode: code2, factorKind: 'WEBAUTHN_PLATFORM' });
    expect(ok.ok).toBe(true);
    const key = new FakeKey('WEBAUTHN_PLATFORM');
    const en = await svc.enrollComplete({ challenge: ok.challenge as string, registration: key.register(ok.challenge as string), friendlyName: 'phone' });
    expect(en).toMatchObject({ ok: true, enrolled_via: 'INVITATION' });
    await login(svc, { userId: ok.user_id as string, sub: 'sub-newbk', email, key, factorId: en.factor_id as string }, S.tenantId, 'SANDBOX');
    const reuse = await svc.invitationAccept({ token: inv2.token, idToken: idToken('sub-newbk', email), oobCode: code2, factorKind: 'WEBAUTHN_PLATFORM' });
    expect(reuse.reason).toBe('INVITATION_ACCEPTED');
    // only an OWNER with a fresh step-up invites
    const as = await login(svc, approver, S.tenantId, 'SANDBOX', { stepup: true });
    expect((await expectProblem(svc.invite(as.cred, { email: 'x@synthetic.example', oidcIssuer: ISSUER, targetRole: 'READONLY',
      targetUsername: 'x1', targetFullName: 'X' }))).code).toBe('IAM_FORBIDDEN');
    const plain = await login(svc, owner, S.tenantId, 'SANDBOX');
    expect((await expectProblem(svc.invite(plain.cred, { email: 'y@synthetic.example', oidcIssuer: ISSUER, targetRole: 'READONLY',
      targetUsername: 'y1', targetFullName: 'Y' }))).code).toBe('IAM_FORBIDDEN');
  });

  it('#14 #38 an invitation lives at most 72h; a forged future created_at is reset to now() and cannot stretch the TTL', async () => {
    const ins = (createdAt: string, expiresAt: string) => q(`INSERT INTO ledger.user_invitations (tenant_id, environment, email_norm,
        expected_oidc_issuer, target_role, target_username, target_full_name, token_hash, oob_code_hash, invited_by, created_at, expires_at)
      VALUES ($1, 'SANDBOX', 'forge@synthetic.example', $2, 'READONLY', 'forge', 'Forge', $3, $4, $5, ${createdAt}, ${expiresAt})`,
      [S.tenantId, ISSUER, sha(randomBytes(8)), sha(randomBytes(8)), S.ownerId]);
    expect((await expectProblem(ins('now()', `now() + interval '73 hours'`))).message).toMatch(/check constraint/);
    expect((await expectProblem(ins(`now() + interval '30 days'`, `now() + interval '30 days 1 hour'`))).message).toMatch(/check constraint/);
  });

  // ------------------------------------------------------------------------------------------------ #15 CPA
  it('#15 a CPA_AUDITOR invitation needs licence + engagement end; acceptance creates cpa_engagements automatically', async () => {
    const os = await login(svc, owner, S.tenantId, 'SANDBOX', { stepup: true });
    const bad = await expectProblem(svc.invite(os.cred, { email: 'cpa.new@synthetic.example', oidcIssuer: ISSUER, targetRole: 'CPA_AUDITOR',
      targetUsername: 'cpanew', targetFullName: 'Synthetic CPA' }));
    expect(bad.status).toBe(422);
    const taken = await expectProblem(svc.invite(os.cred, { email: 'cpa.new@synthetic.example', oidcIssuer: ISSUER, targetRole: 'READONLY',
      targetUsername: 'cpa1', targetFullName: 'Synthetic CPA' }));
    expect(taken).toMatchObject({ status: 409, code: 'L6A_USERNAME_TAKEN' });
    const ends = new Date(Date.now() + 90 * 86_400_000).toISOString();
    const inv = await svc.invite(os.cred, { email: 'cpa.new@synthetic.example', oidcIssuer: ISSUER, targetRole: 'CPA_AUDITOR',
      targetUsername: 'cpanew', targetFullName: 'Synthetic CPA',
      cpa: { licenseNo: 'SYN-00042', scopes: ['REPORTS', 'EXPORTS'], expiresAt: ends, firmName: 'Synthetic CPA Firm' } });
    const ok = await svc.invitationAccept({ token: inv.token, idToken: idToken('sub-cpa', 'cpa.new@synthetic.example'),
      oobCode: oob.sent.at(-1)!.code, factorKind: 'WEBAUTHN_PLATFORM' });
    expect(ok.ok).toBe(true);
    const eng = await q<{ allowed_scopes: string[]; revoked_at: Date | null }>(
      `SELECT allowed_scopes, revoked_at FROM ledger.cpa_engagements WHERE id = $1`, [ok.cpa_engagement_id]);
    expect(eng[0]).toMatchObject({ allowed_scopes: ['REPORTS', 'EXPORTS'], revoked_at: null });
  });

  // ------------------------------------------------------------------------------------------------ #16
  it('#16 W3C sign_count: a synced passkey (always 0) logs in 10 times; a hardware key that repeats or lowers its counter is locked out (MFA_CLONE_DETECTED CRITICAL)', async () => {
    for (let i = 0; i < 10; i++) await login(svc, operator, S.tenantId, 'SANDBOX');
    const f = await q<{ revoked_at: Date | null }>(`SELECT revoked_at FROM ledger.user_mfa_factors WHERE id = $1`, [operator.factorId]);
    expect(f[0]!.revoked_at).toBeNull();
    for (const presented of [15, 14]) {
      const uid = await createUser(DB, S, 'OPERATOR', 'clone');
      const p = await bindAndEnroll(DB, svc, S.tenantId, uid, 'WEBAUTHN_ROAMING_HW');
      const b1 = await svc.loginBegin({ idToken: idToken(p.sub, p.email), tenantId: S.tenantId, environment: 'SANDBOX' });
      expect((await svc.loginWebAuthn({ challenge: b1.challenge, assertion: p.key.assert(b1.challenge, 15), ip: LOOPBACK, userAgent: UA })).ok).toBe(true);
      const b2 = await svc.loginBegin({ idToken: idToken(p.sub, p.email), tenantId: S.tenantId, environment: 'SANDBOX' });
      const r = await svc.loginWebAuthn({ challenge: b2.challenge, assertion: p.key.assert(b2.challenge, presented), ip: LOOPBACK, userAgent: UA });
      expect(r).toMatchObject({ ok: false, reason: 'MFA_CLONE_DETECTED' });
      expect((r.security_event as Record<string, unknown>).severity).toBe('CRITICAL');
      const g = await q<{ revoked_reason: string }>(`SELECT revoked_reason FROM ledger.user_mfa_factors WHERE id = $1`, [p.factorId]);
      expect(g[0]!.revoked_reason).toBe('MFA_CLONE_DETECTED');
    }
  });

  // ------------------------------------------------------------------------------------------------ #17
  it('#17 WEBAUTHN_ROAMING_HW needs verified attestation and backup_eligible = false; a supplier bank change is approved only with a hardware key', async () => {
    const uid = await createUser(DB, S, 'BOOKKEEPER', 'hwtest');
    const ch = randomBytes(32);
    await asRole(DB, 'il_erp_vendor_admin', 'ledger.l6a_migrate_legacy_user_to_oidc($1, $2, $3, $4, $5, true, $6, $7, $8, $9)',
      [S.tenantId, uid, ISSUER, 'sub-hwtest', 'hwtest@synthetic.example', 'WEBAUTHN_ROAMING_HW', sha(ch), RP_ID, ORIGIN]);
    const synced = new FakeKey('WEBAUTHN_ROAMING_HW');
    const e1 = await expectProblem(svc.enrollComplete({ challenge: b64u(ch), registration: synced.register(b64u(ch), { backupEligible: true }), friendlyName: 'x' }));
    expect(e1.status).toBe(422);
    // the challenge was consumed by the failed statement's rollback? no: the INSERT failed, the whole call rolled back
    const e2 = await expectProblem(svc.enrollComplete({ challenge: b64u(ch), registration: synced.register(b64u(ch), { attestationFmt: 'none' }), friendlyName: 'x' }));
    expect(e2.status).toBe(422);

    // Today the only SBCR token path is the Ring 3 bound actor, which has no console session. Once the approver has any
    // MFA factor (or the rollout grace ended) that path fails closed: no session = no proven hardware key.
    const r3Mint = (t: L6Tenant, approvedBy: string) => withR3(DB, 'il_erp_tier3_post', t.tenantId, t.keys.integration.token,
      async (c) => {
        await c.query(`INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
                       VALUES ($1, 'APPROVE_SUPPLIER_BANK_CHANGE', gen_random_uuid(), $2, $3, now() + interval '10 minutes')`,
          [t.tenantId, sha('sbcr'), approvedBy]);
        throw new Error('INSERTED_ROLLED_BACK');
      }).catch((e: Error) => e.message);
    expect(await r3Mint(S, S.ownerId)).toMatch(/L6A_HW_KEY_REQUIRED/);          // OWNER has a hardware key, but no session proves it
    expect(await r3Mint(L, L.ownerId)).toBe('INSERTED_ROLLED_BACK');            // no factors, no grace end: legacy path unchanged
  });

  // ------------------------------------------------------------------------------------------------ #18
  it('#18 challenges are single use and expire; a factor of tenant A never serves tenant B', async () => {
    const b = await svc.loginBegin({ idToken: idToken(operator.sub, operator.email), tenantId: S.tenantId, environment: 'SANDBOX' });
    const a = operator.key.assert(b.challenge);
    expect((await svc.loginWebAuthn({ challenge: b.challenge, assertion: a, ip: LOOPBACK, userAgent: UA })).ok).toBe(true);
    expect((await expectProblem(svc.loginWebAuthn({ challenge: b.challenge, assertion: a, ip: LOOPBACK, userAgent: UA }))).code).toBe('CHALLENGE_INVALID');
    const short = await svc.loginBegin({ idToken: idToken(operator.sub, operator.email), tenantId: S.tenantId, environment: 'SANDBOX', ttlSeconds: 1 });
    await new Promise((r) => setTimeout(r, 1500));
    expect((await expectProblem(svc.loginWebAuthn({ challenge: short.challenge, assertion: operator.key.assert(short.challenge),
      ip: LOOPBACK, userAgent: UA }))).code).toBe('CHALLENGE_INVALID');
    expect((await expectProblem(q(`INSERT INTO ledger.webauthn_challenges (challenge_sha256, purpose, rp_id, origin, expires_at)
       VALUES ($1, 'BREAK_GLASS_AUTH', $2, $3, now() + interval '4 minutes')`, [sha(randomBytes(8)), RP_ID, ORIGIN]))).message).toMatch(/check constraint/);
    // same person in LIVE (bound, no factor there): the SANDBOX key does not open LIVE
    await asRole(DB, 'il_erp_vendor_admin', 'ledger.l6a_migrate_legacy_user_to_oidc($1, $2, $3, $4, $5, true, $6, $7, $8, $9)',
      [L.tenantId, L.operatorId, ISSUER, operator.sub, operator.email, 'WEBAUTHN_PLATFORM', sha(randomBytes(32)), RP_ID, ORIGIN]);
    const lb = await svc.loginBegin({ idToken: idToken(operator.sub, operator.email), tenantId: L.tenantId, environment: 'LIVE' });
    expect(lb.factors).toEqual([]);
    const lr = await svc.loginWebAuthn({ challenge: lb.challenge, assertion: operator.key.assert(lb.challenge), ip: LOOPBACK, userAgent: UA });
    expect(lr).toMatchObject({ ok: false, reason: 'MFA_FAILED' });
  });

  // ------------------------------------------------------------------------------------------------ #13
  it('#13 5 MFA failures lock only (identity, tenant, environment) for 15 minutes; the same person in another tenant keeps working; an OWNER unlocks', async () => {
    const uidS = await createUser(DB, S, 'READONLY', 'lockme');
    const p = await bindAndEnroll(DB, svc, S.tenantId, uidS, 'WEBAUTHN_PLATFORM');
    const uidL = await createUser(DB, L, 'READONLY', 'lockme');
    const pl = await bindAndEnroll(DB, svc, L.tenantId, uidL, 'WEBAUTHN_PLATFORM', { sub: p.sub, email: p.email });
    const wrong = new FakeKey('WEBAUTHN_PLATFORM');
    let last: Record<string, unknown> = {};
    for (let i = 0; i < 5; i++) {
      const b = await svc.loginBegin({ idToken: idToken(p.sub, p.email), tenantId: S.tenantId, environment: 'SANDBOX' });
      last = await svc.loginWebAuthn({ challenge: b.challenge, assertion: wrong.assert(b.challenge), ip: LOOPBACK, userAgent: UA });
      expect(last.ok).toBe(false);
    }
    expect((last.lock as Record<string, unknown>).locked_until).toBeTruthy();
    const locked = await expectProblem(svc.loginBegin({ idToken: idToken(p.sub, p.email), tenantId: S.tenantId, environment: 'SANDBOX' }));
    expect(locked).toMatchObject({ status: 429, code: 'L6A_AUTH_LOCKED' });
    await login(svc, pl, L.tenantId, 'LIVE');                                          // other tenant + LIVE: unaffected
    const gi = (await q<{ g: string }>(`SELECT global_identity_id g FROM ledger.users WHERE id = $1`, [uidS]))[0]!.g;
    const os = await login(svc, owner, S.tenantId, 'SANDBOX', { stepup: true });
    await run(os.cred, IO.identity_lock_unlock, { global_identity_id: gi, environment: 'SANDBOX', reason: 'verified by phone call' });
    await login(svc, p, S.tenantId, 'SANDBOX');
  });

  // ------------------------------------------------------------------------------------------------ #19 #20 TOTP + ladder
  it('#19 #20 anti-downgrade ladder (a TOTP session never adds a passkey) and TOTP timestep replay is refused', async () => {
    const ps = await login(svc, operator, S.tenantId, 'SANDBOX');
    const { secret } = svc.newTotpSecret();
    const now = Date.now();
    const t = await svc.enrollTotpConfirm(ps.cred, { secret, code: totpAt(secret, timestepOf(now) - 1), friendlyName: 'authenticator', nowMs: now });
    expect(t.ok).toBe(true);
    // platform session cannot enrol a hardware key (higher rank)
    expect((await expectProblem(svc.enrollBegin(ps.cred, 'WEBAUTHN_ROAMING_HW'))).code).toBe('L6A_MFA_DOWNGRADE_BLOCKED');
    // TOTP login, then no passkey enrolment from it
    const totpLogin = async (nowMs: number) => {
      const b = await svc.loginBegin({ idToken: idToken(operator.sub, operator.email), tenantId: S.tenantId, environment: 'SANDBOX' });
      return svc.loginTotp({ challenge: b.challenge, factorId: t.factor_id as string, code: totpAt(secret, timestepOf(nowMs)), ip: LOOPBACK,
        userAgent: UA, nowMs }, b.factors as never);
    };
    const tl = await totpLogin(now);
    expect(tl.ok).toBe(true);
    expect((await expectProblem(svc.enrollBegin(sessionCred(tl.sessionToken!), 'WEBAUTHN_PLATFORM'))).code).toBe('L6A_MFA_DOWNGRADE_BLOCKED');
    const replay = await totpLogin(now);
    expect(replay).toMatchObject({ ok: false, reason: 'TOTP_REPLAY' });
    // the encrypted secret is stored, not the secret
    const row = (await q<{ e: Buffer }>(`SELECT totp_secret_enc e FROM ledger.user_mfa_factors WHERE id = $1`, [t.factor_id]))[0]!;
    expect(row.e.includes(secret)).toBe(false);
    expect(keyring.decryptTotpSecret(row.e, 1).equals(secret)).toBe(true);
  });

  it('#20 recovery codes: HMAC only, single use, a recovery-code session opens a 72h-cooldown request and nothing else', async () => {
    const ps = await login(svc, operator, S.tenantId, 'SANDBOX');
    expect((await expectProblem(svc.issueRecoveryCodes(ps.cred))).code).toBe('APPROVAL_MFA_INSUFFICIENT');   // step-up needed
    await stepUp(svc, ps.cred, operator);
    const { codes } = await svc.issueRecoveryCodes(ps.cred);
    expect(codes).toHaveLength(8);
    expect(codes[0]!.replace(/-/g, '')).toHaveLength(26);
    const stored = await q<{ h: Buffer }>(`SELECT code_hmac h FROM ledger.user_recovery_codes WHERE user_id = $1 AND revoked_at IS NULL`, [S.operatorId]);
    expect(stored).toHaveLength(8);
    for (const s of stored) for (const c of codes) expect(s.h.toString('utf8')).not.toContain(c);
    const recLogin = async (code: string) => {
      const b = await svc.loginBegin({ idToken: idToken(operator.sub, operator.email), tenantId: S.tenantId, environment: 'SANDBOX' });
      return svc.loginRecoveryCode({ challenge: b.challenge, code, keyVersion: b.recovery_hmac_key_version as number, ip: LOOPBACK, userAgent: UA });
    };
    const r = await recLogin(codes[0]!);
    expect(r).toMatchObject({ ok: true, session_scope: 'MFA_RECOVERY_ONLY' });
    // the recovery session is refused by every gateway operation
    const me = await http(base, 'GET', '/v1/identity/me', { cookie: cookie(r.sessionToken!) });
    expect(me.status).toBe(403);
    expect(me.body.code).toBe('SESSION_SCOPE_RESTRICTED');
    expect((await recLogin(codes[0]!))).toMatchObject({ ok: false, reason: 'MFA_FAILED' });   // single use
    const open = await svc.recoveryOpenRequest({ sessionToken: r.sessionToken!, ip: LOOPBACK, userAgent: UA });
    expect(open).toMatchObject({ ok: true, recovery_mode: 'RECOVERY_CODE_RESET' });
    const hrs = (new Date(open.cooldown_until as string).getTime() - Date.now()) / 3_600_000;
    expect(hrs).toBeGreaterThan(71.9);
    expect((await expectProblem(svc.recoveryOpenRequest({ sessionToken: r.sessionToken!, ip: LOOPBACK, userAgent: UA }))).status).toBe(401);
    expect((await expectProblem(svc.recoveryEnrollBegin({ idToken: idToken(operator.sub, operator.email), tenantId: S.tenantId,
      environment: 'SANDBOX', factorKind: 'WEBAUTHN_PLATFORM' }))).code).toBe('L6A_RECOVERY_NOT_READY');
    // the real user cancels from a FULL session
    const full = await login(svc, operator, S.tenantId, 'SANDBOX');
    await run(full.cred, IO.identity_recovery_cancel, { recovery_request_id: open.recovery_request_id, reason: 'not me' });
    const st = await q<{ status: string }>(`SELECT status FROM ledger.mfa_recovery_requests WHERE id = $1`, [open.recovery_request_id]);
    expect(st[0]!.status).toBe('CANCELLED');
  });

  it('#19 OWNER_APPROVED recovery: dual approval (the target cannot approve), enrol at once, but the new factor cannot mint for 24h', async () => {
    // the agent BOOKKEEPER lost every factor (it never had one): bind it and let it "lose" access
    const target = S.keys.agentUserId;
    const tsub = 'sub-agent-bk';
    await asRole(DB, 'il_erp_vendor_admin', 'ledger.l6a_migrate_legacy_user_to_oidc($1, $2, $3, $4, $5, true, $6, $7, $8, $9)',
      [S.tenantId, target, ISSUER, tsub, 'agentbk@synthetic.example', 'WEBAUTHN_PLATFORM', sha(randomBytes(32)), RP_ID, ORIGIN]);
    const os = await login(svc, owner, S.tenantId, 'SANDBOX', { stepup: true });
    const pv = await call(pool, os.cred, 'CONSOLE', IO.identity_recovery_preview, { target_user_id: target });
    const as = await login(svc, approver, S.tenantId, 'SANDBOX', { stepup: true });
    const tok = await mint(as.cred, (pv.body as { preview_id: string }).preview_id);
    const commit = await call(pool, os.cred, 'CONSOLE', IO.identity_recovery_commit, { target_user_id: target, approval_token_id: tok });
    expect(commit.body).toMatchObject({ ok: true, status: 'READY_TO_ENROLL' });
    const eb = await svc.recoveryEnrollBegin({ idToken: idToken(tsub, 'agentbk@synthetic.example'), tenantId: S.tenantId, environment: 'SANDBOX',
      factorKind: 'WEBAUTHN_ROAMING_HW' });
    const key = new FakeKey('WEBAUTHN_ROAMING_HW');
    const en = await svc.enrollComplete({ challenge: eb.challenge, registration: key.register(eb.challenge), friendlyName: 'new key' });
    expect(en).toMatchObject({ ok: true, enrolled_via: 'OWNER_RECOVERY' });
    expect(new Date(en.mint_eligible_after as string).getTime()).toBeGreaterThan(Date.now() + 23.9 * 3_600_000);
    const tp: Person = { userId: target, sub: tsub, email: 'agentbk@synthetic.example', key, factorId: en.factor_id as string };
    const ts = await login(svc, tp, S.tenantId, 'SANDBOX', { stepup: true });
    const other = await createUser(DB, S, 'READONLY', 'rtgt');
    const pv2 = await call(pool, os.cred, 'CONSOLE', IO.identity_recovery_preview, { target_user_id: other });
    const m = await expectProblem(mint(ts.cred, (pv2.body as { preview_id: string }).preview_id));
    expect(m).toMatchObject({ status: 403, code: 'L6A_MINT_COOLDOWN' });
    // and a target never approves its own recovery (resolver created_by = target)
    const pv3 = await call(pool, os.cred, 'CONSOLE', IO.identity_recovery_preview, { target_user_id: S.approverId });
    expect((await expectProblem(mint(as.cred, (pv3.body as { preview_id: string }).preview_id))).status).toBe(403);
  });

  // ------------------------------------------------------------------------------------------------ #21
  it('#21 the last active factor is protected; two primary factors are impossible; revoking a factor ends its sessions', async () => {
    const uid = await createUser(DB, S, 'READONLY', 'onefac');
    const p = await bindAndEnroll(DB, svc, S.tenantId, uid, 'WEBAUTHN_PLATFORM');
    const s = await login(svc, p, S.tenantId, 'SANDBOX');
    const e = await expectProblem(run(s.cred, IO.identity_factor_revoke, { factor_id: p.factorId, reason: 'lost it' }));
    expect(e).toMatchObject({ status: 409, code: 'L6A_LAST_FACTOR_PROTECTED' });
    // operator has a platform passkey (primary) and a TOTP factor: a second primary is refused by uq_mfa_primary
    const tot = await q<{ id: string }>(`SELECT id FROM ledger.user_mfa_factors WHERE user_id = $1 AND factor_kind = 'TOTP' AND revoked_at IS NULL`, [S.operatorId]);
    expect((await expectProblem(q(`UPDATE ledger.user_mfa_factors SET is_primary = true WHERE id = $1`, [tot[0]!.id]))).message).toMatch(/uq_mfa_primary/);
    // revoke the TOTP factor: a TOTP-verified session of that factor stops working
    const b = await svc.loginBegin({ idToken: idToken(operator.sub, operator.email), tenantId: S.tenantId, environment: 'SANDBOX' });
    const full = await login(svc, operator, S.tenantId, 'SANDBOX');
    await run(full.cred, IO.identity_factor_revoke, { factor_id: tot[0]!.id, reason: 'replaced' });
    expect(b.challenge).toBeTruthy();
    const ses = await q(`SELECT 1 FROM ledger.console_sessions WHERE mfa_factor_id = $1 AND revoked_at IS NULL`, [tot[0]!.id]);
    expect(ses).toHaveLength(0);
  });

  // ------------------------------------------------------------------------------------------------ #10 #7 #8
  it('#10 the last OWNER is never offboarded; nobody offboards itself; an INTEGRATION key needs a handover user or force', async () => {
    const lb = await consoleSession(DB, L, L.approverId);
    // L has two OWNERs now (seed + bootstrapped boss): offboarding one is not "last"; make a tenant with exactly one
    const lone = await seedSyntheticTenant(DB, { environment: 'SANDBOX', vatId: syntheticVat('51000013'), legalName: 'חברה סינתטית יחידה בע"מ' });
    const bk = await createUser(DB, { tenantId: lone.tenantId }, 'BOOKKEEPER', 'lonebk');
    const bs = await consoleSession(DB, { ...S, tenantId: lone.tenantId, env: 'SANDBOX' }, bk);
    const last = await expectProblem(call(pool, consoleCred(bs), 'CONSOLE', IO.identity_offboard_commit,
      { target_user_id: lone.ownerId, reason: 'synthetic last owner test', approval_token_id: randomUUID() }));
    expect(last).toMatchObject({ status: 409, code: 'L6A_LAST_OWNER' });
    const self = await expectProblem(call(pool, consoleCred(lb), 'CONSOLE', IO.identity_offboard_commit,
      { target_user_id: L.approverId, reason: 'synthetic self offboarding', approval_token_id: randomUUID() }));
    expect(self.code).toBe('L6A_SELF_OFFBOARD');
    const os = await login(svc, owner, S.tenantId, 'SANDBOX', { stepup: true });
    const hand = await expectProblem(call(pool, os.cred, 'CONSOLE', IO.identity_offboard_commit,
      { target_user_id: S.operatorId, reason: 'synthetic contract ended', approval_token_id: randomUUID() }));
    expect(hand).toMatchObject({ status: 409, code: 'L6A_INTEGRATION_HANDOVER_REQUIRED' });
  });

  it('#7 #8 kill-switch: offboard_user revokes sessions, keys, factors, devices, codes, invitations, previews atomically; history kept; no revival', async () => {
    // give the operator one of everything
    const opS = await login(svc, operator, S.tenantId, 'SANDBOX', { trustDeviceLabel: 'laptop' });
    const os = await login(svc, owner, S.tenantId, 'SANDBOX', { stepup: true });
    const opEmail = (await q<{ email: string }>(`SELECT email FROM ledger.users WHERE id = $1`, [S.operatorId]))[0]!.email;
    const inv = await svc.invite(os.cred, { email: opEmail, oidcIssuer: ISSUER, targetRole: 'READONLY', targetUsername: 'opalt', targetFullName: 'Op Alt' });
    const opPreview = await call(pool, opS.cred, 'CONSOLE', IO.identity_recovery_preview, { target_user_id: S.approverId });
    // preview -> a DIFFERENT approver (the BOOKKEEPER) mints? OFFBOARD_USER is {OWNER} only: the bootstrapped pattern needs a 2nd OWNER
    const owner2Id = await createUser(DB, S, 'OWNER', 'owner2');
    const owner2 = await bindAndEnroll(DB, svc, S.tenantId, owner2Id, 'WEBAUTHN_ROAMING_HW');
    const o2 = await login(svc, owner2, S.tenantId, 'SANDBOX', { stepup: true });
    const pv = await call(pool, os.cred, 'CONSOLE', IO.identity_offboard_preview,
      { target_user_id: S.operatorId, reason: 'synthetic contract ended', handover_user_id: S.ownerId });
    const as = await login(svc, approver, S.tenantId, 'SANDBOX', { stepup: true });
    expect((await expectProblem(mint(as.cred, (pv.body as { preview_id: string }).preview_id))).status).toBe(403);   // BOOKKEEPER not allowed
    const tok = await mint(o2.cred, (pv.body as { preview_id: string }).preview_id);
    // a changed payload (other reason) is refused
    expect((await expectProblem(call(pool, os.cred, 'CONSOLE', IO.identity_offboard_commit, { target_user_id: S.operatorId,
      reason: 'another reason text', handover_user_id: S.ownerId, approval_token_id: tok }))).code).toBe('APPROVAL_PAYLOAD_MISMATCH');
    const r = await call(pool, os.cred, 'CONSOLE', IO.identity_offboard_commit, { target_user_id: S.operatorId,
      reason: 'synthetic contract ended', handover_user_id: S.ownerId, approval_token_id: tok });
    const rev = (r.body as { revoked: Record<string, number> }).revoked;
    expect(rev.api_keys).toBeGreaterThanOrEqual(1);
    expect(rev.console_sessions).toBeGreaterThanOrEqual(1);
    expect(rev.user_mfa_factors).toBeGreaterThanOrEqual(1);
    expect(rev.trusted_devices).toBe(1);
    expect(rev.user_recovery_codes).toBeGreaterThanOrEqual(1);
    expect(rev.mfa_recovery_batches).toBe(1);
    expect(rev.user_invitations).toBe(1);
    expect(rev.approval_previews_revoked).toBe(1);
    const u = (await q<{ is_active: boolean; offboarded_at: Date | null }>(`SELECT is_active, offboarded_at FROM ledger.users WHERE id = $1`, [S.operatorId]))[0]!;
    expect(u.is_active).toBe(false);
    expect(u.offboarded_at).not.toBeNull();
    expect((await q(`SELECT 1 FROM ledger.user_offboardings WHERE user_id = $1 AND offboard_mode = 'APPROVED_TOKEN'`, [S.operatorId]))).toHaveLength(1);
    expect((await q(`SELECT status FROM ledger.user_invitations WHERE id = $1`, [inv.invitation_id]))[0]).toEqual({ status: 'REVOKED' });
    expect((await q(`SELECT status FROM ledger.approval_previews WHERE id = $1`, [(opPreview.body as { preview_id: string }).preview_id]))[0])
      .toEqual({ status: 'REVOKED' });
    // history kept: factors still there, revoked
    expect((await q(`SELECT 1 FROM ledger.user_mfa_factors WHERE user_id = $1 AND revoked_at IS NULL`, [S.operatorId]))).toHaveLength(0);
    expect((await q(`SELECT 1 FROM ledger.user_mfa_factors WHERE user_id = $1`, [S.operatorId])).length).toBeGreaterThan(0);
    // old session, API key and trusted device are dead
    expect((await http(base, 'GET', '/v1/identity/me', { cookie: cookie(opS.token) })).status).toBe(401);
    expect((await expectProblem(call(pool, keyCred(S.keys.operatorIntegration), 'REST', OPERATIONS.preview_get, { preview_id: randomUUID() }))).status).toBe(401);
    // #8 no revival, no un-offboarding, no second offboarding
    expect((await expectProblem(q(`UPDATE ledger.users SET is_active = true WHERE id = $1`, [S.operatorId]))).message).toMatch(/chk_users_offboarded_inactive/);
    expect((await expectProblem(q(`UPDATE ledger.users SET offboarded_at = NULL, is_active = true WHERE id = $1`, [S.operatorId]))).message).toMatch(/L6A_|chk_users/);
    expect((await expectProblem(q(`DELETE FROM ledger.user_offboardings WHERE user_id = $1`, [S.operatorId]))).message).toMatch(/L6A_NO_DELETE/);
    // #8 money: an offboarded creator / approver stops a dispatch (the gate is inside dispatch_payment_run)
    const gate = await expectProblem(asRole(DB, 'il_erp_guard', 'ledger.l6a_money_actors_active($1, $2)', [S.tenantId, [S.operatorId]]));
    expect(gate.message).toMatch(/L6A_ACTOR_OFFBOARDED/);
    const def = (await q<{ d: string }>(`SELECT pg_get_functiondef('ledger.dispatch_payment_run(uuid,uuid)'::regprocedure) d`))[0]!.d;
    expect(def).toContain('ledger.l6a_money_gate(p_tenant_id, ARRAY[v_actor, v_run.created_by, v_run.approved_by])');
    // CPA offboarding revokes the engagement
    const cpaId = (await q<{ id: string }>(`SELECT user_id id FROM ledger.cpa_engagements WHERE tenant_id = $1 AND revoked_at IS NULL
       ORDER BY created_at DESC LIMIT 1`, [S.tenantId]))[0]!.id;
    const pc = await call(pool, os.cred, 'CONSOLE', IO.identity_offboard_preview, { target_user_id: cpaId, reason: 'engagement finished early' });
    const tc = await mint(o2.cred, (pc.body as { preview_id: string }).preview_id);
    const rc = await call(pool, os.cred, 'CONSOLE', IO.identity_offboard_commit, { target_user_id: cpaId, reason: 'engagement finished early', approval_token_id: tc });
    expect((rc.body as { revoked: Record<string, number> }).revoked.cpa_engagements).toBe(1);
  });

  // ------------------------------------------------------------------------------------------------ #9
  it('#9 money freeze: blocks supplier bank change approval while it lasts and is never shortened; the DUAL->SOLO kill-switch needs a hardware step-up and is audited', async () => {
    const T = await seedL6Tenant(DB, 'SANDBOX', syntheticVat('51000021'), 'חברה סינתטית הקפאה בע"מ');
    const tOwner = await bindAndEnroll(DB, svc, T.tenantId, T.ownerId, 'WEBAUTHN_ROAMING_HW');
    const ts = await login(svc, tOwner, T.tenantId, 'SANDBOX', { stepup: true });
    const fz = await run(ts.cred, IO.identity_money_freeze, { hours: 72, reason: 'second approver left suddenly' });
    expect(new Date(fz.money_freeze_until as string).getTime()).toBeGreaterThan(Date.now() + 71.9 * 3_600_000);
    const approve = (t: L6Tenant) => withR3(DB, 'il_erp_tier3_post', t.tenantId, t.keys.integration.token,
      (c) => c.query(`SELECT ledger.approve_supplier_bank_change($1, $2, $3)`, [t.tenantId, randomUUID(), randomUUID()]))
      .then(() => 'ok', (e: Error) => e.message);
    expect(await approve(T)).toMatch(/L6A_MONEY_FROZEN/);
    expect((await expectProblem(q(`UPDATE ledger.tenants SET money_freeze_until = now() WHERE id = $1`, [T.tenantId]))).message)
      .toMatch(/L6A_MONEY_FREEZE_NOT_SHORTENED/);
    // the other tenants are not frozen
    expect(await approve(L)).not.toMatch(/L6A_MONEY_FROZEN/);

    // DUAL tenant with exactly two approvers: lane P2 (0352) serves the OWNER kill-switch — the approver is offboarded, the
    // money freeze is set, the tenant becomes SOLO_OWNER (one audited tenant_mode_transitions row), TENANT_MODE_DOWNGRADED HIGH
    const D = await seedSyntheticTenant(DB, { environment: 'SANDBOX', vatId: syntheticVat('51000039'), legalName: 'חברה סינתטית זוגית בע"מ' });
    const second = await createUser(DB, { tenantId: D.tenantId }, 'BOOKKEEPER', 'second');
    const dOwner = await bindAndEnroll(DB, svc, D.tenantId, D.ownerId, 'WEBAUTHN_ROAMING_HW');
    // without a fresh step-up the unilateral path is refused outright
    const nos = await login(svc, dOwner, D.tenantId, 'SANDBOX');
    expect((await expectProblem(call(pool, nos.cred, 'CONSOLE', IO.identity_offboard_commit,
      { target_user_id: second, reason: 'second approver left suddenly' }))).code).toBe('APPROVAL_TOKEN_REQUIRED');
    const ds = await login(svc, dOwner, D.tenantId, 'SANDBOX', { stepup: true });
    const k = await call(pool, ds.cred, 'CONSOLE', IO.identity_offboard_commit,
      { target_user_id: second, reason: 'second approver left suddenly' });
    expect(k.body).toMatchObject({ ok: true, offboard_mode: 'OWNER_UNILATERAL_STEPUP', tenant_mode: 'SOLO_OWNER' });
    const offId = (k.body as { offboarding_id: string }).offboarding_id;
    const t = await q<{ f: Date | null; solo: boolean; a: boolean }>(`SELECT t.money_freeze_until f, t.solo_owner_mode solo, u.is_active a
       FROM ledger.tenants t JOIN ledger.users u ON u.tenant_id = t.id WHERE t.id = $1 AND u.id = $2`, [D.tenantId, second]);
    expect(t[0]!.solo).toBe(true);
    expect(t[0]!.a).toBe(false);
    expect(t[0]!.f!.getTime()).toBeGreaterThan(Date.now() + 71.9 * 3_600_000);
    const tr = await q<{ from_mode: string; to_mode: string; transition_reason: string; trigger_offboarding_id: string;
      money_freeze_until: Date | null; actor_user_id: string }>(`SELECT from_mode, to_mode, transition_reason, trigger_offboarding_id,
       money_freeze_until, actor_user_id FROM ledger.tenant_mode_transitions WHERE tenant_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1`,
      [D.tenantId]);
    expect(tr[0]).toMatchObject({ from_mode: 'DUAL', to_mode: 'SOLO_OWNER', transition_reason: 'LAST_SECOND_APPROVER_OFFBOARDED',
      trigger_offboarding_id: offId, actor_user_id: D.ownerId });
    expect(tr[0]!.money_freeze_until!.getTime()).toBe(t[0]!.f!.getTime());
    const ev = await q(`SELECT 1 FROM ledger.security_event_outbox WHERE tenant_id = $1 AND event_type = 'TENANT_MODE_DOWNGRADED'
       AND severity = 'HIGH' UNION ALL SELECT 1 FROM ledger.security_events WHERE tenant_id = $1 AND event_type = 'TENANT_MODE_DOWNGRADED'
       AND severity = 'HIGH'`, [D.tenantId]);
    expect(ev.length).toBeGreaterThanOrEqual(1);
    // outside the kill-switch, DUAL -> SOLO stays refused by the Ring 3 one-way trigger
    expect((await expectProblem(q(`UPDATE ledger.tenants SET solo_owner_mode = true WHERE id = $1`, [T.tenantId]))).message)
      .toMatch(/R3_SOLO_OWNER_ONE_WAY/);

    // a synced passkey (WEBAUTHN_PLATFORM) step-up is not enough for the unilateral kill-switch: a hardware key is
    const E = await seedSyntheticTenant(DB, { environment: 'SANDBOX', vatId: syntheticVat('51000047'), legalName: 'חברה סינתטית פסקי בע"מ' });
    const eSecond = await createUser(DB, { tenantId: E.tenantId }, 'BOOKKEEPER', 'esecond');
    const eOwner = await bindAndEnroll(DB, svc, E.tenantId, E.ownerId, 'WEBAUTHN_PLATFORM');
    const es = await login(svc, eOwner, E.tenantId, 'SANDBOX', { stepup: true });
    expect((await expectProblem(call(pool, es.cred, 'CONSOLE', IO.identity_offboard_commit,
      { target_user_id: eSecond, reason: 'second approver left suddenly' }))).code).toBe('L6A_HARDWARE_STEPUP_REQUIRED');
    const et = await q<{ f: Date | null; solo: boolean; a: boolean }>(`SELECT t.money_freeze_until f, t.solo_owner_mode solo, u.is_active a
       FROM ledger.tenants t JOIN ledger.users u ON u.tenant_id = t.id WHERE t.id = $1 AND u.id = $2`, [E.tenantId, eSecond]);
    expect(et[0]).toEqual({ f: null, solo: false, a: true });
  });

  // ------------------------------------------------------------------------------------------------ #12
  it('#12 one person = one user per tenant (uq_users_tenant_gi); the identity key never changes', async () => {
    const a = await createUser(DB, L, 'READONLY', 'twinA');
    const b = await createUser(DB, L, 'READONLY', 'twinB');
    await bindAndEnroll(DB, svc, L.tenantId, a, 'WEBAUTHN_PLATFORM', { sub: 'sub-twin', email: 'twin@synthetic.example' });
    const e = await expectProblem(bindAndEnroll(DB, svc, L.tenantId, b, 'WEBAUTHN_PLATFORM', { sub: 'sub-twin', email: 'twin@synthetic.example' }));
    expect(e.message).toMatch(/uq_users_tenant_gi|duplicate key/);
    const other = (await q<{ id: string }>(`SELECT id FROM ledger.global_identities WHERE oidc_subject = 'sub-boss-live'`))[0]!.id;
    expect((await expectProblem(q(`UPDATE ledger.users SET global_identity_id = $1 WHERE id = $2`, [other, a]))).message).toMatch(/L6A_/);
    expect((await expectProblem(q(`UPDATE ledger.global_identities SET oidc_subject = 'changed' WHERE id = $1`, [other]))).message).toMatch(/L6A_/);
  });

  // ------------------------------------------------------------------------------------------------ #40
  it('#40 identity operations are console-only: never MCP tools; AGENT / MCP / REST API keys refused; console session served', async () => {
    for (const op of Object.values(IDENTITY_MODULE.operations)) {
      expect(op.consoleOnly, op.name).toBe(true);
      expect(op.mcp, op.name).toBe(false);
      expect(op.name).not.toMatch(/^(l5_|preview_|commit_|mint_)/);
    }
    const tools = mcpToolOperations(ROUTE_MODULES).map((o) => o.name);
    for (const n of Object.keys(IDENTITY_MODULE.operations)) expect(tools).not.toContain(n);
    expect((await expectProblem(call(pool, keyCred(S.keys.agent), 'MCP', IO.identity_me, {}))).status).toBe(403);
    const viaKey = await http(base, 'GET', '/v1/identity/me', { bearer: S.keys.integration.token });
    expect(viaKey.status).toBe(403);
    expect(viaKey.body.code).toBe('CONSOLE_ONLY_OPERATION');   // lane P2: the gateway refuses INTEGRATION keys on consoleOnly ops
    const s = await login(svc, owner, S.tenantId, 'SANDBOX');
    const me = await http(base, 'GET', '/v1/identity/me', { cookie: cookie(s.token) });
    expect(me.status).toBe(200);
    expect((me.body.factors as unknown[]).length).toBeGreaterThanOrEqual(1);
  });

  // ------------------------------------------------------------------------------------------------ tenant identity settings
  it('#9 #13 money freeze, lock unlock and MFA rollout grace need an OWNER with a fresh step-up', async () => {
    const bk = await login(svc, approver, S.tenantId, 'SANDBOX', { stepup: true });   // BOOKKEEPER, with a step-up
    const ow = await login(svc, owner, S.tenantId, 'SANDBOX');                         // OWNER, no step-up
    const gi = (await q<{ g: string }>(`SELECT global_identity_id g FROM ledger.users WHERE id = $1`, [S.ownerId]))[0]!.g;
    const until = new Date(Date.now() + 30 * 86_400_000).toISOString();
    const ops: Array<[(typeof IO)[keyof typeof IO], Record<string, unknown>]> = [
      [IO.identity_money_freeze, { hours: 24, reason: 'synthetic refusal check' }],
      [IO.identity_lock_unlock, { global_identity_id: gi, environment: 'SANDBOX', reason: 'synthetic refusal check' }],
      [IO.identity_mfa_rollout_grace, { until }],
    ];
    for (const [op, input] of ops) {
      for (const cred of [bk.cred, ow.cred]) {
        const e = await expectProblem(run(cred, op, input));
        expect(e.status, `${op.name}`).toBe(403);
      }
    }
    const t = await q<{ f: Date | null; g: Date | null }>(`SELECT money_freeze_until f, mfa_rollout_grace_until g FROM ledger.tenants WHERE id = $1`,
      [S.tenantId]);
    expect(t[0]).toEqual({ f: null, g: null });
  });

  // ------------------------------------------------------------------------------------------------ trusted devices
  it('trusted device: skips the second factor with the original verification time (never a fresh WebAuthn); revocation ends it', async () => {
    const s = await login(svc, approver, S.tenantId, 'SANDBOX', { trustDeviceLabel: 'office pc' });
    const b = await svc.loginBegin({ idToken: idToken(approver.sub, approver.email), tenantId: S.tenantId, environment: 'SANDBOX' });
    const t = await svc.loginTrustedDevice({ challenge: b.challenge, deviceToken: s.deviceToken!, ip: LOOPBACK, userAgent: UA });
    expect(t.ok).toBe(true);
    const dev = (await q<{ id: string; created_at: Date }>(`SELECT id, created_at FROM ledger.trusted_devices WHERE user_id = $1 AND revoked_at IS NULL`, [S.approverId]))[0]!;
    expect(new Date(t.mfa_verified_at as string).getTime()).toBe(dev.created_at.getTime());
    const rv = await http(base, 'POST', `/v1/identity/trusted-devices/${dev.id}/revoke`, { cookie: cookie(s.token), body: {} });
    expect(rv.status).toBe(200);
    const b2 = await svc.loginBegin({ idToken: idToken(approver.sub, approver.email), tenantId: S.tenantId, environment: 'SANDBOX' });
    expect(await svc.loginTrustedDevice({ challenge: b2.challenge, deviceToken: s.deviceToken!, ip: LOOPBACK, userAgent: UA }))
      .toMatchObject({ ok: false, reason: 'TRUSTED_DEVICE_INVALID' });
  });
});

void sessionCred;
