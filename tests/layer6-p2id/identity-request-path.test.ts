// Layer 6 phase 2, lane P2 — identity and request-path gaps after phase 1. Synthetic data only, no network.
//   task 1  the 6-argument begin_request is gone; every non-WORKER request_context row carries client_ip (0350)
//   task 2  the console session binding is dual-stack safe (::ffff:a.b.c.d = a.b.c.d) and trusted-proxy aware
//   task 3  an OWNER with iam.manage invites directly (no second approver, owner decision); WebAuthn or TOTP step-up;
//           a USER_INVITED security event (0351)
//   task 6  every consoleOnly operation in ROUTE_MODULES refuses an INTEGRATION key at the gateway (owner decision 3)
//   task 7  pre-auth and session identity HTTP routes (src/layer6/a-identity/http.ts): cookie, rate limit, LOGIN_FAILED
// Tasks 4 (offboarding sets previews REVOKED) and 5 (DUAL -> SOLO_OWNER kill-switch) are proven in tests/layer6-a/identity.test.ts.
import { createHash, randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Credential } from '../../src/layer5/gateway.js';
import { allOperations } from '../../src/layer5/operation-registry.js';
import { OPERATIONS } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createIdentityHttpHandler, IDENTITY_SESSION_COOKIE } from '../../src/layer6/a-identity/http.js';
import type { IdentityService } from '../../src/layer6/a-identity/identity-service.js';
import { IDENTITY_OPERATIONS as IO } from '../../src/layer6/a-identity/routes.js';
import type { LocalStubOobSender } from '../../src/layer6/a-identity/verifiers.js';
import { b64u, fromB64u, timestepOf, totpAt } from '../../src/layer6/a-identity/verifiers.js';
import { createConsoleServer } from '../../apps/console/src/server.js';
import { createConsoleSession } from '../layer5/l5-harness.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, call, consoleCred, consoleSession, createUser, gatewayPool, http, keyCred, type L6Tenant, LOOPBACK, seedL6Tenants, UA,
} from '../layer6/l6-harness.js';
import {
  bindAndEnroll, expectProblem, FakeKey, idToken, ISSUER, login, makeService, type Person, registerIssuers,
} from '../layer6-a/l6a-harness.js';

const DB = 'il_erp_l6p2_identity_test';
let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let svc: IdentityService;
let oob: LocalStubOobSender;
let rest: Server;
let base: string;
let proxied: Server;
let proxiedBase: string;
let owner: Person;
let coOwner: Person;

const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) =>
  admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const listen = async (s: Server) => {
  await new Promise<void>((r) => s.listen(0, LOOPBACK, r));
  return `http://${LOOPBACK}:${(s.address() as AddressInfo).port}`;
};
const cookieOf = (setCookie: string | null) => {
  const m = new RegExp(`${IDENTITY_SESSION_COOKIE}=([^;]+)`).exec(setCookie ?? '');
  return m ? `${IDENTITY_SESSION_COOKIE}=${m[1]}` : '';
};
const loginFailures = async () =>
  Number((await q<{ n: string }>(`SELECT count(*) n FROM ledger.security_events WHERE event_type = 'LOGIN_FAILED'`))[0]!.n);

describe('Layer 6 phase 2 lane P2 — identity and request path', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    await registerIssuers(DB);
    pool = gatewayPool(DB, 4);
    ({ svc, oob } = makeService(pool));
    rest = createRestServer({ pool, securityDrainIntervalMs: 0,
      identity: createIdentityHttpHandler({ service: svc, pool, rateLimit: { max: 1_000 } }) });
    base = await listen(rest);
    proxied = createRestServer({ pool, securityDrainIntervalMs: 0, trustedProxies: [LOOPBACK] });
    proxiedBase = await listen(proxied);
    owner = await bindAndEnroll(DB, svc, S.tenantId, S.ownerId, 'WEBAUTHN_ROAMING_HW');
    const coId = await createUser(DB, S, 'OWNER', 'p2co');
    coOwner = await bindAndEnroll(DB, svc, S.tenantId, coId, 'WEBAUTHN_ROAMING_HW');
  }, 300_000);
  afterAll(async () => {
    for (const s of [rest, proxied]) if (s) await new Promise<void>((r) => s.close(() => r()));
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ task 1
  it('task 1: begin_request has only the 7-argument form; ck_rc_client_ip has no LEGACY_6ARG exemption; every non-WORKER row has client_ip', async () => {
    const fns = await q<{ f: string }>(`SELECT p.oid::regprocedure::text f FROM pg_proc p
       WHERE p.pronamespace = 'ledger'::regnamespace AND p.proname = 'begin_request'`);
    expect(fns).toEqual([{ f: 'ledger.begin_request(text,uuid,uuid,text,text,text,inet)' }]);
    const ck = await q<{ d: string; v: boolean }>(`SELECT pg_get_constraintdef(oid) d, convalidated v FROM pg_constraint
       WHERE conrelid = 'ledger.request_context'::regclass AND conname = 'ck_rc_client_ip'`);
    expect(ck[0]!.v).toBe(true);
    expect(ck[0]!.d).toMatch(/WORKER/);
    expect(ck[0]!.d).toMatch(/client_ip IS NOT NULL/);
    expect(ck[0]!.d).not.toMatch(/LEGACY_6ARG/);
    const dflt = await q<{ d: string }>(`SELECT pg_get_expr(d.adbin, d.adrelid) d FROM pg_attrdef d JOIN pg_attribute a
       ON a.attrelid = d.adrelid AND a.attnum = d.adnum WHERE d.adrelid = 'ledger.request_context'::regclass AND a.attname = 'client_ip_source'`);
    expect(dflt[0]!.d).toMatch(/GATEWAY/);
    // traffic on every channel, then the census
    expect((await http(base, 'GET', '/v1/identity/me', { cookie: (await consoleSession(DB, S, S.ownerId)).cookie })).status).toBe(200);
    expect((await http(base, 'GET', `/v1/previews/${randomUUID()}`, { bearer: S.keys.integration.token })).status).toBe(404);
    await expectProblem(call(pool, keyCred(S.keys.agent), 'MCP', OPERATIONS.preview_get, { preview_id: randomUUID() }));
    const census = await q<{ total: string; no_ip: string; legacy: string }>(`SELECT count(*) total,
         count(*) FILTER (WHERE channel <> 'WORKER' AND client_ip IS NULL) no_ip,
         count(*) FILTER (WHERE client_ip_source = 'LEGACY_6ARG') legacy FROM ledger.request_context`);
    expect(Number(census[0]!.total)).toBeGreaterThanOrEqual(1);   // refused requests roll their row back; the committed one stays
    expect(census[0]).toMatchObject({ no_ip: '0', legacy: '0' });
  });

  // ------------------------------------------------------------------------------------------------ task 2
  it('task 2: a console session opened on IPv4 works from the same address in IPv4-mapped IPv6 form, and back', async () => {
    const s4 = await login(svc, owner, S.tenantId, 'SANDBOX');
    const mapped: Credential = { kind: 'CONSOLE_SESSION', sessionToken: s4.token, ip: `::ffff:${LOOPBACK}`, userAgent: UA };
    expect((await call(pool, mapped, 'CONSOLE', IO.identity_me, {})).status).toBe(200);
    // a login that arrives as ::ffff:203.0.113.5 is bound to 203.0.113.5
    const b = await svc.loginBegin({ idToken: idToken(owner.sub, owner.email), tenantId: S.tenantId, environment: 'SANDBOX' });
    const r = await svc.loginWebAuthn({ challenge: b.challenge, assertion: owner.key.assert(b.challenge), ip: '::ffff:203.0.113.5', userAgent: UA });
    expect(r.ok).toBe(true);
    const plain: Credential = { kind: 'CONSOLE_SESSION', sessionToken: r.sessionToken!, ip: '203.0.113.5', userAgent: UA };
    expect((await call(pool, plain, 'CONSOLE', IO.identity_me, {})).status).toBe(200);
    // another address is still refused
    const other: Credential = { ...plain, ip: '203.0.113.6' };
    expect((await expectProblem(call(pool, other, 'CONSOLE', IO.identity_me, {}))).status).toBe(401);
  });

  it('task 2: behind a trusted proxy the session binds to the X-Forwarded-For client, in either address form', async () => {
    const s = await consoleSession(DB, S, S.ownerId, { ip: '198.51.100.20' });
    const via = (xff: string) => fetch(`${proxiedBase}/v1/identity/me`, {
      headers: { cookie: s.cookie, 'user-agent': UA, 'x-forwarded-for': xff } }).then((x) => x.status);
    expect(await via('198.51.100.20')).toBe(200);
    expect(await via('::ffff:198.51.100.20')).toBe(200);
    expect(await via('198.51.100.21')).toBe(401);
    // the socket peer itself is not the client when it is a trusted proxy
    expect((await http(proxiedBase, 'GET', '/v1/identity/me', { cookie: s.cookie })).status).toBe(401);
  });

  // ------------------------------------------------------------------------------------------------ task 3
  it('task 3: an OWNER with iam.manage invites directly over HTTP: no preview, no token, no other OWNER; USER_INVITED is staged', async () => {
    const os = await login(svc, owner, S.tenantId, 'SANDBOX', { stepup: true });
    const input = { email: 'p2.invitee@synthetic.example', target_role: 'READONLY', target_username: 'p2inv',
      target_full_name: 'Synthetic Invitee' };
    const requestsBefore = await q(`SELECT 1 FROM ledger.iam_change_requests WHERE tenant_id = $1`, [S.tenantId]);
    // the client never sends hashes: the gateway makes the token and the OOB code
    expect((await http(base, 'POST', '/v1/identity/invitations/invite', { cookie: `${IDENTITY_SESSION_COOKIE}=${os.token}`,
      body: { ...input, oidc_issuer: ISSUER, token_hash: b64u(Buffer.alloc(32, 1)) } })).status).toBe(400);
    const c = await http(base, 'POST', '/v1/identity/invitations/invite', { cookie: `${IDENTITY_SESSION_COOKIE}=${os.token}`,
      body: { ...input, oidc_issuer: ISSUER } });
    expect(c.status, JSON.stringify(c.body)).toBe(201);
    expect(JSON.stringify(c.body)).not.toMatch(/token_hash|oob_code/);
    const invId = c.body.invitation_id as string;
    const token = c.body.token as string;
    const code = oob.sent.at(-1)!.code;
    expect(oob.sent.at(-1)!.email).toBe(input.email);
    const inv = await q<{ approval_token_id: string | null; status: string; invited_by: string; target_role: string }>(`SELECT approval_token_id,
       status, invited_by, target_role FROM ledger.user_invitations WHERE id = $1`, [invId]);
    expect(inv[0]).toEqual({ approval_token_id: null, status: 'PENDING', invited_by: S.ownerId, target_role: 'READONLY' });
    // no change request, no approval preview
    expect(await q(`SELECT 1 FROM ledger.iam_change_requests WHERE tenant_id = $1`, [S.tenantId])).toHaveLength(requestsBefore.length);

    // point 3: one USER_INVITED event (WARN = the middle level of the INFO/WARN/HIGH/CRITICAL scale), actor = the inviter,
    // details = invitation id + target role only: no token, no OOB code, no hash, no e-mail, nothing dropped by the cleaner.
    // The outbox row is the staged event (the drain chains it into security_events and keeps the outbox row).
    const ev = await q<{ severity: string; actor_user_id: string; d: Record<string, unknown> }>(`SELECT severity, actor_user_id::text,
         details_clean d FROM ledger.security_event_outbox WHERE tenant_id = $1 AND event_type = 'USER_INVITED'`, [S.tenantId]);
    const mine = ev.filter((e) => e.d.invitation_id === invId);
    expect(mine).toHaveLength(1);
    expect(mine[0]).toEqual({ severity: 'WARN', actor_user_id: S.ownerId, d: { invitation_id: invId, target_role: 'READONLY' } });
    const text = JSON.stringify(mine[0]);
    for (const bad of [token, code, input.email, 'synthetic.example', b64u(createHash('sha256').update(fromB64u(token)).digest())])
      expect(text).not.toContain(bad);
    // a refused invitation (username taken) stages no event: the event rolls back with the invitation
    const ownerName = (await q<{ u: string }>(`SELECT username u FROM ledger.users WHERE id = $1`, [S.ownerId]))[0]!.u;
    const taken = await http(base, 'POST', '/v1/identity/invitations/invite', { cookie: `${IDENTITY_SESSION_COOKIE}=${os.token}`,
      body: { ...input, email: 'other@synthetic.example', target_username: ownerName, oidc_issuer: ISSUER } });
    expect(taken).toMatchObject({ status: 409, body: { code: 'L6A_USERNAME_TAKEN' } });
    expect((await q(`SELECT 1 FROM ledger.security_event_outbox WHERE tenant_id = $1 AND event_type = 'USER_INVITED'`, [S.tenantId])).length)
      .toBe(ev.length);

    // the MANAGE_IAM invite path is gone
    expect((await http(base, 'POST', '/v1/previews/invite-user', { cookie: `${IDENTITY_SESSION_COOKIE}=${os.token}`,
      body: { ...input, oidc_issuer: ISSUER } })).status).toBe(404);
    expect((await http(base, 'POST', '/v1/identity/invitations/commit', { cookie: `${IDENTITY_SESSION_COOKIE}=${os.token}`,
      body: { change_request_id: randomUUID(), approval_token_id: randomUUID() } })).status).toBe(404);
    expect(await q(`SELECT 1 FROM pg_proc WHERE pronamespace = 'ledger'::regnamespace
       AND proname IN ('l6a_invite_preview', 'l6a_invite_commit', 'l6a_invite_payload')`)).toHaveLength(0);
    expect(await q(`SELECT 1 FROM pg_constraint WHERE conrelid = 'ledger.user_invitations'::regclass
       AND conname = 'ck_ui_approval_token_required'`)).toHaveLength(0);
    const kinds = await q<{ d: string }>(`SELECT pg_get_constraintdef(oid) d FROM pg_constraint
       WHERE conrelid = 'ledger.iam_change_requests'::regclass AND conname = 'iam_change_requests_request_kind_check'`);
    expect(kinds[0]!.d).not.toMatch(/USER_INVITE/);
    // the manifest GET /v1/identity/invitations still answers (the session route does not shadow it)
    expect((await http(base, 'GET', '/v1/identity/invitations', { cookie: `${IDENTITY_SESSION_COOKIE}=${os.token}` })).status).toBe(200);

    // the invitee accepts through the pre-auth HTTP routes and enrols a passkey
    const peek = await http(base, 'POST', '/v1/auth/invitations/peek', { body: { token } });
    expect(peek.body.status).toBe('PENDING');
    const acc = await http(base, 'POST', '/v1/auth/invitations/accept', { body: { token, id_token: idToken('sub-p2inv', input.email),
      oob_code: code, factor_kind: 'WEBAUTHN_PLATFORM' } });
    expect(acc.status, JSON.stringify(acc.body)).toBe(200);
    const key = new FakeKey('WEBAUTHN_PLATFORM');
    const ch = acc.body.challenge as string;
    const en = await http(base, 'POST', '/v1/auth/enroll/complete', { body: { challenge: ch, registration: key.register(ch), friendly_name: 'phone' } });
    expect(en.body).toMatchObject({ ok: true, enrolled_via: 'INVITATION' });
  });

  it('task 3: a DUAL tenant with exactly one OWNER invites (the former MANAGE_IAM deadlock)', async () => {
    // L is DUAL with one active OWNER (+ a BOOKKEEPER approver): under the MANAGE_IAM rule nobody could approve an invitation
    const mode = await q<{ solo: boolean; owners: string }>(`SELECT t.solo_owner_mode solo, (SELECT count(*) FROM ledger.users u
       WHERE u.tenant_id = t.id AND u.role = 'OWNER' AND u.is_active AND u.offboarded_at IS NULL AND NOT u.is_system) owners
       FROM ledger.tenants t WHERE t.id = $1`, [L.tenantId]);
    expect(mode[0]).toEqual({ solo: false, owners: '1' });
    const lOwner = await bindAndEnroll(DB, svc, L.tenantId, L.ownerId, 'WEBAUTHN_ROAMING_HW');
    const ls = await login(svc, lOwner, L.tenantId, 'LIVE', { stepup: true });
    const inv = await svc.invite(ls.cred, { email: 'dual.invitee@synthetic.example', oidcIssuer: ISSUER, targetRole: 'BOOKKEEPER',
      targetUsername: 'dualnew', targetFullName: 'Synthetic Dual Invitee' });
    expect(inv.invitation_id).toBeTruthy();
    expect(inv.token).toBeTruthy();
    expect((await q(`SELECT approval_token_id, status FROM ledger.user_invitations WHERE id = $1`, [inv.invitation_id]))[0])
      .toEqual({ approval_token_id: null, status: 'PENDING' });
    expect(await q(`SELECT 1 FROM ledger.iam_change_requests WHERE tenant_id = $1`, [L.tenantId])).toHaveLength(0);
    expect(await q(`SELECT 1 FROM ledger.approval_previews WHERE tenant_id = $1 AND action_type = 'MANAGE_IAM'`, [L.tenantId]))
      .toHaveLength(0);
    // the tenant is still DUAL: inviting changed no mode
    expect((await q<{ solo: boolean }>(`SELECT solo_owner_mode solo FROM ledger.tenants WHERE id = $1`, [L.tenantId]))[0]!.solo).toBe(false);
  });

  it('task 3: the invite step-up is the normal login factor (WebAuthn or TOTP, 15 min, same session); other IAM operations keep WebAuthn', async () => {
    const inviteAs = (cred: Credential, u: string) => svc.invite(cred, { email: `${u}@synthetic.example`, oidcIssuer: ISSUER,
      targetRole: 'READONLY', targetUsername: u, targetFullName: 'Synthetic Step-up' });
    // no step-up
    expect((await expectProblem(inviteAs(consoleCred(await consoleSession(DB, L, L.ownerId)), 'su1'))).code).toBe('IAM_FORBIDDEN');
    // a stale step-up (16 minutes)
    const stale = await consoleSession(DB, L, L.ownerId, { stepup: true });
    await q(`UPDATE ledger.console_sessions SET mfa_verified_at = now() - interval '20 minutes',
       stepup_verified_at = now() - interval '16 minutes' WHERE id = $1`, [stale.id]);
    expect((await expectProblem(inviteAs(consoleCred(stale), 'su2'))).code).toBe('IAM_FORBIDDEN');
    // a step-up on another session of the same user does not count
    await consoleSession(DB, L, L.ownerId, { stepup: true });
    expect((await expectProblem(inviteAs(consoleCred(await consoleSession(DB, L, L.ownerId)), 'su3'))).code).toBe('IAM_FORBIDDEN');
    // a BOOKKEEPER with a fresh step-up is not OWNER-class
    expect((await expectProblem(inviteAs(consoleCred(await consoleSession(DB, L, L.approverId, { stepup: true })), 'su4'))).code)
      .toBe('IAM_FORBIDDEN');
    // a fresh WebAuthn step-up invites
    expect((await inviteAs(consoleCred(await consoleSession(DB, L, L.ownerId, { stepup: true })), 'su5')).invitation_id).toBeTruthy();
    // a fresh TOTP step-up (TOTP login) invites too
    const totp = await createConsoleSession(DB, L, L.ownerId, { mfa: 'TOTP', stepup: 'TOTP' });
    const viaTotp = await inviteAs(consoleCred(totp), 'su6');
    expect(viaTotp.invitation_id).toBeTruthy();
    // ...but the same TOTP session cannot run another identity operation: l6a_assert_can_manage_iam keeps WebAuthn
    const revoke = await expectProblem(call(pool, consoleCred(totp), 'CONSOLE', IO.identity_invitation_revoke,
      { invitation_id: viaTotp.invitation_id }));
    expect(revoke.code).toBe('IAM_FORBIDDEN');
    expect(revoke.message).toMatch(/WebAuthn step-up/);
    const def = (await q<{ d: string }>(`SELECT pg_get_functiondef('ledger.l6a_assert_can_manage_iam(uuid,uuid,uuid)'::regprocedure) d`))[0]!.d;
    expect(def).toMatch(/s\.stepup_method = 'WEBAUTHN'/);
    expect(def).not.toMatch(/TOTP/);
  });

  it('task 2: the console server on a dual-stack socket (::ffff:127.0.0.1) serves a 127.0.0.1 session on the approval review page', async () => {
    const os = await login(svc, owner, S.tenantId, 'SANDBOX', { stepup: true });
    const pv = await call(pool, os.cred, 'CONSOLE', IO.identity_offboard_preview,
      { target_user_id: S.operatorId, reason: 'synthetic dual-stack review' });
    const previewId = (pv.body as { preview_id: string }).preview_id;
    const console = createConsoleServer({ pool, devLogin: false, trustedProxies: [] });
    try {
      await new Promise<void>((r, j) => { console.once('error', j); console.listen(0, '::', () => r()); });
      const port = (console.address() as AddressInfo).port;
      const co = await consoleSession(DB, S, coOwner.userId);        // bound to 127.0.0.1; the socket reports ::ffff:127.0.0.1
      const page = await fetch(`http://${LOOPBACK}:${port}/approvals/review/${previewId}`, {
        headers: { cookie: co.cookie, 'user-agent': UA }, redirect: 'manual' });
      expect(page.status).toBe(200);
      const html = await page.text();
      expect(html).toContain('OFFBOARD_USER');
      expect(html).toContain('synthetic dual-stack review');
    } finally {
      await new Promise<void>((r) => console.close(() => r()));
    }
  });

  // ------------------------------------------------------------------------------------------------ task 6
  it('task 6: every consoleOnly operation in ROUTE_MODULES refuses an INTEGRATION key on REST and MCP (403 CONSOLE_ONLY_OPERATION)', async () => {
    const ops = allOperations(ROUTE_MODULES).filter((o) => o.consoleOnly);
    expect(ops.length).toBeGreaterThan(20);
    const seen: string[] = [];
    for (const op of ops) {
      for (const channel of ['REST', 'MCP'] as const) {
        const e = await expectProblem(call(pool, keyCred(S.keys.integration), channel, op, {}));
        expect({ op: op.name, channel, status: e.status, code: e.code })
          .toEqual({ op: op.name, channel, status: 403, code: 'CONSOLE_ONLY_OPERATION' });
      }
      seen.push(op.name);
    }
    for (const n of ['identity_invite', 'identity_offboard_commit', 'iam_change_set_commit'])
      expect(seen, n).toContain(n);
    // the same operations still serve a console session (the rule is about the credential, not the operation)
    const s = await consoleSession(DB, S, S.ownerId);
    expect((await call(pool, consoleCred(s), 'CONSOLE', IO.identity_me, {})).status).toBe(200);
    // and an INTEGRATION key keeps working on operations that are not consoleOnly
    expect((await expectProblem(call(pool, keyCred(L.keys.integration), 'REST', OPERATIONS.preview_get, { preview_id: randomUUID() }))).status)
      .toBe(404);
  });

  // ------------------------------------------------------------------------------------------------ task 7
  it('task 7: login over HTTP sets the __Host- session cookie; TOTP ciphertexts never reach the client; a failure records LOGIN_FAILED', async () => {
    const begin = await http(base, 'POST', '/v1/auth/login/begin', {
      body: { id_token: idToken(owner.sub, owner.email), tenant_id: S.tenantId, environment: 'SANDBOX' } });
    expect(begin.status, JSON.stringify(begin.body)).toBe(200);
    expect(JSON.stringify(begin.body)).not.toMatch(/totp_secret_enc|totp_key_version|recovery_hmac_key_version/);
    expect((begin.body.factors as unknown[]).length).toBeGreaterThanOrEqual(1);
    const ch = begin.body.challenge as string;
    const ok = await http(base, 'POST', '/v1/auth/login/webauthn', { body: { challenge: ch, assertion: owner.key.assert(ch) } });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    expect(JSON.stringify(ok.body)).not.toMatch(/sessionToken/);
    const set = ok.headers.get('set-cookie');
    expect(set).toMatch(new RegExp(`^${IDENTITY_SESSION_COOKIE}=[A-Za-z0-9_-]+; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=28800$`));
    const cookie = cookieOf(set);
    expect((await http(base, 'GET', '/v1/identity/me', { cookie })).status).toBe(200);

    // failures: a wrong authenticator, an unknown identity, a replayed challenge -> 401 LOGIN_FAILED, one PLATFORM event each
    const before = await loginFailures();
    const b2 = await http(base, 'POST', '/v1/auth/login/begin', {
      body: { id_token: idToken(owner.sub, owner.email), tenant_id: S.tenantId, environment: 'SANDBOX' } });
    const wrong = await http(base, 'POST', '/v1/auth/login/webauthn', {
      body: { challenge: b2.body.challenge, assertion: new FakeKey('WEBAUTHN_ROAMING_HW').assert(b2.body.challenge as string) } });
    expect(wrong).toMatchObject({ status: 401, body: { code: 'LOGIN_FAILED' } });
    const unknown = await http(base, 'POST', '/v1/auth/login/begin', {
      body: { id_token: idToken('sub-nobody', 'nobody@synthetic.example'), tenant_id: S.tenantId, environment: 'SANDBOX' } });
    expect(unknown).toMatchObject({ status: 401, body: { code: 'LOGIN_FAILED' } });
    const replay = await http(base, 'POST', '/v1/auth/login/webauthn', { body: { challenge: ch, assertion: owner.key.assert(ch) } });
    expect(replay.status).toBe(401);
    expect(await loginFailures()).toBeGreaterThanOrEqual(before + 3);
    const ev = await q<{ scope: string; tenant_id: string | null; d: string }>(`SELECT scope, tenant_id, details_jsonb::text d
       FROM ledger.security_events WHERE event_type = 'LOGIN_FAILED' ORDER BY event_seq DESC LIMIT 1`);
    expect(ev[0]).toMatchObject({ scope: 'PLATFORM', tenant_id: null });
    expect(ev[0]!.d).not.toMatch(/synthetic\.example|127\.0\.0\.1/);              // no e-mail, no raw address
    // the recovery start route is pre-auth too: an unknown identity is a LOGIN_FAILED
    const rs = await http(base, 'POST', '/v1/auth/recovery/start', { body: { id_token: idToken('sub-nobody', 'nobody@synthetic.example'),
      tenant_id: S.tenantId, environment: 'SANDBOX', factor_kind: 'WEBAUTHN_ROAMING_HW' } });
    expect(rs).toMatchObject({ status: 401, body: { code: 'LOGIN_FAILED' } });
    // schema: unknown fields are refused
    expect((await http(base, 'POST', '/v1/auth/login/begin', { body: { id_token: 'x', tenant_id: S.tenantId, environment: 'SANDBOX', extra: 1 } })).status)
      .toBe(400);
  });

  it('task 7: the pre-auth routes are rate-limited per client address (429 RATE_LIMITED, one RATE_LIMIT_HIT event per window)', async () => {
    const limited = createRestServer({ pool, securityDrainIntervalMs: 0,
      identity: createIdentityHttpHandler({ service: svc, pool, rateLimit: { max: 3, windowMs: 60_000 } }) });
    const lb = await listen(limited);
    try {
      const peek = () => http(lb, 'POST', '/v1/auth/invitations/peek', { body: { token: b64u(Buffer.alloc(32, 7)) } });
      for (let i = 0; i < 3; i++) expect((await peek()).status).not.toBe(429);
      const r = await peek();
      expect(r).toMatchObject({ status: 429, body: { code: 'RATE_LIMITED' } });
      expect((await peek()).status).toBe(429);
      const hits = await q(`SELECT 1 FROM ledger.security_events WHERE event_type = 'RATE_LIMIT_HIT' AND scope = 'PLATFORM'
         AND details_jsonb ->> 'route' = 'identity_pre_auth'`);
      expect(hits).toHaveLength(1);
      // session routes are not counted against the pre-auth budget
      expect((await http(lb, 'POST', '/v1/identity/stepup/begin', { cookie: (await consoleSession(DB, S, S.ownerId)).cookie })).status).toBe(200);
    } finally {
      await new Promise<void>((r) => limited.close(() => r()));
    }
  });

  it('task 7: session routes — WebAuthn step-up, TOTP enrolment, recovery codes; an Authorization header is refused', async () => {
    const s = await login(svc, owner, S.tenantId, 'SANDBOX');
    const cookie = `${IDENTITY_SESSION_COOKIE}=${s.token}`;
    const sb = await http(base, 'POST', '/v1/identity/stepup/begin', { cookie });
    expect(sb.status, JSON.stringify(sb.body)).toBe(200);
    const sc = await http(base, 'POST', '/v1/identity/stepup/complete', { cookie,
      body: { challenge: sb.body.challenge, assertion: owner.key.assert(sb.body.challenge as string) } });
    expect(sc.status, JSON.stringify(sc.body)).toBe(200);
    expect((await q<{ m: string | null }>(`SELECT stepup_method m FROM ledger.console_sessions WHERE id = $1`, [s.sessionId]))[0])
      .toEqual({ m: 'WEBAUTHN' });
    // TOTP: the secret is shown once, nothing is stored before the first code matches
    const tb = await http(base, 'POST', '/v1/identity/factors/totp/begin', { cookie });
    const secret = tb.body.otpauth_secret as string;
    const badTotp = await http(base, 'POST', '/v1/identity/factors/totp/confirm', { cookie,
      body: { secret, code: totpAt(fromB64u(secret), timestepOf(Date.now()) - 50), friendly_name: 'authenticator' } });
    expect(badTotp.status).toBeGreaterThanOrEqual(400);
    const tc = await http(base, 'POST', '/v1/identity/factors/totp/confirm', { cookie,
      body: { secret, code: totpAt(fromB64u(secret), timestepOf(Date.now())), friendly_name: 'authenticator' } });
    expect(tc.status, JSON.stringify(tc.body)).toBe(200);
    expect(await q(`SELECT 1 FROM ledger.user_mfa_factors WHERE user_id = $1 AND factor_kind = 'TOTP' AND revoked_at IS NULL`, [S.ownerId]))
      .toHaveLength(1);
    // WebAuthn enrolment of a second key
    const wb = await http(base, 'POST', '/v1/identity/factors/webauthn/begin', { cookie, body: { factor_kind: 'WEBAUTHN_ROAMING_HW' } });
    expect(wb.status, JSON.stringify(wb.body)).toBe(200);
    const k2 = new FakeKey('WEBAUTHN_ROAMING_HW');
    const wc = await http(base, 'POST', '/v1/identity/factors/webauthn/complete', { cookie,
      body: { challenge: wb.body.challenge, registration: k2.register(wb.body.challenge as string), friendly_name: 'spare key' } });
    expect(wc.body).toMatchObject({ ok: true });
    // recovery codes: 8, once
    const rc = await http(base, 'POST', '/v1/identity/recovery-codes', { cookie });
    expect(rc.status, JSON.stringify(rc.body)).toBe(201);
    expect(rc.body.codes as string[]).toHaveLength(8);
    // an API key never reaches a session route; no cookie -> 401
    expect((await http(base, 'POST', '/v1/identity/recovery-codes', { cookie, bearer: S.keys.integration.token })).body.code)
      .toBe('CONSOLE_ONLY_OPERATION');
    expect((await http(base, 'POST', '/v1/identity/recovery-codes', {})).status).toBe(401);
    expect((await http(base, 'GET', '/v1/identity/recovery-codes', { cookie })).status).toBe(405);
  });

  it('structure: P2 functions are guard-owned definers with a pinned search_path and no PUBLIC execute; no l5_/preview_/commit_/mint_ names', async () => {
    const rows = await q<{ f: string; owner: string; definer: boolean; cfg: string[] | null; pub: boolean }>(
      `SELECT p.oid::regprocedure::text f, pg_get_userbyid(p.proowner) owner, p.prosecdef definer, p.proconfig cfg,
              has_function_privilege('public', p.oid, 'EXECUTE') pub
         FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace AND p.proname IN
           ('l6a_assert_can_invite', 'l6a_invite_user', 'l6a_assert_hardware_stepup',
            'l6a_dual_to_solo_transition_seam', '_iam_record_mode_transition', 'l6a_offboard_user', 'l6a_revoke_previews_and_tokens_seam')`);
    expect(rows).toHaveLength(7);
    for (const r of rows) {
      expect(r.owner, r.f).toBe('il_erp_guard');
      expect(r.definer, r.f).toBe(true);
      expect((r.cfg ?? []).join(), r.f).toMatch(/search_path=/);
      expect(r.pub, r.f).toBe(false);
      expect(r.f).not.toMatch(/^ledger\.(l5_|preview_|commit_|mint_)/);
    }
  });
});
