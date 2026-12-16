// Real console login end to end (docs/console-login.md): OIDC Authorization Code + PKCE against a local fake issuer,
// WebAuthn with a software authenticator, TOTP, step-up before an approval mint, logout, and the one-time owner binding.
// One LIVE tenant (the DB allows one). Synthetic data only; the only network peer is the fake issuer on 127.0.0.1.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { realLoginFromEnv } from '../../apps/console/src/config.js';
import { WEBAUTHN_SCRIPT, WEBAUTHN_SCRIPT_HASH } from '../../apps/console/src/login.js';
import { createConsoleServer } from '../../apps/console/src/server.js';
import { prepareOwnerBind } from '../../scripts/console-owner-bind.js';
import { OidcRelyingParty, pinnedHttpsTransport } from '../../src/layer6/a-identity/oidc-rp.js';
import { LocalStubKeyring, timestepOf, totpAt } from '../../src/layer6/a-identity/verifiers.js';
import { csrfOf, get, post, readyPreview, type Resp } from '../layer5-console/console-harness.js';
import { admin, createUser, gatewayPool, type L5Fixture, seedL5Tenant } from '../layer5/l5-harness.js';
import { asRole, makeService, sessionCred } from '../layer6-a/l6a-harness.js';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { CLIENT_ID, CLIENT_SECRET, FakeIdp, type IdpUser, ISSUER, ORIGIN, OTHER_ISSUER, REDIRECT_URI, RP_ID, SoftKey, type TokenMutation } from './fakes.js';

const DB = 'il_erp_l6_console_login_test';
const sha = (b: Buffer | string) => createHash('sha256').update(b).digest();

let L: L5Fixture;
let pool: Pool;
let idp: FakeIdp;
const keyring = new LocalStubKeyring('synthetic-test-seed');
let clockOffset = 0;
const clock = () => Date.now() + clockOffset;

interface Web { base: string; close: () => Promise<void> }
const servers: Web[] = [];

async function start(o: { dev?: boolean; bind?: { userId: string; code: string } | null } = {}): Promise<Web> {
  const server: Server = createConsoleServer({
    pool, adminUrl: adminDbUrl(DB), devLogin: o.dev ?? false, devLoginTenant: null,
    realLogin: {
      oidc: new OidcRelyingParty({ issuer: ISSUER, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: REDIRECT_URI, transport: idp.transport }),
      tenantId: L.tenantId, environment: 'LIVE', rpId: RP_ID, origin: ORIGIN, keyring, now: clock,
      ownerBind: o.bind ? { ...o.bind, adminUrl: adminDbUrl(DB) } : null,
      rateLimit: { max: 10_000, windowMs: 60_000 },
    },
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const w = { base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close: () => new Promise<void>((r) => server.close(() => r())) };
  servers.push(w);
  return w;
}

const cookieOf = (r: Resp, name: string) => r.headers.getSetCookie().find((c) => c.startsWith(`${name}=`));
const pair = (setCookie: string | undefined) => setCookie?.split(';')[0] ?? '';
const LOGIN = '__Host-il_erp_login';
const SESSION = '__Host-il_erp_session';
const attr = (html: string, name: string) => new RegExp(`${name}="([^"]*)"`).exec(html)?.[1] ?? '';
const refusal = (r: Resp) => attr(r.text, 'data-login-refusal');

const liveSessions = () => admin(DB, async (c) =>
  (await c.query<{ n: number }>(`SELECT count(*)::int n FROM ledger.console_sessions WHERE tenant_id = $1 AND revoked_at IS NULL`, [L.tenantId])).rows[0]!.n);

/** /login/oidc/start -> the fake IdP -> /login/oidc/callback. Returns the callback answer and its login cookie. */
async function oidc(web: Web, user: IdpUser, mut: TokenMutation = {}, startCookie?: string) {
  const s = await get(web.base, '/login/oidc/start', startCookie ? { cookie: startCookie } : {});
  expect(s.status).toBe(303);
  const txCookie = pair(cookieOf(s, LOGIN));
  const a = idp.authorize(s.headers.get('location')!, user, mut);
  const cb = await get(web.base, a.path, { cookie: txCookie });
  return { cb, path: a.path, txCookie, loginCookie: pair(cookieOf(cb, LOGIN)), challenge: attr(cb.text, 'data-challenge') };
}

async function loginWebAuthn(web: Web, user: IdpUser, key: SoftKey) {
  const o = await oidc(web, user);
  expect(o.cb.status, o.cb.text.slice(0, 400)).toBe(200);
  const r = await post(web.base, '/login/webauthn', key.assert(o.challenge), { cookie: o.loginCookie });
  expect(r.status, r.text.slice(0, 400)).toBe(303);
  return { cookie: pair(cookieOf(r, SESSION)), resp: r };
}

/** a LIVE-tenant user bound by the vendor to an OIDC identity, with one WebAuthn key */
async function boundUser(role: string, key: SoftKey) {
  const userId = await createUser(DB, L, role, 'oidc');
  const user: IdpUser = { sub: `sub-${randomUUID()}`, email: `${userId.slice(0, 8)}@synthetic.example` };
  const ch = randomBytes(32);
  await asRole(DB, 'il_erp_vendor_admin', 'ledger.l6a_migrate_legacy_user_to_oidc($1, $2, $3, $4, $5, true, $6, $7, $8, $9)',
    [L.tenantId, userId, ISSUER, user.sub, user.email, 'WEBAUTHN_PLATFORM', sha(ch), RP_ID, ORIGIN]);
  await asRole(DB, 'il_erp_gateway', 'ledger.l6a_enroll_complete($1, $2, $3, NULL, $4, false, NULL, $5, $6, $7, $8)',
    [sha(ch), key.credentialId, key.coseKey(), 'none', key.counter === null, key.counter === null, key.counter ?? 0, 'synthetic key']);
  return { userId, user, key };
}

const owner: IdpUser = { sub: `owner-${randomUUID()}`, email: 'owner@synthetic.example' };
const ownerKey = new SoftKey('ES256');
let web: Web;

describe('console real login — OIDC + WebAuthn / TOTP, step-up, owner binding', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    L = await seedL5Tenant(DB, { env: 'LIVE', vatId: '510000045', deductionsFileNo: '910000041', legalName: 'חברת כניסה סינתטית בע"מ' });
    pool = gatewayPool(DB);
    idp = new FakeIdp();
    await idp.start();
  }, 240_000);
  afterAll(async () => {
    for (const s of servers) await s.close();
    await idp?.stop();
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('owner binding: CLI step registers the issuer and prints a code; /bind binds OIDC + a WebAuthn key once', async () => {
    const prep = await prepareOwnerBind(adminDbUrl(DB), { tenantId: L.tenantId, issuer: ISSUER, jwksUri: `${ISSUER}/jwks` });
    expect(prep.userId).toBe(L.ownerId);
    expect(prep.issuerRegistered).toBe(true);
    const bindWeb = await start({ bind: { userId: prep.userId, code: prep.code } });

    const page = await get(bindWeb.base, '/login');
    expect(page.text).toMatch(/href="\/bind"/);
    const wrong = await post(bindWeb.base, '/bind/code', { code: 'not-the-code-not-the-code' });
    expect(wrong.status).toBe(403);
    expect(refusal(wrong)).toBe('BIND_CODE_WRONG');
    // the owner cannot log in before the binding
    const before = await oidc(bindWeb, owner);
    expect(before.cb.status).toBe(401);
    expect(refusal(before.cb)).toBe('AUTH_INVALID');

    const ok = await post(bindWeb.base, '/bind/code', { code: prep.code });
    expect(ok.status).toBe(200);
    const o = await oidc(bindWeb, owner, {}, pair(cookieOf(ok, LOGIN)));
    expect(o.cb.status, o.cb.text.slice(0, 400)).toBe(200);
    expect(o.cb.text).toMatch(/data-webauthn="create"/);
    expect(attr(o.cb.text, 'data-user-id')).toBe(Buffer.from(L.ownerId.replace(/-/g, ''), 'hex').toString('base64url'));
    const reg = await post(bindWeb.base, '/bind/register', ownerKey.register(o.challenge), { cookie: o.loginCookie });
    expect(reg.status, reg.text.slice(0, 400)).toBe(200);
    expect(reg.text).toMatch(/data-bind-done/);
    const f = await admin(DB, async (c) => (await c.query<{ kind: string; att: boolean; gi: string | null }>(
      `SELECT f.factor_kind AS kind, f.attestation_verified AS att, u.global_identity_id::text AS gi
         FROM ledger.user_mfa_factors f JOIN ledger.users u ON u.id = f.user_id WHERE f.user_id = $1 AND f.revoked_at IS NULL`, [L.ownerId])).rows);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ kind: 'WEBAUTHN_PLATFORM', att: false });
    expect(f[0]!.gi).not.toBeNull();
    // one time only: the route closes, and the database refuses a second binding
    expect((await get(bindWeb.base, '/bind')).status).toBe(404);
    await expect(prepareOwnerBind(adminDbUrl(DB), { tenantId: L.tenantId, issuer: ISSUER, jwksUri: `${ISSUER}/jwks` }))
      .rejects.toThrow(/L6A_ALREADY_BOUND/);
  });

  it('happy path: OIDC (RS256) + WebAuthn opens a LIVE session; cookie flags; CSP allows only the one hashed script', async () => {
    web = await start();
    const page = await get(web.base, '/login');
    expect(page.text).toMatch(/href="\/login\/oidc\/start"/);
    expect(page.text).not.toMatch(/href="\/bind"/);
    expect(page.headers.get('content-security-policy')).not.toMatch(/script-src/);

    const s = await get(web.base, '/login/oidc/start');
    expect(cookieOf(s, LOGIN)).toMatch(/^__Host-il_erp_login=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; Secure; SameSite=Lax; Max-Age=600$/);
    const a = idp.authorize(s.headers.get('location')!, owner);
    const cb = await get(web.base, a.path, { cookie: pair(cookieOf(s, LOGIN)) });
    expect(cb.status).toBe(200);
    expect(cb.headers.get('content-security-policy')).toContain(`script-src 'sha256-${WEBAUTHN_SCRIPT_HASH}'`);
    expect(cb.text).toContain(`<script>${WEBAUTHN_SCRIPT}</script>`);
    expect(attr(cb.text, 'data-rp-id')).toBe(RP_ID);
    expect(attr(cb.text, 'data-allow')).toBe(ownerKey.credentialIdB64u);

    const before = await liveSessions();
    const r = await post(web.base, '/login/webauthn', ownerKey.assert(attr(cb.text, 'data-challenge')), { cookie: pair(cookieOf(cb, LOGIN)) });
    expect(r.status).toBe(303);
    expect(r.headers.get('location')).toBe('/');
    expect(cookieOf(r, SESSION)).toMatch(/^__Host-il_erp_session=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; Secure; SameSite=Strict; Max-Age=28800$/);
    expect(cookieOf(r, LOGIN)).toMatch(/Max-Age=0$/);
    expect(await liveSessions()).toBe(before + 1);
    const home = await get(web.base, '/', { cookie: pair(cookieOf(r, SESSION)) });
    expect(home.status).toBe(200);
    expect(home.text).not.toMatch(/data-banner="dev"/);
    const row = await admin(DB, async (c) => (await c.query<{ mfa: string; scope: string }>(
      `SELECT mfa_method AS mfa, session_scope AS scope FROM ledger.console_sessions WHERE session_token_hash = $1`,
      [sha(pair(cookieOf(r, SESSION)).split('=')[1]!)])).rows[0]);
    expect(row).toEqual({ mfa: 'WEBAUTHN', scope: 'FULL' });
  });

  it('ES256 id_tokens and an RS256 WebAuthn key also work', async () => {
    const u = await boundUser('BOOKKEEPER', new SoftKey('RS256'));
    const o = await oidc(web, u.user, { alg: 'ES256' });
    expect(o.cb.status, o.cb.text.slice(0, 300)).toBe(200);
    const r = await post(web.base, '/login/webauthn', u.key.assert(o.challenge), { cookie: o.loginCookie });
    expect(r.status).toBe(303);
  });

  it('OIDC refusals: bad state, no transaction, replayed callback, replayed nonce, wrong issuer / audience, expired, bad signature, alg none, unknown subject', async () => {
    const before = await liveSessions();
    // bad state: no code exchange happens
    const s = await get(web.base, '/login/oidc/start');
    const a = idp.authorize(s.headers.get('location')!, owner);
    const n0 = idp.tokenRequests;
    const bad = await get(web.base, a.path.replace(/state=[^&]+/, 'state=forged-state-value'), { cookie: pair(cookieOf(s, LOGIN)) });
    expect(bad.status).toBe(400);
    expect(refusal(bad)).toBe('OIDC_STATE');
    expect(idp.tokenRequests).toBe(n0);
    // the transaction is single use: the genuine callback after the forged one is refused too
    expect(refusal(await get(web.base, a.path, { cookie: pair(cookieOf(s, LOGIN)) }))).toBe('OIDC_STATE');
    // no login cookie at all
    expect(refusal(await get(web.base, a.path))).toBe('OIDC_STATE');

    // replayed callback: the same code + state + cookie a second time
    const ok = await oidc(web, owner);
    expect(ok.cb.status).toBe(200);
    expect(refusal(await get(web.base, ok.path, { cookie: ok.txCookie }))).toBe('OIDC_STATE');
    // replayed id_token: a fresh transaction, but the IdP hands back a token minted for an earlier nonce
    const replay = await oidc(web, owner, { idToken: idp.issued[0]! });
    expect(replay.cb.status).toBe(401);
    expect(refusal(replay.cb)).toBe('OIDC_NONCE');

    const cases: Array<[TokenMutation, string]> = [
      [{ iss: OTHER_ISSUER }, 'OIDC_ISSUER'],
      [{ aud: 'another-client' }, 'OIDC_AUDIENCE'],
      [{ expIn: -600 }, 'OIDC_EXPIRED'],
      [{ badSignature: true }, 'OIDC_SIGNATURE'],
      [{ alg: 'ES256', badSignature: true }, 'OIDC_SIGNATURE'],
      [{ alg: 'none' }, 'OIDC_ALG'],
    ];
    for (const [mut, code] of cases) {
      const r = await oidc(web, owner, mut);
      expect(r.cb.status, `${code}: ${r.cb.text.slice(0, 300)}`).toBe(401);
      expect(refusal(r.cb)).toBe(code);
      expect(cookieOf(r.cb, LOGIN)).toMatch(/Max-Age=0$/);
    }
    const unknown = await oidc(web, { sub: `nobody-${randomUUID()}`, email: 'nobody@synthetic.example' });
    expect(unknown.cb.status).toBe(401);
    expect(refusal(unknown.cb)).toBe('AUTH_INVALID');
    expect(await liveSessions()).toBe(before);
    const failures = await admin(DB, async (c) => (await c.query<{ n: number }>(
      `SELECT count(*)::int n FROM ledger.security_events WHERE event_type = 'LOGIN_FAILED'`)).rows[0]!.n);
    expect(failures).toBeGreaterThan(0);
  });

  it('WebAuthn refusals: wrong origin, wrong rpId, no UV, tampered data, unknown key, replayed challenge — no session opens', async () => {
    const u = await boundUser('BOOKKEEPER', new SoftKey('ES256'));
    const before = await liveSessions();
    const stranger = new SoftKey('ES256');
    const cases: Array<[(ch: string) => Record<string, string>, string]> = [
      [(ch) => u.key.assert(ch, { origin: 'https://evil.synthetic.example' }), 'WEBAUTHN_ORIGIN'],
      [(ch) => u.key.assert(ch, { rpId: 'evil.synthetic.example' }), 'WEBAUTHN_RPID'],
      [(ch) => u.key.assert(ch, { uv: false }), 'WEBAUTHN_FLAGS'],
      [(ch) => u.key.assert(ch, { type: 'webauthn.create' }), 'WEBAUTHN_TYPE'],
      [(ch) => {
        const f = u.key.assert(ch);
        const ad = Buffer.from(f.authenticator_data!, 'base64url');
        ad[36] = 0x7f; // counter byte changed after signing
        return { ...f, authenticator_data: ad.toString('base64url') };
      }, 'WEBAUTHN_SIGNATURE'],
      [(ch) => stranger.assert(ch), 'WEBAUTHN_UNKNOWN_CREDENTIAL'],
    ];
    for (const [make, code] of cases) {
      const o = await oidc(web, u.user);
      expect(o.cb.status).toBe(200);
      const r = await post(web.base, '/login/webauthn', make(o.challenge), { cookie: o.loginCookie });
      expect(r.status, code).toBe(401);
      expect(refusal(r)).toBe(code);
      expect(cookieOf(r, SESSION)).toBeUndefined();
    }
    // replayed challenge (1): the same posted assertion twice
    const o1 = await oidc(web, u.user);
    const signed = u.key.assert(o1.challenge);
    expect((await post(web.base, '/login/webauthn', signed, { cookie: o1.loginCookie })).status).toBe(303);
    const again = await post(web.base, '/login/webauthn', signed, { cookie: o1.loginCookie });
    expect(refusal(again)).toBe('LOGIN_TX_MISSING');
    // replayed challenge (2): an assertion signed over an earlier challenge, posted into a new login
    const o2 = await oidc(web, u.user);
    const stale = await post(web.base, '/login/webauthn', u.key.assert(o1.challenge), { cookie: o2.loginCookie });
    expect(refusal(stale)).toBe('WEBAUTHN_CHALLENGE');
    expect(await liveSessions()).toBe(before + 1);
    // a cross-site post is refused before anything else
    const o3 = await oidc(web, u.user);
    const xs = await post(web.base, '/login/webauthn', u.key.assert(o3.challenge), { cookie: o3.loginCookie, origin: 'https://evil.synthetic.example' });
    expect(xs.status).toBe(403);
  });

  it('signature counter regression: the database flags a clone, revokes the key and opens no session', async () => {
    const u = await boundUser('BOOKKEEPER', new SoftKey('ES256', 0));
    await loginWebAuthn(web, u.user, u.key); // counter 1
    const o = await oidc(web, u.user);
    const ok = await post(web.base, '/login/webauthn', u.key.assert(o.challenge, { signCount: 5 }), { cookie: o.loginCookie });
    expect(ok.status).toBe(303);
    const before = await liveSessions();
    const o2 = await oidc(web, u.user);
    const r = await post(web.base, '/login/webauthn', u.key.assert(o2.challenge, { signCount: 3 }), { cookie: o2.loginCookie });
    expect(r.status).toBe(401);
    expect(refusal(r)).toBe('MFA_CLONE_DETECTED');
    expect(await liveSessions()).toBe(before);
    const revoked = await admin(DB, async (c) => (await c.query<{ r: boolean }>(
      `SELECT revoked_at IS NOT NULL AS r FROM ledger.user_mfa_factors WHERE user_id = $1`, [u.userId])).rows[0]!.r);
    expect(revoked).toBe(true);
  });

  it('step-up then approval mint: TOTP login is not enough, TOTP step-up is not enough, WebAuthn step-up is; the session id rotates', async () => {
    // the owner enrols TOTP from a WebAuthn session (lane A's own enrolment path, same keyring)
    const wa = await loginWebAuthn(web, owner, ownerKey);
    const { svc } = makeService(pool);
    const secret = randomBytes(20);
    const t0 = clock();
    await svc.enrollTotpConfirm(sessionCred(wa.cookie.split('=')[1]!), { secret, code: totpAt(secret, timestepOf(t0)), friendlyName: 'synthetic app', nowMs: t0 });
    // log out of the WebAuthn session: the next session is a TOTP login (the mint looks at that session's methods)
    await post(web.base, '/logout', { csrf: csrfOf((await get(web.base, '/', { cookie: wa.cookie })).text) }, { cookie: wa.cookie });

    clockOffset += 30_000;
    const o = await oidc(web, owner);
    const factorId = /name="factor_id"[^>]*>\s*<option value="([^"]+)"/.exec(o.cb.text)?.[1] ?? '';
    expect(factorId).toMatch(/^[0-9a-f-]{36}$/);
    const good = totpAt(secret, timestepOf(clock()));
    const wrongCode = await post(web.base, '/login/totp', { factor_id: factorId, code: good === '000000' ? '111111' : '000000' }, { cookie: o.loginCookie });
    expect(wrongCode.status).toBe(401);
    expect(refusal(wrongCode)).toBe('MFA_FAILED');
    const o1 = await oidc(web, owner);
    const t = await post(web.base, '/login/totp', { factor_id: factorId, code: totpAt(secret, timestepOf(clock())) }, { cookie: o1.loginCookie });
    expect(t.status, t.text.slice(0, 300)).toBe(303);
    const totpCookie = pair(cookieOf(t, SESSION));

    const pv = await readyPreview(DB, L, pool, L.agentKey);
    const review = await get(web.base, `/approvals/review/${pv.previewId}`, { cookie: totpCookie });
    expect(review.status).toBe(200);
    expect(review.text).toMatch(/action="\/stepup\/begin"/);
    const m1 = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { csrf: csrfOf(review.text), sha: pv.sha }, { cookie: totpCookie });
    expect(attr(m1.text, 'data-refusal-code')).toBe('APPROVAL_MFA_INSUFFICIENT');
    expect(m1.text).toMatch(/action="\/stepup\/begin"/);

    // TOTP step-up: accepted, rotates the session, still not enough for a mint
    clockOffset += 30_000;
    const b1 = await post(web.base, '/stepup/begin', { csrf: csrfOf(review.text), return: `/approvals/review/${pv.previewId}` }, { cookie: totpCookie });
    expect(b1.status).toBe(200);
    expect(b1.headers.get('content-security-policy')).toContain(`'sha256-${WEBAUTHN_SCRIPT_HASH}'`);
    const st = await post(web.base, '/stepup/totp', { csrf: csrfOf(b1.text), return: `/approvals/review/${pv.previewId}`, factor_id: factorId,
      code: totpAt(secret, timestepOf(clock())) }, { cookie: totpCookie });
    expect(st.status, st.text.slice(0, 300)).toBe(303);
    expect(st.headers.get('location')).toBe(`/approvals/review/${pv.previewId}`);
    const totpUpCookie = pair(cookieOf(st, SESSION));
    expect(totpUpCookie).not.toBe(totpCookie);
    expect((await get(web.base, '/', { cookie: totpCookie })).status).toBe(303); // the old id is dead
    const r2 = await get(web.base, `/approvals/review/${pv.previewId}`, { cookie: totpUpCookie });
    const m2 = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { csrf: csrfOf(r2.text), sha: pv.sha }, { cookie: totpUpCookie });
    expect(attr(m2.text, 'data-refusal-code')).toBe('APPROVAL_MFA_INSUFFICIENT');

    // WebAuthn step-up: wrong origin refused, then a good assertion; the mint succeeds
    const b2 = await post(web.base, '/stepup/begin', { csrf: csrfOf(r2.text), return: `/approvals/review/${pv.previewId}` }, { cookie: totpUpCookie });
    const ch = attr(b2.text, 'data-challenge');
    const badUp = await post(web.base, '/stepup/webauthn', { csrf: csrfOf(b2.text), ...ownerKey.assert(ch, { origin: 'https://evil.synthetic.example' }) },
      { cookie: totpUpCookie });
    expect(badUp.status).toBe(401);
    expect(attr(badUp.text, 'data-error-code')).toBe('WEBAUTHN_ORIGIN');
    const b3 = await post(web.base, '/stepup/begin', { csrf: csrfOf(r2.text), return: `/approvals/review/${pv.previewId}` }, { cookie: totpUpCookie });
    const up = await post(web.base, '/stepup/webauthn', { csrf: csrfOf(b3.text), ...ownerKey.assert(attr(b3.text, 'data-challenge')) }, { cookie: totpUpCookie });
    expect(up.status, up.text.slice(0, 300)).toBe(303);
    const waUpCookie = pair(cookieOf(up, SESSION));
    expect((await get(web.base, '/', { cookie: totpUpCookie })).status).toBe(303);
    const r3 = await get(web.base, `/approvals/review/${pv.previewId}`, { cookie: waUpCookie });
    const m3 = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { csrf: csrfOf(r3.text), sha: pv.sha }, { cookie: waUpCookie });
    expect(m3.status, m3.text.slice(0, 400)).toBe(200);
    expect(attr(m3.text, 'data-approval-mode')).toBe('DUAL');
    const s = await admin(DB, async (c) => (await c.query<{ m: string; s: string }>(
      `SELECT mfa_method AS m, stepup_method AS s FROM ledger.console_sessions WHERE session_token_hash = $1`, [sha(waUpCookie.split('=')[1]!)])).rows[0]);
    expect(s).toEqual({ m: 'TOTP', s: 'WEBAUTHN' });
  });

  it('logout revokes the session in the database and clears the cookie', async () => {
    const { cookie } = await loginWebAuthn(web, owner, ownerKey);
    const home = await get(web.base, '/', { cookie });
    const out = await post(web.base, '/logout', { csrf: csrfOf(home.text) }, { cookie });
    expect(out.status).toBe(303);
    expect(out.headers.get('location')).toBe('/login');
    expect(cookieOf(out, SESSION)).toMatch(/Max-Age=0$/);
    const revoked = await admin(DB, async (c) => (await c.query<{ r: boolean }>(
      `SELECT revoked_at IS NOT NULL AS r FROM ledger.console_sessions WHERE session_token_hash = $1`, [sha(cookie.split('=')[1]!)])).rows[0]!.r);
    expect(revoked).toBe(true);
    expect((await get(web.base, '/', { cookie })).status).toBe(303);
  });

  it('a new login revokes the session cookie the browser still had', async () => {
    const first = await loginWebAuthn(web, owner, ownerKey);
    const o = await oidc(web, owner);
    const r = await post(web.base, '/login/webauthn', ownerKey.assert(o.challenge), { cookie: `${o.loginCookie}; ${first.cookie}` });
    expect(r.status).toBe(303);
    expect((await get(web.base, '/', { cookie: first.cookie })).status).toBe(303);
    expect((await get(web.base, '/', { cookie: pair(cookieOf(r, SESSION)) })).status).toBe(200);
  });

  it('DEV login next to the real login: still refused on the LIVE tenant without the opt-in; absent when DEV is off', async () => {
    const devWeb = await start({ dev: true });
    const before = await liveSessions();
    const r = await post(devWeb.base, '/login/dev', { user_id: L.ownerId, mfa: 'WEBAUTHN' });
    expect(r.status).toBe(403);
    expect(r.text).toMatch(/data-error-code="DEV_LOGIN_SANDBOX_ONLY"/);
    expect(r.headers.getSetCookie()).toEqual([]);
    expect(await liveSessions()).toBe(before);
    expect((await post(web.base, '/login/dev', { user_id: L.ownerId, mfa: 'WEBAUTHN' })).status).toBe(404);
    expect((await get(web.base, '/login')).text).not.toMatch(/action="\/login\/dev"/);
  });

  it('the WebAuthn page script parses; the production transport refuses non-https and private addresses without a request', async () => {
    expect(() => new Function(WEBAUTHN_SCRIPT)).not.toThrow();
    for (const url of ['http://login.synthetic-idp.example/.well-known/openid-configuration', 'https://127.0.0.1/jwks', 'https://10.0.0.1/token',
      'https://login.synthetic-idp.example:8443/jwks']) {
      await expect(pinnedHttpsTransport(url, { method: 'GET' })).rejects.toThrow();
    }
  });

  it('configuration from the environment fails closed', () => {
    expect(realLoginFromEnv({})).toBeNull();
    const env = {
      CONSOLE_OIDC_ISSUER: ISSUER, CONSOLE_OIDC_CLIENT_ID: CLIENT_ID, CONSOLE_OIDC_REDIRECT_URI: REDIRECT_URI,
      CONSOLE_PUBLIC_ORIGIN: ORIGIN, CONSOLE_RP_ID: RP_ID, CONSOLE_TENANT_ID: randomUUID(),
    };
    const ok = realLoginFromEnv(env);
    expect(ok).toMatchObject({ rpId: RP_ID, origin: ORIGIN, environment: 'LIVE', keyring: null, ownerBind: null });
    expect(() => realLoginFromEnv({ ...env, CONSOLE_RP_ID: '' })).toThrow(/missing CONSOLE_RP_ID/);
    expect(() => realLoginFromEnv({ ...env, CONSOLE_OIDC_REDIRECT_URI: `${ORIGIN}/elsewhere` })).toThrow(/REDIRECT_URI/);
    expect(() => realLoginFromEnv({ ...env, CONSOLE_PUBLIC_ORIGIN: 'http://console.synthetic-erp.example' })).toThrow(/https/);
    expect(() => realLoginFromEnv({ ...env, CONSOLE_RP_ID: 'other.example' })).toThrow(/CONSOLE_RP_ID/);
    expect(() => realLoginFromEnv({ ...env, CONSOLE_MFA_SECRETS_SEED: 'short' })).toThrow(/32/);
    expect(() => realLoginFromEnv({ ...env, CONSOLE_OWNER_BIND_USER: randomUUID(), CONSOLE_OWNER_BIND_CODE: 'x'.repeat(32) })).toThrow(/DATABASE_ADMIN_URL/);
  });
});
