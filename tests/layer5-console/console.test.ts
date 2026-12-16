// Audit console (spec 05 §5, screen 9c) end to end: an agent previews, a human approves in the console, the agent commits.
// Also: API keys can never use console routes; cookie flags follow spec 05 §1.1; the DEV login exists only when enabled.
import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createConsoleServer } from '../../apps/console/src/server.js';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { q } from '../ring4/pack-a-harness.js';
import { admin, gatewayPool, type L5Fixture, seedL5Tenant, sha } from '../layer5/l5-harness.js';
import { csrfOf, devLogin, get, post, readyPreview, startConsole, type Web } from './console-harness.js';

const DB = 'il_erp_lcon_console_test';
let A: L5Fixture;
let pool: Pool;
let web: Web;     // DEV login ON
let prod: Web;    // DEV login OFF
let live: L5Fixture | undefined; // the one LIVE tenant the DB allows (uq_v1_single_live_tenant)
const liveTenant = async () => (live ??= await seedL5Tenant(DB, { env: 'LIVE', vatId: '510000045', deductionsFileNo: '910000041', legalName: 'חברת קונסולה חיה סינתטית בע"מ' }));

const tokensFor = (previewId: string) =>
  admin(DB, async (c) => (await c.query<{ n: string }>(`SELECT count(*)::text n FROM ledger.approval_tokens WHERE preview_id = $1`, [previewId])).rows[0]!.n);

describe('console — approvals queue (9c), identity and cookies', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברת קונסולה סינתטית בע"מ' });
    pool = gatewayPool(DB);
    web = await startConsole(pool, DB, true);
    prod = await startConsole(pool, DB, false);
  }, 240_000);
  afterAll(async () => {
    await web?.close();
    await prod?.close();
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('DEV login exists only with CONSOLE_DEV_LOGIN=1 and every DEV page says DEV', async () => {
    const off = await post(prod.base, '/login/dev', { user_id: A.ownerId, mfa: 'WEBAUTHN' });
    expect(off.status).toBe(404);
    const offPage = await get(prod.base, '/login');
    expect(offPage.text).not.toMatch(/action="\/login\/dev"/);
    expect(offPage.text).not.toMatch(/data-banner="dev"/);
    const n = await admin(DB, async (c) => (await c.query(`SELECT count(*)::int n FROM ledger.console_sessions`)).rows[0].n as number);
    expect(n).toBe(0);

    const on = await get(web.base, '/login');
    expect(on.status).toBe(200);
    expect(on.text).toMatch(/data-banner="dev"/);
    expect(on.text).toMatch(/<html lang="he" dir="rtl">/);
    const { cookie } = await devLogin(web.base, A.ownerId);
    const home = await get(web.base, '/', { cookie });
    expect(home.status).toBe(200);
    expect(home.text).toMatch(/data-banner="dev"/);
    expect(home.text).toMatch(/data-banner="sandbox"/);
    expect(home.text).toMatch(/DEFERRED/);
  });

  it('DEV login lists and opens SANDBOX tenants only: a LIVE tenant user is refused and gets no session row', async () => {
    const L = await liveTenant();
    const list = await get(web.base, '/login');
    expect(list.status).toBe(200);
    expect(list.text).toContain(`value="${A.ownerId}"`);
    expect(list.text).not.toContain(L.ownerId);
    expect(list.text).not.toContain('[LIVE]');
    const sessionsOf = (tenantId: string) => admin(DB, async (c) =>
      (await c.query<{ n: number }>(`SELECT count(*)::int n FROM ledger.console_sessions WHERE tenant_id = $1`, [tenantId])).rows[0]!.n);
    for (const user of [L.ownerId, L.agentUserId]) {
      const r = await post(web.base, '/login/dev', { user_id: user, mfa: 'WEBAUTHN' });
      expect(r.status).toBe(403);
      expect(r.text).toMatch(/data-error-code="DEV_LOGIN_SANDBOX_ONLY"/);
      expect(r.headers.getSetCookie()).toEqual([]);
    }
    expect(await sessionsOf(L.tenantId)).toBe(0);
    // a SANDBOX login still works next to it
    const ok = await devLogin(web.base, A.ownerId);
    expect((await get(web.base, '/', { cookie: ok.cookie })).status).toBe(200);
  });

  it('CONSOLE_DEV_LOGIN_TENANT opens exactly that one LIVE test copy; a LIVE tenant it does not name stays refused; every page names the test copy', async () => {
    const T = await liveTenant();
    const sessionsOf = (tenantId: string) => admin(DB, async (c) =>
      (await c.query<{ n: number }>(`SELECT count(*)::int n FROM ledger.console_sessions WHERE tenant_id = $1`, [tenantId])).rows[0]!.n);

    // without the opt-in, the LIVE tenant is refused
    const plain = await post(web.base, '/login/dev', { user_id: T.ownerId, mfa: 'WEBAUTHN' });
    expect(plain.status).toBe(403);
    expect(plain.text).toMatch(/data-error-code="DEV_LOGIN_SANDBOX_ONLY"/);
    expect((await get(web.base, '/login')).text).not.toMatch(/data-banner="test-copy"/);
    expect(await sessionsOf(T.tenantId)).toBe(0);

    // a malformed value fails closed at startup; the opt-in without the DEV login fails too
    expect(() => createConsoleServer({ pool, adminUrl: adminDbUrl(DB), devLogin: true, devLoginTenant: 'not-a-uuid' })).toThrow(/UUID/);
    expect(() => createConsoleServer({ pool, adminUrl: adminDbUrl(DB), devLogin: false, devLoginTenant: T.tenantId })).toThrow(/CONSOLE_DEV_LOGIN=1/);

    // the opt-in names another tenant: this LIVE tenant is still refused, and the error page names the test copy
    const elsewhere = randomUUID();
    const other = await startConsole(pool, DB, true, elsewhere);
    try {
      expect((await get(other.base, '/login')).text).not.toContain(T.ownerId);
      const r = await post(other.base, '/login/dev', { user_id: T.ownerId, mfa: 'WEBAUTHN' });
      expect(r.status).toBe(403);
      expect(r.text).toMatch(/data-error-code="DEV_LOGIN_SANDBOX_ONLY"/);
      expect(r.text).toContain(`data-test-tenant="${elsewhere}"`);
      expect(r.headers.getSetCookie()).toEqual([]);
      expect(await sessionsOf(T.tenantId)).toBe(0);
    } finally {
      await other.close();
    }

    // the opted-in tenant opens; its pages keep the DEV banner and name the test copy
    const opt = await startConsole(pool, DB, true, T.tenantId);
    try {
      const list = await get(opt.base, '/login');
      expect(list.text).toContain(`value="${T.ownerId}"`);
      expect(list.text).toContain(`value="${A.ownerId}"`);
      expect(list.text).toMatch(/data-banner="dev"/);
      expect(list.text).toContain(`data-test-tenant="${T.tenantId}"`);
      const { cookie } = await devLogin(opt.base, T.ownerId);
      for (const path of ['/', '/approvals', '/reports']) {
        const g = await get(opt.base, path, { cookie });
        expect(g.status, path).toBe(200);
        expect(g.text, path).toMatch(/data-banner="dev"/);
        expect(g.text, path).toContain(`data-test-tenant="${T.tenantId}"`);
      }
      // step-up re-opens the same tenant
      const page = await get(opt.base, '/approvals', { cookie });
      const up = await post(opt.base, '/stepup/dev', { csrf: csrfOf(page.text), return: '/approvals' }, { cookie });
      expect(up.status).toBe(303);
      expect(await sessionsOf(T.tenantId)).toBe(2);

      // a DEV session on the opted-in LIVE tenant CAN mint an approval token (DUAL): an agent preview, approved in the console
      const pv = await readyPreview(DB, T, pool, T.agentKey);
      const fresh = await devLogin(opt.base, T.ownerId, 'WEBAUTHN');
      const review = await get(opt.base, `/approvals/review/${pv.previewId}`, { cookie: fresh.cookie });
      expect(review.status).toBe(200);
      expect(review.text).toContain(`data-test-tenant="${T.tenantId}"`);
      const ok = await post(opt.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha, csrf: csrfOf(review.text) }, { cookie: fresh.cookie });
      expect(ok.status, ok.text.slice(0, 300)).toBe(200);
      expect(ok.text).toMatch(/data-approval-mode="DUAL"/);
      const minted = await admin(DB, async (c) => (await c.query<{ approved_by: string; mode: string; env: string }>(
        `SELECT t.approved_by::text, t.approval_mode AS mode, s.environment AS env FROM ledger.approval_tokens t
           JOIN ledger.console_sessions s ON s.tenant_id = t.tenant_id AND s.id = t.approved_via_console_session_id
          WHERE t.preview_id = $1`, [pv.previewId])).rows);
      expect(minted).toEqual([{ approved_by: T.ownerId, mode: 'DUAL', env: 'LIVE' }]);
    } finally {
      await opt.close();
    }
  });

  it('DEV logout revokes the session row in the database, not only the cookie', async () => {
    const { cookie } = await devLogin(web.base, A.ownerId);
    const hash = sha(cookie.split('=')[1]!);
    const page = await get(web.base, '/approvals', { cookie });
    expect(page.status).toBe(200);
    const out = await post(web.base, '/logout', { csrf: csrfOf(page.text) }, { cookie });
    expect(out.status).toBe(303);
    expect(out.headers.get('location')).toBe('/login');
    const [row] = await admin(DB, async (c) => (await c.query<{ revoked: boolean }>(
      `SELECT revoked_at IS NOT NULL AS revoked FROM ledger.console_sessions WHERE session_token_hash = $1`, [hash])).rows);
    expect(row).toEqual({ revoked: true });
    expect((await get(web.base, '/approvals', { cookie })).status).toBe(303);
  });

  it('cookie flags follow spec 05 §1.1, and login / step-up rotate the session id', async () => {
    const first = await devLogin(web.base, A.ownerId);
    const attrs = first.setCookie.split(';').map((s) => s.trim());
    expect(attrs[0]).toMatch(/^__Host-il_erp_session=[A-Za-z0-9_-]{40,}$/);
    expect(attrs).toEqual(expect.arrayContaining(['Path=/', 'HttpOnly', 'Secure', 'SameSite=Strict']));
    expect(first.setCookie).not.toMatch(/domain=/i);
    expect((await get(web.base, '/', { cookie: first.cookie })).status).toBe(200);

    // a new login with the old cookie present gets a new id, and the old id is dead
    const second = await devLogin(web.base, A.ownerId, 'WEBAUTHN', first.cookie);
    expect(second.cookie).not.toBe(first.cookie);
    const dead = await get(web.base, '/approvals', { cookie: first.cookie });
    expect(dead.status).toBe(303);
    expect(dead.headers.get('location')).toBe('/login');

    // step-up also rotates
    const page = await get(web.base, '/approvals', { cookie: second.cookie });
    const csrf = csrfOf(page.text);
    const up = await post(web.base, '/stepup/dev', { csrf, return: '/approvals' }, { cookie: second.cookie });
    expect(up.status).toBe(303);
    const third = up.headers.getSetCookie()[0]!;
    expect(third).toMatch(/^__Host-il_erp_session=.+; Path=\/; HttpOnly; Secure; SameSite=Strict/);
    expect(third.split(';')[0]).not.toBe(second.cookie);
    expect((await get(web.base, '/approvals', { cookie: second.cookie })).status).toBe(303);
    const [s] = await admin(DB, async (c) => (await c.query(
      `SELECT stepup_method FROM ledger.console_sessions WHERE revoked_at IS NULL AND user_id = $1 ORDER BY created_at DESC LIMIT 1`, [A.ownerId])).rows);
    expect(s.stepup_method).toBe('WEBAUTHN');

    // every response carries the hardening headers
    expect(page.headers.get('cache-control')).toBe('no-store');
    expect(page.headers.get('x-content-type-options')).toBe('nosniff');
    expect(page.headers.get('content-security-policy')).toMatch(/default-src 'none'/);
  });

  it('#42: a session idle > 30 minutes or older than 8 hours is refused (back to login)', async () => {
    for (const age of [`last_seen_at = now() - interval '31 minutes'`, `created_at = now() - interval '8 hours 1 second', expires_at = now() - interval '1 second'`]) {
      const { cookie } = await devLogin(web.base, A.ownerId);
      expect((await get(web.base, '/', { cookie })).status).toBe(200);
      const token = cookie.split('=')[1]!;
      await admin(DB, (c) => c.query(`UPDATE ledger.console_sessions SET ${age} WHERE session_token_hash = sha256(convert_to($1, 'UTF8'))`, [token]));
      const r = await get(web.base, '/', { cookie });
      expect(r.status, age).toBe(303);
      expect(r.headers.get('location')).toBe('/login');
      expect(r.headers.getSetCookie()[0]).toMatch(/^__Host-il_erp_session=; .*Max-Age=0/);
    }
  });

  it('an AGENT key or an INTEGRATION key cannot use any console route', async () => {
    const pv = await readyPreview(DB, A, pool, A.agentKey);
    try {
      for (const bearer of [A.agentKey, A.ownerIntegrationKey]) {
        for (const path of ['/', '/approvals', `/approvals/review/${pv.previewId}`, '/reports', '/reports/v_trial_balance']) {
          const r = await get(web.base, path, { bearer });
          expect(r.status, path).toBe(403);
          expect(r.text).toMatch(/data-error-code="CHANNEL_FORBIDDEN"/);
        }
        const r = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha }, { bearer });
        expect(r.status).toBe(403);
        expect(r.text).toMatch(/CHANNEL_FORBIDDEN/);
        // an API key smuggled into the session cookie is not a console session
        const asCookie = `__Host-il_erp_session=${bearer}`;
        const g = await get(web.base, '/approvals', { cookie: asCookie });
        expect(g.status).toBe(303);
        expect(g.headers.get('location')).toBe('/login');
        const p = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha, csrf: 'x' }, { cookie: asCookie });
        expect([401, 403]).toContain(p.status);
      }
      expect(await tokensFor(pv.previewId)).toBe('0');
    } finally {
      await pv.agent.close();
    }
  });

  it('end to end: agent preview -> human approves in the console (DUAL) -> the token works at commit', async () => {
    const pv = await readyPreview(DB, A, pool, A.agentKey);
    try {
      const { cookie } = await devLogin(web.base, A.ownerId, 'WEBAUTHN');
      const list = await get(web.base, '/approvals', { cookie });
      expect(list.status).toBe(200);
      expect(list.text).toContain(`data-preview="${pv.previewId}"`);

      // the review screen shows the server-stored payload; a hash in the URL is ignored
      const fake = 'deadbeef'.repeat(8);
      const review = await get(web.base, `/approvals/review/${pv.previewId}?hash=${fake}`, { cookie });
      expect(review.status).toBe(200);
      expect(review.text).toContain(`data-payload-sha256="${pv.sha}"`);
      expect(review.text).not.toContain(fake);
      expect(review.text).toContain('₪ 1,180.00');               // total 118,000 agorot in shekels
      expect(review.text).toContain('₪ 1,000.00');
      expect(review.text).toMatch(/רישום חשבונית ספק/);
      expect(review.text).toMatch(/data-expected-mode>בקרה כפולה \(DUAL\)/);
      const csrf = csrfOf(review.text);

      // CSRF: no token, a wrong token, or a foreign Origin never mint
      expect((await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha }, { cookie })).status).toBe(403);
      expect((await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha, csrf: `${csrf}x` }, { cookie })).status).toBe(403);
      expect((await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha, csrf }, { cookie, origin: 'https://evil.example' })).status).toBe(403);
      // the approver signs exactly what was shown: a different hash is refused
      const wrong = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: fake, csrf }, { cookie });
      expect(wrong.status).toBe(409);
      expect(wrong.text).toMatch(/data-refusal-code="PAYLOAD_CHANGED"/);
      expect(await tokensFor(pv.previewId)).toBe('0');

      const ok = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha, csrf }, { cookie });
      expect(ok.status, ok.text.slice(0, 500)).toBe(200);
      expect(ok.text).toMatch(/data-approval-mode="DUAL"/);
      expect(ok.text).not.toMatch(/approval_token_id/);

      const polled = await pv.agent.call('preview_get', { preview_id: pv.previewId });
      expect(polled.body).toMatchObject({ status: 'APPROVED' });
      const token = polled.body.approval_token_id as string;
      expect(token).toMatch(/^[0-9a-f-]{36}$/);
      const [tok] = await q<{ approval_mode: string; approved_by: string; approved_via_console_session_id: string | null }>(DB, A,
        `SELECT approval_mode, approved_by, approved_via_console_session_id FROM ledger.approval_tokens WHERE id = $1`, [token]);
      expect(tok).toMatchObject({ approval_mode: 'DUAL', approved_by: A.ownerId });
      expect(tok!.approved_via_console_session_id).not.toBeNull();

      const commit = await pv.agent.call('ap_booking_commit', { inbox_id: pv.inbox, approval_token_id: token, idempotency_key: randomUUID() });
      expect(commit.ok, JSON.stringify(commit.body)).toBe(true);
      expect(commit.body).toMatchObject({ status: 'BOOKED', document_id: pv.documentId, document_status: 'FINALIZED', approved_by: A.ownerId });

      // approving again is refused and says why
      const again = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha, csrf }, { cookie });
      expect(again.status).toBe(409);
      expect(again.text).toMatch(/data-refusal-code="APPROVAL_PREVIEW_NOT_PENDING"/);
      expect((await get(web.base, '/approvals', { cookie })).text).not.toContain(`data-preview="${pv.previewId}"`);
    } finally {
      await pv.agent.close();
    }
  });

  it('refusals are shown with their reason: TOTP-only session, and the requester approving their own preview', async () => {
    const pv = await readyPreview(DB, A, pool, A.agentKey);
    try {
      // TOTP is not enough to mint (WebAuthn within 15 minutes is required)
      const totp = await devLogin(web.base, A.ownerId, 'TOTP');
      const r1 = await get(web.base, `/approvals/review/${pv.previewId}`, { cookie: totp.cookie });
      const m1 = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha, csrf: csrfOf(r1.text) }, { cookie: totp.cookie });
      expect(m1.status).toBe(403);
      expect(m1.text).toMatch(/data-refusal-code="APPROVAL_MFA_INSUFFICIENT"/);
      expect(m1.text).toMatch(/TOTP אינו מספיק/);

      // the agent's own user (BOOKKEEPER, the requester) cannot approve its own preview, even after step-up
      const self = await devLogin(web.base, A.agentUserId, 'WEBAUTHN');
      const r2 = await get(web.base, `/approvals/review/${pv.previewId}`, { cookie: self.cookie });
      expect(r2.text).toMatch(/data-expected-mode>יסורב/);
      const m2 = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha, csrf: csrfOf(r2.text) }, { cookie: self.cookie });
      expect(m2.status).toBe(403);
      expect(m2.text).toMatch(/data-refusal-code="APPROVAL_DUAL_CONTROL_VIOLATION"/);
      expect(m2.text).toMatch(/בקרה כפולה/);
      const up = await post(web.base, '/stepup/dev', { csrf: csrfOf(m2.text), return: `/approvals/review/${pv.previewId}` }, { cookie: self.cookie });
      expect(up.status).toBe(303);
      const stepped = up.headers.getSetCookie()[0]!.split(';')[0]!;
      const r3 = await get(web.base, `/approvals/review/${pv.previewId}`, { cookie: stepped });
      const m3 = await post(web.base, `/approvals/review/${pv.previewId}/approve`, { sha: pv.sha, csrf: csrfOf(r3.text) }, { cookie: stepped });
      expect(m3.status).toBe(403);
      expect(m3.text).toMatch(/data-refusal-code="APPROVAL_DUAL_CONTROL_VIOLATION"/);

      expect(await tokensFor(pv.previewId)).toBe('0');
      const [p] = await q<{ status: string }>(DB, A, `SELECT status FROM ledger.approval_previews WHERE id = $1`, [pv.previewId]);
      expect(p!.status).toBe('PENDING');
    } finally {
      await pv.agent.close();
    }
  });
});
