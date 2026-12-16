// Audit console (spec 05 §5) — Hebrew RTL, server-rendered, node:http only, no JavaScript in the page.
//
// Identity: the ONLY credential is the console session cookie (spec 05 §1.1). Any Authorization header is refused with
// 403 CHANNEL_FORBIDDEN, so an AGENT / INTEGRATION API key can never reach these routes; an API key pasted into the
// cookie fails ledger.authenticate_console_session (401). Every page runs inside one gateway transaction
// (withRequest -> authenticate_console_session -> begin_request(channel CONSOLE)) and reads under SET LOCAL ROLE
// <tier role from the closed TIER_ROLE map>, so RLS and the CPA engagement gate apply exactly as for the API.
//
// Login: real OIDC (Authorization Code + PKCE) + WebAuthn / TOTP when realLogin is configured (login.ts; docs/console-login.md).
// The DEV stand-in (/login/dev, /stepup/dev) exists only when devLogin is on (CONSOLE_DEV_LOGIN=1), is labelled DEV on
// every page, writes console_sessions over the admin URL, and opens SANDBOX tenants only (plus one explicit opt-in).
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import pg from 'pg';
import { getStatutoryDocumentTitleHe } from '../../../src/compliance/statutory-report-renderer.js';
import { printDocumentPdfBuffer } from '../../../src/layer5/document-print-routes.js';
import { ProblemError, toProblemError } from '../../../src/layer5/errors.js';
import { guardClient, guardPool } from '../../../src/layer5/pool-client-guard.js';
import { type Credential, type GatewayTx, parseInput, sessionBindingIp, TIER_ROLE, withRequest } from '../../../src/layer5/gateway.js';
import { OPERATIONS } from '../../../src/layer5/operations.js';
import { clientAddressOf, SESSION_COOKIE, trustedProxyList } from '../../../src/layer5/rest.js';
import { esc, shekels } from './format.js';
import { createRealLogin, type RealLogin, type RealLoginOptions, WEBAUTHN_SCRIPT_HASH } from './login.js';
import { renderPayloadHe, VALUES_HE } from './payload-he.js';
import {
  type OutputKey, outputByPeriodCode, outputKeysSql, outputLabel, outputRowsQuery, PERIOD_CODE_RE, REPORT_BY_VIEW, REPORTS, type ReportRow,
  renderReport,
} from './reports.js';

export interface ConsoleServerOptions {
  pool: pg.Pool;
  /** superuser / owner URL, used ONLY by the DEV login stand-in */
  adminUrl?: string;
  /** defaults to process.env.CONSOLE_DEV_LOGIN === '1' */
  devLogin?: boolean;
  /**
   * Opt-in, off by default (env CONSOLE_DEV_LOGIN_TENANT=<uuid>). With it, the DEV login may also open exactly this one
   * tenant even if it is LIVE (a loaded test copy, e.g. a history rehearsal). Every other LIVE tenant stays refused.
   * Needs devLogin. A value that is not a UUID fails closed at startup.
   */
  devLoginTenant?: string | null;
  /** HMAC key for CSRF tokens; random per process by default */
  csrfSecret?: Buffer;
  /**
   * proxies whose X-Forwarded-For is believed (same rule as the REST gateway, rest.ts clientAddressOf).
   * Default: env IL_ERP_TRUSTED_PROXY_CIDRS (comma-separated), else none.
   */
  trustedProxies?: readonly string[];
  /** the real login (OIDC + WebAuthn / TOTP). Absent: only the DEV stand-in (if on) can open a session. */
  realLogin?: RealLoginOptions | null;
}

const SESSION_MAX_AGE = 8 * 60 * 60; // 8 h absolute (the DB also enforces 30 min idle)
const MAX_BODY = 16 * 1024;
const UUID_RE = '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})';

const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest();

const CSS = `
:root{color-scheme:light dark;--fg:#1b1b1b;--bg:#fafafa;--mut:#666;--line:#d0d0d0;--warn:#8a5a00;--warnbg:#fff4d6;--err:#a01818;--errbg:#fde8e8;--ok:#145a1e;--okbg:#e3f5e6;--dev:#5b1a8a}
@media (prefers-color-scheme:dark){:root{--fg:#eaeaea;--bg:#161616;--mut:#a0a0a0;--line:#3a3a3a;--warn:#ffd27a;--warnbg:#3a2c08;--err:#ff9c9c;--errbg:#3d1414;--ok:#9be3a6;--okbg:#123519;--dev:#d7a6ff}}
body{font-family:system-ui,"Segoe UI",Arial,sans-serif;margin:0;padding:0 16px 32px;background:var(--bg);color:var(--fg);line-height:1.5}
header{display:flex;gap:16px;align-items:center;flex-wrap:wrap;border-bottom:1px solid var(--line);padding:8px 0;margin-bottom:16px}
header nav a{margin-inline-end:12px}
a{color:inherit}
.banner{padding:6px 10px;margin:8px 0;border:1px solid currentColor;font-weight:600}
.dev{color:var(--dev)} .sandbox{color:var(--warn);background:var(--warnbg)}
.warn{color:var(--warn);background:var(--warnbg)} .err{color:var(--err);background:var(--errbg)} .ok{color:var(--ok);background:var(--okbg)}
table{border-collapse:collapse;margin:8px 0;font-size:14px;display:block;overflow-x:auto;max-width:100%}
th,td{border:1px solid var(--line);padding:4px 8px;text-align:start;vertical-align:top}
dl.kv,dl.report-header{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px;margin:8px 0}
dt{font-weight:600} dd{margin:0}
.num{font-variant-numeric:tabular-nums}
.muted{color:var(--mut)}
.report-page{border-top:2px solid var(--line);padding-top:8px;margin-top:16px}
.end-marker{font-weight:700;text-align:center}
button{font:inherit;padding:6px 14px;cursor:pointer}
code{font-size:13px;word-break:break-all}
`;
const CSS_HASH = createHash('sha256').update(CSS, 'utf8').digest('base64');
const CSP = `default-src 'none'; style-src 'sha256-${CSS_HASH}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`;
/** login / step-up / binding pages only: the one static WebAuthn script, allowed by its hash */
const CSP_WITH_SCRIPT = `${CSP}; script-src 'sha256-${WEBAUTHN_SCRIPT_HASH}'`;
const SECURITY_HEADERS: Record<string, string> = {
  'content-security-policy': CSP,
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
};

interface Who {
  userId: string;
  fullName: string;
  role: string;
  tenantName: string;
  environment: string;
  soloOwnerMode: boolean;
  effectiveTier: string;
  /** CSRF token bound to this session (HMAC of the session token) */
  csrf: string;
}

interface PageOpts {
  dev: boolean;
  who?: Who | null;
  /** the CONSOLE_DEV_LOGIN_TENANT opt-in; when set, every page names that tenant as a test copy */
  testTenant?: string | null;
}

function page(title: string, body: string, o: PageOpts): string {
  const banners = [
    o.dev ? '<div class="banner dev" role="note" data-banner="dev">DEV — כניסת פיתוח בלבד (CONSOLE_DEV_LOGIN=1). אין כאן OIDC ו־WebAuthn אמיתיים.</div>' : '',
    o.testTenant ? `<div class="banner sandbox" role="note" data-banner="test-copy" data-test-tenant="${esc(o.testTenant)}">עותק בדיקה — כניסת DEV פתוחה גם ללקוח ${esc(o.testTenant)} (CONSOLE_DEV_LOGIN_TENANT). זהו עותק בדיקה של נתונים טעונים, לא הספרים האמיתיים.</div>` : '',
    o.who?.environment === 'SANDBOX' ? '<div class="banner sandbox" role="note" data-banner="sandbox">SANDBOX — סביבת ניסוי. שום דבר כאן אינו נרשם בספרים האמיתיים.</div>' : '',
  ].join('');
  const nav = o.who
    ? `<nav aria-label="ניווט ראשי"><a href="/">ראשי</a><a href="/approvals">אישורים ממתינים</a><a href="/documents">הדפסת מסמכים</a><a href="/inventory/counts">ספירות מלאי</a><a href="/crm">CRM וגבייה</a><a href="/reports">דוחות רו"ח</a></nav>
<span class="muted">${esc(o.who.fullName)} · ${esc(o.who.role)} · ${esc(o.who.tenantName)}</span>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="${esc(o.who.csrf)}"><button type="submit">יציאה</button></form>`
    : '';
  return `<!doctype html>
<html lang="he" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · קונסולת ביקורת</title><style>${CSS}</style></head>
<body>${banners}<header><strong>קונסולת ביקורת</strong>${nav}</header>
<main><h1>${esc(title)}</h1>
${body}
</main></body></html>`;
}

function send(res: ServerResponse, status: number, html: string, headers: Record<string, string | string[]> = {}): void {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...SECURITY_HEADERS, ...headers });
  res.end(html);
}

function redirect(res: ServerResponse, location: string, headers: Record<string, string | string[]> = {}): void {
  res.writeHead(303, { location, ...SECURITY_HEADERS, ...headers });
  res.end();
}

function readCookie(req: IncomingMessage): string | null {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const c = part.trim();
    if (c.startsWith(`${SESSION_COOKIE}=`)) {
      const v = c.slice(SESSION_COOKIE.length + 1);
      return v.length > 0 && v.length <= 512 ? v : null;
    }
  }
  return null;
}

/** Spec 05 §1.1: __Host- prefix, HttpOnly, Secure, Path=/, SameSite=Strict, no Domain. */
export function sessionCookie(token: string): string {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_MAX_AGE}`;
}
const CLEAR_COOKIE = `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;

async function readForm(req: IncomingMessage): Promise<URLSearchParams> {
  const chunks: Buffer[] = [];
  let n = 0;
  for await (const c of req) {
    n += (c as Buffer).length;
    if (n > MAX_BODY) throw new ProblemError(413, 'PAYLOAD_TOO_LARGE', 'form too large');
    chunks.push(c as Buffer);
  }
  const ct = String(req.headers['content-type'] ?? '');
  if (n > 0 && !ct.startsWith('application/x-www-form-urlencoded')) {
    throw new ProblemError(415, 'UNSUPPORTED_MEDIA_TYPE', 'forms only');
  }
  return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
}

const MINT_REFUSAL_HE: Record<string, string> = {
  APPROVAL_DUAL_CONTROL_VIOLATION:
    'בקרה כפולה: אתה ביקשת או יצרת את השינוי הזה, ולכן אינך יכול לאשר אותו. אישור עצמי מותר רק לבעלים יחיד שהעסק הוגדר כ"בעלים יחיד", ורק אחרי אימות מוגבר (WebAuthn) ב־15 הדקות האחרונות.',
  APPROVAL_MFA_INSUFFICIENT: 'נדרש אימות WebAuthn מ־15 הדקות האחרונות. TOTP אינו מספיק לאישור.',
  APPROVAL_APPROVER_INVALID: 'רק בעלים או מנהל/ת חשבונות פעילים רשאים לאשר.',
  APPROVAL_PREVIEW_NOT_PENDING: 'התצוגה המקדימה כבר אושרה, בוטלה או פגה. יש לבקש תצוגה מקדימה חדשה.',
  REVISION_CONFLICT: 'המסמך השתנה אחרי התצוגה המקדימה. יש לבקש תצוגה מקדימה חדשה.',
  PAYLOAD_CHANGED: 'מה שהוצג לך אינו תואם את מה שנשמר בשרת. לא אושר דבר — יש לפתוח את המסך מחדש.',
  APPROVAL_MINT_CONSOLE_ONLY: 'אישורים ניתנים רק מתוך הקונסולה.',
};

const MODE_HE: Record<string, string> = {
  DUAL: 'בקרה כפולה (DUAL) — המאשר אינו מי שביקש או יצר',
  SOLO_OWNER_STEPUP: 'בעלים יחיד עם אימות מוגבר (SOLO_OWNER_STEPUP)',
};

export function createConsoleServer(opts: ConsoleServerOptions): Server {
  const dev = opts.devLogin ?? process.env.CONSOLE_DEV_LOGIN === '1';
  if (dev && !opts.adminUrl) throw new Error('CONSOLE_DEV_LOGIN=1 needs DATABASE_ADMIN_URL for the DEV login stand-in');
  const rawDevTenant = (opts.devLoginTenant !== undefined ? opts.devLoginTenant : process.env.CONSOLE_DEV_LOGIN_TENANT) ?? '';
  const devTenant = rawDevTenant.trim() === '' ? null : rawDevTenant.trim().toLowerCase();
  if (devTenant !== null) {
    if (!new RegExp(`^${UUID_RE}$`).test(devTenant)) throw new Error('CONSOLE_DEV_LOGIN_TENANT must be a tenant UUID');
    if (!dev) throw new Error('CONSOLE_DEV_LOGIN_TENANT needs CONSOLE_DEV_LOGIN=1');
  }
  /** the DEV stand-in opens SANDBOX tenants, plus the one opted-in tenant */
  const devMayOpen = (tenantId: string, environment: string) => environment === 'SANDBOX' || (devTenant !== null && tenantId.toLowerCase() === devTenant);
  const renderPage = (title: string, body: string, o: PageOpts) => page(title, body, { ...o, testTenant: devTenant });
  const csrfKey = opts.csrfSecret ?? randomBytes(32);
  const csrfFor = (sessionToken: string) => createHmac('sha256', csrfKey).update(sessionToken, 'utf8').digest('base64url');
  // BH-90 (C-07): an idle pooled connection that the database ends must not end the console process
  const pool = guardPool(opts.pool, 'console');
  const proxies = opts.trustedProxies ?? (process.env.IL_ERP_TRUSTED_PROXY_CIDRS ?? '').split(',');
  const trusted = proxies.some((p) => p.trim()) ? trustedProxyList(proxies) : null;
  /** the client address: trusted-proxy aware; the session binding hashes its canonical form (::ffff:a.b.c.d = a.b.c.d) */
  const clientIp = (req: IncomingMessage) => clientAddressOf(req, trusted);

  async function adminDo<T>(tenantId: string | null, fn: (c: pg.Client) => Promise<T>): Promise<T> {
    // BH-89: the listener is attached before connect(), so a lost connection rejects the query instead of ending the process
    const c = guardClient(new pg.Client({ connectionString: opts.adminUrl }), 'console-admin');
    await c.connect();
    try {
      await c.query('BEGIN');
      if (tenantId) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
      const r = await fn(c);
      await c.query('COMMIT');
      return r;
    } catch (e) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw e;
    } finally {
      await c.end();
    }
  }

  function credentialOf(req: IncomingMessage): Credential {
    const token = readCookie(req);
    if (!token) throw new ProblemError(401, 'AUTH_REQUIRED', 'no console session');
    return { kind: 'CONSOLE_SESSION', sessionToken: token, ip: clientIp(req), userAgent: String(req.headers['user-agent'] ?? '') };
  }

  /** Runs fn inside one gateway transaction, under the session's tier role. */
  async function session<T>(req: IncomingMessage, fn: (tx: GatewayTx, who: Who) => Promise<T>): Promise<T> {
    return withRequest(pool, credentialOf(req), 'CONSOLE', {}, async (tx) => {
      const role = TIER_ROLE[tx.ctx.effective_tier];
      if (!role) throw new ProblemError(403, 'TIER_INSUFFICIENT', 'no database role for this tier');
      await tx.client.query(`SET LOCAL ROLE ${role}`);
      const w = await tx.client.query<{ full_name: string; role: string; legal_name: string; solo_owner_mode: boolean }>(
        `SELECT u.full_name, u.role, t.legal_name, t.solo_owner_mode
           FROM ledger.users u JOIN ledger.tenants t ON t.id = u.tenant_id WHERE u.id = $1`,
        [tx.ctx.actor_user_id],
      );
      const r = w.rows[0];
      const who: Who = {
        userId: tx.ctx.actor_user_id, fullName: r?.full_name ?? '', role: r?.role ?? '', tenantName: r?.legal_name ?? '',
        environment: tx.ctx.environment, soloOwnerMode: r?.solo_owner_mode ?? false, effectiveTier: tx.ctx.effective_tier,
        csrf: csrfFor(readCookie(req) ?? ''),
      };
      return fn(tx, who);
    });
  }

  /** CSRF for state-changing POSTs: same-origin headers when the browser sends them, plus the HMAC form token. */
  function checkOrigin(req: IncomingMessage): void {
    const origin = req.headers.origin;
    if (origin !== undefined && origin !== `http://${req.headers.host}` && origin !== `https://${req.headers.host}`) {
      throw new ProblemError(403, 'CSRF_ORIGIN', 'cross-origin form post');
    }
    const site = req.headers['sec-fetch-site'];
    if (site !== undefined && site !== 'same-origin' && site !== 'none') throw new ProblemError(403, 'CSRF_ORIGIN', 'cross-site form post');
  }
  function checkCsrf(req: IncomingMessage, form: URLSearchParams): void {
    checkOrigin(req);
    const token = readCookie(req);
    const got = Buffer.from(form.get('csrf') ?? '', 'utf8');
    const want = Buffer.from(token ? csrfFor(token) : '', 'utf8');
    if (!token || got.length !== want.length || !timingSafeEqual(got, want)) throw new ProblemError(403, 'CSRF_TOKEN', 'missing or wrong CSRF token');
  }
  const csrfField = (req: IncomingMessage) => `<input type="hidden" name="csrf" value="${esc(csrfFor(readCookie(req) ?? ''))}">`;

  // ---------------------------------------------------------------- real login (OIDC + WebAuthn / TOTP)
  const real: RealLogin | null = opts.realLogin
    ? createRealLogin(opts.realLogin, {
      pool, render: (title, body) => renderPage(title, body, { dev }), send, redirect, readForm, checkOrigin, checkCsrf, csrfField,
      readCookie, clientIp, sessionCookie, cspWithScript: CSP_WITH_SCRIPT,
    })
    : null;

  // ---------------------------------------------------------------- DEV login stand-in
  async function insertSession(tenantId: string, environment: string, userId: string, mfa: 'WEBAUTHN' | 'TOTP', stepup: boolean, req: IncomingMessage) {
    // the DEV stand-in never opens (or re-opens on step-up) a session on a LIVE tenant, except the one opted-in tenant
    if (!devMayOpen(tenantId, environment)) throw new ProblemError(403, 'DEV_LOGIN_SANDBOX_ONLY', 'the DEV login opens SANDBOX tenants only');
    const token = randomBytes(32).toString('base64url');
    await adminDo(tenantId, (c) =>
      c.query(
        `INSERT INTO ledger.console_sessions (tenant_id, environment, user_id, session_token_hash, mfa_method, mfa_verified_at,
           stepup_method, stepup_verified_at, ip_hash, user_agent_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now(), $6, CASE WHEN $6::text IS NULL THEN NULL ELSE now() END, $7, $8, now() + interval '8 hours')`,
        [tenantId, environment, userId, sha256(token), mfa, stepup ? 'WEBAUTHN' : null, sha256(sessionBindingIp(clientIp(req))), sha256(String(req.headers['user-agent'] ?? ''))],
      ));
    return token;
  }
  /** revokes the session behind this cookie value (logout, login rotation); a gateway function, no admin URL needed */
  async function revokeSession(token: string | null): Promise<void> {
    if (!token) return;
    await pool.query('SELECT ledger.l6a_console_logout($1)', [sha256(token)]);
  }

  async function loginPage(res: ServerResponse): Promise<void> {
    const realHtml = real ? real.loginHtml() : '';
    if (!dev) {
      send(res, 200, renderPage('כניסה', realHtml || '<p>הכניסה האמיתית (OIDC + WebAuthn) לא הוגדרה בשרת הזה. ראו docs/console-login.md.</p>', { dev }));
      return;
    }
    const users = await adminDo(null, async (c) =>
      (await c.query<{ id: string; username: string; full_name: string; role: string; legal_name: string; environment: string }>(
        `SELECT u.id::text, u.username, u.full_name, u.role, t.legal_name, t.environment
           FROM ledger.users u JOIN ledger.tenants t ON t.id = u.tenant_id
          WHERE u.is_active AND NOT u.is_system AND (t.environment = 'SANDBOX' OR t.id = $1::uuid)
          ORDER BY t.legal_name, u.role, u.username LIMIT 300`,
        [devTenant],
      )).rows);
    const opts = users
      .map((u) => `<option value="${esc(u.id)}">${esc(u.legal_name)} [${esc(u.environment)}] — ${esc(u.full_name)} (${esc(u.role)}, ${esc(u.username)})</option>`)
      .join('');
    send(res, 200, renderPage('כניסת פיתוח (DEV)', `${realHtml}<form method="post" action="/login/dev">
<p><label>משתמש: <select name="user_id" required>${opts}</select></label></p>
<p><label>אימות: <select name="mfa"><option value="WEBAUTHN">WebAuthn (מדומה)</option><option value="TOTP">TOTP (מדומה)</option></select></label></p>
<p><button type="submit">כניסה (DEV)</button></p></form>`, { dev }));
  }

  async function devLogin(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!dev) throw new ProblemError(404, 'NOT_FOUND', 'no such route');
    checkOrigin(req);
    const form = await readForm(req);
    const userId = form.get('user_id') ?? '';
    const mfa = form.get('mfa') === 'TOTP' ? 'TOTP' : 'WEBAUTHN';
    if (!new RegExp(`^${UUID_RE}$`).test(userId)) throw new ProblemError(400, 'VALIDATION_FAILED', 'user_id');
    const u = await adminDo(null, async (c) =>
      (await c.query<{ tenant_id: string; environment: string }>(
        `SELECT u.tenant_id::text, t.environment FROM ledger.users u JOIN ledger.tenants t ON t.id = u.tenant_id
          WHERE u.id = $1 AND u.is_active AND NOT u.is_system`,
        [userId],
      )).rows[0]);
    if (!u) throw new ProblemError(404, 'NOT_FOUND', 'user');
    if (!devMayOpen(u.tenant_id, u.environment)) throw new ProblemError(403, 'DEV_LOGIN_SANDBOX_ONLY', 'the DEV login opens SANDBOX tenants only');
    await revokeSession(readCookie(req)); // session-ID rotation: a login never keeps an earlier token
    const token = await insertSession(u.tenant_id, u.environment, userId, mfa, false, req);
    redirect(res, '/', { 'set-cookie': sessionCookie(token) });
  }

  async function devStepUp(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!dev) throw new ProblemError(404, 'NOT_FOUND', 'no such route');
    const form = await readForm(req);
    checkCsrf(req, form);
    const ctx = await session(req, async (tx) => tx.ctx);
    await revokeSession(readCookie(req)); // step-up rotates the session id (spec 05 §1.1)
    const token = await insertSession(ctx.tenant_id, ctx.environment, ctx.actor_user_id, 'WEBAUTHN', true, req);
    const back = form.get('return') ?? '/approvals';
    redirect(res, /^\/approvals(\/review\/[0-9a-fA-F-]{36})?$/.test(back) ? back : '/approvals', { 'set-cookie': sessionCookie(token) });
  }

  // ---------------------------------------------------------------- screens
  async function home(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const who = await session(req, async (_tx, w) => w);
    send(res, 200, renderPage('ראשי', `<ul>
<li><a href="/approvals">9c — אישורים ממתינים</a></li>
<li><a href="/documents">הדפסת מסמכים (מקור והעתק PDF)</a></li>
<li><a href="/inventory/counts">ספירות מלאי והפרשים (סעיף 26)</a></li>
<li><a href="/reports">דוחות רו"ח (9 הדוחות של §6)</a></li>
</ul>
<h2>מסכים שטרם נבנו (DEFERRED)</h2>
<ul class="muted">
<li>9a — מפתחות API וסוכנים (הנפקה, החלפה, ביטול)</li>
<li>9b — יומן פעולות הסוכנים וחיפוש ביומן הביקורת</li>
<li>9d — תיבת חשבוניות ספק (מסך)</li>
<li>9e — Webhooks ותורי עבודה</li>
<li>9f — הגדרות עסק, משתמשים והתקשרויות רו"ח</li>
</ul>`, { dev, who }));
  }

  async function approvalsList(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const { who, rows } = await session(req, async (tx, w) => {
      const r = await tx.client.query<{ id: string; action_type: string; created_at: string; expires_at: string; requester: string | null; via: string; mine: boolean }>(
        `SELECT p.id::text, p.action_type, p.created_at::text, p.expires_at::text, u.full_name AS requester,
                p.requested_via_credential_kind AS via, p.requested_by = $1 AS mine
           FROM ledger.approval_previews p LEFT JOIN ledger.users u ON u.id = p.requested_by
          WHERE p.status = 'PENDING' AND p.expires_at > now()
          ORDER BY p.created_at`,
        [w.userId],
      );
      return { who: w, rows: r.rows };
    });
    const body = rows.length === 0
      ? '<p>אין אישורים ממתינים.</p>'
      : `<table><thead><tr><th scope="col">פעולה</th><th scope="col">ביקש/ה</th><th scope="col">ערוץ</th><th scope="col">נוצר</th><th scope="col">פג תוקף</th><th scope="col"></th></tr></thead><tbody>
${rows.map((p) => `<tr data-preview="${esc(p.id)}"><td>${esc(VALUES_HE[p.action_type] ?? p.action_type)}</td><td>${esc(p.requester ?? '')}${p.mine ? ' <span class="muted">(את/ה)</span>' : ''}</td><td>${esc(p.via)}</td>
<td><span dir="ltr">${esc(p.created_at)}</span></td><td><span dir="ltr">${esc(p.expires_at)}</span></td><td><a href="/approvals/review/${esc(p.id)}">לבדיקה ואישור</a></td></tr>`).join('\n')}
</tbody></table>`;
    send(res, 200, renderPage('אישורים ממתינים', body, { dev, who }));
  }

  /** The review screen shows ONLY the server-stored payload; query parameters (e.g. ?hash=) are ignored by design. */
  async function approvalReview(req: IncomingMessage, res: ServerResponse, previewId: string): Promise<void> {
    const { who, p, creator } = await session(req, async (tx, w) => {
      const r = await tx.client.query<{ id: string; action_type: string; target_id: string; target_revision: string; status: string; created_at: string; expires_at: string; payload_canonical: unknown; sha: string; requested_by: string; requester: string | null; via: string }>(
        `SELECT p.id::text, p.action_type, p.target_id::text, p.target_revision::text, p.status, p.created_at::text, p.expires_at::text,
                p.payload_canonical, encode(p.payload_sha256, 'hex') AS sha, p.requested_by::text, u.full_name AS requester,
                p.requested_via_credential_kind AS via
           FROM ledger.approval_previews p LEFT JOIN ledger.users u ON u.id = p.requested_by
          WHERE p.id = $1`,
        [previewId],
      );
      const row = r.rows[0];
      if (!row) throw new ProblemError(404, 'NOT_FOUND', 'approval preview');
      let creatorId: string | null = null;
      // the author the mint's DUAL-control check compares against (0097 / 0170 mint_approval_token)
      const creatorSql: Record<string, string> = {
        FINALIZE_DOCUMENT: `SELECT created_by::text AS c FROM ledger.documents WHERE id = $1`,
        MATCH_AR_PAYMENT: `SELECT d.created_by::text AS c FROM ledger.ar_payment_matches m
                             JOIN ledger.documents d ON d.tenant_id = m.tenant_id AND d.id = m.proposed_document_id WHERE m.id = $1`,
        POST_LOAN_DRAWDOWN: `SELECT created_by::text AS c FROM ledger.loans WHERE id = $1`,
      };
      if (creatorSql[row.action_type]) {
        await tx.client.query('SAVEPOINT doc_creator');
        try {
          creatorId = (await tx.client.query<{ c: string | null }>(creatorSql[row.action_type]!, [row.target_id])).rows[0]?.c ?? null;
          await tx.client.query('RELEASE SAVEPOINT doc_creator');
        } catch {
          await tx.client.query('ROLLBACK TO SAVEPOINT doc_creator');
        }
      }
      return { who: w, p: row, creator: creatorId };
    });
    const pending = p.status === 'PENDING';
    let expected: string;
    if (who.userId !== p.requested_by && who.userId !== creator) expected = MODE_HE.DUAL!;
    else if (who.soloOwnerMode && who.role === 'OWNER') expected = `${MODE_HE.SOLO_OWNER_STEPUP!} — נדרש אימות מוגבר מ־15 הדקות האחרונות`;
    else expected = 'יסורב: את/ה ביקשת או יצרת את השינוי, והעסק אינו מוגדר "בעלים יחיד"';
    const body = `<dl class="kv">
<dt>פעולה</dt><dd>${esc(VALUES_HE[p.action_type] ?? p.action_type)}</dd>
<dt>סטטוס</dt><dd>${esc(p.status)}</dd>
<dt>ביקש/ה</dt><dd>${esc(p.requester ?? '')} <span class="muted">(${esc(p.via)})</span></dd>
<dt>נוצר</dt><dd><span dir="ltr">${esc(p.created_at)}</span></dd>
<dt>פג תוקף</dt><dd><span dir="ltr">${esc(p.expires_at)}</span></dd>
<dt>טביעת התוכן (SHA-256)</dt><dd><code dir="ltr" data-payload-sha256="${esc(p.sha)}">${esc(p.sha)}</code></dd>
<dt>מצב האישור הצפוי</dt><dd data-expected-mode>${esc(expected)}</dd>
<dt>מדיניות העסק</dt><dd>${who.soloOwnerMode ? 'בעלים יחיד — אישור עצמי מותר לבעלים אחרי אימות מוגבר' : 'בקרה כפולה — מי שביקש או יצר אינו מאשר'}</dd>
</dl>
<h2>מה בדיוק מאושר (התוכן השמור בשרת)</h2>
<div class="payload">${renderPayloadHe(p.payload_canonical)}</div>
${pending ? `<form method="post" action="/approvals/review/${esc(p.id)}/approve">${csrfField(req)}
<input type="hidden" name="sha" value="${esc(p.sha)}">
<p><button type="submit">אישור</button></p></form>
${real ? real.stepUpForm(req, `/approvals/review/${p.id}`) : ''}
${dev ? `<form method="post" action="/stepup/dev">${csrfField(req)}<input type="hidden" name="return" value="/approvals/review/${esc(p.id)}">
<p><button type="submit">אימות מוגבר WebAuthn (DEV)</button></p></form>` : ''}` : '<p class="banner warn">התצוגה המקדימה אינה ממתינה עוד לאישור.</p>'}`;
    send(res, 200, renderPage('בדיקת אישור', body, { dev, who }));
  }

  async function approvalApprove(req: IncomingMessage, res: ServerResponse, previewId: string): Promise<void> {
    const form = await readForm(req);
    checkCsrf(req, form);
    let who: Who | null = null;
    try {
      const out = await session(req, async (tx, w) => {
        who = w;
        const r = await tx.client.query<{ sha: string }>(`SELECT encode(payload_sha256, 'hex') AS sha FROM ledger.approval_previews WHERE id = $1`, [previewId]);
        if (!r.rows[0]) throw new ProblemError(404, 'NOT_FOUND', 'approval preview');
        if (r.rows[0].sha !== (form.get('sha') ?? '')) throw new ProblemError(409, 'PAYLOAD_CHANGED', 'shown payload hash does not match the stored one');
        await tx.client.query('RESET ROLE'); // the mint is a GATEWAY operation: it runs as il_erp_gateway, not a tier role
        return (await tx.run(OPERATIONS.approval_mint, parseInput(OPERATIONS.approval_mint, { preview_id: previewId }))) as Record<string, string>;
      });
      send(res, 200, renderPage('אושר', `<p class="banner ok" data-approval-mode="${esc(out.approval_mode)}">האישור נרשם. מצב האישור: ${esc(MODE_HE[out.approval_mode ?? ''] ?? out.approval_mode)}.</p>
<dl class="kv"><dt>תוקף האישור עד</dt><dd><span dir="ltr">${esc(out.expires_at)}</span></dd></dl>
<p>הסוכן שביקש את הפעולה יקבל את האישור דרך preview_get ויבצע אותה. האישור חד־פעמי ונבדק שוב בעת הביצוע.</p>
<p><a href="/approvals">חזרה לאישורים ממתינים</a></p>`, { dev, who }));
    } catch (e) {
      const p = toProblemError(e);
      if (p.status === 401) throw p;
      const reason = MINT_REFUSAL_HE[p.code] ?? p.message;
      send(res, p.status, renderPage('האישור סורב', `<p class="banner err" data-refusal-code="${esc(p.code)}">${esc(reason)}</p>
<p class="muted"><code dir="ltr">${esc(p.code)}</code></p>
${real && (p.code === 'APPROVAL_MFA_INSUFFICIENT' || p.code === 'APPROVAL_DUAL_CONTROL_VIOLATION') ? real.stepUpForm(req, `/approvals/review/${previewId}`) : ''}
${dev && p.code === 'APPROVAL_MFA_INSUFFICIENT' || dev && p.code === 'APPROVAL_DUAL_CONTROL_VIOLATION' ? `<form method="post" action="/stepup/dev">${csrfField(req)}<input type="hidden" name="return" value="/approvals/review/${esc(previewId)}"><button type="submit">אימות מוגבר WebAuthn (DEV)</button></form>` : ''}
<p><a href="/approvals">חזרה</a></p>`, { dev, who }));
    }
  }

  async function reportsList(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const { who, allowed } = await session(req, async (tx, w) => ({
      who: w,
      allowed: (await tx.client.query<{ ok: boolean }>(`SELECT ledger.cpa_report_gate(current_user::text) AS ok`)).rows[0]?.ok === true,
    }));
    const body = allowed
      ? `<ol>${[...new Set(REPORTS.map((r) => r.reportNo))].map((n) => `<li value="${n}">${REPORTS.filter((r) => r.reportNo === n)
          .map((r) => `<a href="/reports/${esc(r.view)}">${esc(r.titleHe)}</a>`).join(' · ')}</li>`).join('\n')}</ol>`
      : '<p class="banner err">אין התקשרות רו"ח פעילה הכוללת דוחות (REPORTS). לא מוצגים נתונים.</p>';
    send(res, allowed ? 200 : 403, renderPage('דוחות רו"ח', body, { dev, who }));
  }

  async function reportView(req: IncomingMessage, res: ServerResponse, view: string, q: URLSearchParams): Promise<void> {
    const def = REPORT_BY_VIEW.get(view);
    if (!def) throw new ProblemError(404, 'NOT_FOUND', 'no such report');
    const dateRe = /^\d{4}-\d{2}-\d{2}$/;
    const pf = q.get('pf');
    const pt = q.get('pt');
    const pcIn = q.get('pc');
    if ((pf && !dateRe.test(pf)) || (pt && !dateRe.test(pt))) throw new ProblemError(400, 'VALIDATION_FAILED', 'pf / pt must be YYYY-MM-DD');
    // one output = one (period_from, period_to) partition, and one fiscal period (pc) for the per-period views (BH-43)
    if (!pf !== !pt) throw new ProblemError(400, 'VALIDATION_FAILED', 'give both pf and pt, or neither');
    const byPc = outputByPeriodCode(def);
    if (pcIn !== null && (!byPc || !pf || !PERIOD_CODE_RE.test(pcIn))) {
      throw new ProblemError(400, 'VALIDATION_FAILED', 'pc is a period code YYYY-NN of a per-period report, given with pf and pt');
    }
    const result = await session(req, async (tx, w) => {
      const ok = (await tx.client.query<{ ok: boolean }>(`SELECT ledger.cpa_report_gate(current_user::text) AS ok`)).rows[0]?.ok === true;
      if (!ok) return { who: w, denied: true as const };
      const raw = { getTypeParser: () => (v: string) => v };
      // identifiers come only from the fixed REPORTS list above (REPORT_BY_VIEW), never from the request
      const periods = (await tx.client.query<OutputKey & { n: string }>({ text: outputKeysSql(def, 120), types: raw })).rows;
      let sel: OutputKey | null = pf && pt ? { pf, pt, pc: byPc ? pcIn : null } : periods[0] ?? null;
      if (sel && byPc && sel.pc === null) {
        // dates without a period code: the last fiscal period of those dates (period 14 before 13), never both
        const last = (await tx.client.query<{ pc: string | null }>({
          text: `SELECT max(period_code::text) AS pc FROM ledger.${def.view} WHERE period_from = $1::date AND period_to = $2::date`,
          values: [sel.pf, sel.pt], types: raw,
        })).rows[0]?.pc ?? null;
        sel = { ...sel, pc: last };
      }
      // a per-period view with no period code for those dates has no rows there: read nothing rather than merge periods
      const r = sel && (!byPc || sel.pc !== null)
        ? await tx.client.query({ ...outputRowsQuery(def, sel), types: raw, rowMode: 'array' })
        : { rows: [], fields: [] as Array<{ name: string; dataTypeID: number }> };
      const boolCols = new Set(r.fields.filter((f) => f.dataTypeID === 16).map((f) => f.name));
      const rows: ReportRow[] = (r.rows as unknown as Array<Array<string | null>>).map((arr) => {
        const o: ReportRow = {};
        r.fields.forEach((f, i) => {
          const v = arr[i] ?? null;
          o[f.name] = boolCols.has(f.name) && v !== null ? (v === 't' ? 'true' : 'false') : v;
        });
        return o;
      });
      const h = (await tx.client.query<{ legal_name: string; vat_id: string; gen: string; today: string }>(
        `SELECT legal_name, vat_id, to_char(now() AT TIME ZONE 'Asia/Jerusalem', 'DD/MM/YYYY HH24:MI') || ' (Asia/Jerusalem)' AS gen,
                (now() AT TIME ZONE 'Asia/Jerusalem')::date::text AS today
           FROM ledger.tenants WHERE id = ledger.current_tenant_id()`,
      )).rows[0];
      return { who: w, denied: false as const, periods, sel, rows, h };
    });
    if (result.denied) {
      send(res, 403, renderPage(def.titleHe, '<p class="banner err">אין התקשרות רו"ח פעילה הכוללת דוחות (REPORTS). לא מוצגים נתונים.</p>', { dev, who: result.who }));
      return;
    }
    const { periods, sel, rows, h, who } = result;
    const unmapped = rows.some((r) => r.mapping_status === 'FORM_6111_UNMAPPED_ACCOUNT');
    const pcnMismatch = rows.some((r) => r.gl_gate_status === 'PCN874_GL_MISMATCH');
    const banners = [
      unmapped ? '<p class="banner err" data-gate="FORM_6111_UNMAPPED_ACCOUNT">יש חשבונות שלא מופו לקוד 6111. הדוח אינו ניתן להגשה עד שימופו.</p>' : '',
      pcnMismatch ? '<p class="banner err" data-gate="PCN874_GL_MISMATCH">סכומי המע"מ לפי המסמכים אינם שווים לחשבונות המע"מ בספרים (נדרש הפרש 0.00 ₪). אין להגיש PCN874.</p>' : '',
    ].join('');
    const periodLinks = periods.length > 1
      ? `<p>תקופות: ${periods.map((p) => `<a href="/reports/${esc(def.view)}?pf=${esc(p.pf)}&amp;pt=${esc(p.pt)}${p.pc !== null ? `&amp;pc=${esc(p.pc)}` : ''}"><span dir="ltr">${esc(outputLabel(p))}</span></a>`).join(' · ')}</p>`
      : '';
    const html = renderReport(def, rows, {
      taxpayerName: h?.legal_name ?? '', taxpayerVatId: h?.vat_id ?? '', periodFrom: sel?.pf ?? h?.today ?? '', periodTo: sel?.pt ?? h?.today ?? '',
      generatedAtIl: h?.gen ?? '',
    });
    send(res, unmapped || pcnMismatch ? 422 : 200, renderPage(def.titleHe, `${banners}${periodLinks}${html}`, { dev, who }));
  }

  async function documentsList(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const { who, rows } = await session(req, async (tx, w) => {
      const r = await tx.client.query<{
        id: string;
        doc_type: string;
        doc_no: string | null;
        doc_date: string;
        status: string;
        snapshot_name: string | null;
        total_inc_vat_agorot: string;
        original_claimed: boolean;
      }>(
        `SELECT d.id::text, TRIM(d.doc_type)::text AS doc_type, d.doc_no, d.doc_date::text AS doc_date,
                d.status, d.snapshot_name, d.total_inc_vat_agorot::text AS total_inc_vat_agorot,
                EXISTS (
                  SELECT 1 FROM ledger.document_signatures s
                   WHERE s.tenant_id = d.tenant_id AND s.document_id = d.id
                ) AS original_claimed
           FROM ledger.documents d
          ORDER BY d.created_at DESC
          LIMIT 100`,
      );
      return { who: w, rows: r.rows };
    });
    const body = rows.length === 0
      ? '<p>אין מסמכים להצגה.</p>'
      : `<table><thead><tr><th scope="col">מס׳ מסמך</th><th scope="col">סוג מסמך</th><th scope="col">תאריך</th><th scope="col">לקוח / ספק</th><th scope="col">סטטוס</th><th scope="col">סה"כ</th><th scope="col">מעמד הדפסה</th><th scope="col">הדפסה</th></tr></thead><tbody>
${rows.map((d) => {
  const titleHe = getStatutoryDocumentTitleHe(d.doc_type);
  const copyState = d.status === 'DRAFT' || d.status === 'PENDING_SHAAM'
    ? 'טיוטה'
    : d.original_claimed
      ? 'העתק (מקור כבר הופק)'
      : 'מקור (טרם הודפס)';
  const btnLabel = d.status === 'DRAFT' || d.status === 'PENDING_SHAAM'
    ? 'הדפסת טיוטה (PDF)'
    : d.original_claimed
      ? 'הדפסת העתק (PDF)'
      : 'הדפסת מקור (PDF)';
  return `<tr data-document="${esc(d.id)}"><td><span dir="ltr">${esc(d.doc_no ?? 'טיוטה')}</span></td><td>${esc(titleHe)} (<span dir="ltr">${esc(d.doc_type)}</span>)</td><td><span dir="ltr">${esc(d.doc_date)}</span></td><td>${esc(d.snapshot_name ?? '')}</td><td>${esc(d.status)}</td><td class="num"><span dir="ltr">${esc(shekels(d.total_inc_vat_agorot))}</span></td><td>${esc(copyState)}</td><td><form method="post" action="/documents/${esc(d.id)}/print">${csrfField(req)}<button type="submit">${esc(btnLabel)}</button></form></td></tr>`;
}).join('\n')}
</tbody></table>`;
    send(res, 200, renderPage('הדפסת מסמכים', body, { dev, who }));
  }

  async function documentPrintPdf(req: IncomingMessage, res: ServerResponse, docId: string): Promise<void> {
    const form = await readForm(req);
    checkCsrf(req, form);
    const { meta, pdfBytes } = await session(req, async (tx) =>
      printDocumentPdfBuffer(tx.client, tx.ctx, { document_id: docId }),
    );
    res.writeHead(200, {
      'content-type': 'application/pdf',
      'content-disposition': `inline; filename="${meta.filename}"`,
      'x-copy-status': meta.copy_status,
      'x-content-type-options': 'nosniff',
      'cache-control': 'no-store',
    });
    res.end(pdfBytes);
  }

  async function inventoryCountsList(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const { who, rows } = await session(req, async (tx, w) => {
      const r = await tx.client.query<{
        id: string;
        count_no: string;
        count_kind: string;
        count_date: string;
        balance_sheet_date: string;
        status: string;
        warehouse_name: string | null;
        counter_name: string | null;
        verifier_name: string | null;
        line_count: string;
        variance_lines: string;
        variance_value_agorot: string;
      }>(
        `SELECT sc.id::text, sc.count_no, sc.count_kind, sc.count_date::text, sc.balance_sheet_date::text, sc.status,
                wh.warehouse_name, cu.full_name AS counter_name, vu.full_name AS verifier_name,
                (SELECT count(*)::text FROM ledger.stock_count_lines l
                  WHERE l.tenant_id = sc.tenant_id AND l.stock_count_id = sc.id) AS line_count,
                (SELECT count(*) FILTER (WHERE r.ownership_kind = 'OWNED' AND r.variance_qty_scaled4 <> 0)::text
                   FROM ledger.stock_count_reconciliations r
                  WHERE r.tenant_id = sc.tenant_id AND r.stock_count_id = sc.id) AS variance_lines,
                (SELECT COALESCE(sum(r.variance_value_agorot) FILTER (WHERE r.ownership_kind = 'OWNED'), 0)::text
                   FROM ledger.stock_count_reconciliations r
                  WHERE r.tenant_id = sc.tenant_id AND r.stock_count_id = sc.id) AS variance_value_agorot
           FROM ledger.stock_counts sc
           LEFT JOIN ledger.warehouses wh ON wh.tenant_id = sc.tenant_id AND wh.id = sc.warehouse_id
           LEFT JOIN ledger.users cu ON cu.tenant_id = sc.tenant_id AND cu.id = sc.counted_by
           LEFT JOIN ledger.users vu ON vu.tenant_id = sc.tenant_id AND vu.id = sc.verified_by
          ORDER BY sc.count_date DESC, sc.created_at DESC
          LIMIT 100`,
      );
      return { who: w, rows: r.rows };
    });
    const body = rows.length === 0
      ? '<p>אין ספירות מלאי להצגה.</p>'
      : `<table><thead><tr><th scope="col">מס׳ ספירה</th><th scope="col">סוג</th><th scope="col">תאריך ספירה</th><th scope="col">מחסן</th><th scope="col">סטטוס</th><th scope="col">שורות שנספרו</th><th scope="col">שורות הפרש</th><th scope="col">שווי הפרש (₪)</th><th scope="col">סופר / מאמת</th></tr></thead><tbody>
${rows.map((sc) => `<tr data-stock-count="${esc(sc.id)}"><td><span dir="ltr">${esc(sc.count_no)}</span></td><td><span dir="ltr">${esc(sc.count_kind)}</span></td><td><span dir="ltr">${esc(sc.count_date)}</span></td><td>${esc(sc.warehouse_name ?? '')}</td><td><span dir="ltr">${esc(sc.status)}</span></td><td class="num"><span dir="ltr">${esc(sc.line_count)}</span></td><td class="num"><span dir="ltr">${esc(sc.variance_lines)}</span></td><td class="num"><span dir="ltr">${esc(shekels(sc.variance_value_agorot))}</span></td><td>${esc(sc.counter_name ?? '')}${sc.verifier_name ? ` / ${esc(sc.verifier_name)}` : ''}</td></tr>`).join('\n')}
</tbody></table>`;
    send(res, 200, renderPage('ספירות מלאי', body, { dev, who }));
  }

  async function crmOverview(req: IncomingMessage, res: ServerResponse): Promise<void> {
    interface ContactRow {
      id: string;
      customer_name: string;
      territory_code: string;
      contact_role: string;
      full_name: string;
      phone_e164: string | null;
      whatsapp_e164: string | null;
      email_norm: string | null;
      is_primary: boolean;
      is_billing_recipient: boolean;
    }
    interface TaskRow {
      id: string;
      customer_name: string | null;
      case_no: string | null;
      title: string;
      status: string;
      priority: string;
      due_date: string | null;
      assigned_user_name: string;
    }
    interface PromiseRow {
      id: string;
      promised_amount_agorot: number;
      promised_date: string;
      expected_payment_method: string | null;
      status: string;
      actual_paid_agorot: number;
      notes: string | null;
    }
    interface CaseRow {
      id: string;
      case_no: string;
      customer_name: string;
      territory_code: string;
      trigger_reason: string;
      status: string;
      priority: string;
      assigned_user_name: string;
      current_overdue_agorot: number;
      dunning_stage: number;
      promises: PromiseRow[];
    }

    const { who, contacts, tasks, cases } = await session(req, async (tx, w) => {
      const cRes = await tx.client.query<{ r: { rows: ContactRow[] } }>(
        `SELECT crm.gw_crm_contacts_list($1::jsonb) AS r`,
        [JSON.stringify({ is_active: true, limit: 100 })],
      );
      const tRes = await tx.client.query<{ r: { rows: TaskRow[] } }>(
        `SELECT crm.gw_crm_tasks_list($1::jsonb) AS r`,
        [JSON.stringify({ limit: 100 })],
      );
      const colRes = await tx.client.query<{ r: { cases: CaseRow[] } }>(
        `SELECT crm.gw_crm_collections_list($1::jsonb) AS r`,
        [JSON.stringify({ limit: 100 })],
      );
      const openTasks = (tRes.rows[0]?.r.rows ?? []).filter(
        (t) => t.status === 'OPEN' || t.status === 'IN_PROGRESS',
      );
      const openCases = (colRes.rows[0]?.r.cases ?? []).filter(
        (cc) => cc.status !== 'RESOLVED_PAID' && cc.status !== 'WRITTEN_OFF_CLOSED',
      );
      return {
        who: w,
        contacts: cRes.rows[0]?.r.rows ?? [],
        tasks: openTasks,
        cases: openCases,
      };
    });

    const contactsHtml = contacts.length === 0
      ? '<p>אין אנשי קשר פעילים להצגה.</p>'
      : `<table><thead><tr><th scope="col">שם איש קשר</th><th scope="col">לקוח</th><th scope="col">תפקיד</th><th scope="col">אזור</th><th scope="col">טלפון / WhatsApp</th><th scope="col">דוא"ל</th><th scope="col">סיווג</th></tr></thead><tbody>
${contacts.map((ct) => `<tr data-crm-contact="${esc(ct.id)}"><td>${esc(ct.full_name)}</td><td>${esc(ct.customer_name)}</td><td><span dir="ltr">${esc(ct.contact_role)}</span></td><td><span dir="ltr">${esc(ct.territory_code)}</span></td><td><span dir="ltr">${esc(ct.phone_e164 ?? ct.whatsapp_e164 ?? '')}</span></td><td><span dir="ltr">${esc(ct.email_norm ?? '')}</span></td><td>${ct.is_primary ? 'ראשי' : ''}${ct.is_primary && ct.is_billing_recipient ? ' · ' : ''}${ct.is_billing_recipient ? 'חיוב' : ''}</td></tr>`).join('\n')}
</tbody></table>`;

    const tasksHtml = tasks.length === 0
      ? '<p>אין משימות פתוחות להצגה.</p>'
      : `<table><thead><tr><th scope="col">משימה</th><th scope="col">לקוח</th><th scope="col">תיק גבייה</th><th scope="col">סטטוס</th><th scope="col">עדיפות</th><th scope="col">תאריך יעד</th><th scope="col">אחראי</th></tr></thead><tbody>
${tasks.map((t) => `<tr data-crm-task="${esc(t.id)}"><td>${esc(t.title)}</td><td>${esc(t.customer_name ?? '')}</td><td><span dir="ltr">${esc(t.case_no ?? '')}</span></td><td><span dir="ltr">${esc(t.status)}</span></td><td><span dir="ltr">${esc(t.priority)}</span></td><td><span dir="ltr">${esc(t.due_date ?? '')}</span></td><td>${esc(t.assigned_user_name)}</td></tr>`).join('\n')}
</tbody></table>`;

    const casesHtml = cases.length === 0
      ? '<p>אין תיקי גבייה פתוחים להצגה.</p>'
      : `<table><thead><tr><th scope="col">מס׳ תיק</th><th scope="col">לקוח</th><th scope="col">אזור</th><th scope="col">סטטוס</th><th scope="col">עדיפות</th><th scope="col">פיגור נוכחי (₪)</th><th scope="col">שלב תזכורת</th><th scope="col">הבטחות תשלום</th></tr></thead><tbody>
${cases.map((cc) => {
  const promisesText = cc.promises.length === 0
    ? '<span class="muted">ללא הבטחות</span>'
    : cc.promises
        .map(
          (pr) =>
            `<div data-crm-promise="${esc(pr.id)}"><span dir="ltr">${esc(pr.promised_date)}</span> · <span dir="ltr">${esc(shekels(String(pr.promised_amount_agorot)))}</span> ₪ (<span dir="ltr">${esc(pr.status)}</span>)</div>`,
        )
        .join('');
  return `<tr data-crm-case="${esc(cc.id)}"><td><span dir="ltr">${esc(cc.case_no)}</span></td><td>${esc(cc.customer_name)}</td><td><span dir="ltr">${esc(cc.territory_code)}</span></td><td><span dir="ltr">${esc(cc.status)}</span></td><td><span dir="ltr">${esc(cc.priority)}</span></td><td class="num"><span dir="ltr">${esc(shekels(String(cc.current_overdue_agorot)))}</span></td><td class="num"><span dir="ltr">${esc(String(cc.dunning_stage))}</span></td><td>${promisesText}</td></tr>`;
}).join('\n')}
</tbody></table>`;

    const body = `<section><h2>אנשי קשר פעילים</h2>${contactsHtml}</section>
<section><h2>משימות פתוחות</h2>${tasksHtml}</section>
<section><h2>תיקי גבייה והבטחות תשלום</h2>${casesHtml}</section>`;
    send(res, 200, renderPage('CRM וגבייה', body, { dev, who }));
  }

  async function logout(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const form = await readForm(req);
    checkCsrf(req, form);
    await revokeSession(readCookie(req));
    redirect(res, '/login', { 'set-cookie': CLEAR_COOKIE });
  }

  // ---------------------------------------------------------------- dispatch
  const reviewRe = new RegExp(`^/approvals/review/${UUID_RE}$`);
  const approveRe = new RegExp(`^/approvals/review/${UUID_RE}/approve$`);
  const docPrintRe = new RegExp(`^/documents/${UUID_RE}/print$`);
  const reportRe = /^\/reports\/([a-z0-9_]{1,63})$/;

  return createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', 'http://console.invalid');
      const path = url.pathname;
      const m = req.method ?? 'GET';
      try {
        // spec 05 §1.1: the console is session-cookie only; API keys (AGENT / INTEGRATION) are refused outright
        if (req.headers.authorization !== undefined) {
          throw new ProblemError(403, 'CHANNEL_FORBIDDEN', 'the console accepts only a console session cookie, never an API key');
        }
        let mm: RegExpExecArray | null;
        if (m === 'GET' && path === '/login') return await loginPage(res);
        if (m === 'POST' && path === '/login/dev') return await devLogin(req, res);
        if (m === 'POST' && path === '/stepup/dev') return await devStepUp(req, res);
        if (m === 'POST' && path === '/logout') return await logout(req, res);
        if (real && (await real.handle(req, res, path, m, url.searchParams))) return;
        if (m === 'GET' && path === '/') return await home(req, res);
        if (m === 'GET' && path === '/approvals') return await approvalsList(req, res);
        if (m === 'GET' && (mm = reviewRe.exec(path))) return await approvalReview(req, res, mm[1]!.toLowerCase());
        if (m === 'POST' && (mm = approveRe.exec(path))) return await approvalApprove(req, res, mm[1]!.toLowerCase());
        if (m === 'GET' && path === '/documents') return await documentsList(req, res);
        if (m === 'POST' && (mm = docPrintRe.exec(path))) return await documentPrintPdf(req, res, mm[1]!.toLowerCase());
        if (m === 'GET' && path === '/inventory/counts') return await inventoryCountsList(req, res);
        if (m === 'GET' && path === '/crm') return await crmOverview(req, res);
        if (m === 'GET' && path === '/reports') return await reportsList(req, res);
        if (m === 'GET' && (mm = reportRe.exec(path))) return await reportView(req, res, mm[1]!, url.searchParams);
        throw new ProblemError(404, 'NOT_FOUND', 'no such route');
      } catch (e) {
        const p = toProblemError(e);
        if (p.status === 401 && m === 'GET') {
          redirect(res, '/login', readCookie(req) ? { 'set-cookie': CLEAR_COOKIE } : {});
          return;
        }
        send(res, p.status, renderPage('שגיאה', `<p class="banner err" data-error-code="${esc(p.code)}">${esc(p.code)}: ${esc(p.message)}</p><p><a href="/">לראשי</a></p>`, { dev }));
      }
    })();
  });
}
