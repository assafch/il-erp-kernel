// Real console login (06-iam spec §1.2, spec 05 §1.1): OIDC Authorization Code + PKCE, then WebAuthn (or TOTP) against
// the kernel's lane-A functions; WebAuthn / TOTP step-up before an approval mint; the one-time owner binding.
//
// Trust boundary. This module verifies the id_token (src/layer6/a-identity/oidc-rp.ts) and the WebAuthn signature
// (webauthn.ts, with the credential key the DB stores) and hands the DB only verified facts, exactly like lane A's
// IdentityService: (issuer, subject) -> ledger.l6a_login_begin; (credential id, signed counter) ->
// ledger.l6a_login_complete_webauthn; a matched TOTP timestep -> ledger.l6a_login_complete_totp. The DB owns the
// single-use challenges, the counter clone rule, TOTP replay, locks, and the session row.
//
// Browser state. The session cookie is SameSite=Strict, so it never rides the IdP's cross-site redirect back. The login
// transaction (state, nonce, PKCE verifier, then the WebAuthn challenge) lives here in memory and is found by a separate
// short-lived cookie __Host-il_erp_login (SameSite=Lax, 10 min). Every step takes the transaction out of the map (single
// use) and a new one gets a new id. Several console instances need sticky routing or a shared store (INTEGRATION NEEDED).
//
// JavaScript. WebAuthn needs navigator.credentials, so the login / step-up / binding pages carry ONE static inline
// script, allowed by its SHA-256 in the CSP (script-src 'sha256-...'); every other page keeps "no script". The script
// reads the challenge from data- attributes and submits a hidden form: no fetch, no connect-src.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import pg from 'pg';
import { z } from 'zod';
import { ProblemError, toProblemError } from '../../../src/layer5/errors.js';
import { type Credential, parseInput, sessionBindingIp, withRequest } from '../../../src/layer5/gateway.js';
import type { Operation } from '../../../src/layer5/operations.js';
import { guardClient } from '../../../src/layer5/pool-client-guard.js';
import { FixedWindowLimiter } from '../../../src/layer6/a-identity/http.js';
import { OidcError, type OidcRelyingParty, type VerifiedIdToken } from '../../../src/layer6/a-identity/oidc-rp.js';
import { IDENTITY_OPERATIONS } from '../../../src/layer6/a-identity/routes.js';
import { matchTotp, type MfaSecretsKeyring } from '../../../src/layer6/a-identity/verifiers.js';
import { verifyWebAuthnAssertion, verifyWebAuthnRegistration, WebAuthnError } from '../../../src/layer6/a-identity/webauthn.js';
import { recordLoginFailure } from '../../../src/layer6/c-security/security-events.js';
import { esc } from './format.js';

export interface RealLoginOptions {
  /** the OIDC relying party (issuer, client id / secret, redirect URI) */
  oidc: OidcRelyingParty;
  /** the tenant this console serves; ledger.l6a_login_begin maps (issuer, subject) to the user of THIS tenant */
  tenantId: string;
  environment: 'LIVE' | 'SANDBOX';
  /** WebAuthn RP ID (a registrable domain of the origin, e.g. console.example.com) */
  rpId: string;
  /** exact browser origin, e.g. https://console.example.com */
  origin: string;
  /** shown by the authenticator at registration */
  rpName?: string;
  /** MFA_SECRETS keyring for TOTP (login and step-up). Absent: TOTP is off. */
  keyring?: MfaSecretsKeyring | null;
  /**
   * One-time owner binding (off by default). Binds a real OIDC identity and a WebAuthn key to the existing OWNER user
   * that the loader created without OIDC (ledger.l6a_migrate_legacy_user_to_oidc, run as il_erp_vendor_admin over
   * adminUrl). The DB refuses a second binding (L6A_ALREADY_BOUND).
   */
  ownerBind?: { userId: string; code: string; adminUrl: string } | null;
  /** pre-auth requests per client address per window. Default 30 per minute. */
  rateLimit?: { max: number; windowMs: number };
  now?: () => number;
}

export interface LoginDeps {
  pool: pg.Pool;
  render: (title: string, body: string) => string;
  send: (res: ServerResponse, status: number, html: string, headers?: Record<string, string | string[]>) => void;
  redirect: (res: ServerResponse, location: string, headers?: Record<string, string | string[]>) => void;
  readForm: (req: IncomingMessage) => Promise<URLSearchParams>;
  checkOrigin: (req: IncomingMessage) => void;
  checkCsrf: (req: IncomingMessage, form: URLSearchParams) => void;
  csrfField: (req: IncomingMessage) => string;
  readCookie: (req: IncomingMessage) => string | null;
  clientIp: (req: IncomingMessage) => string;
  sessionCookie: (token: string) => string;
  /** the page CSP plus the WebAuthn script hash */
  cspWithScript: string;
}

// ------------------------------------------------------------------------------------------------ the one script
export const WEBAUTHN_SCRIPT = `(()=>{const f=document.querySelector('form[data-webauthn]');if(!f)return;const d=f.dataset;`
  + `const u2b=s=>{s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';return Uint8Array.from(atob(s),c=>c.charCodeAt(0))};`
  + `const b2u=b=>{let s='';new Uint8Array(b).forEach(x=>{s+=String.fromCharCode(x)});return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'')};`
  + `const set=(n,v)=>{f.elements.namedItem(n).value=v};`
  + `document.getElementById('webauthn-go').addEventListener('click',async()=>{try{let c;`
  + `if(d.webauthn==='get'){c=await navigator.credentials.get({publicKey:{challenge:u2b(d.challenge),rpId:d.rpId,userVerification:'required',timeout:120000,`
  + `allowCredentials:(d.allow||'').split(',').filter(Boolean).map(i=>({type:'public-key',id:u2b(i)}))}});`
  + `set('authenticator_data',b2u(c.response.authenticatorData));set('signature',b2u(c.response.signature));}`
  + `else{c=await navigator.credentials.create({publicKey:{challenge:u2b(d.challenge),rp:{id:d.rpId,name:d.rpName},`
  + `user:{id:u2b(d.userId),name:d.userName,displayName:d.userName},pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],`
  + `authenticatorSelection:{userVerification:'required',residentKey:'preferred'},attestation:'none',timeout:120000}});`
  + `set('attestation_object',b2u(c.response.attestationObject));}`
  + `set('credential_id',b2u(c.rawId));set('client_data_json',b2u(c.response.clientDataJSON));f.submit();}`
  + `catch(e){const p=document.getElementById('webauthn-error');p.hidden=false;p.textContent='האימות לא הושלם: '+(e&&e.name?e.name:'שגיאה');}});})();`;
export const WEBAUTHN_SCRIPT_HASH = createHash('sha256').update(WEBAUTHN_SCRIPT, 'utf8').digest('base64');

// ------------------------------------------------------------------------------------------------ console-only ops (0490)
const consoleOp = (name: string, proc: string, argTypes: string[], input: z.ZodObject, toArgs: Operation['toArgs']): Operation => ({
  name, description: `console login: ${name}`, proc, argTypes, roleKind: 'TIER', write: false, mcp: false, consoleOnly: true,
  touches: ['ledger.user_mfa_factors', 'ledger.console_sessions'], input, toArgs,
});
const b64 = () => z.string().regex(/^[A-Za-z0-9_-]+={0,2}$/).max(4096);
export const CONSOLE_LOGIN_OPERATIONS = {
  stepup_totp_factors: consoleOp('identity_stepup_totp_factors', 'ledger.l6a_stepup_totp_factors', [], z.object({}).strict(), () => []),
  stepup_complete_totp: consoleOp('identity_stepup_complete_totp', 'ledger.l6a_stepup_complete_totp', ['uuid', 'bigint'],
    z.object({ factor_id: z.uuid(), matched_timestep: z.int().nullable() }).strict(), (i) => [i.factor_id, i.matched_timestep]),
  session_rotate: consoleOp('identity_session_rotate', 'ledger.l6a_console_session_rotate', ['bytea'],
    z.object({ new_token_hash: b64() }).strict(), (i) => [Buffer.from(i.new_token_hash as string, 'base64url')]),
};

// ------------------------------------------------------------------------------------------------ helpers
export const LOGIN_COOKIE = '__Host-il_erp_login';
const TX_TTL_MS = 10 * 60_000;
const STEPUP_TTL_MS = 3 * 60_000;
const txCookie = (id: string) => `${LOGIN_COOKIE}=${id}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`;
const CLEAR_TX = `${LOGIN_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest();
const b64u = (b: Buffer) => b.toString('base64url');
const newToken = () => b64u(randomBytes(32));
const ctEq = (a: string, b: string) => {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
};
const uuidBytes = (u: string) => Buffer.from(u.replace(/-/g, ''), 'hex');

interface Factor {
  factor_id: string;
  factor_kind: string;
  credential_id: string | null;
  totp_secret_enc: string | null;
  totp_key_version: number | null;
}
interface LoginTx {
  id: string;
  purpose: 'LOGIN' | 'BIND';
  stage: 'BIND_READY' | 'AUTH' | 'MFA' | 'ENROLL';
  at: number;
  state?: string;
  nonce?: string;
  verifier?: string;
  challenge?: Buffer;
  factors?: Factor[];
  claims?: VerifiedIdToken;
}
interface PendingStepUp {
  challenge: Buffer;
  at: number;
  ret: string;
}

function readNamedCookie(req: IncomingMessage, name: string): string | null {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const c = part.trim();
    if (c.startsWith(`${name}=`)) {
      const v = c.slice(name.length + 1);
      return /^[A-Za-z0-9_-]{16,128}$/.test(v) ? v : null;
    }
  }
  return null;
}

const safeReturn = (r: string | null | undefined) => (r && /^\/approvals(\/review\/[0-9a-fA-F-]{36})?$/.test(r) ? r : '/approvals');

const REFUSAL_HE: Record<string, string> = {
  OIDC_STATE: 'בקשת הכניסה אינה תואמת לדפדפן הזה (state). יש להתחיל את הכניסה מחדש.',
  OIDC_NONCE: 'אסימון הזהות אינו שייך לכניסה הזאת (nonce).',
  OIDC_ISSUER: 'אסימון הזהות הונפק על ידי ספק זהות אחר.',
  OIDC_AUDIENCE: 'אסימון הזהות לא הונפק לקונסולה הזאת.',
  OIDC_EXPIRED: 'אסימון הזהות פג תוקף.',
  OIDC_SIGNATURE: 'החתימה על אסימון הזהות אינה תקינה.',
  AUTH_INVALID: 'אין משתמש פעיל לזהות הזאת בעסק הזה.',
  L6A_AUTH_LOCKED: 'יותר מדי ניסיונות כושלים. הכניסה נעולה לזמן קצר.',
  MFA_CLONE_DETECTED: 'מונה החתימות של המפתח ירד: ייתכן שהמפתח שוכפל. המפתח בוטל.',
  LOGIN_TX_MISSING: 'פג הזמן של בקשת הכניסה, או שכבר נעשה בה שימוש. יש להתחיל מחדש.',
};

// ------------------------------------------------------------------------------------------------ factory
export function createRealLogin(o: RealLoginOptions, d: LoginDeps) {
  if (!/^https:\/\//.test(o.origin)) throw new Error('console real login: origin must be https://');
  if (!/^[a-z0-9.-]+$/.test(o.rpId)) throw new Error('console real login: rpId must be a host name');
  const now = o.now ?? Date.now;
  const limiter = new FixedWindowLimiter(o.rateLimit?.max ?? 30, o.rateLimit?.windowMs ?? 60_000, now);
  const txs = new Map<string, LoginTx>();
  const stepups = new Map<string, PendingStepUp>();
  const seenNonces = new Map<string, number>();
  let bindAttempts = 0;
  let bindDone = false;
  const pool = d.pool;

  const sweep = () => {
    const t = now();
    for (const [k, v] of txs) if (t - v.at > TX_TTL_MS) txs.delete(k);
    for (const [k, v] of stepups) if (t - v.at > STEPUP_TTL_MS) stepups.delete(k);
    for (const [k, exp] of seenNonces) if (exp < t) seenNonces.delete(k);
  };
  const putTx = (tx: Omit<LoginTx, 'id' | 'at'>): LoginTx => {
    sweep();
    const t: LoginTx = { ...tx, id: newToken(), at: now() };
    txs.set(t.id, t);
    return t;
  };
  /** single use: the transaction leaves the map whatever happens next */
  const takeTx = (req: IncomingMessage): LoginTx | null => {
    sweep();
    const id = readNamedCookie(req, LOGIN_COOKIE);
    if (!id) return null;
    const t = txs.get(id) ?? null;
    txs.delete(id);
    return t;
  };
  const ipHash = (ip: string) => sha256(sessionBindingIp(ip));
  const ua = (req: IncomingMessage) => String(req.headers['user-agent'] ?? '');
  const sendScript = (res: ServerResponse, status: number, title: string, body: string, headers: Record<string, string | string[]> = {}) =>
    d.send(res, status, d.render(title, `${body}\n<script>${WEBAUTHN_SCRIPT}</script>`), { 'content-security-policy': d.cspWithScript, ...headers });

  const preAuthGate = (req: IncomingMessage) => {
    if (!limiter.hit(d.clientIp(req)).allowed) throw new ProblemError(429, 'RATE_LIMITED', 'too many login requests from this address; wait and retry');
  };

  /** a refused login: 401 page with the reason code, LOGIN_FAILED security event, login cookie cleared */
  async function refuse(req: IncomingMessage, res: ServerResponse, code: string, status = 401): Promise<void> {
    await recordLoginFailure(pool, null, `CONSOLE:${code}`.slice(0, 80), d.clientIp(req)).catch(() => undefined);
    d.send(res, status, d.render('הכניסה נכשלה', `<p class="banner err" data-login-refusal="${esc(code)}">${esc(REFUSAL_HE[code] ?? 'הכניסה נכשלה.')}</p>
<p class="muted"><code dir="ltr">${esc(code)}</code></p><p><a href="/login">חזרה לכניסה</a></p>`), { 'set-cookie': CLEAR_TX });
  }

  async function gw<T>(sql: string, args: unknown[]): Promise<T> {
    const r = await pool.query<{ r: T }>(`SELECT ${sql} AS r`, args);
    return r.rows[0]!.r;
  }
  async function credentialsFor(challenge: Buffer): Promise<Array<{ factor_id: string; credential_id: string; public_key_cose: string }>> {
    const r = await gw<{ credentials: Array<{ factor_id: string; credential_id: string; public_key_cose: string }> }>(
      'ledger.l6a_challenge_credentials($1)', [sha256(challenge)]);
    return r.credentials;
  }
  /** revokes the session that owns this cookie value (logout; the old session at a new login) */
  async function revoke(token: string | null): Promise<void> {
    if (token) await pool.query('SELECT ledger.l6a_console_logout($1)', [sha256(token)]);
  }

  const assertionOf = (form: URLSearchParams) => ({
    credentialId: form.get('credential_id') ?? '', clientDataJSON: form.get('client_data_json') ?? '',
    authenticatorData: form.get('authenticator_data') ?? '', signature: form.get('signature') ?? '',
  });
  const hiddenFields = (names: string[]) => names.map((n) => `<input type="hidden" name="${n}" value="">`).join('');
  const webauthnGetForm = (action: string, challenge: Buffer, allow: string[], extra: string, label: string) =>
    `<form id="webauthn-form" method="post" action="${action}" data-webauthn="get" data-challenge="${esc(b64u(challenge))}"
 data-rp-id="${esc(o.rpId)}" data-allow="${esc(allow.join(','))}">${extra}${hiddenFields(['credential_id', 'client_data_json', 'authenticator_data', 'signature'])}
<p><button type="button" id="webauthn-go">${esc(label)}</button></p></form>
<p id="webauthn-error" class="banner err" role="alert" hidden></p>`;
  const allowOf = (creds: Array<{ credential_id: string | null }>) =>
    creds.filter((c) => c.credential_id).map((c) => b64u(Buffer.from(c.credential_id!, 'base64')));

  // ---------------------------------------------------------------------------------------------- OIDC
  async function oidcStart(req: IncomingMessage, res: ServerResponse): Promise<void> {
    preAuthGate(req);
    const prior = takeTx(req);
    const purpose = prior?.purpose === 'BIND' && prior.stage === 'BIND_READY' ? 'BIND' : 'LOGIN';
    let ar;
    try {
      ar = await o.oidc.authorizationRequest();
    } catch (e) {
      throw new ProblemError(502, 'OIDC_DISCOVERY', e instanceof Error ? e.message : 'identity provider unreachable');
    }
    const tx = putTx({ purpose, stage: 'AUTH', state: ar.state, nonce: ar.nonce, verifier: ar.codeVerifier });
    d.redirect(res, ar.url, { 'set-cookie': txCookie(tx.id) });
  }

  async function oidcCallback(req: IncomingMessage, res: ServerResponse, q: URLSearchParams): Promise<void> {
    preAuthGate(req);
    const tx = takeTx(req);
    if (!tx || tx.stage !== 'AUTH' || !tx.state || !tx.nonce || !tx.verifier) return refuse(req, res, 'OIDC_STATE', 400);
    if (!ctEq(q.get('state') ?? '', tx.state)) return refuse(req, res, 'OIDC_STATE', 400);
    if (q.get('error')) return refuse(req, res, 'OIDC_IDP_ERROR');
    const code = q.get('code') ?? '';
    if (!code || code.length > 2048) return refuse(req, res, 'OIDC_NO_CODE', 400);
    let claims: VerifiedIdToken;
    try {
      claims = await o.oidc.verifyIdToken(await o.oidc.exchangeCode(code, tx.verifier), { nonce: tx.nonce });
    } catch (e) {
      return refuse(req, res, e instanceof OidcError ? e.code : 'OIDC_FAILED');
    }
    // an id_token (nonce) is good for one login only, even if a replay matched a still-open transaction
    if (seenNonces.has(claims.nonce)) return refuse(req, res, 'OIDC_NONCE');
    seenNonces.set(claims.nonce, (claims.expiresAt + 600) * 1000);
    if (tx.purpose === 'BIND') return bindCallback(req, res, claims);

    const ch = randomBytes(32);
    let r: { factors: Factor[] };
    try {
      r = await gw('ledger.l6a_login_begin($1, $2, $3, $4, $5, $6, $7, $8)',
        [claims.issuer, claims.subject, o.tenantId, o.environment, sha256(ch), o.rpId, o.origin, 180]);
    } catch (e) {
      const p = toProblemError(e);
      return refuse(req, res, p.code === 'L6A_AUTH_LOCKED' ? 'L6A_AUTH_LOCKED' : p.status === 401 ? 'AUTH_INVALID' : p.code);
    }
    const next = putTx({ purpose: 'LOGIN', stage: 'MFA', challenge: ch, factors: r.factors });
    const keys = r.factors.filter((f) => f.factor_kind !== 'TOTP');
    const totps = o.keyring ? r.factors.filter((f) => f.factor_kind === 'TOTP') : [];
    const body = `<p>הזהות אומתה מול ספק הזהות. נדרש גורם אימות שני.</p>
${keys.length ? webauthnGetForm('/login/webauthn', ch, allowOf(keys), '', 'כניסה עם מפתח אבטחה (WebAuthn)') : ''}
${totps.length ? `<form method="post" action="/login/totp"><p><label>קוד TOTP: <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></label>
<select name="factor_id" aria-label="יישומון">${totps.map((f) => `<option value="${esc(f.factor_id)}">TOTP</option>`).join('')}</select>
<button type="submit">כניסה עם קוד</button></p></form>` : ''}
${!keys.length && !totps.length ? '<p class="banner err">אין למשתמש גורם אימות פעיל. פנו לבעלים לשחזור גישה.</p>' : ''}`;
    sendScript(res, 200, 'אימות דו־שלבי', body, { 'set-cookie': txCookie(next.id) });
  }

  async function openSession(req: IncomingMessage, res: ServerResponse, sql: string, args: (token: string) => unknown[]): Promise<void> {
    const token = newToken();
    let r: { ok: boolean; reason?: string };
    try {
      r = await gw(sql, args(token));
    } catch (e) {
      const p = toProblemError(e);
      return refuse(req, res, p.status === 401 ? 'LOGIN_TX_MISSING' : p.code);
    }
    if (!r.ok) return refuse(req, res, String(r.reason ?? 'MFA_FAILED'), r.reason === 'L6A_AUTH_LOCKED' ? 429 : 401);
    await revoke(d.readCookie(req)); // session-ID rotation at login: an earlier cookie never survives
    d.redirect(res, '/', { 'set-cookie': [d.sessionCookie(token), CLEAR_TX] });
  }

  async function loginWebAuthn(req: IncomingMessage, res: ServerResponse): Promise<void> {
    preAuthGate(req);
    d.checkOrigin(req);
    const form = await d.readForm(req);
    const tx = takeTx(req);
    if (!tx || tx.purpose !== 'LOGIN' || tx.stage !== 'MFA' || !tx.challenge) return refuse(req, res, 'LOGIN_TX_MISSING');
    const a = assertionOf(form);
    let creds;
    try {
      creds = await credentialsFor(tx.challenge);
    } catch {
      return refuse(req, res, 'LOGIN_TX_MISSING');
    }
    const want = Buffer.from(a.credentialId, 'base64url');
    const cred = creds.find((c) => Buffer.from(c.credential_id, 'base64').equals(want));
    // never ask the DB to open a session for a credential whose signature was not checked here
    if (!cred) return refuse(req, res, 'WEBAUTHN_UNKNOWN_CREDENTIAL');
    let v;
    try {
      v = verifyWebAuthnAssertion(a, { challenge: b64u(tx.challenge), origin: o.origin, rpId: o.rpId,
        publicKeyCose: Buffer.from(cred.public_key_cose, 'base64') });
    } catch (e) {
      return refuse(req, res, e instanceof WebAuthnError ? e.code : 'WEBAUTHN_INVALID');
    }
    const ch = tx.challenge;
    return openSession(req, res, 'ledger.l6a_login_complete_webauthn($1, $2, $3, $4, $5, $6)',
      (token) => [sha256(ch), v.credentialId, v.signCount, sha256(token), ipHash(d.clientIp(req)), sha256(ua(req))]);
  }

  async function loginTotp(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!o.keyring) throw new ProblemError(404, 'NOT_FOUND', 'no such route');
    preAuthGate(req);
    d.checkOrigin(req);
    const form = await d.readForm(req);
    const tx = takeTx(req);
    if (!tx || tx.purpose !== 'LOGIN' || tx.stage !== 'MFA' || !tx.challenge) return refuse(req, res, 'LOGIN_TX_MISSING');
    const factorId = form.get('factor_id') ?? '';
    const code = form.get('code') ?? '';
    const f = tx.factors?.find((x) => x.factor_id === factorId && x.factor_kind === 'TOTP');
    let step: number | null = null;
    if (f?.totp_secret_enc && f.totp_key_version && /^\d{6}$/.test(code)) {
      step = matchTotp(o.keyring.decryptTotpSecret(Buffer.from(f.totp_secret_enc, 'base64'), f.totp_key_version), code, now());
    }
    if (!/^[0-9a-f-]{36}$/i.test(factorId)) return refuse(req, res, 'MFA_FAILED');
    const ch = tx.challenge;
    return openSession(req, res, 'ledger.l6a_login_complete_totp($1, $2, $3, $4, $5, $6)',
      (token) => [sha256(ch), factorId, step, sha256(token), ipHash(d.clientIp(req)), sha256(ua(req))]);
  }

  // ---------------------------------------------------------------------------------------------- step-up (session)
  const credOf = (req: IncomingMessage): Credential => {
    const token = d.readCookie(req);
    if (!token) throw new ProblemError(401, 'AUTH_REQUIRED', 'no console session');
    return { kind: 'CONSOLE_SESSION', sessionToken: token, ip: d.clientIp(req), userAgent: ua(req) };
  };
  const stepKey = (cred: Credential) => (cred.kind === 'CONSOLE_SESSION' ? sha256(cred.sessionToken).toString('hex') : '');

  async function stepUpBegin(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const form = await d.readForm(req);
    d.checkCsrf(req, form);
    const cred = credOf(req);
    const ch = randomBytes(32);
    const totps = await withRequest(pool, cred, 'CONSOLE', {}, async (tx) => {
      const op = IDENTITY_OPERATIONS.identity_stepup_begin;
      await tx.run(op, parseInput(op, { challenge_sha: b64u(sha256(ch)), rp_id: o.rpId, origin: o.origin }));
      if (!o.keyring) return [] as Array<{ factor_id: string }>;
      const t = CONSOLE_LOGIN_OPERATIONS.stepup_totp_factors;
      return (await tx.run(t, parseInput(t, {}))) as Array<{ factor_id: string }>;
    });
    const ret = safeReturn(form.get('return'));
    stepups.set(stepKey(cred), { challenge: ch, at: now(), ret });
    const creds = await credentialsFor(ch);
    const csrf = d.csrfField(req);
    const body = `<p>אימות מוגבר לפני אישור. האימות תקף 15 דקות, ומזהה ה־Session מתחלף בסופו.</p>
${creds.length ? webauthnGetForm('/stepup/webauthn', ch, allowOf(creds), csrf, 'אימות מוגבר עם מפתח אבטחה (WebAuthn)') : '<p class="banner warn">אין מפתח WebAuthn פעיל למשתמש.</p>'}
${totps.length ? `<form method="post" action="/stepup/totp">${csrf}<input type="hidden" name="return" value="${esc(ret)}">
<p><label>קוד TOTP: <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></label>
<select name="factor_id" aria-label="יישומון">${totps.map((f) => `<option value="${esc(f.factor_id)}">TOTP</option>`).join('')}</select>
<button type="submit">אימות מוגבר עם קוד</button></p>
<p class="muted">TOTP אינו מספיק לאישור פעולה (נדרש WebAuthn); הוא משמש לפעולות ניהול שמקבלות TOTP.</p></form>` : ''}`;
    sendScript(res, 200, 'אימות מוגבר', body);
  }

  /** verified step-up, then the session id rotates in the same transaction (spec 05 §1.1) */
  async function finishStepUp(req: IncomingMessage, res: ServerResponse, ret: string,
    complete: (tx: Parameters<Parameters<typeof withRequest>[4]>[0]) => Promise<{ ok?: boolean; reason?: string }>): Promise<void> {
    const cred = credOf(req);
    const token = newToken();
    const r = await withRequest(pool, cred, 'CONSOLE', {}, async (tx) => {
      const out = await complete(tx);
      if (out.ok === true) {
        const op = CONSOLE_LOGIN_OPERATIONS.session_rotate;
        await tx.run(op, parseInput(op, { new_token_hash: b64u(sha256(token)) }));
      }
      return out;
    });
    if (r.ok !== true) {
      d.send(res, r.reason === 'L6A_AUTH_LOCKED' ? 429 : 401, d.render('האימות המוגבר נכשל',
        `<p class="banner err" data-stepup-refusal="${esc(String(r.reason ?? 'MFA_FAILED'))}">${esc(REFUSAL_HE[String(r.reason)] ?? 'האימות המוגבר נכשל.')}</p><p><a href="${esc(ret)}">חזרה</a></p>`));
      return;
    }
    d.redirect(res, ret, { 'set-cookie': d.sessionCookie(token) });
  }

  async function stepUpWebAuthn(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const form = await d.readForm(req);
    d.checkCsrf(req, form);
    const key = stepKey(credOf(req));
    const p = stepups.get(key);
    stepups.delete(key);
    if (!p || now() - p.at > STEPUP_TTL_MS) throw new ProblemError(409, 'STEPUP_EXPIRED', 'start the step-up again');
    const a = assertionOf(form);
    let creds;
    try {
      creds = await credentialsFor(p.challenge);
    } catch {
      throw new ProblemError(409, 'STEPUP_EXPIRED', 'start the step-up again');
    }
    const want = Buffer.from(a.credentialId, 'base64url');
    const cred = creds.find((c) => Buffer.from(c.credential_id, 'base64').equals(want));
    if (!cred) throw new ProblemError(401, 'WEBAUTHN_UNKNOWN_CREDENTIAL', 'this key is not enrolled for you');
    let v;
    try {
      v = verifyWebAuthnAssertion(a, { challenge: b64u(p.challenge), origin: o.origin, rpId: o.rpId,
        publicKeyCose: Buffer.from(cred.public_key_cose, 'base64') });
    } catch (e) {
      throw new ProblemError(401, e instanceof WebAuthnError ? e.code : 'WEBAUTHN_INVALID', 'WebAuthn assertion not valid');
    }
    return finishStepUp(req, res, p.ret, async (tx) => {
      const op = IDENTITY_OPERATIONS.identity_stepup_complete;
      return (await tx.run(op, parseInput(op, { challenge_sha: b64u(sha256(p.challenge)), credential_id: b64u(v.credentialId),
        sign_count: v.signCount }))) as { ok?: boolean; reason?: string };
    });
  }

  async function stepUpTotp(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!o.keyring) throw new ProblemError(404, 'NOT_FOUND', 'no such route');
    const keyring = o.keyring;
    const form = await d.readForm(req);
    d.checkCsrf(req, form);
    const factorId = form.get('factor_id') ?? '';
    const code = form.get('code') ?? '';
    if (!/^[0-9a-f-]{36}$/i.test(factorId)) throw new ProblemError(400, 'VALIDATION_FAILED', 'factor_id');
    return finishStepUp(req, res, safeReturn(form.get('return')), async (tx) => {
      const t = CONSOLE_LOGIN_OPERATIONS.stepup_totp_factors;
      const factors = (await tx.run(t, parseInput(t, {}))) as Array<{ factor_id: string; totp_secret_enc: string; totp_key_version: number }>;
      const f = factors.find((x) => x.factor_id === factorId);
      const step = f && /^\d{6}$/.test(code)
        ? matchTotp(keyring.decryptTotpSecret(Buffer.from(f.totp_secret_enc, 'base64'), f.totp_key_version), code, now()) : null;
      const op = CONSOLE_LOGIN_OPERATIONS.stepup_complete_totp;
      return (await tx.run(op, parseInput(op, { factor_id: factorId, matched_timestep: step }))) as { ok?: boolean; reason?: string };
    });
  }

  // ---------------------------------------------------------------------------------------------- owner binding
  const bind = o.ownerBind ?? null;
  const bindOpen = () => bind !== null && !bindDone && bindAttempts < 5;

  function bindPage(res: ServerResponse): void {
    if (!bindOpen()) throw new ProblemError(404, 'NOT_FOUND', 'no such route');
    d.send(res, 200, d.render('קישור זהות הבעלים (פעם אחת)', `<p>קישור חד־פעמי של זהות ה־OIDC ומפתח WebAuthn למשתמש הבעלים הקיים.
הקוד החד־פעמי נמסר בעת הפעלת הקונסולה במצב קישור.</p>
<form method="post" action="/bind/code"><p><label>קוד קישור: <input name="code" autocomplete="off" required></label></p>
<p><button type="submit">המשך</button></p></form>`));
  }

  async function bindCode(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!bindOpen()) throw new ProblemError(404, 'NOT_FOUND', 'no such route');
    preAuthGate(req);
    d.checkOrigin(req);
    const form = await d.readForm(req);
    if (!ctEq(form.get('code') ?? '', bind!.code)) {
      bindAttempts += 1;
      return refuse(req, res, 'BIND_CODE_WRONG', 403);
    }
    const tx = putTx({ purpose: 'BIND', stage: 'BIND_READY' });
    d.send(res, 200, d.render('קישור זהות הבעלים', `<p>הקוד נכון. היכנסו עכשיו לספק הזהות עם החשבון שישמש את הבעלים מעתה.</p>
<p><a href="/login/oidc/start" data-bind-continue>המשך לספק הזהות</a></p>`), { 'set-cookie': txCookie(tx.id) });
  }

  function bindCallback(req: IncomingMessage, res: ServerResponse, claims: VerifiedIdToken): Promise<void> | void {
    if (!bindOpen()) return refuse(req, res, 'BIND_CLOSED', 404);
    if (!claims.emailVerified || !claims.email) return refuse(req, res, 'L6A_EMAIL_NOT_VERIFIED');
    const ch = randomBytes(32);
    const next = putTx({ purpose: 'BIND', stage: 'ENROLL', challenge: ch, claims });
    const body = `<p>הזהות <bdi dir="ltr">${esc(claims.email)}</bdi> אומתה. כעת רשמו מפתח WebAuthn (מפתח אבטחה או Passkey עם PIN / ביומטרי).</p>
<form id="webauthn-form" method="post" action="/bind/register" data-webauthn="create" data-challenge="${esc(b64u(ch))}" data-rp-id="${esc(o.rpId)}"
 data-rp-name="${esc(o.rpName ?? 'קונסולת ביקורת')}" data-user-id="${esc(b64u(uuidBytes(bind!.userId)))}" data-user-name="${esc(claims.email)}">
${hiddenFields(['credential_id', 'client_data_json', 'attestation_object'])}
<p><button type="button" id="webauthn-go">רישום מפתח</button></p></form>
<p id="webauthn-error" class="banner err" role="alert" hidden></p>`;
    sendScript(res, 200, 'רישום מפתח הבעלים', body, { 'set-cookie': txCookie(next.id) });
  }

  async function bindRegister(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!bindOpen()) throw new ProblemError(404, 'NOT_FOUND', 'no such route');
    preAuthGate(req);
    d.checkOrigin(req);
    const form = await d.readForm(req);
    const tx = takeTx(req);
    if (!tx || tx.purpose !== 'BIND' || tx.stage !== 'ENROLL' || !tx.challenge || !tx.claims) return refuse(req, res, 'LOGIN_TX_MISSING');
    let v;
    try {
      v = verifyWebAuthnRegistration({ credentialId: form.get('credential_id') ?? '', clientDataJSON: form.get('client_data_json') ?? '',
        attestationObject: form.get('attestation_object') ?? '' }, { challenge: b64u(tx.challenge), origin: o.origin, rpId: o.rpId });
    } catch (e) {
      return refuse(req, res, e instanceof WebAuthnError ? e.code : 'WEBAUTHN_INVALID');
    }
    // the registration is verified BEFORE the one-shot binding; binding + enrolment commit together or not at all
    // BH-89: the listener is attached before connect(), so a lost connection rejects the query instead of ending the process
    const c = guardClient(new pg.Client({ connectionString: bind!.adminUrl }), 'console-bind');
    await c.connect();
    let factorId: string;
    try {
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_vendor_admin');
      await c.query('SELECT ledger.l6a_migrate_legacy_user_to_oidc($1, $2, $3, $4, $5, true, $6, $7, $8, $9)',
        [o.tenantId, bind!.userId, tx.claims.issuer, tx.claims.subject, tx.claims.email, 'WEBAUTHN_PLATFORM', sha256(tx.challenge), o.rpId, o.origin]);
      await c.query('RESET ROLE');
      const r = await c.query<{ r: { ok: boolean; factor_id: string } }>(
        'SELECT ledger.l6a_enroll_complete($1, $2, $3, $4, $5, false, NULL, $6, $7, $8, $9) AS r',
        [sha256(tx.challenge), v.credentialId, v.publicKeyCose, v.aaguid, v.attestationFmt, v.backupEligible, v.backupState, v.signCount, 'מפתח הבעלים']);
      factorId = r.rows[0]!.r.factor_id;
      await c.query('COMMIT');
    } catch (e) {
      await c.query('ROLLBACK').catch(() => undefined);
      const p = toProblemError(e);
      return refuse(req, res, p.code, p.status >= 400 && p.status < 600 ? p.status : 409);
    } finally {
      await c.end();
    }
    bindDone = true;
    d.send(res, 200, d.render('הקישור הושלם', `<p class="banner ok" data-bind-done data-factor-id="${esc(factorId)}">זהות הבעלים והמפתח נקשרו.
מעתה הכניסה היא דרך ספק הזהות ומפתח ה־WebAuthn. הפעילו מחדש את הקונסולה בלי משתני הקישור.</p><p><a href="/login">לכניסה</a></p>`),
    { 'set-cookie': CLEAR_TX });
  }

  // ---------------------------------------------------------------------------------------------- dispatch
  return {
    /** the login page block */
    loginHtml: () => `<p><a href="/login/oidc/start" data-oidc-login>כניסה דרך ספק הזהות (OIDC) ואימות WebAuthn</a></p>
${bindOpen() ? '<p class="muted"><a href="/bind">קישור זהות הבעלים (חד־פעמי)</a></p>' : ''}`,
    /** the real step-up form (approval review / refusal pages) */
    stepUpForm: (req: IncomingMessage, ret: string) => `<form method="post" action="/stepup/begin">${d.csrfField(req)}
<input type="hidden" name="return" value="${esc(safeReturn(ret))}"><p><button type="submit">אימות מוגבר (WebAuthn)</button></p></form>`,
    revoke,
    async handle(req: IncomingMessage, res: ServerResponse, path: string, method: string, q: URLSearchParams): Promise<boolean> {
      if (method === 'GET' && path === '/login/oidc/start') { await oidcStart(req, res); return true; }
      if (method === 'GET' && path === '/login/oidc/callback') { await oidcCallback(req, res, q); return true; }
      if (method === 'POST' && path === '/login/webauthn') { await loginWebAuthn(req, res); return true; }
      if (method === 'POST' && path === '/login/totp') { await loginTotp(req, res); return true; }
      if (method === 'POST' && path === '/stepup/begin') { await stepUpBegin(req, res); return true; }
      if (method === 'POST' && path === '/stepup/webauthn') { await stepUpWebAuthn(req, res); return true; }
      if (method === 'POST' && path === '/stepup/totp') { await stepUpTotp(req, res); return true; }
      if (method === 'GET' && path === '/bind') { bindPage(res); return true; }
      if (method === 'POST' && path === '/bind/code') { await bindCode(req, res); return true; }
      if (method === 'POST' && path === '/bind/register') { await bindRegister(req, res); return true; }
      return false;
    },
  };
}
export type RealLogin = ReturnType<typeof createRealLogin>;
