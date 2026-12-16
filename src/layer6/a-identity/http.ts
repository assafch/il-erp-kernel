// Layer 6 lane P2 — HTTP wiring of the identity flows that need gateway-side secrets (IdentityService).
//
// createRestServer({ identity }) puts this handler in front of the manifest routes. Two groups:
//
//   PRE-AUTH (no credential yet; rate-limited per client address; a failure records a LOGIN_FAILED security event)
//     POST /v1/auth/login/begin            { id_token, tenant_id, environment }       -> { challenge, factors, ... }
//     POST /v1/auth/login/webauthn         { challenge, assertion, trust_device_label? } -> Set-Cookie session
//     POST /v1/auth/login/totp             { challenge, factor_id, code }             -> Set-Cookie session
//     POST /v1/auth/login/recovery-code    { challenge, code }                        -> Set-Cookie (MFA_RECOVERY_ONLY)
//     POST /v1/auth/login/trusted-device   { challenge, device_token }                -> Set-Cookie session
//     POST /v1/auth/invitations/peek       { token }                                  (never consumes, never counts)
//     POST /v1/auth/invitations/accept     { token, id_token, oob_code, factor_kind } -> { challenge } for enrolment
//     POST /v1/auth/recovery/start         { id_token, tenant_id, environment, factor_kind } -> { challenge }
//     POST /v1/auth/enroll/complete        { challenge, registration, friendly_name }  (challenge-bound, single use)
//   SESSION (the console session cookie; the same authenticate_console_session / begin_request path as every route)
//     POST /v1/identity/stepup/begin | /v1/identity/stepup/complete
//     POST /v1/identity/factors/webauthn/begin { factor_kind } | /v1/identity/factors/webauthn/complete
//     POST /v1/identity/factors/totp/begin | /v1/identity/factors/totp/confirm { secret, code, friendly_name }
//     POST /v1/identity/recovery-codes
//     POST /v1/identity/recovery/request    (a MFA_RECOVERY_ONLY session opens the recovery request)
//     POST /v1/identity/invitations/invite { email, oidc_issuer, target_role, target_username, target_full_name, ... }
//          -> 201 { invitation_id, expires_at, token } (OOB code goes out of band). OWNER with iam.manage and a fresh
//          WebAuthn or TOTP step-up; no approval token (owner decision, 0351). Not /v1/identity/invitations: the manifest
//          serves GET there, and this handler answers 405 to every non-POST on its own paths.
//
// The client address is rest.ts clientAddressOf (trusted-proxy aware); IdentityService hashes it in canonical form.
// OIDC and WebAuthn verification stay behind the verifier interfaces (local stubs in tests); nothing here calls a network.
// The TOTP ciphertexts and the recovery-code key version of a login challenge stay in this process (pending map, 180 s);
// they are never sent to the client. Several gateway instances need sticky routing or a shared store (INTEGRATION NEEDED).
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Pool } from 'pg';
import { z } from 'zod';
import { ProblemError, toProblemError } from '../../layer5/errors.js';
import { isoDateTime } from '../../layer5/iso-date.js';
import { assertJsonInput, hasUnsafeText, stripUnsafeText } from '../../layer5/sanitize.js';
import type { Credential } from '../../layer5/gateway.js';
import { recordLoginFailure, recordSecurityEvent } from '../c-security/security-events.js';
import type { IdentityService, SessionOut } from './identity-service.js';
import { fromB64u } from './verifiers.js';

export const IDENTITY_SESSION_COOKIE = '__Host-il_erp_session';
const SESSION_MAX_AGE = 8 * 60 * 60;
const MAX_BODY = 32 * 1024;
const PENDING_TTL_MS = 180_000;

export interface PreAuthRateLimit {
  /** requests per window per client address, across all pre-auth routes. Default 20. */
  max: number;
  /** window length in ms. Default 60 000. */
  windowMs: number;
}

export interface IdentityHttpOptions {
  service: IdentityService;
  pool: Pool;
  rateLimit?: Partial<PreAuthRateLimit>;
  /** test clock */
  now?: () => number;
}

/** Fixed-window counter per key. In-process: several gateway instances each count on their own. */
export class FixedWindowLimiter {
  private readonly hits = new Map<string, { start: number; n: number }>();
  constructor(private readonly max: number, private readonly windowMs: number, private readonly now: () => number) {}
  /** true = allowed; false = over the limit. `first` = this call is the first refusal of the window. */
  hit(key: string): { allowed: boolean; first: boolean } {
    const t = this.now();
    let w = this.hits.get(key);
    if (!w || t - w.start >= this.windowMs) {
      w = { start: t, n: 0 };
      this.hits.set(key, w);
      if (this.hits.size > 10_000) {
        for (const [k, v] of this.hits) if (t - v.start >= this.windowMs) this.hits.delete(k);
      }
    }
    w.n += 1;
    return { allowed: w.n <= this.max, first: w.n === this.max + 1 };
  }
}

interface Pending {
  factors: Array<{ factor_id: string; totp_secret_enc: string | null; totp_key_version: number | null }>;
  recoveryKeyVersion: number | null;
  at: number;
}

const b64 = () => z.string().regex(/^[A-Za-z0-9_-]+={0,2}$/).max(4096);
const env = z.enum(['LIVE', 'SANDBOX']);
const factorKind = z.enum(['WEBAUTHN_ROAMING_HW', 'WEBAUTHN_PLATFORM']);
const assertion = z.object({
  credentialId: b64(), challenge: b64(), origin: z.string().max(200), signCount: z.int().min(0), signature: z.string().max(4096).optional(),
}).strict();
const registration = z.object({
  credentialId: b64(), challenge: b64(), origin: z.string().max(200), publicKeyCose: b64(), aaguid: z.uuid().optional(),
  attestationFmt: z.enum(['packed', 'fido-u2f', 'tpm', 'android-key', 'apple', 'none']).optional(),
  signCount: z.int().min(0).optional(), backupEligible: z.boolean().optional(), backupState: z.boolean().optional(),
}).strict();

// BH-119: a label is refused when blank (the CHECKs use length(btrim(x)) > 0); it is never trimmed
const label = (max: number) => z.string().max(max).refine((s) => s.trim().length > 0, 'must not be blank');

const S = {
  loginBegin: z.object({ id_token: z.string().min(1).max(8192), tenant_id: z.uuid(), environment: env }).strict(),
  loginWebAuthn: z.object({ challenge: b64(), assertion, trust_device_label: label(50).optional() }).strict(),
  loginTotp: z.object({ challenge: b64(), factor_id: z.uuid(), code: z.string().regex(/^\d{6}$/) }).strict(),
  loginRecovery: z.object({ challenge: b64(), code: z.string().min(8).max(40) }).strict(),
  loginDevice: z.object({ challenge: b64(), device_token: b64() }).strict(),
  invPeek: z.object({ token: b64() }).strict(),
  invAccept: z.object({ token: b64(), id_token: z.string().min(1).max(8192), oob_code: z.string().regex(/^\d{6}$/), factor_kind: factorKind }).strict(),
  recoveryStart: z.object({ id_token: z.string().min(1).max(8192), tenant_id: z.uuid(), environment: env, factor_kind: factorKind }).strict(),
  enrollComplete: z.object({ challenge: b64(), registration, friendly_name: label(50) }).strict(),
  empty: z.object({}).strict(),
  stepupComplete: z.object({ challenge: b64(), assertion }).strict(),
  enrollBegin: z.object({ factor_kind: factorKind }).strict(),
  totpConfirm: z.object({ secret: b64(), code: z.string().regex(/^\d{6}$/), friendly_name: label(50) }).strict(),
  invite: z.object({
    email: z.email(), oidc_issuer: z.string().min(8).max(200),
    target_role: z.enum(['OWNER', 'BOOKKEEPER', 'CPA_AUDITOR', 'OPERATOR', 'READONLY']),
    target_username: label(9), target_full_name: label(80),
    ttl_hours: z.int().min(1).max(72).optional(),
    cpa: z.object({
      firm_name: z.string().max(80).optional(), license_no: z.string().max(30), engagement_ref: z.string().max(40).optional(),
      scopes: z.array(z.enum(['REPORTS', 'EXPORTS', 'PERIOD_13_DRAFTS'])).min(1), expires_at: isoDateTime(),
    }).strict().optional(),
  }).strict(),
};

/**
 * BH-118: the identity routes use the same text hygiene as the manifest routes (src/layer5/sanitize.ts). The fields in
 * LABEL_FIELDS are human labels: control, BiDi and zero-width characters are stripped, as on every other route. Every
 * other string (a token, a challenge, a code, an email, an issuer, a user name) must not change silently: a value that
 * the stripper would change is refused with 400 INVALID_TEXT. Before that: the depth limit and the lone-surrogate
 * refusal of sanitize.ts (400 JSON_TOO_DEEP / INVALID_TEXT). The claims inside an id_token are checked after the
 * verifier (IdentityService.oidc).
 */
const LABEL_FIELDS: ReadonlySet<string> = new Set(['friendly_name', 'trust_device_label', 'target_full_name', 'firm_name']);

function identityText(v: unknown, key: string | null, path: string): unknown {
  if (typeof v === 'string') {
    if (key !== null && LABEL_FIELDS.has(key)) return stripUnsafeText(v);
    if (hasUnsafeText(v)) {
      throw new ProblemError(400, 'INVALID_TEXT', `${path || 'the body'} holds a control or format character; it is refused, not changed`);
    }
    return v;
  }
  if (Array.isArray(v)) return v.map((x, i) => identityText(x, null, `${path}[${i}]`));
  if (v && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
      if (hasUnsafeText(k)) throw new ProblemError(400, 'INVALID_TEXT', 'a field name holds a control or format character');
      out[k] = identityText(x, k, path ? `${path}.${k}` : k);
    }
    return out;
  }
  return v;
}

function parse<T>(schema: z.ZodType<T>, raw: unknown): T {
  assertJsonInput(raw ?? {});
  const r = schema.safeParse(identityText(raw ?? {}, null, ''));
  if (!r.success) {
    throw new ProblemError(400, 'VALIDATION_FAILED', 'request does not match the schema', {
      errors: r.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message, code: i.code })),
    });
  }
  return r.data;
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > MAX_BODY) throw new ProblemError(413, 'PAYLOAD_TOO_LARGE', `request bodies are capped at ${MAX_BODY} bytes`);
    chunks.push(c as Buffer);
  }
  if (size === 0) return {};
  if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
    throw new ProblemError(415, 'UNSUPPORTED_MEDIA_TYPE', 'send application/json');
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new ProblemError(400, 'MALFORMED_JSON', 'body is not valid JSON');
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string | string[]> = {}) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
}

export function sendProblem(res: ServerResponse, e: unknown, requestId: string) {
  const p = toProblemError(e);
  res.writeHead(p.status, { 'content-type': 'application/problem+json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(p.toProblem(`urn:il-erp:request:${requestId}`)));
}

/** Spec 05 §1.1: __Host- prefix, HttpOnly, Secure, Path=/, SameSite=Strict, no Domain. */
export const identitySessionCookie = (token: string) =>
  `${IDENTITY_SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_MAX_AGE}`;

function sessionCookieOf(req: IncomingMessage): string {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const c = part.trim();
    if (c.startsWith(`${IDENTITY_SESSION_COOKIE}=`)) {
      const v = c.slice(IDENTITY_SESSION_COOKIE.length + 1);
      if (v.length > 0 && v.length <= 512) return v;
    }
  }
  throw new ProblemError(401, 'AUTH_REQUIRED', 'send the console session cookie');
}

/** Session routes take only the console cookie: an Authorization header (any API key) is refused. */
function sessionCredential(req: IncomingMessage, clientIp: string): Credential {
  if (req.headers.authorization) {
    throw new ProblemError(403, 'CONSOLE_ONLY_OPERATION', 'identity session routes accept only the console session cookie');
  }
  return { kind: 'CONSOLE_SESSION', sessionToken: sessionCookieOf(req), ip: clientIp, userAgent: String(req.headers['user-agent'] ?? '') };
}

const PRE_AUTH = new Set([
  '/v1/auth/login/begin', '/v1/auth/login/webauthn', '/v1/auth/login/totp', '/v1/auth/login/recovery-code',
  '/v1/auth/login/trusted-device', '/v1/auth/invitations/peek', '/v1/auth/invitations/accept', '/v1/auth/recovery/start',
  '/v1/auth/enroll/complete',
]);
const SESSION = new Set([
  '/v1/identity/stepup/begin', '/v1/identity/stepup/complete', '/v1/identity/factors/webauthn/begin',
  '/v1/identity/factors/webauthn/complete', '/v1/identity/factors/totp/begin', '/v1/identity/factors/totp/confirm',
  '/v1/identity/recovery-codes', '/v1/identity/recovery/request', '/v1/identity/invitations/invite',
]);
/** every path this handler owns (rest.ts routes them here before the manifest routes) */
export const IDENTITY_HTTP_PATHS: ReadonlySet<string> = new Set([...PRE_AUTH, ...SESSION]);

export type IdentityHttpHandler = (req: IncomingMessage, res: ServerResponse, path: string, clientIp: string, requestId: string) => Promise<boolean>;

export function createIdentityHttpHandler(o: IdentityHttpOptions): IdentityHttpHandler {
  const now = o.now ?? Date.now;
  const limiter = new FixedWindowLimiter(o.rateLimit?.max ?? 20, o.rateLimit?.windowMs ?? 60_000, now);
  const pending = new Map<string, Pending>();
  const svc = o.service;

  const sweep = () => {
    const t = now();
    for (const [k, v] of pending) if (t - v.at > PENDING_TTL_MS) pending.delete(k);
  };
  const takePending = (challenge: string): Pending => {
    sweep();
    const p = pending.get(challenge);
    pending.delete(challenge);
    return p ?? { factors: [], recoveryKeyVersion: null, at: 0 };
  };

  /** LOGIN_FAILED (PLATFORM scope, keyed IP hash only). Best effort: never masks the answer. */
  const loginFailed = (reason: string, clientIp: string) =>
    recordLoginFailure(o.pool, null, reason.slice(0, 80), clientIp).catch((e: unknown) => {
      if (process.env.L5_DEBUG) console.error('[identity-http] LOGIN_FAILED record failed', e);
    });

  /** a failed login answer: 401 (429 for an identity lock), LOGIN_FAILED recorded */
  const refuseLogin = async (res: ServerResponse, reason: string, clientIp: string, extra: Record<string, unknown> = {}) => {
    await loginFailed(reason, clientIp);
    const status = reason === 'L6A_AUTH_LOCKED' ? 429 : 401;
    const p = new ProblemError(status, 'LOGIN_FAILED', 'the login did not succeed');
    res.writeHead(status, { 'content-type': 'application/problem+json', 'cache-control': 'no-store' });
    res.end(JSON.stringify({ ...p.toProblem(), reason, ...extra }));
  };

  const sessionAnswer = async (res: ServerResponse, r: SessionOut, clientIp: string) => {
    if (!r.ok || !r.sessionToken) {
      const ev = r.security_event as Record<string, unknown> | undefined;
      return refuseLogin(res, String(r.reason ?? 'LOGIN_FAILED'), clientIp, ev ? { security_event: { event_type: ev.event_type, severity: ev.severity } } : {});
    }
    const { sessionToken, ...rest } = r;
    sendJson(res, 200, rest, { 'set-cookie': identitySessionCookie(sessionToken) });
  };

  async function preAuth(req: IncomingMessage, res: ServerResponse, path: string, ip: string): Promise<void> {
    const lim = limiter.hit(ip);
    if (!lim.allowed) {
      if (lim.first) {
        await recordSecurityEvent(o.pool, { scope: 'PLATFORM', tenantId: null, eventType: 'RATE_LIMIT_HIT', severity: 'WARN',
          details: { route: 'identity_pre_auth', http_status: 429 }, clientIp: ip }).catch(() => undefined);
      }
      throw new ProblemError(429, 'RATE_LIMITED', 'too many identity requests from this address; wait and retry');
    }
    const ua = String(req.headers['user-agent'] ?? '');
    const raw = await readJson(req);
    const isLogin = path.startsWith('/v1/auth/login/') || path === '/v1/auth/recovery/start';
    try {
      switch (path) {
        case '/v1/auth/login/begin': {
          const b = parse(S.loginBegin, raw);
          const r = await svc.loginBegin({ idToken: b.id_token, tenantId: b.tenant_id, environment: b.environment });
          const factors = ((r.factors ?? []) as unknown as Array<Pending['factors'][number] & { factor_kind: string; credential_id: string | null }>);
          pending.set(r.challenge, { factors, recoveryKeyVersion: (r.recovery_hmac_key_version as number | null) ?? null, at: now() });
          sweep();
          // the TOTP ciphertexts stay here; the browser gets the factor ids, kinds and credential ids only
          const { recovery_hmac_key_version: _rkv, ...pub } = r as typeof r & { recovery_hmac_key_version?: unknown };
          return sendJson(res, 200, { ...pub, factors: factors.map((f) => ({ factor_id: f.factor_id, factor_kind: f.factor_kind,
            credential_id: f.credential_id })) });
        }
        case '/v1/auth/login/webauthn': {
          const b = parse(S.loginWebAuthn, raw);
          takePending(b.challenge);
          return sessionAnswer(res, await svc.loginWebAuthn({ challenge: b.challenge, assertion: b.assertion, ip, userAgent: ua,
            ...(b.trust_device_label ? { trustDeviceLabel: b.trust_device_label } : {}) }), ip);
        }
        case '/v1/auth/login/totp': {
          const b = parse(S.loginTotp, raw);
          const p = takePending(b.challenge);
          return sessionAnswer(res, await svc.loginTotp({ challenge: b.challenge, factorId: b.factor_id, code: b.code, ip, userAgent: ua },
            p.factors), ip);
        }
        case '/v1/auth/login/recovery-code': {
          const b = parse(S.loginRecovery, raw);
          const p = takePending(b.challenge);
          return sessionAnswer(res, await svc.loginRecoveryCode({ challenge: b.challenge, code: b.code,
            keyVersion: p.recoveryKeyVersion ?? 1, ip, userAgent: ua }), ip);
        }
        case '/v1/auth/login/trusted-device': {
          const b = parse(S.loginDevice, raw);
          takePending(b.challenge);
          return sessionAnswer(res, await svc.loginTrustedDevice({ challenge: b.challenge, deviceToken: b.device_token, ip, userAgent: ua }), ip);
        }
        case '/v1/auth/invitations/peek': {
          const b = parse(S.invPeek, raw);
          return sendJson(res, 200, await svc.invitationPeek(b.token));
        }
        case '/v1/auth/invitations/accept': {
          const b = parse(S.invAccept, raw);
          const r = await svc.invitationAccept({ token: b.token, idToken: b.id_token, oobCode: b.oob_code, factorKind: b.factor_kind });
          if (!r.ok) {
            await loginFailed(`INVITATION_ACCEPT:${String(r.reason)}`, ip);
            return sendJson(res, 422, r);
          }
          return sendJson(res, 200, r);
        }
        case '/v1/auth/recovery/start': {
          const b = parse(S.recoveryStart, raw);
          return sendJson(res, 200, await svc.recoveryEnrollBegin({ idToken: b.id_token, tenantId: b.tenant_id,
            environment: b.environment, factorKind: b.factor_kind }));
        }
        case '/v1/auth/enroll/complete': {
          const b = parse(S.enrollComplete, raw);
          return sendJson(res, 200, await svc.enrollComplete({ challenge: b.challenge, registration: b.registration,
            friendlyName: b.friendly_name }));
        }
      }
    } catch (e) {
      const p = toProblemError(e);
      if (isLogin && (p.status === 401 || p.status === 429)) {
        return refuseLogin(res, p.code === 'L6A_AUTH_LOCKED' ? 'L6A_AUTH_LOCKED' : p.code, ip);
      }
      throw p;
    }
  }

  async function session(req: IncomingMessage, res: ServerResponse, path: string, ip: string): Promise<void> {
    const cred = sessionCredential(req, ip);
    const raw = await readJson(req);
    switch (path) {
      case '/v1/identity/stepup/begin':
        parse(S.empty, raw);
        return sendJson(res, 200, await svc.stepUpBegin(cred));
      case '/v1/identity/stepup/complete': {
        const b = parse(S.stepupComplete, raw);
        const r = await svc.stepUpComplete(cred, { challenge: b.challenge, assertion: b.assertion });
        return sendJson(res, r.ok === false ? 401 : 200, r);
      }
      case '/v1/identity/factors/webauthn/begin': {
        const b = parse(S.enrollBegin, raw);
        return sendJson(res, 200, await svc.enrollBegin(cred, b.factor_kind));
      }
      case '/v1/identity/factors/webauthn/complete': {
        const b = parse(S.enrollComplete, raw);
        return sendJson(res, 200, await svc.enrollComplete({ challenge: b.challenge, registration: b.registration, friendlyName: b.friendly_name }));
      }
      case '/v1/identity/factors/totp/begin': {
        parse(S.empty, raw);
        // shown once (otpauth://); the browser sends it back with the first code: nothing is stored before the match
        return sendJson(res, 200, { otpauth_secret: svc.newTotpSecret().otpauthSecret });
      }
      case '/v1/identity/factors/totp/confirm': {
        const b = parse(S.totpConfirm, raw);
        const secret = fromB64u(b.secret);
        if (secret.length < 16 || secret.length > 64) throw new ProblemError(400, 'VALIDATION_FAILED', 'secret length');
        return sendJson(res, 200, await svc.enrollTotpConfirm(cred, { secret, code: b.code, friendlyName: b.friendly_name }));
      }
      case '/v1/identity/recovery-codes':
        parse(S.empty, raw);
        return sendJson(res, 201, await svc.issueRecoveryCodes(cred));
      case '/v1/identity/recovery/request':
        parse(S.empty, raw);
        return sendJson(res, 201, await svc.recoveryOpenRequest({ sessionToken: cred.kind === 'CONSOLE_SESSION' ? cred.sessionToken : '',
          ip, userAgent: String(req.headers['user-agent'] ?? '') }));
      case '/v1/identity/invitations/invite': {
        const b = parse(S.invite, raw);
        const r = await svc.invite(cred, {
          email: b.email, oidcIssuer: b.oidc_issuer, targetRole: b.target_role, targetUsername: b.target_username,
          targetFullName: b.target_full_name, ...(b.ttl_hours ? { ttlHours: b.ttl_hours } : {}),
          ...(b.cpa ? { cpa: { licenseNo: b.cpa.license_no, scopes: b.cpa.scopes, expiresAt: b.cpa.expires_at,
            ...(b.cpa.firm_name ? { firmName: b.cpa.firm_name } : {}),
            ...(b.cpa.engagement_ref ? { engagementRef: b.cpa.engagement_ref } : {}) } } : {}),
        });
        return sendJson(res, 201, r);
      }
    }
  }

  return async (req, res, path, clientIp, requestId) => {
    if (!IDENTITY_HTTP_PATHS.has(path)) return false;
    try {
      if (req.method !== 'POST') throw new ProblemError(405, 'METHOD_NOT_ALLOWED', 'identity routes take POST');
      if (PRE_AUTH.has(path)) await preAuth(req, res, path, clientIp);
      else await session(req, res, path, clientIp);
    } catch (e) {
      sendProblem(res, e, requestId);
    }
    return true;
  };
}
