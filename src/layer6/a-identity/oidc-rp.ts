// Layer 6 lane A — OIDC relying party for the audit console: Authorization Code flow with PKCE (S256), state, nonce,
// and full id_token validation on node:crypto (no dependency).
//
// id_token checks: compact JWS with exactly alg RS256 or ES256 (never 'none', never HS*); the key comes from the
// issuer's JWKS by kid, and its type must match the alg; signature (RS256 = PKCS#1 v1.5, ES256 = raw r||s, IEEE P1363);
// iss = the configured issuer (exact string); aud contains client_id (and azp = client_id when several audiences or
// when azp is present); exp / nbf / iat with a small clock skew; nonce = the nonce of this login (constant time).
// JWKS is cached for a TTL; an unknown kid refetches once (rate-limited), so key rotation works without a restart.
//
// Transport: the default fetcher goes through the Layer 5 anti-SSRF rules (https, port 443, public DNS name, every
// resolved address checked against the bogon list, the socket pinned to that address). Tests inject a transport that
// maps the synthetic https issuer to a local fake server; production never does.
import { createHash, createPublicKey, type KeyObject, randomBytes, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
import type { LookupFunction } from 'node:net';
import https from 'node:https';
import { assertWebhookUrl, resolveAndPin, systemResolver } from '../../layer5/webhooks/ssrf.js';

export class OidcError extends Error {
  constructor(readonly code: string, message: string) {
    super(`${code}: ${message}`);
  }
}

export interface OidcTransportResponse {
  status: number;
  json: unknown;
}
export type OidcTransport = (url: string, init: { method: 'GET' | 'POST'; headers?: Record<string, string>; body?: string }) => Promise<OidcTransportResponse>;

export interface OidcRpConfig {
  /** exact issuer identifier (the `iss` claim and the discovery document's `issuer`); also the oidc_issuers row */
  issuer: string;
  clientId: string;
  /** confidential client: sent as client_secret_basic. Omit for a public client (PKCE only). */
  clientSecret?: string;
  /** must be registered at the IdP exactly, e.g. https://console.example.com/login/oidc/callback */
  redirectUri: string;
  /** default `${issuer}/.well-known/openid-configuration` */
  discoveryUrl?: string;
  /** default ['openid', 'email'] */
  scopes?: string[];
  /** JWKS cache TTL. Default 10 minutes. */
  jwksTtlMs?: number;
  /** default 60 seconds */
  clockSkewSec?: number;
  /** HTTP transport. Default: pinned anti-SSRF https (pinnedHttpsTransport). */
  transport?: OidcTransport;
  now?: () => number;
}

export interface OidcMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}

export interface VerifiedIdToken {
  issuer: string;
  subject: string;
  /** lower-cased, '' when the IdP sent none */
  email: string;
  emailVerified: boolean;
  nonce: string;
  expiresAt: number;
}

export interface AuthRequest {
  url: string;
  state: string;
  nonce: string;
  codeVerifier: string;
}

const b64u = (b: Buffer) => b.toString('base64url');
const ctEqualStr = (a: string, b: string) => {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
};
export const pkceChallenge = (verifier: string) => b64u(createHash('sha256').update(verifier, 'ascii').digest());

interface Jwk {
  kty?: string;
  kid?: string;
  use?: string;
  alg?: string;
  crv?: string;
  n?: string;
  e?: string;
  x?: string;
  y?: string;
}

const MAX_BODY = 256 * 1024;

/** Production transport: anti-SSRF URL rules, DNS resolved once and pinned, TLS verified against the host name. */
export const pinnedHttpsTransport: OidcTransport = async (raw, init) => {
  const url = assertWebhookUrl(raw);
  const pinned = await resolveAndPin(url.hostname, systemResolver);
  const lookup = ((_h: string, opts: { all?: boolean }, cb: (...a: unknown[]) => void) =>
    opts?.all ? cb(null, [{ address: pinned.address, family: pinned.family }]) : cb(null, pinned.address, pinned.family)) as unknown as LookupFunction;
  return new Promise<OidcTransportResponse>((resolve, reject) => {
    const req = https.request(url, { method: init.method, headers: { accept: 'application/json', ...(init.headers ?? {}) }, lookup, timeout: 10_000 }, (res) => {
      const chunks: Buffer[] = [];
      let n = 0;
      res.on('data', (c: Buffer) => {
        n += c.length;
        if (n > MAX_BODY) {
          req.destroy(new OidcError('OIDC_TRANSPORT', 'response too large'));
          return;
        }
        chunks.push(c);
      });
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode ?? 0, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
        } catch {
          reject(new OidcError('OIDC_TRANSPORT', 'response is not JSON'));
        }
      });
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new OidcError('OIDC_TRANSPORT', 'timeout')));
    req.on('error', reject);
    if (init.body) req.write(init.body);
    req.end();
  });
};

export class OidcRelyingParty {
  private meta: Promise<OidcMetadata> | null = null;
  private jwks: { keys: Jwk[]; at: number } | null = null;
  private lastJwksFetch = 0;
  private readonly transport: OidcTransport;
  private readonly now: () => number;

  constructor(readonly cfg: OidcRpConfig) {
    if (!/^https:\/\//.test(cfg.issuer)) throw new Error('OIDC issuer must be an https URL');
    if (!cfg.clientId) throw new Error('OIDC client id is required');
    if (!/^https:\/\//.test(cfg.redirectUri)) throw new Error('OIDC redirect URI must be an https URL');
    this.transport = cfg.transport ?? pinnedHttpsTransport;
    this.now = cfg.now ?? Date.now;
  }

  /** Discovery document, fetched once (a failure is not cached). Its issuer must equal the configured issuer. */
  metadata(): Promise<OidcMetadata> {
    if (!this.meta) {
      const url = this.cfg.discoveryUrl ?? `${this.cfg.issuer.replace(/\/$/, '')}/.well-known/openid-configuration`;
      this.meta = (async () => {
        const r = await this.transport(url, { method: 'GET' });
        const m = r.json as Partial<OidcMetadata> | null;
        if (r.status !== 200 || !m || typeof m !== 'object') throw new OidcError('OIDC_DISCOVERY', `discovery answered ${r.status}`);
        if (m.issuer !== this.cfg.issuer) throw new OidcError('OIDC_DISCOVERY', 'discovery issuer does not match the configured issuer');
        for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as const) {
          if (typeof m[k] !== 'string' || !/^https?:\/\//.test(m[k]!)) throw new OidcError('OIDC_DISCOVERY', `discovery has no ${k}`);
        }
        return m as OidcMetadata;
      })();
      this.meta.catch(() => { this.meta = null; });
    }
    return this.meta;
  }

  /** A fresh authorization request: state, nonce and PKCE verifier (each 256 bits); the caller keeps all three. */
  async authorizationRequest(): Promise<AuthRequest> {
    const m = await this.metadata();
    const state = b64u(randomBytes(32));
    const nonce = b64u(randomBytes(32));
    const codeVerifier = b64u(randomBytes(32));
    const u = new URL(m.authorization_endpoint);
    u.searchParams.set('response_type', 'code');
    u.searchParams.set('client_id', this.cfg.clientId);
    u.searchParams.set('redirect_uri', this.cfg.redirectUri);
    u.searchParams.set('scope', (this.cfg.scopes ?? ['openid', 'email']).join(' '));
    u.searchParams.set('state', state);
    u.searchParams.set('nonce', nonce);
    u.searchParams.set('code_challenge', pkceChallenge(codeVerifier));
    u.searchParams.set('code_challenge_method', 'S256');
    return { url: u.toString(), state, nonce, codeVerifier };
  }

  /** Back-channel code exchange; returns the raw id_token. */
  async exchangeCode(code: string, codeVerifier: string): Promise<string> {
    const m = await this.metadata();
    const body = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: this.cfg.redirectUri,
      client_id: this.cfg.clientId, code_verifier: codeVerifier });
    const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' };
    if (this.cfg.clientSecret) {
      const enc = (s: string) => encodeURIComponent(s);
      headers.authorization = `Basic ${Buffer.from(`${enc(this.cfg.clientId)}:${enc(this.cfg.clientSecret)}`).toString('base64')}`;
    }
    const r = await this.transport(m.token_endpoint, { method: 'POST', headers, body: body.toString() });
    const j = r.json as { id_token?: unknown; error?: unknown } | null;
    if (r.status !== 200 || !j || typeof j.id_token !== 'string') {
      throw new OidcError('OIDC_TOKEN_ENDPOINT', `token endpoint answered ${r.status}${j && typeof j.error === 'string' ? ` (${j.error.slice(0, 60)})` : ''}`);
    }
    return j.id_token;
  }

  private async fetchJwks(): Promise<Jwk[]> {
    const m = await this.metadata();
    this.lastJwksFetch = this.now();
    const r = await this.transport(m.jwks_uri, { method: 'GET' });
    const j = r.json as { keys?: unknown } | null;
    if (r.status !== 200 || !j || !Array.isArray(j.keys)) throw new OidcError('OIDC_JWKS', `JWKS answered ${r.status}`);
    this.jwks = { keys: j.keys as Jwk[], at: this.now() };
    return this.jwks.keys;
  }

  private static pick(keys: Jwk[], kid: string | undefined, alg: 'RS256' | 'ES256'): Jwk | undefined {
    const kty = alg === 'RS256' ? 'RSA' : 'EC';
    const fit = keys.filter((k) => k.kty === kty && (k.use === undefined || k.use === 'sig') && (k.alg === undefined || k.alg === alg)
      && (alg !== 'ES256' || k.crv === 'P-256'));
    if (kid !== undefined) return fit.find((k) => k.kid === kid);
    return fit.length === 1 ? fit[0] : undefined;
  }

  private async keyFor(kid: string | undefined, alg: 'RS256' | 'ES256'): Promise<KeyObject> {
    const ttl = this.cfg.jwksTtlMs ?? 600_000;
    let keys = this.jwks && this.now() - this.jwks.at < ttl ? this.jwks.keys : await this.fetchJwks();
    let k = OidcRelyingParty.pick(keys, kid, alg);
    // unknown kid: the IdP may have rotated. Refetch once, at most every 10 s.
    if (!k && this.now() - this.lastJwksFetch > 10_000) {
      keys = await this.fetchJwks();
      k = OidcRelyingParty.pick(keys, kid, alg);
    }
    if (!k) throw new OidcError('OIDC_KEY', 'no JWKS key for this kid and alg');
    const { kty, crv, n, e, x, y } = k;
    try {
      return createPublicKey({ key: (kty === 'RSA' ? { kty, n, e } : { kty, crv, x, y }) as import('node:crypto').JsonWebKey, format: 'jwk' });
    } catch {
      throw new OidcError('OIDC_KEY', 'JWKS key does not import');
    }
  }

  /** Validates an id_token for THIS login (nonce). Throws OidcError with a specific code. */
  async verifyIdToken(idToken: string, expected: { nonce: string }): Promise<VerifiedIdToken> {
    const parts = idToken.split('.');
    if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]*$/.test(p)) || idToken.length > 16_384) {
      throw new OidcError('OIDC_MALFORMED', 'id_token is not a compact JWS');
    }
    let header: Record<string, unknown>;
    let claims: Record<string, unknown>;
    try {
      header = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8')) as Record<string, unknown>;
      claims = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')) as Record<string, unknown>;
    } catch {
      throw new OidcError('OIDC_MALFORMED', 'id_token header or payload is not JSON');
    }
    const alg = header.alg;
    if (alg !== 'RS256' && alg !== 'ES256') throw new OidcError('OIDC_ALG', `alg ${String(alg)} is not accepted (RS256 / ES256 only)`);
    if (header.crit !== undefined) throw new OidcError('OIDC_ALG', 'crit header is not supported');
    const key = await this.keyFor(typeof header.kid === 'string' ? header.kid : undefined, alg);
    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii');
    const sig = Buffer.from(parts[2]!, 'base64url');
    let ok = false;
    try {
      ok = alg === 'RS256'
        ? key.asymmetricKeyType === 'rsa' && cryptoVerify('sha256', signingInput, key, sig)
        : key.asymmetricKeyType === 'ec' && sig.length === 64 && cryptoVerify('sha256', signingInput, { key, dsaEncoding: 'ieee-p1363' }, sig);
    } catch {
      ok = false;
    }
    if (!ok) throw new OidcError('OIDC_SIGNATURE', 'id_token signature does not verify');

    if (claims.iss !== this.cfg.issuer) throw new OidcError('OIDC_ISSUER', 'iss does not match the configured issuer');
    const aud = claims.aud;
    const auds = typeof aud === 'string' ? [aud] : Array.isArray(aud) ? aud : [];
    if (!auds.includes(this.cfg.clientId)) throw new OidcError('OIDC_AUDIENCE', 'aud does not contain the client id');
    if ((auds.length > 1 || claims.azp !== undefined) && claims.azp !== this.cfg.clientId) {
      throw new OidcError('OIDC_AUDIENCE', 'azp is not the client id');
    }
    const now = Math.floor(this.now() / 1000);
    const skew = this.cfg.clockSkewSec ?? 60;
    if (typeof claims.exp !== 'number' || claims.exp <= now - skew) throw new OidcError('OIDC_EXPIRED', 'id_token expired');
    if (typeof claims.iat !== 'number' || claims.iat > now + skew) throw new OidcError('OIDC_EXPIRED', 'iat is missing or in the future');
    if (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || claims.nbf > now + skew)) throw new OidcError('OIDC_EXPIRED', 'nbf in the future');
    if (typeof claims.nonce !== 'string' || !ctEqualStr(claims.nonce, expected.nonce)) throw new OidcError('OIDC_NONCE', 'nonce mismatch');
    if (typeof claims.sub !== 'string' || claims.sub.length < 1 || claims.sub.length > 255) throw new OidcError('OIDC_MALFORMED', 'sub missing');
    return {
      issuer: claims.iss as string,
      subject: claims.sub,
      email: typeof claims.email === 'string' ? claims.email.trim().toLowerCase() : '',
      emailVerified: claims.email_verified === true,
      nonce: claims.nonce,
      expiresAt: claims.exp,
    };
  }
}
