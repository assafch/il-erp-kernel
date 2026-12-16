// Test doubles for the real console login. Synthetic data only; no network beyond 127.0.0.1.
//   FakeIdp  — a local OIDC provider: discovery, JWKS (one RSA and one P-256 key, made in the test), token endpoint with
//              PKCE S256 checks. The issuer is a synthetic https name; `transport` maps it to the local server.
//   SoftKey  — a software WebAuthn authenticator (P-256 / ES256 or RSA / RS256): real registrations ("none"
//              attestation) and real signed assertions, with knobs for origin, rpId, flags and the signature counter.
import { createHash, generateKeyPairSync, type KeyObject, randomBytes, sign } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { cborEncode, type CborValue } from '../../src/layer6/a-identity/cbor.js';
import type { OidcTransport } from '../../src/layer6/a-identity/oidc-rp.js';

export const ISSUER = 'https://login.synthetic-idp.example';
export const OTHER_ISSUER = 'https://accounts.other-idp.example';
export const CLIENT_ID = 'synthetic-console-client';
export const CLIENT_SECRET = 'synthetic-client-secret-0123456789';
export const RP_ID = 'console.synthetic-erp.example';
export const ORIGIN = 'https://console.synthetic-erp.example';
export const REDIRECT_URI = `${ORIGIN}/login/oidc/callback`;

const b64u = (b: Buffer) => b.toString('base64url');
const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest();

export interface IdpUser {
  sub: string;
  email: string;
  emailVerified?: boolean;
}

/** changes the id_token the token endpoint returns for one code */
export interface TokenMutation {
  alg?: 'RS256' | 'ES256' | 'none';
  iss?: string;
  aud?: string | string[];
  /** seconds from now; default +300 */
  expIn?: number;
  nonce?: string;
  sub?: string;
  badSignature?: boolean;
  /** return exactly this id_token (replay tests) */
  idToken?: string;
}

interface CodeGrant {
  user: IdpUser;
  nonce: string;
  challenge: string;
  redirectUri: string;
  clientId: string;
  mut: TokenMutation;
}

export class FakeIdp {
  readonly rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  readonly ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  private readonly codes = new Map<string, CodeGrant>();
  /** every id_token the token endpoint has issued, in order */
  readonly issued: string[] = [];
  tokenRequests = 0;
  private server: Server | null = null;
  base = '';

  async start(): Promise<void> {
    this.server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const out = this.route(req.method ?? 'GET', req.url ?? '/', String(req.headers.authorization ?? ''), Buffer.concat(chunks).toString('utf8'));
        res.writeHead(out.status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(out.json));
      });
    });
    await new Promise<void>((r) => this.server!.listen(0, '127.0.0.1', r));
    this.base = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }

  stop(): Promise<void> {
    return new Promise((r) => (this.server ? this.server.close(() => r()) : r()));
  }

  /** maps the synthetic https issuer to the local server; anything else is refused (no network) */
  readonly transport: OidcTransport = async (url, init) => {
    if (!url.startsWith(`${ISSUER}/`)) throw new Error(`fake transport refuses ${url}`);
    const r = await fetch(`${this.base}${url.slice(ISSUER.length)}`, { method: init.method, headers: init.headers, body: init.body });
    return { status: r.status, json: await r.json().catch(() => null) };
  };

  private jwk(k: KeyObject, kid: string, alg: string) {
    return { ...k.export({ format: 'jwk' }), kid, alg, use: 'sig' };
  }

  private route(method: string, url: string, auth: string, body: string): { status: number; json: unknown } {
    const path = url.split('?')[0];
    if (method === 'GET' && path === '/.well-known/openid-configuration') {
      return { status: 200, json: { issuer: ISSUER, authorization_endpoint: `${ISSUER}/authorize`, token_endpoint: `${ISSUER}/token`,
        jwks_uri: `${ISSUER}/jwks`, id_token_signing_alg_values_supported: ['RS256', 'ES256'] } };
    }
    if (method === 'GET' && path === '/jwks') {
      return { status: 200, json: { keys: [this.jwk(this.rsa.publicKey, 'rsa-1', 'RS256'), this.jwk(this.ec.publicKey, 'ec-1', 'ES256')] } };
    }
    if (method === 'POST' && path === '/token') {
      this.tokenRequests += 1;
      const f = new URLSearchParams(body);
      const g = this.codes.get(f.get('code') ?? '');
      this.codes.delete(f.get('code') ?? ''); // single use
      if (!g) return { status: 400, json: { error: 'invalid_grant' } };
      const basic = `Basic ${Buffer.from(`${encodeURIComponent(CLIENT_ID)}:${encodeURIComponent(CLIENT_SECRET)}`).toString('base64')}`;
      if (auth !== basic || f.get('client_id') !== g.clientId) return { status: 401, json: { error: 'invalid_client' } };
      if (f.get('redirect_uri') !== g.redirectUri) return { status: 400, json: { error: 'invalid_grant' } };
      if (b64u(sha256(f.get('code_verifier') ?? '')) !== g.challenge) return { status: 400, json: { error: 'invalid_grant', error_description: 'pkce' } };
      const idToken = g.mut.idToken ?? this.idToken(g.user, g.nonce, g.mut);
      this.issued.push(idToken);
      return { status: 200, json: { id_token: idToken, access_token: b64u(randomBytes(16)), token_type: 'Bearer', expires_in: 300 } };
    }
    return { status: 404, json: { error: 'not_found' } };
  }

  idToken(user: IdpUser, nonce: string, m: TokenMutation = {}): string {
    const alg = m.alg ?? 'RS256';
    const now = Math.floor(Date.now() / 1000);
    const header = { alg, typ: 'JWT', ...(alg === 'none' ? {} : { kid: alg === 'RS256' ? 'rsa-1' : 'ec-1' }) };
    const claims = { iss: m.iss ?? ISSUER, sub: m.sub ?? user.sub, aud: m.aud ?? CLIENT_ID, iat: now, exp: now + (m.expIn ?? 300),
      nonce: m.nonce ?? nonce, email: user.email, email_verified: user.emailVerified ?? true };
    const input = `${b64u(Buffer.from(JSON.stringify(header)))}.${b64u(Buffer.from(JSON.stringify(claims)))}`;
    let sig = alg === 'none' ? Buffer.alloc(0)
      : alg === 'RS256' ? sign('sha256', Buffer.from(input), this.rsa.privateKey)
        : sign('sha256', Buffer.from(input), { key: this.ec.privateKey, dsaEncoding: 'ieee-p1363' });
    if (m.badSignature) sig = Buffer.from(sig.map((x, i) => (i === 5 ? x ^ 0x01 : x)));
    return `${input}.${b64u(sig)}`;
  }

  /**
   * The browser at the IdP: checks the authorization request the console redirected to, "signs the user in" and
   * returns the callback path + query the IdP would redirect back to.
   */
  authorize(location: string, user: IdpUser, mut: TokenMutation = {}): { path: string; state: string; nonce: string } {
    const u = new URL(location);
    if (`${u.origin}${u.pathname}` !== `${ISSUER}/authorize`) throw new Error(`unexpected authorization endpoint ${location}`);
    const p = u.searchParams;
    for (const [k, v] of [['response_type', 'code'], ['client_id', CLIENT_ID], ['redirect_uri', REDIRECT_URI], ['code_challenge_method', 'S256']] as const) {
      if (p.get(k) !== v) throw new Error(`authorization request: ${k}=${p.get(k)}`);
    }
    if (!(p.get('scope') ?? '').split(' ').includes('openid')) throw new Error('scope has no openid');
    const code = b64u(randomBytes(24));
    this.codes.set(code, { user, nonce: p.get('nonce')!, challenge: p.get('code_challenge')!, redirectUri: p.get('redirect_uri')!,
      clientId: p.get('client_id')!, mut });
    const back = new URL(REDIRECT_URI);
    back.searchParams.set('code', code);
    back.searchParams.set('state', p.get('state')!);
    return { path: `${back.pathname}${back.search}`, state: p.get('state')!, nonce: p.get('nonce')! };
  }
}

// ------------------------------------------------------------------------------------------------ WebAuthn
export interface KeyKnobs {
  origin?: string;
  rpId?: string;
  /** default true */
  up?: boolean;
  /** default true */
  uv?: boolean;
  /** force this counter value */
  signCount?: number;
  type?: string;
  /** sign over this challenge instead of the given one */
  challenge?: string;
}

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

export class SoftKey {
  readonly credentialId = randomBytes(32);
  private readonly kp;
  /** null = a synced passkey (counter always 0) */
  constructor(readonly alg: 'ES256' | 'RS256' = 'ES256', public counter: number | null = null) {
    this.kp = alg === 'ES256' ? generateKeyPairSync('ec', { namedCurve: 'P-256' }) : generateKeyPairSync('rsa', { modulusLength: 2048 });
  }

  get credentialIdB64u() {
    return b64u(this.credentialId);
  }

  coseKey(): Buffer {
    const j = this.kp.publicKey.export({ format: 'jwk' }) as { x?: string; y?: string; n?: string; e?: string };
    const m = new Map<CborValue, CborValue>();
    if (this.alg === 'ES256') {
      m.set(1, 2).set(3, -7).set(-1, 1).set(-2, Buffer.from(j.x!, 'base64url')).set(-3, Buffer.from(j.y!, 'base64url'));
    } else {
      m.set(1, 3).set(3, -257).set(-1, Buffer.from(j.n!, 'base64url')).set(-2, Buffer.from(j.e!, 'base64url'));
    }
    return cborEncode(m);
  }

  private clientData(type: string, challenge: string, k: KeyKnobs): Buffer {
    return Buffer.from(JSON.stringify({ type: k.type ?? type, challenge: k.challenge ?? challenge, origin: k.origin ?? ORIGIN, crossOrigin: false }));
  }

  private flags(k: KeyKnobs, extra = 0): number {
    return ((k.up ?? true) ? FLAG_UP : 0) | ((k.uv ?? true) ? FLAG_UV : 0) | extra;
  }

  private counterBytes(k: KeyKnobs): Buffer {
    let n: number;
    if (k.signCount !== undefined) n = k.signCount;
    else if (this.counter === null) n = 0;
    else n = ++this.counter;
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n);
    return b;
  }

  /** the form fields /bind/register expects (navigator.credentials.create, attestation "none") */
  register(challenge: string, k: KeyKnobs = {}): Record<string, string> {
    const idLen = Buffer.alloc(2);
    idLen.writeUInt16BE(this.credentialId.length);
    const authData = Buffer.concat([sha256(k.rpId ?? RP_ID), Buffer.from([this.flags(k, FLAG_AT)]), this.counterBytes(k),
      Buffer.alloc(16), idLen, this.credentialId, this.coseKey()]);
    const att = new Map<CborValue, CborValue>([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]);
    return { credential_id: this.credentialIdB64u, client_data_json: b64u(this.clientData('webauthn.create', challenge, k)),
      attestation_object: b64u(cborEncode(att)) };
  }

  /** the form fields /login/webauthn and /stepup/webauthn expect (navigator.credentials.get) */
  assert(challenge: string, k: KeyKnobs = {}): Record<string, string> {
    const authData = Buffer.concat([sha256(k.rpId ?? RP_ID), Buffer.from([this.flags(k)]), this.counterBytes(k)]);
    const cd = this.clientData('webauthn.get', challenge, k);
    const signed = Buffer.concat([authData, sha256(cd)]);
    const signature = this.alg === 'ES256' ? sign('sha256', signed, { key: this.kp.privateKey, dsaEncoding: 'der' })
      : sign('sha256', signed, this.kp.privateKey);
    return { credential_id: this.credentialIdB64u, client_data_json: b64u(cd), authenticator_data: b64u(authData), signature: b64u(signature) };
  }
}
