// Layer 6 lane A — external identity services behind interfaces, each with a LOCAL STUB.
//
// The database trusts only VERIFIED facts that the gateway hands it (see db/migrations/0182 header). In production the
// stubs are replaced by: an OIDC id_token verifier (JWKS of the pinned issuer), a W3C WebAuthn verifier (signature,
// rpIdHash, origin, attestation + FIDO MDS), a KMS-backed MFA_SECRETS keyring, and a mailer for the out-of-band code.
// The stubs never call a network service.
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const b64u = (b: Buffer) => b.toString('base64url');
export const fromB64u = (s: string) => Buffer.from(s, 'base64url');
export const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest();

// ---------------------------------------------------------------------------------------------------------------- OIDC
export interface OidcClaims {
  issuer: string;
  subject: string;
  email: string;
  emailVerified: boolean;
}
export interface OidcVerifier {
  /** Verifies an id_token and returns its claims; throws when it is not valid. */
  verify(idToken: string): Promise<OidcClaims>;
}

/**
 * LOCAL STUB. A stub token is `stub.<base64url JSON {iss, sub, email, email_verified}>`. It checks shape only: no
 * signature. Use it in tests and local development only.
 */
export class LocalStubOidcVerifier implements OidcVerifier {
  static issue(c: { iss: string; sub: string; email: string; email_verified?: boolean }): string {
    return `stub.${b64u(Buffer.from(JSON.stringify({ email_verified: true, ...c }), 'utf8'))}`;
  }
  async verify(idToken: string): Promise<OidcClaims> {
    const m = /^stub\.([A-Za-z0-9_-]+)$/.exec(idToken);
    if (!m) throw new Error('OIDC_INVALID: not a stub id_token');
    const j = JSON.parse(fromB64u(m[1]!).toString('utf8')) as Record<string, unknown>;
    if (typeof j.iss !== 'string' || typeof j.sub !== 'string' || typeof j.email !== 'string') {
      throw new Error('OIDC_INVALID: missing iss / sub / email');
    }
    return { issuer: j.iss, subject: j.sub, email: j.email.trim().toLowerCase(), emailVerified: j.email_verified === true };
  }
}

// ------------------------------------------------------------------------------------------------------------ WebAuthn
export type WebAuthnKind = 'WEBAUTHN_ROAMING_HW' | 'WEBAUTHN_PLATFORM';

/** What the browser sends back after navigator.credentials.get() (stub shape: the challenge is echoed in clear). */
export interface AssertionResponse {
  credentialId: string; // base64url
  challenge: string; // base64url, from clientDataJSON
  origin: string;
  signCount: number;
  signature?: string;
}
/** What the browser sends back after navigator.credentials.create() (stub shape). */
export interface RegistrationResponse {
  credentialId: string;
  challenge: string;
  origin: string;
  publicKeyCose: string; // base64url
  aaguid?: string;
  attestationFmt?: 'packed' | 'fido-u2f' | 'tpm' | 'android-key' | 'apple' | 'none';
  signCount?: number;
  backupEligible?: boolean;
  backupState?: boolean;
}
export interface VerifiedAssertion {
  credentialId: Buffer;
  signCount: number;
}
export interface VerifiedRegistration {
  credentialId: Buffer;
  publicKeyCose: Buffer;
  aaguid: string | null;
  attestationFmt: string | null;
  attestationVerified: boolean;
  mdsStatus: 'FIDO_CERTIFIED' | 'NOT_FOUND' | 'REVOKED' | null;
  backupEligible: boolean;
  backupState: boolean;
  signCount: number;
}
export interface WebAuthnVerifier {
  verifyAssertion(r: AssertionResponse, expected: { challenge: string; origin: string; rpId: string }): Promise<VerifiedAssertion>;
  verifyRegistration(r: RegistrationResponse, expected: { challenge: string; origin: string; rpId: string }): Promise<VerifiedRegistration>;
}

/**
 * LOCAL STUB. Checks the challenge and the origin only. It trusts the declared signCount and attestation format:
 * 'packed' / 'tpm' / 'fido-u2f' / 'android-key' / 'apple' count as verified attestation with MDS status FIDO_CERTIFIED
 * when aaguid is set; 'none' is unverified. A real verifier derives all of this from the signed data.
 */
export class LocalStubWebAuthnVerifier implements WebAuthnVerifier {
  private check(challenge: string, origin: string, expected: { challenge: string; origin: string }) {
    const a = fromB64u(challenge);
    const b = fromB64u(expected.challenge);
    if (a.length !== b.length || !timingSafeEqual(a, b)) throw new Error('WEBAUTHN_INVALID: challenge mismatch');
    if (origin !== expected.origin) throw new Error('WEBAUTHN_INVALID: origin mismatch');
  }
  async verifyAssertion(r: AssertionResponse, expected: { challenge: string; origin: string; rpId: string }) {
    this.check(r.challenge, r.origin, expected);
    if (!Number.isSafeInteger(r.signCount) || r.signCount < 0) throw new Error('WEBAUTHN_INVALID: signCount');
    return { credentialId: fromB64u(r.credentialId), signCount: r.signCount };
  }
  async verifyRegistration(r: RegistrationResponse, expected: { challenge: string; origin: string; rpId: string }) {
    this.check(r.challenge, r.origin, expected);
    const fmt = r.attestationFmt ?? 'none';
    const verified = fmt !== 'none';
    return {
      credentialId: fromB64u(r.credentialId),
      publicKeyCose: fromB64u(r.publicKeyCose),
      aaguid: r.aaguid ?? null,
      attestationFmt: fmt,
      attestationVerified: verified,
      mdsStatus: verified && r.aaguid ? ('FIDO_CERTIFIED' as const) : verified ? ('NOT_FOUND' as const) : null,
      backupEligible: r.backupEligible ?? false,
      backupState: r.backupState ?? false,
      signCount: r.signCount ?? 0,
    };
  }
}

// ------------------------------------------------------------------------------------------- MFA_SECRETS keyring (KMS)
export interface MfaSecretsKeyring {
  readonly keyVersion: number;
  /** HMAC-SHA256 of a recovery code (normalized: upper case, no separators) under the given key version. */
  hmacRecoveryCode(code: string, keyVersion?: number): Buffer;
  encryptTotpSecret(secret: Buffer): Buffer;
  decryptTotpSecret(blob: Buffer, keyVersion: number): Buffer;
}

/** LOCAL STUB: in-memory keys derived from a seed. A real keyring calls the tenant KMS key of purpose MFA_SECRETS. */
export class LocalStubKeyring implements MfaSecretsKeyring {
  readonly keyVersion: number;
  private readonly keys = new Map<number, Buffer>();
  constructor(seed: string = randomBytes(32).toString('hex'), keyVersion = 1) {
    this.keyVersion = keyVersion;
    for (let v = 1; v <= keyVersion; v++) this.keys.set(v, sha256(`${seed}:mfa_secrets:${v}`));
  }
  private key(v: number): Buffer {
    const k = this.keys.get(v);
    if (!k) throw new Error(`KMS: unknown MFA_SECRETS key version ${v}`);
    return k;
  }
  hmacRecoveryCode(code: string, keyVersion = this.keyVersion): Buffer {
    return createHmac('sha256', this.key(keyVersion)).update(normalizeRecoveryCode(code), 'utf8').digest();
  }
  encryptTotpSecret(secret: Buffer): Buffer {
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.key(this.keyVersion), iv);
    const body = Buffer.concat([c.update(secret), c.final()]);
    return Buffer.concat([iv, c.getAuthTag(), body]);
  }
  decryptTotpSecret(blob: Buffer, keyVersion: number): Buffer {
    const d = createDecipheriv('aes-256-gcm', this.key(keyVersion), blob.subarray(0, 12));
    d.setAuthTag(blob.subarray(12, 28));
    return Buffer.concat([d.update(blob.subarray(28)), d.final()]);
  }
}

// -------------------------------------------------------------------------------------------------- out-of-band sender
export interface OobSender {
  sendInvitationCode(email: string, code: string): Promise<void>;
}
/** LOCAL STUB: keeps the messages in memory (tests read them). A real sender uses the tenant mail provider. */
export class LocalStubOobSender implements OobSender {
  readonly sent: Array<{ email: string; code: string }> = [];
  async sendInvitationCode(email: string, code: string) {
    this.sent.push({ email, code });
  }
}

// ---------------------------------------------------------------------------------------------- codes and TOTP (RFC)
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32(b: Buffer): string {
  let bits = 0;
  let v = 0;
  let out = '';
  for (const x of b) {
    v = (v << 8) | x;
    bits += 8;
    while (bits >= 5) {
      out += B32[(v >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(v << (5 - bits)) & 31];
  return out;
}
export const normalizeRecoveryCode = (c: string) => c.toUpperCase().replace(/[^A-Z2-7]/g, '');
/** 128-bit recovery code: 26 base32 characters, shown in groups of 4 with dashes. */
export function newRecoveryCode(): string {
  return base32(randomBytes(16)).match(/.{1,4}/g)!.join('-');
}
/** 6-digit out-of-band invitation code. */
export function newOobCode(): string {
  return String(randomBytes(4).readUInt32BE(0) % 1_000_000).padStart(6, '0');
}

/** RFC 6238 TOTP (HMAC-SHA1, 30 s, 6 digits). */
export function totpAt(secret: Buffer, timestep: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(timestep));
  const h = createHmac('sha1', secret).update(msg).digest();
  const off = h[h.length - 1]! & 15;
  const n = (h.readUInt32BE(off) & 0x7fffffff) % 1_000_000;
  return String(n).padStart(6, '0');
}
export const timestepOf = (ms: number) => Math.floor(ms / 30_000);
/** The matched timestep within ±1 step, or null. The DB refuses a timestep at or below the last accepted one. */
export function matchTotp(secret: Buffer, code: string, nowMs = Date.now()): number | null {
  const t = timestepOf(nowMs);
  for (const s of [t - 1, t, t + 1]) {
    const a = Buffer.from(totpAt(secret, s));
    const b = Buffer.from(code.padStart(6, '0').slice(0, 6));
    if (a.length === b.length && timingSafeEqual(a, b)) return s;
  }
  return null;
}
