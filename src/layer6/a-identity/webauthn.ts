// Layer 6 lane A — a minimal, real W3C WebAuthn Level 2 relying-party verifier on node:crypto (no dependency).
//
// It checks what the signed data proves: clientDataJSON type, challenge (constant time), exact origin, no cross-origin
// frame; authenticatorData rpIdHash = SHA-256(rpId), flags UP and (by default) UV; the assertion signature over
// authenticatorData || SHA-256(clientDataJSON) with the STORED credential public key (COSE ES256 or RS256 only).
// The signature counter is read from the signed authenticatorData and handed to the database, which owns the clone rule
// (ledger.l6a_apply_sign_count: a counter that does not grow revokes the factor and raises MFA_CLONE_DETECTED).
//
// Attestation: 'none' and 'packed' (self or x5c) are parsed; a packed signature is checked. No attestation is ever
// reported as VERIFIED: that needs FIDO MDS trust anchors, which this verifier does not hold. So every factor enrolled
// through it is a WEBAUTHN_PLATFORM factor (the DB CHECK refuses WEBAUTHN_ROAMING_HW without verified attestation).
import { createHash, createPublicKey, type KeyObject, timingSafeEqual, verify as cryptoVerify, X509Certificate } from 'node:crypto';
import { type CborValue, cborDecode, cborDecodeFirst } from './cbor.js';
import type { VerifiedRegistration } from './verifiers.js';

export class WebAuthnError extends Error {
  constructor(readonly code: string, message: string) {
    super(`${code}: ${message}`);
  }
}

/** What the browser posts after navigator.credentials.get() — every field base64url. */
export interface WebAuthnAssertion {
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle?: string;
}
/** What the browser posts after navigator.credentials.create() — every field base64url. */
export interface WebAuthnAttestation {
  credentialId: string;
  clientDataJSON: string;
  attestationObject: string;
}
export interface WebAuthnExpected {
  /** base64url challenge the server issued */
  challenge: string;
  /** exact origin, e.g. https://console.example.com */
  origin: string;
  rpId: string;
  /** default true: the UV flag must be set (PIN / biometric), not only UP (touch) */
  requireUserVerification?: boolean;
}
export interface VerifiedWebAuthnAssertion {
  credentialId: Buffer;
  signCount: number;
  userVerified: boolean;
  backupState: boolean;
}

const fromB64u = (s: string, what: string): Buffer => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*={0,2}$/.test(s) || s.length > 16_384) throw new WebAuthnError('WEBAUTHN_MALFORMED', `${what} is not base64url`);
  return Buffer.from(s, 'base64url');
};
const sha256 = (b: Buffer | string) => createHash('sha256').update(b).digest();
const ctEqual = (a: Buffer, b: Buffer) => a.length === b.length && timingSafeEqual(a, b);

// ---------------------------------------------------------------------------------------------- authenticator data
export interface AuthenticatorData {
  rpIdHash: Buffer;
  up: boolean;
  uv: boolean;
  be: boolean;
  bs: boolean;
  at: boolean;
  ed: boolean;
  signCount: number;
  attested?: { aaguid: Buffer; credentialId: Buffer; publicKeyCose: Buffer };
}

export function parseAuthenticatorData(b: Buffer): AuthenticatorData {
  if (b.length < 37) throw new WebAuthnError('WEBAUTHN_MALFORMED', 'authenticatorData shorter than 37 bytes');
  const flags = b[32]!;
  const out: AuthenticatorData = {
    rpIdHash: b.subarray(0, 32), up: (flags & 0x01) !== 0, uv: (flags & 0x04) !== 0, be: (flags & 0x08) !== 0,
    bs: (flags & 0x10) !== 0, at: (flags & 0x40) !== 0, ed: (flags & 0x80) !== 0, signCount: b.readUInt32BE(33),
  };
  let pos = 37;
  if (out.at) {
    if (b.length < pos + 18) throw new WebAuthnError('WEBAUTHN_MALFORMED', 'attested credential data truncated');
    const aaguid = b.subarray(pos, pos + 16);
    const len = b.readUInt16BE(pos + 16);
    pos += 18;
    if (len < 16 || len > 1023 || b.length < pos + len) throw new WebAuthnError('WEBAUTHN_MALFORMED', 'credential id length');
    const credentialId = b.subarray(pos, pos + len);
    pos += len;
    let end: number;
    try {
      end = cborDecodeFirst(b, pos).end;
    } catch {
      throw new WebAuthnError('WEBAUTHN_MALFORMED', 'credential public key is not CBOR');
    }
    out.attested = { aaguid, credentialId, publicKeyCose: b.subarray(pos, end) };
    pos = end;
  }
  if (out.ed) {
    try {
      pos = cborDecodeFirst(b, pos).end;
    } catch {
      throw new WebAuthnError('WEBAUTHN_MALFORMED', 'extensions are not CBOR');
    }
  }
  if (pos !== b.length) throw new WebAuthnError('WEBAUTHN_MALFORMED', 'trailing bytes in authenticatorData');
  return out;
}

// ---------------------------------------------------------------------------------------------- COSE keys
export const COSE_ES256 = -7;
export const COSE_RS256 = -257;

/** A COSE_Key (EC2 P-256 / ES256 or RSA / RS256) as a node KeyObject. Anything else is refused. */
export function coseToPublicKey(cose: Buffer): { key: KeyObject; alg: number } {
  let m: CborValue;
  try {
    m = cborDecode(cose);
  } catch {
    throw new WebAuthnError('WEBAUTHN_KEY_UNSUPPORTED', 'COSE key is not CBOR');
  }
  if (!(m instanceof Map)) throw new WebAuthnError('WEBAUTHN_KEY_UNSUPPORTED', 'COSE key is not a map');
  const kty = m.get(1);
  const alg = m.get(3);
  const bytes = (k: number) => {
    const v = m.get(k);
    if (!Buffer.isBuffer(v)) throw new WebAuthnError('WEBAUTHN_KEY_UNSUPPORTED', `COSE key parameter ${k} missing`);
    return v;
  };
  try {
    if (kty === 2 && alg === COSE_ES256) {
      if (m.get(-1) !== 1) throw new WebAuthnError('WEBAUTHN_KEY_UNSUPPORTED', 'EC2 key is not P-256');
      const x = bytes(-2);
      const y = bytes(-3);
      if (x.length !== 32 || y.length !== 32) throw new WebAuthnError('WEBAUTHN_KEY_UNSUPPORTED', 'P-256 coordinates');
      return { key: createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: x.toString('base64url'), y: y.toString('base64url') }, format: 'jwk' }), alg };
    }
    if (kty === 3 && alg === COSE_RS256) {
      const n = bytes(-1);
      if (n.length < 256) throw new WebAuthnError('WEBAUTHN_KEY_UNSUPPORTED', 'RSA key shorter than 2048 bits');
      return { key: createPublicKey({ key: { kty: 'RSA', n: n.toString('base64url'), e: bytes(-2).toString('base64url') }, format: 'jwk' }), alg };
    }
  } catch (e) {
    if (e instanceof WebAuthnError) throw e;
    throw new WebAuthnError('WEBAUTHN_KEY_UNSUPPORTED', 'COSE key does not import');
  }
  throw new WebAuthnError('WEBAUTHN_KEY_UNSUPPORTED', 'only ES256 (EC2 P-256) and RS256 (RSA) credential keys are accepted');
}

/** WebAuthn signatures: ES256 is ASN.1 DER (not raw r||s), RS256 is RSASSA-PKCS1-v1_5 with SHA-256. */
function verifySig(alg: number, key: KeyObject, data: Buffer, sig: Buffer): boolean {
  try {
    if (alg === COSE_ES256) return cryptoVerify('sha256', data, { key, dsaEncoding: 'der' }, sig);
    if (alg === COSE_RS256) return cryptoVerify('sha256', data, key, sig);
  } catch {
    return false;
  }
  return false;
}

// ---------------------------------------------------------------------------------------------- client data
function checkClientData(raw: Buffer, type: 'webauthn.get' | 'webauthn.create', e: WebAuthnExpected): void {
  let c: Record<string, unknown>;
  try {
    c = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
  } catch {
    throw new WebAuthnError('WEBAUTHN_MALFORMED', 'clientDataJSON is not JSON');
  }
  if (c.type !== type) throw new WebAuthnError('WEBAUTHN_TYPE', `clientData.type is not ${type}`);
  if (typeof c.challenge !== 'string' || !ctEqual(fromB64u(c.challenge, 'challenge'), fromB64u(e.challenge, 'expected challenge'))) {
    throw new WebAuthnError('WEBAUTHN_CHALLENGE', 'challenge mismatch');
  }
  if (c.origin !== e.origin) throw new WebAuthnError('WEBAUTHN_ORIGIN', 'origin mismatch');
  if (c.crossOrigin === true) throw new WebAuthnError('WEBAUTHN_ORIGIN', 'a cross-origin frame is not accepted');
}

function checkAuthData(ad: AuthenticatorData, e: WebAuthnExpected): void {
  if (!ctEqual(ad.rpIdHash, sha256(e.rpId))) throw new WebAuthnError('WEBAUTHN_RPID', 'rpIdHash does not match the RP ID');
  if (!ad.up) throw new WebAuthnError('WEBAUTHN_FLAGS', 'user presence (UP) flag is not set');
  if ((e.requireUserVerification ?? true) && !ad.uv) throw new WebAuthnError('WEBAUTHN_FLAGS', 'user verification (UV) flag is not set');
  if (ad.bs && !ad.be) throw new WebAuthnError('WEBAUTHN_FLAGS', 'backup state without backup eligibility');
}

// ---------------------------------------------------------------------------------------------- assertion
export function verifyWebAuthnAssertion(a: WebAuthnAssertion, e: WebAuthnExpected & { publicKeyCose: Buffer }): VerifiedWebAuthnAssertion {
  const clientData = fromB64u(a.clientDataJSON, 'clientDataJSON');
  const authData = fromB64u(a.authenticatorData, 'authenticatorData');
  const sig = fromB64u(a.signature, 'signature');
  checkClientData(clientData, 'webauthn.get', e);
  const ad = parseAuthenticatorData(authData);
  checkAuthData(ad, e);
  const { key, alg } = coseToPublicKey(e.publicKeyCose);
  if (!verifySig(alg, key, Buffer.concat([authData, sha256(clientData)]), sig)) {
    throw new WebAuthnError('WEBAUTHN_SIGNATURE', 'assertion signature does not verify');
  }
  return { credentialId: fromB64u(a.credentialId, 'credentialId'), signCount: ad.signCount, userVerified: ad.uv, backupState: ad.bs };
}

// ---------------------------------------------------------------------------------------------- registration
const KNOWN_FMT = new Set(['packed', 'fido-u2f', 'tpm', 'android-key', 'apple', 'none']);

function uuidOf(b: Buffer): string | null {
  if (b.every((x) => x === 0)) return null;
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function verifyWebAuthnRegistration(r: WebAuthnAttestation, e: WebAuthnExpected): VerifiedRegistration {
  const clientData = fromB64u(r.clientDataJSON, 'clientDataJSON');
  checkClientData(clientData, 'webauthn.create', e);
  let att: CborValue;
  try {
    att = cborDecode(fromB64u(r.attestationObject, 'attestationObject'));
  } catch (x) {
    if (x instanceof WebAuthnError) throw x;
    throw new WebAuthnError('WEBAUTHN_MALFORMED', 'attestationObject is not CBOR');
  }
  if (!(att instanceof Map)) throw new WebAuthnError('WEBAUTHN_MALFORMED', 'attestationObject is not a map');
  const fmt = att.get('fmt');
  const stmt = att.get('attStmt');
  const authData = att.get('authData');
  if (typeof fmt !== 'string' || !(stmt instanceof Map) || !Buffer.isBuffer(authData)) {
    throw new WebAuthnError('WEBAUTHN_MALFORMED', 'attestationObject needs fmt, attStmt and authData');
  }
  if (!KNOWN_FMT.has(fmt)) throw new WebAuthnError('WEBAUTHN_ATTESTATION', `attestation format ${fmt} is not supported`);
  const ad = parseAuthenticatorData(authData);
  checkAuthData(ad, e);
  if (!ad.attested) throw new WebAuthnError('WEBAUTHN_MALFORMED', 'no attested credential data (AT flag)');
  const { credentialId, publicKeyCose, aaguid } = ad.attested;
  if (!ctEqual(credentialId, fromB64u(r.credentialId, 'credentialId'))) {
    throw new WebAuthnError('WEBAUTHN_MALFORMED', 'credential id does not match the attested credential data');
  }
  const { key, alg } = coseToPublicKey(Buffer.from(publicKeyCose));
  const signed = Buffer.concat([authData, sha256(clientData)]);
  if (fmt === 'none') {
    if (stmt.size !== 0) throw new WebAuthnError('WEBAUTHN_ATTESTATION', "fmt 'none' needs an empty attStmt");
  } else if (fmt === 'packed') {
    const sAlg = stmt.get('alg');
    const sig = stmt.get('sig');
    const x5c = stmt.get('x5c');
    if (typeof sAlg !== 'number' || !Buffer.isBuffer(sig)) throw new WebAuthnError('WEBAUTHN_ATTESTATION', 'packed: alg and sig required');
    if (x5c === undefined) {
      if (sAlg !== alg || !verifySig(alg, key, signed, sig)) throw new WebAuthnError('WEBAUTHN_ATTESTATION', 'packed self-attestation does not verify');
    } else {
      if (!Array.isArray(x5c) || x5c.length === 0 || !Buffer.isBuffer(x5c[0])) throw new WebAuthnError('WEBAUTHN_ATTESTATION', 'packed: bad x5c');
      let leaf: KeyObject;
      try {
        leaf = new X509Certificate(x5c[0]).publicKey;
      } catch {
        throw new WebAuthnError('WEBAUTHN_ATTESTATION', 'packed: x5c leaf does not parse');
      }
      const leafAlg = leaf.asymmetricKeyType === 'ec' ? COSE_ES256 : leaf.asymmetricKeyType === 'rsa' ? COSE_RS256 : 0;
      if (sAlg !== leafAlg || !verifySig(leafAlg, leaf, signed, sig)) throw new WebAuthnError('WEBAUTHN_ATTESTATION', 'packed attestation does not verify');
    }
  }
  // 'fido-u2f' / 'tpm' / 'android-key' / 'apple': parsed, not verified. Unverified attestation is treated like 'none'.
  return {
    credentialId: Buffer.from(credentialId),
    publicKeyCose: Buffer.from(publicKeyCose),
    aaguid: uuidOf(aaguid),
    attestationFmt: fmt,
    attestationVerified: false,
    mdsStatus: null,
    backupEligible: ad.be,
    backupState: ad.bs,
    signCount: ad.signCount,
  };
}
