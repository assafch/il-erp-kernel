// Layer 6 lane D — envelope encryption with AAD v1 and a per-ciphertext HKDF subkey (06-iam spec §2.1, L6-ADJ-10).
//
//   AAD v1   = 'il-erp-aad-v1' || 0x00 || JCS({t, env, tbl, col, pk, kp, kv})
//   K_ct     = HKDF-SHA256(ikm = DEK, salt = random 32 bytes, info = AAD, length = 32)
//   cipher   = AES-256-GCM(K_ct, nonce = random 96 bits, aad = AAD)
//   envelope = 0x01 || salt(32) || nonce(12) || tag(16) || ciphertext
//
// The AAD binds a ciphertext to its tenant, environment, table, column, row and key version: a ciphertext copied to
// another column of the same row, another row or another tenant fails the GCM tag check (#27). The random salt makes
// every encryption use a fresh subkey, so two encryptions of the same plaintext never share a key or a ciphertext.
// No key material is stored in the database: only the KMS-wrapped DEK (tenant_kms_keys.wrapped_dek).
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { jcs } from '../../layer5/jcs.js';

export type KeyPurpose = 'SECRETS_VAULT' | 'OAUTH_SECRETS' | 'MFA_SECRETS' | 'CRM_CONSENT_HMAC' | 'AP_ATTACHMENTS' | 'BACKUP_ENCRYPT';

export interface AadV1Fields {
  /** tenant_id */
  t: string;
  env: 'LIVE' | 'SANDBOX';
  /** table name, e.g. 'shaam_oauth_tokens' */
  tbl: string;
  /** column name, e.g. 'refresh_token_enc' */
  col: string;
  /** row primary key */
  pk: string;
  kp: KeyPurpose;
  kv: number;
}

export const AAD_V1_PREFIX = 'il-erp-aad-v1';
const ENVELOPE_VERSION = 0x01;
const SALT_LEN = 32;
const NONCE_LEN = 12;
const TAG_LEN = 16;
const HEADER_LEN = 1 + SALT_LEN + NONCE_LEN + TAG_LEN;

export class EnvelopeError extends Error {
  constructor(
    readonly code: 'ENVELOPE_MALFORMED' | 'ENVELOPE_AUTH_FAILED' | 'ENVELOPE_BAD_DEK' | 'ENVELOPE_BAD_AAD',
    message: string,
  ) {
    super(`${code}: ${message}`);
  }
}

const UUIDISH = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IDENT = /^[a-z][a-z0-9_]{0,62}$/;

/** The exact AAD bytes. Every field is required and validated, so two different bindings never print the same. */
export function aadV1(f: AadV1Fields): Buffer {
  if (!UUIDISH.test(f.t)) throw new EnvelopeError('ENVELOPE_BAD_AAD', 't must be a tenant uuid');
  if (f.env !== 'LIVE' && f.env !== 'SANDBOX') throw new EnvelopeError('ENVELOPE_BAD_AAD', 'env must be LIVE or SANDBOX');
  if (!IDENT.test(f.tbl) || !IDENT.test(f.col)) throw new EnvelopeError('ENVELOPE_BAD_AAD', 'tbl / col must be SQL identifiers');
  if (typeof f.pk !== 'string' || f.pk.length < 1 || f.pk.length > 200) throw new EnvelopeError('ENVELOPE_BAD_AAD', 'pk');
  if (!Number.isSafeInteger(f.kv) || f.kv < 1) throw new EnvelopeError('ENVELOPE_BAD_AAD', 'kv must be a positive integer');
  const body = jcs({ t: f.t.toLowerCase(), env: f.env, tbl: f.tbl, col: f.col, pk: f.pk, kp: f.kp, kv: f.kv });
  const aad = Buffer.concat([Buffer.from(AAD_V1_PREFIX, 'ascii'), Buffer.from([0x00]), Buffer.from(body, 'utf8')]);
  // HKDF info is limited to 1024 bytes
  if (aad.length > 1024) throw new EnvelopeError('ENVELOPE_BAD_AAD', 'AAD longer than 1024 bytes');
  return aad;
}

function subkey(dek: Buffer, salt: Buffer, aad: Buffer): Buffer {
  if (dek.length !== 32) throw new EnvelopeError('ENVELOPE_BAD_DEK', 'the DEK must be 32 bytes');
  return Buffer.from(hkdfSync('sha256', dek, salt, aad, 32));
}

export function encryptField(dek: Buffer, plaintext: Buffer | string, f: AadV1Fields): Buffer {
  const aad = aadV1(f);
  const salt = randomBytes(SALT_LEN);
  const nonce = randomBytes(NONCE_LEN);
  const c = createCipheriv('aes-256-gcm', subkey(dek, salt, aad), nonce, { authTagLength: TAG_LEN });
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext), c.final()]);
  return Buffer.concat([Buffer.from([ENVELOPE_VERSION]), salt, nonce, c.getAuthTag(), ct]);
}

export function decryptField(dek: Buffer, envelope: Buffer, f: AadV1Fields): Buffer {
  if (envelope.length < HEADER_LEN || envelope[0] !== ENVELOPE_VERSION) {
    throw new EnvelopeError('ENVELOPE_MALFORMED', 'not an AAD v1 envelope');
  }
  const aad = aadV1(f);
  const salt = envelope.subarray(1, 1 + SALT_LEN);
  const nonce = envelope.subarray(1 + SALT_LEN, 1 + SALT_LEN + NONCE_LEN);
  const tag = envelope.subarray(1 + SALT_LEN + NONCE_LEN, HEADER_LEN);
  const d = createDecipheriv('aes-256-gcm', subkey(dek, salt, aad), nonce, { authTagLength: TAG_LEN });
  d.setAAD(aad);
  d.setAuthTag(tag);
  try {
    return Buffer.concat([d.update(envelope.subarray(HEADER_LEN)), d.final()]);
  } catch {
    // wrong DEK, wrong binding (column swap, other row, other tenant, other key version) or a tampered byte
    throw new EnvelopeError('ENVELOPE_AUTH_FAILED', 'the ciphertext does not belong to this tenant / row / column / key');
  }
}
