// Layer 6 lane D — KMS provider interface and LOCAL STUBS (no network call is ever made; nothing talks to AWS or GCP).
//
//   KmsProvider             generateDataKey / wrap / unwrap a 32-byte DEK under a key reference + encryption context
//   LocalStubKms            in-process stand-in for one provider: AWS KMS il-central-1, GCP KMS me-west1, local PKCS#11.
//                           It validates key references with the same rules as the tenant_kms_keys CHECKs (Israeli region
//                           only; no AWS aliases, no multi-region mrk-* keys; AWS account pinning) and can be switched
//                           off to simulate a provider outage.
//   unwrapDek()             primary provider first; on an outage, the independent secondary wrap (BACKUP_ENCRYPT)
//   restoreDrillWithoutPrimary()  #26: recover a DEK from the GCP me-west1 secondary wrap with the AWS provider disabled
//
// The encryption context {t, env, kp, kv} is bound into every wrap (AWS EncryptionContext / GCP additional auth data):
// a wrapped DEK moved to another tenant, environment, purpose or version does not unwrap.
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';
import { jcs } from '../../layer5/jcs.js';
import type { KeyPurpose } from './envelope.js';

export type PrimaryKmsProvider = 'AWS_KMS_IL' | 'GCP_KMS_IL' | 'AZURE_KEYVAULT_IL' | 'HASHICORP_VAULT' | 'LOCAL_HSM_PKCS11';
export type SecondaryWrapProvider = 'GCP_KMS_ME_WEST1' | 'AWS_KMS_IL' | 'AZURE_KEYVAULT_IL' | 'OFFLINE_HSM_IL';
export type KmsProviderName = PrimaryKmsProvider | SecondaryWrapProvider;

export interface KmsContext {
  t: string;
  env: 'LIVE' | 'SANDBOX';
  kp: KeyPurpose;
  kv: number;
}

export class KmsError extends Error {
  constructor(
    readonly code: 'KMS_KEY_REF_INVALID' | 'KMS_ACCOUNT_NOT_ALLOWED' | 'KMS_UNAVAILABLE' | 'KMS_UNWRAP_FAILED' | 'KMS_NO_PROVIDER',
    message: string,
  ) {
    super(`${code}: ${message}`);
  }
}

export interface KmsProvider {
  readonly name: KmsProviderName;
  /** the only region this provider may use */
  readonly region: string;
  validateKeyRef(keyRef: string): void;
  generateDataKey(keyRef: string, ctx: KmsContext): Promise<{ plaintext: Buffer; wrapped: Buffer }>;
  wrap(keyRef: string, dek: Buffer, ctx: KmsContext): Promise<Buffer>;
  unwrap(keyRef: string, wrapped: Buffer, ctx: KmsContext): Promise<Buffer>;
}

// Same patterns as the tenant_kms_keys CHECKs (0210).
export const KEY_REF_PATTERNS: Readonly<Record<KmsProviderName, RegExp>> = Object.freeze({
  AWS_KMS_IL: /^arn:aws:kms:il-central-1:[0-9]{12}:key\/[0-9a-f-]{36}$/,
  GCP_KMS_IL: /^projects\/[a-z][a-z0-9-]{4,28}[a-z0-9]\/locations\/me-west1\/keyRings\/[A-Za-z0-9_-]{1,63}\/cryptoKeys\/[A-Za-z0-9_-]{1,63}$/,
  GCP_KMS_ME_WEST1: /^projects\/[a-z][a-z0-9-]{4,28}[a-z0-9]\/locations\/me-west1\/keyRings\/[A-Za-z0-9_-]{1,63}\/cryptoKeys\/[A-Za-z0-9_-]{1,63}$/,
  AZURE_KEYVAULT_IL: /^https:\/\/[a-z0-9-]{3,24}\.vault\.azure\.net\/keys\/[A-Za-z0-9-]{1,127}(\/[0-9a-f]{32})?$/,
  HASHICORP_VAULT: /^vault:\/\/[a-z0-9.-]+(:[0-9]{2,5})?\/transit\/keys\/[A-Za-z0-9_.-]{1,128}$/,
  LOCAL_HSM_PKCS11: /^pkcs11:[A-Za-z0-9;=_.%/-]{1,240}$/,
  OFFLINE_HSM_IL: /^pkcs11:[A-Za-z0-9;=_.%/-]{1,240}$/,
});

const REGION: Readonly<Record<KmsProviderName, string>> = Object.freeze({
  AWS_KMS_IL: 'il-central-1', GCP_KMS_IL: 'me-west1', GCP_KMS_ME_WEST1: 'me-west1', AZURE_KEYVAULT_IL: 'israelcentral',
  HASHICORP_VAULT: 'on-prem-il', LOCAL_HSM_PKCS11: 'on-prem-il', OFFLINE_HSM_IL: 'offline-il',
});

/**
 * Local stand-in for one KMS. Each key reference gets its own 32-byte master key, derived from a per-instance random
 * root (so two stub instances never share keys, like two real KMS accounts). Wrapping is AES-256-GCM with the
 * JCS-encoded {ref, ctx} as AAD.
 */
export class LocalStubKms implements KmsProvider {
  readonly region: string;
  private readonly root: Buffer;
  private enabled = true;
  private readonly allowedAccounts: ReadonlySet<string> | null;
  calls = 0;

  constructor(
    readonly name: KmsProviderName,
    o: { allowedAwsAccountIds?: readonly string[]; root?: Buffer } = {},
  ) {
    this.region = REGION[name];
    this.root = o.root ?? randomBytes(32);
    this.allowedAccounts = o.allowedAwsAccountIds ? new Set(o.allowedAwsAccountIds) : null;
  }

  /** simulate a provider outage (or, for #26, a drill with zero permissions on this provider) */
  setEnabled(on: boolean): void {
    this.enabled = on;
  }

  validateKeyRef(keyRef: string): void {
    if (!KEY_REF_PATTERNS[this.name].test(keyRef)) {
      throw new KmsError('KMS_KEY_REF_INVALID', `${keyRef} is not a ${this.name} key in ${this.region} (aliases and mrk-* keys are refused)`);
    }
    if (this.name === 'AWS_KMS_IL' && this.allowedAccounts) {
      const acct = keyRef.split(':')[4]!;
      if (!this.allowedAccounts.has(acct)) throw new KmsError('KMS_ACCOUNT_NOT_ALLOWED', `AWS account ${acct} is not pinned`);
    }
  }

  private master(keyRef: string): Buffer {
    return createHmac('sha256', this.root).update(`${this.name}\u0000${keyRef}`, 'utf8').digest();
  }

  private guard(keyRef: string): void {
    this.calls += 1;
    if (!this.enabled) throw new KmsError('KMS_UNAVAILABLE', `${this.name} (${this.region}) is not reachable`);
    this.validateKeyRef(keyRef);
  }

  async generateDataKey(keyRef: string, ctx: KmsContext): Promise<{ plaintext: Buffer; wrapped: Buffer }> {
    const plaintext = randomBytes(32);
    return { plaintext, wrapped: await this.wrap(keyRef, plaintext, ctx) };
  }

  async wrap(keyRef: string, dek: Buffer, ctx: KmsContext): Promise<Buffer> {
    this.guard(keyRef);
    const nonce = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.master(keyRef), nonce);
    c.setAAD(Buffer.from(jcs({ ref: keyRef, ctx: { ...ctx } }), 'utf8'));
    const ct = Buffer.concat([c.update(dek), c.final()]);
    return Buffer.concat([nonce, c.getAuthTag(), ct]);
  }

  async unwrap(keyRef: string, wrapped: Buffer, ctx: KmsContext): Promise<Buffer> {
    this.guard(keyRef);
    if (wrapped.length < 12 + 16 + 1) throw new KmsError('KMS_UNWRAP_FAILED', 'wrapped DEK too short');
    const d = createDecipheriv('aes-256-gcm', this.master(keyRef), wrapped.subarray(0, 12));
    d.setAAD(Buffer.from(jcs({ ref: keyRef, ctx: { ...ctx } }), 'utf8'));
    d.setAuthTag(wrapped.subarray(12, 28));
    try {
      return Buffer.concat([d.update(wrapped.subarray(28)), d.final()]);
    } catch {
      throw new KmsError('KMS_UNWRAP_FAILED', 'wrong key, wrong encryption context or a tampered wrapped DEK');
    }
  }
}

/** The shape ledger.l6d_kms_key_for_decrypt() returns. */
export interface KmsKeyRow {
  kms_key_id: string;
  key_purpose: KeyPurpose;
  key_version: number;
  kms_provider: PrimaryKmsProvider;
  kms_key_ref: string;
  wrapped_dek_hex: string;
  secondary_wrap_provider?: SecondaryWrapProvider | null;
  secondary_key_ref?: string | null;
  secondary_wrapped_dek_hex?: string | null;
}

export type KmsRegistry = Partial<Record<KmsProviderName, KmsProvider>>;

function provider(reg: KmsRegistry, name: KmsProviderName): KmsProvider {
  const p = reg[name];
  if (!p) throw new KmsError('KMS_NO_PROVIDER', `no ${name} provider configured`);
  return p;
}

/** Primary provider first; only a provider OUTAGE falls back to the independent secondary wrap. */
export async function unwrapDek(reg: KmsRegistry, row: KmsKeyRow, ctx: KmsContext): Promise<{ dek: Buffer; via: KmsProviderName }> {
  try {
    const dek = await provider(reg, row.kms_provider).unwrap(row.kms_key_ref, Buffer.from(row.wrapped_dek_hex, 'hex'), ctx);
    return { dek, via: row.kms_provider };
  } catch (e) {
    if (!(e instanceof KmsError) || e.code !== 'KMS_UNAVAILABLE' || !row.secondary_wrap_provider) throw e;
    return { dek: await unwrapSecondary(reg, row, ctx), via: row.secondary_wrap_provider };
  }
}

async function unwrapSecondary(reg: KmsRegistry, row: KmsKeyRow, ctx: KmsContext): Promise<Buffer> {
  if (!row.secondary_wrap_provider || !row.secondary_key_ref || !row.secondary_wrapped_dek_hex) {
    throw new KmsError('KMS_NO_PROVIDER', `key ${row.kms_key_id} has no secondary wrap`);
  }
  return provider(reg, row.secondary_wrap_provider)
    .unwrap(row.secondary_key_ref, Buffer.from(row.secondary_wrapped_dek_hex, 'hex'), ctx);
}

/**
 * #26 restore drill: recover the DEK with the primary (AWS) provider disabled. The primary is never called; the
 * drill fails unless the secondary wrap lives with a different provider in an Israeli region.
 */
export async function restoreDrillWithoutPrimary(reg: KmsRegistry, row: KmsKeyRow, ctx: KmsContext): Promise<Buffer> {
  if (!row.secondary_wrap_provider || row.secondary_wrap_provider === row.kms_provider) {
    throw new KmsError('KMS_NO_PROVIDER', 'the drill needs a secondary wrap with an independent provider');
  }
  return unwrapSecondary(reg, row, ctx);
}
