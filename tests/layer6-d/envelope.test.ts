// Layer 6 lane D — AAD v1 + per-ciphertext HKDF subkey (06-iam spec §2.1, L6-ADJ-10). Pure TypeScript, no database.
import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { type AadV1Fields, aadV1, decryptField, EnvelopeError, encryptField } from '../../src/layer6/d-kms-network/envelope.js';
import { LocalStubKms } from '../../src/layer6/d-kms-network/kms.js';

const T1 = '01900000-0000-7000-8000-000000000001';
const T2 = '01900000-0000-7000-8000-000000000002';
const base: AadV1Fields = { t: T1, env: 'LIVE', tbl: 'shaam_oauth_tokens', col: 'refresh_token_enc', pk: 'row-1', kp: 'OAUTH_SECRETS', kv: 1 };

describe('Layer 6 lane D — envelope encryption (AAD v1 + HKDF subkey)', () => {
  it('#27 AAD v1 is the exact prefix || 0x00 || JCS byte string', () => {
    const aad = aadV1(base);
    expect(aad.subarray(0, 14).toString('latin1')).toBe('il-erp-aad-v1\u0000');
    expect(aad.subarray(14).toString('utf8')).toBe(
      `{"col":"refresh_token_enc","env":"LIVE","kp":"OAUTH_SECRETS","kv":1,"pk":"row-1","t":"${T1}","tbl":"shaam_oauth_tokens"}`);
  });

  it('#27 column swap, row swap, tenant swap and key-version swap all fail the AAD check', () => {
    const dek = randomBytes(32);
    const ct = encryptField(dek, 'synthetic-refresh-token', base);
    expect(decryptField(dek, ct, base).toString()).toBe('synthetic-refresh-token');
    for (const moved of [
      { ...base, col: 'access_token_enc' },   // column A -> column B in the same row
      { ...base, pk: 'row-2' },                // another row
      { ...base, t: T2 },                      // another tenant
      { ...base, env: 'SANDBOX' as const },    // another environment
      { ...base, kv: 2 },                      // another key version
      { ...base, tbl: 'open_banking_credentials' },
    ]) {
      expect(() => decryptField(dek, ct, moved)).toThrow(EnvelopeError);
    }
    // one flipped byte anywhere -> refused
    const tampered = Buffer.from(ct);
    tampered.writeUInt8(tampered.readUInt8(tampered.length - 1) ^ 0x01, tampered.length - 1);
    expect(() => decryptField(dek, tampered, base)).toThrow(/ENVELOPE_AUTH_FAILED/);
    expect(() => decryptField(randomBytes(32), ct, base)).toThrow(/ENVELOPE_AUTH_FAILED/);
  });

  it('#27 two encryptions of the same plaintext under the same DEK use different subkeys and ciphertexts', () => {
    const dek = randomBytes(32);
    const a = encryptField(dek, 'same', base);
    const b = encryptField(dek, 'same', base);
    expect(a.subarray(1, 33).equals(b.subarray(1, 33))).toBe(false);   // HKDF salt
    expect(a.subarray(33, 45).equals(b.subarray(33, 45))).toBe(false); // GCM nonce
    expect(a.subarray(61).equals(b.subarray(61))).toBe(false);         // ciphertext
    expect(decryptField(dek, a, base).toString()).toBe('same');
    expect(decryptField(dek, b, base).toString()).toBe('same');
  });

  it('#27 the KMS-wrapped DEK is bound to its encryption context (tenant / purpose / version)', async () => {
    const kms = new LocalStubKms('GCP_KMS_IL');
    const ref = 'projects/il-erp-synthetic/locations/me-west1/keyRings/tenants/cryptoKeys/oauth';
    const ctx = { t: T1, env: 'LIVE' as const, kp: 'OAUTH_SECRETS' as const, kv: 1 };
    const { plaintext, wrapped } = await kms.generateDataKey(ref, ctx);
    expect((await kms.unwrap(ref, wrapped, ctx)).equals(plaintext)).toBe(true);
    await expect(kms.unwrap(ref, wrapped, { ...ctx, t: T2 })).rejects.toThrow(/KMS_UNWRAP_FAILED/);
    await expect(kms.unwrap(ref, wrapped, { ...ctx, kv: 2 })).rejects.toThrow(/KMS_UNWRAP_FAILED/);
  });

  it('rejects malformed AAD fields and non-32-byte DEKs', () => {
    expect(() => aadV1({ ...base, t: 'not-a-uuid' })).toThrow(/ENVELOPE_BAD_AAD/);
    expect(() => aadV1({ ...base, tbl: 'Bad-Name' })).toThrow(/ENVELOPE_BAD_AAD/);
    expect(() => aadV1({ ...base, kv: 0 })).toThrow(/ENVELOPE_BAD_AAD/);
    expect(() => encryptField(randomBytes(16), 'x', base)).toThrow(/ENVELOPE_BAD_DEK/);
  });
});
