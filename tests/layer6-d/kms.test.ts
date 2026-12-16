// Layer 6 lane D — KMS keys (#28), the lifecycle log (#29), ROTATE_KMS_KEY approvals, composite KMS FKs and the
// AWS-free restore drill. Torture items: #25, #26, #28 (+ partial #38, #39, #40). Synthetic data, local KMS stubs only.
import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { decryptField, encryptField } from '../../src/layer6/d-kms-network/envelope.js';
import {
  KmsError, type KmsKeyRow, LocalStubKms, restoreDrillWithoutPrimary, unwrapDek,
} from '../../src/layer6/d-kms-network/kms.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, call, consoleCred, consoleSession, gatewayPool, keyCred, type L6Tenant, mintToken, rawInRequest, seedL6Tenants,
} from '../layer6/l6-harness.js';
import {
  type Actors, actors, asGuard, asRole, consoleCall, expectSqlError, kmsChange, kmsKeys, M, refusal,
} from './l6d-harness.js';

const DB = 'il_erp_l6d_kms_test';
const ACCT = '111122223333';
const awsRef = (acct = ACCT, region = 'il-central-1') => `arn:aws:kms:${region}:${acct}:key/${randomUUID()}`;
const gcpRef = (ring = 'backup') => `projects/il-erp-synthetic/locations/me-west1/keyRings/${ring}/cryptoKeys/tenant-backup`;
const localRef = (s: string) => `pkcs11:token=il-erp-local;object=${s}`;

let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let A: Actors;

async function keyForDecrypt(t: L6Tenant, purpose: string, version: number): Promise<KmsKeyRow> {
  return asRole(DB, 'il_erp_backup_verifier', null, async (c) =>
    (await c.query(`SELECT ledger.l6d_kms_key_for_decrypt($1, $2, $3, $4) AS r`, [t.tenantId, t.env, purpose, version])).rows[0]!.r);
}

describe('Layer 6 lane D — KMS keys, lifecycle and ROTATE_KMS_KEY', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    await asRole(DB, 'il_erp_vendor_admin', null, async (c) => {
      await c.query(`SELECT ledger.set_kernel_vendor_identity('Synthetic Kernel', 'SYNKERNEL', '510000037', 'ספק סינתטי בע"מ', 'SYNVENDOR')`);
      await c.query(`SELECT ledger.l6d_set_allowed_kms_account_ids($1)`, [[ACCT]]);
    });
    pool = gatewayPool(DB);
    A = await actors(DB, S);
  }, 180_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('bootstrap: every tenant gets SECRETS_VAULT, OAUTH_SECRETS, AP_ATTACHMENTS and MFA_SECRETS v1 (metadata only, no key material)', async () => {
    for (const t of [S, L]) {
      const keys = await kmsKeys(DB, t.tenantId);
      // P3 (0364): MFA_SECRETS joined the tenant seed
      expect(keys.map((k) => `${k.key_purpose}:${k.key_version}:${k.status}`).sort()).toEqual(
        ['AP_ATTACHMENTS:1:ACTIVE', 'MFA_SECRETS:1:ACTIVE', 'OAUTH_SECRETS:1:ACTIVE', 'SECRETS_VAULT:1:ACTIVE']);
      expect(keys.every((k) => k.kms_provider === 'LOCAL_HSM_PKCS11' && k.wrapped_dek === null)).toBe(true);
      expect(keys.find((k) => k.key_purpose === 'AP_ATTACHMENTS')!.retention_tax_year).toBe(new Date().getUTCFullYear());
    }
  });

  it('#25 KMS Israel only + account pinning: us-east-1, alias/*, mrk-*, non-Israeli GCP and unpinned AWS accounts are refused', async () => {
    const ins = (ref: string, provider = 'AWS_KMS_IL') => asGuard(DB, null, (c) => c.query(
      `INSERT INTO ledger.tenant_kms_keys (tenant_id, environment, key_purpose, key_version, kms_provider, kms_key_ref)
       VALUES ($1, $2, 'MFA_SECRETS', 1, $3, $4)`, [S.tenantId, S.env, provider, ref]));
    await expectSqlError(ins(awsRef(ACCT, 'us-east-1')), /check/i, '23514');
    await expectSqlError(ins(`arn:aws:kms:il-central-1:${ACCT}:alias/tenant-secrets`), /check/i, '23514');
    await expectSqlError(ins(`arn:aws:kms:il-central-1:${ACCT}:key/mrk-0123456789abcdef0123456789abcdef`), /check/i, '23514');
    await expectSqlError(ins('projects/il-erp-synthetic/locations/us-central1/keyRings/r/cryptoKeys/k', 'GCP_KMS_IL'), /check/i, '23514');
    await expectSqlError(ins(awsRef('999988887777')), /KMS_ACCOUNT_NOT_ALLOWED/, '23514');
    // the stub refuses the same references before any (simulated) network call
    const aws = new LocalStubKms('AWS_KMS_IL', { allowedAwsAccountIds: [ACCT] });
    for (const bad of [awsRef(ACCT, 'us-east-1'), `arn:aws:kms:il-central-1:${ACCT}:alias/x`, awsRef('999988887777')]) {
      expect(() => aws.validateKeyRef(bad)).toThrow(KmsError);
    }
    expect(() => aws.validateKeyRef(awsRef())).not.toThrow();
  });

  it('#26 BACKUP_ENCRYPT needs an independent secondary wrap; restore drill in me-west1 with AWS disabled recovers the data', async () => {
    // no secondary wrap -> the CHECK refuses the commit
    const noSecondary = await refusal(kmsChange(pool, A, {
      op: 'PROVISION', key_purpose: 'BACKUP_ENCRYPT', kms_provider: 'AWS_KMS_IL', kms_key_ref: awsRef(),
    }));
    expect(noSecondary.status).toBe(422);

    const aws = new LocalStubKms('AWS_KMS_IL', { allowedAwsAccountIds: [ACCT] });
    const gcp = new LocalStubKms('GCP_KMS_ME_WEST1');
    const ref = awsRef();
    const ctx = { t: S.tenantId, env: S.env, kp: 'BACKUP_ENCRYPT' as const, kv: 1 };
    const { plaintext: dek, wrapped } = await aws.generateDataKey(ref, ctx);
    const secondary = await gcp.wrap(gcpRef(), dek, ctx);
    const r = await kmsChange(pool, A, {
      op: 'PROVISION', key_purpose: 'BACKUP_ENCRYPT', kms_provider: 'AWS_KMS_IL', kms_key_ref: ref,
      secondary_wrap_provider: 'GCP_KMS_ME_WEST1', secondary_key_ref: gcpRef(),
      wrapped_dek_hex: wrapped.toString('hex'), secondary_wrapped_dek_hex: secondary.toString('hex'),
    });
    expect(r.body).toMatchObject({ event_kind: 'INITIAL_PROVISION', key_purpose: 'BACKUP_ENCRYPT', key_version: 1, status: 'ACTIVE' });

    const backup = encryptField(dek, 'synthetic backup manifest: 0.00 ILS gap',
      { t: S.tenantId, env: S.env, tbl: 'backup_manifests', col: 'body_enc', pk: 'b-1', kp: 'BACKUP_ENCRYPT', kv: 1 });
    const row = await keyForDecrypt(S, 'BACKUP_ENCRYPT', 1);
    aws.setEnabled(false);
    const before = aws.calls;
    const restored = await restoreDrillWithoutPrimary({ AWS_KMS_IL: aws, GCP_KMS_ME_WEST1: gcp }, row, ctx);
    expect(aws.calls).toBe(before);   // zero AWS calls in the drill
    expect(decryptField(restored, backup,
      { t: S.tenantId, env: S.env, tbl: 'backup_manifests', col: 'body_enc', pk: 'b-1', kp: 'BACKUP_ENCRYPT', kv: 1 }).toString())
      .toBe('synthetic backup manifest: 0.00 ILS gap');
    // the normal path falls back to the secondary only on an outage
    expect((await unwrapDek({ AWS_KMS_IL: aws, GCP_KMS_ME_WEST1: gcp }, row, ctx)).via).toBe('GCP_KMS_ME_WEST1');
    aws.setEnabled(true);
    expect((await unwrapDek({ AWS_KMS_IL: aws, GCP_KMS_ME_WEST1: gcp }, row, ctx)).via).toBe('AWS_KMS_IL');
  });

  it('#28 lifecycle: rotate with an approved token + event, no parallel ROTATING, RETIRED still decrypts, no way back to ACTIVE', async () => {
    // attach a wrapped DEK to v1 while it is ACTIVE (worker path)
    const local = new LocalStubKms('LOCAL_HSM_PKCS11');
    const v1 = (await kmsKeys(DB, S.tenantId)).find((k) => k.key_purpose === 'SECRETS_VAULT' && k.key_version === 1)!;
    const v1ref = localRef(`${S.tenantId}-secrets_vault-v1`);
    const ctx1 = { t: S.tenantId, env: S.env, kp: 'SECRETS_VAULT' as const, kv: 1 };
    const g1 = await local.generateDataKey(v1ref, ctx1);
    await asRole(DB, 'il_erp_webhook_worker', null, (c) =>
      c.query(`SELECT ledger.l6d_kms_attach_wrapped_dek($1, $2, $3, NULL)`, [S.tenantId, v1.id, g1.wrapped]));
    await expectSqlError(asRole(DB, 'il_erp_webhook_worker', null, (c) =>
      c.query(`SELECT ledger.l6d_kms_attach_wrapped_dek($1, $2, $3, NULL)`, [S.tenantId, v1.id, Buffer.alloc(40, 7)])),
    /KMS_KEY_IMMUTABLE|KMS_DEK_ALREADY_SET/);
    const secret = encryptField(g1.plaintext, 'synthetic-client-secret',
      { t: S.tenantId, env: S.env, tbl: 'webhook_endpoint_secrets', col: 'secret_enc', pk: 'w-1', kp: 'SECRETS_VAULT', kv: 1 });

    const rot = await kmsChange(pool, A, { op: 'ROTATE', key_purpose: 'SECRETS_VAULT', kms_provider: 'LOCAL_HSM_PKCS11',
      kms_key_ref: localRef('secrets-v2') });
    expect(rot.body).toMatchObject({ event_kind: 'ROTATED_IN', key_version: 2, status: 'ACTIVE', previous_version: 1 });

    // a second rotation while v1 is still ROTATING is refused (two ROTATING keys never exist)
    const second = await refusal(call(pool, consoleCred(A.requester), 'CONSOLE', M.l6d_kms_preview!,
      { change: { op: 'ROTATE', key_purpose: 'SECRETS_VAULT', kms_provider: 'LOCAL_HSM_PKCS11', kms_key_ref: localRef('v3') } }));
    expect(second).toMatchObject({ status: 409, code: 'KMS_ROTATION_IN_PROGRESS' });

    const ret = await kmsChange(pool, A, { op: 'RETIRE', key_purpose: 'SECRETS_VAULT', key_version: 1 });
    expect(ret.body).toMatchObject({ event_kind: 'RETIRED', key_version: 1, status: 'RETIRED' });

    // RETIRED keeps decrypting archives
    const row1 = await keyForDecrypt(S, 'SECRETS_VAULT', 1);
    expect(row1).toMatchObject({ status: 'RETIRED', key_version: 1 });
    const dek = (await unwrapDek({ LOCAL_HSM_PKCS11: local }, row1, ctx1)).dek;
    expect(decryptField(dek, secret,
      { t: S.tenantId, env: S.env, tbl: 'webhook_endpoint_secrets', col: 'secret_enc', pk: 'w-1', kp: 'SECRETS_VAULT', kv: 1 })
      .toString()).toBe('synthetic-client-secret');

    // RETIRED -> ACTIVE: refused even for the guard role
    await expectSqlError(asGuard(DB, null, (c) =>
      c.query(`UPDATE ledger.tenant_kms_keys SET status = 'ACTIVE' WHERE id = $1`, [v1.id])), /KMS_KEY_LIFECYCLE/);
    // a rotation without a kms_key_events row: refused at COMMIT
    await expectSqlError(asGuard(DB, null, async (c) => {
      await c.query(`UPDATE ledger.tenant_kms_keys SET status = 'ROTATING'
                      WHERE tenant_id = $1 AND key_purpose = 'SECRETS_VAULT' AND key_version = 2`, [S.tenantId]);
      await c.query(`INSERT INTO ledger.tenant_kms_keys (tenant_id, environment, key_purpose, key_version, kms_provider, kms_key_ref)
                     VALUES ($1, $2, 'SECRETS_VAULT', 3, 'LOCAL_HSM_PKCS11', $3)`, [S.tenantId, S.env, localRef('v3')]);
    }), /KMS_EVENT_REQUIRED/);

    // events: one per token, each with its own consumed token
    const ev = await consoleCall(pool, A.owner, 'l6d_kms_events_list', {});
    const kinds = (ev.body as Array<{ event_kind: string; approval_token_id: string }>);
    expect(kinds.filter((e) => e.event_kind === 'ROTATED_IN' || e.event_kind === 'RETIRED').length).toBeGreaterThanOrEqual(2);
    expect(new Set(kinds.map((e) => e.approval_token_id)).size).toBe(kinds.length);

    // SHRED the RETIRED secrets key: the DEK is destroyed and decryption is refused from now on
    const sh = await kmsChange(pool, A, { op: 'SHRED', key_purpose: 'SECRETS_VAULT', key_version: 1 });
    expect(sh.body).toMatchObject({ event_kind: 'SHREDDED', status: 'SHREDDED' });
    expect((await kmsKeys(DB, S.tenantId)).find((k) => k.id === v1.id)!.wrapped_dek).toBeNull();
    await expectSqlError(keyForDecrypt(S, 'SECRETS_VAULT', 1), /KMS_KEY_SHREDDED/);
  });

  it('#28 shredding BACKUP_ENCRYPT, or AP_ATTACHMENTS inside 7 years / legal hold, is refused', async () => {
    // AP_ATTACHMENTS: rotate the current tax-year key, retire v1, try to shred it
    await kmsChange(pool, A, { op: 'ROTATE', key_purpose: 'AP_ATTACHMENTS', kms_provider: 'LOCAL_HSM_PKCS11', kms_key_ref: localRef('ap-v2') });
    await kmsChange(pool, A, { op: 'RETIRE', key_purpose: 'AP_ATTACHMENTS', key_version: 1 });
    const ap = await refusal(kmsChange(pool, A, { op: 'SHRED', key_purpose: 'AP_ATTACHMENTS', key_version: 1 }));
    expect(ap.status).toBe(422);
    expect(ap.message).toMatch(/7-year retention window/);

    // uploads keep working after v1 is RETIRED: a caller that names no version gets the ACTIVE one (v2)
    const up = await admin(DB, (c) => c.query<{ kms_key_version: number }>(
      `INSERT INTO ledger.ap_inbox_files (tenant_id, environment, source_channel, file_sha256, quarantine_uri, uploaded_by)
       VALUES ($1, $2, 'EMAIL', $3, 's3://q/after-retire.pdf', $4) RETURNING kms_key_version`,
      [S.tenantId, S.env, Buffer.alloc(32, 7), S.ownerId]));
    expect(up.rows[0]!.kms_key_version).toBe(2);
    // naming the RETIRED version for a new file is refused
    await expectSqlError(admin(DB, (c) => c.query(
      `INSERT INTO ledger.ap_inbox_files (tenant_id, environment, source_channel, file_sha256, quarantine_uri, uploaded_by, kms_key_version)
       VALUES ($1, $2, 'EMAIL', $3, 's3://q/retired.pdf', $4, 1)`, [S.tenantId, S.env, Buffer.alloc(32, 8), S.ownerId])),
    /KMS_KEY_NOT_USABLE/);

    // BACKUP_ENCRYPT: never shredded (live tenant, fresh actors)
    const LA = await actors(DB, L);
    const aws = new LocalStubKms('AWS_KMS_IL', { allowedAwsAccountIds: [ACCT] });
    const gcp = new LocalStubKms('GCP_KMS_ME_WEST1');
    for (const v of [1, 2]) {
      const ctx = { t: L.tenantId, env: L.env, kp: 'BACKUP_ENCRYPT' as const, kv: v };
      const ref = awsRef();
      const g = await aws.generateDataKey(ref, ctx);
      await kmsChange(pool, LA, { op: v === 1 ? 'PROVISION' : 'ROTATE', key_purpose: 'BACKUP_ENCRYPT', kms_provider: 'AWS_KMS_IL',
        kms_key_ref: ref, secondary_wrap_provider: 'GCP_KMS_ME_WEST1', secondary_key_ref: gcpRef(),
        wrapped_dek_hex: g.wrapped.toString('hex'), secondary_wrapped_dek_hex: (await gcp.wrap(gcpRef(), g.plaintext, ctx)).toString('hex') });
    }
    await kmsChange(pool, LA, { op: 'RETIRE', key_purpose: 'BACKUP_ENCRYPT', key_version: 1 });
    const bk = await refusal(kmsChange(pool, LA, { op: 'SHRED', key_purpose: 'BACKUP_ENCRYPT', key_version: 1 }));
    expect(bk.status).toBe(422);
    expect(bk.message).toMatch(/never crypto-shredded/);
  });

  it('ROTATE_KMS_KEY approvals: OWNER-only approver, dual control, payload binding, stale revision', async () => {
    const change = { op: 'ROTATE', key_purpose: 'OAUTH_SECRETS', kms_provider: 'LOCAL_HSM_PKCS11', kms_key_ref: localRef('oauth-v2') };
    const pv = (s = A.requester) => call(pool, consoleCred(s), 'CONSOLE', M.l6d_kms_preview!, { change });
    // a BOOKKEEPER approver is refused (allowed_approver_roles = {OWNER})
    const owner2 = await consoleSession(DB, S, S.ownerId, { stepup: true });
    const p1 = (await pv(owner2)).body as { preview_id: string };
    const bkMint = await refusal(mintToken(pool, A.requester, p1.preview_id));
    expect(bkMint).toMatchObject({ status: 403, code: 'APPROVAL_APPROVER_INVALID' });
    // the OWNER cannot approve the OWNER's own preview
    const self = await refusal(mintToken(pool, A.owner, p1.preview_id));
    expect(self).toMatchObject({ status: 403, code: 'APPROVAL_DUAL_CONTROL_VIOLATION' });

    // payload binding: approve X, commit Y -> refused
    const p2 = (await pv()).body as { preview_id: string; target_id: string };
    expect(p2.target_id).toBe(S.tenantId);
    const tok = await mintToken(pool, A.owner, p2.preview_id);
    const swapped = await refusal(call(pool, consoleCred(A.requester), 'CONSOLE', M.l6d_kms_commit!,
      { change: { ...change, kms_key_ref: localRef('attacker') }, approval_token_id: tok }));
    expect(swapped).toMatchObject({ status: 409, code: 'APPROVAL_PAYLOAD_MISMATCH' });

    // stale: another KMS commit bumps kms_revision, so the old token no longer commits
    await kmsChange(pool, A, { op: 'PROVISION', key_purpose: 'CRM_CONSENT_HMAC', kms_provider: 'LOCAL_HSM_PKCS11', kms_key_ref: localRef('crm-v1') });
    const stale = await refusal(call(pool, consoleCred(A.requester), 'CONSOLE', M.l6d_kms_commit!, { change, approval_token_id: tok }));
    expect(stale).toMatchObject({ status: 409, code: 'REVISION_CONFLICT' });
  });

  it('#40 (partial) console-only: AGENT keys and MCP never preview or commit a KMS change (gateway and database)', async () => {
    const gw = await refusal(call(pool, keyCred(S.keys.agent), 'MCP', M.l6d_kms_preview!,
      { change: { op: 'RETIRE', key_purpose: 'SECRETS_VAULT', key_version: 2 } }));
    expect(gw).toMatchObject({ status: 403, code: 'CONSOLE_ONLY_OPERATION' });
    await expectSqlError(rawInRequest(pool, { kind: 'API_KEY', key: S.keys.agent }, 'MCP', 'il_erp_preview', (c) =>
      c.query(`SELECT ledger.l6d_kms_preview($1::jsonb)`, [JSON.stringify({ op: 'RETIRE', key_purpose: 'SECRETS_VAULT', key_version: 2 })])),
    /CONSOLE_ONLY_ACTION/);
  });

  it('#39 (partial) least privilege: OPERATOR cannot read KMS metadata; tier roles have no direct table access', async () => {
    // lane P2 (owner decision 3): the operator's INTEGRATION key stops at the gateway; its console session reaches the DB rule
    const viaKey = await refusal(call(pool, keyCred(S.keys.operatorIntegration), 'REST', M.l6d_kms_keys_list!, {}));
    expect(viaKey).toMatchObject({ status: 403, code: 'CONSOLE_ONLY_OPERATION' });
    const op = await refusal(call(pool, consoleCred(await consoleSession(DB, S, S.operatorId)), 'CONSOLE', M.l6d_kms_keys_list!, {}));
    expect(op).toMatchObject({ status: 403, code: 'SECURITY_ROLE_REQUIRED' });
    const owner = await consoleCall(pool, A.owner, 'l6d_kms_keys_list', {});
    const keys = (owner.body as { keys: Array<Record<string, unknown>> }).keys;
    expect(keys.length).toBeGreaterThan(3);
    expect(keys.every((k) => !('wrapped_dek' in k) && !('wrapped_dek_hex' in k))).toBe(true);
    for (const role of ['il_erp_tier1_ro', 'il_erp_tier3_post', 'il_erp_cpa_auditor']) {
      await expectSqlError(asRole(DB, role, S.tenantId, (c) => c.query(`SELECT * FROM ledger.tenant_kms_keys`)), /permission denied/);
    }
  });

  it('composite KMS FK: an AP inbox file cannot name a key version that does not exist', async () => {
    await expectSqlError(admin(DB, (c) => c.query(
      `INSERT INTO ledger.ap_inbox_files (tenant_id, environment, source_channel, file_sha256, quarantine_uri, uploaded_by,
                                          kms_key_version)
       VALUES ($1, $2, 'EMAIL', $3, 's3://q/fk.pdf', $4, 9)`, [S.tenantId, S.env, Buffer.alloc(32, 1), S.ownerId])),
    /kms_key|foreign key/i, '23503');
  });

  it('#38 (partial) server time: a forged kms_key_events.created_at is replaced by now(); events are append-only', async () => {
    const k = (await kmsKeys(DB, S.tenantId)).find((x) => x.key_purpose === 'OAUTH_SECRETS' && x.key_version === 1)!;
    const r = await asGuard(DB, null, (c) => c.query<{ id: string; created_at: Date }>(
      `INSERT INTO ledger.kms_key_events (tenant_id, kms_key_id, event_kind, actor_user_id, created_at)
       VALUES ($1, $2, 'INITIAL_PROVISION', $3, '2020-01-01') RETURNING id, created_at`, [S.tenantId, k.id, S.ownerId]));
    expect(Date.now() - r.rows[0]!.created_at.getTime()).toBeLessThan(60_000);
    await expectSqlError(asGuard(DB, null, (c) => c.query(`DELETE FROM ledger.kms_key_events WHERE id = $1`, [r.rows[0]!.id])),
      /KMS_EVENTS_APPEND_ONLY|permission denied/);   // no DELETE grant at all, and the trigger behind it
  });
});
