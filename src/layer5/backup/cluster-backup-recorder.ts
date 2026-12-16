// Layer 5 — cluster backup verification recorder (#4 backup_verification_runs,
// #15 backup_verification_tenant_results; §25, L5-ADJ-17, torture #32).
//
// Thin adapter over the existing per-tenant engine in src/compliance/quarterly-backup-verifier.ts
// (left unchanged): each tenant's QuarterlyBackupVerificationResult becomes one #15 row of a
// cluster run. The client must be in role il_erp_backup_verifier (all writes go through the
// il_erp_guard functions backup_run_start / _record_tenant_result / _complete).
import type { Client } from 'pg';
import type { QuarterlyBackupVerificationResult } from '../../compliance/quarterly-backup-verifier.js';

export type ClusterBackupKind = 'ON_DEMAND' | 'QUARTERLY_PRIMARY_SECONDARY' | 'QUARTERLY_PHYSICAL_ANCHOR' | 'RESTORE_DRILL';

export interface ClusterRunStart {
  clusterId: string;
  backupKind: ClusterBackupKind;
  quarterCode: string | null; // 'YYYY-Qn'
  primaryRegion: string;
  secondaryRegion: string;
  physicalAnchorLocationRef?: string | null;
  verifierServiceId: string;
  triggeredByUserId?: string | null;
}

export interface TenantRestoreResult {
  tenantId: string;
  rowCounts: Record<string, number>;
  auditChainHeadHash: Buffer; // 32 bytes
  sampledDocId?: string | null;
  sampledDocSha256?: Buffer | null;
  verifiedOk: boolean;
}

export interface ClusterRunCompletion {
  status: 'VERIFIED' | 'FAILED';
  artifactSha256: Buffer | null;
  wormManifestSha256: Buffer | null;
  backupStorageUri: string | null;
  restoreVerified: boolean;
  cloudLocationAttestationRef?: string | null;
}

/**
 * Maps the per-tenant engine's result onto a #15 row. The restore is "ok" only when every
 * table's restored row count equals the live count and the audit head is a 32-byte digest.
 */
export function tenantResultFromQuarterlyVerification(
  tenantId: string,
  result: Pick<QuarterlyBackupVerificationResult, 'rowCounts' | 'restoredRowCounts' | 'auditChainHeadHashHex'>,
  sample?: { docId: string; docSha256: Buffer }
): TenantRestoreResult {
  if (!/^[0-9a-fA-F]{64}$/.test(result.auditChainHeadHashHex)) {
    throw new Error('L5_BACKUP_AUDIT_HEAD_FORMAT: auditChainHeadHashHex must be 64 hex characters');
  }
  const live = result.rowCounts as Record<string, number>;
  const restored = result.restoredRowCounts as Record<string, number>;
  const tables = new Set([...Object.keys(live), ...Object.keys(restored)]);
  let countsMatch = tables.size > 0;
  for (const t of tables) {
    if (live[t] !== restored[t]) countsMatch = false;
  }
  return {
    tenantId,
    rowCounts: { ...restored },
    auditChainHeadHash: Buffer.from(result.auditChainHeadHashHex, 'hex'),
    sampledDocId: sample?.docId ?? null,
    sampledDocSha256: sample?.docSha256 ?? null,
    verifiedOk: countsMatch,
  };
}

export async function startClusterBackupRun(client: Client, run: ClusterRunStart): Promise<string> {
  const r = await client.query<{ id: string }>(
    `SELECT ledger.backup_run_start($1,$2,$3,$4,$5,$6,$7,$8) AS id`,
    [run.clusterId, run.backupKind, run.quarterCode, run.primaryRegion, run.secondaryRegion,
     run.physicalAnchorLocationRef ?? null, run.verifierServiceId, run.triggeredByUserId ?? null]
  );
  return r.rows[0]!.id;
}

export async function recordTenantRestoreResult(client: Client, runId: string, t: TenantRestoreResult): Promise<string> {
  const r = await client.query<{ id: string }>(
    `SELECT ledger.backup_run_record_tenant_result($1,$2,$3::jsonb,$4,$5,$6,$7) AS id`,
    [runId, t.tenantId, JSON.stringify(t.rowCounts), t.auditChainHeadHash, t.sampledDocId ?? null,
     t.sampledDocSha256 ?? null, t.verifiedOk]
  );
  return r.rows[0]!.id;
}

export async function completeClusterBackupRun(client: Client, runId: string, c: ClusterRunCompletion): Promise<void> {
  await client.query(`SELECT ledger.backup_run_complete($1,$2,$3,$4,$5,$6,$7)`, [
    runId, c.status, c.artifactSha256, c.wormManifestSha256, c.backupStorageUri, c.restoreVerified,
    c.cloudLocationAttestationRef ?? null,
  ]);
}

/** Start -> one #15 row per tenant -> complete. VERIFIED only if every tenant restored ok. */
export async function recordClusterBackupRun(
  client: Client,
  run: ClusterRunStart,
  tenants: TenantRestoreResult[],
  completion: Omit<ClusterRunCompletion, 'status'>
): Promise<{ runId: string; status: 'VERIFIED' | 'FAILED' }> {
  const runId = await startClusterBackupRun(client, run);
  for (const t of tenants) await recordTenantRestoreResult(client, runId, t);
  const status = tenants.length > 0 && tenants.every((t) => t.verifiedOk) ? 'VERIFIED' : 'FAILED';
  await completeClusterBackupRun(client, runId, { ...completion, status });
  return { runId, status };
}
