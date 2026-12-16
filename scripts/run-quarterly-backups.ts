/**
 * REG-05 Production Per-Tenant Quarterly Backup & Isolated Restore Worker
 * ----------------------------------------------------------------------
 * Statutory Basis: Israeli Bookkeeping Instructions Sec. 25(v)(2) & Annex G.
 *
 * Connects to the LIVE PostgreSQL database as `il_erp_backup_verifier`, enumerates
 * ALL active `LIVE` tenants from `ledger.tenants` (joined with their Israeli
 * residency & statutory retention configuration in `ledger.tenant_residency_and_retention`),
 * and executes a full AES-256-GCM encrypted backup + isolated PG16 restore verification +
 * tagged PDF/UA-1 statutory verification report into verified Israeli Cloud Object Lock
 * (`COMPLIANCE` mode, >= 7/10-year retention) via `S3ObjectLockOffsiteBackupStore`.
 *
 * Fails closed if ANY required cloud WORM environment variable is missing, if the
 * storage provider fails to return a real `x-amz-version-id`, or if ANY tenant
 * backup/restore fails.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Client } from 'pg';
import {
  S3ObjectLockOffsiteBackupStore,
  executeAndVerifyQuarterlyBackup,
  getAsiaJerusalemDateParts,
  type S3ObjectLockTransport,
} from '../src/compliance/quarterly-backup-verifier.js';
import {
  CANONICAL_META_KEY_MAP,
  buildProductionSigV4S3Transport,
  signAwsSigV4,
  validateIsraeliWormEndpoint,
  type ProductionSigV4S3TransportOptions,
  type S3HttpAuthConfig,
  type SigV4Credentials,
} from '../src/compliance/s3-sigv4-transport.js';

export {
  CANONICAL_META_KEY_MAP,
  signAwsSigV4,
  validateIsraeliWormEndpoint,
  type S3HttpAuthConfig,
  type SigV4Credentials,
};

function requireEnv(name: string): string {
  const val = process.env[name]?.trim();
  if (!val) {
    throw new Error(`REG05_PRODUCTION_WORKER_CONFIG_MISSING: Required environment variable ${name} is not set`);
  }
  return val;
}

/**
 * Production S3 Object Lock HTTP transport with full lossless `x-amz-meta-*` round-trip persistence,
 * AWS SigV4 signing, and fail-closed `x-amz-version-id` enforcement.
 */
export function buildDefaultHttpS3Transport(
  endpointUrl: string,
  auth: S3HttpAuthConfig,
  options: ProductionSigV4S3TransportOptions
): S3ObjectLockTransport {
  return buildProductionSigV4S3Transport(endpointUrl, auth, options);
}

async function main(): Promise<void> {
  // REG-05 Residency Guard: Fail closed unless executing on an explicitly attested Israeli host/runner!
  const execRegionIl = requireEnv('EXECUTION_REGION_IL');
  if (
    execRegionIl !== 'il-central-1' &&
    execRegionIl !== 'me-west1' &&
    execRegionIl !== 'israelcentral' &&
    execRegionIl !== 'IL_ONPREM'
  ) {
    throw new Error(
      `REG05_NON_ISRAEL_EXECUTION_HOST_FORBIDDEN: EXECUTION_REGION_IL='${execRegionIl}' is outside Israel; plaintext statutory backup extraction MUST execute inside Israel`
    );
  }
  const dbUrl = requireEnv('PRODUCTION_DATABASE_URL');
  const validatedEndpoint = validateIsraeliWormEndpoint({
    provider: requireEnv('S3_WORM_PROVIDER'),
    regionIl: requireEnv('S3_WORM_REGION_IL'),
    endpointUrl: requireEnv('S3_WORM_ENDPOINT_URL'),
  });
  const provider = validatedEndpoint.provider;
  const bucketName = requireEnv('S3_WORM_BUCKET_IL');
  const offsiteRegionIl = validatedEndpoint.regionIl;
  const kmsKeyArn = requireEnv('S3_WORM_KMS_KEY_ARN');
  const endpointUrl = validatedEndpoint.endpointUrl;
  const authMode = (process.env.S3_WORM_AUTH_MODE?.trim() || 'SIGV4').toUpperCase();
  if (authMode !== 'SIGV4') {
    throw new Error(
      `REG05_BEARER_PROXY_FORBIDDEN_IN_LIVE: S3_WORM_AUTH_MODE='${authMode}' is forbidden in LIVE quarterly backup runs; direct SIGV4 to an allow-listed Israeli endpoint is required`
    );
  }
  const authConfig: S3HttpAuthConfig = {
    mode: 'SIGV4',
    credentials: {
      accessKeyId: requireEnv('S3_WORM_ACCESS_KEY_ID'),
      secretAccessKey: requireEnv('S3_WORM_SECRET_ACCESS_KEY'),
      sessionToken: process.env.S3_WORM_SESSION_TOKEN?.trim() || undefined,
      region: offsiteRegionIl,
    },
  };
  const kmsKeyHex = requireEnv('BACKUP_KMS_KEY_HEX');
  if (!/^[0-9a-fA-F]{64}$/.test(kmsKeyHex)) {
    throw new Error('REG05_INVALID_BACKUP_KMS_KEY_HEX: BACKUP_KMS_KEY_HEX must be 64 hex characters (32 bytes)');
  }
  const kmsBackupKey = Buffer.from(kmsKeyHex, 'hex');

  const ilNow = getAsiaJerusalemDateParts();
  const quarter = (Math.floor((ilNow.month - 1) / 3) + 1) as 1 | 2 | 3 | 4;
  const taxYear = ilNow.year;

  const client = new Client({ connectionString: dbUrl });
  await client.connect();
  try {
    await client.query(`SET ROLE il_erp_backup_verifier`);
    const tenantsRes = await client.query<{
      id: string;
      legal_name: string;
      vat_id: string;
      db_region: string;
      offsite_backup_region: string;
      accounting_retention_years: number;
      actor_id: string;
    }>(
      `SELECT t.id,
              t.legal_name,
              t.vat_id,
              COALESCE(r.db_region, 'il-central-1') AS db_region,
              COALESCE(r.offsite_backup_region, $1) AS offsite_backup_region,
              COALESCE(r.accounting_retention_years, 10)::int AS accounting_retention_years,
              (SELECT u.id
                 FROM ledger.users u
                WHERE u.tenant_id = t.id
                  AND u.is_active = true
                  AND (u.username = 'system_backup_worker' OR u.role = 'SYSTEM_WORKER')
                ORDER BY u.created_at ASC
                LIMIT 1) AS actor_id
         FROM ledger.tenants t
         LEFT JOIN ledger.tenant_residency_and_retention r ON r.tenant_id = t.id
        WHERE t.environment = 'LIVE'
          AND t.is_active = true
        ORDER BY t.id ASC`,
      [offsiteRegionIl]
    );

    if (tenantsRes.rows.length === 0) {
      throw new Error('REG05_NO_ACTIVE_LIVE_TENANTS: Zero active LIVE tenants found for quarterly backup');
    }

    // Region-neutral hosts (storage.googleapis.com, *.blob.core.windows.net) are refused here: they need a
    // module-minted control-plane proof (probeGcsBucketLocation / probeAzureStorageAccountLocation).
    const transport = buildDefaultHttpS3Transport(endpointUrl, authConfig, {
      provider,
      requireSigV4: true,
      expectedRegionIl: offsiteRegionIl,
    });
    const results: Array<Record<string, unknown>> = [];
    const failures: Array<{ tenantId: string; error: string }> = [];

    for (const row of tenantsRes.rows) {
      try {
        if (!row.actor_id) {
          throw new Error(
            `REG05_SYSTEM_BACKUP_ACTOR_NOT_PROVISIONED: Tenant '${row.id}' lacks a dedicated active 'system_backup_worker' / SYSTEM_WORKER user`
          );
        }
        if (row.offsite_backup_region !== offsiteRegionIl) {
          throw new Error(
            `REG05_TENANT_OFFSITE_REGION_MISMATCH: Tenant '${row.id}' configured offsite_backup_region='${row.offsite_backup_region}' does not match worker Israeli endpoint region '${offsiteRegionIl}'`
          );
        }
        const retentionDays = Math.max(2555, row.accounting_retention_years * 365);
        const store = new S3ObjectLockOffsiteBackupStore(
          {
            provider,
            bucketName,
            regionIl: offsiteRegionIl,
            kmsKeyArn,
            objectLockMode: 'COMPLIANCE',
            retentionDays,
          },
          transport
        );
        await client.query('BEGIN');
        await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [row.id]);
        const res = await executeAndVerifyQuarterlyBackup(client, {
          tenantId: row.id,
          taxpayerName: row.legal_name,
          taxpayerVatId: row.vat_id,
          taxYear,
          quarter,
          backupDate: ilNow.isoDate,
          primaryRegionIl: row.db_region,
          offsiteRegionIl,
          actorUserId: row.actor_id,
          offsiteStore: store,
          productionMode: true,
          kmsBackupKey,
          kmsKeyId: kmsKeyArn,
          verifierClient: client,
        });
        await client.query('COMMIT');
        const redactPii = process.env.REDACT_REPORT_PII === 'true';
        results.push({
          tenantHash: redactPii ? crypto.createHash('sha256').update(row.id).digest('hex').slice(0, 16) : row.id,
          ...(redactPii ? {} : { tenantId: row.id, vatId: row.vat_id }),
          verificationId: res.verificationId,
          immutabilityLevel: res.immutabilityLevel,
          auditChainHeadHashHex: res.auditChainHeadHashHex,
          restoredTableCount: res.restoredTableCount,
        });
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        const redactPii = process.env.REDACT_REPORT_PII === 'true';
        failures.push({
          tenantId: redactPii ? crypto.createHash('sha256').update(row.id).digest('hex').slice(0, 16) : row.id,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    const reportPath = path.resolve(
      process.env.QUARTERLY_BACKUP_REPORT_PATH ?? 'artifacts/production-quarterly-backup-report.json'
    );
    fs.mkdirSync(path.dirname(reportPath), { recursive: true });
    const summary = {
      executedAtUtc: new Date().toISOString(),
      executionDateIl: ilNow.isoDate,
      taxYear,
      quarter,
      provider,
      offsiteRegionIl,
      totalLiveTenants: tenantsRes.rows.length,
      succeededCount: results.length,
      failedCount: failures.length,
      results,
      failures,
    };
    fs.writeFileSync(reportPath, JSON.stringify(summary, null, 2), 'utf8');
    console.log(JSON.stringify(summary, null, 2));

    if (failures.length > 0) {
      process.exitCode = 1;
    }
  } finally {
    await client.end();
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error('[REG-05 Production Quarterly Backup Worker FAILED]', err);
    process.exit(1);
  });
}
