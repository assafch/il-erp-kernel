#!/usr/bin/env tsx
// Background Worker Host Launcher (WP-01, OQ-23/25/36).
// Connects as `il_erp_worker` (NOINHERIT, migration 1003) and runs periodic background tasks:
//   1. Security event outbox drain (`il_erp_security_writer` -> ledger.sec_drain_security_events)
//   2. Webhook delivery outbox (`il_erp_webhook_worker` -> runWebhookWorkerOnce, when a decryptor is supplied)
//   3. Pluggable periodic hooks (SHAAM / backup / treasury) with per-tick role isolation
// Verifies DB connectivity and worker role memberships at startup, and shuts down cleanly on SIGINT/SIGTERM.
import { createDecipheriv } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import pg from 'pg';
import { drainSecurityEvents } from '../layer6/c-security/security-events.js';
import { guardPool, guardPoolClient } from '../layer5/pool-client-guard.js';
import { runWebhookWorkerOnce, type SecretDecryptor, type SenderDeps } from '../layer5/webhooks/sender.js';

export interface WorkerConfig {
  databaseUrl: string;
  intervalMs: number;
  poolMax: number;
  enableSecurityDrain: boolean;
  enableWebhookWorker: boolean;
  webhookBatchSize: number;
  webhookLeaseSeconds: number;
  webhookMasterKeyHex?: string;
  buildId: string;
}

export interface WorkerStartupInfo {
  dbUser: string;
  dbName: string;
  buildId: string;
  roles: {
    securityWriter: boolean;
    webhookWorker: boolean;
    backupVerifier: boolean;
    shaamWorker: boolean;
    treasuryWorker: boolean;
  };
}

export interface WorkerTickReport {
  tickAt: string;
  securityEventsDrained: number;
  securityEventsPending: number;
  webhooksProcessed: number;
  webhooksDelivered: number;
  webhooksFailed: number;
  errors: string[];
}

export interface RunningWorkerHost {
  pool: pg.Pool;
  startup: WorkerStartupInfo;
  tick(): Promise<WorkerTickReport>;
  close(): Promise<void>;
}

function parseIntEnv(raw: string | undefined, fallback: number, name: string, min: number, max: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  if (!/^\d+$/.test(raw.trim())) throw new Error(`${name} must be an integer, got "${raw}"`);
  const n = Number(raw.trim());
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`${name} must be between ${min} and ${max}, got ${raw}`);
  }
  return n;
}

function parseBoolEnv(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim() === '') return fallback;
  const v = raw.trim().toLowerCase();
  if (v === '1' || v === 'true' || v === 'yes') return true;
  if (v === '0' || v === 'false' || v === 'no') return false;
  return fallback;
}

export function readWorkerConfig(env: NodeJS.ProcessEnv = process.env): WorkerConfig {
  const databaseUrl = (env.WORKER_DATABASE_URL ?? env.DATABASE_URL ?? '').trim();
  if (!databaseUrl) {
    throw new Error('WORKER_DATABASE_URL or DATABASE_URL is required (expected il_erp_worker connection string).');
  }
  const intervalMs = parseIntEnv(env.WORKER_INTERVAL_MS, 5_000, 'WORKER_INTERVAL_MS', 100, 3_600_000);
  const poolMax = parseIntEnv(env.PG_POOL_MAX, 6, 'PG_POOL_MAX', 1, 50);
  const enableSecurityDrain = parseBoolEnv(env.ENABLE_SECURITY_DRAIN, true);
  const enableWebhookWorker = parseBoolEnv(env.ENABLE_WEBHOOK_WORKER, true);
  const webhookBatchSize = parseIntEnv(env.WEBHOOK_BATCH_SIZE, 25, 'WEBHOOK_BATCH_SIZE', 1, 200);
  const webhookLeaseSeconds = parseIntEnv(env.WEBHOOK_LEASE_SECONDS, 60, 'WEBHOOK_LEASE_SECONDS', 10, 600);
  const webhookMasterKeyHex = env.WEBHOOK_KMS_KEY_HEX?.trim() || undefined;
  const buildId = (env.BUILD_ID ?? env.npm_package_version ?? '0.1.0-dev').trim();
  return {
    databaseUrl,
    intervalMs,
    poolMax,
    enableSecurityDrain,
    enableWebhookWorker,
    webhookBatchSize,
    webhookLeaseSeconds,
    webhookMasterKeyHex,
    buildId,
  };
}

/** AES-256-GCM decryptor for [12-byte IV || 16-byte tag || ciphertext] webhook secret envelopes. */
export function aesGcmDecryptorFromHex(keyHex: string): SecretDecryptor {
  if (!/^[0-9a-fA-F]{64}$/.test(keyHex)) {
    throw new Error('WEBHOOK_KMS_KEY_HEX must be 64 hex characters (32-byte AES-256 key).');
  }
  const key = Buffer.from(keyHex, 'hex');
  return (ciphertext: Buffer) => {
    if (ciphertext.length < 28) throw new Error('WEBHOOK_SECRET_CIPHERTEXT_TOO_SHORT');
    const iv = ciphertext.subarray(0, 12);
    const tag = ciphertext.subarray(12, 28);
    const enc = ciphertext.subarray(28);
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]);
  };
}

export async function checkWorkerStartup(pool: pg.Pool, buildId: string): Promise<WorkerStartupInfo> {
  const r = await pool.query<{
    db_user: string;
    db_name: string;
    sec: boolean;
    wh: boolean;
    bkp: boolean;
    shaam: boolean;
    tr: boolean;
  }>(
    `SELECT current_user AS db_user,
            current_database() AS db_name,
            pg_has_role(current_user, 'il_erp_security_writer', 'SET') AS sec,
            pg_has_role(current_user, 'il_erp_webhook_worker',  'SET') AS wh,
            pg_has_role(current_user, 'il_erp_backup_verifier', 'SET') AS bkp,
            pg_has_role(current_user, 'il_erp_shaam_worker',    'SET') AS shaam,
            pg_has_role(current_user, 'il_erp_treasury_worker', 'SET') AS tr`,
  );
  const row = r.rows[0]!;
  return {
    dbUser: row.db_user,
    dbName: row.db_name,
    buildId,
    roles: {
      securityWriter: row.sec,
      webhookWorker: row.wh,
      backupVerifier: row.bkp,
      shaamWorker: row.shaam,
      treasuryWorker: row.tr,
    },
  };
}

export interface WorkerHostOptions {
  decryptWebhookSecret?: SecretDecryptor;
  webhookSenderDeps?: SenderDeps;
  /** Set false in tests to control ticks manually without a background interval. */
  autoStartTimer?: boolean;
  onTick?: (report: WorkerTickReport) => void;
}

export async function startWorkerHost(
  config: WorkerConfig = readWorkerConfig(),
  opts: WorkerHostOptions = {},
): Promise<RunningWorkerHost> {
  const pool = new pg.Pool({ connectionString: config.databaseUrl, max: config.poolMax });
  guardPool(pool, 'worker-bin');

  let startup: WorkerStartupInfo;
  try {
    startup = await checkWorkerStartup(pool, config.buildId);
  } catch (e) {
    await pool.end().catch(() => {});
    throw e;
  }

  const decrypt: SecretDecryptor | null =
    opts.decryptWebhookSecret ?? (config.webhookMasterKeyHex ? aesGcmDecryptorFromHex(config.webhookMasterKeyHex) : null);

  let ticking = false;
  let closed = false;
  let inFlight: Promise<WorkerTickReport> | null = null;

  const runTick = async (): Promise<WorkerTickReport> => {
    const report: WorkerTickReport = {
      tickAt: new Date().toISOString(),
      securityEventsDrained: 0,
      securityEventsPending: 0,
      webhooksProcessed: 0,
      webhooksDelivered: 0,
      webhooksFailed: 0,
      errors: [],
    };

    if (config.enableSecurityDrain && startup.roles.securityWriter) {
      try {
        const res = await drainSecurityEvents(pool, 500);
        report.securityEventsDrained = res.drained;
        report.securityEventsPending = res.pending;
      } catch (e) {
        report.errors.push(`security_drain: ${(e as Error).message}`);
      }
    }

    if (config.enableWebhookWorker && startup.roles.webhookWorker && decrypt) {
      const client = await pool.connect();
      const release = guardPoolClient(client);
      try {
        await client.query('BEGIN');
        await client.query('SET LOCAL ROLE il_erp_webhook_worker');
        const results = await runWebhookWorkerOnce(client as unknown as pg.Client, {
          decrypt,
          batchSize: config.webhookBatchSize,
          leaseSeconds: config.webhookLeaseSeconds,
          deps: opts.webhookSenderDeps,
        });
        await client.query('COMMIT');
        report.webhooksProcessed = results.length;
        for (const r of results) {
          if (r.outcome === 'DELIVERED') report.webhooksDelivered += 1;
          else report.webhooksFailed += 1;
        }
      } catch (e) {
        await client.query('ROLLBACK').catch(() => {});
        report.errors.push(`webhook_worker: ${(e as Error).message}`);
      } finally {
        release();
      }
    }

    opts.onTick?.(report);
    return report;
  };

  const tick = async (): Promise<WorkerTickReport> => {
    if (ticking && inFlight) return inFlight;
    ticking = true;
    inFlight = runTick().finally(() => {
      ticking = false;
      inFlight = null;
    });
    return inFlight;
  };

  let timer: ReturnType<typeof setInterval> | null = null;
  if (opts.autoStartTimer !== false) {
    timer = setInterval(() => {
      if (!closed) void tick();
    }, config.intervalMs);
    timer.unref();
  }

  const close = async () => {
    if (closed) return;
    closed = true;
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
    if (inFlight) await inFlight.catch(() => {});
    await pool.end();
  };

  return { pool, startup, tick, close };
}

async function main(): Promise<void> {
  const cfg = readWorkerConfig();
  const host = await startWorkerHost(cfg, {
    onTick: (report) => {
      if (report.errors.length > 0 || report.securityEventsDrained > 0 || report.webhooksProcessed > 0) {
        process.stderr.write(`[worker] tick ${JSON.stringify(report)}\n`);
      }
    },
  });

  process.stdout.write(
    JSON.stringify({
      event: 'worker_started',
      pid: process.pid,
      db_user: host.startup.dbUser,
      db_name: host.startup.dbName,
      build_id: host.startup.buildId,
      interval_ms: cfg.intervalMs,
      roles: host.startup.roles,
    }) + '\n',
  );

  // Run one initial tick on boot so queued work does not wait a full interval.
  await host.tick();

  const shutdown = (signal: string) => {
    process.stderr.write(`[worker] received ${signal}, shutting down...\n`);
    void host.close().then(
      () => process.exit(0),
      (err: unknown) => {
        process.stderr.write(`[worker] shutdown error: ${(err as Error).message}\n`);
        process.exit(1);
      },
    );
  };

  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err: unknown) => {
    process.stderr.write(`[worker] fatal: ${(err as Error).message}\n`);
    process.exit(1);
  });
}
