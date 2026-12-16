#!/usr/bin/env tsx
// Production REST Gateway Launcher (WP-01).
// Connects as `il_erp_gateway` (NOINHERIT), verifies database connectivity and schema/build readiness
// at boot, mounts all Layer 5/6 route modules + /v1/api-keys, exposes /healthz and /readyz, and
// shuts down gracefully on SIGINT / SIGTERM.
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { pathToFileURL } from 'node:url';
import pg from 'pg';
import type { IdentityHttpHandler } from '../layer6/a-identity/http.js';
import { API_KEYS_MODULE } from '../layer5/api-keys-routes.js';
import { guardPool } from '../layer5/pool-client-guard.js';
import { createRestServer } from '../layer5/rest.js';
import type { RouteModule } from '../layer5/route-kit.js';
import { ROUTE_MODULES } from '../layer5/route-modules.js';

export interface GatewayConfig {
  databaseUrl: string;
  host: string;
  port: number;
  trustedProxies: string[];
  poolMax: number;
  securityDrainIntervalMs: number;
  buildId: string;
  expectedEdition?: string;
}

export interface GatewayStartupInfo {
  dbUser: string;
  dbName: string;
  buildId: string;
  schemaReady: boolean;
}

export interface RunningGateway {
  server: Server;
  pool: pg.Pool;
  host: string;
  port: number;
  baseUrl: string;
  startup: GatewayStartupInfo;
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

export function readGatewayConfig(env: NodeJS.ProcessEnv = process.env): GatewayConfig {
  const databaseUrl = (env.DATABASE_URL ?? '').trim();
  if (!databaseUrl) {
    throw new Error('DATABASE_URL is required (expected il_erp_gateway connection string).');
  }
  const host = (env.HOST ?? '127.0.0.1').trim() || '127.0.0.1';
  const port = parseIntEnv(env.PORT, 3000, 'PORT', 0, 65535);
  const proxyRaw = env.TRUST_PROXY ?? env.IL_ERP_TRUSTED_PROXY_CIDRS ?? '';
  const trustedProxies = proxyRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const poolMax = parseIntEnv(env.PG_POOL_MAX, 16, 'PG_POOL_MAX', 1, 200);
  const securityDrainIntervalMs = parseIntEnv(
    env.SECURITY_DRAIN_INTERVAL_MS,
    5_000,
    'SECURITY_DRAIN_INTERVAL_MS',
    0,
    3_600_000,
  );
  const buildId = (env.BUILD_ID ?? env.npm_package_version ?? '0.1.0-dev').trim();
  const expectedEdition = env.EXPECTED_EDITION?.trim() || undefined;
  return { databaseUrl, host, port, trustedProxies, poolMax, securityDrainIntervalMs, buildId, expectedEdition };
}

/** Merge default ROUTE_MODULES with API_KEYS_MODULE without duplicating if already registered. */
export function gatewayRouteModules(extra: readonly RouteModule[] = []): RouteModule[] {
  const out: RouteModule[] = [];
  const seen = new Set<string>();
  for (const m of [...ROUTE_MODULES, API_KEYS_MODULE, ...extra]) {
    if (seen.has(m.name)) continue;
    seen.add(m.name);
    out.push(m);
  }
  return out;
}

/** Boot check: verify DB connectivity, Layer 5 begin_request() presence, and optional build/edition check. */
export async function checkGatewayStartup(pool: pg.Pool, cfg: Pick<GatewayConfig, 'buildId' | 'expectedEdition'>): Promise<GatewayStartupInfo> {
  const r = await pool.query<{ db_user: string; db_name: string; has_begin_request: boolean }>(
    `SELECT current_user AS db_user,
            current_database() AS db_name,
            to_regprocedure('ledger.begin_request(text,uuid,uuid,text,text,text,inet)') IS NOT NULL AS has_begin_request`,
  );
  const row = r.rows[0]!;
  if (!row.has_begin_request) {
    throw new Error(`GATEWAY_BOOT_FAILED: database "${row.db_name}" is missing ledger.begin_request(); run db:migrate first.`);
  }
  return {
    dbUser: row.db_user,
    dbName: row.db_name,
    buildId: cfg.buildId,
    schemaReady: row.has_begin_request,
  };
}

function createHealthWrapper(
  pool: pg.Pool,
  buildId: string,
  inner?: IdentityHttpHandler,
): IdentityHttpHandler {
  return async (req: IncomingMessage, res: ServerResponse, pathname: string, clientIp: string, requestId: string) => {
    if (pathname === '/healthz' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ status: 'ok', service: 'il-erp-gateway', build_id: buildId, pid: process.pid }));
      return true;
    }
    if (pathname === '/readyz' && req.method === 'GET') {
      try {
        await pool.query('SELECT 1');
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
        res.end(JSON.stringify({ status: 'ready', service: 'il-erp-gateway', build_id: buildId }));
      } catch {
        res.writeHead(503, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
        res.end(JSON.stringify({ status: 'not_ready', service: 'il-erp-gateway' }));
      }
      return true;
    }
    if (inner) return inner(req, res, pathname, clientIp, requestId);
    return false;
  };
}

export async function startGateway(
  config: GatewayConfig = readGatewayConfig(),
  opts: { modules?: readonly RouteModule[]; identity?: IdentityHttpHandler } = {},
): Promise<RunningGateway> {
  const pool = new pg.Pool({ connectionString: config.databaseUrl, max: config.poolMax });
  guardPool(pool, 'gateway-bin');
  let startup: GatewayStartupInfo;
  try {
    startup = await checkGatewayStartup(pool, config);
  } catch (e) {
    await pool.end().catch(() => {});
    throw e;
  }

  const modules = opts.modules ?? gatewayRouteModules();
  const server = createRestServer({
    pool,
    modules,
    trustedProxies: config.trustedProxies,
    securityDrainIntervalMs: config.securityDrainIntervalMs,
    identity: createHealthWrapper(pool, config.buildId, opts.identity),
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(config.port, config.host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  const host = addr.address;
  const port = addr.port;
  const baseUrl = `http://${host.includes(':') ? `[${host}]` : host}:${port}`;

  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await pool.end();
  };

  return { server, pool, host, port, baseUrl, startup, close };
}

async function main(): Promise<void> {
  const cfg = readGatewayConfig();
  const gw = await startGateway(cfg);
  process.stdout.write(
    JSON.stringify({
      event: 'gateway_started',
      url: gw.baseUrl,
      port: gw.port,
      pid: process.pid,
      db_user: gw.startup.dbUser,
      db_name: gw.startup.dbName,
      build_id: gw.startup.buildId,
    }) + '\n',
  );

  const shutdown = (signal: string) => {
    process.stderr.write(`[gateway] received ${signal}, shutting down...\n`);
    void gw.close().then(
      () => process.exit(0),
      (err: unknown) => {
        process.stderr.write(`[gateway] shutdown error: ${(err as Error).message}\n`);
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
    process.stderr.write(`[gateway] fatal: ${(err as Error).message}\n`);
    process.exit(1);
  });
}
