#!/usr/bin/env tsx
// Production MCP Server Launcher over stdio (WP-01).
// Connects to PostgreSQL as `il_erp_gateway` and serves MCP tools for one AGENT credential
// over `@modelcontextprotocol/sdk` StdioServerTransport. All operational logs go to stderr
// so stdout stays strictly reserved for JSON-RPC frames.
import { randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import pg from 'pg';
import { API_KEYS_MODULE } from '../layer5/api-keys-routes.js';
import { LOCAL_PEER, normalizeIp } from '../layer5/gateway.js';
import { createMcpServer } from '../layer5/mcp.js';
import { guardPool } from '../layer5/pool-client-guard.js';
import type { RouteModule } from '../layer5/route-kit.js';
import { ROUTE_MODULES } from '../layer5/route-modules.js';

export interface McpLauncherConfig {
  databaseUrl: string;
  bearer: string;
  agentId: string;
  agentSessionId: string;
  clientIp: string;
  poolMax: number;
}

export interface RunningMcpServer {
  server: McpServer;
  pool: pg.Pool;
  config: McpLauncherConfig;
  close(): Promise<void>;
}

export function readMcpConfig(env: NodeJS.ProcessEnv = process.env): McpLauncherConfig {
  const databaseUrl = (env.DATABASE_URL ?? '').trim();
  if (!databaseUrl) {
    throw new Error('DATABASE_URL is required (expected il_erp_gateway connection string).');
  }
  const bearer = (env.IL_ERP_AGENT_BEARER ?? '').trim();
  if (!bearer) {
    throw new Error('IL_ERP_AGENT_BEARER is required (expected sk_agent_live_* or sk_agent_test_* bearer token).');
  }
  const agentId = (env.IL_ERP_AGENT_ID ?? 'il-erp-mcp-agent').trim() || 'il-erp-mcp-agent';
  const agentSessionId = (env.IL_ERP_AGENT_SESSION_ID ?? randomUUID()).trim() || randomUUID();
  const clientIp = normalizeIp(env.IL_ERP_CLIENT_IP?.trim() || LOCAL_PEER);
  const rawMax = env.PG_POOL_MAX?.trim();
  const poolMax = rawMax && /^\d+$/.test(rawMax) ? Number(rawMax) : 4;
  return { databaseUrl, bearer, agentId, agentSessionId, clientIp, poolMax };
}

export function mcpRouteModules(extra: readonly RouteModule[] = []): RouteModule[] {
  const out: RouteModule[] = [];
  const seen = new Set<string>();
  for (const m of [...ROUTE_MODULES, API_KEYS_MODULE, ...extra]) {
    if (seen.has(m.name)) continue;
    seen.add(m.name);
    out.push(m);
  }
  return out;
}

export async function startMcpServer(
  config: McpLauncherConfig = readMcpConfig(),
  opts: { transport?: Transport; modules?: readonly RouteModule[] } = {},
): Promise<RunningMcpServer> {
  const pool = new pg.Pool({ connectionString: config.databaseUrl, max: config.poolMax });
  guardPool(pool, 'mcp-bin');

  try {
    const r = await pool.query<{ ok: boolean }>(
      `SELECT to_regprocedure('ledger.begin_request(text,uuid,uuid,text,text,text,inet)') IS NOT NULL AS ok`,
    );
    if (!r.rows[0]?.ok) {
      throw new Error('MCP_BOOT_FAILED: database is missing ledger.begin_request(); run db:migrate first.');
    }
  } catch (e) {
    await pool.end().catch(() => {});
    throw e;
  }

  const server = createMcpServer({
    pool,
    bearer: config.bearer,
    agentId: config.agentId,
    agentSessionId: config.agentSessionId,
    clientIp: config.clientIp,
    modules: opts.modules ?? mcpRouteModules(),
  });

  const transport = opts.transport ?? new StdioServerTransport();
  await server.connect(transport);

  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    await server.close().catch(() => {});
    await pool.end();
  };

  return { server, pool, config, close };
}

async function main(): Promise<void> {
  const cfg = readMcpConfig();
  const mcp = await startMcpServer(cfg);
  process.stderr.write(
    `[mcp] ready agent_id=${cfg.agentId} session=${cfg.agentSessionId} pid=${process.pid}\n`,
  );

  const shutdown = (reason: string) => {
    process.stderr.write(`[mcp] shutting down (${reason})...\n`);
    void mcp.close().then(
      () => process.exit(0),
      (err: unknown) => {
        process.stderr.write(`[mcp] shutdown error: ${(err as Error).message}\n`);
        process.exit(1);
      },
    );
  };

  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.stdin.once('end', () => shutdown('stdin_eof'));
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err: unknown) => {
    process.stderr.write(`[mcp] fatal: ${(err as Error).message}\n`);
    process.exit(1);
  });
}
