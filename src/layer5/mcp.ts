// MCP server for AI agents. One server instance = one agent credential (an AGENT key: MCP-only, expiring).
// Tools are generated from the operation manifest; minting approval tokens is not a tool and never can be
// (GATEWAY-scoped operations are filtered out, and the database refuses a mint from any API_KEY context anyway).
// Each tool call is its own transaction that starts with ledger.begin_request(..., 'MCP', agent_id, agent_session_id,
// client_ip). client_ip is the transport peer: the HTTP transport passes its socket peer (clientAddressOf in rest.ts);
// a stdio / in-process transport has no network peer and uses LOCAL_PEER (loopback: never allowlistable, so an MCP
// allowlist in ENFORCE mode refuses a local agent).
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { Pool } from 'pg';
import { z } from 'zod';
import { toProblemError } from './errors.js';
import { executeOperation, LOCAL_PEER, normalizeIp } from './gateway.js';
import { mcpToolOperations } from './operation-registry.js';
import type { RouteModule } from './route-kit.js';
import { ROUTE_MODULES } from './route-modules.js';

const DESTRUCTIVE = new Set(['ap_booking_commit', 'ar_payment_commit']);

export interface McpGatewayOptions {
  pool: Pool;
  bearer: string;
  agentId: string;
  agentSessionId: string;
  /** the transport peer address; default LOCAL_PEER (stdio / in-process transport) */
  clientIp?: string;
  /** defaults to ROUTE_MODULES; tests pass their own */
  modules?: readonly RouteModule[];
}

export function createMcpServer(opts: McpGatewayOptions): McpServer {
  const server = new McpServer({ name: 'il-erp-kernel', version: '0.1.0' });
  const clientIp = normalizeIp(opts.clientIp ?? LOCAL_PEER);
  // base tools (MCP_TOOL_NAMES) + module operations with mcp: true; throws on a consoleOnly / blocklisted tool
  for (const op of mcpToolOperations(opts.modules ?? ROUTE_MODULES)) {
    const schema = op.write ? op.input.extend({ idempotency_key: z.uuid() }).strict() : op.input;
    server.registerTool(
      op.name,
      {
        description: op.description,
        inputSchema: schema,
        annotations: { readOnlyHint: !op.write && op.roleKind !== 'PREVIEW', destructiveHint: DESTRUCTIVE.has(op.name) || op.destructive === true },
      },
      async (args: Record<string, unknown>) => {
        const { idempotency_key, ...input } = args as Record<string, unknown> & { idempotency_key?: string };
        try {
          const out = await executeOperation(
            opts.pool,
            { kind: 'API_KEY', bearer: opts.bearer },
            'MCP',
            { agentId: opts.agentId, agentSessionId: opts.agentSessionId, clientIp, method: 'MCP' },
            op,
            input,
            op.write ? { key: idempotency_key, method: 'MCP', path: `mcp:${op.name}` } : null,
          );
          return { content: [{ type: 'text' as const, text: JSON.stringify(out.body) }] };
        } catch (e) {
          return { isError: true, content: [{ type: 'text' as const, text: JSON.stringify(toProblemError(e).toProblem()) }] };
        }
      },
    );
  }
  return server;
}
