// Layer 6 lane D — the console route module: registered once, console-only, never an MCP tool, served over REST.
// Partial #40 (MCP never reaches the security domain).
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mcpBlockedReferences } from '../../src/layer5/mcp-blocklist.js';
import { createRestServer, routesWithModules } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { KMS_NETWORK_MODULE } from '../../src/layer6/d-kms-network/routes.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { connectAgentWith, consoleSession, gatewayPool, http, type L6Tenant, LOOPBACK, seedL6Tenants } from '../layer6/l6-harness.js';

const DB = 'il_erp_l6d_routes_test';
let S: L6Tenant;
let pool: Pool;
let rest: Server;
let base: string;

describe('Layer 6 lane D — console route module', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S } = await seedL6Tenants(DB));
    pool = gatewayPool(DB);
    rest = createRestServer({ pool });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, r));
    base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
  }, 180_000);

  afterAll(async () => {
    await new Promise<void>((r) => rest?.close(() => r()));
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('is listed once in ROUTE_MODULES; every operation is console-only, not MCP, on the security-domain blocklist', () => {
    expect(ROUTE_MODULES.filter((m) => m.name === 'l6-kms-network')).toHaveLength(1);
    expect(() => routesWithModules(ROUTE_MODULES)).not.toThrow();
    for (const op of Object.values(KMS_NETWORK_MODULE.operations)) {
      expect(op).toMatchObject({ consoleOnly: true, mcp: false });
      expect(op.proc).toMatch(/^ledger\.l6d_/);
      expect(mcpBlockedReferences(op).length).toBeGreaterThan(0);
    }
  });

  it('#40 (partial) no l6d operation is an MCP tool', async () => {
    const agent = await connectAgentWith(pool, S.keys.agent.token, ROUTE_MODULES);
    try {
      const tools = (await agent.client.listTools()).tools.map((t) => t.name);
      expect(tools.length).toBeGreaterThan(0);
      expect(tools.filter((n) => n.startsWith('l6d_'))).toEqual([]);
    } finally {
      await agent.close();
    }
  });

  it('REST: the OWNER reads the security console and opens a KMS preview; dry_run is refused; an OPERATOR is refused', async () => {
    // lane P2 (owner decision 3): these routes are consoleOnly, so an INTEGRATION key is refused; the console cookie is used
    const viaKey = await http(base, 'GET', '/v1/security/kms/keys', { bearer: S.keys.integration.token });
    expect(viaKey).toMatchObject({ status: 403, body: { code: 'CONSOLE_ONLY_OPERATION' } });
    const own = (await consoleSession(DB, S, S.ownerId)).cookie;
    const keys = await http(base, 'GET', '/v1/security/kms/keys', { cookie: own });
    expect(keys.status).toBe(200);
    expect((keys.body as { keys: unknown[] }).keys).toHaveLength(4);   // P3 (0364): + MFA_SECRETS
    const ipal = await http(base, 'GET', '/v1/security/ip-allowlists', { cookie: own });
    expect(ipal.body).toMatchObject({ modes: { CONSOLE: 'OFF', REST: 'OFF', MCP: 'OFF' } });
    const dry = await http(base, 'POST', '/v1/previews/kms-key-change?dry_run=1', {
      cookie: own, body: { change: { op: 'RETIRE', key_purpose: 'SECRETS_VAULT', key_version: 1 } } });
    expect(dry).toMatchObject({ status: 400, body: { code: 'DRY_RUN_NOT_SUPPORTED' } });
    // the same preview without dry_run reaches the l6d route (no other REST pattern shadows it)
    const prev = await http(base, 'POST', '/v1/previews/kms-key-change', {
      cookie: own,
      body: { change: { op: 'ROTATE', key_purpose: 'OAUTH_SECRETS', kms_provider: 'LOCAL_HSM_PKCS11', kms_key_ref: 'pkcs11:token=il-erp-local;object=rest-v2' } } });
    expect(prev).toMatchObject({ status: 201, body: { action_type: 'ROTATE_KMS_KEY', console_only: true,
      payload: { op: 'ROTATE', key_purpose: 'OAUTH_SECRETS', from_version: 1, new_version: 2 } } });
    const op = await http(base, 'GET', '/v1/security/attachment-scans', { cookie: (await consoleSession(DB, S, S.operatorId)).cookie });
    expect(op).toMatchObject({ status: 403, body: { code: 'SECURITY_ROLE_REQUIRED' } });
  });
});
