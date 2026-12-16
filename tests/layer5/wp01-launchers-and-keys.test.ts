// WP-01 integration tests: REST gateway launcher, MCP launcher, worker host, and console-only /v1/api-keys.
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { Client as McpClient } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startGateway, type RunningGateway } from '../../src/bin/gateway.js';
import { startMcpServer } from '../../src/bin/mcp.js';
import { startWorkerHost } from '../../src/bin/worker.js';
import { createFreshTestDatabase, dropTestDatabase, gatewayDbUrl, workerDbUrl } from '../ring4/db-harness.js';
import { admin, createConsoleSession, createUser, http, type L5Fixture, LOOPBACK, seedL5Tenant } from './l5-harness.js';

const DB = 'il_erp_wp01_launchers_test';
let f: L5Fixture;
let gw: RunningGateway;

describe('WP-01 — Process launchers and console-only /v1/api-keys', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    f = await seedL5Tenant(DB, {
      env: 'LIVE',
      vatId: '510000037',
      deductionsFileNo: '910000033',
      legalName: 'חברת מבחן משגרים בע״מ',
    });
    gw = await startGateway({
      databaseUrl: gatewayDbUrl(DB),
      host: LOOPBACK,
      port: 0,
      trustedProxies: [],
      poolMax: 6,
      securityDrainIntervalMs: 0,
      buildId: 'test-build-wp01',
    });
  }, 240_000);

  afterAll(async () => {
    if (gw) await gw.close();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('REST gateway launcher boots cleanly, serves /healthz and /readyz, and authenticates /v1 requests', async () => {
    expect(gw.startup.schemaReady).toBe(true);
    expect(gw.startup.dbUser).toBe('il_erp_gateway');
    expect(gw.startup.buildId).toBe('test-build-wp01');

    const health = await http(gw.baseUrl, 'GET', '/healthz');
    expect(health.status).toBe(200);
    expect(health.body).toMatchObject({ status: 'ok', service: 'il-erp-gateway', build_id: 'test-build-wp01' });

    const ready = await http(gw.baseUrl, 'GET', '/readyz');
    expect(ready.status).toBe(200);
    expect(ready.body).toMatchObject({ status: 'ready', service: 'il-erp-gateway' });

    const unauth = await http(gw.baseUrl, 'GET', '/v1/ap-inbox');
    expect(unauth.status).toBe(401);

    const authed = await http(gw.baseUrl, 'GET', '/v1/ap-inbox', { bearer: f.ownerIntegrationKey });
    expect(authed.status).toBe(200);
  });

  it('REST gateway CLI child process starts, serves /healthz, and exits 0 on SIGTERM', async () => {
    const child = spawn(
      process.execPath,
      ['--import', 'tsx', path.resolve('src/bin/gateway.ts')],
      {
        env: {
          ...process.env,
          DATABASE_URL: gatewayDbUrl(DB),
          HOST: LOOPBACK,
          PORT: '0',
          SECURITY_DRAIN_INTERVAL_MS: '0',
          BUILD_ID: 'child-smoke',
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );

    try {
      const startupLine = await new Promise<string>((resolve, reject) => {
        let buf = '';
        let stderr = '';
        const timer = setTimeout(() => reject(new Error(`gateway child timeout; stderr=${stderr}`)), 15_000);
        child.stderr.on('data', (d: Buffer) => { stderr += d.toString('utf8'); });
        child.stdout.on('data', (d: Buffer) => {
          buf += d.toString('utf8');
          const nl = buf.indexOf('\n');
          if (nl !== -1) {
            clearTimeout(timer);
            resolve(buf.slice(0, nl));
          }
        });
        child.once('exit', (code) => {
          clearTimeout(timer);
          reject(new Error(`gateway child exited early (${code}); stderr=${stderr}`));
        });
      });

      const info = JSON.parse(startupLine) as { event: string; url: string; build_id: string };
      expect(info.event).toBe('gateway_started');
      expect(info.build_id).toBe('child-smoke');

      const health = await http(info.url, 'GET', '/healthz');
      expect(health.status).toBe(200);
      expect(health.body.status).toBe('ok');

      const exitCode = await new Promise<number | null>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('gateway child did not exit on SIGTERM')), 10_000);
        child.once('exit', (code) => {
          clearTimeout(timer);
          resolve(code);
        });
        child.kill('SIGTERM');
      });
      expect(exitCode).toBe(0);
    } finally {
      if (child.exitCode === null) child.kill('SIGKILL');
    }
  });

  it('MCP launcher boots cleanly, runs read tools for AGENT key, and never exposes console-only /v1/api-keys tools', async () => {
    const [clientT, serverT] = InMemoryTransport.createLinkedPair();
    const running = await startMcpServer(
      {
        databaseUrl: gatewayDbUrl(DB),
        bearer: f.agentKey,
        agentId: 'wp01-test-agent',
        agentSessionId: randomUUID(),
        clientIp: LOOPBACK,
        poolMax: 2,
      },
      { transport: serverT },
    );
    const client = new McpClient({ name: 'wp01-mcp-client', version: '0.1.0' });
    await client.connect(clientT);
    try {
      const { tools } = await client.listTools();
      const names = tools.map((t) => t.name);
      expect(names).toContain('ap_inbox_list');
      expect(names).not.toContain('api_keys_list');
      expect(names).not.toContain('api_keys_create');
      expect(names).not.toContain('api_keys_revoke');
      expect(names).not.toContain('approval_mint');

      const res = (await client.callTool({ name: 'ap_inbox_list', arguments: {} })) as {
        isError?: boolean;
        content: Array<{ type: string; text: string }>;
      };
      expect(res.isError).toBeFalsy();
      expect(JSON.parse(res.content[0]!.text)).toBeDefined();
    } finally {
      await client.close();
      await running.close();
    }
  });

  it('Worker host starts on il_erp_worker, verifies worker roles, ticks cleanly, and shuts down cleanly', async () => {
    const host = await startWorkerHost(
      {
        databaseUrl: workerDbUrl(DB),
        intervalMs: 60_000,
        poolMax: 4,
        enableSecurityDrain: true,
        enableWebhookWorker: false,
        webhookBatchSize: 10,
        webhookLeaseSeconds: 60,
        buildId: 'worker-test-wp01',
      },
      { autoStartTimer: false },
    );
    try {
      expect(host.startup.dbUser).toBe('il_erp_worker');
      expect(host.startup.roles).toMatchObject({
        securityWriter: true,
        webhookWorker: true,
        backupVerifier: true,
        shaamWorker: true,
        treasuryWorker: true,
      });
      const report = await host.tick();
      expect(report.errors).toEqual([]);
      expect(report.securityEventsDrained).toBeGreaterThanOrEqual(0);
    } finally {
      await host.close();
    }
  });

  it('/v1/api-keys enforces console-only + WebAuthn step-up, binds personal key to human operator (C-25(b)), audits issue & revoke', async () => {
    const operatorId = await createUser(DB, f, 'BOOKKEEPER', 'opuser');
    const ownerStepup = await createConsoleSession(DB, f, f.ownerId, { stepup: 'WEBAUTHN' });
    const ownerNoStepup = await createConsoleSession(DB, f, f.ownerId, { stepup: null });
    const operatorSession = await createConsoleSession(DB, f, operatorId, { stepup: null });

    // 1. AGENT key and INTEGRATION key are refused on /v1/api-keys (consoleOnly: true)
    const agentGet = await http(gw.baseUrl, 'GET', '/v1/api-keys', { bearer: f.agentKey });
    expect(agentGet.status).toBe(403);

    const integList = await http(gw.baseUrl, 'GET', '/v1/api-keys', { bearer: f.ownerIntegrationKey });
    expect(integList.status).toBe(403);
    expect(integList.body.code).toBe('CONSOLE_ONLY_OPERATION');

    const integCreate = await http(gw.baseUrl, 'POST', '/v1/api-keys', {
      bearer: f.ownerIntegrationKey,
      body: { actor_user_id: operatorId, tier: 'TIER2_DRAFT', key_class: 'HUMAN_UI' },
    });
    expect(integCreate.status).toBe(403);
    expect(integCreate.body.code).toBe('CONSOLE_ONLY_OPERATION');

    // 2. Console session WITHOUT WebAuthn step-up is refused on issue
    const noStepupCreate = await http(gw.baseUrl, 'POST', '/v1/api-keys', {
      cookie: ownerNoStepup.cookie,
      body: { actor_user_id: operatorId, tier: 'TIER2_DRAFT', key_class: 'HUMAN_UI' },
    });
    expect(noStepupCreate.status).toBe(403);
    expect(noStepupCreate.body.code).toBe('IAM_FORBIDDEN');

    // 3. OWNER with WebAuthn step-up issues a personal HUMAN_UI key bound to operatorId (C-25(b))
    const created = await http(gw.baseUrl, 'POST', '/v1/api-keys', {
      cookie: ownerStepup.cookie,
      body: {
        actor_user_id: operatorId,
        tier: 'TIER2_DRAFT',
        key_class: 'HUMAN_UI',
        allowed_channels: ['REST'],
      },
    });
    expect(created.status).toBe(201);
    const keyId = created.body.id as string;
    const token = created.body.token as string;
    expect(keyId).toMatch(/^[0-9a-f-]{36}$/);
    expect(created.body.actor_user_id).toBe(operatorId);
    expect(created.body.key_class).toBe('HUMAN_UI');
    expect(token).toMatch(/^sk_live_usr[0-9a-f]{6}_[0-9a-f]{48}$/);

    // 4. The newly issued personal key authenticates against the REST gateway
    const useKey = await http(gw.baseUrl, 'GET', '/v1/ap-inbox', { bearer: token });
    expect(useKey.status).toBe(200);

    // 5. GET /v1/api-keys lists the key without exposing key_hash; non-admin operator sees only own keys
    const listAll = await http(gw.baseUrl, 'GET', `/v1/api-keys?actor_user_id=${operatorId}`, {
      cookie: ownerStepup.cookie,
    });
    expect(listAll.status).toBe(200);
    const keys = listAll.body.api_keys as Array<Record<string, unknown>>;
    expect(keys.some((k) => k.id === keyId && k.actor_user_id === operatorId && k.is_active === true)).toBe(true);
    for (const k of keys) {
      expect(k).not.toHaveProperty('key_hash');
      expect(k).not.toHaveProperty('token');
    }

    const opListSelf = await http(gw.baseUrl, 'GET', '/v1/api-keys', { cookie: operatorSession.cookie });
    expect(opListSelf.status).toBe(200);
    expect((opListSelf.body.api_keys as Array<{ id: string }>).some((k) => k.id === keyId)).toBe(true);

    const opListOther = await http(gw.baseUrl, 'GET', `/v1/api-keys?actor_user_id=${f.ownerId}`, {
      cookie: operatorSession.cookie,
    });
    expect(opListOther.status).toBe(403);

    // 6. Revoke the key with reason -> immediately rejected by gateway, audited in audit_events, 409 on replay
    const revoked = await http(gw.baseUrl, 'POST', `/v1/api-keys/${keyId}/revoke`, {
      cookie: ownerStepup.cookie,
      body: { reason: 'WP-01 key rotation test' },
    });
    expect(revoked.status).toBe(200);
    expect(revoked.body.id).toBe(keyId);
    expect(revoked.body.revoked_at).toBeTruthy();

    const afterRevoke = await http(gw.baseUrl, 'GET', '/v1/ap-inbox', { bearer: token });
    expect(afterRevoke.status).toBe(401);

    const doubleRevoke = await http(gw.baseUrl, 'POST', `/v1/api-keys/${keyId}/revoke`, {
      cookie: ownerStepup.cookie,
      body: { reason: 'second revoke' },
    });
    expect(doubleRevoke.status).toBe(409);
    expect(doubleRevoke.body.code).toBe('API_KEY_ALREADY_REVOKED');

    // 7. Verify hash-chained audit_events contain API_KEY_ISSUED and API_KEY_REVOKED (and zero secrets)
    const auditRows = await admin(DB, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [f.tenantId]);
      return (
        await c.query<{ event_type: string; actor_user_id: string; payload: Record<string, unknown> }>(
          `SELECT event_type, actor_user_id, payload
             FROM ledger.audit_events
            WHERE tenant_id = $1 AND entity_table = 'api_keys' AND entity_id = $2
            ORDER BY event_seq ASC`,
          [f.tenantId, keyId],
        )
      ).rows;
    });
    expect(auditRows.map((r) => r.event_type)).toEqual(['API_KEY_ISSUED', 'API_KEY_REVOKED']);
    expect(auditRows[0]!.actor_user_id).toBe(f.ownerId);
    expect(auditRows[0]!.payload.target_actor_user_id).toBe(operatorId);
    expect(JSON.stringify(auditRows)).not.toContain(token);
  });
});
