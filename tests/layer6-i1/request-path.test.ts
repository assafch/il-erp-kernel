// Layer 6 integration lane I1 — the request path: the gateway sends the real client address to the 7-argument
// begin_request(), the database enforces the tenant IP allowlist with it (lane D), the tier is re-checked against the
// actor's current role on every request (lane B #4), and 404 / 429 telemetry and staged events reach security_events
// (lane C). Synthetic data only; own database (il_erp_l6i1_request_path_test + TEST_DB_SUFFIX).
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { executeOperation, parseInput } from '../../src/layer5/gateway.js';
import { type Operation, sqlFor } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import { SECURITY_MODULE } from '../../src/layer6/c-security/routes.js';
import { securityEventDrainIdle, startSecurityEventDrainTimer } from '../../src/layer6/c-security/security-events.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, call, connectAgentWith, type ConsoleSession, consoleCred, consoleSession, createApiKey, createUser, gatewayPool,
  keyCred, type L6Tenant, LOOPBACK, mintToken, seedL6Tenants, sha, UA,
} from '../layer6/l6-harness.js';
import { type Actors, actors, addMfaFactor, installStubMfaFactors, ipalChange, refusal } from '../layer6-d/l6d-harness.js';
import {
  BRANCH_CIDR, httpIpalChange, lastContext, OFFICE_CIDR, OFFICE_IP, OUTSIDE_IP, RATE_LIMITED_SQL, req, tierOf,
} from './i1-harness.js';

const DB = 'il_erp_l6i1_request_path_test';
const IAM = RBAC_MODULE.operations;
const SEC = SECURITY_MODULE.operations;

let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let edge: Server;      // behind a trusted proxy: the loopback peer is the proxy, X-Forwarded-For is believed
let direct: Server;    // no trusted proxy: the socket peer is the client, X-Forwarded-For is ignored
let edgeBase: string;
let directBase: string;

const listen = async (srv: Server) => {
  await new Promise<void>((r) => srv.listen(0, LOOPBACK, r));
  return `http://${LOOPBACK}:${(srv.address() as AddressInfo).port}`;
};
const q = async <T extends Record<string, unknown>>(sql: string, args: unknown[] = []) =>
  admin(DB, async (c) => (await c.query<T>(sql, args)).rows);

describe('Layer 6 lane I1 — request path: client address, IP allowlist, tier re-check, telemetry', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    await installStubMfaFactors(DB);
    await admin(DB, (c) => c.query(RATE_LIMITED_SQL));
    pool = gatewayPool(DB, 4);
    edge = createRestServer({ pool, trustedProxies: [`${LOOPBACK}/32`], securityDrainIntervalMs: 0 });
    direct = createRestServer({ pool, trustedProxies: [], securityDrainIntervalMs: 0 });
    edgeBase = await listen(edge);
    directBase = await listen(direct);
  }, 300_000);

  afterAll(async () => {
    await new Promise((r) => edge?.close(r));
    await new Promise((r) => direct?.close(r));
    if (pool) {
      await securityEventDrainIdle(pool);
      await pool.end();
    }
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ task 1
  // lane P2 (owner decision 3): the security routes are consoleOnly and refuse INTEGRATION keys; the REST key here is HUMAN_UI
  it('#31 every gateway channel sends the edge address to the 7-argument begin_request (GATEWAY, never LEGACY_6ARG)', async () => {
    // REST, no trusted proxy: the socket peer; a spoofed X-Forwarded-For is ignored
    const r1 = await req(directBase, 'GET', '/v1/security/ip-allowlists', { bearer: S.keys.humanUi.token, xff: OFFICE_IP });
    expect(r1.status).toBe(200);
    expect(await lastContext(DB, S.tenantId)).toEqual({ ip: LOOPBACK, src: 'GATEWAY', channel: 'REST' });
    // REST behind the trusted proxy: the proxy's X-Forwarded-For hop
    const r2 = await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { bearer: S.keys.humanUi.token, xff: OUTSIDE_IP });
    expect(r2.status).toBe(200);
    expect(await lastContext(DB, S.tenantId)).toEqual({ ip: OUTSIDE_IP, src: 'GATEWAY', channel: 'REST' });
    // a forged chain: the rightmost hop outside the trusted proxies wins, the client-written left part is ignored
    await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { bearer: S.keys.humanUi.token, xff: `192.0.2.99, ${OFFICE_IP}, ${LOOPBACK}` });
    expect((await lastContext(DB, S.tenantId)).ip).toBe(OFFICE_IP);
    // an IPv4-mapped IPv6 hop is stored as plain IPv4 (so IPv4 allowlist rows match it)
    await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { bearer: S.keys.humanUi.token, xff: `::ffff:${OFFICE_IP}` });
    expect((await lastContext(DB, S.tenantId)).ip).toBe(OFFICE_IP);
    // a malformed hop from the trusted proxy is refused before authentication
    const bad = await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { bearer: S.keys.humanUi.token, xff: 'unknown' });
    expect(bad).toMatchObject({ status: 400, body: { code: 'CLIENT_IP_INVALID' } });

    // CONSOLE over HTTP: the derived address is also the session-binding address
    const sOffice = await consoleSession(DB, S, S.ownerId, { ip: OFFICE_IP });
    const c1 = await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { cookie: sOffice.cookie, xff: OFFICE_IP });
    expect(c1.status).toBe(200);
    expect(await lastContext(DB, S.tenantId)).toEqual({ ip: OFFICE_IP, src: 'GATEWAY', channel: 'CONSOLE' });
    const c2 = await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { cookie: sOffice.cookie, xff: OUTSIDE_IP });
    expect(c2.status).toBe(401);   // bound to the office address

    // MCP: the transport peer the server was given; a local (in-process / stdio) transport is loopback
    const remote = await connectAgentWith(pool, S.keys.agent.token, ROUTE_MODULES, OUTSIDE_IP);
    try {
      expect((await remote.call('ap_inbox_list', {})).ok).toBe(true);
      expect(await lastContext(DB, S.tenantId)).toEqual({ ip: OUTSIDE_IP, src: 'GATEWAY', channel: 'MCP' });
    } finally {
      await remote.close();
    }
    const local = await connectAgentWith(pool, S.keys.agent.token, ROUTE_MODULES);
    try {
      expect((await local.call('ap_inbox_list', {})).ok).toBe(true);
      expect(await lastContext(DB, S.tenantId)).toEqual({ ip: LOOPBACK, src: 'GATEWAY', channel: 'MCP' });
    } finally {
      await local.close();
    }

    // nothing the gateway wrote is a legacy row, and every row carries an address
    const [rows] = await q<{ legacy: number; no_ip: number; gw: number }>(
      `SELECT count(*) FILTER (WHERE client_ip_source = 'LEGACY_6ARG')::int legacy,
              count(*) FILTER (WHERE client_ip IS NULL AND channel <> 'WORKER')::int no_ip,
              count(*) FILTER (WHERE client_ip_source = 'GATEWAY')::int gw
         FROM ledger.request_context`);
    expect(rows).toMatchObject({ legacy: 0, no_ip: 0 });
    expect(rows!.gw).toBeGreaterThanOrEqual(7);
  });

  // ------------------------------------------------------------------------------------------------ task 2 (REST, MCP)
  it('#31 REST ENFORCE: the allowed address passes, another gets 403 IP_BLOCKED, a spoofed X-Forwarded-For is ignored', async () => {
    const A = await actors(DB, S, OFFICE_IP);
    await ipalChange(pool, A, { op: 'ADD', channel: 'REST', cidr: OFFICE_CIDR, label: 'head office' });
    await ipalChange(pool, A, { op: 'SET_MODE', channel: 'REST', mode: 'ENFORCE' });
    try {
      const ok = await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { bearer: S.keys.humanUi.token, xff: OFFICE_IP });
      expect(ok.status).toBe(200);
      const out = await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { bearer: S.keys.humanUi.token, xff: OUTSIDE_IP });
      expect(out).toMatchObject({ status: 403, body: { code: 'IP_BLOCKED' } });
      // the same office header from a peer that is not a trusted proxy is not believed: the peer (loopback) is judged
      const spoof = await req(directBase, 'GET', '/v1/security/ip-allowlists', { bearer: S.keys.humanUi.token, xff: OFFICE_IP });
      expect(spoof).toMatchObject({ status: 403, body: { code: 'IP_BLOCKED' } });
      // an in-process caller has no network peer (LOCAL_PEER): refused under ENFORCE
      const local = await refusal(call(pool, keyCred(S.keys.humanUi), 'REST', SEC.sec_events_list!, {}));
      expect(local).toMatchObject({ status: 403, code: 'IP_BLOCKED' });
      // a direct caller that passes no address (NULL) is refused before the allowlist is read (lane P2, 0350: the 6-argument
      // form is gone, so every non-WORKER request names its address)
      const c = await pool.connect();
      try {
        await c.query('BEGIN');
        const tok = S.keys.integration.token;
        const id = (await c.query<{ api_key_id: string }>('SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)',
          [tok.slice(0, tok.lastIndexOf('_')), sha(tok)])).rows[0]!.api_key_id;
        const e = await refusal(c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'REST', NULL, NULL, NULL::inet)`, [id, randomUUID()]));
        expect(e.message).toMatch(/^CLIENT_IP_REQUIRED/);
      } finally {
        await c.query('ROLLBACK').catch(() => undefined);
        c.release();
      }
    } finally {
      await ipalChange(pool, A, { op: 'SET_MODE', channel: 'REST', mode: 'OFF' });
    }
    const after = await req(directBase, 'GET', '/v1/security/ip-allowlists', { bearer: S.keys.humanUi.token });
    expect(after.status).toBe(200);
  });

  it('#31 MCP ENFORCE: the transport peer is judged; a local transport (loopback) can never be allowlisted', async () => {
    const A = await actors(DB, L, OFFICE_IP);
    await ipalChange(pool, A, { op: 'ADD', channel: 'MCP', cidr: OFFICE_CIDR, label: 'agent host' });
    await ipalChange(pool, A, { op: 'SET_MODE', channel: 'MCP', mode: 'ENFORCE' });
    try {
      const inside = await connectAgentWith(pool, L.keys.agent.token, ROUTE_MODULES, OFFICE_IP);
      const local = await connectAgentWith(pool, L.keys.agent.token, ROUTE_MODULES);
      try {
        expect((await inside.call('ap_inbox_list', {})).ok).toBe(true);
        const r = await local.call('ap_inbox_list', {});
        expect(r).toMatchObject({ ok: false, body: { status: 403, code: 'IP_BLOCKED' } });
      } finally {
        await inside.close();
        await local.close();
      }
      // loopback is not allowlistable (CIDR CHECK), so a stdio agent cannot be let in by accident
      const e = await refusal(ipalChange(pool, A, { op: 'ADD', channel: 'MCP', cidr: '127.0.0.0/24', label: 'local' }));
      expect(e.status).toBe(422);
    } finally {
      await ipalChange(pool, A, { op: 'SET_MODE', channel: 'MCP', mode: 'OFF' });
    }
  });

  // ------------------------------------------------------------------------------------------------ task 2 (CONSOLE)
  it('#32 CONSOLE ENFORCE over HTTP: possible now that the address is known; self-lockout still refused; outside = 403', async () => {
    const A: Actors = await actors(DB, S, OFFICE_IP);
    // only a branch row: ENFORCE would lock the acting user out. The guard judged the REAL address (not "unknown").
    expect((await httpIpalChange(edgeBase, A, { op: 'ADD', channel: 'CONSOLE', cidr: BRANCH_CIDR, label: 'branch office' }, OFFICE_IP)).status)
      .toBe(200);
    const lock = await httpIpalChange(edgeBase, A, { op: 'SET_MODE', channel: 'CONSOLE', mode: 'ENFORCE' }, OFFICE_IP);
    expect(lock).toMatchObject({ status: 409, body: { code: 'IPAL_SELF_LOCKOUT' } });
    // with the office row the mode goes on (before I1 every attempt ended in IPAL_CLIENT_IP_UNKNOWN)
    expect((await httpIpalChange(edgeBase, A, { op: 'ADD', channel: 'CONSOLE', cidr: OFFICE_CIDR, label: 'head office' }, OFFICE_IP)).status)
      .toBe(200);
    const on = await httpIpalChange(edgeBase, A, { op: 'SET_MODE', channel: 'CONSOLE', mode: 'ENFORCE' }, OFFICE_IP);
    expect(on).toMatchObject({ status: 200, body: { op: 'SET_MODE', channel: 'CONSOLE', mode: 'ENFORCE' } });

    // allowed address passes
    const ok = await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { cookie: A.owner.cookie, xff: OFFICE_IP });
    expect(ok).toMatchObject({ status: 200, body: { modes: { CONSOLE: 'ENFORCE' } } });
    // another address (a fresh login from there) gets 403 IP_BLOCKED from begin_request
    const outsideOwner = await consoleSession(DB, S, S.ownerId, { stepup: true, ip: OUTSIDE_IP });
    const out = await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { cookie: outsideOwner.cookie, xff: OUTSIDE_IP });
    expect(out).toMatchObject({ status: 403, body: { code: 'IP_BLOCKED' } });
    // a branch address is admitted only while its row is active; the guard refuses dropping the actor's own row
    const officeRow = ((ok.body.rows as Array<{ allowlist_id: string; cidr: string; is_active: boolean }>)
      .find((r) => r.cidr === OFFICE_CIDR && r.is_active))!;
    const self = await httpIpalChange(edgeBase, A, { op: 'DEACTIVATE', allowlist_id: officeRow.allowlist_id }, OFFICE_IP);
    expect(self).toMatchObject({ status: 409, body: { code: 'IPAL_SELF_LOCKOUT' } });

    // bypass grant (#32): an OWNER with a hardware key may request one; it is not usable for 24 h, so the outside
    // address stays blocked. The usable window itself cannot be reached in a test (server time, ENABLE ALWAYS guard):
    // PARTIAL, see TORTURE-MAP.md.
    const hw = await addMfaFactor(DB, S, S.ownerId);
    const g = await req(edgeBase, 'POST', '/v1/security/ip-allowlists/bypass-grants',
      { cookie: A.owner.cookie, xff: OFFICE_IP, body: { hw_mfa_factor_id: hw } });
    expect(g.status).toBe(201);
    const still = await req(edgeBase, 'GET', '/v1/security/ip-allowlists', { cookie: outsideOwner.cookie, xff: OUTSIDE_IP });
    expect(still).toMatchObject({ status: 403, body: { code: 'IP_BLOCKED' } });
    const [d] = await q<{ d: string }>(`SELECT ledger._l6d_ip_decision($1, 'CONSOLE', $2, $3::inet) d`, [S.tenantId, S.ownerId, OUTSIDE_IP]);
    expect(d!.d).toBe('DENY');
    await req(edgeBase, 'POST', `/v1/security/ip-allowlists/bypass-grants/${g.body.bypass_grant_id as string}/cancel`,
      { cookie: A.owner.cookie, xff: OFFICE_IP, body: {} });
  });

  // ------------------------------------------------------------------------------------------------ task 3
  it('#4 tier re-check: a role lowered after the step-up gives the lower tier on the next request', async () => {
    const ownerL = await consoleSession(DB, L, L.ownerId, { stepup: true });
    const bkL = await consoleSession(DB, L, L.approverId, { stepup: true });
    const iamChange = async (input: Record<string, unknown>) => {
      const pv = (await call(pool, consoleCred(bkL), 'CONSOLE', IAM.iam_change_set_preview!, input)).body as Record<string, string>;
      const tok = await mintToken(pool, ownerL, pv.preview_id!);
      return (await call(pool, consoleCred(bkL), 'CONSOLE', IAM.iam_change_set_commit!, {
        change_request_id: pv.change_request_id, approval_token_id: tok,
      })).body as Record<string, unknown>;
    };
    const roleId = async (code: string) =>
      (await q<{ id: string }>(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = $2`, [L.tenantId, code]))[0]!.id;

    await iamChange({ request_kind: 'ROLE_CREATE', spec: {
      role_code: 'I1_ISSUER', role_name: 'מפיק סינתטי', base_pg_tier: 'TIER3_POST', legacy_role_class: 'BOOKKEEPER',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions: ['docs.read'] } });
    const issuer = await roleId('I1_ISSUER');
    const user = await createUser(DB, { tenantId: L.tenantId }, 'BOOKKEEPER', 'i1tier');
    await iamChange({ request_kind: 'USER_ROLE_CHANGE', target_role_id: issuer, beneficiary_user_id: user, spec: {} });

    const s = await consoleSession(DB, L, user, { stepup: true });
    const key = await createApiKey(DB, { tenantId: L.tenantId, env: L.env }, user, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
    expect(await tierOf(pool, consoleCred(s), 'CONSOLE')).toBe('TIER3_POST');
    expect(await tierOf(pool, keyCred(key), 'REST')).toBe('TIER3_POST');

    // the role is lowered while the session (and its step-up) is still alive
    await iamChange({ request_kind: 'ROLE_UPDATE', target_role_id: issuer, spec: { base_pg_tier: 'TIER2_DRAFT' } });
    expect(await tierOf(pool, consoleCred(s), 'CONSOLE')).toBe('TIER2_DRAFT');
    // lane B revoked the key in the same commit; the next request is refused outright
    expect(await refusal(tierOf(pool, keyCred(key), 'REST'))).toMatchObject({ status: 401, code: 'AUTH_INVALID' });

    // a further downgrade to a read-only role: read tier only
    await iamChange({ request_kind: 'USER_ROLE_CHANGE', target_role_id: await roleId('READONLY'), beneficiary_user_id: user, spec: {} });
    expect(await tierOf(pool, consoleCred(s), 'CONSOLE')).toBe('TIER1_READ');
    // an unchanged OWNER keeps TIER3_POST (no false downgrade)
    expect(await tierOf(pool, consoleCred(ownerL), 'CONSOLE')).toBe('TIER3_POST');
  });

  // ------------------------------------------------------------------------------------------------ task 4
  it('#33 an authenticated 404 is recorded as CROSS_TENANT_PROBE in security_events (own connection, after the rollback)', async () => {
    const before = await q<{ n: number }>(`SELECT count(*)::int n FROM ledger.security_events WHERE event_type = 'CROSS_TENANT_PROBE'`);
    const probe = await req(directBase, 'GET', `/v1/ap-inbox/${randomUUID()}`, { bearer: L.keys.integration.token });
    expect(probe.status).toBe(404);
    const requestId = String(probe.body.instance).replace('urn:il-erp:request:', '');
    const [ev] = await q<{ tenant_id: string; actor_user_id: string; d: Record<string, unknown>; has_ip: boolean; severity: string }>(
      `SELECT tenant_id, actor_user_id, details_jsonb d, ip_hash IS NOT NULL has_ip, severity FROM ledger.security_events
        WHERE event_type = 'CROSS_TENANT_PROBE' AND details_jsonb->>'request_id' = $1`, [requestId]);
    expect(ev).toMatchObject({ tenant_id: L.tenantId, actor_user_id: L.ownerId, has_ip: true, severity: 'HIGH',
      d: { http_status: 404, operation: 'ap_inbox_get', method: 'GET', channel: 'REST' } });
    // never the address itself
    expect(JSON.stringify(ev!.d)).not.toContain(LOOPBACK);
    // an unauthenticated 404 (no such route) and a 401 have no tenant: nothing is recorded
    expect((await req(directBase, 'GET', '/v1/no-such-route', { bearer: L.keys.integration.token })).status).toBe(404);
    expect((await req(directBase, 'GET', `/v1/ap-inbox/${randomUUID()}`, { bearer: 'sk_live_nosuchkey_secret' })).status).toBe(401);
    const after = await q<{ n: number }>(`SELECT count(*)::int n FROM ledger.security_events WHERE event_type = 'CROSS_TENANT_PROBE'`);
    expect(after[0]!.n).toBe(before[0]!.n + 1);
  });

  it('#33 an authenticated 429 is recorded as RATE_LIMIT_HIT', async () => {
    const limited: Operation = {
      name: 'l6i1t_rate_limited', description: 'TEST ONLY: answers 429.', proc: 'ledger._l6i1t_rate_limited', argTypes: [],
      roleKind: 'TIER', write: false, mcp: false, input: z.object({}).strict(), toArgs: () => [],
    };
    const requestId = randomUUID();
    const e = await refusal(executeOperation(pool, keyCred(L.keys.integration), 'REST', { requestId, clientIp: OUTSIDE_IP }, limited, {}, null));
    expect(e).toMatchObject({ status: 429, code: 'RATE_LIMITED' });
    const [ev] = await q<{ d: Record<string, unknown>; severity: string; tenant_id: string }>(
      `SELECT details_jsonb d, severity, tenant_id FROM ledger.security_events
        WHERE event_type = 'RATE_LIMIT_HIT' AND details_jsonb->>'request_id' = $1`, [requestId]);
    expect(ev).toMatchObject({ tenant_id: L.tenantId, severity: 'WARN', d: { http_status: 429, operation: 'l6i1t_rate_limited' } });
  });

  it('events staged by a request are drained after it; the timer drains what no request drained', async () => {
    // after a gateway request: the coalesced drain runs by itself
    const s = await consoleSession(DB, L, L.approverId);
    const inc = (await call(pool, consoleCred(s), 'CONSOLE', SEC.sec_incident_open!, {
      category: 'OTHER', severity: 'LOW', database_security_level: 'BASIC', title: 'synthetic drain check one' })).body as { incident_id: string };
    await securityEventDrainIdle(pool);
    const landed = await q<{ n: number }>(`SELECT count(*)::int n FROM ledger.security_events
       WHERE event_type = 'INCIDENT_OPENED' AND details_jsonb->>'incident_id' = $1`, [inc.incident_id]);
    expect(landed[0]!.n).toBe(1);

    // a committed transaction outside the gateway stages an event; only the timer can drain it
    const c = await pool.connect();
    let incidentId = '';
    try {
      await c.query('BEGIN');
      const sid = (await c.query<{ console_session_id: string }>(
        'SELECT console_session_id FROM ledger.authenticate_console_session($1,$2,$3)', [sha(s.token), sha(LOOPBACK), sha(UA)],
      )).rows[0]!.console_session_id;
      await c.query(`SELECT * FROM ledger.begin_request('CONSOLE_SESSION', $1, $2, 'CONSOLE', NULL, NULL, $3::inet)`,
        [sid, randomUUID(), LOOPBACK]);
      await c.query('SET LOCAL ROLE il_erp_tier1_ro');
      const op = SEC.sec_incident_open!;
      const r = await c.query<{ r: { incident_id: string } }>(sqlFor(op),
        op.toArgs(parseInput(op, { category: 'OTHER', severity: 'LOW', database_security_level: 'BASIC', title: 'synthetic drain check two' })));
      incidentId = r.rows[0]!.r.incident_id;
      await c.query('COMMIT');
    } finally {
      await c.query('ROLLBACK').catch(() => undefined);   // no-op after the COMMIT; cleans up on a failure
      c.release();
    }
    const pending = () => q<{ n: number }>(`SELECT count(*)::int n FROM ledger.security_events
       WHERE event_type = 'INCIDENT_OPENED' AND details_jsonb->>'incident_id' = $1`, [incidentId]);
    expect((await pending())[0]!.n).toBe(0);
    const stop = startSecurityEventDrainTimer(pool, 25);
    try {
      const until = Date.now() + 5_000;
      while ((await pending())[0]!.n === 0 && Date.now() < until) await new Promise((r) => setTimeout(r, 25));
    } finally {
      stop();
      await securityEventDrainIdle(pool);
    }
    expect((await pending())[0]!.n).toBe(1);
  });

  // ------------------------------------------------------------------------------------------------ task 6 (decision)
  it('anonymous download answers 401 AUTH_REQUIRED (RFC 9110: no credential = 401), never 403', async () => {
    const r = await req(directBase, 'GET', `/v1/attachments/${randomUUID()}/presigned-download`);
    expect(r).toMatchObject({ status: 401, body: { code: 'AUTH_REQUIRED' } });
  });

  // ------------------------------------------------------------------------------------------------ hygiene
  it('the shared begin_request body is guard-owned, definer, pinned search_path, no PUBLIC execute; the gateway cannot call it', async () => {
    const rows = await q<{ f: string; owner: string; definer: boolean; cfg: string[]; pub: boolean; gw: boolean }>(
      `SELECT p.oid::regprocedure::text f, pg_get_userbyid(p.proowner) owner, p.prosecdef definer, p.proconfig cfg,
              has_function_privilege('public', p.oid, 'EXECUTE') pub, has_function_privilege('il_erp_gateway', p.oid, 'EXECUTE') gw
         FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'ledger' AND p.proname IN ('begin_request', '_l6i_begin_request_core') ORDER BY p.oid::regprocedure::text COLLATE "C"`);
    expect(rows.map((r) => [r.f, r.owner, r.definer, r.pub, r.gw])).toEqual([
      ['ledger._l6i_begin_request_core(text,uuid,uuid,text,text,text,inet,text)', 'il_erp_guard', true, false, false],
      ['ledger.begin_request(text,uuid,uuid,text,text,text,inet)', 'il_erp_guard', true, false, true],
    ]);
    for (const r of rows) expect(r.cfg).toEqual(['search_path=pg_catalog, public, ledger']);
  });
});
