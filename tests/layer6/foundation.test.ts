// Layer 6 foundation: the approval action registry (0175/0176), the route-module seam, the MCP hard-blocklist and the
// console-only gateway rule. Every registered type here is test-only (registered inside this test's own database).
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { ProblemError } from '../../src/layer5/errors.js';
import { assertChannelAllowed } from '../../src/layer5/gateway.js';
import { createMcpServer } from '../../src/layer5/mcp.js';
import {
  isMcpBlockedName, MCP_BLOCKED_IDENTIFIER_SCAN, MCP_HARD_BLOCKLIST, mcpBlockedReferences, mcpToolViolations,
} from '../../src/layer5/mcp-blocklist.js';
import { allOperations, mcpToolOperations } from '../../src/layer5/operation-registry.js';
import { MCP_TOOL_NAMES, type Operation, OPERATIONS } from '../../src/layer5/operations.js';
import { createRestServer, ROUTES, routesWithModules } from '../../src/layer5/rest.js';
import type { RouteModule } from '../../src/layer5/route-kit.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, approveEndToEnd, call, connectAgentWith, consoleCred, consoleSession, DUMMY_RESOLVER, dummyRouteModule, dummyTarget,
  editDummyTarget, gatewayPool, http, installDummyApprovalTarget, keyCred, type L6Tenant, LOOPBACK, mintToken, rawInRequest,
  allowTestActionTypes, registerApprovalAction, seedL6Tenants, sha, UA,
} from './l6-harness.js';

const DB = 'il_erp_l6_foundation_test';
const L6_TYPES = ['MANAGE_IAM', 'OFFBOARD_USER', 'ENROLL_MFA_RECOVERY', 'ROTATE_KMS_KEY', 'MANAGE_IP_ALLOWLIST', 'DECLARE_SECURITY_INCIDENT'];
// test-only types (allowed by the CHECK in this test DB only, so no lane registration can collide with them):
// CONSOLE = console_only; OPEN = not console_only, OWNER approvers only; UNREG stays unregistered; SPARE never registers
const CONSOLE = 'L6T_CONSOLE';
const OPEN = 'L6T_OPEN';
const UNREG = 'L6T_UNREGISTERED';
const SPARE = 'L6T_SPARE';

let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let rest: Server;
let base: string;
const DUMMY = dummyRouteModule();
const op = (n: string) => DUMMY.operations[n]!;

const refusal = async (p: Promise<unknown>): Promise<{ status?: number; code?: string; message: string }> => {
  try {
    await p;
  } catch (e) {
    return e as { status?: number; code?: string; message: string };
  }
  throw new Error('expected a refusal, the call succeeded');
};

// lane P2: every consoleOnly operation refuses INTEGRATION keys (owner decision 3), so previews go through a console session
async function restPreview(t: L6Tenant, userId: string, action: string, target: string) {
  const s = await consoleSession(DB, t, userId);
  return http(base, 'POST', '/v1/previews/l6t-dummy', { cookie: s.cookie, body: { action_type: action, target_id: target } });
}
/** a console commit needs TIER3_POST: the OWNER with a fresh WebAuthn step-up */
async function stepCookie(t: L6Tenant): Promise<string> {
  return (await consoleSession(DB, t, t.ownerId, { stepup: true })).cookie;
}

describe('Layer 6 foundation — approval registry, route modules, MCP blocklist, console-only gate', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    await installDummyApprovalTarget(DB);
    await allowTestActionTypes(DB, [CONSOLE, OPEN, UNREG, SPARE]);
    await registerApprovalAction(DB, { actionType: CONSOLE, resolver: DUMMY_RESOLVER, consoleOnly: true });
    await registerApprovalAction(DB, { actionType: OPEN, resolver: DUMMY_RESOLVER, consoleOnly: false, allowedApproverRoles: ['OWNER'] });
    pool = gatewayPool(DB, 3);
    rest = createRestServer({ pool, modules: [DUMMY] });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, r));
    base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
  }, 300_000);
  afterAll(async () => {
    if (rest) await new Promise<void>((r) => rest.close(() => r()));
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ DB seam: structure
  it('0175: the 6 Layer 6 action types are allowed and governed, and the legacy list excludes them', async () => {
    await admin(DB, async (c) => {
      const def = (await c.query<{ d: string }>(`SELECT pg_get_constraintdef(oid) d FROM pg_constraint
         WHERE conrelid = 'ledger.approval_tokens'::regclass AND conname = 'approval_tokens_action_type_check'`)).rows[0]!.d;
      for (const t of [...L6_TYPES, 'POST_LOAN_DRAWDOWN', 'MATCH_AR_PAYMENT', 'POST_ENTRY']) expect(def).toContain(t);
      const legacy = (await c.query<{ a: string[] }>(`SELECT ledger._approval_legacy_action_types() a`)).rows[0]!.a;
      expect(legacy.length).toBeGreaterThanOrEqual(80);
      expect(legacy).toContain('POST_LOAN_DRAWDOWN');
      for (const t of L6_TYPES) expect(legacy).not.toContain(t);
      const reg = (await c.query<{ resolver: string }>(`SELECT resolver FROM ledger.approval_action_registry WHERE action_type = $1`,
        [CONSOLE])).rows[0]!;
      expect(reg.resolver).toBe('ledger._l6t_resolve(uuid, uuid)');                // canonical form stored by the trigger
      const gov = (await c.query<{ t: string; g: boolean }>(
        `SELECT t, ledger._approval_action_governed(t) g FROM unnest($1::text[]) t`, [[...L6_TYPES, 'FINALIZE_DOCUMENT', 'MANAGE_WEBHOOK']])).rows;
      expect(Object.fromEntries(gov.map((r) => [r.t, r.g]))).toMatchObject({
        MANAGE_IAM: true, ROTATE_KMS_KEY: true, DECLARE_SECURITY_INCIDENT: true, FINALIZE_DOCUMENT: false, MANAGE_WEBHOOK: false,
      });
    });
  });

  it('0175: the registry refuses a resolver of the wrong shape / owner, a type the CHECK does not allow, and any DELETE', async () => {
    await expect(registerApprovalAction(DB, { actionType: SPARE, resolver: 'ledger.l5_ctx()' })).rejects.toThrow(/APPROVAL_REGISTRY_INVALID/);
    await expect(registerApprovalAction(DB, { actionType: SPARE, resolver: 'ledger._approval_registry_gate(text)' }))
      .rejects.toThrow(/APPROVAL_REGISTRY_INVALID/);
    await expect(registerApprovalAction(DB, { actionType: 'NOT_A_REAL_ACTION', resolver: DUMMY_RESOLVER }))
      .rejects.toThrow(/APPROVAL_REGISTRY_INVALID/);
    await expect(registerApprovalAction(DB, { actionType: SPARE, resolver: 'ledger.no_such_resolver(uuid,uuid)' }))
      .rejects.toThrow(/does not name an existing function/);
    // a SECURITY INVOKER copy of the dummy resolver: right shape, wrong security mode
    await admin(DB, (c) => c.query(`
      CREATE FUNCTION ledger._l6t_resolve_invoker(p_tenant_id uuid, p_target_id uuid, OUT target_revision bigint, OUT created_by uuid)
      LANGUAGE sql STABLE SET search_path = pg_catalog, ledger AS $$ SELECT 0::bigint, NULL::uuid $$;
      ALTER FUNCTION ledger._l6t_resolve_invoker(uuid,uuid) OWNER TO il_erp_guard;
      REVOKE ALL ON FUNCTION ledger._l6t_resolve_invoker(uuid,uuid) FROM PUBLIC;
      GRANT EXECUTE ON FUNCTION ledger._l6t_resolve_invoker(uuid,uuid) TO il_erp_guard;`));
    await expect(registerApprovalAction(DB, { actionType: SPARE, resolver: 'ledger._l6t_resolve_invoker(uuid,uuid)' }))
      .rejects.toThrow(/SECURITY DEFINER/);
    await expect(admin(DB, (c) => c.query(`DELETE FROM ledger.approval_action_registry WHERE action_type = $1`, [CONSOLE])))
      .rejects.toThrow(/APPROVAL_REGISTRY_APPEND_ONLY/);
    const grants = await admin(DB, async (c) => (await c.query<{ grantee: string; p: string }>(
      `SELECT grantee, privilege_type p FROM information_schema.role_table_grants
        WHERE table_schema = 'ledger' AND table_name = 'approval_action_registry' AND grantee <> 'il_erp_owner'`)).rows);
    expect(grants).toEqual([{ grantee: 'il_erp_guard', p: 'SELECT' }]);
  });

  // ------------------------------------------------------------------------------------------------ DB seam: behaviour
  it('end to end (SANDBOX, REST + console): preview -> a second approver mints in the console -> commit; a replay is refused', async () => {
    const target = await dummyTarget(DB, S, S.operatorId, 'A');
    const pv = await restPreview(S, S.ownerId, CONSOLE, target);
    expect(pv.status, JSON.stringify(pv.body)).toBe(201);
    expect(pv.body).toMatchObject({ action_type: CONSOLE, target_id: target, target_revision: 0, console_only: true });
    const approver = await consoleSession(DB, S, S.approverId);
    const mint = await http(base, 'POST', '/v1/approvals/tokens', { cookie: approver.cookie, body: { preview_id: pv.body.preview_id } });
    expect(mint.status, JSON.stringify(mint.body)).toBe(201);
    expect(mint.body).toMatchObject({ action_type: CONSOLE, approval_mode: 'DUAL' });
    const token = mint.body.approval_token_id as string;

    // the INTEGRATION key of the same OWNER is refused at the gateway; the OWNER's step-up console session commits
    const viaKey = await http(base, 'POST', `/v1/l6t/targets/${target}/commit`, {
      bearer: S.keys.integration.token, idem: randomUUID(), body: { action_type: CONSOLE, approval_token_id: token },
    });
    expect(viaKey.status, JSON.stringify(viaKey.body)).toBe(403);
    expect(viaKey.body.code).toBe('CONSOLE_ONLY_OPERATION');
    const ownerStep = await stepCookie(S);
    const commit = await http(base, 'POST', `/v1/l6t/targets/${target}/commit`, {
      cookie: ownerStep, body: { action_type: CONSOLE, approval_token_id: token },
    });
    expect(commit.status, JSON.stringify(commit.body)).toBe(200);
    expect(commit.body).toMatchObject({ committed: true, approval_token_id: token });

    const replay = await http(base, 'POST', `/v1/l6t/targets/${target}/commit`, {
      cookie: ownerStep, body: { action_type: CONSOLE, approval_token_id: token },
    });
    expect(replay.status, JSON.stringify(replay.body)).toBe(409);
    expect(replay.body.code).toBe('APPROVAL_TOKEN_REPLAYED');
    const row = await admin(DB, async (c) => (await c.query(
      `SELECT t.consumed_at IS NOT NULL consumed, t.approved_by, t.target_revision, x.commits
         FROM ledger.approval_tokens t JOIN ledger._l6t_targets x ON x.id = t.target_id WHERE t.id = $1`, [token])).rows[0]);
    expect(row).toMatchObject({ consumed: true, approved_by: S.approverId, target_revision: '0', commits: 1 });
  });

  it('end to end (LIVE, harness approveEndToEnd): the owner previews in the console, the approver mints, a step-up console session commits; an INTEGRATION key is refused', async () => {
    const target = await dummyTarget(DB, L, L.operatorId, 'live-A');
    const approver = await consoleSession(DB, L, L.approverId);
    const owner = await consoleSession(DB, L, L.ownerId, { stepup: true });
    const r = await approveEndToEnd(pool, {
      preview: { cred: consoleCred(owner), channel: 'CONSOLE', op: op('l6t_dummy_preview'), input: { action_type: CONSOLE, target_id: target } },
      approver,
      commit: { cred: consoleCred(owner), channel: 'CONSOLE', op: op('l6t_dummy_commit'), input: { action_type: CONSOLE, target_id: target } },
    });
    expect(r.preview).toMatchObject({ action_type: CONSOLE, console_only: true });
    // lane P2 (owner decision 3): an INTEGRATION key never runs a consoleOnly operation, whatever the channel
    const ik = await refusal(call(pool, keyCred(L.keys.integration), 'REST', op('l6t_dummy_commit'),
      { action_type: CONSOLE, target_id: target, approval_token_id: randomUUID() }));
    expect(ik).toMatchObject({ status: 403, code: 'CONSOLE_ONLY_OPERATION' });
    // console-only commits are write: false, so the console itself (WebAuthn step-up -> TIER3_POST) can commit
    const t2 = await dummyTarget(DB, L, L.operatorId, 'live-B');
    const r2 = await approveEndToEnd(pool, {
      preview: { cred: consoleCred(owner), channel: 'CONSOLE', op: op('l6t_dummy_preview'), input: { action_type: CONSOLE, target_id: t2 } },
      approver,
      commit: { cred: consoleCred(owner), channel: 'CONSOLE', op: op('l6t_dummy_commit'), input: { action_type: CONSOLE, target_id: t2 } },
    });
    expect(r2.commit.body).toMatchObject({ committed: true });
    // without a fresh step-up the console session is TIER1_READ and cannot run the commit function (uniform 404)
    const t3 = await dummyTarget(DB, L, L.operatorId, 'live-C');
    const noStep = await consoleSession(DB, L, L.ownerId);
    // the preview and the mint succeed; only the commit is refused
    const pv3 = await call(pool, consoleCred(noStep), 'CONSOLE', op('l6t_dummy_preview'), { action_type: CONSOLE, target_id: t3 });
    const tok3 = await mintToken(pool, approver, (pv3.body as { preview_id: string }).preview_id);
    expect(tok3).toMatch(/^[0-9a-f-]{36}$/);
    const e = await refusal(call(pool, consoleCred(noStep), 'CONSOLE', op('l6t_dummy_commit'),
      { action_type: CONSOLE, target_id: t3, approval_token_id: tok3 }));
    expect(e.status).toBe(404);
    const left = await admin(DB, async (c) => (await c.query<{ consumed_at: Date | null }>(
      `SELECT consumed_at FROM ledger.approval_tokens WHERE id = $1`, [tok3])).rows);
    expect(left).toEqual([{ consumed_at: null }]);                            // the token is still unused
    expect(r.commit.status).toBe(200);
    expect(r.commit.body).toMatchObject({ committed: true });
  });

  it('an AGENT key cannot mint (DB: APPROVAL_MINT_CONSOLE_ONLY; MCP has no mint tool; approval_mint over MCP is refused)', async () => {
    const target = await dummyTarget(DB, S, S.operatorId);
    const pv = await restPreview(S, S.ownerId, CONSOLE, target);
    const e = await refusal(rawInRequest(pool, { kind: 'API_KEY', key: S.keys.agent }, 'MCP', null, (c) =>
      c.query(`SELECT ledger.mint_approval_token($1::uuid, NULL)`, [pv.body.preview_id])));
    expect(e.message).toMatch(/APPROVAL_MINT_CONSOLE_ONLY/);
    const viaGateway = await refusal(call(pool, keyCred(S.keys.agent), 'MCP', OPERATIONS.approval_mint, { preview_id: pv.body.preview_id }));
    expect(viaGateway.status).toBe(403);
    // a forged INSERT of a governed token inside an AGENT request is refused by the triggers as well
    const forged = await refusal(admin(DB, async (c) => {
      await c.query('BEGIN');
      try {
        const kid = (await c.query<{ id: string }>(`SELECT api_key_id id FROM ledger.authenticate_api_key($1,$2)`,
          [S.keys.agent.token.slice(0, S.keys.agent.token.lastIndexOf('_')), sha(S.keys.agent.token)])).rows[0]!.id;
        await c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'MCP', 'synthetic-agent', NULL, '127.0.0.1'::inet)`, [kid, randomUUID()]);
        await c.query('SET LOCAL ROLE il_erp_guard');
        return await c.query(`INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
          VALUES ($1, $2, $3, decode(repeat('00', 32), 'hex'), $4, now() + interval '5 minutes')`,
          [S.tenantId, CONSOLE, target, S.keys.agentUserId]);
      } finally {
        await c.query('ROLLBACK');
      }
    }));
    expect(forged.message).toMatch(/APPROVAL_TOKEN_FORGERY_BLOCKED|R3_TOKEN_MINT_NOT_APPROVER/);
  });

  it('console_only: AGENT keys and channel MCP can never preview or commit it (gateway 403 CONSOLE_ONLY_OPERATION; DB 403 CONSOLE_ONLY_ACTION)', async () => {
    const target = await dummyTarget(DB, S, S.operatorId);
    // gateway: console-only operations refuse AGENT keys and the MCP channel (also an INTEGRATION key on MCP)
    for (const cred of [S.keys.agent, S.keys.integration]) {
      const e = await refusal(call(pool, keyCred(cred), 'MCP', op('l6t_dummy_preview'), { action_type: CONSOLE, target_id: target }));
      expect(e).toMatchObject({ status: 403, code: 'CONSOLE_ONLY_OPERATION' });
      const c = await refusal(call(pool, keyCred(cred), 'MCP', op('l6t_dummy_commit'),
        { action_type: CONSOLE, target_id: target, approval_token_id: randomUUID() }));
      expect(c).toMatchObject({ status: 403, code: 'CONSOLE_ONLY_OPERATION' });
    }
    // lane P2 (owner decision 3): an INTEGRATION key on REST is refused too; a HUMAN_UI key and a console session pass the rule
    expect(await refusal(call(pool, keyCred(S.keys.integration), 'REST', op('l6t_dummy_preview'), { action_type: CONSOLE, target_id: target })))
      .toMatchObject({ status: 403, code: 'CONSOLE_ONLY_OPERATION' });
    // database: an operation that forgets consoleOnly is still refused for a console_only registered type
    const db = await refusal(call(pool, keyCred(S.keys.agent), 'MCP', op('l6t_dummy_agent_preview'), { action_type: CONSOLE, target_id: target }));
    expect(db).toMatchObject({ status: 403, code: 'CONSOLE_ONLY_ACTION' });
    const viaMcp = await connectAgentWith(pool, S.keys.agent.token, [DUMMY]);
    try {
      const r = await viaMcp.call('l6t_dummy_agent_preview', { action_type: CONSOLE, target_id: target });
      expect(r.ok).toBe(false);
      expect(r.body.code).toBe('CONSOLE_ONLY_ACTION');
      // a type registered with console_only = false may be previewed by the agent
      const ok = await viaMcp.call('l6t_dummy_agent_preview', { action_type: OPEN, target_id: target });
      expect(ok.ok, JSON.stringify(ok.body)).toBe(true);
      expect(ok.body.console_only).toBe(false);
    } finally {
      await viaMcp.close();
    }
    // database: committing a console_only type from an AGENT request is refused before any token is looked at
    const commit = await refusal(rawInRequest(pool, { kind: 'API_KEY', key: S.keys.agent }, 'MCP', 'il_erp_tier3_post', (c) =>
      c.query(`SELECT ledger._l6t_commit($1, $2, $3)`, [CONSOLE, target, randomUUID()])));
    expect(commit.message).toMatch(/CONSOLE_ONLY_ACTION/);
    const gate2 = await refusal(rawInRequest(pool, { kind: 'API_KEY', key: S.keys.agent }, 'MCP', 'il_erp_tier3_post', (c) =>
      c.query(`SELECT ledger.require_human_approval($1, $2)`, [CONSOLE, target])));
    expect(gate2.message).toMatch(/CONSOLE_ONLY_ACTION/);
  });

  it('revision A -> B -> A: refused at mint when it happens before approval, and at commit when it happens after', async () => {
    // before the mint
    const t1 = await dummyTarget(DB, S, S.operatorId, 'A');
    const pv1 = await restPreview(S, S.ownerId, CONSOLE, t1);
    expect(pv1.status).toBe(201);
    expect(await editDummyTarget(DB, S, t1, 'B')).toBe(1);
    expect(await editDummyTarget(DB, S, t1, 'A')).toBe(2);                  // same body as the preview, new revision
    const approver = await consoleSession(DB, S, S.approverId);
    const m1 = await http(base, 'POST', '/v1/approvals/tokens', { cookie: approver.cookie, body: { preview_id: pv1.body.preview_id } });
    expect(m1.status, JSON.stringify(m1.body)).toBe(409);
    expect(m1.body.code).toBe('REVISION_CONFLICT');

    // after the mint
    const t2 = await dummyTarget(DB, S, S.operatorId, 'A');
    const pv2 = await restPreview(S, S.ownerId, CONSOLE, t2);
    const token = await mintToken(pool, approver, pv2.body.preview_id as string);
    await editDummyTarget(DB, S, t2, 'B');
    await editDummyTarget(DB, S, t2, 'A');
    const c2 = await http(base, 'POST', `/v1/l6t/targets/${t2}/commit`, {
      cookie: await stepCookie(S), body: { action_type: CONSOLE, approval_token_id: token },
    });
    expect(c2.status, JSON.stringify(c2.body)).toBe(409);
    expect(c2.body.code).toBe('REVISION_CONFLICT');
    const consumed = await admin(DB, async (c) => (await c.query(`SELECT consumed_at FROM ledger.approval_tokens WHERE id = $1`, [token])).rows[0]);
    expect(consumed.consumed_at).toBeNull();                                // the refused commit rolled back as a whole
  });

  it('an unregistered type is refused everywhere: preview (422), a forged preview row, the mint, and both require_human_approval forms', async () => {
    const target = await dummyTarget(DB, S, S.operatorId);
    const pv = await restPreview(S, S.ownerId, UNREG, target);
    expect(pv.status, JSON.stringify(pv.body)).toBe(422);
    expect(pv.body.code).toBe('APPROVAL_ACTION_NOT_REGISTERED');
    // a direct preview INSERT of a governed type is refused by the approval_previews gate
    await expect(admin(DB, (c) => c.query(
      `INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
       VALUES ($1,'SANDBOX',$2,$3,0,'{}'::jsonb,decode(repeat('00',32),'hex'),$4,'API_KEY',$5,$6, now() + interval '30 minutes')`,
      [S.tenantId, UNREG, target, S.ownerId, S.keys.integration.id, randomUUID()]))).rejects.toThrow(/APPROVAL_ACTION_NOT_REGISTERED/);
    // the mint refuses it even when a preview row exists (gate trigger bypassed in a rolled-back test rig)
    const approver = await consoleSession(DB, S, S.approverId);
    const mint = await admin(DB, async (c) => {
      await c.query('BEGIN');
      try {
        const sid = (await c.query<{ id: string }>(`SELECT console_session_id id FROM ledger.authenticate_console_session($1,$2,$3)`,
          [sha(approver.token), sha(LOOPBACK), sha(UA)])).rows[0]!.id;
        await c.query(`SELECT * FROM ledger.begin_request('CONSOLE_SESSION', $1, $2, 'CONSOLE', NULL, NULL, '127.0.0.1'::inet)`, [sid, randomUUID()]);
        await c.query(`ALTER TABLE ledger.approval_previews DISABLE TRIGGER trg_approval_previews_registry_gate`);
        const p = (await c.query<{ id: string }>(
          `INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
             payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
           VALUES ($1,'SANDBOX',$2,$3,0,'{}'::jsonb,decode(repeat('00',32),'hex'),$4,'API_KEY',$5,$6, now() + interval '30 minutes')
           RETURNING id`, [S.tenantId, UNREG, target, S.ownerId, S.keys.integration.id, randomUUID()])).rows[0]!.id;
        await c.query(`ALTER TABLE ledger.approval_previews ENABLE ALWAYS TRIGGER trg_approval_previews_registry_gate`);
        return await refusal(c.query(`SELECT ledger.mint_approval_token($1::uuid, NULL)`, [p]));
      } finally {
        await c.query('ROLLBACK');
      }
    });
    expect(mint.message).toMatch(/APPROVAL_ACTION_NOT_REGISTERED/);
    const trig = await admin(DB, async (c) => (await c.query<{ tgenabled: string }>(
      `SELECT tgenabled FROM pg_trigger WHERE tgname = 'trg_approval_previews_registry_gate'`)).rows[0]!.tgenabled);
    expect(trig).toBe('A');
    // 2-arg gate (tier role) and the consuming overload (reached through the guard-owned commit function)
    for (const sql of [`SELECT ledger.require_human_approval($1, $2)`, `SELECT ledger._l6t_commit($1, $2, gen_random_uuid())`]) {
      const e = await refusal(rawInRequest(pool, { kind: 'API_KEY', key: S.keys.integration }, 'REST', 'il_erp_tier3_post', (c) =>
        c.query(sql, [UNREG, target])));
      expect(e.message).toMatch(/APPROVAL_ACTION_NOT_REGISTERED/);
    }
  });

  it('registered types fail closed: no token -> APPROVAL_TOKEN_REQUIRED (no policy fallback, no "outside a request" pass); legacy types unchanged', async () => {
    const target = await dummyTarget(DB, S, S.operatorId);
    const inReq = await refusal(rawInRequest(pool, { kind: 'API_KEY', key: S.keys.integration }, 'REST', 'il_erp_tier3_post', (c) =>
      c.query(`SELECT ledger.require_human_approval($1, $2)`, [CONSOLE, target])));
    expect(inReq.message).toMatch(/APPROVAL_TOKEN_REQUIRED/);
    const noToken = await refusal(rawInRequest(pool, { kind: 'API_KEY', key: S.keys.integration }, 'REST', 'il_erp_tier3_post', (c) =>
      c.query(`SELECT ledger._l6t_commit($1, $2, NULL)`, [CONSOLE, target])));
    expect(noToken.message).toMatch(/APPROVAL_TOKEN_REQUIRED/);
    const outside = await refusal(admin(DB, (c) => c.query(`SELECT ledger.require_human_approval($1, $2)`, [CONSOLE, target])));
    expect(outside.message).toMatch(/APPROVAL_TOKEN_REQUIRED/);
    // legacy (pre-0175) types keep the old answer outside a gateway request: no error
    await admin(DB, (c) => c.query(`SELECT ledger.require_human_approval('POST_ENTRY', $1)`, [randomUUID()]));
  });

  it('dual control and approver roles stay enforced; allowed_approver_roles narrows the approvers; a cross-tenant target is a 404', async () => {
    // the requester (owner, via its console session) cannot approve its own preview
    const t1 = await dummyTarget(DB, S, S.operatorId);
    const pv1 = await restPreview(S, S.ownerId, CONSOLE, t1);
    const ownerSess = await consoleSession(DB, S, S.ownerId);
    const self = await http(base, 'POST', '/v1/approvals/tokens', { cookie: ownerSess.cookie, body: { preview_id: pv1.body.preview_id } });
    expect(self.status).toBe(403);
    expect(self.body.code).toBe('APPROVAL_DUAL_CONTROL_VIOLATION');
    // the target's creator cannot approve either (resolver created_by)
    const t2 = await dummyTarget(DB, S, S.approverId);
    const pv2 = await restPreview(S, S.ownerId, CONSOLE, t2);
    const creator = await http(base, 'POST', '/v1/approvals/tokens', {
      cookie: (await consoleSession(DB, S, S.approverId)).cookie, body: { preview_id: pv2.body.preview_id } });
    expect(creator.body.code).toBe('APPROVAL_DUAL_CONTROL_VIOLATION');
    // OPEN is registered with allowed_approver_roles = {OWNER}: the BOOKKEEPER is refused, the OWNER mints
    const t3 = await dummyTarget(DB, S, S.operatorId);
    const pv3 = await restPreview(S, S.operatorId, OPEN, t3);
    expect(pv3.status, JSON.stringify(pv3.body)).toBe(201);
    const bk = await http(base, 'POST', '/v1/approvals/tokens', {
      cookie: (await consoleSession(DB, S, S.approverId)).cookie, body: { preview_id: pv3.body.preview_id } });
    expect(bk.status).toBe(403);
    expect(bk.body.code).toBe('APPROVAL_APPROVER_INVALID');
    const ow = await http(base, 'POST', '/v1/approvals/tokens', { cookie: ownerSess.cookie, body: { preview_id: pv3.body.preview_id } });
    expect(ow.status, JSON.stringify(ow.body)).toBe(201);
    // TOTP-only sessions still cannot mint
    const t4 = await dummyTarget(DB, S, S.operatorId);
    const pv4 = await restPreview(S, S.ownerId, CONSOLE, t4);
    const totp = await http(base, 'POST', '/v1/approvals/tokens', {
      cookie: (await consoleSession(DB, S, S.approverId, { mfa: 'TOTP' })).cookie, body: { preview_id: pv4.body.preview_id } });
    expect(totp.body.code).toBe('APPROVAL_MFA_INSUFFICIENT');
    // tenant LIVE asking about tenant SANDBOX's target: the resolver answers NOT_FOUND -> 404
    const cross = await restPreview(L, L.ownerId, CONSOLE, t4);
    expect(cross.status).toBe(404);
  });

  // ------------------------------------------------------------------------------------------------ TS seam
  it('route modules: rest.ts and mcp.ts pick up module routes / tools; duplicates are refused; base sets are unchanged', async () => {
    expect(routesWithModules([]).length).toBe(ROUTES.length);
    expect(routesWithModules([DUMMY]).length).toBe(ROUTES.length + DUMMY.routes.length);
    expect(() => allOperations([DUMMY, { ...DUMMY, name: 'copy' }])).toThrow(/already defined/);
    expect(() => allOperations([{ name: 'clash', operations: { preview_get: OPERATIONS.preview_get }, routes: [] }])).toThrow(/already defined/);
    const twin: Operation = { ...ROUTES[0]!.op, name: 'l6t_twin' };
    expect(() => routesWithModules([{ name: 'dup-route', operations: { l6t_twin: twin }, routes: [{ ...ROUTES[0]!, op: twin }] }]))
      .toThrow(/duplicate REST route/);
    // the base REST routes still answer with a module-extended server
    const s = await consoleSession(DB, S, S.ownerId);
    const pg = await http(base, 'GET', `/v1/previews/${randomUUID()}`, { cookie: s.cookie });
    expect(pg.status).toBe(404);
    // MCP: base tools exactly as before + the module's MCP-visible op; console-only ops never listed
    const agent = await connectAgentWith(pool, S.keys.agent.token, [DUMMY]);
    try {
      const names = (await agent.client.listTools()).tools.map((t) => t.name).sort();
      expect(names).toEqual([...MCP_TOOL_NAMES, 'l6t_dummy_agent_preview'].sort());
      for (const o of allOperations([DUMMY]).filter((x) => x.consoleOnly)) expect(names).not.toContain(o.name);
    } finally {
      await agent.close();
    }
  });

  it('MCP hard-blocklist (§1.5): no MCP tool references a blocklisted table / function, and a console-only op can never be an MCP tool', async () => {
    expect(MCP_HARD_BLOCKLIST.length).toBeGreaterThanOrEqual(13);
    for (const n of ['tenant_roles', 'ledger.iam_change_sets', 'user_invitations', 'user_mfa_factors', 'mfa_recovery_codes',
      'user_offboardings', 'tenant_kms_keys', 'tenant_ip_allowlists', 'break_glass_sessions', 'security_events', 'pii_access_logs',
      'security_incidents', 'privacy_dsar_requests', 'ledger.preview_manage_iam', 'offboard_user']) expect(isMcpBlockedName(n), n).toBe(true);
    for (const n of ['ledger.l5_ap_inbox_list', 'ledger.mint_approval_token', 'users', 'security_officer_inbox']) expect(isMcpBlockedName(n), n).toBe(false);

    // the real tool set (Layer 5 + ROUTE_MODULES): statically clean
    const tools = mcpToolOperations(ROUTE_MODULES);
    for (const o of tools) expect(mcpToolViolations(o), o.name).toEqual([]);
    // ... and no tool's database function body names a blocklisted table
    for (const o of tools) {
      const def = await admin(DB, async (c) => (await c.query<{ d: string }>(
        `SELECT pg_get_functiondef(to_regprocedure($1)) d`, [`${o.proc}(${o.argTypes.join(',')})`])).rows[0]!.d);
      expect(def, o.proc).toBeTruthy();
      expect(def.match(MCP_BLOCKED_IDENTIFIER_SCAN), o.proc).toBeNull();
    }

    // violating dummies: the checks are not vacuous
    const blocked: Operation = { ...OPERATIONS.preview_get, name: 'l6t_reads_kms', touches: ['ledger.tenant_kms_keys'] };
    expect(mcpBlockedReferences(blocked)).toEqual(['tenant_kms_keys']);
    const blockedModule: RouteModule = { name: 'bad-blocked', operations: { l6t_reads_kms: blocked }, routes: [] };
    expect(() => mcpToolOperations([blockedModule])).toThrow(/MCP-blocklisted tenant_kms_keys/);
    expect(() => createMcpServer({ pool, bearer: 'sk_x', agentId: 'a', agentSessionId: 'b', modules: [blockedModule] }))
      .toThrow(/MCP-blocklisted/);
    const consoleTool: Operation = { ...op('l6t_dummy_preview'), name: 'l6t_console_tool', mcp: true };
    const consoleModule: RouteModule = { name: 'bad-console', operations: { l6t_console_tool: consoleTool }, routes: [] };
    expect(() => mcpToolOperations([consoleModule])).toThrow(/consoleOnly operations are never MCP tools/);
    expect(() => createMcpServer({ pool, bearer: 'sk_x', agentId: 'a', agentSessionId: 'b', modules: [consoleModule] }))
      .toThrow(/consoleOnly/);
    const procBlocked: Operation = {
      ...OPERATIONS.preview_get, name: 'l6t_preview_manage_iam', proc: 'ledger.preview_manage_iam',
      input: z.object({ preview_id: z.uuid() }).strict(),
    };
    expect(mcpToolViolations(procBlocked)).toEqual(['l6t_preview_manage_iam: references MCP-blocklisted preview_manage_iam']);
  });

  it('gateway: a blocklisted operation on channel MCP -> 403 MCP_BLOCKED_SECURITY_DOMAIN; console-only rule is a pure check too', async () => {
    const blocked: Operation = { ...OPERATIONS.preview_get, name: 'l6t_reads_kms', touches: ['tenant_kms_keys'] };
    const e = await refusal(call(pool, keyCred(S.keys.integration), 'MCP', blocked, { preview_id: randomUUID() }));
    expect(e).toMatchObject({ status: 403, code: 'MCP_BLOCKED_SECURITY_DOMAIN' });
    // the same operation over REST reaches the database (unknown preview -> 404)
    const r = await refusal(call(pool, keyCred(S.keys.integration), 'REST', blocked, { preview_id: randomUUID() }));
    expect(r).toMatchObject({ status: 404 });
    // a refused credential is answered before the channel rule (401, not 403)
    const bad = await refusal(call(pool, keyCred('sk_test_int000000_deadbeef'), 'MCP', op('l6t_dummy_preview'), {}));
    expect(bad.status).toBe(401);
    const co = op('l6t_dummy_preview');
    expect(() => assertChannelAllowed(co, 'CONSOLE', { key_class: null })).not.toThrow();
    expect(() => assertChannelAllowed(co, 'REST', { key_class: 'INTEGRATION' })).toThrow(/console-only/);   // lane P2
    expect(() => assertChannelAllowed(co, 'REST', { key_class: 'HUMAN_UI' })).not.toThrow();
    expect(() => assertChannelAllowed(co, 'REST', { key_class: 'AGENT' })).toThrow(ProblemError);
    expect(() => assertChannelAllowed(co, 'MCP', { key_class: 'INTEGRATION' })).toThrow(/console-only/);
  });
});
