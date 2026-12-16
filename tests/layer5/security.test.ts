// Layer 5 security / torture tests (spec §8). Each test title carries the §8 item number it implements.
// tests/layer5/TORTURE-MAP.md lists every §8 item as IMPLEMENTED (test title) or DEFERRED (reason).
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { Client, type Pool, type PoolClient } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { executeOperation, parseInput, TIER_ROLE } from '../../src/layer5/gateway.js';
import { jcsSha256 } from '../../src/layer5/jcs.js';
import { mcpToolOperations } from '../../src/layer5/operation-registry.js';
import { OPERATIONS } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createDraftJE } from '../ring1/db-harness.js';
import { withR3 } from '../ring3/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase, gatewayDbUrl } from '../ring4/db-harness.js';
import { doc, newItem, q } from '../ring4/pack-a-harness.js';
import {
  admin, connectAgent, createApiKey, createConsoleSession, gatewayPool, http, inboxInvoice, type L5Fixture, LOOPBACK,
  receiveGoods, seedL5Tenant, sha, UA,
} from './l5-harness.js';

const DB = 'il_erp_l5_security_test';
let A: L5Fixture;
let B: L5Fixture;
let pool: Pool;
let rest: Server;
let base: string;

const TIER_ROLES = ['il_erp_tier1_ro', 'il_erp_tier2_draft', 'il_erp_tier2_issue', 'il_erp_tier3_post', 'il_erp_cpa_auditor'];

/** Raw gateway transaction as the AGENT of `f` (channel MCP); errors come back with their SQLSTATE. Always rolls back. */
async function asAgentRaw<T>(f: L5Fixture, fn: (c: PoolClient) => Promise<T>, role: string | null = 'il_erp_tier3_post'): Promise<T> {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const parts = f.agentKey.split('_');
    const prefix = parts.slice(0, -1).join('_');
    const k = await c.query<{ api_key_id: string }>(`SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)`, [prefix, sha(f.agentKey)]);
    await c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'MCP', 'synthetic-agent', NULL, '127.0.0.1'::inet)`, [k.rows[0]!.api_key_id, randomUUID()]);
    if (role) await c.query(`SET LOCAL ROLE ${role}`);
    return await fn(c);
  } finally {
    await c.query('ROLLBACK').catch(() => undefined);
    c.release();
  }
}

/** Superuser connection that opens a CONSOLE_SESSION request context and then acts as il_erp_guard (test-only forging rig). */
async function asConsoleGuardRaw<T>(f: L5Fixture, sessionId: string, fn: (c: import('pg').Client) => Promise<T>): Promise<T> {
  return admin(DB, async (c) => {
    await c.query('BEGIN');
    try {
      await c.query(`SELECT * FROM ledger.begin_request('CONSOLE_SESSION', $1, $2, 'CONSOLE', NULL, NULL, '127.0.0.1'::inet)`, [sessionId, randomUUID()]);
      await c.query('SET LOCAL ROLE il_erp_guard');
      return await fn(c);
    } finally {
      await c.query('ROLLBACK').catch(() => undefined);
    }
  });
}

const rejects = async (p: Promise<unknown>): Promise<{ code?: string; message: string; status?: number }> => {
  try {
    await p;
  } catch (e) {
    return e as { code?: string; message: string; status?: number };
  }
  throw new Error('expected a refusal, the call succeeded');
};

/** inbox -> match -> preview by the agent of `f`; returns ids. */
async function readyForApproval(f: L5Fixture, qty = 3, unit = 10_000) {
  const gr = await receiveGoods(DB, f, qty, unit);
  const net = qty * unit;
  const vat = Math.round((net * 18) / 100);
  const inbox = await inboxInvoice(DB, f, { net, vat });
  const agent = await connectAgent(pool, f.agentKey);
  try {
    const m = await agent.call('ap_inbox_match', { inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID() });
    expect(m.body.status, JSON.stringify(m.body)).toBe('READY_TO_BOOK');
    const pv = await agent.call('ap_booking_preview', { inbox_id: inbox });
    expect(pv.ok, JSON.stringify(pv.body)).toBe(true);
    return { gr, inbox, draftId: m.body.document_id as string, previewId: pv.body.preview_id as string, total: net + vat };
  } finally {
    await agent.close();
  }
}

async function ownerMint(f: L5Fixture, previewId: string): Promise<string> {
  const s = await createConsoleSession(DB, f, f.ownerId);
  const r = await http(base, 'POST', '/v1/approvals/tokens', { cookie: s.cookie, body: { preview_id: previewId } });
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return r.body.approval_token_id as string;
}

async function agentCommit(f: L5Fixture, inbox: string, token: string, extra: Record<string, unknown> = {}) {
  const agent = await connectAgent(pool, f.agentKey);
  try {
    return await agent.call('ap_booking_commit', { inbox_id: inbox, approval_token_id: token, idempotency_key: randomUUID(), ...extra });
  } finally {
    await agent.close();
  }
}

const snapshot = (table: string) =>
  admin(DB, async (c) => (await c.query<{ h: string | null; n: string }>(
    `SELECT md5(string_agg(t::text, '|' ORDER BY t::text)) h, count(*) n FROM ledger.${table} t`)).rows[0]!);

describe('Layer 5 — security and torture tests (§8)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברה א סינתטית בע"מ' });
    B = await seedL5Tenant(DB, { env: 'LIVE', vatId: '510000045', deductionsFileNo: '910000041', legalName: 'חברה ב סינתטית בע"מ' });
    pool = gatewayPool(DB, 2);
    rest = createRestServer({ pool });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, r));
    base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
  }, 300_000);
  afterAll(async () => {
    await new Promise<void>((r) => rest.close(() => r()));
    await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('#1 request_context: zero grants to tier/CPA/preview roles; a tier role cannot write it, cannot call begin_request, and re-pointing app.tenant_id is refused', async () => {
    const privs = await admin(DB, async (c) => (await c.query<{ role: string; p: string; ok: boolean }>(
      `SELECT r AS role, p, has_table_privilege(r, 'ledger.request_context', p) ok
         FROM unnest($1::text[]) r, unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE']) p`,
      [[...TIER_ROLES, 'il_erp_preview', 'il_erp_gateway']])).rows);
    expect(privs.filter((x) => x.ok)).toEqual([]);
    const fns = await admin(DB, async (c) => (await c.query<{ role: string; ok: boolean }>(
      `SELECT r AS role, has_function_privilege(r, 'ledger.begin_request(text,uuid,uuid,text,text,text,inet)', 'EXECUTE') ok
         FROM unnest($1::text[]) r`, [[...TIER_ROLES, 'il_erp_preview']])).rows);
    expect(fns.filter((x) => x.ok)).toEqual([]);

    const ins = await rejects(asAgentRaw(A, (c) => c.query(
      `INSERT INTO ledger.request_context (xid, tenant_id, environment, actor_user_id, credential_kind, credential_id, key_class,
         effective_tier, channel, request_id) VALUES (pg_current_xact_id(), $1, 'LIVE', $2, 'API_KEY', $3, 'INTEGRATION', 'TIER3_POST', 'REST', $4)`,
      [B.tenantId, B.ownerId, B.ownerIntegrationKeyId, randomUUID()])));
    expect(ins.code).toBe('42501');
    const upd = await rejects(asAgentRaw(A, (c) => c.query(`UPDATE ledger.request_context SET key_class = 'INTEGRATION'`)));
    expect(upd.code).toBe('42501');
    const br = await rejects(asAgentRaw(A, (c) => c.query(
      `SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'REST', NULL, NULL, '127.0.0.1'::inet)`, [A.ownerIntegrationKeyId, randomUUID()])));
    expect(br.code).toBe('42501');

    const inboxB = await inboxInvoice(DB, B, { net: 1_000, vat: 180 });
    const forged = await rejects(asAgentRaw(A, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
      await c.query(`SELECT set_config('app.actor_user_id', $1, true)`, [B.ownerId]);
      return c.query(`SELECT ledger.l5_ap_inbox_get($1)`, [inboxB]);
    }));
    expect(forged.code).toBe('42501');
    expect(forged.message).toMatch(/TENANT_CONTEXT_MISMATCH/);
  });

  it('#1 50 concurrent MCP requests from 2 tenants over a 2-connection pool: every answer is its own tenant (0 context leaks)', async () => {
    const own = { A: [await inboxInvoice(DB, A, { net: 10, vat: 2 })], B: [await inboxInvoice(DB, B, { net: 10, vat: 2 })] };
    const agents = { A: await connectAgent(pool, A.agentKey), B: await connectAgent(pool, B.agentKey) };
    try {
      const results = await Promise.all(Array.from({ length: 50 }, (_, i) => {
        const t = i % 2 === 0 ? 'A' : 'B';
        return agents[t].call('ap_inbox_list', { limit: 200 }).then((r) => ({ t, r }));
      }));
      const idsA = new Set((await q<{ id: string }>(DB, A, `SELECT id FROM ledger.ap_inbox_invoices WHERE tenant_id=$1`, [A.tenantId])).map((x) => x.id));
      const idsB = new Set((await q<{ id: string }>(DB, B, `SELECT id FROM ledger.ap_inbox_invoices WHERE tenant_id=$1`, [B.tenantId])).map((x) => x.id));
      for (const { t, r } of results) {
        expect(r.ok, JSON.stringify(r.body)).toBe(true);
        const ids = (r.body as unknown as Array<{ id: string }>).map((x) => x.id);
        const mine = t === 'A' ? idsA : idsB;
        expect(ids.every((id) => mine.has(id))).toBe(true);
        expect(ids).toContain(own[t as 'A' | 'B'][0]);
      }
    } finally {
      await agents.A.close();
      await agents.B.close();
    }
  });

  it('#2 il_erp_gateway is NOINHERIT and reads no table without SET LOCAL ROLE (also after RESET ROLE); all 5 api_keys tiers map to their PG role', async () => {
    const [g] = await admin(DB, async (c) => (await c.query<{ rolinherit: boolean; docs: boolean }>(
      `SELECT rolinherit, has_table_privilege('il_erp_gateway', 'ledger.documents', 'SELECT') docs FROM pg_roles WHERE rolname = 'il_erp_gateway'`)).rows);
    expect(g).toEqual({ rolinherit: false, docs: false });
    const e = await rejects(asAgentRaw(A, async (c) => {
      await c.query('RESET ROLE');
      return c.query(`SELECT count(*) FROM ledger.documents`);
    }));
    expect(e.code).toBe('42501');
    const [chk] = await admin(DB, async (c) => (await c.query<{ def: string }>(
      `SELECT pg_get_constraintdef(oid) def FROM pg_constraint WHERE conrelid = 'ledger.api_keys'::regclass AND conname = 'api_keys_tier_check'`)).rows);
    const tiers = [...chk!.def.matchAll(/'([A-Z0-9_]+)'/g)].map((m) => m[1]!).sort();
    expect(tiers).toEqual(['CPA_AUDITOR', 'TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST']);
    expect(Object.keys(TIER_ROLE).sort()).toEqual(tiers);
    const members = await admin(DB, async (c) => (await c.query<{ rolname: string; set_option: boolean; inherit_option: boolean }>(
      `SELECT r.rolname, m.set_option, m.inherit_option FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid
        WHERE m.member = 'il_erp_gateway'::regrole AND r.rolname = ANY($1)`, [Object.values(TIER_ROLE)])).rows);
    expect(members).toHaveLength(5);
    expect(members.every((m) => m.set_option && !m.inherit_option)).toBe(true);
  });

  it('#5 a UUID of tenant B answers tenant A with the same 404 as a UUID that does not exist (REST and MCP)', async () => {
    const inboxB = await inboxInvoice(DB, B, { net: 500, vat: 90 });
    const strip = (b: Record<string, unknown>) => ({ ...b, instance: undefined });
    const cross = await http(base, 'GET', `/v1/ap-inbox/${inboxB}`, { bearer: A.ownerIntegrationKey });
    const none = await http(base, 'GET', `/v1/ap-inbox/${randomUUID()}`, { bearer: A.ownerIntegrationKey });
    expect(cross.status).toBe(404);
    expect(strip(cross.body)).toEqual(strip(none.body));
    expect(cross.headers.get('content-type')).toBe('application/problem+json');
    const own = await http(base, 'GET', `/v1/ap-inbox/${inboxB}`, { bearer: B.ownerIntegrationKey });
    expect(own.status).toBe(200);
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const m1 = await agent.call('ap_inbox_get', { inbox_id: inboxB });
      const m2 = await agent.call('ap_inbox_get', { inbox_id: randomUUID() });
      expect(m1.body).toEqual(m2.body);
      expect(m1.body).toMatchObject({ status: 404, code: 'NOT_FOUND' });
      const gr = await receiveGoods(DB, A, 1, 1_000);
      const mm = await agent.call('ap_inbox_match', { inbox_id: inboxB, grn_document_id: gr.docId, idempotency_key: randomUUID() });
      expect(mm.body).toMatchObject({ status: 404, code: 'NOT_FOUND' });
    } finally {
      await agent.close();
    }
    // previews: l5_preview_get is a definer (it reports the token id), so its tenant filter is the only barrier — test it
    const rb = await readyForApproval(B, 1, 3_000);
    const tokB = await ownerMint(B, rb.previewId);
    const pCross = await http(base, 'GET', `/v1/previews/${rb.previewId}`, { bearer: A.ownerIntegrationKey });
    const pNone = await http(base, 'GET', `/v1/previews/${randomUUID()}`, { bearer: A.ownerIntegrationKey });
    expect(pCross.status).toBe(404);
    expect(strip(pCross.body)).toEqual(strip(pNone.body));
    const agentA = await connectAgent(pool, A.agentKey);
    const agentB = await connectAgent(pool, B.agentKey);
    try {
      const x1 = await agentA.call('preview_get', { preview_id: rb.previewId });
      const x2 = await agentA.call('preview_get', { preview_id: randomUUID() });
      expect(x1.body).toEqual(x2.body);
      expect(x1.body).toMatchObject({ status: 404, code: 'NOT_FOUND' });
      // inside tenant B only the requester (B's agent) gets the token id; another actor of B sees status only
      expect((await agentB.call('preview_get', { preview_id: rb.previewId })).body).toMatchObject({ status: 'APPROVED', approval_token_id: tokB });
      const ownerView = await http(base, 'GET', `/v1/previews/${rb.previewId}`, { bearer: B.ownerIntegrationKey });
      expect(ownerView.body).toMatchObject({ status: 'APPROVED', approval_token_id: null });
    } finally {
      await agentA.close();
      await agentB.close();
    }
  });

  it('#6 a CPA without an active cpa_engagements row, or past access_valid_until, is refused at begin_request (401)', async () => {
    const key = await createApiKey(DB, A, A.cpaId, { keyClass: 'INTEGRATION', tier: 'TIER1_READ', channels: ['REST'] });
    expect((await http(base, 'GET', '/v1/ap-inbox', { bearer: key.token })).status).toBe(401);
    await admin(DB, (c) => c.query(
      `INSERT INTO ledger.cpa_engagements (tenant_id, user_id, engagement_ref, starts_at, ends_at, allowed_scopes, granted_by)
       VALUES ($1,$2,'SYN-ENG-1', now() - interval '1 day', now() + interval '30 days', ARRAY['REPORTS'], $3)`, [A.tenantId, A.cpaId, A.ownerId]));
    expect((await http(base, 'GET', '/v1/ap-inbox', { bearer: key.token })).status).toBe(200);
    await admin(DB, (c) => c.query(`UPDATE ledger.users SET access_valid_until = now() - interval '1 second' WHERE id = $1`, [A.cpaId]));
    const r = await http(base, 'GET', '/v1/ap-inbox', { bearer: key.token });
    expect(r.status).toBe(401);
    expect(r.body.code).toBe('AUTH_INVALID');
    await admin(DB, (c) => c.query(`UPDATE ledger.users SET access_valid_until = NULL WHERE id = $1`, [A.cpaId]));
    await admin(DB, (c) => c.query(`UPDATE ledger.cpa_engagements SET ends_at = now() - interval '1 second', starts_at = now() - interval '2 days' WHERE user_id = $1`, [A.cpaId]));
    expect((await http(base, 'GET', '/v1/ap-inbox', { bearer: key.token })).status).toBe(401);
  });

  it('#7 AGENT firewall: an sk_agent_ key on REST gets 403 CHANNEL_FORBIDDEN on every route; in the DB an AGENT context cannot finalize without a console-minted token', async () => {
    const inbox = await inboxInvoice(DB, A, { net: 100, vat: 18 });
    const calls = [
      http(base, 'GET', '/v1/ap-inbox', { bearer: A.agentKey }),
      http(base, 'GET', `/v1/ap-inbox/${inbox}`, { bearer: A.agentKey }),
      http(base, 'POST', `/v1/ap-inbox/${inbox}/book`, { bearer: A.agentKey, idem: randomUUID(), body: { approval_token_id: randomUUID() } }),
      http(base, 'POST', '/v1/previews/book-ap-inbox-invoice', { bearer: A.agentKey, body: { inbox_id: inbox } }),
      http(base, 'POST', '/v1/approvals/tokens', { bearer: A.agentKey, body: { preview_id: randomUUID() } }),
    ];
    // validation runs after authentication: malformed JSON, a smuggled field or a missing Idempotency-Key still get 403
    calls.push(
      http(base, 'POST', `/v1/ap-inbox/${inbox}/book`, { bearer: A.agentKey, rawBody: '{not json', idem: randomUUID() }),
      http(base, 'POST', `/v1/ap-inbox/${inbox}/book`, { bearer: A.agentKey, body: { approval_token_id: randomUUID() } }),
      http(base, 'POST', `/v1/ap-inbox/${inbox}/match`, { bearer: A.agentKey, idem: randomUUID(), body: { grn_document_id: 1, smuggled: true } }),
      http(base, 'GET', '/v1/ap-inbox?nope=1', { bearer: A.agentKey }),
    );
    for (const r of await Promise.all(calls)) {
      expect(r.status, JSON.stringify(r.body)).toBe(403);
      expect(r.body.code).toBe('CHANNEL_FORBIDDEN');
    }
    // an unknown key with a bad body is 401, not 400
    const unknownKey = await http(base, 'POST', `/v1/ap-inbox/${inbox}/book`, { bearer: 'sk_live_000000_notarealsecret', rawBody: '{not json' });
    expect(unknownKey.status).toBe(401);
    // straight to the database: finalize_document() from an AGENT context, with and without a legacy (non-console) token
    const { draftId } = await readyForApproval(A, 2, 5_000);
    const legacy = await admin(DB, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
       VALUES ($1,'FINALIZE_DOCUMENT',$2,$3,$4, now() + interval '10 minutes') RETURNING id`,
      [A.tenantId, draftId, sha('legacy'), A.ownerId])).rows[0]!.id);
    for (const tok of [null, legacy]) {
      const e = await rejects(asAgentRaw(A, (c) => c.query(
        `SELECT ledger.finalize_document($1,$2,$3,$4,$5,NULL)`, [A.tenantId, draftId, A.agentUserId, A.agentKeyId, tok])));
      expect(e.code).toBe('L5403');
      expect(e.message).toMatch(/^APPROVAL_TOKEN_REQUIRED/);
    }
    // an AGENT context cannot finalize in another user's name either
    const other = await rejects(asAgentRaw(A, (c) => c.query(
      `SELECT ledger.finalize_document($1,$2,$3,NULL,NULL,NULL)`, [A.tenantId, draftId, A.ownerId])));
    expect(other.code).toMatch(/^(L5403|42501)$/);
    // the AGENT key shape is enforced by CHECKs
    for (const bad of [
      { keyClass: 'AGENT' as const, tier: 'TIER3_POST', channels: ['REST', 'MCP'] },
      { keyClass: 'AGENT' as const, tier: 'TIER3_POST', expiresInSec: null },
    ]) {
      const e = await rejects(createApiKey(DB, A, A.agentUserId, bad));
      expect(e.code).toBe('23514');
    }
    const reserved = await rejects(admin(DB, (c) => c.query(
      `INSERT INTO ledger.api_keys (tenant_id, environment, actor_user_id, tier, key_prefix, key_hash, key_class)
       VALUES ($1,'SANDBOX',$2,'TIER1_READ','sk_agent_test_ffffff',$3,'INTEGRATION')`, [A.tenantId, A.ownerId, sha(randomUUID())])));
    expect(reserved.code).toBe('23514');
  });

  it('#7 legacy paths: an AGENT key bound through bind_authenticated_session(), or named as a plain parameter, cannot finalize or post outside a gateway request', async () => {
    const { draftId } = await readyForApproval(A, 1, 4_400);
    const c = new Client({ connectionString: gatewayDbUrl(DB) });
    await c.connect();
    try {
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_tier3_post');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
      const e = await rejects(c.query('SELECT ledger.bind_authenticated_session($1, $2)', [A.tenantId, A.agentKey]));
      expect(e.code).toBe('42501');
      expect(e.message).toMatch(/^AGENT_KEY_GATEWAY_ONLY/);
    } finally {
      await c.query('ROLLBACK').catch(() => undefined);
      await c.end();
    }
    // the same path with the owner's INTEGRATION key still binds (Ring 3/4 legacy callers keep working)
    const ok = await withR3(DB, 'il_erp_tier3_post', A.tenantId, A.ownerIntegrationKey, async () => 'bound');
    expect(ok).toBe('bound');
    // inside an MCP request the bridge may only carry the request's own key: rebinding to another key is refused
    const e2 = await rejects(asAgentRaw(A, (k) => k.query('SELECT ledger.bind_authenticated_session($1, $2)', [A.tenantId, A.ownerIntegrationKey])));
    expect(e2.code).toBe('42501');
    expect(e2.message).toMatch(/^AGENT_KEY_GATEWAY_ONLY|^SESSION_BRIDGE_MISMATCH/);
    // no begin_request and no bind at all: an AGENT key id passed as a plain parameter is refused too
    const je = await admin(DB, async (k) => {
      await k.query(`SELECT set_config('app.tenant_id', $1, false)`, [A.tenantId]);
      return (await createDraftJE(k, {
        tenantId: A.tenantId, fyId: A.fy2026Id, fpId: A.periods2026[6]!, postingDate: '2026-06-16', createdBy: A.ownerId,
        lines: [
          { accountId: A.accounts.expense, side: 'DEBIT', amount: 500n },
          { accountId: A.accounts.cash, side: 'CREDIT', amount: 500n },
        ],
      })).jeId;
    });
    const c2 = new Client({ connectionString: gatewayDbUrl(DB) });
    await c2.connect();
    try {
      for (const [sql, target] of [
        ['SELECT ledger.finalize_document($1,$2,$3,$4,NULL,NULL)', draftId],
        ['SELECT ledger.post_entry($1,$2,$3,$4,NULL)', je],
      ] as const) {
        await c2.query('BEGIN');
        await c2.query('SET LOCAL ROLE il_erp_tier3_post');
        await c2.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
        const e3 = await rejects(c2.query(sql, [A.tenantId, target, A.agentUserId, A.agentKeyId]));
        await c2.query('ROLLBACK');
        // L6 phase 2: both functions are guarded (S1 post_entry, S3 finalize_document); the l6_guard seam refuses a
        // context-less call from the gateway login before the body's AGENT_KEY_GATEWAY_ONLY check.
        expect(e3.code, `${sql}: ${e3.message}`).toBe('L5401');
        expect(e3.message).toMatch(/^REQUEST_CONTEXT_REQUIRED/);
      }
    } finally {
      await c2.end();
    }
  });

  it('#7 manual journal entries: an AGENT context cannot post a DRAFT entry without a console-minted POST_ENTRY token', async () => {
    const je = await admin(DB, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [A.tenantId]);
      return (await createDraftJE(c, {
        tenantId: A.tenantId, fyId: A.fy2026Id, fpId: A.periods2026[6]!, postingDate: '2026-06-15', createdBy: A.ownerId,
        lines: [
          { accountId: A.accounts.expense, side: 'DEBIT', amount: 1_000n },
          { accountId: A.accounts.cash, side: 'CREDIT', amount: 1_000n },
        ],
      })).jeId;
    });
    const e = await rejects(asAgentRaw(A, (c) => c.query('SELECT ledger.post_entry($1,$2,$3,$4,NULL)', [A.tenantId, je, A.agentUserId, A.agentKeyId])));
    expect(e.code, e.message).toBe('L5403');
    expect(e.message).toMatch(/^APPROVAL_TOKEN_REQUIRED/);
    const st = await admin(DB, async (c) => (await c.query<{ status: string }>(`SELECT status FROM ledger.journal_entries WHERE id = $1`, [je])).rows[0]!.status);
    expect(st).toBe('DRAFT');
  });

  it('#8 A->B->A: the draft is edited after the human approved and then restored; commit is refused with 409 REVISION_CONFLICT', async () => {
    const r = await readyForApproval(A, 2, 7_000);
    const token = await ownerMint(A, r.previewId);
    const [line] = await q<{ id: string; description: string }>(DB, A,
      `SELECT id, description FROM ledger.document_lines WHERE document_id = $1`, [r.draftId]);
    const edit = (text: string) => admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
      await c.query(`UPDATE ledger.document_lines SET description = $2 WHERE id = $1`, [line!.id, text]);
      await c.query('COMMIT');
    });
    await edit('ספק B — תיאור אחר');
    await edit(line!.description);                                    // byte-identical to what the human approved
    const c = await agentCommit(A, r.inbox, token);
    expect(c.body).toMatchObject({ status: 409, code: 'REVISION_CONFLICT' });
    const [d] = await q<{ status: string }>(DB, A, `SELECT status FROM ledger.documents WHERE id=$1`, [r.draftId]);
    expect(d!.status).toBe('DRAFT');
    // an edit between preview and approval is caught at mint time already
    const r2 = await readyForApproval(A, 2, 7_100);
    await admin(DB, (cl) => cl.query(`UPDATE ledger.document_lines SET description = description WHERE document_id = $1`, [r2.draftId]));
    const s = await createConsoleSession(DB, A, A.ownerId);
    const m = await http(base, 'POST', '/v1/approvals/tokens', { cookie: s.cookie, body: { preview_id: r2.previewId } });
    expect(m.status).toBe(409);
    expect(m.body.code).toBe('REVISION_CONFLICT');
  });

  it('#8 payload hash: an inbox field changed after approval (revision unchanged) is refused with 409 APPROVAL_PAYLOAD_MISMATCH', async () => {
    const r = await readyForApproval(A, 2, 8_000);
    const token = await ownerMint(A, r.previewId);
    await admin(DB, (c) => c.query(`UPDATE ledger.ap_inbox_invoices SET supplier_doc_no_extracted = 'SYN-SWAPPED' WHERE id = $1`, [r.inbox]));
    const c = await agentCommit(A, r.inbox, token);
    expect(c.body).toMatchObject({ status: 409, code: 'APPROVAL_PAYLOAD_MISMATCH' });
  });

  it('#9 a preview runs as il_erp_preview, writes no idempotency key and leaves document_series / sequence_counters / audit_chain_heads untouched (even while they are locked); dry_run=true -> 400', async () => {
    const gr = await receiveGoods(DB, A, 2, 9_000);
    const inbox = await inboxInvoice(DB, A, { net: 18_000, vat: 3_240 });
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const m = await agent.call('ap_inbox_match', { inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID() });
      expect(m.body.status, JSON.stringify(m.body)).toBe('READY_TO_BOOK');
      const before = { s: await snapshot('document_series'), c: await snapshot('sequence_counters'), a: await snapshot('audit_chain_heads'), i: await snapshot('idempotency_keys') };
      // hold row locks on the counters while the preview runs: a preview that needed them would block
      const pv = await admin(DB, async (c) => {
        await c.query('BEGIN');
        await c.query(`SELECT 1 FROM ledger.document_series FOR UPDATE`);
        await c.query(`SELECT 1 FROM ledger.audit_chain_heads FOR UPDATE`);
        await c.query(`SELECT 1 FROM ledger.sequence_counters FOR UPDATE`);
        try {
          return await Promise.race([
            agent.call('ap_booking_preview', { inbox_id: inbox }),
            new Promise<never>((_, rej) => setTimeout(() => rej(new Error('preview blocked on a counter lock')), 5_000)),
          ]);
        } finally {
          await c.query('ROLLBACK');
        }
      });
      expect(pv.ok, JSON.stringify(pv.body)).toBe(true);
      const after = { s: await snapshot('document_series'), c: await snapshot('sequence_counters'), a: await snapshot('audit_chain_heads'), i: await snapshot('idempotency_keys') };
      expect(after).toEqual(before);
    } finally {
      await agent.close();
    }
    const [p] = await admin(DB, async (c) => (await c.query<{ preview: boolean; tier3: boolean; docs: boolean; series: boolean }>(
      `SELECT has_function_privilege('il_erp_preview', 'ledger.preview_ap_inbox_booking(uuid)', 'EXECUTE') preview,
              has_function_privilege('il_erp_tier3_post', 'ledger.preview_ap_inbox_booking(uuid)', 'EXECUTE') tier3,
              has_table_privilege('il_erp_preview', 'ledger.documents', 'SELECT,INSERT,UPDATE') docs,
              has_table_privilege('il_erp_preview', 'ledger.document_series', 'SELECT,UPDATE') series`)).rows);
    expect(p).toEqual({ preview: true, tier3: false, docs: false, series: false });
    const q1 = await http(base, 'POST', `/v1/ap-inbox/${inbox}/book?dry_run=true`, { bearer: A.ownerIntegrationKey, idem: randomUUID(), body: { approval_token_id: randomUUID() } });
    const q2 = await http(base, 'POST', `/v1/ap-inbox/${inbox}/book`, { bearer: A.ownerIntegrationKey, idem: randomUUID(), body: { approval_token_id: randomUUID(), dry_run: true } });
    for (const r of [q1, q2]) {
      expect(r.status).toBe(400);
      expect(r.body.code).toBe('DRY_RUN_NOT_SUPPORTED');
    }
  });

  it('#10 direct INSERT into approval_tokens inside a gateway request -> 42501; console-approval columns outside one -> 42501', async () => {
    const r = await readyForApproval(A, 1, 4_000);
    const e = await rejects(asAgentRaw(A, (c) => c.query(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
       VALUES ($1,'FINALIZE_DOCUMENT',$2,$3,$4, now() + interval '5 minutes')`, [A.tenantId, r.draftId, sha('x'), A.agentUserId])));
    // the agent "approving" as its own (BOOKKEEPER) user passes the Ring 1 mint guard; only the Layer 5 gate stops it
    expect(e.code).toBe('42501');
    expect(e.message).toMatch(/APPROVAL_TOKEN_FORGERY_BLOCKED/);
    const s = await createConsoleSession(DB, A, A.ownerId);
    const e2 = await rejects(admin(DB, (c) => c.query(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at, preview_id,
         target_revision, requested_by, approved_via_console_session_id, approval_mode, mfa_challenge_sha256)
       SELECT tenant_id, action_type, target_id, payload_sha256, $2, now() + interval '5 minutes', id, target_revision, requested_by, $3, 'DUAL', $4
         FROM ledger.approval_previews WHERE id = $1`, [r.previewId, A.ownerId, s.id, sha('c')])));
    expect(e2.code).toBe('42501');
    // and the agent's own gateway transaction can never reach the mint function body as a console session
    const e3 = await rejects(executeOperation(pool, { kind: 'API_KEY', bearer: A.ownerIntegrationKey }, 'REST', {},
      OPERATIONS.approval_mint, { preview_id: r.previewId }, null));
    expect(e3).toMatchObject({ status: 403, code: 'APPROVAL_MINT_CONSOLE_ONLY' });
    // an AGENT context that reaches the mint function body directly (gateway role, no SET ROLE) is refused there too
    const e4 = await rejects(asAgentRaw(A, (c) => c.query('SELECT ledger.mint_approval_token($1)', [r.previewId]), null));
    expect(e4.code).toBe('L5403');
    expect(e4.message).toMatch(/^APPROVAL_MINT_CONSOLE_ONLY/);
  });

  it('#10 TOTP-only console sessions cannot mint; the creator cannot approve their own change under DUAL control', async () => {
    const r = await readyForApproval(A, 1, 4_100);
    const totp = await createConsoleSession(DB, A, A.ownerId, { mfa: 'TOTP' });
    const t = await http(base, 'POST', '/v1/approvals/tokens', { cookie: totp.cookie, body: { preview_id: r.previewId } });
    expect(t.status).toBe(403);
    expect(t.body.code).toBe('APPROVAL_MFA_INSUFFICIENT');
    const self = await createConsoleSession(DB, A, A.agentUserId);           // the agent's user (BOOKKEEPER) created the draft
    const d = await http(base, 'POST', '/v1/approvals/tokens', { cookie: self.cookie, body: { preview_id: r.previewId } });
    expect(d.status).toBe(403);
    expect(d.body.code).toBe('APPROVAL_DUAL_CONTROL_VIOLATION');
    const op = await createConsoleSession(DB, A, A.operatorId);
    const o = await http(base, 'POST', '/v1/approvals/tokens', { cookie: op.cookie, body: { preview_id: r.previewId } });
    expect(o.status).toBe(403);
    expect(o.body.code).toBe('APPROVAL_APPROVER_INVALID');
  });

  it('#10 tokens live at most 15 minutes: a 16-minute TTL fails the CHECK; an expired token is refused at commit', async () => {
    const r = await readyForApproval(A, 1, 4_200);
    const s = await createConsoleSession(DB, A, A.ownerId);
    const ins = (created: string, expires: string) => asConsoleGuardRaw(A, s.id, (c) => c.query(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, created_at, expires_at, preview_id,
         target_revision, requested_by, approved_via_console_session_id, approval_mode, mfa_challenge_sha256)
       SELECT tenant_id, action_type, target_id, payload_sha256, $2, now() + $3::interval, now() + $4::interval, id, target_revision,
              requested_by, $5, 'DUAL', $6 FROM ledger.approval_previews WHERE id = $1 RETURNING id`,
      [r.previewId, A.ownerId, created, expires, s.id, sha('m')]));
    const long = await rejects(ins('0 minutes', '16 minutes'));
    expect(long.code).toBe('23514');
    const tooLong = await http(base, 'POST', '/v1/approvals/tokens', { cookie: s.cookie, body: { preview_id: r.previewId, ttl_seconds: 3_600 } });
    expect(tooLong.status).toBe(400);
    // a token minted 20 minutes ago (expired 6 minutes ago), committed now
    const expiredId = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT * FROM ledger.begin_request('CONSOLE_SESSION', $1, $2, 'CONSOLE', NULL, NULL, '127.0.0.1'::inet)`, [s.id, randomUUID()]);
      await c.query('SET LOCAL ROLE il_erp_guard');
      const x = await c.query<{ id: string }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, created_at, expires_at, preview_id,
           target_revision, requested_by, approved_via_console_session_id, approval_mode, mfa_challenge_sha256)
         SELECT tenant_id, action_type, target_id, payload_sha256, $2, now() - interval '20 minutes', now() - interval '6 minutes', id,
                target_revision, requested_by, $3, 'DUAL', $4 FROM ledger.approval_previews WHERE id = $1 RETURNING id`,
        [r.previewId, A.ownerId, s.id, sha('e')]);
      await c.query('COMMIT');
      return x.rows[0]!.id;
    });
    const c = await agentCommit(A, r.inbox, expiredId);
    expect(c.body).toMatchObject({ status: 403, code: 'APPROVAL_TOKEN_EXPIRED' });
  });

  it('#10 solo owner: approving their own change needs solo_owner_mode AND a fresh WebAuthn step-up (SOLO_OWNER_STEPUP); REST integration path books', async () => {
    const gr = await receiveGoods(DB, B, 2, 6_000);
    const inbox = await inboxInvoice(DB, B, { net: 12_000, vat: 2_160 });
    const key = B.ownerIntegrationKey;
    const m = await http(base, 'POST', `/v1/ap-inbox/${inbox}/match`, { bearer: key, idem: randomUUID(), body: { grn_document_id: gr.docId } });
    expect(m.status, JSON.stringify(m.body)).toBe(200);
    expect(m.body.status, JSON.stringify(m.body)).toBe('READY_TO_BOOK');
    const pv = await http(base, 'POST', '/v1/previews/book-ap-inbox-invoice', { bearer: key, body: { inbox_id: inbox } });
    expect(pv.status, JSON.stringify(pv.body)).toBe(201);
    const previewId = pv.body.preview_id as string;
    const plain = await createConsoleSession(DB, B, B.ownerId);
    const d = await http(base, 'POST', '/v1/approvals/tokens', { cookie: plain.cookie, body: { preview_id: previewId } });
    expect(d.body.code).toBe('APPROVAL_DUAL_CONTROL_VIOLATION');
    // Ring 3 only lets solo_owner_mode go true -> false and the seed has no solo option, so this test-only rig turns it on
    // with the one-way trigger off for one transaction (throwaway database).
    await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query('ALTER TABLE ledger.tenants DISABLE TRIGGER trg_r3_tenants_solo_owner');
      await c.query(`UPDATE ledger.tenants SET solo_owner_mode = true WHERE id = $1`, [B.tenantId]);
      await c.query('ALTER TABLE ledger.tenants ENABLE ALWAYS TRIGGER trg_r3_tenants_solo_owner');
      await c.query('COMMIT');
    });
    try {
      const noStep = await http(base, 'POST', '/v1/approvals/tokens', { cookie: plain.cookie, body: { preview_id: previewId } });
      expect(noStep.body.code).toBe('APPROVAL_DUAL_CONTROL_VIOLATION');
      const totpStep = await createConsoleSession(DB, B, B.ownerId, { stepup: 'TOTP' });
      expect((await http(base, 'POST', '/v1/approvals/tokens', { cookie: totpStep.cookie, body: { preview_id: previewId } })).body.code)
        .toBe('APPROVAL_DUAL_CONTROL_VIOLATION');
      const step = await createConsoleSession(DB, B, B.ownerId, { stepup: 'WEBAUTHN' });
      const ok = await http(base, 'POST', '/v1/approvals/tokens', { cookie: step.cookie, body: { preview_id: previewId } });
      expect(ok.status, JSON.stringify(ok.body)).toBe(201);
      expect(ok.body.approval_mode).toBe('SOLO_OWNER_STEPUP');
      const book = await http(base, 'POST', `/v1/ap-inbox/${inbox}/book`, { bearer: key, idem: randomUUID(),
        body: { approval_token_id: ok.body.approval_token_id, expected_total_agorot: 14_160 } });
      expect(book.status, JSON.stringify(book.body)).toBe(200);
      expect(book.body).toMatchObject({ status: 'BOOKED', document_status: 'FINALIZED' });
    } finally {
      await admin(DB, (c) => c.query(`UPDATE ledger.tenants SET solo_owner_mode = false WHERE id = $1`, [B.tenantId]));
    }
  });

  it('#12 Idempotency-Key v2: replay returns the identical stored response; the same key on another path -> 409 IDEMPOTENCY_CONFLICT; missing key -> 400', async () => {
    const gr = await receiveGoods(DB, A, 2, 3_000);
    const inbox = await inboxInvoice(DB, A, { net: 6_000, vat: 1_080 });
    const key = randomUUID();
    const path = `/v1/ap-inbox/${inbox}/match`;
    const [r1, r2] = await Promise.all([
      http(base, 'POST', path, { bearer: A.ownerIntegrationKey, idem: key, body: { grn_document_id: gr.docId } }),
      http(base, 'POST', path, { bearer: A.ownerIntegrationKey, idem: key, body: { grn_document_id: gr.docId } }),
    ]);
    expect([r1.status, r2.status]).toEqual([200, 200]);
    expect(r1.body).toEqual(r2.body);
    expect([r1.headers.get('idempotent-replayed'), r2.headers.get('idempotent-replayed')].sort()).toEqual(['true', null].sort());
    const drafts = await q(DB, A, `SELECT 1 FROM ledger.ap_inbox_invoices WHERE id = $1 AND proposed_document_id IS NOT NULL`, [inbox]);
    expect(drafts).toHaveLength(1);
    const other = await inboxInvoice(DB, A, { net: 1, vat: 0 });
    const c = await http(base, 'POST', `/v1/ap-inbox/${other}/book`, { bearer: A.ownerIntegrationKey, idem: key, body: { approval_token_id: randomUUID() } });
    expect(c.status).toBe(409);
    expect(c.body.code).toBe('IDEMPOTENCY_CONFLICT');
    const diffBody = await http(base, 'POST', path, { bearer: A.ownerIntegrationKey, idem: key, body: { grn_document_id: randomUUID() } });
    expect(diffBody.body.code).toBe('IDEMPOTENCY_CONFLICT');
    const none = await http(base, 'POST', path, { bearer: A.ownerIntegrationKey, body: { grn_document_id: gr.docId } });
    expect(none.status).toBe(400);
    expect(none.body.code).toBe('IDEMPOTENCY_KEY_REQUIRED');
  });

  it('#12 crash simulation: a committed lease without completion -> 409 IDEMPOTENCY_IN_PROGRESS; after locked_until passes the key is taken over and runs once', async () => {
    const gr = await receiveGoods(DB, A, 1, 2_000);
    const inbox = await inboxInvoice(DB, A, { net: 2_000, vat: 360 });
    const key = randomUUID();
    const path = `/v1/ap-inbox/${inbox}/match`;
    const input = parseInput(OPERATIONS.ap_inbox_match, { grn_document_id: gr.docId, inbox_id: inbox });
    const fp = jcsSha256({ method: 'POST', path, body: input });
    // TX1 of a request that "crashed" after acquiring: the key row is committed IN_PROGRESS with a 60 s lease
    const c = await pool.connect();
    try {
      await c.query('BEGIN');
      const k = await c.query<{ api_key_id: string }>(`SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)`,
        [A.ownerIntegrationKey.slice(0, A.ownerIntegrationKey.lastIndexOf('_')), sha(A.ownerIntegrationKey)]);
      await c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'REST', NULL, NULL, '127.0.0.1'::inet)`, [k.rows[0]!.api_key_id, randomUUID()]);
      const a = await c.query<{ outcome: string }>(`SELECT * FROM ledger.idem_acquire($1,'POST',$2,$3)`, [key, path, fp]);
      expect(a.rows[0]!.outcome).toBe('ACQUIRED');
      await c.query('COMMIT');
    } finally {
      c.release();
    }
    const busy = await http(base, 'POST', path, { bearer: A.ownerIntegrationKey, idem: key, body: { grn_document_id: gr.docId } });
    expect(busy.status).toBe(409);
    expect(busy.body.code).toBe('IDEMPOTENCY_IN_PROGRESS');
    await admin(DB, (cl) => cl.query(`UPDATE ledger.idempotency_keys SET locked_until = now() - interval '1 second' WHERE idem_key = $1`, [key]));
    const take = await http(base, 'POST', path, { bearer: A.ownerIntegrationKey, idem: key, body: { grn_document_id: gr.docId } });
    expect(take.status, JSON.stringify(take.body)).toBe(200);
    expect(take.body.status).toBe('READY_TO_BOOK');
    const again = await http(base, 'POST', path, { bearer: A.ownerIntegrationKey, idem: key, body: { grn_document_id: gr.docId } });
    expect(again.headers.get('idempotent-replayed')).toBe('true');
    expect(again.body).toEqual(take.body);
    const [row] = await admin(DB, async (cl) => (await cl.query(`SELECT status FROM ledger.idempotency_keys WHERE idem_key = $1`, [key])).rows);
    expect(row.status).toBe('COMPLETED');
  });

  it('#13 .strict() refuses smuggled fields (400); expected_total_agorot one agora off -> 422 TOTAL_MISMATCH; extracted total <> net + vat flags TOTAL_MISMATCH', async () => {
    const r = await readyForApproval(A, 1, 5_500);
    const smuggled = await http(base, 'POST', `/v1/ap-inbox/${r.inbox}/book`, { bearer: A.ownerIntegrationKey, idem: randomUUID(),
      body: { approval_token_id: randomUUID(), verified_by: A.ownerId } });
    expect(smuggled.status).toBe(400);
    expect(smuggled.body.code).toBe('VALIDATION_FAILED');
    const token = await ownerMint(A, r.previewId);
    const off = await agentCommit(A, r.inbox, token, { expected_total_agorot: r.total + 1 });
    expect(off.body).toMatchObject({ status: 422, code: 'TOTAL_MISMATCH' });
    const ok = await agentCommit(A, r.inbox, token, { expected_total_agorot: r.total });
    expect(ok.body).toMatchObject({ status: 'BOOKED' });                        // the refused attempt did not burn the token
    const gr = await receiveGoods(DB, A, 1, 1_000);
    const inbox = await inboxInvoice(DB, A, { net: 1_000, vat: 180, total: 1_181 });
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const m = await agent.call('ap_inbox_match', { inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID() });
      expect(m.body.status, JSON.stringify(m.body)).toBe('NEEDS_REVIEW');
      expect((m.body.mismatches as Array<{ code: string }>).map((x) => x.code).sort()).toEqual(['TOTAL_AMOUNT', 'TOTAL_MISMATCH']);
    } finally {
      await agent.close();
    }
  });

  it('#13 resource_metadata on a FINALIZED document is stored without touching documents; > 16KB -> 413', async () => {
    const item = await newItem(DB, A);
    const fin = await doc(DB, A, { type: '600', date: '2026-06-11', lines: [{ item, qty: 1, price: 1_000, wh: A.pa.wh.main }] });
    const rowHash = () => admin(DB, async (c) => (await c.query<{ h: string }>(`SELECT md5(d::text) h FROM ledger.documents d WHERE id = $1`, [fin.docId])).rows[0]!.h);
    const before = await rowHash();
    const ok = await http(base, 'PUT', `/v1/metadata/document/${fin.docId}`, { bearer: A.ownerIntegrationKey, body: { note: 'הערה סינתטית', tag: 'x' } });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    expect(await rowHash()).toBe(before);
    const big = await http(base, 'PUT', `/v1/metadata/document/${fin.docId}`, { bearer: A.ownerIntegrationKey, body: { blob: 'x'.repeat(17_000) } });
    expect(big.status).toBe(413);
    expect(big.body.code).toBe('PAYLOAD_TOO_LARGE');
    const huge = await http(base, 'PUT', `/v1/metadata/document/${fin.docId}`, { bearer: A.ownerIntegrationKey, body: { blob: 'x'.repeat(70_000) } });
    expect(huge.status).toBe(413);
  });

  it('#19 (BiDi part) RLO / isolates / control characters in free text are stripped before the request reaches the database', async () => {
    const ch = (n: number) => String.fromCharCode(n);
    const inbox = await inboxInvoice(DB, A, { net: 10, vat: 2 });
    const dirty = `ספק${ch(0x202e)}gnp.exe${ch(0x2066)} ${ch(0x200f)}שם${ch(7)}`;
    const r = await http(base, 'PUT', `/v1/metadata/ap_inbox_invoice/${inbox}`, { bearer: A.ownerIntegrationKey, body: { [`note${ch(0x202e)}`]: dirty } });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    const [m] = await admin(DB, async (c) => (await c.query<{ j: Record<string, string> }>(
      `SELECT metadata_jsonb j FROM ledger.resource_metadata WHERE resource_id = $1`, [inbox])).rows);
    expect(m!.j).toEqual({ note: 'ספקgnp.exe שם' });
  });

  it('#26 MCP allowlist: tools/list is exactly the manifest read/preview/commit set — no token minting, no webhooks, no metadata writes, no raw SQL', async () => {
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const names = (await agent.client.listTools()).tools.map((t) => t.name);
      expect(names.sort()).toEqual(mcpToolOperations(ROUTE_MODULES).map((o) => o.name).sort());
      expect(names.some((n) => /mint|approv|token|webhook|sql|query/i.test(n))).toBe(false);
      const r = (await agent.client.callTool({ name: 'approval_mint', arguments: { preview_id: randomUUID() } })) as { isError?: boolean };
      expect(r.isError).toBe(true);
    } finally {
      await agent.close();
    }
  });

  it('#40 a float or an unsafe integer in a quantity / agorot field -> 400 (REST and MCP)', async () => {
    const inbox = await inboxInvoice(DB, A, { net: 100, vat: 18 });
    const gr = await receiveGoods(DB, A, 1, 100);
    const path = `/v1/ap-inbox/${inbox}/match`;
    const f = await http(base, 'POST', path, { bearer: A.ownerIntegrationKey, idem: randomUUID(),
      body: { grn_document_id: gr.docId, extracted_lines: [{ grn_line_no: 1, quantity_scaled4: 100.5, line_total_ex_vat_agorot: 100 }] } });
    expect(f.status).toBe(400);
    const u = await http(base, 'POST', path, { bearer: A.ownerIntegrationKey, idem: randomUUID(),
      rawBody: `{"grn_document_id":"${gr.docId}","extracted_lines":[{"grn_line_no":1,"quantity_scaled4":10000,"line_total_ex_vat_agorot":9007199254740993}]}` });
    expect(u.status).toBe(400);
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const m = await agent.call('ap_inbox_match', { inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID(),
        extracted_lines: [{ grn_line_no: 1, quantity_scaled4: 10_000, line_total_ex_vat_agorot: 100.5 }] }).catch((e: Error) => ({ ok: false, body: { message: e.message } }));
      expect(m.ok).toBe(false);
    } finally {
      await agent.close();
    }
    const [st] = await q<{ status: string }>(DB, A, `SELECT status FROM ledger.ap_inbox_invoices WHERE id=$1`, [inbox]);
    expect(st!.status).toBe('INBOX');
  });

  it('#42 a console session idle > 30 minutes or older than 8 hours -> 401; a session bound to another client -> 401', async () => {
    const idle = await createConsoleSession(DB, A, A.ownerId);
    await admin(DB, (c) => c.query(`UPDATE ledger.console_sessions SET last_seen_at = now() - interval '31 minutes' WHERE id = $1`, [idle.id]));
    const r1 = await http(base, 'GET', '/v1/ap-inbox', { cookie: idle.cookie });
    expect(r1.status).toBe(401);
    expect(r1.body.code).toBe('SESSION_EXPIRED');
    const old = await createConsoleSession(DB, A, A.ownerId);
    await admin(DB, (c) => c.query(
      `UPDATE ledger.console_sessions SET created_at = now() - interval '9 hours', mfa_verified_at = now() - interval '9 hours',
              expires_at = now() - interval '1 hour' WHERE id = $1`, [old.id]));
    expect((await http(base, 'GET', '/v1/ap-inbox', { cookie: old.cookie })).status).toBe(401);
    const live = await createConsoleSession(DB, A, A.ownerId);
    expect((await http(base, 'GET', '/v1/ap-inbox', { cookie: live.cookie })).status).toBe(200);
    expect((await http(base, 'GET', '/v1/ap-inbox', { cookie: live.cookie, ua: `${UA}-stolen` })).status).toBe(401);
  });
});
