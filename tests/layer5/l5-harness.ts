// Layer 5 test harness: Pack A tenants + an AI agent (AGENT key, MCP-only), an integration key, human console
// sessions, a finalized goods receipt (600) and an AP inbox row with extracted fields. 100% synthetic data.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { Client, Pool } from 'pg';
import { adminDbUrl, gatewayDbUrl, workerDbUrl } from '../ring4/db-harness.js';
import { adminTx, doc, newItem, type PackAFixture, seedPackA } from '../ring4/pack-a-harness.js';
import { Client as McpClient } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createMcpServer } from '../../src/layer5/mcp.js';

export const sha = (s: string): Buffer => createHash('sha256').update(s, 'utf8').digest();
export const LOOPBACK = '127.0.0.1';
export const UA = 'synthetic-console/1.0';

export interface ConsoleSession {
  id: string;
  token: string;
  cookie: string;
}

export interface L5Fixture extends PackAFixture {
  env: 'LIVE' | 'SANDBOX';
  agentUserId: string;
  agentKey: string;
  agentKeyId: string;
  ownerIntegrationKey: string;
  ownerIntegrationKeyId: string;
  supplierVatId: string;
  tenantVatId: string;
}

let seq = 0;

/** sk_<class>_<6 hex>_<secret>: key_prefix = all before the last '_', key_hash = SHA-256(full token). */
export async function createApiKey(
  db: string,
  f: { tenantId: string; env: 'LIVE' | 'SANDBOX' },
  userId: string,
  o: { keyClass: 'AGENT' | 'INTEGRATION' | 'HUMAN_UI'; tier: string; channels?: string[]; expiresInSec?: number | null },
): Promise<{ id: string; token: string }> {
  const envTag = f.env === 'LIVE' ? 'live' : 'test';
  const head = o.keyClass === 'AGENT' ? `sk_agent_${envTag}_` : `sk_${envTag}_int`;
  const prefix = `${head}${randomBytes(3).toString('hex')}`;
  const token = `${prefix}_${randomBytes(24).toString('hex')}`;
  const channels = o.channels ?? (o.keyClass === 'AGENT' ? ['MCP'] : ['REST', 'MCP']);
  const exp = o.expiresInSec === undefined ? (o.keyClass === 'AGENT' ? 3600 : null) : o.expiresInSec;
  const id = await adminTx(db, f.tenantId, async (c) =>
    (await c.query<{ id: string }>(
      `INSERT INTO ledger.api_keys (tenant_id, environment, actor_user_id, tier, key_prefix, key_hash, key_class, allowed_channels, expires_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,CASE WHEN $9::int IS NULL THEN NULL ELSE now() + make_interval(secs => $9::int) END) RETURNING id`,
      [f.tenantId, f.env, userId, o.tier, prefix, sha(token), o.keyClass, channels, exp],
    )).rows[0]!.id);
  return { id, token };
}

export async function createUser(db: string, f: { tenantId: string }, role: string, name: string): Promise<string> {
  const u = `${name}${++seq}`.slice(0, 9);
  return adminTx(db, f.tenantId, async (c) =>
    (await c.query<{ id: string }>(
      `INSERT INTO ledger.users (tenant_id, username, full_name, email, role) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
      [f.tenantId, u, `Synthetic ${name}`, `${u}@synthetic.example`, role],
    )).rows[0]!.id);
}

export async function createConsoleSession(
  db: string,
  f: { tenantId: string; env: 'LIVE' | 'SANDBOX' },
  userId: string,
  o: { mfa?: 'WEBAUTHN' | 'TOTP'; stepup?: 'WEBAUTHN' | 'TOTP' | null; ip?: string; ua?: string } = {},
): Promise<ConsoleSession> {
  const token = randomBytes(32).toString('base64url');
  const id = await adminTx(db, f.tenantId, async (c) =>
    (await c.query<{ id: string }>(
      `INSERT INTO ledger.console_sessions (tenant_id, environment, user_id, session_token_hash, mfa_method, mfa_verified_at,
         stepup_method, stepup_verified_at, ip_hash, user_agent_hash, expires_at)
       VALUES ($1,$2,$3,$4,$5,now(),$6,CASE WHEN $6::text IS NULL THEN NULL ELSE now() END,$7,$8,now() + interval '8 hours') RETURNING id`,
      [f.tenantId, f.env, userId, sha(token), o.mfa ?? 'WEBAUTHN', o.stepup ?? null, sha(o.ip ?? LOOPBACK), sha(o.ua ?? UA)],
    )).rows[0]!.id);
  return { id, token, cookie: `__Host-il_erp_session=${token}` };
}

export async function seedL5Tenant(
  db: string,
  o: { env: 'LIVE' | 'SANDBOX'; vatId: string; deductionsFileNo: string; legalName: string },
): Promise<L5Fixture> {
  const f = await seedPackA(db, { environment: o.env, vatId: o.vatId, deductionsFileNo: o.deductionsFileNo, legalName: o.legalName });
  const base = { tenantId: f.tenantId, env: o.env };
  const agentUserId = await createUser(db, f, 'BOOKKEEPER', 'agent');
  const agent = await createApiKey(db, base, agentUserId, { keyClass: 'AGENT', tier: 'TIER3_POST' });
  const integ = await createApiKey(db, base, f.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  const supplierVatId = await adminTx(db, f.tenantId, async (c) =>
    (await c.query<{ vat_id: string }>(`SELECT vat_id FROM ledger.suppliers WHERE id = $1`, [f.suppliers.local1])).rows[0]!.vat_id);
  return {
    ...f, env: o.env, agentUserId, agentKey: agent.token, agentKeyId: agent.id,
    ownerIntegrationKey: integ.token, ownerIntegrationKeyId: integ.id, supplierVatId, tenantVatId: o.vatId,
  };
}

/** A finalized 600 from supplier local1: `qty` units at `unitAgorot` each, into the main warehouse; optionally
 *  fulfilling a finalized supplier purchase order (500) for the same quantity (FULFILLMENT link 500 -> 600). */
export async function receiveGoods(db: string, f: L5Fixture, qty = 10, unitAgorot = 10_000, date = '2026-06-10', withPo = false) {
  const item = await newItem(db, f);
  const po = withPo
    ? await doc(db, f, { type: '500', date, supplier: f.suppliers.local1, lines: [{ item, qty, price: unitAgorot, wh: f.pa.wh.main }] })
    : null;
  const gr = await doc(db, f, {
    type: '600', date, lines: [{ item, qty, price: unitAgorot, wh: f.pa.wh.main }],
    links: po ? [{ line: 0, source: po.lineIds[0]!, kind: 'FULFILLMENT', qty }] : undefined,
  });
  return { item, docId: gr.docId, lineId: gr.lineIds[0]!, status: gr.status, poDocId: po?.docId ?? null, poLineId: po?.lineIds[0] ?? null };
}

export interface InboxSpec {
  supplierVatId?: string | null;
  recipientVatId?: string | null;
  docNo?: string;
  date?: string;
  net: number;
  vat: number;
  total?: number;
}

export async function inboxInvoice(db: string, f: L5Fixture, s: InboxSpec): Promise<string> {
  return adminTx(db, f.tenantId, async (c) =>
    (await c.query<{ id: string }>(
      `INSERT INTO ledger.ap_inbox_invoices (tenant_id, source_channel, recipient_vat_id_extracted, supplier_vat_id_extracted,
         supplier_doc_no_extracted, doc_date_extracted, net_agorot_extracted, vat_agorot_extracted, total_agorot_extracted,
         shaam_verify_status, status)
       VALUES ($1,'EMAIL',$2,$3,$4,$5,$6,$7,$8,'UNDER_THRESHOLD','INBOX') RETURNING id`,
      [f.tenantId, s.recipientVatId === undefined ? f.tenantVatId : s.recipientVatId,
       s.supplierVatId === undefined ? f.supplierVatId : s.supplierVatId, s.docNo ?? `SYN-INV-${++seq}`, s.date ?? '2026-06-12',
       s.net, s.vat, s.total ?? s.net + s.vat],
    )).rows[0]!.id);
}

export function gatewayPool(db: string, max = 4): Pool {
  return new Pool({ connectionString: gatewayDbUrl(db), max });
}

export function workerPool(db: string, max = 4): Pool {
  return new Pool({ connectionString: workerDbUrl(db), max });
}

export async function admin<T>(db: string, fn: (c: Client) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(db) });
  await c.connect();
  try {
    return await fn(c);
  } finally {
    await c.end();
  }
}

/** In-process MCP client <-> server pair over the SDK's linked in-memory transport. */
export async function connectAgent(pool: Pool, bearer: string, agentId = 'synthetic-agent') {
  const server = createMcpServer({ pool, bearer, agentId, agentSessionId: randomUUID() });
  const [clientT, serverT] = InMemoryTransport.createLinkedPair();
  await server.connect(serverT);
  const client = new McpClient({ name: 'synthetic-agent', version: '0.0.1' });
  await client.connect(clientT);
  const call = async (name: string, args: Record<string, unknown>) => {
    const r = (await client.callTool({ name, arguments: args })) as { isError?: boolean; content: Array<{ type: string; text: string }> };
    const body = JSON.parse(r.content[0]!.text) as Record<string, unknown>;
    return { ok: !r.isError, body };
  };
  return { client, server, call, close: async () => { await client.close(); await server.close(); } };
}

export async function http(
  base: string,
  method: string,
  path: string,
  o: { bearer?: string; cookie?: string; body?: unknown; rawBody?: string; idem?: string; ua?: string } = {},
): Promise<{ status: number; body: Record<string, unknown>; headers: Headers }> {
  const headers: Record<string, string> = { 'user-agent': o.ua ?? UA };
  if (o.bearer) headers.authorization = `Bearer ${o.bearer}`;
  if (o.cookie) headers.cookie = o.cookie;
  if (o.idem) headers['idempotency-key'] = o.idem;
  let body: string | undefined;
  if (o.rawBody !== undefined || o.body !== undefined) {
    headers['content-type'] = 'application/json';
    body = o.rawBody ?? JSON.stringify(o.body);
  }
  const r = await fetch(`${base}${path}`, { method, headers, body });
  const text = await r.text();
  return { status: r.status, body: text ? (JSON.parse(text) as Record<string, unknown>) : {}, headers: r.headers };
}
