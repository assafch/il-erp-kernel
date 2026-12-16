// BH-116, BH-117, BH-118, BH-119 (bug hunt round 6): malformed client input reached a 500 or a raw PostgreSQL message.
//
// BH-116: a small body that nests thousands of arrays overflowed the recursive sanitizer (RangeError): 500 INTERNAL on
//         REST, MCP and the identity routes. Fix: src/layer5/sanitize.ts refuses a body that nests more than
//         MAX_JSON_DEPTH (64) objects or arrays with 400 JSON_TOO_DEEP; the identity routes use the same check.
// BH-117: a request target that the WHATWG URL parser refuses ('GET //[::1', an absolute-form target with port 99999)
//         threw before the error handler: 500. Fix: src/layer5/rest.ts requestUrl() answers 400 BAD_REQUEST_TARGET.
// BH-118: a NUL in an identity label (friendly_name, trust_device_label) reached a text column: 500 (SQLSTATE 22021).
//         Fix: the identity routes strip control and format characters from the free-text labels and refuse them in every
//         other field (400 INVALID_TEXT); an id_token claim with such a character is not a valid token (401); errors.ts
//         maps 22021 / 22P05 to 422 as the safety net.
// BH-119: the 422 answers carried the raw PostgreSQL text (constraint names, relations, SQL types): a CHECK on
//         dpa_subprocessors, an int4 overflow, a lone surrogate in json, a loopback CIDR that the preview accepted and the
//         commit refused, a blank invitation name, a bad ROLE_CREATE spec. Fix: errors.ts gives a fixed detail per
//         SQLSTATE class unless the message has a kernel code prefix; the route schemas refuse int32 overflow, blank text
//         and the DPA date order; sanitize.ts refuses a lone surrogate (400 INVALID_TEXT); the IP allowlist preview (0893)
//         and the IAM ROLE_CREATE / ROLE_UPDATE preview (0890) check what the table checks.
// Synthetic data only.
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import net, { type AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import type { z } from 'zod';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { toProblemError } from '../../src/layer5/errors.js';
import { type Operation, OPERATIONS } from '../../src/layer5/operations.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { assertJsonInput, MAX_JSON_DEPTH, sanitizeDeep } from '../../src/layer5/sanitize.js';
import { createIdentityHttpHandler } from '../../src/layer6/a-identity/http.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import {
  admin, connectAgent, type ConsoleSession, createConsoleSession, createUser, gatewayPool, inboxInvoice, type L5Fixture,
  LOOPBACK, seedL5Tenant, UA,
} from '../layer5/l5-harness.js';
import { call, keyCred } from '../layer6/l6-harness.js';
import { bindAndEnroll, FakeKey, idToken, ISSUER, makeService, type Person, registerIssuers } from '../layer6-a/l6a-harness.js';

const DB = 'il_erp_bh116_119_gateway_input';
/** Words of a raw PostgreSQL message that a client must never see. */
const PG_TEXT = /_check\b|_fkey\b|_key\b|violates|relation "|for type (json|integer|smallint|bigint|date|uuid)|out of range for type|invalid input syntax|tenant_ip_allowlists|user_invitations|dpa_subprocessors|tenant_roles/;

let A: L5Fixture;
let pool: Pool;
let server: Server;
let port: number;
let base: string;
let owner: ConsoleSession;
let coOwner: ConsoleSession;
let bk: ConsoleSession;
let person: Person;
let inboxId: string;

async function req(method: string, path: string, o: { cookie?: string; bearer?: string; raw?: string; body?: unknown; idem?: boolean } = {}) {
  const headers: Record<string, string> = { 'user-agent': UA, 'content-type': 'application/json' };
  if (o.cookie) headers.cookie = o.cookie;
  if (o.bearer) headers.authorization = `Bearer ${o.bearer}`;
  if (o.idem) headers['idempotency-key'] = randomUUID();
  const r = await fetch(`${base}${path}`, { method, headers, body: o.raw ?? (o.body === undefined ? undefined : JSON.stringify(o.body)) });
  const text = await r.text();
  return { status: r.status, text, body: (text ? JSON.parse(text) : {}) as Record<string, unknown> };
}

function rawHttp(payload: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const s = net.createConnection({ host: LOOPBACK, port });
    const chunks: Buffer[] = [];
    s.on('connect', () => s.write(payload));
    s.on('data', (d) => chunks.push(d));
    s.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    s.on('error', reject);
  });
}

/** n nested arrays around the value 1, as JSON text: '[[1]]' for n = 2. */
const nestedText = (n: number) => `${'['.repeat(n)}1${']'.repeat(n)}`;
/** n nested containers as a value (objects and arrays alternate). */
function nested(n: number): unknown {
  let v: unknown = 1;
  for (let i = 0; i < n; i++) v = i % 2 === 0 ? [v] : { k: v };
  return v;
}

// ------------------------------------------------------------------------------------------------ zod schema walk
type Leaf = { path: string; schema: z.ZodType };
interface Def { type: string; shape?: Record<string, z.ZodType>; innerType?: z.ZodType; element?: z.ZodType;
  options?: z.ZodType[]; valueType?: z.ZodType; in?: z.ZodType }
const defOf = (s: z.ZodType) => (s as unknown as { _zod: { def: Def } })._zod.def;
function leaves(s: z.ZodType, path = ''): Leaf[] {
  const d = defOf(s);
  switch (d.type) {
    case 'object': return Object.entries(d.shape!).flatMap(([k, v]) => leaves(v, path ? `${path}.${k}` : k));
    case 'optional': case 'nullable': case 'default': case 'prefault': case 'readonly': case 'nonoptional':
      return leaves(d.innerType!, path);
    case 'array': return leaves(d.element!, `${path}[]`);
    case 'union': return d.options!.flatMap((o) => leaves(o, path));
    case 'record': return leaves(d.valueType!, `${path}{}`);
    case 'pipe': return leaves(d.in!, path);
    default: return [{ path, schema: s }];
  }
}
const ok = (s: z.ZodType, v: unknown) => s.safeParse(v).success;
const ALL_OPS: Operation[] = [...Object.values(OPERATIONS) as Operation[], ...ROUTE_MODULES.flatMap((m) => Object.values(m.operations))];

describe('BH-116 / BH-117 / BH-118 / BH-119: malformed client input is a 4xx with a clean detail, never a 500', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברה סינתטית בע"מ' });
    await registerIssuers(DB);
    inboxId = await inboxInvoice(DB, A, { net: 100_000, vat: 18_000 });
    owner = await createConsoleSession(DB, A, A.ownerId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
    coOwner = await createConsoleSession(DB, A, await createUser(DB, { tenantId: A.tenantId }, 'OWNER', 'bhco'),
      { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
    bk = await createConsoleSession(DB, A, await createUser(DB, { tenantId: A.tenantId }, 'BOOKKEEPER', 'bhbk'),
      { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
    pool = gatewayPool(DB, 6);
    const { svc } = makeService(pool);
    person = await bindAndEnroll(DB, svc, A.tenantId, A.ownerId, 'WEBAUTHN_ROAMING_HW');
    server = createRestServer({ pool, securityDrainIntervalMs: 0,
      identity: createIdentityHttpHandler({ service: svc, pool, rateLimit: { max: 100_000 } }) });
    await new Promise<void>((r) => server.listen(0, LOOPBACK, () => r()));
    port = (server.address() as AddressInfo).port;
    base = `http://${LOOPBACK}:${port}`;
  }, 240_000);

  afterAll(async () => {
    if (server) await new Promise<void>((r) => server.close(() => r()));
    if (pool) await pool.end();
    await dropTestDatabase(DB);
  }, 60_000);

  // ---------------------------------------------------------------------------------------------- BH-116
  it('BH-116: sanitizeDeep and assertJsonInput take MAX_JSON_DEPTH containers and refuse one more with 400 JSON_TOO_DEEP', () => {
    expect(MAX_JSON_DEPTH).toBe(64);
    expect(() => sanitizeDeep(nested(MAX_JSON_DEPTH))).not.toThrow();
    expect(() => assertJsonInput(nested(MAX_JSON_DEPTH))).not.toThrow();
    for (const n of [MAX_JSON_DEPTH + 1, 5_000, 200_000]) {
      for (const f of [sanitizeDeep, assertJsonInput]) {
        let e: unknown = null;
        try { f(nested(n)); } catch (x) { e = x; }
        expect(e, `${f.name}(${n})`).toMatchObject({ status: 400, code: 'JSON_TOO_DEEP' });
      }
    }
  });

  it('BH-116: REST, MCP and the identity routes answer 400 JSON_TOO_DEEP for a deep body (the round-6 request: 2000 arrays)', async () => {
    const r = await req('POST', `/v1/ap-inbox/${inboxId}/match`, { bearer: A.ownerIntegrationKey, idem: true,
      raw: `{"a":${nestedText(2000)}}` });
    expect(r.status, r.text).toBe(400);
    expect(r.body.code).toBe('JSON_TOO_DEEP');
    const meta = await req('PUT', `/v1/metadata/ap_inbox_invoice/${inboxId}`, { bearer: A.ownerIntegrationKey,
      raw: `{"note":${nestedText(MAX_JSON_DEPTH + 5)}}` });
    expect(meta.status, meta.text).toBe(400);
    expect(meta.body.code).toBe('JSON_TOO_DEEP');
    for (const p of ['/v1/auth/login/begin', '/v1/auth/enroll/complete']) {
      const i = await req('POST', p, { raw: `{"id_token":${nestedText(2000)}}` });
      expect(i.status, `${p}: ${i.text}`).toBe(400);
      expect(i.body.code).toBe('JSON_TOO_DEEP');
    }
    // the MCP channel: the same gateway parse (executeOperation -> parseInput), called as the MCP server calls it
    // (the MCP SDK refuses an unknown top-level key before the handler, so the deep value sits in a known field)
    const mcp = await call(pool, keyCred(A.agentKey), 'MCP', OPERATIONS.ap_inbox_match, {
      inbox_id: inboxId, grn_document_id: randomUUID(), extracted_lines: [{ deep: nested(2000) }] }).then(() => null, (x) => x);
    expect(mcp, 'the MCP call was accepted').not.toBeNull();
    expect(mcp).toMatchObject({ status: 400, code: 'JSON_TOO_DEEP' });
    // and through the MCP server itself: no MCP tool takes free-form JSON, so the SDK's argument validation refuses the
    // deep value (-32602, invalid params) before the handler; never an internal error
    const agent = await connectAgent(pool, A.agentKey);
    try {
      for (const args of [{ extra: nested(2000) }, { extracted_lines: [{ deep: nested(2000) }] }, { inbox_id: nested(2000) }]) {
        const r = (await agent.client.callTool({ name: 'ap_inbox_match', arguments: {
          inbox_id: inboxId, grn_document_id: randomUUID(), idempotency_key: randomUUID(), ...args } })) as
          { isError?: boolean; content: Array<{ text: string }> };
        expect(r.isError, Object.keys(args)[0]).toBe(true);
        expect(r.content[0]!.text, Object.keys(args)[0]).toMatch(/^MCP error -32602: /);
      }
    } finally {
      await agent.close();
    }
  });

  it('BH-116: a body inside the limit is not refused for depth', async () => {
    const r = await req('PUT', `/v1/metadata/ap_inbox_invoice/${inboxId}`, { bearer: A.ownerIntegrationKey,
      raw: `{"note":${nestedText(20)}}` });
    expect(r.status, r.text).toBeLessThan(500);
    expect(r.body.code).not.toBe('JSON_TOO_DEEP');
  });

  // ---------------------------------------------------------------------------------------------- BH-117
  it('BH-117: a request target the URL parser refuses answers 400 BAD_REQUEST_TARGET', async () => {
    for (const target of ['//[::1', 'http://example.com:99999/v1/ap-inbox', 'http://[zz]/v1/ap-inbox']) {
      const resp = await rawHttp(`GET ${target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n`);
      expect(resp.split('\r\n')[0], target).toBe('HTTP/1.1 400 Bad Request');
      expect(resp, target).toContain('"BAD_REQUEST_TARGET"');
    }
    // a normal target still routes
    const okr = await rawHttp(`GET /v1/ap-inbox HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ${A.ownerIntegrationKey}\r\nUser-Agent: ${UA}\r\nConnection: close\r\n\r\n`);
    expect(okr.split('\r\n')[0]).not.toMatch(/ 400 | 5\d\d /);
  });

  // ---------------------------------------------------------------------------------------------- BH-118
  it('BH-118: a NUL in trust_device_label is stripped; the login succeeds and the stored label has no NUL', async () => {
    const lb = await req('POST', '/v1/auth/login/begin', { body: { id_token: idToken(person.sub, person.email),
      tenant_id: A.tenantId, environment: 'SANDBOX' } });
    expect(lb.status, lb.text).toBe(200);
    const ch = lb.body.challenge as string;
    const r = await req('POST', '/v1/auth/login/webauthn', { body: { challenge: ch, assertion: person.key.assert(ch),
      trust_device_label: 'dev\u0000lbl‮' } });
    expect(r.status, r.text).toBe(200);
    const labels = await admin(DB, async (c) => (await c.query<{ l: string }>(
      `SELECT device_label l FROM ledger.trusted_devices WHERE tenant_id = $1 AND user_id = $2`, [A.tenantId, A.ownerId])).rows.map((x) => x.l));
    expect(labels).toContain('devlbl');
  });

  it('BH-118: a NUL in friendly_name never reaches the database as a 500 (enroll and factor routes)', async () => {
    const fk = new FakeKey('WEBAUTHN_PLATFORM');
    const ch = 'A'.repeat(43);
    const r1 = await req('POST', '/v1/auth/enroll/complete', { body: { challenge: ch, registration: fk.register(ch),
      friendly_name: 'bad\u0000name' } });
    expect(r1.status, r1.text).toBeGreaterThanOrEqual(400);
    expect(r1.status, r1.text).toBeLessThan(500);
    const r2 = await req('POST', '/v1/identity/factors/webauthn/complete', { cookie: owner.cookie, body: { challenge: ch,
      registration: fk.register(ch), friendly_name: 'bad\u0000name' } });
    expect(r2.status, r2.text).toBeGreaterThanOrEqual(400);
    expect(r2.status, r2.text).toBeLessThan(500);
    // a label of control characters only is blank after the strip: refused by the schema
    const r3 = await req('POST', '/v1/auth/enroll/complete', { body: { challenge: ch, registration: fk.register(ch),
      friendly_name: '\u0000\u0001' } });
    expect(r3.status, r3.text).toBe(400);
  });

  it('BH-118: a control character in a non-label identity field is refused with 400 INVALID_TEXT, not stripped', async () => {
    const r = await req('POST', '/v1/auth/login/begin', { body: { id_token: `abc\u0000def`, tenant_id: A.tenantId,
      environment: 'SANDBOX' } });
    expect(r.status, r.text).toBe(400);
    expect(r.body.code).toBe('INVALID_TEXT');
  });

  it('BH-118: an id_token whose sub or email claim holds a NUL or a lone surrogate is a 401, not a 500', async () => {
    for (const [sub, email] of [['sub\u0000x', 'a@synthetic.example'], [person.sub, 'a\u0000@synthetic.example'],
      ['sub\ud800x', 'a@synthetic.example'], ['s'.repeat(256), 'a@synthetic.example']]) {
      const r = await req('POST', '/v1/auth/login/begin', { body: { id_token: idToken(sub!, email!), tenant_id: A.tenantId,
        environment: 'SANDBOX' } });
      expect(r.status, `${JSON.stringify(sub).slice(0, 20)}: ${r.text}`).toBe(401);
      expect(r.text).not.toMatch(PG_TEXT);
    }
  });

  it('BH-118: errors.ts maps 22021 and 22P05 to 422 with a fixed detail', () => {
    for (const code of ['22021', '22P05']) {
      const p = toProblemError({ code, message: 'invalid byte sequence for encoding "UTF8": 0x00' });
      expect(p).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
      expect(p.message).not.toContain('0x00');
    }
  });

  // ---------------------------------------------------------------------------------------------- BH-119 errors.ts
  it('BH-119: errors.ts gives a fixed detail to a raw PostgreSQL message and keeps a kernel-prefixed detail', () => {
    const raw: Array<[string, string]> = [
      ['23514', 'new row for relation "dpa_subprocessors" violates check constraint "dpa_subprocessors_check"'],
      ['22P02', 'invalid input syntax for type json'],
      ['22003', 'value "2147483648" is out of range for type integer'],
      ['23502', 'null value in column "full_name" of relation "users" violates not-null constraint'],
      ['22007', 'invalid input syntax for type date: "x"'],
      ['22008', 'date/time field value out of range: "2026-02-30"'],
    ];
    for (const [code, message] of raw) {
      const p = toProblemError({ code, message });
      expect(p, code).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
      expect(JSON.stringify(p.toProblem()), code).not.toMatch(PG_TEXT);
      expect(p.message.length, code).toBeGreaterThan(0);
    }
    // a kernel refusal keeps its own text (clients act on it)
    expect(toProblemError({ code: '23514', message: 'IAM_TIER_LATTICE_VIOLATION: docs.finalize needs TIER3_POST' }))
      .toMatchObject({ status: 422, code: 'VALIDATION_FAILED', message: 'docs.finalize needs TIER3_POST' });
    // the other mappings are unchanged
    expect(toProblemError({ code: '23505', message: 'dup' })).toMatchObject({ status: 409, code: 'CONFLICT' });
    expect(toProblemError({ code: 'P0002', message: 'NOT_FOUND: x' })).toMatchObject({ status: 404, code: 'NOT_FOUND' });
    expect(toProblemError({ code: 'XX000', message: 'boom' })).toMatchObject({ status: 500, code: 'INTERNAL' });
  });

  // ---------------------------------------------------------------------------------------------- BH-119 HTTP
  it('BH-119: the round-6 requests answer 400/422 without PostgreSQL text', async () => {
    // 4a: the DPA end date before its start date
    const a = await req('POST', '/v1/privacy/subprocessors', { cookie: owner.cookie, body: {
      vendor_name: 'ספק סינתטי', service_purpose_he: 'אחסון', hosting_country_code: 'IL', dpa_signed_at: '2026-06-01',
      dpa_valid_until: '2025-01-01', dpa_file_attachment_id: randomUUID() } });
    expect(a.status, a.text).toBe(400);
    expect((a.body.errors as Array<{ path: string }>).map((e) => e.path)).toContain('dpa_valid_until');
    // 4b: int4 overflow
    const b = await req('POST', '/v1/security/incidents', { cookie: owner.cookie, body: {
      category: 'OTHER', title: 'אירוע סינתטי', estimated_affected_subjects: 2_147_483_648 } });
    expect(b.status, b.text).toBe(400);
    expect((b.body.errors as Array<{ path: string }>).map((e) => e.path)).toContain('estimated_affected_subjects');
    // 4e: a blank invitation name
    const e = await req('POST', '/v1/identity/invitations/invite', { cookie: owner.cookie, body: {
      email: 'inv@synthetic.example', oidc_issuer: ISSUER, target_role: 'OPERATOR', target_username: 'usr1',
      target_full_name: '   ' } });
    expect(e.status, e.text).toBe(400);
    for (const x of [a, b, e]) expect(x.text).not.toMatch(PG_TEXT);
  });

  it('BH-119: a lone surrogate is refused with 400 INVALID_TEXT on REST and MCP; a valid pair passes', async () => {
    const r = await req('PUT', `/v1/metadata/ap_inbox_invoice/${inboxId}`, { bearer: A.ownerIntegrationKey, raw: '{"note":"\\ud800"}' });
    expect(r.status, r.text).toBe(400);
    expect(r.body.code).toBe('INVALID_TEXT');
    const k = await req('PUT', `/v1/metadata/ap_inbox_invoice/${inboxId}`, { bearer: A.ownerIntegrationKey, raw: '{"\\udc00":"x"}' });
    expect(k.status, k.text).toBe(400);
    expect(k.body.code).toBe('INVALID_TEXT');
    const pair = await req('PUT', `/v1/metadata/ap_inbox_invoice/${inboxId}`, { bearer: A.ownerIntegrationKey, raw: '{"note":"\\ud83d\\ude00"}' });
    expect(pair.status, pair.text).toBeLessThan(500);
    expect(pair.body.code).not.toBe('INVALID_TEXT');
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const m = await agent.call('ar_payment_match', { bank_feed_tx_id: randomUUID(), reference_hint: 'a\ud800b',
        idempotency_key: randomUUID() });
      expect(m.ok).toBe(false);
      expect(m.body.code, JSON.stringify(m.body)).toBe('INVALID_TEXT');
      expect(JSON.stringify(m.body)).not.toMatch(PG_TEXT);
    } finally {
      await agent.close();
    }
  });

  it('BH-119: the IP allowlist preview refuses what the table refuses (loopback, private, too wide, bad role): 422, no preview', async () => {
    const count = async () => admin(DB, async (c) => (await c.query<{ n: number }>(
      `SELECT count(*)::int n FROM ledger.approval_previews WHERE tenant_id = $1`, [A.tenantId])).rows[0]!.n);
    const n0 = await count();
    for (const change of [
      { op: 'ADD', channel: 'CONSOLE', cidr: '127.0.0.1/32', label: 'לולאה' },
      { op: 'ADD', channel: 'CONSOLE', cidr: '10.1.0.0/16', label: 'פרטי' },
      { op: 'ADD', channel: 'REST', cidr: '8.0.0.0/8', label: 'רחב' },
      { op: 'ADD', channel: 'CONSOLE', cidr: 'fe80::/64', label: 'קישור' },
      { op: 'ADD', channel: 'CONSOLE', cidr: '203.0.113.0/24', label: 'תפקיד', applies_to_role: 'SYSTEM_WORKER' },
    ]) {
      const r = await req('POST', '/v1/previews/ip-allowlist-change', { cookie: owner.cookie, body: { change } });
      expect([400, 422], `${change.cidr}: ${r.text}`).toContain(r.status);
      expect(r.text).not.toMatch(PG_TEXT);
    }
    expect(await count()).toBe(n0);
    // a public /24 still previews
    const okr = await req('POST', '/v1/previews/ip-allowlist-change', { cookie: owner.cookie, body: { change: {
      op: 'ADD', channel: 'CONSOLE', cidr: '203.0.113.0/24', label: 'משרד סינתטי' } } });
    expect(okr.status, okr.text).toBe(201);
    void coOwner;
  });

  it('BH-119: the IAM ROLE_CREATE preview refuses a spec the role table refuses: 422 with the field named, no change request', async () => {
    const count = async () => admin(DB, async (c) => (await c.query<{ n: number }>(
      `SELECT count(*)::int n FROM ledger.iam_change_requests WHERE tenant_id = $1`, [A.tenantId])).rows[0]!.n);
    const n0 = await count();
    const good = { role_code: 'SYN_CLERK', role_name: 'פקיד סינתטי', base_pg_tier: 'TIER2_DRAFT', legacy_role_class: 'OPERATOR',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions: ['docs.read'] };
    const bad: Array<[Record<string, unknown>, RegExp]> = [
      [{ base_pg_tier: 'TIER9' }, /base_pg_tier/],
      [{ role_code: 'bad code' }, /role_code/],
      [{ role_name: '   ' }, /role_name/],
      [{ scope_branch_mode: 'SOME' }, /scope_branch_mode/],
      [{ default_max_doc_agorot: 1.5 }, /default_max_doc_agorot/],
      [{ default_max_doc_agorot: -1 }, /default_max_doc_agorot/],
    ];
    for (const [patch, field] of bad) {
      const r = await req('POST', '/v1/previews/iam-change-set', { cookie: bk.cookie, body: {
        request_kind: 'ROLE_CREATE', spec: { ...good, ...patch } } });
      expect([400, 422], `${JSON.stringify(patch)}: ${r.text}`).toContain(r.status);
      expect(r.text, JSON.stringify(patch)).toMatch(field);
      expect(r.text).not.toMatch(PG_TEXT);
    }
    expect(await count()).toBe(n0);
    const okr = await req('POST', '/v1/previews/iam-change-set', { cookie: bk.cookie, body: { request_kind: 'ROLE_CREATE', spec: good } });
    expect(okr.status, okr.text).toBe(201);
  });

  it('BH-119: blank text is refused by the schema on the privacy, security and identity routes', async () => {
    const cases: Array<[string, string, Record<string, unknown>, string]> = [
      ['POST', '/v1/privacy/officers', { full_name: '  ', email: 'dpo@synthetic.example', is_external: true }, 'full_name'],
      ['POST', '/v1/security/incidents', { category: 'OTHER', title: '      ' }, 'title'],
      ['POST', '/v1/identity/invitations/invite', { email: 'inv2@synthetic.example', oidc_issuer: ISSUER, target_role: 'OPERATOR',
        target_username: '  ', target_full_name: 'שם סינתטי' }, 'target_username'],
    ];
    for (const [m, p, body, field] of cases) {
      const r = await req(m, p, { cookie: owner.cookie, body });
      expect(r.status, `${p}: ${r.text}`).toBe(400);
      expect((r.body.errors as Array<{ path: string }>).map((e) => e.path), p).toContain(field);
    }
  });

  it('BH-119 catalog: every number field that reaches an integer or smallint argument refuses a value out of its range', () => {
    const S = 777_777_771;
    let checked = 0;
    for (const op of ALL_OPS) {
      for (const l of leaves(op.input as unknown as z.ZodType)) {
        if (!(ok(l.schema, 5) || ok(l.schema, 2020) || ok(l.schema, 100_000))) continue;
        if (l.path.includes('.') || l.path.includes('[')) continue;
        let at: string | undefined;
        try {
          const args = op.toArgs({ [l.path]: S } as never);
          const i = args.findIndex((a) => a === S);
          at = i >= 0 ? op.argTypes[i] : undefined;
        } catch { at = undefined; }
        if (at === 'integer' || at === 'int' || at === 'int4') {
          checked++;
          expect(ok(l.schema, 2_147_483_648), `${op.name}.${l.path} takes 2^31`).toBe(false);
          expect(ok(l.schema, -2_147_483_649), `${op.name}.${l.path} takes -2^31-1`).toBe(false);
        }
        if (at === 'smallint' || at === 'int2') {
          checked++;
          expect(ok(l.schema, 32_768), `${op.name}.${l.path} takes 2^15`).toBe(false);
        }
      }
    }
    expect(checked).toBeGreaterThan(5);
    // the nested fields of the round-6 report (they reach integer columns through jsonb)
    const leaf = (name: string, path: string) =>
      leaves(ALL_OPS.find((o) => o.name === name)!.input as unknown as z.ZodType).find((l) => l.path === path)!.schema;
    expect(ok(leaf('ap_inbox_match', 'extracted_lines[].grn_line_no'), 2_147_483_648)).toBe(false);
  });
});
