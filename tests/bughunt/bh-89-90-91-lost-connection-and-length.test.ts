// BH-89, BH-90, BH-91 (bug hunt round 5).
//
// BH-89: withRequest() (src/layer5/gateway.ts), the path of every REST, MCP and console request, took a client with
//        pool.connect() and attached no 'error' listener. When the database ended that connection during a request
//        (pg_terminate_backend, a restart), pg emitted 'error' on the client with no listener and the Node process
//        ended with code 1: every request in flight was lost.
// BH-90: when the database ended an IDLE pooled connection, pg-pool emitted 'error' on the Pool. Neither
//        createRestServer nor the console (apps/console/src/main.ts) attached pool.on('error'): the process ended.
// BH-91: an IAM change set with a role name longer than 60 characters (or a role code longer than 30) passed the preview
//        and the owner approval; the commit failed with SQLSTATE 22001, which src/layer5/errors.ts did not map, so the
//        approved request answered 500 INTERNAL on every retry and could never be applied.
// Rules: C-07 (the system keeps serving after a fault; no half-processed state); BH-71 (src/layer5/pool-client-guard.ts:
// a lost connection fails only its own request); the round-4 rule of BH-68/69/70 (malformed or out-of-range input is a
// 4xx, never a 500; the IAM preview refuses a change that cannot commit).
// The servers run in a child process (tests/bughunt/bh-89-90-gateway-child.ts) built like a deployment: a bare pg.Pool
// with no error listener of its own. Only backends of this test's own database and of the il_erp_gateway login are
// ended. Synthetic data only.
import { type ChildProcess, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client, type Pool } from 'pg';
import type { z } from 'zod';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { connectionLostProblem, toProblemError } from '../../src/layer5/errors.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createRestServer, routesWithModules } from '../../src/layer5/rest.js';
import { UUID } from '../../src/layer5/route-kit.js';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase, gatewayDbUrl, physicalDbName } from '../ring1/db-harness.js';
import { admin, type ConsoleSession, createConsoleSession, createUser, gatewayPool, http, LOOPBACK, seedL5Tenant, UA,
  type L5Fixture } from '../layer5/l5-harness.js';
import { mintToken } from '../layer6/l6-harness.js';

const DB = 'bh_fix4_r5_bh89_91';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const CHILD = path.join(HERE, 'bh-89-90-gateway-child.ts');
const REPO = path.resolve(HERE, '../..');   // `--import tsx` resolves tsx from the child's working directory

let A: L5Fixture;
let owner: ConsoleSession;
let bk: ConsoleSession;

/** polls `cond` until it is true; no fixed sleep decides an outcome */
async function waitFor(label: string, cond: () => Promise<boolean> | boolean, timeoutMs = 20_000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await cond()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`timed out waiting for: ${label}`);
}

// ------------------------------------------------------------------------------------------------ the child server
interface Child {
  proc: ChildProcess;
  /** the pid of the process that runs the server (the child prints it); BH-129: it must be gone after stop() */
  serverPid: number | null;
  base: string;
  stderr: () => string;
  exited: () => string | null;
  stop: () => Promise<void>;
}

/** BH-129: every child this file started; afterAll stops and awaits all of them, also after a failed or timed-out test */
const CHILDREN = new Set<Child>();

/** true while a process with this pid exists */
function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
}

async function startChild(kind: 'rest' | 'console'): Promise<Child> {
  // BH-129: one process. `node <tsx cli> <file>` starts the server in a second process (a grandchild of the test);
  // SIGKILL on the tsx cli left that grandchild running with its database logins. `node --import tsx <file>` runs the
  // server in the spawned process itself, so the signal reaches it. stdin is a pipe: the child ends when it closes.
  const proc = spawn(process.execPath, ['--import', 'tsx', CHILD], {
    cwd: REPO,
    env: { ...process.env, BH89_DB_URL: gatewayDbUrl(DB), BH89_SERVER: kind, CONSOLE_DEV_LOGIN: '0', L5_DEBUG: '' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let out = '';
  let err = '';
  let exited: string | null = null;
  proc.stdout!.on('data', (b: Buffer) => { out += b.toString(); });
  proc.stderr!.on('data', (b: Buffer) => { err += b.toString(); });
  proc.stdin!.on('error', () => undefined);   // EPIPE when the child is already gone
  proc.on('exit', (code, sig) => { exited = `code=${code} signal=${sig}`; });
  const child: Child = {
    proc,
    serverPid: null,
    base: '',
    stderr: () => err,
    exited: () => exited,
    stop: async () => {
      try {
        proc.stdin!.end();
        if (exited === null) proc.kill('SIGKILL');
        if (child.serverPid !== null && child.serverPid !== proc.pid && pidAlive(child.serverPid)) {
          try { process.kill(child.serverPid, 'SIGKILL'); } catch { /* gone between the check and the signal */ }
        }
        await waitFor('child exit', () => exited !== null, 10_000);
        if (child.serverPid !== null) {
          await waitFor(`server process ${child.serverPid} is gone`, () => !pidAlive(child.serverPid!), 10_000);
        }
      } finally {
        CHILDREN.delete(child);
      }
    },
  };
  CHILDREN.add(child);
  try {
    await waitFor(`${kind} child prints its port`, () => /PORT \d+ PID \d+/.test(out) || exited !== null, 60_000);
    if (exited) throw new Error(`child exited at start (${exited}): ${err}`);
    const m = /PORT (\d+) PID (\d+)/.exec(out)!;
    child.base = `http://${LOOPBACK}:${Number(m[1])}`;
    child.serverPid = Number(m[2]);
    // BH-129: the spawned process is the server process; there is no second process that a signal would miss
    expect(child.serverPid, 'the server must run in the spawned process itself').toBe(proc.pid);
    return child;
  } catch (e) {
    await child.stop().catch(() => undefined);
    throw e;
  }
}

/** one request; a dropped socket (the process ended) is status -1 */
async function call(url: string, init: RequestInit): Promise<{ status: number; text: string }> {
  try {
    const r = await fetch(url, init);
    return { status: r.status, text: await r.text() };
  } catch (e) {
    return { status: -1, text: `FETCH ERROR ${(e as Error).message}` };
  }
}

const restGet = (c: Child) => call(`${c.base}/v1/ap-inbox?limit=5`, { headers: { authorization: `Bearer ${A.ownerIntegrationKey}` } });
const consoleGet = (c: Child) => call(`${c.base}/approvals`, { headers: { cookie: owner.cookie, 'user-agent': UA }, redirect: 'manual' });

/** gateway backends of THIS test database only */
async function gatewayBackends(a: Client, where: string): Promise<number[]> {
  const r = await a.query<{ pid: number }>(
    `SELECT pid FROM pg_stat_activity WHERE datname = $1 AND usename = 'il_erp_gateway' AND ${where} ORDER BY pid`,
    [physicalDbName(DB)]);
  return r.rows.map((x) => x.pid);
}

async function withAdmin<T>(fn: (a: Client) => Promise<T>): Promise<T> {
  const a = new Client({ connectionString: adminDbUrl(DB) });
  await a.connect();
  try {
    return await fn(a);
  } finally {
    await a.end();
  }
}

/**
 * Two requests block inside begin_request (an admin session holds SHARE on request_context); the backend of one of
 * them is ended. The hit request gets an HTTP problem answer (503 DB_CONNECTION_LOST), the other one completes, the
 * process stays up and the next request succeeds.
 */
async function activeKill(c: Child, get: (c: Child) => Promise<{ status: number; text: string }>, okStatus: number) {
  expect((await get(c)).status).toBe(okStatus);
  await withAdmin(async (a) => {
    const locker = new Client({ connectionString: adminDbUrl(DB) });
    await locker.connect();
    let p1: Promise<{ status: number; text: string }>;
    let p2: Promise<{ status: number; text: string }>;
    try {
      await locker.query('BEGIN');
      await locker.query('LOCK TABLE ledger.request_context IN SHARE MODE');
      p1 = get(c);
      p2 = get(c);
      let waiting: number[] = [];
      await waitFor('two gateway requests wait on the lock', async () => {
        waiting = await gatewayBackends(a, `wait_event_type = 'Lock'`);
        return waiting.length === 2;
      });
      const victim = waiting[0]!;
      const t = await a.query<{ ok: boolean }>('SELECT pg_terminate_backend($1) AS ok', [victim]);
      expect(t.rows[0]!.ok).toBe(true);
      await waitFor('the ended backend is gone', async () => !(await gatewayBackends(a, 'true')).includes(victim));
    } finally {
      await locker.query('COMMIT').catch(() => undefined);
      await locker.end();
    }
    const results = await Promise.all([p1!, p2!]);
    const statuses = results.map((r) => r.status).sort((x, y) => x - y);
    expect(statuses, JSON.stringify(results) + c.stderr()).toEqual([okStatus, 503].sort((x, y) => x - y));
    const hit = results.find((r) => r.status === 503)!;
    expect(hit.text).toMatch(/DB_CONNECTION_LOST/);
  });
  expect(c.exited(), c.stderr()).toBeNull();
  const next = await get(c);
  expect(next.status, next.text).toBe(okStatus);
}

/**
 * Several requests leave idle pooled connections; every idle gateway backend of the database is ended. The pool's
 * error listener logs the loss (the synchronisation point), the process stays up and the next request succeeds.
 */
async function idleKill(c: Child, get: (c: Child) => Promise<{ status: number; text: string }>, okStatus: number) {
  const warm = await Promise.all([get(c), get(c), get(c)]);
  expect(warm.map((r) => r.status), JSON.stringify(warm)).toEqual([okStatus, okStatus, okStatus]);
  await withAdmin(async (a) => {
    let idle: number[] = [];
    await waitFor('idle pooled gateway backends', async () => {
      idle = await gatewayBackends(a, `state = 'idle'`);
      return idle.length >= 1;
    });
    for (const pid of idle) await a.query('SELECT pg_terminate_backend($1)', [pid]);
  });
  await waitFor('the pool logs the lost idle connection (or the process ends)',
    () => /idle database connection lost/.test(c.stderr()) || c.exited() !== null);
  expect(c.exited(), c.stderr()).toBeNull();
  const next = await get(c);
  expect(next.status, next.text).toBe(okStatus);
  expect(c.exited(), c.stderr()).toBeNull();
}

beforeAll(async () => {
  await createFreshTestDatabase(DB);
  A = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברה סינתטית בע"מ' });
  owner = await createConsoleSession(DB, A, A.ownerId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
  const bkId = await createUser(DB, { tenantId: A.tenantId }, 'BOOKKEEPER', 'bh91bk');
  bk = await createConsoleSession(DB, A, bkId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
}, 240_000);

afterAll(async () => {
  // BH-129: stop and await every child that is still registered (a test that failed or timed out before its own
  // stop), then check that no server process of this file is alive, and only then drop the database
  const pids = [...CHILDREN].flatMap((c) => [c.proc.pid, c.serverPid]).filter((p): p is number => typeof p === 'number');
  const left = [...CHILDREN];
  try {
    for (const c of left) await c.stop().catch(() => undefined);
    expect(pids.filter(pidAlive), 'child server processes left alive').toEqual([]);
    expect(CHILDREN.size).toBe(0);
  } finally {
    await dropTestDatabase(DB);
  }
}, 60_000);

// ================================================================================================ BH-89 / BH-90
describe('BH-89 / BH-90: a lost database connection fails only its own request; the server process keeps serving', () => {
  it('errors.ts: a lost or refused connection is 503 DB_CONNECTION_LOST; a statement error keeps its mapping', () => {
    for (const e of [
      { code: '57P01', message: 'terminating connection due to administrator command' },
      { code: '57P02', message: 'terminating connection due to crash of another server process' },
      { code: '57P03', message: 'the database system is starting up' },
      { code: '08006', message: 'connection failure' },
      { code: 'ECONNREFUSED', message: 'connect ECONNREFUSED 127.0.0.1:5439' },
      { code: 'ECONNRESET', message: 'read ECONNRESET' },
      { message: 'Connection terminated unexpectedly' },
      { message: 'Client has encountered a connection error and is not queryable' },
      { message: 'timeout exceeded when trying to connect' },
    ]) {
      const p = toProblemError(e);
      expect(p, JSON.stringify(e)).toMatchObject({ status: 503, code: 'DB_CONNECTION_LOST' });
      expect(JSON.stringify(p.toProblem()), JSON.stringify(e)).not.toMatch(/5439|127\.0\.0\.1|administrator|ECONN/);
    }
    // a connection lost during COMMIT: same code, but the detail says the outcome is unknown (no blind retry)
    expect(connectionLostProblem(true)).toMatchObject({ status: 503, code: 'DB_CONNECTION_LOST' });
    expect(connectionLostProblem(true).message).toMatch(/outcome is unknown/);
    expect(connectionLostProblem(false).message).toMatch(/not completed/);
    expect(toProblemError({ code: 'XX000', message: 'boom' })).toMatchObject({ status: 500, code: 'INTERNAL' });
    expect(toProblemError({ code: '40001', message: 'x' })).toMatchObject({ status: 503, code: 'RETRY_LATER' });
    expect(toProblemError({ code: 'P0001', message: 'SOME_RULE: x' })).toMatchObject({ status: 422, code: 'SOME_RULE' });
  });

  it('REST gateway: the backend of an in-flight request is ended -> that request answers 503, the process keeps serving', async () => {
    const c = await startChild('rest');
    try {
      await activeKill(c, restGet, 200);
    } finally {
      await c.stop();
    }
  }, 120_000);

  it('REST gateway: every idle pooled backend is ended -> the process stays up and the next request succeeds', async () => {
    const c = await startChild('rest');
    try {
      await idleKill(c, restGet, 200);
      // and once more: the pool replaced the dropped clients and keeps a listener
      await idleKill(c, restGet, 200);
    } finally {
      await c.stop();
    }
  }, 120_000);

  it('console: an in-flight request and the idle pool lose their connections -> the console keeps serving', async () => {
    const c = await startChild('console');
    try {
      await activeKill(c, consoleGet, 200);
      await idleKill(c, consoleGet, 200);
    } finally {
      await c.stop();
    }
  }, 120_000);

  it('a request whose connection was lost rolls back: no request_context row of the hit request remains', async () => {
    const c = await startChild('rest');
    try {
      const before = await admin(DB, async (a) => Number((await a.query<{ n: string }>(
        'SELECT count(*) n FROM ledger.request_context')).rows[0]!.n));
      await activeKill(c, restGet, 200);
      const after = await admin(DB, async (a) => Number((await a.query<{ n: string }>(
        'SELECT count(*) n FROM ledger.request_context')).rows[0]!.n));
      // activeKill sends 4 requests: warm, two blocked (one of them killed), next -> 3 commit their request_context row
      expect(after - before).toBe(3);
    } finally {
      await c.stop();
    }
  }, 120_000);
});

// ================================================================================================ BH-91
describe('BH-91: a text value longer than its column is a 4xx, never a 500; the IAM preview refuses it', () => {
  let pool: Pool;
  let rest: Server;
  let base: string;

  beforeAll(async () => {
    pool = gatewayPool(DB, 6);
    rest = createRestServer({ pool, securityDrainIntervalMs: 0, trustedProxies: [] });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, () => r()));
    base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
  }, 60_000);

  afterAll(async () => {
    if (rest) await new Promise<void>((r) => rest.close(() => r()));
    if (pool) await pool.end();
  }, 60_000);

  async function counts() {
    const [r] = await admin(DB, async (a) => (await a.query<{ cr: string; pv: string; tk: string; ro: string }>(
      `SELECT (SELECT count(*) FROM ledger.iam_change_requests) cr, (SELECT count(*) FROM ledger.approval_previews) pv,
              (SELECT count(*) FROM ledger.approval_tokens) tk, (SELECT count(*) FROM ledger.tenant_roles) ro`)).rows);
    return r!;
  }
  const iamPreview = (body: Record<string, unknown>) => http(base, 'POST', '/v1/previews/iam-change-set', { cookie: bk.cookie, body });
  async function commit(pv: { body: Record<string, unknown> }) {
    const tok = await mintToken(pool, owner, pv.body.preview_id as string);
    return http(base, 'POST', `/v1/iam/change-requests/${pv.body.change_request_id as string}/commit`,
      { cookie: bk.cookie, body: { approval_token_id: tok } });
  }
  const roleCreate = (spec: Record<string, unknown>) => iamPreview({ request_kind: 'ROLE_CREATE', spec: {
    base_pg_tier: 'TIER2_DRAFT', legacy_role_class: 'OPERATOR', scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', ...spec } });

  it('errors.ts: SQLSTATE 22001 maps to 422 VALIDATION_FAILED with a fixed detail (no type or relation text)', () => {
    const p = toProblemError({ code: '22001', message: 'value too long for type character varying(60)' });
    expect(p).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    expect(JSON.stringify(p.toProblem())).not.toMatch(/character varying|varying|\(60\)/);
  });

  it('IAM preview: a role name over 60 characters or a role code over 30 is refused with 422 and the field path', async () => {
    const before = await counts();
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ role_code: 'SYN_LN_A', role_name: 'N'.repeat(61) }, /spec\.role_name/],
      [{ role_code: 'SYN_LN_B', role_name: 'ש'.repeat(61) }, /spec\.role_name/],
      [{ role_code: 'SYN_LN_C', role_name: 'x'.repeat(5000) }, /spec\.role_name/],
      // any JSON type: the commit writes spec ->> 'role_name', the JSON text of an array or an object
      [{ role_code: 'SYN_LN_D', role_name: ['N'.repeat(59)] }, /spec\.role_name/],
      [{ role_code: 'SYN_LN_E', role_name: { a: 'N'.repeat(60) } }, /spec\.role_name/],
      [{ role_code: 'SYN_LN_F', role_name: 1e70 }, /spec\.role_name/],
      [{ role_code: `SYN_${'C'.repeat(27)}`, role_name: 'תפקיד סינתטי' }, /spec\.role_code/],
      [{ role_code: `SYN_${'C'.repeat(400)}`, role_name: 'תפקיד סינתטי' }, /spec\.role_code/],
    ];
    for (const [spec, field] of cases) {
      const r = await roleCreate(spec);
      expect(r.status, `${JSON.stringify(spec).slice(0, 120)} -> ${JSON.stringify(r.body)}`).toBe(422);
      expect(r.body.code).toBe('VALIDATION_FAILED');
      expect(String(r.body.detail)).toMatch(field);
      expect(JSON.stringify(r.body)).not.toMatch(/character varying|tenant_roles|relation|column/);
    }
    expect(await counts()).toEqual(before);   // no request, no preview, no token, no role
  });

  it('IAM: exactly 60 / 30 characters (Hebrew name) preview, approve and commit; ROLE_UPDATE with 61 is refused', async () => {
    const code = `SYN_${'D'.repeat(26)}`;
    expect(code).toHaveLength(30);
    const pv = await roleCreate({ role_code: code, role_name: 'ת'.repeat(60) });
    expect(pv.status, JSON.stringify(pv.body)).toBe(201);
    const cm = await commit(pv);
    expect(cm.status, JSON.stringify(cm.body)).toBe(200);
    const roleId = cm.body.target_role_id as string;
    const [row] = await admin(DB, async (a) => (await a.query<{ role_name: string; role_code: string }>(
      'SELECT role_name, role_code FROM ledger.tenant_roles WHERE id = $1', [roleId])).rows);
    expect(row).toEqual({ role_code: code, role_name: 'ת'.repeat(60) });

    const before = await counts();
    for (const name of ['N'.repeat(61), 'ש'.repeat(61)]) {
      const up = await iamPreview({ request_kind: 'ROLE_UPDATE', target_role_id: roleId, spec: { role_name: name } });
      expect(up.status, JSON.stringify(up.body)).toBe(422);
      expect(String(up.body.detail)).toMatch(/spec\.role_name/);
    }
    expect(await counts()).toEqual(before);
    const ok = await iamPreview({ request_kind: 'ROLE_UPDATE', target_role_id: roleId, spec: { role_name: 'ש'.repeat(59) + 'X' } });
    expect(ok.status, JSON.stringify(ok.body)).toBe(201);
    const cm2 = await commit(ok);
    expect(cm2.status, JSON.stringify(cm2.body)).toBe(200);
  });

  // ---------------------------------------------------------------------------------------------- class sweep
  type Def = { type: string; shape?: Record<string, z.ZodType>; innerType?: z.ZodType; element?: z.ZodType;
    options?: z.ZodType[]; entries?: Record<string, unknown>; values?: unknown[]; in?: z.ZodType; left?: z.ZodType;
    right?: z.ZodType };
  const defOf = (s: z.ZodType) => (s as unknown as { _zod: { def: Def } })._zod.def;
  const ok = (s: z.ZodType, v: unknown) => s.safeParse(v).success;
  const STRINGS = () => [randomUUID(), 'synthetic', '2026-01-15', '2026-01-15T10:00:00Z', 'SYN_CODE', 'syn@synthetic.example',
    'https://synthetic.example/x', 's3://synthetic/x', 'iam.request_change', '510000037', '12', 'A', '305', 'ILS', 'IL', '+972500000000', 'synthetic text value'];

  /** a value the schema accepts (best effort); optional keys are filled too, so more text fields reach the route */
  function sample(s: z.ZodType): unknown {
    const d = defOf(s);
    switch (d.type) {
      case 'object': return Object.fromEntries(Object.entries(d.shape!).map(([k, v]) => [k, sample(v)]));
      case 'optional': case 'nullable': case 'default': case 'prefault': case 'readonly': case 'nonoptional': case 'catch':
        return sample(d.innerType!);
      case 'pipe': return sample(d.in!);
      case 'array': {
        const one = sample(d.element!);
        for (const n of [1, 2, 3]) { const a = Array.from({ length: n }, () => one); if (ok(s, a)) return a; }
        return [one];
      }
      case 'record': return {};
      case 'enum': return Object.values(d.entries!)[0];
      case 'literal': return d.values![0];
      case 'boolean': return true;
      case 'number': return [1, 0, 100, 2026].find((v) => ok(s, v)) ?? 1;
      case 'bigint': return 1;
      case 'string': return STRINGS().find((v) => ok(s, v)) ?? 'synthetic';
      case 'union': {
        for (const o of d.options!) { const v = sample(o); if (ok(s, v)) return v; }
        return sample(d.options![0]!);
      }
      case 'intersection': return { ...(sample(d.left!) as object), ...(sample(d.right!) as object) };
      default: return 'synthetic';
    }
  }

  /** every path to a string leaf (arrays as index 0) */
  function stringPaths(s: z.ZodType, at: Array<string | number> = []): Array<Array<string | number>> {
    const d = defOf(s);
    switch (d.type) {
      case 'object': return Object.entries(d.shape!).flatMap(([k, v]) => stringPaths(v, [...at, k]));
      case 'optional': case 'nullable': case 'default': case 'prefault': case 'readonly': case 'nonoptional': case 'catch':
        return stringPaths(d.innerType!, at);
      case 'pipe': return stringPaths(d.in!, at);
      case 'array': return stringPaths(d.element!, [...at, 0]);
      case 'union': return d.options!.flatMap((o) => stringPaths(o, at));
      case 'string': case 'any': case 'unknown': return [at];
      default: return [];
    }
  }
  function setAt(o: unknown, p: Array<string | number>, v: unknown): unknown {
    const copy = structuredClone(o) as Record<string | number, unknown>;
    let cur = copy;
    for (let i = 0; i < p.length - 1; i++) {
      if (cur[p[i]!] === null || typeof cur[p[i]!] !== 'object') cur[p[i]!] = typeof p[i + 1] === 'number' ? [] : {};
      cur = cur[p[i]!] as Record<string | number, unknown>;
    }
    cur[p[p.length - 1]!] = v;
    return copy;
  }
  const getAt = (o: unknown, p: Array<string | number>) => p.reduce<unknown>((c, k) => (c as Record<string | number, unknown> | null)?.[k], o);

  it('every REST route that writes text: a value longer than any column never answers 5xx (schema 400 or database 422)', async () => {
    // its own tenant: the sweep's accepted writes (a money freeze, a notice) do not touch the other tests' tenant
    const B = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000045', deductionsFileNo: '910000041', legalName: 'חברה סינתטית ב בע"מ' });
    const bOwner = await createConsoleSession(DB, B, B.ownerId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
    // longer than the longest bounded text column of the schema (read, not assumed)
    const max = await admin(DB, async (a) => (await a.query<{ max: number }>(
      `SELECT max(character_maximum_length)::int AS max FROM information_schema.columns
        WHERE table_schema = 'ledger' AND character_maximum_length IS NOT NULL`)).rows[0]!.max);
    const LONG = 'X'.repeat(max + 50);
    const LONG_HE = 'ש'.repeat(max + 50);
    const routes = routesWithModules(ROUTE_MODULES).filter((r) => r.method !== 'GET');
    let sent = 0;
    let reached = 0;
    const routesReached = new Set<string>();
    const fails: string[] = [];
    for (const r of routes) {
      const urlPath = r.pattern.source.replace(/^\^/, '').replace(/\$$/, '')
        .replaceAll(`(${UUID})`, randomUUID()).replace(/\(([a-z_-]+)(\|[a-z_|-]+)?\)/g, '$1').replaceAll('\\/', '/');
      const params = (r.pattern.exec(urlPath) ?? []).slice(1);
      const schema = r.op.input as unknown as z.ZodType;
      const body0 = sample(schema);
      for (const p of stringPaths(schema)) {
        if (p.length === 0) continue;
        for (const long of [LONG, LONG_HE]) {
          const body = setAt(body0, p, long) as Record<string, unknown>;
          let input: Record<string, unknown> | null = null;
          try {
            input = r.input(params, new URLSearchParams(), body);
          } catch {
            input = null;
          }
          if (input && getAt(input, p) !== long) continue;   // a path parameter: the URL value wins
          const res = await http(base, r.method, urlPath, { cookie: bOwner.cookie, body, idem: randomUUID() });
          sent++;
          if (res.status >= 500) fails.push(`${r.method} ${urlPath} ${p.join('.')} -> ${res.status} ${JSON.stringify(res.body)}`);
          // schema-valid bodies whose over-long value reached the route's database function
          if (input && ok(schema, input)) {
            reached++;
            routesReached.add(`${r.method} ${r.pattern.source}`);
          }
        }
      }
    }
    expect(fails).toEqual([]);
    // the sweep is not vacuous: many requests, and schema-valid bodies with an over-long value reached the database
    expect(sent).toBeGreaterThanOrEqual(150);
    expect(reached).toBeGreaterThanOrEqual(30);
    expect(routesReached.size).toBeGreaterThanOrEqual(12);
  }, 600_000);

  it('an Idempotency-Key longer than its column (128) answers 4xx on a write route, never 5xx', async () => {
    const route = routesWithModules(ROUTE_MODULES).find((r) => r.op.name === 'ap_inbox_match')!;
    const body = sample(route.op.input as unknown as z.ZodType) as Record<string, unknown>;
    const send = (key: string) => http(base, 'POST', `/v1/ap-inbox/${randomUUID()}/match`,
      { bearer: A.ownerIntegrationKey, idem: key, body });
    const short = await send(randomUUID());
    expect(short.status, JSON.stringify(short.body)).toBeGreaterThanOrEqual(400);
    expect(short.status, JSON.stringify(short.body)).toBeLessThan(500);
    for (const key of ['K'.repeat(129), 'K'.repeat(5000)]) {
      const r = await send(key);
      expect(r.status, JSON.stringify(r.body)).toBeGreaterThanOrEqual(400);
      expect(r.status, JSON.stringify(r.body)).toBeLessThan(500);
    }
  });
});
