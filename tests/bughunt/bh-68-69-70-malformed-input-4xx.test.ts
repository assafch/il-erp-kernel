// BH-68, BH-69, BH-70 (bug hunt round 4): malformed input reached the database and the gateway answered HTTP 500.
//
// BH-68: POST /v1/previews/iam-change-set (USER_SCOPE_CHANGE) accepted an add[] item with effective_from '2026-02-30'
//        (or month 13, or 'not-a-date', or a bad effective_to) and answered 201. The owner minted the approval and the
//        commit answered 500 (SQLSTATE 22008 / 22007). A non-numeric amount, a null scope_kind or a bad uuid also passed
//        the preview and failed only at the commit, with details that named internal relations and columns.
// BH-69: the privacy and cash-flow routes took any YYYY-MM-DD shape (regex only): 2026-02-30 reached a ::date cast and
//        the gateway answered 500 (SQLSTATE 22008). Example: GET /v1/treasury/cashflow/actuals?from=2026-02-30&to=...
// BH-70: POST /v1/treasury/supplier-bank-changes/<unknown id>/approve answered 500: the function raised
//        R3_SBCR_NOT_PENDING with SQLSTATE 55000, which src/layer5/errors.ts does not map (and must not map as a class:
//        Ring 3 raises 55000 for many state errors that its own tests assert).
// Rule: the gateway error contract (src/layer5/errors.ts, RFC 9457): malformed input is a 4xx, never a 500. The IAM
// preview is what the owner approves, so it refuses a change that cannot commit.
// Fix: errors.ts maps 22007/22008 to 422 (safety net) and 23503 to 422 with a fixed detail (an unknown warehouse or
// supplier in a scope limit is checked only at the commit); one shared calendar-date validator (src/layer5/iso-date.ts) in
// every route schema that takes a date; migration 0740 validates every field of each scope-limit row in the preview
// (422 with a field path); migration 0741 answers 404 for an unknown bank change request and 409 for one that is not
// pending (preview and approve).
// Kept: the 23P01 -> 409 mapping of BH-56 and every other mapping; the commit stays the final word for what the preview
// does not check (discriminator, overlap inside one spec, unknown warehouse: tests/layer6-b/rbac.test.ts #22).
// Synthetic data only.
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import type { Pool } from 'pg';
import type { z } from 'zod';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { toProblemError } from '../../src/layer5/errors.js';
import { type Operation, OPERATIONS } from '../../src/layer5/operations.js';
import { UUID } from '../../src/layer5/route-kit.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createRestServer, routesWithModules } from '../../src/layer5/rest.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { withR3 } from '../ring3/db-harness.js';
import { admin, type ConsoleSession, createConsoleSession, createUser, gatewayPool, http, LOOPBACK, seedL5Tenant,
  type L5Fixture } from '../layer5/l5-harness.js';
import { mintToken } from '../layer6/l6-harness.js';

const DB = 'il_erp_bh68_70_malformed';
let A: L5Fixture;
let pool: Pool;
let rest: Server;
let base: string;
let owner: ConsoleSession;
let bk: ConsoleSession;

async function q<T extends Record<string, unknown>>(sql: string, args: unknown[] = []): Promise<T[]> {
  return admin(DB, async (c) => (await c.query<T>(sql, args)).rows);
}

// ------------------------------------------------------------------------------------------------ zod schema walk
type Leaf = { path: string; schema: z.ZodType };
interface Def { type: string; shape?: Record<string, z.ZodType>; innerType?: z.ZodType; element?: z.ZodType;
  options?: z.ZodType[]; valueType?: z.ZodType; in?: z.ZodType; out?: z.ZodType }
const defOf = (s: z.ZodType) => (s as unknown as { _zod: { def: Def } })._zod.def;

/** every leaf schema under `s`, with a dotted path (array elements as [], union members merged) */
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
/** a leaf that takes a date or a date-time and refuses non-date strings (short and long: free text has a min length) */
const dateLike = (s: z.ZodType) => (ok(s, '2026-02-28') || ok(s, '2026-02-28T10:00:00Z'))
  && !ok(s, 'not-a-date') && !ok(s, 'this text is certainly not a date');
const IMPOSSIBLE = ['2026-02-30', '2026-13-01', '2025-02-29', '2026-04-31', '0000-01-01', '2026-00-10', '2026-01-00'];
const IMPOSSIBLE_TS = IMPOSSIBLE.map((d) => `${d}T10:00:00Z`);

const ALL_OPS: Operation[] = [
  ...Object.values(OPERATIONS) as Operation[],
  ...ROUTE_MODULES.flatMap((m) => Object.values(m.operations)),
];

function dateLeaves(op: Operation): Leaf[] {
  return leaves(op.input as unknown as z.ZodType).filter((l) => dateLike(l.schema));
}

describe('BH-68 / BH-69 / BH-70: malformed input is a 4xx, never a 500', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברה סינתטית בע"מ' });
    pool = gatewayPool(DB, 6);
    rest = createRestServer({ pool, securityDrainIntervalMs: 0 });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, () => r()));
    base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
    owner = await createConsoleSession(DB, A, A.ownerId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
    const bkId = await createUser(DB, { tenantId: A.tenantId }, 'BOOKKEEPER', 'bhbk');
    bk = await createConsoleSession(DB, A, bkId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
  }, 240_000);

  afterAll(async () => {
    if (rest) await new Promise<void>((r) => rest.close(() => r()));
    if (pool) await pool.end();
    await dropTestDatabase(DB);
  }, 60_000);

  // ---------------------------------------------------------------------------------------------- errors.ts
  it('errors.ts: SQLSTATE 22007 / 22008 map to 422 VALIDATION_FAILED; the neighbouring mappings are unchanged', () => {
    expect(toProblemError({ code: '22008', message: 'date/time field value out of range: "2026-02-30"' }))
      .toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    expect(toProblemError({ code: '22007', message: 'invalid input syntax for type date: "not-a-date"' }))
      .toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    expect(toProblemError({ code: '22P02', message: 'bad' })).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    expect(toProblemError({ code: '22003', message: 'big' })).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    const fk = toProblemError({ code: '23503', message: 'insert or update on table "user_scope_limits" violates foreign key constraint "x_fkey"' });
    expect(fk).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    expect(JSON.stringify(fk.toProblem())).not.toMatch(/user_scope_limits|_fkey/);
    expect(toProblemError({ code: '23P01', message: 'x' })).toMatchObject({ status: 409, code: 'CONFLICT' });
    expect(toProblemError({ code: '23505', message: 'dup' })).toMatchObject({ status: 409, code: 'CONFLICT' });
    expect(toProblemError({ code: 'P0002', message: 'NOT_FOUND: x' })).toMatchObject({ status: 404, code: 'NOT_FOUND' });
    expect(toProblemError({ code: 'L5409', message: 'SOME_STATE: x' })).toMatchObject({ status: 409, code: 'SOME_STATE' });
    expect(toProblemError({ code: 'XX000', message: 'boom' })).toMatchObject({ status: 500, code: 'INTERNAL' });
  });

  // ---------------------------------------------------------------------------------------------- BH-69 schemas
  it('BH-69: every route schema that takes a date or a date-time refuses an impossible calendar date', () => {
    const found: string[] = [];
    for (const op of ALL_OPS) {
      for (const l of dateLeaves(op)) {
        found.push(`${op.name}.${l.path}`);
        for (const v of [...IMPOSSIBLE, ...IMPOSSIBLE_TS]) expect(ok(l.schema, v), `${op.name}.${l.path} = ${v}`).toBe(false);
      }
      // every operation whose database function takes a date or a timestamptz has a date leaf in its schema
      // (export_pcn874_file derives valid month bounds server-side from a strict YYYYMM code)
      if (op.argTypes.some((t) => t === 'date' || t === 'timestamptz') && op.name !== 'export_pcn874_file') {
        expect(dateLeaves(op).length, `${op.name} passes a date to ${op.proc} but its schema has no date field`).toBeGreaterThan(0);
      }
    }
    // the fields of the round-4 report are among them
    for (const f of ['privacy_read_cashflow_actuals.from', 'privacy_read_cashflow_actuals.to', 'privacy_read_cashflow_forecast.from',
      'privacy_officer_appoint.appointed_at', 'privacy_officer_end.ended_at', 'privacy_dbdef_publish.effective_from',
      'privacy_subprocessor_report.received_at', 'privacy_audit_cycle_record.completed_at', 'privacy_audit_cycle_record.next_due_at',
      'privacy_audit_cycle_alerts.as_of', 'l6d_kms_preview.change.protects_until']) {
      expect(found).toContain(f);
    }
    // real dates still pass
    const cf = ALL_OPS.find((o) => o.name === 'privacy_read_cashflow_actuals')!;
    expect(ok(cf.input as unknown as z.ZodType, { from: '2024-02-29', to: '2026-12-31' })).toBe(true);
  });

  // ---------------------------------------------------------------------------------------------- BH-69 HTTP
  it('BH-69: an impossible date sent to every route that takes a top-level date answers 400/422, never 5xx', async () => {
    const routes = routesWithModules(ROUTE_MODULES);
    let sent = 0;
    for (const r of routes) {
      const fields = dateLeaves(r.op).filter((l) => !l.path.includes('.') && !l.path.includes('['));
      if (fields.length === 0) continue;
      const path = r.pattern.source.replace(/^\^/, '').replace(/\$$/, '')
        .replaceAll(`(${UUID})`, randomUUID()).replace(/\(([a-z_-]+)(\|[a-z_|-]+)?\)/g, '$1').replaceAll('\\/', '/');
      for (const f of fields) {
        const isTs = ok(f.schema, '2026-02-28T10:00:00Z');
        for (const v of isTs ? ['2026-02-30T10:00:00Z', '2026-13-01T10:00:00Z', '0000-01-01T00:00:00Z'] : ['2026-02-30', '2026-13-01', '0000-01-01']) {
          const res = r.method === 'GET'
            ? await http(base, 'GET', `${path}?${f.path}=${v}`, { cookie: owner.cookie })
            : await http(base, r.method, path, { cookie: owner.cookie, body: { [f.path]: v } });
          sent++;
          expect([400, 422], `${r.method} ${path} ${f.path}=${v}: ${JSON.stringify(res.body)}`).toContain(res.status);
          const errs = (res.body.errors ?? []) as Array<{ path: string }>;
          expect(errs.map((e) => e.path), `${r.method} ${path} ${f.path}=${v}`).toContain(f.path);
        }
      }
    }
    expect(sent).toBeGreaterThanOrEqual(30);
  });

  it('BH-69: the exact round-4 requests (full bodies, only the date is wrong) answer 400 with the date field named', async () => {
    const att = randomUUID();
    const cases: Array<[string, string, Record<string, unknown> | undefined, string]> = [
      ['GET', '/v1/treasury/cashflow/actuals?from=2026-02-30&to=2026-06-01', undefined, 'from'],
      ['GET', '/v1/treasury/cashflow/actuals?from=2026-01-01&to=2026-13-01', undefined, 'to'],
      ['GET', '/v1/treasury/cashflow/forecast?from=2026-02-30&to=2026-06-01', undefined, 'from'],
      ['POST', '/v1/privacy/officers', { full_name: 'ממונה סינתטי', email: 'dpo@synthetic.example', is_external: true,
        appointed_at: '2026-02-30' }, 'appointed_at'],
      ['POST', `/v1/privacy/officers/${randomUUID()}/end`, { ended_at: '2026-13-01' }, 'ended_at'],
      ['POST', '/v1/privacy/database-definitions', { security_level: 'MEDIUM', purposes_he: 'מטרה סינתטית',
        data_categories: ['קטגוריה'], legal_bases_he: 'בסיס סינתטי', retention_policy: {}, risk_summary_he: 'סיכון סינתטי',
        effective_from: '2026-02-30', pdf_storage_uri: 's3://synthetic/dbdef.pdf' }, 'effective_from'],
      ['POST', `/v1/privacy/subprocessors/${randomUUID()}/report`, { received_at: '2026-02-30' }, 'received_at'],
      ['POST', '/v1/privacy/audit-cycles', { cycle_kind: 'PERIODIC_AUDIT_24M', auditor_firm_name: 'משרד סינתטי',
        completed_at: '2026-02-30', report_attachment_id: att }, 'completed_at'],
      ['POST', '/v1/privacy/audit-cycles', { cycle_kind: 'PERIODIC_AUDIT_24M', auditor_firm_name: 'משרד סינתטי',
        completed_at: '2026-01-15', report_attachment_id: att, next_due_at: '2026-13-01' }, 'next_due_at'],
      ['GET', '/v1/privacy/audit-cycles/alerts?as_of=2026-02-30', undefined, 'as_of'],
    ];
    for (const [m, p, b, field] of cases) {
      const r = await http(base, m, p, { cookie: owner.cookie, body: b });
      expect(r.status, `${m} ${p}: ${JSON.stringify(r.body)}`).toBe(400);
      expect(r.body).toMatchObject({ code: 'VALIDATION_FAILED' });
      expect((r.body.errors as Array<{ path: string }>).map((e) => e.path)).toEqual([field]);
    }
    // the nested KMS date (protects_until) is refused the same way
    const kms = await http(base, 'POST', '/v1/previews/kms-key-change', { cookie: owner.cookie, body: { change: {
      op: 'PROVISION', key_purpose: 'AP_INBOX_FILES', kms_provider: 'LOCAL_HSM_PKCS11', kms_key_ref: 'synthetic/key/1',
      protects_until: '2026-02-30' } } });
    expect([400, 422], JSON.stringify(kms.body)).toContain(kms.status);
    // a real date still reaches the database and is answered
    const okr = await http(base, 'GET', '/v1/treasury/cashflow/actuals?from=2024-02-29&to=2026-06-01', { cookie: owner.cookie });
    expect(okr.status, JSON.stringify(okr.body)).toBe(200);
  });

  // ---------------------------------------------------------------------------------------------- BH-68
  async function preview(user: string, spec: unknown) {
    return http(base, 'POST', '/v1/previews/iam-change-set', { cookie: bk.cookie, body: {
      request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: user, spec } });
  }
  async function counts() {
    const [r] = await q<{ cr: string; pv: string; tk: string }>(
      `SELECT (SELECT count(*) FROM ledger.iam_change_requests) cr, (SELECT count(*) FROM ledger.approval_previews) pv,
              (SELECT count(*) FROM ledger.approval_tokens) tk`);
    return r!;
  }

  it('BH-68: the IAM preview refuses a scope-limit row that cannot commit, with 422 and the field path', async () => {
    const u = await createUser(DB, { tenantId: A.tenantId }, 'OPERATOR', 'bh68u');
    const M = { scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 1_000 };
    const cases: Array<[unknown, RegExp]> = [
      [{ add: [{ ...M, effective_from: '2026-02-30' }] }, /add\[0\]\.effective_from/],
      [{ add: [{ ...M, effective_from: '2026-13-01' }] }, /add\[0\]\.effective_from/],
      [{ add: [{ ...M, effective_from: 'not-a-date' }] }, /add\[0\]\.effective_from/],
      [{ add: [{ ...M, effective_from: 'today' }] }, /add\[0\]\.effective_from/],
      [{ add: [{ ...M, effective_from: 20260101 }] }, /add\[0\]\.effective_from/],
      [{ add: [{ ...M, effective_to: '2026-02-30' }] }, /add\[0\]\.effective_to/],
      [{ add: [{ ...M, effective_to: '0000-01-01' }] }, /add\[0\]\.effective_to/],
      [{ add: [{ ...M, effective_from: '2030-01-01', effective_to: '2029-12-31' }] }, /add\[0\]\.effective_to/],
      [{ add: [{ ...M, effective_to: '2001-01-01' }] }, /add\[0\]\.effective_to/],   // before the default start (today)
      [{ add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 'abc' }] }, /add\[0\]\.max_amount_agorot/],
      [{ add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: '1000' }] }, /add\[0\]\.max_amount_agorot/],
      [{ add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 10.5 }] }, /add\[0\]\.max_amount_agorot/],
      [{ add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: -1 }] }, /add\[0\]\.max_amount_agorot/],
      [{ add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 1e19 }] }, /add\[0\]\.max_amount_agorot/],
      [{ add: [{ scope_kind: null, max_amount_agorot: 1 }] }, /add\[0\]\.scope_kind/],
      [{ add: [{ max_amount_agorot: 1 }] }, /add\[0\]\.scope_kind/],
      [{ add: [{ scope_kind: 'MAX_SOMETHING', max_amount_agorot: 1 }] }, /add\[0\]\.scope_kind/],
      [{ add: [M, { scope_kind: 'WAREHOUSE', warehouse_id: 'not-a-uuid' }] }, /add\[1\]\.warehouse_id/],
      [{ add: [{ scope_kind: 'BRANCH', branch_id: 12 }] }, /add\[0\]\.branch_id/],
      [{ add: [{ scope_kind: 'COUNTERPARTY_CUSTOMER', customer_id: 'x' }] }, /add\[0\]\.customer_id/],
      [{ add: [{ scope_kind: 'COUNTERPARTY_SUPPLIER', supplier_id: '0000' }] }, /add\[0\]\.supplier_id/],
      [{ add: [{ scope_kind: 'ALLOWED_DOC_TYPES', allowed_values: '305' }] }, /add\[0\]\.allowed_values/],
      [{ add: [{ scope_kind: 'ALLOWED_DOC_TYPES', allowed_values: [['305']] }] }, /add\[0\]\.allowed_values/],
      [{ add: [{ scope_kind: 'ALLOWED_DOC_TYPES', allowed_values: [null] }] }, /add\[0\]\.allowed_values/],
      [{ add: 'x' }, /spec\.add/],
      [{ add: { scope_kind: 'MAX_DOC_AGOROT' } }, /spec\.add/],
      [{ end: [{ id: 'not-a-uuid' }] }, /end\[0\]\.id/],
      [{ end: [{ id: randomUUID(), effective_to: '2026-02-30' }] }, /end\[0\]\.effective_to/],
      [{ end: 'x', add: [M] }, /spec\.end/],
    ];
    for (const [spec, field] of cases) {
      const before = await counts();
      const r = await preview(u, spec);
      expect(r.status, `${JSON.stringify(spec)} -> ${JSON.stringify(r.body)}`).toBe(422);
      expect(r.body.code, JSON.stringify(spec)).toBe('VALIDATION_FAILED');
      expect(String(r.body.detail), JSON.stringify(spec)).toMatch(field);
      expect(JSON.stringify(r.body)).not.toMatch(/user_scope_limits|relation|column|constraint|chk_|ex_user/);
      expect(await counts(), JSON.stringify(spec)).toEqual(before);   // no request, no preview, no token
    }
  });

  it('BH-68: the round-4 flow (preview -> owner mint -> commit) never reaches a 500; valid specs still commit', async () => {
    const u = await createUser(DB, { tenantId: A.tenantId }, 'OPERATOR', 'bh68f');
    for (const bad of [{ effective_from: '2026-02-30' }, { effective_from: '2026-13-01' }, { effective_to: '2026-02-30' },
      { effective_from: 'not-a-date' }]) {
      const pv = await preview(u, { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 1_000, ...bad }] });
      expect(pv.status, JSON.stringify(pv.body)).toBe(422);
    }
    // controls: a leap day, an explicit closed range, open-ended rows of several kinds, an end[] of a stored row
    const commitId = async (spec: unknown) => {
      const pv = await preview(u, spec);
      expect(pv.status, JSON.stringify(pv.body)).toBe(201);
      const tok = await mintToken(pool, owner, pv.body.preview_id as string);
      const cm = await http(base, 'POST', `/v1/iam/change-requests/${pv.body.change_request_id as string}/commit`,
        { cookie: bk.cookie, body: { approval_token_id: tok } });
      expect(cm.status, JSON.stringify(cm.body)).toBe(200);
      return cm.status;
    };
    const commit = commitId;
    await commit({ add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 1_000, effective_from: '2024-02-29', effective_to: '2024-12-31' }] });
    await commit({ add: [{ scope_kind: 'MAX_JE_AGOROT', max_amount_agorot: 0, effective_from: '2020-01-01' },
      { scope_kind: 'ALLOWED_DOC_TYPES', allowed_values: ['305', 320], effective_to: null },
      { scope_kind: 'WAREHOUSE', warehouse_id: A.pa.wh.main }] });
    const [je] = await q<{ id: string }>(`SELECT id FROM ledger.user_scope_limits WHERE user_id = $1 AND scope_kind = 'MAX_JE_AGOROT'`, [u]);
    await commit({ end: [{ id: je!.id }] });
    // a well-formed row that names a branch / warehouse / customer / supplier not in this tenant passes the preview
    // (rbac #22 keeps that for the commit) and the commit answers a 4xx with no relation or constraint name
    for (const add of [{ scope_kind: 'WAREHOUSE', warehouse_id: randomUUID() }, { scope_kind: 'BRANCH', branch_id: randomUUID() },
      { scope_kind: 'COUNTERPARTY_CUSTOMER', customer_id: randomUUID() }, { scope_kind: 'COUNTERPARTY_SUPPLIER', supplier_id: randomUUID() }]) {
      const pv = await preview(u, { add: [add] });
      expect(pv.status, JSON.stringify(pv.body)).toBe(201);
      const tok = await mintToken(pool, owner, pv.body.preview_id as string);
      const cm = await http(base, 'POST', `/v1/iam/change-requests/${pv.body.change_request_id as string}/commit`,
        { cookie: bk.cookie, body: { approval_token_id: tok } });
      expect(cm.status, `${JSON.stringify(add)} -> ${JSON.stringify(cm.body)}`).toBeGreaterThanOrEqual(400);
      expect(cm.status, `${JSON.stringify(add)} -> ${JSON.stringify(cm.body)}`).toBeLessThan(500);
      expect(JSON.stringify(cm.body)).not.toMatch(/user_scope_limits|relation|constraint|_fkey|Key \(/);
    }
    // refused at the preview (each would fail at the commit): an end[] id that is not a limit of this user; ending a
    // limit without an end date when its start is after the default end (yesterday, 0740); ending it with an explicit
    // end before its start; extending an ended limit.
    // BH-96: the start is pinned (a fixed far-future date), not today: the default end is CURRENT_DATE - 1 at preview
    // time, so a limit that starts "today" flipped to 201 when the day changed between the commit and the preview.
    const pinned = await commitId({ add: [{ scope_kind: 'MAX_PAYMENT_RUN_AGOROT', max_amount_agorot: 5, effective_from: '2090-01-01' }] });
    const [run] = await q<{ id: string; f: string }>(
      `SELECT id, effective_from::text f FROM ledger.user_scope_limits WHERE user_id = $1 AND scope_kind = 'MAX_PAYMENT_RUN_AGOROT'`, [u]);
    expect(pinned).toBe(200);
    expect(run!.f).toBe('2090-01-01');
    const [ended] = await q<{ id: string }>(`SELECT id FROM ledger.user_scope_limits WHERE user_id = $1 AND scope_kind = 'MAX_DOC_AGOROT'`, [u]);
    for (const [spec, field] of [
      [{ end: [{ id: randomUUID() }] }, /end\[0\]\.id/],
      [{ end: [{ id: run!.id }] }, /end\[0\]\.effective_to/],
      [{ end: [{ id: run!.id, effective_to: '2001-01-01' }] }, /end\[0\]\.effective_to/],
      [{ end: [{ id: ended!.id, effective_to: '2099-01-01' }] }, /end\[0\]/],
    ] as Array<[unknown, RegExp]>) {
      const r = await preview(u, spec);
      expect(r.status, `${JSON.stringify(spec)} -> ${JSON.stringify(r.body)}`).toBe(422);
      expect(String(r.body.detail)).toMatch(field);
    }
  });

  // ---------------------------------------------------------------------------------------------- BH-70
  it('BH-70: supplier bank change preview / approve: unknown id -> 404, not pending -> 409, never 500', async () => {
    const approve = (id: string, tok = randomUUID()) => http(base, 'POST', `/v1/treasury/supplier-bank-changes/${id}/approve`,
      { cookie: owner.cookie, body: { approval_token_id: tok } });
    const pvw = (id: string) => http(base, 'POST', '/v1/previews/supplier-bank-change', { cookie: owner.cookie, body: { request_id: id } });
    // the round-4 request: an unknown id
    for (const r of [await approve(randomUUID()), await pvw(randomUUID())]) {
      expect(r.status, JSON.stringify(r.body)).toBe(404);
      expect(r.body).toMatchObject({ code: 'NOT_FOUND' });
    }
    // a request of the tenant that is no longer pending (rejected on the Ring 3 path)
    const newReq = (acct: string) => withR3(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) =>
      (await c.query<{ id: string }>(`SELECT ledger.request_supplier_bank_change($1,$2,'12','600',$3,NULL,NULL,'אימות טלפוני סינתטי') id`,
        [A.tenantId, A.suppliers.local1, acct])).rows[0]!.id);
    const rejected = await newReq(A.validAccounts12[2]!);
    await withR3(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3, (c) =>
      c.query(`SELECT ledger.reject_supplier_bank_change($1,$2,'דחייה סינתטית')`, [A.tenantId, rejected]));
    expect((await q<{ status: string }>(`SELECT status FROM ledger.supplier_bank_change_requests WHERE id = $1`, [rejected]))[0]!.status)
      .toBe('REJECTED');
    for (const r of [await approve(rejected), await pvw(rejected)]) {
      expect(r.status, JSON.stringify(r.body)).toBe(409);
      expect(r.body).toMatchObject({ code: 'R3_SBCR_NOT_PENDING' });
    }
    // a pending request still opens its preview (201); the supplier is unchanged by the refusals
    const pending = await newReq(A.validAccounts12[3]!);
    const ok201 = await pvw(pending);
    expect(ok201.status, JSON.stringify(ok201.body)).toBe(201);
    // a request of another tenant is a 404, the same as an unknown id
    const B = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000045', deductionsFileNo: '910000041', legalName: 'חברה סינתטית ב בע"מ' });
    const bOwner = await createConsoleSession(DB, B, B.ownerId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
    const cross = await http(base, 'POST', `/v1/treasury/supplier-bank-changes/${rejected}/approve`,
      { cookie: bOwner.cookie, body: { approval_token_id: randomUUID() } });
    expect(cross.status, JSON.stringify(cross.body)).toBe(404);
  });
});
