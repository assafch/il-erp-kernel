// BH-56: a second overlapping MAX_* scope limit for one user. POST /v1/previews/iam-change-set (USER_SCOPE_CHANGE)
// answered 201, the owner minted the approval, and POST /v1/iam/change-requests/{id}/commit answered HTTP 500 INTERNAL:
// the INSERT hit the exclusion constraint of 0190 (SQLSTATE 23P01) and src/layer5/errors.ts had no case for 23P01.
// Rule: the gateway error contract (src/layer5/errors.ts, spec 05 section 2, RFC 9457 problem details): a predictable
// client conflict is a 4xx, never a 500.
// Fix: (1) errors.ts maps 23P01 to 409 CONFLICT with a fixed detail (no constraint name, no row data);
//      (2) migration 0720: iam_preview_change_set refuses an add[] item that overlaps a stored limit of the same user and
//          kind (after the end[] items of the same spec) with 422 IAM_SCOPE_LIMIT_OVERLAP, before a preview is opened.
// Kept: every other mapping; a refused commit leaves the token unconsumed and the request PENDING; the commit stays the
// final word (two overlapping add[] items of ONE spec still pass the preview, tests/layer6-b/rbac.test.ts #22).
// Synthetic data only.
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createRestServer } from '../../src/layer5/rest.js';
import { toProblemError } from '../../src/layer5/errors.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { admin, type ConsoleSession, createConsoleSession, createUser, gatewayPool, http, LOOPBACK, seedL5Tenant,
  type L5Fixture } from '../layer5/l5-harness.js';
import { mintToken } from '../layer6/l6-harness.js';

const DB = 'il_erp_bh56_scope_overlap';
let A: L5Fixture;
let pool: Pool;
let rest: Server;
let base: string;
let owner: ConsoleSession;
let bk: ConsoleSession;

type Add = Record<string, unknown>;

async function q<T extends Record<string, unknown>>(sql: string, args: unknown[] = []): Promise<T[]> {
  return admin(DB, async (c) => (await c.query<T>(sql, args)).rows);
}

async function preview(user: string, spec: { add?: Add[]; end?: Add[] }) {
  return http(base, 'POST', '/v1/previews/iam-change-set', { cookie: bk.cookie, body: {
    request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: user, spec } });
}

/** preview -> owner mints in the console -> commit. Returns every status. */
async function change(user: string, spec: { add?: Add[]; end?: Add[] }) {
  const pv = await preview(user, spec);
  if (pv.status !== 201) return { pv, tok: undefined, cm: undefined };
  const tok = await mintToken(pool, owner, pv.body.preview_id as string);
  const cm = await http(base, 'POST', `/v1/iam/change-requests/${pv.body.change_request_id as string}/commit`,
    { cookie: bk.cookie, body: { approval_token_id: tok } });
  return { pv, tok, cm };
}

async function limitsOf(user: string) {
  return q<{ id: string; scope_kind: string; max_amount_agorot: string | null; eff_from: string; eff_to: string | null }>(
    `SELECT id, scope_kind, max_amount_agorot, effective_from::text eff_from, effective_to::text eff_to
       FROM ledger.user_scope_limits WHERE user_id = $1 ORDER BY created_at, id`, [user]);
}

async function counts() {
  const [r] = await q<{ cr: string; pv: string }>(
    `SELECT (SELECT count(*) FROM ledger.iam_change_requests) cr, (SELECT count(*) FROM ledger.approval_previews) pv`);
  return r!;
}

describe('BH-56: an overlapping scope limit is a 4xx, never a 500', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברה סינתטית בע"מ' });
    pool = gatewayPool(DB, 4);
    rest = createRestServer({ pool });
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

  it('errors.ts: SQLSTATE 23P01 maps to 409 CONFLICT with a fixed detail; the other mappings are unchanged', () => {
    const pgErr = Object.assign(new Error('conflicting key value violates exclusion constraint "ex_user_scope_limits_no_overlap"'), {
      code: '23P01', constraint: 'ex_user_scope_limits_no_overlap', table: 'user_scope_limits',
      detail: 'Key (tenant_id, user_id, scope_kind, daterange(...))=(00000000-0000-0000-0000-000000000001, ...) conflicts',
    });
    const p = toProblemError(pgErr);
    expect(p.status).toBe(409);
    expect(p.code).toBe('CONFLICT');
    const json = JSON.stringify(p.toProblem('urn:x'));
    expect(json).not.toMatch(/ex_user_scope|user_scope_limits|Key \(|00000000-0000/);
    // unchanged neighbours
    expect(toProblemError({ code: '23505', message: 'dup' })).toMatchObject({ status: 409, code: 'CONFLICT' });
    expect(toProblemError({ code: '23514', message: 'chk' })).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    expect(toProblemError({ code: '23502', message: 'nn' })).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    expect(toProblemError({ code: '40P01', message: 'dl' })).toMatchObject({ status: 503, code: 'RETRY_LATER' });
    expect(toProblemError({ code: 'P0001', message: 'SOME_CODE: x' })).toMatchObject({ status: 422, code: 'SOME_CODE' });
    expect(toProblemError({ code: '42501', message: 'x' })).toMatchObject({ status: 404, code: 'NOT_FOUND' });
    expect(toProblemError({ code: 'XX000', message: 'boom' })).toMatchObject({ status: 500, code: 'INTERNAL' });
  });

  it('commit: two overlapping add[] items of one spec -> 409 CONFLICT, no row data, token unconsumed, request PENDING', async () => {
    const u = await createUser(DB, { tenantId: A.tenantId }, 'OPERATOR', 'bhu1');
    const { pv, tok, cm } = await change(u, { add: [
      { scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 1_234_500, effective_from: '2020-01-01' },
      { scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 2_345_600, effective_from: '2020-06-01' }] });
    expect(pv.status).toBe(201);
    expect(cm!.status).toBe(409);
    expect(cm!.body).toMatchObject({ status: 409, code: 'CONFLICT' });
    const body = JSON.stringify(cm!.body);
    expect(body).not.toMatch(/ex_user_scope|user_scope_limits|daterange|1234500|2345600/);
    expect(body).not.toContain(u);
    expect(body).not.toContain(A.tenantId);
    const [t] = await q<{ consumed: boolean; revoked: boolean }>(
      `SELECT consumed_at IS NOT NULL consumed, revoked_at IS NOT NULL revoked FROM ledger.approval_tokens WHERE id = $1`, [tok]);
    expect(t).toEqual({ consumed: false, revoked: false });
    const [cr] = await q<{ status: string }>(`SELECT status FROM ledger.iam_change_requests WHERE id = $1`,
      [pv.body.change_request_id]);
    expect(cr!.status).toBe('PENDING');
    expect(await limitsOf(u)).toEqual([]);
  });

  it('preview: a second open MAX_* limit over a stored open one -> 422 before a preview or token exists (the r3 probe)', async () => {
    for (let i = 1; i <= 2; i++) {
      const u = await createUser(DB, { tenantId: A.tenantId }, 'OPERATOR', `bhp${i}`);
      const first = await change(u, { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 10_000 }] });
      expect(first.pv.status).toBe(201);
      expect(first.cm!.status).toBe(200);
      const before = await counts();
      const second = await preview(u, { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 20_000 }] });
      expect(second.status).toBe(422);
      expect(second.body).toMatchObject({ status: 422, code: 'IAM_SCOPE_LIMIT_OVERLAP' });
      expect(await counts()).toEqual(before);
      // a later start and a bounded range that still meets the open limit: refused as well
      const later = await preview(u, { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 20_000, effective_from: '2099-01-01' }] });
      expect(later.status).toBe(422);
      expect((await limitsOf(u)).length).toBe(1);
    }
    // an ALLOWED_DOC_TYPES limit is under the same constraint
    const u = await createUser(DB, { tenantId: A.tenantId }, 'OPERATOR', 'bhpd');
    expect((await change(u, { add: [{ scope_kind: 'ALLOWED_DOC_TYPES', allowed_values: ['305'] }] })).cm!.status).toBe(200);
    expect((await preview(u, { add: [{ scope_kind: 'ALLOWED_DOC_TYPES', allowed_values: ['320'] }] })).status).toBe(422);
  });

  it('no over-refusal: end+add in one spec, expired limit, other kind, other user, non-MAX kinds, malformed input', async () => {
    // end the stored limit and add its successor in ONE request
    const u = await createUser(DB, { tenantId: A.tenantId }, 'OPERATOR', 'bhok');
    const old = await change(u, { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 10_000, effective_from: '2020-01-01' }] });
    expect(old.cm!.status).toBe(200);
    const [oldRow] = await limitsOf(u);
    const repl = await change(u, { end: [{ id: oldRow!.id }], add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 30_000 }] });
    expect(repl.pv.status).toBe(201);
    expect(repl.cm!.status).toBe(200);
    const rows = await limitsOf(u);
    expect(rows.length).toBe(2);
    expect(rows[0]!.eff_to).not.toBeNull();
    expect(rows[1]!.eff_to).toBeNull();
    // the same, with an explicit end date the day before the successor starts
    const ex = await change(u, { end: [{ id: rows[1]!.id, effective_to: '2098-12-31' }],
      add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 40_000, effective_from: '2099-01-01' }] });
    expect(ex.pv.status).toBe(201);
    expect(ex.cm!.status).toBe(200);
    // an expired limit, then an open one
    const v = await createUser(DB, { tenantId: A.tenantId }, 'OPERATOR', 'bhex');
    expect((await change(v, { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 5_000,
      effective_from: '2020-01-01', effective_to: '2020-12-31' }] })).cm!.status).toBe(200);
    expect((await change(v, { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 6_000 }] })).cm!.status).toBe(200);
    // a different MAX_* kind of the same user
    expect((await change(v, { add: [{ scope_kind: 'MAX_JE_AGOROT', max_amount_agorot: 7_000 }] })).cm!.status).toBe(200);
    // a different user with the same kind
    const w = await createUser(DB, { tenantId: A.tenantId }, 'OPERATOR', 'bhot');
    expect((await change(w, { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 8_000 }] })).cm!.status).toBe(200);
    // two open WAREHOUSE rows (not under the exclusion constraint)
    expect((await change(w, { add: [{ scope_kind: 'WAREHOUSE', warehouse_id: A.pa.wh.main }] })).cm!.status).toBe(200);
    expect((await change(w, { add: [{ scope_kind: 'WAREHOUSE', warehouse_id: A.pa.wh.second }] })).cm!.status).toBe(200);
    // malformed dates and a non-uuid end id: the preview check adds no new 500 (the commit stays the final word)
    for (const spec of [
      { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 1, effective_from: 'not-a-date' }] },
      { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 1, effective_to: '2020-13-45' }] },
      { end: [{ id: 'not-a-uuid' }], add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 1 }] },
      { add: [{ scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 1, effective_from: '2030-01-01', effective_to: '2029-01-01' }] },
    ]) {
      const r = await preview(w, spec);
      expect(r.status, JSON.stringify(spec)).toBeLessThan(500);
    }
  });
});
