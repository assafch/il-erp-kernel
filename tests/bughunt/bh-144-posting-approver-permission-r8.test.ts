// BH-144 (migration 0980): the approver of a posting approval holds the permission that the preview of that action guards with.
//   SHAAM_DECISION       docs.finalize_invoice      (ledger.shaam_decision_approval_preview)
//   POST_STOCK_COUNT     inventory.post_stock       (ledger.stock_count_approval_preview)
//   POST_PERIODIC_CLOSE  inventory.post_valuation   (ledger.periodic_close_approval_preview)
// Before 0980 no permission_catalog row listed these three action types, so ledger._approval_approver_permitted (0240)
// returned true for any approver: an active BOOKKEEPER-class console user whose role held no grant could mint the token, and
// a token stayed usable after a grant of its approver was removed outside a change set (a lane B change set already revokes
// the open tokens of the users it changes). Now the mint trigger and the consume step refuse such an approver
// with APPROVAL_PERMISSION_DENIED (L5403), as for POST_IMPORT_VAT (customs.post_declaration).
// Also checked: an approver who holds the permission passes; a solo OWNER previews, approves and runs all three; the BH-138
// rules (self approval, deactivated approver) still hold for the decision token.
// The approvers get their grants through the real lane B path (IAM change sets: a custom BOOKKEEPER-class role, then a
// USER_ROLE_CHANGE). Only the consume-time test removes grants outside a change set (TEST SETUP: the lane B trigger is off
// inside one admin transaction, as in bh-104-110), because a change set would revoke the tokens first.
// 100% synthetic data. Each test seeds its own tenant and builds its own inputs. Fixed dates inside the seeded fiscal years.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Client, Pool } from 'pg';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import { createFreshTestDatabase, dropTestDatabase, withR3 } from '../ring4/db-harness.js';
import { doc, newItem, type PackAFixture, s4, seedPackA } from '../ring4/pack-a-harness.js';
import { adminTx } from '../ring4/pack-b-harness.js';
import { admin, call, consoleCred, type ConsoleSession, createApiKey, createConsoleSession, createUser, gatewayPool, mintToken }
  from '../layer6/l6-harness.js';
import { ilId } from '../helpers/il-id.js';
import { inRequest, type Key, refusal } from './bhfix5-harness.js';

const DB = 'il_erp_bh144_test';
const ENV = 'SANDBOX' as const;
const OPS = RBAC_MODULE.operations;

type Action = 'SHAAM_DECISION' | 'POST_STOCK_COUNT' | 'POST_PERIODIC_CLOSE';
const ACTIONS: Action[] = ['SHAAM_DECISION', 'POST_STOCK_COUNT', 'POST_PERIODIC_CLOSE'];
const MAPPED: Record<Action, string> = {
  SHAAM_DECISION: 'docs.finalize_invoice',
  POST_STOCK_COUNT: 'inventory.post_stock',
  POST_PERIODIC_CLOSE: 'inventory.post_valuation',
};
const ALL_MAPPED = Object.values(MAPPED);

interface T {
  P: PackAFixture;
  tenantId: string;
  ownerId: string;
  key: Key;                    // the OWNER's INTEGRATION TIER3 key: the requester of every preview and the acting user
  solo: boolean;
}
let pool: Pool;

const q = <R = Record<string, unknown>>(sql: string, args: unknown[] = []) => admin(DB, async (c) => (await c.query(sql, args)).rows as R[]);
const asT3 = <R>(t: T, fn: (c: Client) => Promise<R>) => inRequest(DB, t.key, 'il_erp_tier3_post', fn);
const t2 = <R>(t: T, fn: (c: Client) => Promise<R>) => withR3(DB, 'il_erp_tier2_draft', t.tenantId, null, fn);

let seq = 0;
const vat = () => ilId(`5144${String(++seq).padStart(4, '0')}`);
const ded = () => ilId(`9144${String(++seq).padStart(4, '0')}`);

/** A PERIODIC inventory tenant (pack A). SOLO: made solo inside an admin transaction (test setup, as in bh-104-110 / bh-138). */
async function tenant(solo = false): Promise<T> {
  const P = await seedPackA(DB, { environment: ENV, vatId: vat(), deductionsFileNo: ded(), legalName: `אישור סינתטי ${seq} בע"מ` },
    { inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERIODIC' });
  if (solo) {
    await adminTx(DB, P.tenantId, async (c) => {
      await c.query(`ALTER TABLE ledger.tenants DISABLE TRIGGER USER`);
      await c.query(`UPDATE ledger.tenants SET solo_owner_mode = true WHERE id = $1`, [P.tenantId]);
      await c.query(`ALTER TABLE ledger.tenants ENABLE TRIGGER USER`);
    });
    await adminTx(DB, P.tenantId, (c) => c.query(`UPDATE ledger.users SET is_active = false WHERE tenant_id = $1 AND id = $2`,
      [P.tenantId, P.u3Id]));
  }
  const key = await createApiKey(DB, { tenantId: P.tenantId, env: ENV }, P.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  return { P, tenantId: P.tenantId, ownerId: P.ownerId, key, solo };
}

const session = (t: T, userId: string, stepup = false) =>
  createConsoleSession(DB, { tenantId: t.tenantId, env: ENV }, userId, stepup ? { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' } : { mfa: 'WEBAUTHN' });

// ---------------------------------------------------------------- lane B: grants change only through IAM change sets
/** One change set: a system BOOKKEEPER requests in the console, the OWNER approves, the BOOKKEEPER commits. */
async function iamChange(t: T, input: Record<string, unknown>) {
  const bk = await session(t, await createUser(DB, { tenantId: t.tenantId }, 'BOOKKEEPER', 'iamrq'), true);
  const owner = await session(t, t.ownerId, true);
  const pv = (await call(pool, consoleCred(bk), 'CONSOLE', OPS.iam_change_set_preview!, input)).body as Record<string, string>;
  const tok = await mintToken(pool, owner, pv.preview_id!);
  const r = (await call(pool, consoleCred(bk), 'CONSOLE', OPS.iam_change_set_commit!, {
    change_request_id: pv.change_request_id, approval_token_id: tok })).body as Record<string, unknown>;
  expect(JSON.stringify(r)).not.toMatch(/"code"/);
}
const roleId = async (t: T, code: string) =>
  (await q<{ id: string }>(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = $2`, [t.tenantId, code]))[0]!.id;

/** A custom BOOKKEEPER-class role (TIER3_POST) with exactly these permissions. */
async function role(t: T, code: string, permissions: string[]) {
  await iamChange(t, { request_kind: 'ROLE_CREATE', spec: {
    role_code: code, role_name: `תפקיד סינתטי ${code}`, base_pg_tier: 'TIER3_POST', legacy_role_class: 'BOOKKEEPER',
    scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions } });
}
async function assign(t: T, userId: string, code: string) {
  await iamChange(t, { request_kind: 'USER_ROLE_CHANGE', target_role_id: await roleId(t, code), beneficiary_user_id: userId, spec: {} });
}
const granted = async (t: T, userId: string) => (await q<{ p: string }>(
  `SELECT p.permission_code p FROM ledger.users u JOIN ledger.tenant_role_permissions p
       ON p.tenant_id = u.tenant_id AND p.tenant_role_id = u.tenant_role_id
    WHERE u.tenant_id = $1 AND u.id = $2 ORDER BY 1`, [t.tenantId, userId])).map((r) => r.p);

// ---------------------------------------------------------------- the three targets and their previews
let countSeq = 0;
/** A stock count of a fresh item (10 in, 8 counted), LOCKED_FOR_REVIEW and verified by the OWNER (the counter is OPERATOR). */
async function lockedCount(t: T): Promise<string> {
  const { P } = t;
  const item = await newItem(DB, P);
  await doc(DB, P, { type: '800', date: '2026-01-05', lines: [{ item, qty: 10, price: 1_000, wh: P.pa.wh.main }] });
  const id = await t2(t, async (x) => (await x.query<{ id: string }>(
    `INSERT INTO ledger.stock_counts (tenant_id, count_no, count_kind, fiscal_year_id, balance_sheet_date, count_date, warehouse_id,
       counted_by, status)
     VALUES ($1,$2,'ANNUAL_YEAR_END',$3,'2026-12-31','2026-12-28',$4,$5,'COUNTING') RETURNING id`,
    [t.tenantId, `SYN-BH144-${++countSeq}`, P.fy2026Id, P.pa.wh.main, P.operatorId])).rows[0]!.id);
  const sheet = await t2(t, async (x) => (await x.query<{ id: string }>(
    `INSERT INTO ledger.stock_count_sheets (tenant_id, stock_count_id, sheet_no, location_desc, counter_names)
     VALUES ($1,$2,1,'מדף סינתטי','סופר סינתטי') RETURNING id`, [t.tenantId, id])).rows[0]!.id);
  await t2(t, (x) => x.query(
    `INSERT INTO ledger.stock_count_lines (tenant_id, stock_count_id, sheet_id, line_no, item_id, condition_code, counted_qty_scaled4)
     VALUES ($1,$2,$3,1,$4,'GOOD',$5)`, [t.tenantId, id, sheet, item, s4(8)]));
  await asT3(t, (x) => x.query(`SELECT ledger.lock_stock_count_for_review($1,$2)`, [t.tenantId, id]));
  await t2(t, (x) => x.query(`UPDATE ledger.stock_counts SET verified_by = $2 WHERE id = $1`, [id, t.ownerId]));
  return id;
}

/** A 305 above the allocation threshold (PENDING_SHAAM) that SHAAM refused with 460. */
async function refusedDoc(t: T): Promise<string> {
  const d = await doc(DB, t.P, { type: '305', date: '2026-06-15', lines: [{ item: t.P.pa.items.svc, qty: 1, price: 2_000_000 }] });
  expect(d.status).toBe('PENDING_SHAAM');
  await asT3(t, (x) => x.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','סירוב סינתטי')`,
    [t.tenantId, d.docId, t.ownerId]));
  return d.docId;
}

/** The target of one action: a refused document, a locked stock count, or fiscal year 2025 (closing 1,000.00 ILS). */
async function target(t: T, a: Action): Promise<string> {
  if (a === 'SHAAM_DECISION') return refusedDoc(t);
  if (a === 'POST_STOCK_COUNT') return lockedCount(t);
  return t.P.fy2025Id;
}
const CLOSING = 100_000;

/** The OWNER (or `key`) opens the preview of `a` on `id` (il_erp_preview); returns the preview id. */
async function preview(t: T, a: Action, id: string, key: Key = t.key): Promise<string> {
  const sql = { SHAAM_DECISION: `SELECT ledger.shaam_decision_approval_preview($1,'DECISION_CONTINUE') r`,
                POST_STOCK_COUNT: `SELECT ledger.stock_count_approval_preview($1) r`,
                POST_PERIODIC_CLOSE: `SELECT ledger.periodic_close_approval_preview($1,${CLOSING}) r` }[a];
  const r = await inRequest(DB, key, 'il_erp_preview', async (c) =>
    (await c.query<{ r: { preview_id: string; action_type: string } }>(sql, [id])).rows[0]!.r);
  expect(r.action_type).toBe(a);
  return r.preview_id;
}

/** The OWNER runs `a` on `id` with token `tok` (the acting user differs from a DUAL approver). */
const run = (t: T, a: Action, id: string, tok: string) => asT3(t, (c) => ({
  SHAAM_DECISION: () => c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CONTINUE','RESPONDED',$3,NULL,NULL,NULL,NULL,$4)`,
    [t.tenantId, id, t.ownerId, tok]),
  POST_STOCK_COUNT: () => c.query(`SELECT ledger.post_stock_count($1,$2,$3)`, [t.tenantId, id, tok]),
  POST_PERIODIC_CLOSE: () => c.query(`SELECT ledger.post_periodic_closing_inventory($1,$2,$3,$4)`, [t.tenantId, id, CLOSING, tok]),
}[a])());

/** What `a` changed on its target: the document status + allocation rows, the count status, the closings of the year. */
async function state(t: T, a: Action, id: string): Promise<string> {
  if (a === 'SHAAM_DECISION') {
    return (await q<{ s: string }>(`SELECT d.status || '/' || (SELECT count(*) FROM ledger.shaam_allocations x WHERE x.document_id = d.id) s
                                      FROM ledger.documents d WHERE d.id = $1`, [id]))[0]!.s;
  }
  if (a === 'POST_STOCK_COUNT') return (await q<{ s: string }>(`SELECT status s FROM ledger.stock_counts WHERE id = $1`, [id]))[0]!.s;
  return (await q<{ s: string }>(`SELECT count(*)::text s FROM ledger.periodic_inventory_closings WHERE tenant_id = $1 AND fiscal_year_id = $2`,
    [t.tenantId, id]))[0]!.s;
}
const DONE: Record<Action, RegExp> = { SHAAM_DECISION: /^FINALIZED\//, POST_STOCK_COUNT: /^POSTED$/, POST_PERIODIC_CLOSE: /^1$/ };

const tokenOf = async (previewId: string) => (await q<{ id: string; consumed: boolean }>(
  `SELECT id, consumed_at IS NOT NULL consumed FROM ledger.approval_tokens WHERE preview_id = $1`, [previewId]));
const consumed = async (tok: string) =>
  (await q<{ c: boolean }>(`SELECT consumed_at IS NOT NULL c FROM ledger.approval_tokens WHERE id = $1`, [tok]))[0]!.c;

/** The console mint is refused with APPROVAL_PERMISSION_DENIED (L5403 -> HTTP 403) and writes no token. */
async function expectMintDenied(s: ConsoleSession, previewId: string, a: Action) {
  const e = await refusal(mintToken(pool, s, previewId)) as { status?: number; code?: string; message: string };
  expect([e.status, e.code, e.message], a).toEqual([403, 'APPROVAL_PERMISSION_DENIED', `the approver holds no permission that approves ${a}`]);
  expect(await tokenOf(previewId)).toEqual([]);
}

describe('BH-144 — the approver of SHAAM_DECISION, POST_STOCK_COUNT and POST_PERIODIC_CLOSE holds the mapped permission', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    pool = gatewayPool(DB, 4);
  }, 900_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('catalog: each of the four posting previews has exactly one approving permission, the one its preview guards with', async () => {
    const rows = await q<{ a: string; codes: string | null }>(
      `SELECT a, (SELECT string_agg(permission_code, ',' ORDER BY permission_code) FROM ledger.permission_catalog c
                   WHERE a = ANY (c.approves_action_types)) codes
         FROM unnest(ARRAY['POST_IMPORT_VAT','POST_STOCK_COUNT','POST_PERIODIC_CLOSE','SHAAM_DECISION']) a ORDER BY a`);
    expect(rows).toEqual([
      { a: 'POST_IMPORT_VAT', codes: 'customs.post_declaration' },
      { a: 'POST_PERIODIC_CLOSE', codes: 'inventory.post_valuation' },
      { a: 'POST_STOCK_COUNT', codes: 'inventory.post_stock' },
      { a: 'SHAAM_DECISION', codes: 'docs.finalize_invoice' },
    ]);
    // the permission named in each preview's guard is the approving permission
    for (const [fn, code] of [['shaam_decision_approval_preview', 'docs.finalize_invoice'], ['stock_count_approval_preview', 'inventory.post_stock'],
      ['periodic_close_approval_preview', 'inventory.post_valuation'], ['import_vat_approval_preview', 'customs.post_declaration']]) {
      const d = (await q<{ d: string }>(`SELECT pg_get_functiondef(p.oid) d FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                                          WHERE n.nspname = 'ledger' AND p.proname = $1`, [fn]))[0]!.d;
      expect(d, fn).toContain(`l6_guard('${code}'`);
    }
    // 0390: one approving permission per action type
    expect(await q(`SELECT t FROM ledger.permission_catalog, unnest(approves_action_types) t GROUP BY t HAVING count(*) > 1`)).toEqual([]);
  });

  it('DUAL: an approver whose role holds no approving grant cannot mint any of the three tokens; a BOOKKEEPER mints and the OWNER runs each', async () => {
    const t = await tenant();
    await role(t, 'BH144_NONE', ['docs.read']);
    const x = await createUser(DB, { tenantId: t.tenantId }, 'BOOKKEEPER', 'nogrant');
    await assign(t, x, 'BH144_NONE');
    expect(await granted(t, x)).toEqual(['docs.read']);
    const xs = await session(t, x);
    const y = await session(t, await createUser(DB, { tenantId: t.tenantId }, 'BOOKKEEPER', 'grant'));
    // the system roles of the seed: OWNER and BOOKKEEPER (the only approver classes) are permitted; the custom role is not
    for (const a of ACTIONS) {
      const permitted = await q<{ role: string; ok: boolean }>(
        `SELECT r.role_code role, ledger._approval_approver_permitted($1, u.id, $2) ok
           FROM ledger.users u JOIN ledger.tenant_roles r ON r.tenant_id = u.tenant_id AND r.id = u.tenant_role_id
          WHERE u.tenant_id = $1 AND u.id = ANY ($3) ORDER BY 1`, [t.tenantId, a, [t.ownerId, t.P.u3Id, t.P.operatorId, x]]);
      expect(permitted, a).toEqual([{ role: 'BH144_NONE', ok: false }, { role: 'BOOKKEEPER', ok: true },
        { role: 'OPERATOR', ok: false }, { role: 'OWNER', ok: true }]);
    }

    for (const a of ACTIONS) {
      const id = await target(t, a);
      const before = await state(t, a, id);
      const pv = await preview(t, a, id);
      await expectMintDenied(xs, pv, a);
      // the same preview, approved by a system BOOKKEEPER (holds all three permissions): minted, the OWNER runs it once
      const tok = await mintToken(pool, y, pv);
      expect(await state(t, a, id)).toBe(before);
      await run(t, a, id, tok);
      expect(await consumed(tok), a).toBe(true);
      expect(await state(t, a, id), a).toMatch(DONE[a]);
    }
  });

  it('DUAL: each action type is approved by its own permission (a role without one of the three loses exactly one action)', async () => {
    const t = await tenant();
    const users: Record<string, ConsoleSession> = {};
    for (const missing of ALL_MAPPED) {
      const code = `BH144_NO_${missing.split('.')[1]!.slice(-3).toUpperCase()}`;   // ICE, OCK, ION (role_code <= 30)
      const keep = ALL_MAPPED.filter((p) => p !== missing);
      await role(t, code, keep);
      const u = await createUser(DB, { tenantId: t.tenantId }, 'BOOKKEEPER', 'part');
      await assign(t, u, code);
      expect(await granted(t, u)).toEqual([...keep].sort());
      users[missing] = await session(t, u);
    }
    for (const a of ACTIONS) {
      for (const missing of ALL_MAPPED) {
        // a fresh target per approver: the periodic close of 2025 is never posted here, so its preview can be reopened
        const id = a === 'POST_PERIODIC_CLOSE' ? t.P.fy2025Id : await target(t, a);
        const pv = await preview(t, a, id);
        if (MAPPED[a] === missing) {
          await expectMintDenied(users[missing]!, pv, a);
        } else {
          const tok = await mintToken(pool, users[missing]!, pv);
          expect((await tokenOf(pv))[0], `${a} by a role without ${missing}`).toEqual({ id: tok, consumed: false });
        }
      }
    }
  });

  it('DUAL: a token minted while the approver held the permission is refused at use after the approver loses the grant', async () => {
    const t = await tenant();
    await role(t, 'BH144_ALL', ['docs.read', ...ALL_MAPPED]);
    await role(t, 'BH144_NONE', ['docs.read']);
    const x = await createUser(DB, { tenantId: t.tenantId }, 'BOOKKEEPER', 'loses');
    await assign(t, x, 'BH144_ALL');
    const xs = await session(t, x);
    const minted: { a: Action; id: string; tok: string; before: string }[] = [];
    for (const a of ACTIONS) {
      const id = await target(t, a);
      minted.push({ a, id, tok: await mintToken(pool, xs, await preview(t, a, id)), before: await state(t, a, id) });
    }
    // TEST SETUP: the grants of X's role go away outside a change set (the lane B trigger is off inside this admin transaction
    // only, as in bh-104-110), so nothing revokes the tokens: the consume step must re-check the approver's permission.
    await adminTx(DB, t.tenantId, async (c) => {
      await c.query(`ALTER TABLE ledger.tenant_role_permissions DISABLE TRIGGER USER`);
      await c.query(`DELETE FROM ledger.tenant_role_permissions WHERE tenant_id = $1 AND permission_code = ANY ($2)
                        AND tenant_role_id = (SELECT tenant_role_id FROM ledger.users WHERE id = $3)`, [t.tenantId, ALL_MAPPED, x]);
      await c.query(`ALTER TABLE ledger.tenant_role_permissions ENABLE TRIGGER USER`);
    });
    expect(await granted(t, x)).toEqual(['docs.read']);
    expect((await q<{ a: boolean; r: string }>(`SELECT is_active a, role r FROM ledger.users WHERE id = $1`, [x]))[0]).toEqual({ a: true, r: 'BOOKKEEPER' });
    expect((await q<{ n: string }>(`SELECT count(*) n FROM ledger.approval_tokens WHERE id = ANY ($1) AND revoked_at IS NULL`,
      [minted.map((m) => m.tok)]))[0]!.n).toBe('3');

    for (const m of minted) {
      const e = await refusal(run(t, m.a, m.id, m.tok));
      expect([e.code, e.message], m.a).toEqual(['L5403', expect.stringMatching(
        new RegExp(`^APPROVAL_PERMISSION_DENIED: the approver holds no permission that approves ${m.a}`))]);
      expect(await consumed(m.tok), m.a).toBe(false);
      expect(await state(t, m.a, m.id), m.a).toBe(m.before);
    }

    // the lane B path (USER_ROLE_CHANGE) also revokes the open tokens of the user it changes (0194); the permission check of
    // the consume step now answers first (before 0980 the same call failed on the revoked token: APPROVAL_TOKEN_REVOKED)
    const y = await createUser(DB, { tenantId: t.tenantId }, 'BOOKKEEPER', 'moved');
    const d = await refusedDoc(t);
    const before = await state(t, 'SHAAM_DECISION', d);
    const tok = await mintToken(pool, await session(t, y), await preview(t, 'SHAAM_DECISION', d));
    await assign(t, y, 'BH144_NONE');
    expect((await q<{ r: string }>(`SELECT revoked_reason r FROM ledger.approval_tokens WHERE id = $1`, [tok]))[0]!.r).toMatch(/USER_ROLE_CHANGE/);
    const e = await refusal(run(t, 'SHAAM_DECISION', d, tok));
    expect([e.code, e.message]).toEqual(['L5403', 'APPROVAL_PERMISSION_DENIED: the approver holds no permission that approves SHAAM_DECISION']);
    expect(await consumed(tok)).toBe(false);
    expect(await state(t, 'SHAAM_DECISION', d)).toBe(before);
  });

  it('DUAL: a requester over its own amount cap now locks the stock count and periodic close previews to an OWNER approver', async () => {
    // 0342 reads the same catalog rows: with an approving permission for these types, the requester's MAX_DOC_AGOROT cap
    // is compared with the preview amount (|variance value| of the count; the closing inventory of the year)
    const t = await tenant();
    const r = await createUser(DB, { tenantId: t.tenantId }, 'BOOKKEEPER', 'capped');
    await iamChange(t, { request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: r, spec: { add: [
      { scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 100 }] } });
    const rKey = await createApiKey(DB, { tenantId: t.tenantId, env: ENV }, r, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    const bk = await session(t, await createUser(DB, { tenantId: t.tenantId }, 'BOOKKEEPER', 'appr'));
    const owner = await session(t, t.ownerId);
    const required = async (pv: string) =>
      (await q<{ r: string | null }>(`SELECT required_approver_role r FROM ledger.approval_previews WHERE id = $1`, [pv]))[0]!.r;
    for (const a of ['POST_STOCK_COUNT', 'POST_PERIODIC_CLOSE'] as const) {
      const pv = await preview(t, a, await target(t, a), rKey);
      expect(await required(pv), a).toBe('OWNER');
      const e = await refusal(mintToken(pool, bk, pv)) as { code?: string };
      expect(e.code, a).toBe('APPROVAL_APPROVER_INVALID');
      expect(await tokenOf(pv)).toEqual([]);
      const tok = await mintToken(pool, owner, pv);
      expect(await tokenOf(pv)).toEqual([{ id: tok, consumed: false }]);
      // the OWNER's own preview (no cap) is not locked
      expect(await required(await preview(t, a, a === 'POST_PERIODIC_CLOSE' ? t.P.fy2025Id : await target(t, a))), a).toBeNull();
    }
    // the decision preview guards with the amount itself: the capped requester is refused before any preview row (unchanged)
    const d = await refusedDoc(t);
    const e = await refusal(preview(t, 'SHAAM_DECISION', d, rKey));
    expect([e.code, e.message]).toEqual(['L5403', expect.stringMatching(/^OWNER_APPROVAL_REQUIRED/)]);
  });

  it('SOLO: the OWNER previews, approves with a WebAuthn step-up and runs all three actions alone', async () => {
    const t = await tenant(true);
    const owner = await session(t, t.ownerId, true);
    for (const a of ACTIONS) {
      const id = await target(t, a);
      const tok = await mintToken(pool, owner, await preview(t, a, id));
      expect((await q<{ m: string }>(`SELECT approval_mode m FROM ledger.approval_tokens WHERE id = $1`, [tok]))[0]!.m, a).toBe('SOLO_OWNER_STEPUP');
      await run(t, a, id, tok);
      expect(await consumed(tok), a).toBe(true);
      expect(await state(t, a, id), a).toMatch(DONE[a]);
    }
  });

  it('DUAL: the BH-138 rules still hold for the decision token (self approval; deactivated approver)', async () => {
    const t = await tenant();
    const u = await createUser(DB, { tenantId: t.tenantId }, 'BOOKKEEPER', 'self');
    const uKey = await createApiKey(DB, { tenantId: t.tenantId, env: ENV }, u, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    const d = await refusedDoc(t);
    const before = await state(t, 'SHAAM_DECISION', d);
    const tok = await mintToken(pool, await session(t, u), await preview(t, 'SHAAM_DECISION', d));
    // the approver runs its own approval
    const self = await refusal(inRequest(DB, uKey, 'il_erp_tier3_post', (c) => c.query(
      `SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CONTINUE','RESPONDED',$3,NULL,NULL,NULL,NULL,$4)`, [t.tenantId, d, u, tok])));
    expect([self.code, self.message]).toEqual(['42501', expect.stringMatching(/^R3_SELF_APPROVAL/)]);
    // the approver is deactivated (a spare approver keeps the DUAL floor)
    await createUser(DB, { tenantId: t.tenantId }, 'BOOKKEEPER', 'spare');
    await adminTx(DB, t.tenantId, (c) => c.query(`UPDATE ledger.users SET is_active = false WHERE tenant_id = $1 AND id = $2`, [t.tenantId, u]));
    const gone = await refusal(run(t, 'SHAAM_DECISION', d, tok));
    expect([gone.code, gone.message]).toEqual(['42501', expect.stringMatching(/^R3_APPROVER_INVALID/)]);
    expect(await consumed(tok)).toBe(false);
    expect(await state(t, 'SHAAM_DECISION', d)).toBe(before);
  });
});
