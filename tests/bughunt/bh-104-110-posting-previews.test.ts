// BH-104 (migration 0880): POST_IMPORT_VAT, POST_STOCK_COUNT, POST_PERIODIC_CLOSE and SHAAM_DECISION had no preview path, so
// no console approval could exist for them. Each now has a preview (permission guard, cheap checks, domain refusal, canonical
// payload); the console mints the token (DUAL: a second approver; solo: the OWNER with a WebAuthn step-up); the consumer binds
// the payload of a console token. BH-110 (migration 0881): a missing or invalid required pack setting is a domain refusal
// (PACK_SETTING_REQUIRED / PACK_SETTING_INVALID) in the preview and in enable_pack, never a raw constraint name.
// 100% synthetic data. Each test builds its own inputs.
import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Client, Pool } from 'pg';
import { createFreshTestDatabase, dropTestDatabase, issueApprovalToken, seedRing4Tenant, t3, withR3, type Ring4TenantFixture } from '../ring4/db-harness.js';
import { doc, newItem, type PackAFixture, s4, seedPackA } from '../ring4/pack-a-harness.js';
import { adminTx, mkCase, mkDecl, type PackBFixture, seedPackB } from '../ring4/pack-b-harness.js';
import { admin, type ConsoleSession, createApiKey, createConsoleSession, createUser, gatewayPool, mintToken } from '../layer6/l6-harness.js';
import { ilId } from '../helpers/il-id.js';
import { inRequest, type Key, noContext, refusal } from './bhfix5-harness.js';

const DB = 'il_erp_bh104_110_test';
type Mode = 'DUAL' | 'SOLO';
const MODES: Mode[] = ['DUAL', 'SOLO'];
type Env = 'LIVE' | 'SANDBOX';

interface Tenant {
  mode: Mode;
  env: Env;
  tenantId: string;
  ownerId: string;
  u3Id: string;
  operatorId: string;
  key: Key;          // the OWNER's INTEGRATION TIER3 key: the requester and the actor
}
interface Ctx { B: PackBFixture; b: Tenant; P: PackAFixture; p: Tenant; verifier2: string }
const ctx: Partial<Record<Mode, Ctx>> = {};
let R: Ring4TenantFixture;   // BH-110: a DUAL tenant with no pack
let r: Tenant;
let pool: Pool;

const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) => admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const asT3 = <T>(t: Tenant, fn: (c: Client) => Promise<T>) => inRequest(DB, t.key, 'il_erp_tier3_post', fn);
const asPreview = <T>(t: Tenant, fn: (c: Client) => Promise<T>) => inRequest(DB, t.key, 'il_erp_preview', fn);
const t2 = <T>(t: Tenant, fn: (c: Client) => Promise<T>) => withR3(DB, 'il_erp_tier2_draft', t.tenantId, null, fn);
const one = async <T>(t: Tenant, sql: string, args: unknown[]) => asT3(t, async (c) => (await c.query<{ r: T }>(sql, args)).rows[0]!.r);

interface Preview { preview_id: string; action_type: string; target_id: string; payload: Record<string, unknown>; payload_sha256: string }
const preview = (t: Tenant, sql: string, args: unknown[]) => asPreview(t, async (c) => (await c.query<{ r: Preview }>(sql, args)).rows[0]!.r);

/** The console approver: DUAL = the second approver (U3); solo = the OWNER with a fresh WebAuthn step-up. */
async function approver(t: Tenant): Promise<ConsoleSession> {
  return t.mode === 'DUAL'
    ? createConsoleSession(DB, { tenantId: t.tenantId, env: t.env }, t.u3Id, { mfa: 'WEBAUTHN' })
    : createConsoleSession(DB, { tenantId: t.tenantId, env: t.env }, t.ownerId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
}
const mint = async (t: Tenant, previewId: string) => mintToken(pool, await approver(t), previewId);
const tokenRow = async (id: string) => (await q<{ mode: string | null; consumed: boolean; preview: boolean; via: boolean }>(
  `SELECT approval_mode mode, consumed_at IS NOT NULL consumed, preview_id IS NOT NULL preview,
          approved_via_console_session_id IS NOT NULL via FROM ledger.approval_tokens WHERE id = $1`, [id]))[0]!;
const expectToken = async (t: Tenant, id: string, consumed: boolean) =>
  expect(await tokenRow(id)).toEqual({ mode: t.mode === 'DUAL' ? 'DUAL' : 'SOLO_OWNER_STEPUP', consumed, preview: true, via: true });

/** A client role cannot write a token for `action` (bound session without a request context, and inside a request). */
async function expectNoClientToken(t: Tenant, action: string, target: string) {
  const sql = `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
               VALUES ($1,$2,$3,$4,$5, now() + interval '10 minutes') RETURNING id`;
  // approved by the OWNER itself: a session may name only its own actor (another approver meets the session-actor check first)
  const bound = await refusal(noContext(DB, 'il_erp_tier3_post', t.tenantId, (c) =>
    c.query(sql, [t.tenantId, action, target, randomBytes(32), t.ownerId]), t.key));
  expect([bound.code, bound.message]).toEqual(['42501', expect.stringMatching(/APPROVAL_TOKEN_FORGERY_BLOCKED/)]);
  const inReq = await refusal(asT3(t, (c) => c.query(sql, [t.tenantId, action, target, randomBytes(32), t.ownerId])));
  expect([inReq.code, inReq.message]).toEqual(['42501', expect.stringMatching(/APPROVAL_TOKEN_FORGERY_BLOCKED/)]);
  expect((await q<{ n: string }>(`SELECT count(*) n FROM ledger.approval_tokens WHERE tenant_id = $1 AND action_type = $2 AND target_id = $3
     AND preview_id IS NULL`, [t.tenantId, action, target]))[0]!.n).toBe('0');
}

/**
 * TEST SETUP: the seeds start DUAL. The tenant becomes solo the way ring3/torture.test.ts does it (the one-way trigger is
 * off inside this admin transaction only); then the second approver is deactivated with every trigger on.
 */
async function makeSolo(tenantId: string, u3Id: string) {
  await adminTx(DB, tenantId, async (c) => {
    await c.query(`ALTER TABLE ledger.tenants DISABLE TRIGGER USER`);
    await c.query(`UPDATE ledger.tenants SET solo_owner_mode = true WHERE id = $1`, [tenantId]);
    await c.query(`ALTER TABLE ledger.tenants ENABLE TRIGGER USER`);
  });
  await adminTx(DB, tenantId, (c) => c.query(`UPDATE ledger.users SET is_active = false WHERE tenant_id = $1 AND id = $2`, [tenantId, u3Id]));
}

async function tenantOf(mode: Mode, env: Env, f: Ring4TenantFixture): Promise<Tenant> {
  if (mode === 'SOLO') await makeSolo(f.tenantId, f.u3Id);
  const key = await createApiKey(DB, { tenantId: f.tenantId, env }, f.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  return { mode, env, tenantId: f.tenantId, ownerId: f.ownerId, u3Id: f.u3Id, operatorId: f.operatorId, key };
}

let vatSeq = 0;
const vat = () => ilId(`5104${String(++vatSeq).padStart(4, '0')}`);
const ded = () => ilId(`9104${String(++vatSeq).padStart(4, '0')}`);

// ---------------------------------------------------------------- per-action fixtures
let countSeq = 0;
async function lockedCount(c: Ctx, wh: string, item: string, counted: number): Promise<string> {
  const { p, P } = c;
  const id = await t2(p, async (x) => (await x.query<{ id: string }>(
    `INSERT INTO ledger.stock_counts (tenant_id, count_no, count_kind, fiscal_year_id, balance_sheet_date, count_date, warehouse_id,
       counted_by, status)
     VALUES ($1,$2,'ANNUAL_YEAR_END',$3,'2026-12-31','2026-12-28',$4,$5,'COUNTING') RETURNING id`,
    [p.tenantId, `SYN-BH104-${++countSeq}`, P.fy2026Id, wh, p.operatorId])).rows[0]!.id);
  const sheet = await t2(p, async (x) => (await x.query<{ id: string }>(
    `INSERT INTO ledger.stock_count_sheets (tenant_id, stock_count_id, sheet_no, location_desc, counter_names)
     VALUES ($1,$2,1,'מדף סינתטי','סופר סינתטי') RETURNING id`, [p.tenantId, id])).rows[0]!.id);
  await t2(p, (x) => x.query(
    `INSERT INTO ledger.stock_count_lines (tenant_id, stock_count_id, sheet_id, line_no, item_id, condition_code, counted_qty_scaled4)
     VALUES ($1,$2,$3,1,$4,'GOOD',$5)`, [p.tenantId, id, sheet, item, s4(counted)]));
  await asT3(p, (x) => x.query(`SELECT ledger.lock_stock_count_for_review($1,$2)`, [p.tenantId, id]));
  await t2(p, (x) => x.query(`UPDATE ledger.stock_counts SET verified_by = $2 WHERE id = $1`, [id, p.ownerId]));
  return id;
}

/** A 305 above the allocation threshold (PENDING_SHAAM) that SHAAM refused with 460. */
async function refusedDoc(c: Ctx): Promise<string> {
  const { p, P } = c;
  const d = await doc(DB, P, { type: '305', date: '2026-06-15', lines: [{ item: P.pa.items.svc, qty: 1, price: 2_000_000 }] });
  expect(d.status).toBe('PENDING_SHAAM');
  await asT3(p, (x) => x.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','סירוב סינתטי')`,
    [p.tenantId, d.docId, p.ownerId]));
  return d.docId;
}
const decide = (c: Ctx, docId: string, outcome: string, tok: string | null) => asT3(c.p, (x) => x.query(
  `SELECT * FROM ledger.record_shaam_outcome($1,$2,$3,'RESPONDED',$4,NULL,NULL,NULL,NULL,$5)`, [c.p.tenantId, docId, outcome, c.p.ownerId, tok]));
const docStatus = async (id: string) => (await q<{ s: string }>(`SELECT status s FROM ledger.documents WHERE id = $1`, [id]))[0]!.s;

describe('BH-104 / BH-110 — preview paths for posting approvals; domain refusal of missing pack settings', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    pool = gatewayPool(DB, 4);
    for (const mode of MODES) {
      const B = await seedPackB(DB, { environment: 'SANDBOX', vatId: vat(), deductionsFileNo: ded(), legalName: `יבואן סינתטי ${mode} בע"מ`,
        brokerVatId: vat() });
      const P = await seedPackA(DB, { environment: 'SANDBOX', vatId: vat(), deductionsFileNo: ded(), legalName: `מלאי תקופתי סינתטי ${mode} בע"מ` },
        { inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERIODIC' });
      const verifier2 = await createUser(DB, { tenantId: P.tenantId }, 'OPERATOR', 'verif');
      ctx[mode] = { B, P, verifier2, b: await tenantOf(mode, 'SANDBOX', B.f), p: await tenantOf(mode, 'SANDBOX', P) };
    }
    R = await seedRing4Tenant(DB, { environment: 'SANDBOX', vatId: vat(), deductionsFileNo: ded(), legalName: 'חבילות סינתטיות בע"מ' });
    r = await tenantOf('DUAL', 'SANDBOX', R);
  }, 900_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  for (const mode of MODES) {
    it(`${mode}: POST_IMPORT_VAT — preview -> console mint -> post once; replay, other target, other payload refused; no client token`, async () => {
      const c = ctx[mode]!;
      const { B, b } = c;
      const caseId = await mkCase(DB, B);
      const d1 = await mkDecl(DB, B, { caseId, lines: [{ item: B.items.a, value: 100_000, vat: 18_000 }] });
      const d2 = await mkDecl(DB, B, { caseId, lines: [{ item: B.items.b, value: 50_000, vat: 9_000 }] });
      const post = (decl: string, tok: string | null, date: string | null = null) =>
        one<string>(b, `SELECT ledger.post_import_vat_declaration($1,$2,$3,$4) r`, [b.tenantId, decl, tok, date]);

      const pv = await preview(b, `SELECT ledger.import_vat_approval_preview($1) r`, [d1]);
      expect(pv).toMatchObject({ action_type: 'POST_IMPORT_VAT', target_id: d1 });
      expect(pv.payload).toMatchObject({ declaration_id: d1, posting_date: '2026-06-10', import_vat_agorot: 18_000, line_count: 1 });
      const tok = await mint(b, pv.preview_id);
      await expectToken(b, tok, false);

      // another payload: a token approved for another posting date
      const pvLate = await preview(b, `SELECT ledger.import_vat_approval_preview($1,'2026-06-20') r`, [d1]);
      const tokLate = await mint(b, pvLate.preview_id);
      const pay = await refusal(post(d1, tokLate));
      expect([pay.code, pay.message]).toEqual(['42501', expect.stringMatching(/^APPROVAL_PAYLOAD_MISMATCH/)]);
      // another target: the d1 token on d2
      const tgt = await refusal(post(d2, tok));
      expect(tgt.code).toBe('42501');
      expect(tgt.message).toMatch(/TARGET/);
      expect((await tokenRow(tok)).consumed).toBe(false);

      const je = await post(d1, tok);
      expect((await q<{ s: string; je: string }>(`SELECT status s, import_vat_je_id je FROM ledger.customs_declarations WHERE id = $1`, [d1]))[0])
        .toEqual({ s: 'POSTED', je });
      await expectToken(b, tok, true);
      // replay: the same entry, no second post; the spent token does not post d2
      expect(await post(d1, tok)).toBe(je);
      const replay = await refusal(post(d2, tok));
      expect(replay.code).toBe('42501');
      expect((await q<{ s: string }>(`SELECT status s FROM ledger.customs_declarations WHERE id = $1`, [d2]))[0]!.s).toBe('DRAFT');

      await expectNoClientToken(b, 'POST_IMPORT_VAT', d2);
    });

    it(`${mode}: POST_STOCK_COUNT — preview -> console mint -> post once; replay, other target, other payload refused; no client token`, async () => {
      const c = ctx[mode]!;
      const { P, p } = c;
      const i1 = await newItem(DB, P);
      const i2 = await newItem(DB, P);
      await doc(DB, P, { type: '800', date: '2026-01-05', lines: [{ item: i1, qty: 10, price: 1_000, wh: P.pa.wh.main }] });
      await doc(DB, P, { type: '800', date: '2026-01-05', lines: [{ item: i2, qty: 5, price: 1_000, wh: P.pa.wh.second }] });
      const c1 = await lockedCount(c, P.pa.wh.main, i1, 8);
      const c2 = await lockedCount(c, P.pa.wh.second, i2, 5);
      const post = (id: string, tok: string | null) => one<string>(p, `SELECT ledger.post_stock_count($1,$2,$3) r`, [p.tenantId, id, tok]);

      const pv = await preview(p, `SELECT ledger.stock_count_approval_preview($1) r`, [c1]);
      expect(pv).toMatchObject({ action_type: 'POST_STOCK_COUNT', target_id: c1 });
      expect(pv.payload).toMatchObject({ stock_count_id: c1, verified_by: p.ownerId, counted_by: p.operatorId, variance_lines: 1 });
      const tok = await mint(p, pv.preview_id);
      await expectToken(p, tok, false);

      // another payload: the verifier changed after the approval
      await t2(p, (x) => x.query(`UPDATE ledger.stock_counts SET verified_by = $2 WHERE id = $1`, [c1, c.verifier2]));
      const pay = await refusal(post(c1, tok));
      expect([pay.code, pay.message]).toEqual(['42501', expect.stringMatching(/^APPROVAL_PAYLOAD_MISMATCH/)]);
      await t2(p, (x) => x.query(`UPDATE ledger.stock_counts SET verified_by = $2 WHERE id = $1`, [c1, p.ownerId]));
      // another target
      const tgt = await refusal(post(c2, tok));
      expect(tgt.code).toBe('42501');
      expect(tgt.message).toMatch(/TARGET/);
      expect((await tokenRow(tok)).consumed).toBe(false);

      const je = await post(c1, tok);
      expect((await q<{ s: string; je: string }>(`SELECT status s, adjustment_je_id je FROM ledger.stock_counts WHERE id = $1`, [c1]))[0])
        .toEqual({ s: 'POSTED', je });
      await expectToken(p, tok, true);
      expect((await refusal(post(c1, tok))).message).toMatch(/INV_COUNT_STATE/);
      expect((await refusal(post(c2, tok))).code).toBe('42501');
      expect((await q<{ s: string }>(`SELECT status s FROM ledger.stock_counts WHERE id = $1`, [c2]))[0]!.s).toBe('LOCKED_FOR_REVIEW');

      await expectNoClientToken(p, 'POST_STOCK_COUNT', c2);
    });

    it(`${mode}: POST_PERIODIC_CLOSE — preview -> console mint -> close once; replay, other year, other amount refused; no client token`, async () => {
      const c = ctx[mode]!;
      const { P, p } = c;
      const close = (fy: string, amount: number, tok: string | null) =>
        one<string>(p, `SELECT ledger.post_periodic_closing_inventory($1,$2,$3,$4) r`, [p.tenantId, fy, amount, tok]);

      const pv = await preview(p, `SELECT ledger.periodic_close_approval_preview($1,$2) r`, [P.fy2025Id, 100_000]);
      expect(pv).toMatchObject({ action_type: 'POST_PERIODIC_CLOSE', target_id: P.fy2025Id });
      expect(pv.payload).toMatchObject({ fiscal_year_id: P.fy2025Id, tax_year: 2025, closing_inventory_agorot: 100_000 });
      const tok = await mint(p, pv.preview_id);
      await expectToken(p, tok, false);

      const pay = await refusal(close(P.fy2025Id, 90_000, tok));
      expect([pay.code, pay.message]).toEqual(['42501', expect.stringMatching(/^APPROVAL_PAYLOAD_MISMATCH/)]);
      const tgt = await refusal(close(P.fy2026Id, 100_000, tok));
      expect(tgt.code).toBe('42501');
      expect(tgt.message).toMatch(/TARGET/);
      expect((await tokenRow(tok)).consumed).toBe(false);

      const id = await close(P.fy2025Id, 100_000, tok);
      expect((await q<{ c: string; s: string }>(`SELECT closing_inventory_agorot c, status s FROM ledger.periodic_inventory_closings WHERE id = $1`,
        [id]))[0]).toEqual({ c: '100000', s: 'POSTED' });
      await expectToken(p, tok, true);
      expect((await refusal(close(P.fy2025Id, 100_000, tok))).message).toMatch(/^INV_PERIODIC_ALREADY_CLOSED/);
      expect((await refusal(close(P.fy2026Id, 100_000, tok))).code).toBe('42501');
      expect((await q<{ n: string }>(`SELECT count(*) n FROM ledger.periodic_inventory_closings WHERE tenant_id = $1`, [p.tenantId]))[0]!.n).toBe('1');

      await expectNoClientToken(p, 'POST_PERIODIC_CLOSE', P.fy2026Id);
    });

    it(`${mode}: SHAAM_DECISION — preview -> console mint -> decide once; replay, other document, other outcome refused; no client token`, async () => {
      const c = ctx[mode]!;
      const { p } = c;
      const d1 = await refusedDoc(c);
      const d2 = await refusedDoc(c);

      const pv = await preview(p, `SELECT ledger.shaam_decision_approval_preview($1,'DECISION_CANCEL') r`, [d1]);
      expect(pv).toMatchObject({ action_type: 'SHAAM_DECISION', target_id: d1 });
      expect(pv.payload).toMatchObject({ document_id: d1, doc_type: '305', status: 'PENDING_SHAAM', outcome: 'DECISION_CANCEL' });
      const tok = await mint(p, pv.preview_id);
      await expectToken(p, tok, false);

      // another payload: the token approves a cancel, the call continues
      const pay = await refusal(decide(c, d1, 'DECISION_CONTINUE', tok));
      expect([pay.code, pay.message]).toEqual(['42501', expect.stringMatching(/^APPROVAL_PAYLOAD_MISMATCH/)]);
      // another document
      const tgt = await refusal(decide(c, d2, 'DECISION_CANCEL', tok));
      expect(tgt.message).toMatch(/INVALID_SHAAM_DECISION_TOKEN/);
      // the console decision token is not a reverse-charge (action 3) token
      const rc = await refusal(asT3(p, (x) => x.query(
        `SELECT * FROM ledger.reissue_reverse_charge_action3($1,$2,'הסכמה סינתטית',NULL,$3,NULL,$4)`, [p.tenantId, d1, p.ownerId, tok])));
      expect(rc.message).toMatch(/^APPROVAL_PAYLOAD_MISMATCH/);
      expect((await tokenRow(tok)).consumed).toBe(false);

      await decide(c, d1, 'DECISION_CANCEL', tok);
      expect(await docStatus(d1)).toBe('CANCELLED_BEFORE_ISSUE');
      await expectToken(p, tok, true);
      const again = await refusal(decide(c, d1, 'DECISION_CANCEL', tok));
      // the document is no longer what the human approved (it is cancelled), so the spent token is refused before its use check
      expect([again.code, again.message]).toEqual(['42501', expect.stringMatching(/^APPROVAL_PAYLOAD_MISMATCH/)]);
      expect(await docStatus(d1)).toBe('CANCELLED_BEFORE_ISSUE');
      expect((await refusal(decide(c, d2, 'DECISION_CANCEL', tok))).message).toMatch(/INVALID_SHAAM_DECISION_TOKEN/);
      expect(await docStatus(d2)).toBe('PENDING_SHAAM');

      // DECISION_CONTINUE through its own preview finalizes d2
      const pv2 = await preview(p, `SELECT ledger.shaam_decision_approval_preview($1,'DECISION_CONTINUE') r`, [d2]);
      await decide(c, d2, 'DECISION_CONTINUE', await mint(p, pv2.preview_id));
      expect(await docStatus(d2)).toBe('FINALIZED');

      // DECISION_FURTHER_OBJECTION: the document stays pending, so the spent token meets the single-use check itself
      const d3 = await refusedDoc(c);
      const pv3 = await preview(p, `SELECT ledger.shaam_decision_approval_preview($1,'DECISION_FURTHER_OBJECTION') r`, [d3]);
      const tok3 = await mint(p, pv3.preview_id);
      await decide(c, d3, 'DECISION_FURTHER_OBJECTION', tok3);
      await expectToken(p, tok3, true);
      expect(await docStatus(d3)).toBe('PENDING_SHAAM');
      const spent = await refusal(decide(c, d3, 'DECISION_FURTHER_OBJECTION', tok3));
      expect([spent.code, spent.message]).toEqual(['42501', expect.stringMatching(/^INVALID_SHAAM_DECISION_TOKEN: .*already consumed/)]);

      await expectNoClientToken(p, 'SHAAM_DECISION', d2);
    });
  }

  it('the previews refuse with domain codes before any token exists (cheap checks)', async () => {
    const { B, b, P, p } = ctx.DUAL!;
    const caseId = await mkCase(DB, B);
    const over = await mkDecl(DB, B, { caseId, lines: [{ item: B.items.c, value: 100_000, vat: 18_200 }] });
    let e = await refusal(preview(b, `SELECT ledger.import_vat_approval_preview($1) r`, [over]));
    expect([e.code, e.message]).toEqual(['L5422', expect.stringMatching(/^CUSTOMS_DECL_VAT_ABOVE_RATE/)]);
    const ok = await mkDecl(DB, B, { caseId, lines: [{ item: B.items.c, value: 100_000, vat: 18_000 }] });
    e = await refusal(preview(b, `SELECT ledger.import_vat_approval_preview($1,'2027-01-15') r`, [ok]));
    expect([e.code, e.message]).toEqual(['L5422', expect.stringMatching(/^CUSTOMS_DECL_VAT_WINDOW_EXPIRED/)]);
    e = await refusal(preview(b, `SELECT ledger.import_vat_approval_preview(gen_random_uuid()) r`, []));
    expect(e.message).toMatch(/^NOT_FOUND/);

    e = await refusal(preview(p, `SELECT ledger.periodic_close_approval_preview($1,-1) r`, [P.fy2026Id]));
    expect([e.code, e.message]).toEqual(['L5422', expect.stringMatching(/^INV_PERIODIC_NEGATIVE/)]);
    e = await refusal(preview(b, `SELECT ledger.periodic_close_approval_preview($1,100) r`, [B.f.fy2026Id]));
    expect([e.code, e.message]).toEqual(['L5422', expect.stringMatching(/^INV_NOT_PERIODIC/)]);

    const draft = await doc(DB, P, { type: '305', date: '2026-06-15', lines: [{ item: P.pa.items.svc, qty: 1, price: 2_000_000 }] });
    e = await refusal(preview(p, `SELECT ledger.shaam_decision_approval_preview($1,'DECISION_CANCEL') r`, [draft.docId]));
    expect([e.code, e.message]).toEqual(['L5409', expect.stringMatching(/^SHAAM_DECISION_REQUIRES_REFUSAL/)]);
    e = await refusal(preview(p, `SELECT ledger.shaam_decision_approval_preview($1,'APPROVED') r`, [draft.docId]));
    expect([e.code, e.message]).toEqual(['L5422', expect.stringMatching(/^SHAAM_DECISION_OUTCOME_UNKNOWN/)]);

    const cnt = await t2(p, async (x) => (await x.query<{ id: string }>(
      `INSERT INTO ledger.stock_counts (tenant_id, count_no, count_kind, fiscal_year_id, balance_sheet_date, count_date, warehouse_id,
         counted_by, status) VALUES ($1,$2,'ANNUAL_YEAR_END',$3,'2026-12-31','2026-12-28',$4,$5,'COUNTING') RETURNING id`,
      [p.tenantId, `SYN-BH104-${++countSeq}`, P.fy2026Id, P.pa.wh.bonded, p.operatorId])).rows[0]!.id);
    e = await refusal(preview(p, `SELECT ledger.stock_count_approval_preview($1) r`, [cnt]));
    expect([e.code, e.message]).toEqual(['L5409', expect.stringMatching(/^INV_COUNT_STATE/)]);
    // no preview row was written by a refused preview
    expect((await q<{ n: string }>(`SELECT count(*) n FROM ledger.approval_previews WHERE tenant_id = ANY($1) AND target_id = ANY($2)`,
      [[b.tenantId, p.tenantId], [over, ok, draft.docId, cnt]]))[0]!.n).toBe('0');
  });

  it('a draft-tier requester (OPERATOR, TIER2 key) cannot open any posting preview', async () => {
    const { P, p, B } = ctx.DUAL!;
    const opKey = await createApiKey(DB, { tenantId: p.tenantId, env: p.env }, p.operatorId, { keyClass: 'INTEGRATION', tier: 'TIER2_DRAFT' });
    for (const [sql, arg] of [
      [`SELECT ledger.periodic_close_approval_preview($1,100000) r`, P.fy2026Id],
      [`SELECT ledger.stock_count_approval_preview($1) r`, P.fy2026Id],
      [`SELECT ledger.shaam_decision_approval_preview($1,'DECISION_CANCEL') r`, P.fy2026Id],
      [`SELECT ledger.import_vat_approval_preview($1) r`, B.f.fy2026Id],
    ] as const) {
      const e = await refusal(inRequest(DB, opKey, 'il_erp_tier2_draft', (c) => c.query(sql, [arg])));
      expect([e.code, e.message]).toEqual(['42501', expect.stringMatching(/permission denied/)]);
    }
  });

  it('l6_guard: a TIER3 requester whose role lacks the permission cannot open the preview', async () => {
    // TEST SETUP: the BOOKKEEPER role of tenant R loses inventory.post_valuation (the IAM change-set trigger is off inside this
    // admin transaction only). R is the BH-110 tenant: no BH-104 test mints with that permission there.
    await adminTx(DB, r.tenantId, async (c) => {
      await c.query(`ALTER TABLE ledger.tenant_role_permissions DISABLE TRIGGER USER`);
      await c.query(`DELETE FROM ledger.tenant_role_permissions WHERE tenant_id = $1 AND permission_code = 'inventory.post_valuation'
         AND tenant_role_id = (SELECT tenant_role_id FROM ledger.users WHERE id = $2)`, [r.tenantId, r.u3Id]);
      await c.query(`ALTER TABLE ledger.tenant_role_permissions ENABLE TRIGGER USER`);
    });
    const u3Key = await createApiKey(DB, { tenantId: r.tenantId, env: r.env }, r.u3Id, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    const sql = `SELECT ledger.periodic_close_approval_preview($1,100000) r`;
    const denied = await refusal(inRequest(DB, u3Key, 'il_erp_tier3_post', (c) => c.query(sql, [R.fy2025Id])));
    expect([denied.code, denied.message]).toEqual(['L5403', expect.stringMatching(/^PERMISSION_DENIED: .*inventory\.post_valuation/)]);
    // the OWNER passes the guard and meets the domain checks of the tenant (no inventory pack, or a perpetual one)
    const owner = await refusal(asT3(r, (c) => c.query(sql, [R.fy2025Id])));
    expect(owner.message).toMatch(/^(PACK_NOT_ENABLED|INV_NOT_PERIODIC)/);
    expect((await q<{ n: string }>(`SELECT count(*) n FROM ledger.approval_previews WHERE tenant_id = $1 AND action_type = 'POST_PERIODIC_CLOSE'`,
      [r.tenantId]))[0]!.n).toBe('0');
  });

  // ------------------------------------------------------------------------------------------------ BH-110
  const pack = (action: string, code: string, settings: Record<string, unknown> | null) =>
    preview(r, `SELECT ledger.preview_pack_action($1,$2,$3::jsonb) r`, [action, code, settings === null ? null : JSON.stringify(settings)]);
  const legacyPackToken = (action: string, code: string) => t3(DB, R, async (c) => {
    const target = (await c.query<{ t: string }>(`SELECT ledger.pack_token_target($1,$2) t`, [R.tenantId, code])).rows[0]!.t;
    return issueApprovalToken(c, R.tenantId, action, R.u3Id, target);
  }, R.keys.u3);
  const enabled = async (code: string) => (await q<{ active: boolean; s: Record<string, unknown> }>(
    `SELECT disabled_at IS NULL active, jsonb_strip_nulls(to_jsonb(p) - 'id' - 'tenant_id' - 'pack_code' - 'enabled_at' - 'enabled_by'
       - 'disabled_at' - 'disabled_by' - 'approval_token_id' - 'created_at' - 'updated_at') s
       FROM ledger.tenant_enabled_packs p WHERE tenant_id = $1 AND pack_code = $2`, [r.tenantId, code]))[0];

  it('BH-110: a missing required setting is PACK_SETTING_REQUIRED (L5422) in the preview and in enable_pack, never a constraint name', async () => {
    let e = await refusal(pack('ENABLE_PACK', 'PACK_FIXED_ASSETS', {}));
    expect([e.code, e.message]).toEqual(['L5422', expect.stringMatching(
      /^PACK_SETTING_REQUIRED: PACK_FIXED_ASSETS needs depreciation_proration_mode, disposal_vat_policy/)]);
    e = await refusal(pack('ENABLE_PACK', 'PACK_FIXED_ASSETS', { depreciation_proration_mode: 'EXACT_DAYS' }));
    expect(e.message).toMatch(/^PACK_SETTING_REQUIRED: PACK_FIXED_ASSETS needs disposal_vat_policy$/);
    // the legacy path (a plain token): the same domain code, the token stays unused
    const tok = await legacyPackToken('ENABLE_PACK', 'PACK_FIXED_ASSETS');
    e = await refusal(t3(DB, R, (c) => c.query(`SELECT ledger.enable_pack($1,'PACK_FIXED_ASSETS','{}'::jsonb,$2)`, [R.tenantId, tok])));
    expect([e.code, e.message]).toEqual(['L5422', expect.stringMatching(/^PACK_SETTING_REQUIRED: PACK_FIXED_ASSETS/)]);
    expect(e.message).not.toMatch(/check|constraint/i);
    expect((await q<{ c: boolean }>(`SELECT consumed_at IS NOT NULL c FROM ledger.approval_tokens WHERE id = $1`, [tok]))[0]!.c).toBe(false);
    expect(await enabled('PACK_FIXED_ASSETS')).toBeUndefined();

    // the console path with the settings: enabled
    const pv = await pack('ENABLE_PACK', 'PACK_FIXED_ASSETS', { depreciation_proration_mode: 'EXACT_DAYS', disposal_vat_policy: 'PRO_RATA_PARTIAL' });
    const ctok = await mint(r, pv.preview_id);
    await t3(DB, R, (c) => c.query(`SELECT ledger.enable_pack($1,'PACK_FIXED_ASSETS',$2::jsonb,$3)`,
      [R.tenantId, JSON.stringify({ depreciation_proration_mode: 'EXACT_DAYS', disposal_vat_policy: 'PRO_RATA_PARTIAL' }), ctok]));
    expect((await enabled('PACK_FIXED_ASSETS'))!.active).toBe(true);

    // re-enable after a disable: the disabled row still holds the settings, so {} is accepted and keeps them
    const off = await legacyPackToken('DISABLE_PACK', 'PACK_FIXED_ASSETS');
    await t3(DB, R, (c) => c.query(`SELECT ledger.disable_pack($1,'PACK_FIXED_ASSETS',$2)`, [R.tenantId, off]));
    expect((await enabled('PACK_FIXED_ASSETS'))!.active).toBe(false);
    expect((await pack('ENABLE_PACK', 'PACK_FIXED_ASSETS', {})).action_type).toBe('ENABLE_PACK');
    const again = await legacyPackToken('ENABLE_PACK', 'PACK_FIXED_ASSETS');
    await t3(DB, R, (c) => c.query(`SELECT ledger.enable_pack($1,'PACK_FIXED_ASSETS','{}'::jsonb,$2)`, [R.tenantId, again]));
    expect(await enabled('PACK_FIXED_ASSETS')).toEqual({ active: true,
      s: expect.objectContaining({ depreciation_proration_mode: 'EXACT_DAYS', disposal_vat_policy: 'PRO_RATA_PARTIAL' }) });
  });

  it('BH-110: every pack — import needs its dependency and its rate source; inventory and finance ops need nothing', async () => {
    let e = await refusal(pack('ENABLE_PACK', 'PACK_IMPORT_LANDED_COST', { import_receipt_rate_source: 'CUSTOMS_DECLARATION' }));
    expect([e.code, e.message]).toEqual(['L5409', expect.stringMatching(/^PACK_DEPENDENCY_MISSING/)]);
    // inventory: no required key without a default (enable_pack fills costing method and GL mode)
    await pack('ENABLE_PACK', 'PACK_INVENTORY_COMMERCE', {});
    await pack('ENABLE_PACK', 'PACK_FINANCE_OPS', {});
    const pv = await pack('ENABLE_PACK', 'PACK_INVENTORY_COMMERCE', { inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERPETUAL' });
    const itok = await mint(r, pv.preview_id);
    await t3(DB, R, (c) => c.query(`SELECT ledger.enable_pack($1,'PACK_INVENTORY_COMMERCE',$2::jsonb,$3)`,
      [R.tenantId, JSON.stringify({ inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERPETUAL' }), itok]));

    e = await refusal(pack('ENABLE_PACK', 'PACK_IMPORT_LANDED_COST', {}));
    expect([e.code, e.message]).toEqual(['L5422', 'PACK_SETTING_REQUIRED: PACK_IMPORT_LANDED_COST needs import_receipt_rate_source']);
    e = await refusal(pack('ENABLE_PACK', 'PACK_IMPORT_LANDED_COST', null));
    expect(e.message).toMatch(/^PACK_SETTING_REQUIRED/);
    e = await refusal(pack('ENABLE_PACK', 'PACK_IMPORT_LANDED_COST', { import_receipt_rate_source: 'SPOT_GUESS' }));
    expect([e.code, e.message]).toEqual(['L5422', expect.stringMatching(/^PACK_SETTING_INVALID: import_receipt_rate_source/)]);
    e = await refusal(pack('ENABLE_PACK', 'PACK_IMPORT_LANDED_COST', { import_receipt_rate_source: null }));
    expect([e.code, e.message]).toEqual(['L5422', expect.stringMatching(/^PACK_SETTING_INVALID: import_receipt_rate_source/)]);
    const tok = await legacyPackToken('ENABLE_PACK', 'PACK_IMPORT_LANDED_COST');
    e = await refusal(t3(DB, R, (c) => c.query(`SELECT ledger.enable_pack($1,'PACK_IMPORT_LANDED_COST','{}'::jsonb,$2)`, [R.tenantId, tok])));
    expect([e.code, e.message]).toEqual(['L5422', 'PACK_SETTING_REQUIRED: PACK_IMPORT_LANDED_COST needs import_receipt_rate_source']);

    const settings = { import_receipt_rate_source: 'BOI_EVENT_DATE' };
    const ok = await pack('ENABLE_PACK', 'PACK_IMPORT_LANDED_COST', settings);
    // the 0440 payload binding stays: a token approved for BOI_EVENT_DATE does not enable with CUSTOMS_DECLARATION
    const btok = await mint(r, ok.preview_id);
    e = await refusal(t3(DB, R, (c) => c.query(`SELECT ledger.enable_pack($1,'PACK_IMPORT_LANDED_COST',$2::jsonb,$3)`,
      [R.tenantId, JSON.stringify({ import_receipt_rate_source: 'CUSTOMS_DECLARATION' }), btok])));
    expect(e.message).toMatch(/PAYLOAD/);
    await t3(DB, R, (c) => c.query(`SELECT ledger.enable_pack($1,'PACK_IMPORT_LANDED_COST',$2::jsonb,$3)`, [R.tenantId, JSON.stringify(settings), btok]));
    expect(await enabled('PACK_IMPORT_LANDED_COST')).toEqual({ active: true, s: expect.objectContaining(settings) });

    // UPDATE_PACK_SETTINGS: a null value is refused by name; a valid change previews
    e = await refusal(pack('UPDATE_PACK_SETTINGS', 'PACK_IMPORT_LANDED_COST', { import_receipt_rate_source: null }));
    expect([e.code, e.message]).toEqual(['L5422', expect.stringMatching(/^PACK_SETTING_INVALID: import_receipt_rate_source/)]);
    expect((await pack('UPDATE_PACK_SETTINGS', 'PACK_IMPORT_LANDED_COST', { import_receipt_rate_source: 'CUSTOMS_DECLARATION' })).action_type)
      .toBe('UPDATE_PACK_SETTINGS');
    // DISABLE_PACK previews as before
    expect((await pack('DISABLE_PACK', 'PACK_IMPORT_LANDED_COST', null)).action_type).toBe('DISABLE_PACK');
  });

  // ------------------------------------------------------------------------------------------------ catalog
  it('catalog: every token-consuming action type, and which ones have a preview path (OQ-45 lists the rest)', async () => {
    const rows = await q<{ action_type: string; previewed: boolean }>(`
      WITH fn AS (SELECT p.proname, p.prosrc FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace),
      consumed AS (
        SELECT DISTINCT m[1] AS action_type FROM fn,
               regexp_matches(fn.prosrc, '_r(?:3|4cd)_consume_token\\(\\s*[a-z_.]+\\s*,\\s*[a-z_.]+\\s*,\\s*''([A-Z0-9_]+)''', 'g') m
        UNION SELECT DISTINCT m[1] FROM fn, regexp_matches(fn.prosrc, 'action_type\\s*<>\\s*''(SHAAM_DECISION)''', 'g') m),
      previewed AS (
        SELECT DISTINCT m[1] AS action_type FROM fn, regexp_matches(fn.prosrc, '''([A-Z][A-Z0-9_]{3,})''', 'g') m
         WHERE fn.prosrc ~* 'insert\\s+into\\s+(ledger\\.)?approval_previews'
        UNION SELECT action_type FROM ledger.approval_action_registry)
      SELECT c.action_type, EXISTS (SELECT 1 FROM previewed p WHERE p.action_type = c.action_type) previewed
        FROM consumed c ORDER BY 1`);
    const withPreview = rows.filter((x) => x.previewed).map((x) => x.action_type);
    const without = rows.filter((x) => !x.previewed).map((x) => x.action_type);
    expect(withPreview).toEqual([
      'APPROVE_FX_REVAL', 'APPROVE_MASAV_DEBIT_RUN', 'APPROVE_PAYMENT_RUN', 'APPROVE_RECON_RULE',
      'APPROVE_SUPPLIER_BANK_CHANGE', 'CLOSE_IMPORT_CASE', 'COMPLETE_ASSEMBLY', 'DISABLE_PACK',
      'ENABLE_PACK', 'MANAGE_ACCOUNT_SYSTEM_ROLE', 'MANUAL_BANK_MATCH_OVERRIDE', 'OVERRIDE_BELOW_COST',
      'OVERRIDE_NEGATIVE_STOCK', 'POST_ESTIMATED_LANDED_COST', 'POST_IMPORT_VAT', 'POST_PERIODIC_CLOSE',
      'POST_STOCK_COUNT', 'POST_SUPPLEMENTARY_IMPORT_COST', 'RELEASE_BONDED_WAREHOUSE', 'REOPEN_PERIOD',
      'SHAAM_DECISION', 'UPDATE_PACK_SETTINGS', 'VOID_FX_REVAL',
    ]);
    // OQ-45: remaining token-consuming actions (pack-specific / rare admin) that still have no console preview path
    expect(without).toEqual([
      'ACTIVATE_FIXED_ASSET',
      'CANCEL_DEFERRAL', 'CHANGE_INVENTORY_GL_MODE', 'CLOSE_RECALL_EVENT',
      'DECIDE_FEED_OVERLAP', 'DISPOSE_FIXED_ASSET', 'LINK_NON_BUSINESS_BANK_ACCOUNT', 'MANAGE_WEBHOOK',
      'POST_BROKER_IMPORT_SETTLEMENT', 'POST_DEFERRAL_LINE', 'POST_DEPRECIATION_RUN',
      'POST_INVENTORY_NRV', 'POST_LOAN_INSTALLMENT', 'POST_PAYROLL_BATCH',
      'POST_TAX_ADVANCE_ACCRUAL', 'REVERSE_DEPRECIATION_RUN', 'REVERSE_PAYROLL_BATCH', 'REVERSE_WHT_CROSS_YEAR',
    ]);
  });
});
