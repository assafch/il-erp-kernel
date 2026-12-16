// BH-138 (migration 0940): the allocation decision token (SHAAM_DECISION) is consumed with the rules of
// ledger._r3_consume_token (0240 / 0440), like the other approval paths of 0880:
//   - on a tenant that is not in solo owner mode, the approver differs from the acting user (R3_SELF_APPROVAL);
//     the acting user of a client call is the authenticated actor of the request, not only the p_actor_user_id argument
//   - the approver is an active approver user (R3_APPROVER_INVALID)
//   - the solo owner may run its own step-up approval (the solo exception of 0440)
// ledger.record_shaam_outcome (DECISION_CANCEL / _CONTINUE / _FURTHER_OBJECTION) and ledger.reissue_reverse_charge_action3.
// A refused call consumes no token and does not change the document.
// 100% synthetic data. Each test builds its own inputs. Fixed document dates (2026-06-15) inside the seeded fiscal year.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Client, Pool } from 'pg';
import { createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { seedRing3Tenant, type Ring3TenantFixture } from '../ring3/db-harness.js';
import { adminTx } from '../ring4/pack-b-harness.js';
import { admin, createApiKey, createConsoleSession, createUser, gatewayPool, mintToken } from '../layer6/l6-harness.js';
import { ilId } from '../helpers/il-id.js';
import { inRequest, type Key, refusal } from './bhfix5-harness.js';

const DB = 'il_erp_bh138_test';
const ENV = 'SANDBOX' as const;

interface T {
  f: Ring3TenantFixture;
  owner: Key;   // INTEGRATION TIER3 key of the OWNER
  u3: Key;      // INTEGRATION TIER3 key of U3 (BOOKKEEPER, the second approver)
}
let dual: T;
let solo: T;
let pool: Pool;

const q = <R = Record<string, unknown>>(sql: string, args: unknown[] = []) => admin(DB, async (c) => (await c.query(sql, args)).rows as R[]);
const as = <R>(k: Key, fn: (c: Client) => Promise<R>) => inRequest(DB, k, 'il_erp_tier3_post', fn);

async function tenant(n: number): Promise<T> {
  const f = await seedRing3Tenant(DB, { environment: ENV, vatId: ilId(`5113800${n}`), deductionsFileNo: ilId(`9113800${n}`),
    legalName: `חברה סינתטית החלטה ${n} בע"מ` });
  const owner = await createApiKey(DB, { tenantId: f.tenantId, env: ENV }, f.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  const u3 = await createApiKey(DB, { tenantId: f.tenantId, env: ENV }, f.u3Id, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  return { f, owner, u3 };
}

/** A 305 that waits for its allocation number (forced allocation) and that SHAAM refused with 460. */
async function refusedDoc(t: T): Promise<string> {
  const { f } = t;
  return as(t.owner, async (c) => {
    const id = (await c.query<{ id: string }>(
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, force_shaam_allocation,
         doc_date, posting_date, value_date, vat_period_id,
         amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
         amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by)
       VALUES ($1,'305',$2,'DRAFT',$3,true,'2026-06-15','2026-06-15','2026-06-15',$4,
               2000000,0,0,2000000,360000,2360000,$5) RETURNING id`,
      [f.tenantId, f.series['305'], f.customers.b2b1, f.periods2026[6], f.ownerId])).rows[0]!.id;
    await c.query(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description,
         quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
         vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,1,'2','שירות סינתטי מסורב',10000,20000000000,0,2000000,$3,1800,360000)`,
      [f.tenantId, id, f.vatRules.output18]);
    await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [f.tenantId, id, f.ownerId]);
    await c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','סירוב סינתטי')`,
      [f.tenantId, id, f.ownerId]);
    return id;
  });
}

/** The OWNER opens the decision preview (il_erp_preview); the console session `approverId` mints the token. */
async function consoleToken(t: T, docId: string, outcome: string, approverId: string, stepup = false): Promise<string> {
  const pv = await inRequest(DB, t.owner, 'il_erp_preview', async (c) =>
    (await c.query<{ r: { preview_id: string } }>(`SELECT ledger.shaam_decision_approval_preview($1,$2) r`, [docId, outcome])).rows[0]!.r);
  const s = await createConsoleSession(DB, { tenantId: t.f.tenantId, env: ENV }, approverId,
    stepup ? { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' } : { mfa: 'WEBAUTHN' });
  return mintToken(pool, s, pv.preview_id);
}

const decide = (t: T, key: Key, docId: string, outcome: string, actor: string, tok: string | null) => as(key, async (c) =>
  (await c.query<{ new_doc_status: string }>(
    `SELECT new_doc_status FROM ledger.record_shaam_outcome($1,$2,$3,'RESPONDED',$4,NULL,NULL,NULL,NULL,$5)`,
    [t.f.tenantId, docId, outcome, actor, tok])).rows[0]!.new_doc_status);

const docStatus = async (id: string) => (await q<{ s: string }>(`SELECT status s FROM ledger.documents WHERE id = $1`, [id]))[0]!.s;
const consumed = async (id: string) =>
  (await q<{ c: boolean }>(`SELECT consumed_at IS NOT NULL c FROM ledger.approval_tokens WHERE id = $1`, [id]))[0]!.c;
const allocations = async (id: string) =>
  Number((await q<{ n: string }>(`SELECT count(*) n FROM ledger.shaam_allocations WHERE document_id = $1`, [id]))[0]!.n);

/** A refused call: 42501 with `code`, the token stays unused, the document and its allocation rows do not change. */
async function expectRefused(p: Promise<unknown>, code: RegExp, tok: string, docId: string, status: string, allocs: number) {
  const e = await refusal(p);
  expect([e.code, e.message]).toEqual(['42501', expect.stringMatching(code)]);
  expect(await consumed(tok)).toBe(false);
  expect(await docStatus(docId)).toBe(status);
  expect(await allocations(docId)).toBe(allocs);
}

/** TEST SETUP (as in bh-104-110): the seed starts DUAL; the tenant becomes solo inside this admin transaction only. */
async function makeSolo(t: T) {
  await adminTx(DB, t.f.tenantId, async (c) => {
    await c.query(`ALTER TABLE ledger.tenants DISABLE TRIGGER USER`);
    await c.query(`UPDATE ledger.tenants SET solo_owner_mode = true WHERE id = $1`, [t.f.tenantId]);
    await c.query(`ALTER TABLE ledger.tenants ENABLE TRIGGER USER`);
  });
  await adminTx(DB, t.f.tenantId, (c) => c.query(`UPDATE ledger.users SET is_active = false WHERE tenant_id = $1 AND id = $2`,
    [t.f.tenantId, t.f.u3Id]));
}

describe('BH-138 — the allocation decision token follows the approval rules of _r3_consume_token', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    pool = gatewayPool(DB, 4);
    dual = await tenant(1);
    solo = await tenant(2);
    await makeSolo(solo);
  }, 900_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  for (const outcome of ['DECISION_CONTINUE', 'DECISION_CANCEL', 'DECISION_FURTHER_OBJECTION'] as const) {
    it(`DUAL ${outcome}: the approver cannot run its own approval; the second user runs it once`, async () => {
      const t = dual;
      const d = await refusedDoc(t);
      expect(await docStatus(d)).toBe('PENDING_SHAAM');
      const n = await allocations(d);
      const tok = await consoleToken(t, d, outcome, t.f.u3Id);

      // U3 approved in the console and runs the decision as U3
      await expectRefused(decide(t, t.u3, d, outcome, t.f.u3Id, tok), /^R3_SELF_APPROVAL/, tok, d, 'PENDING_SHAAM', n);
      // U3 runs it with the OWNER named as actor: the acting user is the authenticated actor of the request
      await expectRefused(decide(t, t.u3, d, outcome, t.f.ownerId, tok), /^R3_SELF_APPROVAL/, tok, d, 'PENDING_SHAAM', n);

      // the OWNER (a user other than the approver) runs the approved decision
      const st = await decide(t, t.owner, d, outcome, t.f.ownerId, tok);
      const want = { DECISION_CONTINUE: 'FINALIZED', DECISION_CANCEL: 'CANCELLED_BEFORE_ISSUE', DECISION_FURTHER_OBJECTION: 'PENDING_SHAAM' }[outcome];
      expect(st).toBe(want);
      expect(await docStatus(d)).toBe(want);
      expect(await consumed(tok)).toBe(true);
      expect(await allocations(d)).toBe(n + 1);
      expect((await q<{ by: string; tok: string }>(
        `SELECT decision_taken_by by, decision_approval_token_id tok FROM ledger.shaam_allocations
          WHERE document_id = $1 ORDER BY attempt_no DESC LIMIT 1`, [d]))[0]).toEqual({ by: t.f.ownerId, tok });
    });
  }

  it('DUAL: a token of an approver who is no longer an active user is refused (R3_APPROVER_INVALID)', async () => {
    const t = await tenant(3);
    const d = await refusedDoc(t);
    const n = await allocations(d);
    const tok = await consoleToken(t, d, 'DECISION_CONTINUE', t.f.u3Id);
    // a second approver stays, so the tenant keeps its DUAL floor when U3 leaves
    await createUser(DB, { tenantId: t.f.tenantId }, 'BOOKKEEPER', 'spare');
    await adminTx(DB, t.f.tenantId, async (c) => {
      await c.query(`UPDATE ledger.users SET is_active = false WHERE tenant_id = $1 AND id = $2`, [t.f.tenantId, t.f.u3Id]);
      await c.query(`UPDATE ledger.console_sessions SET revoked_at = now() WHERE tenant_id = $1 AND user_id = $2`, [t.f.tenantId, t.f.u3Id]);
    });
    await expectRefused(decide(t, t.owner, d, 'DECISION_CONTINUE', t.f.ownerId, tok), /^R3_APPROVER_INVALID/, tok, d, 'PENDING_SHAAM', n);
  });

  it('DUAL: a revoked approving console session alone does not void the token (the rule of _r3_consume_token, see the report)', async () => {
    const t = dual;
    const d = await refusedDoc(t);
    const tok = await consoleToken(t, d, 'DECISION_CONTINUE', t.f.u3Id);
    await adminTx(DB, t.f.tenantId, (c) => c.query(
      `UPDATE ledger.console_sessions SET revoked_at = now()
        WHERE tenant_id = $1 AND id = (SELECT approved_via_console_session_id FROM ledger.approval_tokens WHERE id = $2)`,
      [t.f.tenantId, tok]));
    expect(await decide(t, t.owner, d, 'DECISION_CONTINUE', t.f.ownerId, tok)).toBe('FINALIZED');
    expect(await consumed(tok)).toBe(true);
  });

  it('SOLO: the OWNER previews, approves with a WebAuthn step-up and runs the decision', async () => {
    const t = solo;
    const d = await refusedDoc(t);
    const tok = await consoleToken(t, d, 'DECISION_CONTINUE', t.f.ownerId, true);
    expect((await q<{ m: string }>(`SELECT approval_mode m FROM ledger.approval_tokens WHERE id = $1`, [tok]))[0]!.m).toBe('SOLO_OWNER_STEPUP');
    expect(await decide(t, t.owner, d, 'DECISION_CONTINUE', t.f.ownerId, tok)).toBe('FINALIZED');
    expect(await consumed(tok)).toBe(true);

    const d2 = await refusedDoc(t);
    const tok2 = await consoleToken(t, d2, 'DECISION_CANCEL', t.f.ownerId, true);
    expect(await decide(t, t.owner, d2, 'DECISION_CANCEL', t.f.ownerId, tok2)).toBe('CANCELLED_BEFORE_ISSUE');
  });

  it('reverse-charge reissue (action 3): a self-approved decision token is refused; a second approver passes', async () => {
    const t = await tenant(4);
    const { f } = t;
    const reissue = (key: Key, d: string, tok: string) => as(key, async (c) =>
      (await c.query<{ new_doc_id: string }>(
        `SELECT new_doc_id FROM ledger.reissue_reverse_charge_action3($1,$2,'הסכמה סינתטית',$3,$4,NULL,$5)`,
        [f.tenantId, d, f.r2VatRules.output0S, f.ownerId, tok])).rows[0]!.new_doc_id);
    // no preview approves this reissue, so its token is a legacy one (admin login): the client roles cannot write one
    const legacy = (approver: string, d: string) => adminTx(DB, f.tenantId, async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
       VALUES ($1,'SHAAM_DECISION',$2,decode(repeat('ab',32),'hex'),$3, now() + interval '1 hour') RETURNING id`,
      [f.tenantId, d, approver])).rows[0]!.id);

    const d = await refusedDoc(t);
    const n = await allocations(d);
    const self = await legacy(f.ownerId, d);
    await expectRefused(reissue(t.owner, d, self), /^R3_SELF_APPROVAL/, self, d, 'PENDING_SHAAM', n);
    // the OWNER named nowhere as actor, U3 calls with its own approval
    const byU3 = await legacy(f.u3Id, d);
    await expectRefused(reissue(t.u3, d, byU3), /^R3_SELF_APPROVAL/, byU3, d, 'PENDING_SHAAM', n);

    expect(await reissue(t.owner, d, byU3)).toBeTruthy();
    expect(await consumed(byU3)).toBe(true);
    expect(await docStatus(d)).toBe('CANCELLED_BEFORE_ISSUE');
  });
});
