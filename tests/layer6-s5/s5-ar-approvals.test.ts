// Layer 6 phase 2, lane S5: approvals on the Layer 5 AR path, end to end (agent over MCP, humans in console sessions).
//  - task 2 (0340): MATCH_AR_PAYMENT needs an approver who holds ar.commit_payment_match. Before 0340 any approver passed.
//  - task 3 (0342): the legacy preview_ar_payment_match now gets lane B's OWNER marking when the requester's amount cap is
//    below the receipt total: a BOOKKEEPER mint is refused (APPROVAL_APPROVER_INVALID), the OWNER mint passes.
// 100% synthetic data; no network.
import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { q } from '../ring4/pack-a-harness.js';
import { connectAgent, createConsoleSession, inboxInvoice, receiveGoods } from '../layer5/l5-harness.js';
import {
  agentCommit, type ArFixture, bankCredit, FEE_TOLERANCE, invoice, seedArTenant, THIRD_NAME, withAgent,
} from '../layer5-ar/ar-harness.js';
import { admin, call, consoleCred, type ConsoleSession, createUser, gatewayPool, mintToken } from '../layer6/l6-harness.js';

const DB = 'il_erp_l6s5_ar_approvals_test';
const OPS = RBAC_MODULE.operations;
let A: ArFixture;
let pool: Pool;
let ownerS: ConsoleSession;
let bkS: ConsoleSession;     // a system BOOKKEEPER (not the agent user)
let xS: ConsoleSession;      // a BOOKKEEPER-class custom role without ar.commit_payment_match

const session = (userId: string) => createConsoleSession(DB, A, userId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
const why = (p: Promise<unknown>): Promise<string> =>
  p.then(() => 'OK', (e: { code?: string; message: string }) => `${e.code ?? ''} ${e.message}`);
const roleId = async (code: string) => (await admin(DB, (c) => c.query<{ id: string }>(
  `SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = $2`, [A.tenantId, code]))).rows[0]!.id;
const requiredRole = async (previewId: string) => (await q<{ r: string | null }>(DB, A,
  `SELECT required_approver_role r FROM ledger.approval_previews WHERE id = $1`, [previewId]))[0]!.r;

/** lane B change set: BOOKKEEPER requests, OWNER approves, BOOKKEEPER commits */
async function iamChange(input: Record<string, unknown>) {
  const pv = (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_change_set_preview!, input)).body as Record<string, string>;
  const tok = await mintToken(pool, ownerS, pv.preview_id!);
  return (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_change_set_commit!, {
    change_request_id: pv.change_request_id, approval_token_id: tok })).body as Record<string, unknown>;
}

/** invoice -> bank credit -> agent match (READY) -> agent preview */
async function readyPreview(net: number) {
  const i = await invoice(DB, A, A.ar.third, net);
  const tx = await bankCredit(DB, A, { amount: i.total, payer: `העברה מאת ${THIRD_NAME}` });
  return withAgent(pool, A, async (agent) => {
    const m = await agent.call('ar_payment_match', { bank_feed_tx_id: tx, idempotency_key: randomUUID() });
    expect(m.body.status, JSON.stringify(m.body)).toBe('READY_TO_COMMIT');
    const pv = await agent.call('ar_payment_preview', { match_id: m.body.match_id });
    expect(pv.ok, JSON.stringify(pv.body)).toBe(true);
    expect(pv.body).toMatchObject({ action_type: 'MATCH_AR_PAYMENT' });
    return { total: i.total, matchId: m.body.match_id as string, receiptId: m.body.document_id as string,
      previewId: pv.body.preview_id as string };
  });
}

describe('Layer 6 phase 2 lane S5 — AR approvals (approver code, OWNER marking of the legacy preview)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedArTenant(DB, {
      env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברת גבייה סינתטית בע"מ', tolerance: FEE_TOLERANCE,
    });
    pool = gatewayPool(DB, 4);
    ownerS = await session(A.ownerId);
    bkS = await session(await createUser(DB, A, 'BOOKKEEPER', 's5bk'));
    await iamChange({ request_kind: 'ROLE_CREATE', spec: {
      role_code: 'S5_AR_NARROW', role_name: 'תפקיד גבייה סינתטי צר', base_pg_tier: 'TIER3_POST', legacy_role_class: 'BOOKKEEPER',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions: ['docs.read', 'ar.read'] } });
    const x = await createUser(DB, A, 'BOOKKEEPER', 's5arx');
    await iamChange({ request_kind: 'USER_ROLE_CHANGE', target_role_id: await roleId('S5_AR_NARROW'), beneficiary_user_id: x, spec: {} });
    xS = await session(x);
  }, 300_000);

  afterAll(async () => {
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('task 2: an approver without ar.commit_payment_match is refused at mint; a BOOKKEEPER mints; the agent commits', async () => {
    const p = await readyPreview(100_000);
    expect(await requiredRole(p.previewId)).toBeNull();   // no cap below the total: not OWNER-marked
    expect(await why(mintToken(pool, xS, p.previewId))).toMatch(/APPROVAL_PERMISSION_DENIED/);
    const tok = await mintToken(pool, bkS, p.previewId);
    const c = await agentCommit(pool, A, p.matchId, tok);
    expect(c.body).toMatchObject({ status: 'COMMITTED', document_id: p.receiptId, document_status: 'FINALIZED' });
  });

  it('task 3: requester cap below the receipt total -> preview needs OWNER; BOOKKEEPER mint refused; OWNER mint + commit pass', async () => {
    // the agent user (a system BOOKKEEPER, unlimited by role) gets a 500.00 ILS document cap through lane B
    await iamChange({ request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: A.agentUserId, spec: { add: [
      { scope_kind: 'MAX_DOC_AGOROT', max_amount_agorot: 50_000 }] } });
    const p = await readyPreview(100_000);              // 1,180.00 ILS > 500.00 ILS
    expect(p.total).toBeGreaterThan(50_000);
    expect(await requiredRole(p.previewId)).toBe('OWNER');
    expect(await why(mintToken(pool, bkS, p.previewId))).toMatch(/APPROVAL_APPROVER_INVALID/);
    const tok = await mintToken(pool, ownerS, p.previewId);
    const c = await agentCommit(pool, A, p.matchId, tok);
    expect(c.body).toMatchObject({ status: 'COMMITTED', document_id: p.receiptId, document_status: 'FINALIZED', approved_by: A.ownerId });
    // a receipt under the cap is not marked
    const small = await readyPreview(10_000);           // 118.00 ILS
    expect(await requiredRole(small.previewId)).toBeNull();
  });

  it('task 3 (AP): the same cap marks the legacy AP booking preview (FINALIZE_DOCUMENT) OWNER; BOOKKEEPER mint refused', async () => {
    // runs after the AR task-3 test: the agent user already holds the 500.00 ILS document cap
    const gr = await receiveGoods(DB, A, 10, 10_000, '2026-06-10', true);
    const inbox = await inboxInvoice(DB, A, { net: 100_000, vat: 18_000 });   // 1,180.00 ILS
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const m = await agent.call('ap_inbox_match', { inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID() });
      expect(m.body.status, JSON.stringify(m.body)).toBe('READY_TO_BOOK');
      const pv = await agent.call('ap_booking_preview', { inbox_id: inbox });
      expect(pv.ok, JSON.stringify(pv.body)).toBe(true);
      const previewId = pv.body.preview_id as string;
      expect(await requiredRole(previewId)).toBe('OWNER');
      expect(await why(mintToken(pool, bkS, previewId))).toMatch(/APPROVAL_APPROVER_INVALID/);
      const tok = await mintToken(pool, ownerS, previewId);
      const c = await agent.call('ap_booking_commit', { inbox_id: inbox, approval_token_id: tok, idempotency_key: randomUUID() });
      expect(c.ok, JSON.stringify(c.body)).toBe(true);
    } finally {
      await agent.close();
    }
  });

  it('0342 helper: SECURITY DEFINER owned by il_erp_guard, not executable by PUBLIC, fails closed outside a request', async () => {
    const acl = (await admin(DB, (c) => c.query<{ pub: boolean; owner: string; sd: boolean }>(
      `SELECT has_function_privilege('public', p.oid, 'EXECUTE') pub, p.proowner::regrole::text owner, p.prosecdef sd
         FROM pg_proc p WHERE p.oid = 'ledger._approvals_mark_legacy_preview_owner(uuid,text,bigint)'::regprocedure`))).rows[0]!;
    expect(acl).toEqual({ pub: false, owner: 'il_erp_guard', sd: true });
    // outside a gateway request it fails closed (l5_ctx), it never marks or skips silently
    expect(await why(admin(DB, (c) => c.query(`SELECT ledger._approvals_mark_legacy_preview_owner($1, 'MATCH_AR_PAYMENT', 1)`,
      [randomUUID()])))).toMatch(/REQUEST_CONTEXT_REQUIRED/);
  });
});
