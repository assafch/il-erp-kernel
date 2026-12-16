// Layer 5 AR payment matching — security tests: the AGENT key never reaches REST or the mint, tokens are single use
// (AP and AR), an A->B->A edit or a changed payload is refused at commit, a preview touches no counter, the new tables
// are FORCE RLS, and the rebuilt mint-by-approver trigger covers MANAGE_WEBHOOK / MATCH_AR_PAYMENT.
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import type { Pool, PoolClient } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createRestServer } from '../../src/layer5/rest.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { q } from '../ring4/pack-a-harness.js';
import {
  admin, connectAgent, createConsoleSession, gatewayPool, http, inboxInvoice, LOOPBACK, receiveGoods, sha,
} from '../layer5/l5-harness.js';
import {
  agentCommit, type ArFixture, bankCredit, FEE_TOLERANCE, invoice, ownerMint, readyAndApproved, seedArTenant, withAgent,
} from './ar-harness.js';

const DB = 'il_erp_l5_ar_security_test';
let A: ArFixture;
let B: ArFixture;
let pool: Pool;
let rest: Server;
let base: string;

async function asAgentRaw<T>(f: ArFixture, fn: (c: PoolClient) => Promise<T>, role: string | null = 'il_erp_tier3_post'): Promise<T> {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const prefix = f.agentKey.split('_').slice(0, -1).join('_');
    const k = await c.query<{ api_key_id: string }>(`SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)`, [prefix, sha(f.agentKey)]);
    await c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'MCP', 'synthetic-agent', NULL, '127.0.0.1'::inet)`, [k.rows[0]!.api_key_id, randomUUID()]);
    if (role) await c.query(`SET LOCAL ROLE ${role}`);
    return await fn(c);
  } finally {
    await c.query('ROLLBACK').catch(() => undefined);
    c.release();
  }
}

const rejects = async (p: Promise<unknown>): Promise<{ code?: string; message: string }> => {
  try {
    await p;
  } catch (e) {
    return e as { code?: string; message: string };
  }
  throw new Error('expected a refusal, the call succeeded');
};

const snapshot = (table: string) =>
  admin(DB, async (c) => (await c.query<{ h: string | null; n: string }>(
    `SELECT md5(string_agg(t::text, '|' ORDER BY t::text)) h, count(*) n FROM ledger.${table} t`)).rows[0]!);

/** a fresh invoice + exact bank credit (reference hint) for customer b2b2 of `f` */
async function simpleCredit(f: ArFixture, net: number, fee = 0) {
  const inv = await invoice(DB, f, f.customers.b2b2, net);
  const tx = await bankCredit(DB, f, { amount: inv.total - fee, ref: inv.docNo });
  return { inv, tx };
}

describe('Layer 5 AR — security', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedArTenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברה א סינתטית בע"מ',
      tolerance: FEE_TOLERANCE });
    B = await seedArTenant(DB, { env: 'LIVE', vatId: '510000045', deductionsFileNo: '910000041', legalName: 'חברה ב סינתטית בע"מ',
      tolerance: FEE_TOLERANCE });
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

  it('AGENT key on REST: every AR route and the mint answer 403 CHANNEL_FORBIDDEN; the integration key reaches the same routes', async () => {
    const { tx } = await simpleCredit(A, 10_000);
    const id = randomUUID();
    const calls = [
      http(base, 'GET', '/v1/ar/bank-credits', { bearer: A.agentKey }),
      http(base, 'GET', `/v1/ar/customers/${A.customers.b2b2}/open-items`, { bearer: A.agentKey }),
      http(base, 'POST', `/v1/ar/bank-credits/${tx}/match`, { bearer: A.agentKey, idem: randomUUID(), body: {} }),
      http(base, 'GET', `/v1/ar/payment-matches/${id}`, { bearer: A.agentKey }),
      http(base, 'POST', '/v1/previews/match-ar-payment', { bearer: A.agentKey, body: { match_id: id } }),
      http(base, 'POST', `/v1/ar/payment-matches/${id}/commit`, { bearer: A.agentKey, idem: randomUUID(), body: { approval_token_id: id } }),
      http(base, 'POST', '/v1/approvals/tokens', { bearer: A.agentKey, body: { preview_id: id } }),
      // validation runs after authentication: a smuggled field still gets 403
      http(base, 'POST', `/v1/ar/bank-credits/${tx}/match`, { bearer: A.agentKey, idem: randomUUID(), body: { smuggled: 1 } }),
    ];
    for (const r of await Promise.all(calls)) {
      expect(r.status, JSON.stringify(r.body)).toBe(403);
      expect(r.body.code).toBe('CHANNEL_FORBIDDEN');
    }
    const list = await http(base, 'GET', '/v1/ar/bank-credits', { bearer: A.ownerIntegrationKey });
    expect(list.status).toBe(200);
    expect((list.body as unknown as Array<{ id: string }>).map((x) => x.id)).toContain(tx);
    const m = await http(base, 'POST', `/v1/ar/bank-credits/${tx}/match`, { bearer: A.ownerIntegrationKey, idem: randomUUID(), body: {} });
    expect(m.status, JSON.stringify(m.body)).toBe(200);
    expect(m.body.status).toBe('READY_TO_COMMIT');
    const dry = await http(base, 'POST', `/v1/ar/payment-matches/${m.body.match_id}/commit?dry_run=true`,
      { bearer: A.ownerIntegrationKey, idem: randomUUID(), body: { approval_token_id: id } });
    expect(dry.body.code).toBe('DRY_RUN_NOT_SUPPORTED');
  });

  it('AGENT key cannot mint: no MCP tool, the tier role has no EXECUTE, and the function body refuses an API_KEY context', async () => {
    const r = await readyAndApproved(DB, base, pool, A, (await simpleCredit(A, 11_000)).tx).catch(() => null);
    expect(r).not.toBeNull();
    await withAgent(pool, A, async (agent) => {
      const names = (await agent.client.listTools()).tools.map((t) => t.name);
      expect(names.filter((n) => n.startsWith('ar_')).sort()).toEqual(['ar_bank_credits_list', 'ar_open_items', 'ar_payment_commit',
        'ar_payment_match', 'ar_payment_match_get', 'ar_payment_preview', 'ar_settle_open_items']);
      expect(names.some((n) => /mint|approv|token|webhook|sql|query/i.test(n))).toBe(false);
      const t = (await agent.client.callTool({ name: 'approval_mint', arguments: { preview_id: randomUUID() } })) as { isError?: boolean };
      expect(t.isError).toBe(true);
    });
    // a second preview of the same match, minted by the agent itself
    const pv = await withAgent(pool, A, (a) => a.call('ar_payment_preview', { match_id: r!.matchId }));
    const e1 = await rejects(asAgentRaw(A, (c) => c.query('SELECT ledger.mint_approval_token($1)', [pv.body.preview_id])));
    expect(e1.code).toBe('42501');                                               // tier3 has no EXECUTE on the mint
    const e2 = await rejects(asAgentRaw(A, (c) => c.query('SELECT ledger.mint_approval_token($1)', [pv.body.preview_id]), null));
    expect(e2.code).toBe('L5403');
    expect(e2.message).toMatch(/^APPROVAL_MINT_CONSOLE_ONLY/);
    // the agent's user cannot approve its own match in the console either (DUAL control)
    const self = await createConsoleSession(DB, A, A.agentUserId);
    const d = await http(base, 'POST', '/v1/approvals/tokens', { cookie: self.cookie, body: { preview_id: pv.body.preview_id } });
    expect(d.status).toBe(403);
    expect(d.body.code).toBe('APPROVAL_DUAL_CONTROL_VIOLATION');
  });

  it('the database gate: an AGENT context cannot finalize the receipt draft or post the fee entry without consumed console tokens', async () => {
    const { tx } = await simpleCredit(A, 12_000, 500);
    const m = await withAgent(pool, A, (a) => a.call('ar_payment_match', { bank_feed_tx_id: tx, idempotency_key: randomUUID() }));
    expect(m.body).toMatchObject({ status: 'READY_TO_COMMIT', fee_agorot: 500 });
    const e1 = await rejects(asAgentRaw(A, (c) => c.query(
      `SELECT ledger.finalize_document($1,$2,$3,$4,NULL,NULL)`, [A.tenantId, m.body.document_id, A.agentUserId, A.agentKeyId])));
    expect(e1.code).toBe('L5403');
    expect(e1.message).toMatch(/^APPROVAL_TOKEN_REQUIRED/);
    const e2 = await rejects(asAgentRaw(A, (c) => c.query(
      `SELECT ledger.post_entry($1,$2,$3,$4,NULL)`, [A.tenantId, m.body.fee_journal_entry_id, A.agentUserId, A.agentKeyId])));
    expect(e2.code).toBe('L5403');
    expect(e2.message).toMatch(/^APPROVAL_TOKEN_REQUIRED/);
  });

  it('bundle grant: the ONE MATCH_AR_PAYMENT token opens exactly its receipt and its fee entry, only inside the commit transaction', async () => {
    const r = await readyAndApproved(DB, base, pool, A, (await simpleCredit(A, 12_500, 400)).tx);
    const feeJe = r.match.fee_journal_entry_id as string;
    expect(feeJe).toBeTruthy();
    // a second READY match with a fee: its receipt and fee entry must stay closed to the first token
    const otherTx = (await simpleCredit(A, 12_600, 300)).tx;
    const o = await withAgent(pool, A, (a) => a.call('ar_payment_match', { bank_feed_tx_id: otherTx, idempotency_key: randomUUID() }));
    expect(o.body).toMatchObject({ status: 'READY_TO_COMMIT', fee_agorot: 300 });
    const oDoc = o.body.document_id as string;
    const oFee = o.body.fee_journal_entry_id as string;

    const outcome = async (c: { query: (sql: string, params?: unknown[]) => Promise<unknown> }, sql: string, params: unknown[]) => {
      await c.query('SAVEPOINT probe');
      try {
        await c.query(sql, params);
        await c.query('RELEASE SAVEPOINT probe');
        return 'ok';
      } catch (e) {
        await c.query('ROLLBACK TO SAVEPOINT probe');
        const err = e as { code?: string; message: string };
        return `${err.code} ${err.message.split(':')[0]}`;
      }
    };
    // inside the AGENT commit transaction (rolled back at the end)
    const same = await asAgentRaw(A, async (c) => {
      await c.query(`SELECT ledger.commit_ar_payment_match($1,$2,NULL,NULL)`, [r.matchId, r.token]);
      return {
        ownReceipt: await outcome(c, `SELECT ledger.require_human_approval('FINALIZE_DOCUMENT', $1)`, [r.receiptId]),
        ownFee: await outcome(c, `SELECT ledger.require_human_approval('POST_ENTRY', $1)`, [feeJe]),
        crossedAction: await outcome(c, `SELECT ledger.require_human_approval('POST_ENTRY', $1)`, [r.receiptId]),
        otherReceipt: await outcome(c, `SELECT ledger.finalize_document($1,$2,$3,$4,$5,NULL)`,
          [A.tenantId, oDoc, A.agentUserId, A.agentKeyId, r.token]),
        otherFee: await outcome(c, `SELECT ledger.post_entry($1,$2,$3,$4,NULL)`, [A.tenantId, oFee, A.agentUserId, A.agentKeyId]),
        selfGrant: await outcome(c, `INSERT INTO ledger.approval_bundle_grants (xid, tenant_id, approval_token_id, bundle_action_type,
            gated_action_type, target_id) VALUES (pg_current_xact_id(), $1, $2, 'MATCH_AR_PAYMENT', 'FINALIZE_DOCUMENT', $3)`,
          [A.tenantId, r.token, oDoc]),
      };
    });
    expect(same).toEqual({
      ownReceipt: 'ok', ownFee: 'ok',
      crossedAction: 'L5403 APPROVAL_TOKEN_REQUIRED',
      otherReceipt: 'L5403 APPROVAL_TOKEN_REQUIRED',
      otherFee: 'L5403 APPROVAL_TOKEN_REQUIRED',
      selfGrant: '42501 permission denied for table approval_bundle_grants',
    });

    // the real commit; afterwards the grants of that transaction open nothing in any other transaction
    const c1 = await agentCommit(pool, A, r.matchId, r.token);
    expect(c1.ok, JSON.stringify(c1.body)).toBe(true);
    const grants = await q<{ gated_action_type: string; target_id: string; same_xid: boolean }>(DB, A,
      `SELECT b.gated_action_type, b.target_id, b.xid = t.consumed_in_xid same_xid
         FROM ledger.approval_bundle_grants b JOIN ledger.approval_tokens t ON t.id = b.approval_token_id
        WHERE b.approval_token_id = $1 ORDER BY 1`, [r.token]);
    expect(grants).toEqual([{ gated_action_type: 'FINALIZE_DOCUMENT', target_id: r.receiptId, same_xid: true },
      { gated_action_type: 'POST_ENTRY', target_id: feeJe, same_xid: true }]);
    const later = await asAgentRaw(A, async (c) => ({
      receipt: await outcome(c, `SELECT ledger.require_human_approval('FINALIZE_DOCUMENT', $1)`, [r.receiptId]),
      fee: await outcome(c, `SELECT ledger.require_human_approval('POST_ENTRY', $1)`, [feeJe]),
    }));
    expect(later).toEqual({ receipt: 'L5403 APPROVAL_TOKEN_REQUIRED', fee: 'L5403 APPROVAL_TOKEN_REQUIRED' });

    // the guard-only insert trigger: right transaction, consumed bundle token, and only that bundle's own two targets
    const oPv = await withAgent(pool, A, (a) => a.call('ar_payment_preview', { match_id: o.body.match_id }));
    const oTok = await ownerMint(DB, base, A, oPv.body.preview_id as string);
    const guard = await admin(DB, async (c) => {
      await c.query('BEGIN');
      try {
        await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
        await c.query('SET LOCAL ROLE il_erp_guard');
        const ins = (xid: string, tok: string, action: string, target: string) => outcome(c,
          `INSERT INTO ledger.approval_bundle_grants (xid, tenant_id, approval_token_id, bundle_action_type, gated_action_type, target_id)
           VALUES (${xid}, $1, $2, 'MATCH_AR_PAYMENT', $3, $4)`, [A.tenantId, tok, action, target]);
        const res: Record<string, string> = {};
        res.consumedElsewhere = await ins('pg_current_xact_id()', r.token, 'FINALIZE_DOCUMENT', r.receiptId);
        res.notConsumed = await ins('pg_current_xact_id()', oTok, 'FINALIZE_DOCUMENT', oDoc);
        await c.query(`UPDATE ledger.approval_tokens SET consumed_at = now(), consumed_in_xid = pg_current_xact_id(), consumed_by = $2
                        WHERE id = $1`, [oTok, A.ownerId]);
        res.foreignReceipt = await ins('pg_current_xact_id()', oTok, 'FINALIZE_DOCUMENT', r.receiptId);
        res.receiptAsEntry = await ins('pg_current_xact_id()', oTok, 'POST_ENTRY', oDoc);
        res.otherXid = await ins(`(pg_current_xact_id()::text::bigint - 1)::text::xid8`, oTok, 'FINALIZE_DOCUMENT', oDoc);
        res.ownReceipt = await ins('pg_current_xact_id()', oTok, 'FINALIZE_DOCUMENT', oDoc);
        res.ownFee = await ins('pg_current_xact_id()', oTok, 'POST_ENTRY', oFee);
        res.update = await outcome(c, `UPDATE ledger.approval_bundle_grants SET target_id = $1 WHERE approval_token_id = $2`, [r.receiptId, oTok]);
        res.delete = await outcome(c, `DELETE FROM ledger.approval_bundle_grants WHERE approval_token_id = $1`, [r.token]);
        // even the table owner cannot rewrite or remove a grant (append-only trigger)
        await c.query('RESET ROLE');
        await c.query('SET LOCAL ROLE il_erp_owner');
        res.ownerUpdate = await outcome(c, `UPDATE ledger.approval_bundle_grants SET target_id = $1 WHERE approval_token_id = $2`, [r.receiptId, oTok]);
        res.ownerDelete = await outcome(c, `DELETE FROM ledger.approval_bundle_grants WHERE approval_token_id = $1`, [r.token]);
        return res;
      } finally {
        await c.query('ROLLBACK');
      }
    });
    const forbidden = '42501 APPROVAL_BUNDLE_GRANT_FORBIDDEN';
    expect(guard).toEqual({
      consumedElsewhere: forbidden, notConsumed: forbidden, foreignReceipt: forbidden, receiptAsEntry: forbidden, otherXid: forbidden,
      ownReceipt: 'ok', ownFee: 'ok',
      update: '42501 permission denied for table approval_bundle_grants',
      delete: '42501 permission denied for table approval_bundle_grants',
      ownerUpdate: '42501 APPROVAL_BUNDLE_GRANT_IMMUTABLE', ownerDelete: '42501 APPROVAL_BUNDLE_GRANT_IMMUTABLE',
    });
  });

  it('replay (AR): a consumed token is refused with 409 APPROVAL_TOKEN_REPLAYED — on its own match and on another one', async () => {
    const r = await readyAndApproved(DB, base, pool, A, (await simpleCredit(A, 13_000)).tx);
    const ok = await agentCommit(pool, A, r.matchId, r.token);
    expect(ok.ok, JSON.stringify(ok.body)).toBe(true);
    const again = await agentCommit(pool, A, r.matchId, r.token);
    expect(again.body).toMatchObject({ status: 409, code: 'APPROVAL_TOKEN_REPLAYED' });
    const tx2 = (await simpleCredit(A, 13_100)).tx;
    const r2 = await withAgent(pool, A, (a) => a.call('ar_payment_match', { bank_feed_tx_id: tx2, idempotency_key: randomUUID() }));
    const other = await agentCommit(pool, A, r2.body.match_id as string, r.token);
    expect(other.body).toMatchObject({ status: 409, code: 'APPROVAL_TOKEN_REPLAYED' });
    const recons = await q<{ n: string }>(DB, A,
      `SELECT count(*)::text n FROM ledger.external_recon_bank_lines e JOIN ledger.ar_payment_matches m ON m.bank_feed_tx_id = e.bank_feed_tx_id
        WHERE m.id = $1`, [r.matchId]);
    expect(recons[0]!.n).toBe('1');
  });

  it('replay (AP): the second commit of an AP inbox booking with the same token -> 409 APPROVAL_TOKEN_REPLAYED', async () => {
    const gr = await receiveGoods(DB, A, 2, 10_000);
    const inbox = await inboxInvoice(DB, A, { net: 20_000, vat: 3_600 });
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const m = await agent.call('ap_inbox_match', { inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID() });
      expect(m.body.status, JSON.stringify(m.body)).toBe('READY_TO_BOOK');
      const pv = await agent.call('ap_booking_preview', { inbox_id: inbox });
      const token = await ownerMint(DB, base, A, pv.body.preview_id as string);
      // a MATCH_AR_PAYMENT token minted for an AR match does not open the AP booking (action + target + payload bound)
      const ar = await readyAndApproved(DB, base, pool, A, (await simpleCredit(A, 13_200)).tx);
      const cross = await agent.call('ap_booking_commit', { inbox_id: inbox, approval_token_id: ar.token, idempotency_key: randomUUID() });
      expect(cross.ok).toBe(false);
      expect(cross.body.status, JSON.stringify(cross.body)).toBe(403);
      const c1 = await agent.call('ap_booking_commit', { inbox_id: inbox, approval_token_id: token, idempotency_key: randomUUID() });
      expect(c1.ok, JSON.stringify(c1.body)).toBe(true);
      const c2 = await agent.call('ap_booking_commit', { inbox_id: inbox, approval_token_id: token, idempotency_key: randomUUID() });
      expect(c2.body).toMatchObject({ status: 409, code: 'APPROVAL_TOKEN_REPLAYED' });
    } finally {
      await agent.close();
    }
  });

  it('A->B->A: the receipt draft is edited after approval and restored; commit -> 409 REVISION_CONFLICT (an edit before approval fails the mint)', async () => {
    const r = await readyAndApproved(DB, base, pool, A, (await simpleCredit(A, 14_000)).tx);
    const edit = (due: string | null) => admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
      await c.query(`UPDATE ledger.document_payments SET due_date = COALESCE($2::date, due_date + 1) WHERE document_id = $1`, [r.receiptId, due]);
      await c.query('COMMIT');
    });
    const [p] = await q<{ due: string }>(DB, A, `SELECT due_date::text due FROM ledger.document_payments WHERE document_id=$1`, [r.receiptId]);
    await edit(null);
    await edit(p!.due);                                               // byte-identical to what the human approved
    const c = await agentCommit(pool, A, r.matchId, r.token);
    expect(c.body).toMatchObject({ status: 409, code: 'REVISION_CONFLICT' });
    const [d] = await q<{ status: string }>(DB, A, `SELECT status FROM ledger.documents WHERE id=$1`, [r.receiptId]);
    expect(d!.status).toBe('DRAFT');
    const [mm] = await q<{ status: string }>(DB, A, `SELECT status FROM ledger.ar_payment_matches WHERE id=$1`, [r.matchId]);
    expect(mm!.status).toBe('READY_TO_COMMIT');

    // edited between preview and approval: the mint itself refuses
    const { tx } = await simpleCredit(A, 14_100);
    const pre = await withAgent(pool, A, async (a) => {
      const m = await a.call('ar_payment_match', { bank_feed_tx_id: tx, idempotency_key: randomUUID() });
      return { m, pv: await a.call('ar_payment_preview', { match_id: m.body.match_id }) };
    });
    await admin(DB, (cl) => cl.query(`UPDATE ledger.document_payments SET due_date = due_date WHERE document_id = $1`, [pre.m.body.document_id]));
    const s = await createConsoleSession(DB, A, A.ownerId);
    const mint = await http(base, 'POST', '/v1/approvals/tokens', { cookie: s.cookie, body: { preview_id: pre.pv.body.preview_id } });
    expect(mint.status).toBe(409);
    expect(mint.body.code).toBe('REVISION_CONFLICT');
  });

  it('payload hash: the customer name or the fee entry changed after approval (receipt revision unchanged) -> 409 APPROVAL_PAYLOAD_MISMATCH', async () => {
    const r = await readyAndApproved(DB, base, pool, A, (await simpleCredit(A, 15_000)).tx);
    const [cu] = await q<{ legal_name: string }>(DB, A, `SELECT legal_name FROM ledger.customers WHERE id=$1`, [A.customers.b2b2]);
    await admin(DB, (c) => c.query(`UPDATE ledger.customers SET legal_name = 'לקוח מוחלף סינתטי בע"מ' WHERE id = $1`, [A.customers.b2b2]));
    try {
      const c = await agentCommit(pool, A, r.matchId, r.token);
      expect(c.body).toMatchObject({ status: 409, code: 'APPROVAL_PAYLOAD_MISMATCH' });
    } finally {
      await admin(DB, (c) => c.query(`UPDATE ledger.customers SET legal_name = $2 WHERE id = $1`, [A.customers.b2b2, cu!.legal_name]));
    }
    // fee entry: the fee account swapped on the DRAFT entry after the one (receipt + fee) approval
    const f = await readyAndApproved(DB, base, pool, A, (await simpleCredit(A, 15_100, 700)).tx);
    expect(f.match.fee_journal_entry_id).toBeTruthy();
    await admin(DB, (c) => c.query(`UPDATE ledger.journal_lines SET account_id = $2 WHERE journal_entry_id = $1 AND side = 'DEBIT'`,
      [f.match.fee_journal_entry_id, A.r3Accounts.cashOverShort]));
    const c2 = await agentCommit(pool, A, f.matchId, f.token);
    expect(c2.body).toMatchObject({ status: 409, code: 'APPROVAL_PAYLOAD_MISMATCH' });
    const [je] = await q<{ status: string }>(DB, A, `SELECT status FROM ledger.journal_entries WHERE id=$1`, [f.match.fee_journal_entry_id]);
    expect(je!.status).toBe('DRAFT');
    const [rc] = await q<{ status: string }>(DB, A, `SELECT status FROM ledger.documents WHERE id=$1`, [f.receiptId]);
    expect(rc!.status).toBe('DRAFT');
  });

  it('a preview (receipt + fee) leaves document_series / sequence_counters / audit_chain_heads / idempotency_keys untouched, even while they are locked', async () => {
    const { tx } = await simpleCredit(A, 16_000, 900);
    await withAgent(pool, A, async (agent) => {
      const m = await agent.call('ar_payment_match', { bank_feed_tx_id: tx, idempotency_key: randomUUID() });
      expect(m.body).toMatchObject({ status: 'READY_TO_COMMIT', fee_agorot: 900 });
      const before = { s: await snapshot('document_series'), c: await snapshot('sequence_counters'), a: await snapshot('audit_chain_heads'),
        i: await snapshot('idempotency_keys') };
      const pv = await admin(DB, async (c) => {
        await c.query('BEGIN');
        await c.query(`SELECT 1 FROM ledger.document_series FOR UPDATE`);
        await c.query(`SELECT 1 FROM ledger.audit_chain_heads FOR UPDATE`);
        await c.query(`SELECT 1 FROM ledger.sequence_counters FOR UPDATE`);
        try {
          return await Promise.race([
            agent.call('ar_payment_preview', { match_id: m.body.match_id }),
            new Promise<never>((_, rej) => setTimeout(() => rej(new Error('preview blocked on a counter lock')), 5_000)),
          ]);
        } finally {
          await c.query('ROLLBACK');
        }
      });
      expect(pv.ok, JSON.stringify(pv.body)).toBe(true);
      expect(pv.body).toMatchObject({ action_type: 'MATCH_AR_PAYMENT', target_id: m.body.match_id,
                                      fee_journal_entry_id: m.body.fee_journal_entry_id });
      const after = { s: await snapshot('document_series'), c: await snapshot('sequence_counters'), a: await snapshot('audit_chain_heads'),
        i: await snapshot('idempotency_keys') };
      expect(after).toEqual(before);
      // ONE preview (receipt + fee entry); no per-object previews
      const rows = await q<{ action_type: string; target_id: string }>(DB, A,
        `SELECT action_type, target_id FROM ledger.approval_previews
          WHERE request_id = (SELECT request_id FROM ledger.approval_previews WHERE id = $1)`, [pv.body.preview_id]);
      expect(rows).toEqual([{ action_type: 'MATCH_AR_PAYMENT', target_id: m.body.match_id }]);
    });
    const [p] = await admin(DB, async (c) => (await c.query<{ preview: boolean; tier3: boolean; commitT2: boolean; commitT3: boolean }>(
      `SELECT has_function_privilege('il_erp_preview', 'ledger.preview_ar_payment_match(uuid)', 'EXECUTE') preview,
              has_function_privilege('il_erp_tier3_post', 'ledger.preview_ar_payment_match(uuid)', 'EXECUTE') tier3,
              has_function_privilege('il_erp_tier2_draft', 'ledger.commit_ar_payment_match(uuid,uuid,uuid,bigint)', 'EXECUTE') "commitT2",
              has_function_privilege('il_erp_tier3_post', 'ledger.commit_ar_payment_match(uuid,uuid,uuid,bigint)', 'EXECUTE') "commitT3"`)).rows);
    expect(p).toEqual({ preview: true, tier3: false, commitT2: false, commitT3: true });
  });

  it('FORCE RLS on the new tenant tables; tenant B cannot see or match tenant A\'s rows (404)', async () => {
    const t = await admin(DB, async (c) => (await c.query<{ relname: string; rls: boolean; force: boolean; pol: boolean; pub: boolean }>(
      `SELECT c.relname, c.relrowsecurity rls, c.relforcerowsecurity force,
              EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = 'p_tenant_iso') pol,
              has_table_privilege('public', c.oid, 'SELECT') pub
         FROM pg_class c WHERE c.relnamespace = 'ledger'::regnamespace AND c.relname IN ('ar_payment_matches','ar_payment_match_settings')
        ORDER BY 1`)).rows);
    expect(t).toEqual([
      { relname: 'ar_payment_match_settings', rls: true, force: true, pol: true, pub: false },
      { relname: 'ar_payment_matches', rls: true, force: true, pol: true, pub: false },
    ]);
    const { tx } = await simpleCredit(A, 17_000);
    const m = await withAgent(pool, A, (a) => a.call('ar_payment_match', { bank_feed_tx_id: tx, idempotency_key: randomUUID() }));
    expect(m.body.status).toBe('READY_TO_COMMIT');
    await withAgent(pool, B, async (b) => {
      const g = await b.call('ar_payment_match_get', { match_id: m.body.match_id });
      expect(g.body).toMatchObject({ status: 404 });
      const mm = await b.call('ar_payment_match', { bank_feed_tx_id: tx, idempotency_key: randomUUID() });
      expect(mm.body).toMatchObject({ status: 404 });
      const pv = await b.call('ar_payment_preview', { match_id: m.body.match_id });
      expect(pv.body).toMatchObject({ status: 404 });
      const list = await b.call('ar_bank_credits_list', {});
      expect((list.body as unknown as Array<{ id: string }>).map((x) => x.id)).not.toContain(tx);
    });
  });

  it('approval_tokens CHECK + mint-by-approver trigger: MANAGE_WEBHOOK / MATCH_AR_PAYMENT / POST_LOAN_DRAWDOWN mint in the console as the approver; any other insert path is refused', async () => {
    for (const action of ['MANAGE_WEBHOOK', 'MATCH_AR_PAYMENT', 'POST_LOAN_DRAWDOWN']) {
      let target: string = randomUUID();
      let previewId: string;
      if (action === 'MATCH_AR_PAYMENT') {
        // the mint checks the match's draft receipt revision, so this one needs a real match and preview
        const { tx } = await simpleCredit(A, 18_500);
        const pv = await withAgent(pool, A, async (a) => {
          const m = await a.call('ar_payment_match', { bank_feed_tx_id: tx, idempotency_key: randomUUID() });
          return a.call('ar_payment_preview', { match_id: m.body.match_id });
        });
        expect(pv.ok, JSON.stringify(pv.body)).toBe(true);
        target = pv.body.target_id as string;
        previewId = pv.body.preview_id as string;
      } else {
        previewId = await admin(DB, async (c) => (await c.query<{ id: string }>(
          `INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
             payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
           VALUES ($1,'SANDBOX',$2,$3,0,'{}'::jsonb,$4,$5,'API_KEY',$6,$7, now() + interval '30 minutes') RETURNING id`,
          [A.tenantId, action, target, sha(action), A.agentUserId, A.agentKeyId, randomUUID()])).rows[0]!.id);
      }
      const s = await createConsoleSession(DB, A, A.ownerId);
      if (action === 'POST_LOAN_DRAWDOWN') {
        // no such loan: the mint-time loan revision check refuses (covered with a real loan in tests/ring-gaps-d3)
        const m = await http(base, 'POST', '/v1/approvals/tokens', { cookie: s.cookie, body: { preview_id: previewId } });
        expect(m.status, JSON.stringify(m.body)).toBe(409);
        expect(m.body.code).toBe('REVISION_CONFLICT');
      } else {
        const mint = await http(base, 'POST', '/v1/approvals/tokens', { cookie: s.cookie, body: { preview_id: previewId } });
        expect(mint.status, JSON.stringify(mint.body)).toBe(201);
        expect(mint.body).toMatchObject({ action_type: action, target_id: target, approval_mode: 'DUAL' });
        const [tok] = await q<{ approved_by: string }>(DB, A, `SELECT approved_by FROM ledger.approval_tokens WHERE id=$1`, [mint.body.approval_token_id]);
        expect(tok!.approved_by).toBe(A.ownerId);
      }

      // outside a console request the token must name the actor bound to the transaction (Ring 3 rule)
      const insertAs = (bindKey: string | null, approvedBy: string) => admin(DB, async (a) => {
        await a.query('BEGIN');
        try {
          await a.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
          if (bindKey) {
            await a.query('SET LOCAL ROLE il_erp_tier3_post');
            await a.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [A.tenantId, bindKey]);
            await a.query('RESET ROLE');
          }
          await a.query(
            `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
             VALUES ($1,$2,$3,$4,$5, now() + interval '5 minutes')`, [A.tenantId, action, randomUUID(), sha('x'), approvedBy]);
        } finally {
          await a.query('ROLLBACK').catch(() => undefined);
        }
      });
      // the owner is a valid approver, so the older guards let this through; only the rebuilt trigger refuses it
      const unbound = await rejects(insertAs(null, A.ownerId));
      expect(unbound.code).toBe('42501');
      expect(unbound.message).toMatch(/^R3_ACTOR_NOT_BOUND/);
      const other = await rejects(insertAs(A.keys.u1, A.agentUserId));       // bound actor = U1, token names the agent's user
      expect(other.code).toBe('42501');
      expect(other.message).toMatch(/^(R3_TOKEN_MINT_NOT_APPROVER|APPROVAL_TOKEN_SESSION_ACTOR_MISMATCH)/);   // whichever guard trigger fires first
    }
    // control: the same unbound insert for an action type outside the trigger's list is still accepted (legacy path unchanged),
    // so the refusals above come from the MANAGE_WEBHOOK / MATCH_AR_PAYMENT / POST_LOAN_DRAWDOWN block
    await admin(DB, async (a) => {
      await a.query('BEGIN');
      try {
        await a.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
        await a.query(`INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
          VALUES ($1,'FINALIZE_DOCUMENT',$2,$3,$4, now() + interval '5 minutes')`, [A.tenantId, randomUUID(), sha('z'), A.ownerId]);
      } finally {
        await a.query('ROLLBACK');
      }
    });
    // a value outside the list is still refused by the CHECK
    const bad = await rejects(admin(DB, (c) => c.query(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
       VALUES ($1,'NOT_AN_ACTION',$2,$3,$4, now() + interval '5 minutes')`, [A.tenantId, randomUUID(), sha('y'), A.ownerId])));
    expect(bad.code).toBe('23514');
  });
});
