// Layer 5 slice 2: an AI agent settles customer invoices from incoming bank credits, through MCP only.
// The agent reads, matches and previews; a human approves in a console session; the commit books the receipt (400)
// through Ring 2 and reconciles the customer account and the bank line through Ring 3.
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { jcsSha256 } from '../../src/layer5/jcs.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { glBal, q } from '../ring4/pack-a-harness.js';
import { admin, gatewayPool } from '../layer5/l5-harness.js';
import {
  agentCommit, type ArFixture, bankCredit, FEE_TOLERANCE, invoice, ownerMint, readyAndApproved, seedArTenant, THIRD_NAME, TWIN_NAME,
  withAgent,
} from './ar-harness.js';

const DB = 'il_erp_l5_ar_pilot_test';
let A: ArFixture;
let pool: Pool;
let rest: Server;
let base: string;

type Mismatch = { code: string };
const codes = (b: Record<string, unknown>) => (b.mismatches as Mismatch[]).map((m) => m.code).sort();

/** open amount of one invoice on its customer's AR account (0 when fully settled) */
const openOf = async (docId: string) => {
  const [r] = await q<{ open: string | null }>(DB, A,
    `SELECT sum(o.open_signed_agorot)::text open FROM ledger.v_open_items o
       JOIN ledger.journal_entries je ON je.id = o.journal_entry_id
       JOIN ledger.documents d ON d.id = je.source_doc_id
       JOIN ledger.customers cu ON cu.id = d.customer_id AND cu.gl_account_id = o.account_id
      WHERE d.id = $1`, [docId]);
  return Number(r?.open ?? 0);
};

const triage = async (tx: string) =>
  (await q<{ triage_status: string }>(DB, A, `SELECT triage_status FROM ledger.bank_feed_transactions WHERE id=$1`, [tx]))[0]!.triage_status;

describe('Layer 5 AR — customer payments matched by an AI agent with human approval', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedArTenant(DB, {
      env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברת גבייה סינתטית בע"מ', tolerance: FEE_TOLERANCE,
    });
    pool = gatewayPool(DB);
    rest = createRestServer({ pool });
    await new Promise<void>((r) => rest.listen(0, '127.0.0.1', r));
    base = `http://127.0.0.1:${(rest.address() as AddressInfo).port}`;
  }, 240_000);
  afterAll(async () => {
    await new Promise<void>((r) => rest.close(() => r()));
    await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('one payment for several invoices (payer-name hint): match -> preview -> console mint -> commit -> receipt FINALIZED, both invoices settled, bank line reconciled', async () => {
    const i1 = await invoice(DB, A, A.ar.third, 100_000);                 // 1,180.00
    const i2 = await invoice(DB, A, A.ar.third, 50_000);                  //   590.00
    const tx = await bankCredit(DB, A, { amount: i1.total + i2.total, payer: `העברה מאת ${THIRD_NAME}` });
    await withAgent(pool, A, async (agent) => {
      const credits = await agent.call('ar_bank_credits_list', {});
      expect((credits.body as unknown as Array<{ id: string }>).map((c) => c.id)).toContain(tx);
      const open = await agent.call('ar_open_items', { customer_id: A.ar.third });
      expect((open.body as unknown as Array<{ document_id: string; open_agorot: number }>).map((o) => [o.document_id, o.open_agorot]))
        .toEqual([[i1.docId, i1.total], [i2.docId, i2.total]]);

      const m = await agent.call('ar_payment_match', { bank_feed_tx_id: tx, idempotency_key: randomUUID() });
      expect(m.ok, JSON.stringify(m.body)).toBe(true);
      expect(m.body).toMatchObject({ status: 'READY_TO_COMMIT', customer_id: A.ar.third, fee_agorot: 0, mismatches: [],
        receipt_amount_agorot: i1.total + i2.total, fee_journal_entry_id: null });
      expect((m.body.allocations as Array<{ document_id: string; amount_agorot: number }>).map((a) => [a.document_id, a.amount_agorot]))
        .toEqual([[i1.docId, i1.total], [i2.docId, i2.total]]);
      const receiptId = m.body.document_id as string;
      const [rd] = await q<{ doc_type: string; status: string; total: string; created_by: string }>(DB, A,
        `SELECT doc_type, status, total_inc_vat_agorot::text total, created_by FROM ledger.documents WHERE id=$1`, [receiptId]);
      expect(rd).toEqual({ doc_type: '400', status: 'DRAFT', total: String(i1.total + i2.total), created_by: A.agentUserId });

      // no token -> no commit
      const noTok = await agent.call('ar_payment_commit', { match_id: m.body.match_id, approval_token_id: randomUUID(), idempotency_key: randomUUID() });
      expect(noTok.body).toMatchObject({ status: 403, code: 'APPROVAL_TOKEN_INVALID' });

      const pv = await agent.call('ar_payment_preview', { match_id: m.body.match_id });
      expect(pv.ok, JSON.stringify(pv.body)).toBe(true);
      expect(pv.body).toMatchObject({ action_type: 'MATCH_AR_PAYMENT', target_id: m.body.match_id, document_id: receiptId,
                                      fee_journal_entry_id: null });
      expect(jcsSha256(pv.body.payload).toString('hex')).toBe(pv.body.payload_sha256);
      expect((pv.body.payload as { customer: { legal_name: string } }).customer.legal_name).toBe(THIRD_NAME);
      const pending = await agent.call('preview_get', { preview_id: pv.body.preview_id });
      expect(pending.body).toMatchObject({ status: 'PENDING', approval_token_id: null });

      const token = await ownerMint(DB, base, A, pv.body.preview_id as string);
      const polled = await agent.call('preview_get', { preview_id: pv.body.preview_id });
      expect(polled.body).toMatchObject({ status: 'APPROVED', approval_token_id: token });

      const c = await agent.call('ar_payment_commit', { match_id: m.body.match_id, approval_token_id: token, idempotency_key: randomUUID() });
      expect(c.ok, JSON.stringify(c.body)).toBe(true);
      expect(c.body).toMatchObject({ status: 'COMMITTED', document_id: receiptId, document_status: 'FINALIZED', approved_by: A.ownerId });
      expect(c.body.doc_no).not.toBeNull();

      const [d] = await q<{ status: string; finalized_by: string; approval_token_id: string }>(DB, A,
        `SELECT status, finalized_by, approval_token_id FROM ledger.documents WHERE id=$1`, [receiptId]);
      expect(d).toEqual({ status: 'FINALIZED', finalized_by: A.agentUserId, approval_token_id: token });
      expect(await openOf(i1.docId)).toBe(0);
      expect(await openOf(i2.docId)).toBe(0);
      expect(await triage(tx)).toBe('RECONCILED');
      const [mm] = await q<{ status: string; reviewed_by: string }>(DB, A,
        `SELECT status, reviewed_by FROM ledger.ar_payment_matches WHERE id=$1`, [m.body.match_id]);
      expect(mm).toEqual({ status: 'COMMITTED', reviewed_by: A.ownerId });

      // the same token can never be used again
      const again = await agent.call('ar_payment_commit', { match_id: m.body.match_id, approval_token_id: token, idempotency_key: randomUUID() });
      expect(again.body).toMatchObject({ status: 409, code: 'APPROVAL_TOKEN_REPLAYED' });
      // the bank line is done: a new match is refused
      const rematch = await agent.call('ar_payment_match', { bank_feed_tx_id: tx, idempotency_key: randomUUID() });
      expect(rematch.body).toMatchObject({ status: 409 });
    });
  });

  it('partial payment (feed identification): one invoice keeps the rest open; the bank line is fully reconciled', async () => {
    const inv = await invoice(DB, A, A.customers.b2b2, 200_000);           // 2,360.00
    const tx = await bankCredit(DB, A, { amount: 100_000, customer: A.customers.b2b2 });
    const r = await readyAndApproved(DB, base, pool, A, tx);
    expect(r.match).toMatchObject({ customer_id: A.customers.b2b2, fee_agorot: 0, receipt_amount_agorot: 100_000 });
    expect(r.match.allocations).toEqual([expect.objectContaining({ document_id: inv.docId, amount_agorot: 100_000, open_agorot: inv.total })]);
    const c = await agentCommit(pool, A, r.matchId, r.token);
    expect(c.ok, JSON.stringify(c.body)).toBe(true);
    expect(await openOf(inv.docId)).toBe(inv.total - 100_000);
    expect(await triage(tx)).toBe('RECONCILED');
    const [link] = await q<{ link_kind: string; amount: string }>(DB, A,
      `SELECT link_kind, linked_amount_agorot::text amount FROM ledger.document_line_links WHERE target_doc_id=$1`, [r.receiptId]);
    expect(link).toEqual({ link_kind: 'PAYMENT_AGAINST', amount: '100000' });
  });

  it('bank fee inside the tenant tolerance (reference hint): receipt for the full invoice, fee posted to the fee account, ONE human approval', async () => {
    const inv = await invoice(DB, A, A.customers.b2b1, 100_000);           // 1,180.00
    const fee = 1_500;                                                       // 15.00 <= 20.00 tolerance
    const tx = await bankCredit(DB, A, { amount: inv.total - fee, ref: `INV ${inv.docNo}` });
    const feeBefore = await glBal(DB, A, A.ar.feeGl);
    const bankBefore = await glBal(DB, A, A.ar.bankGl);
    const r = await readyAndApproved(DB, base, pool, A, tx);
    expect(r.match).toMatchObject({ customer_id: A.customers.b2b1, fee_agorot: fee, receipt_amount_agorot: inv.total });
    const feeJe = r.match.fee_journal_entry_id as string;
    expect(r.preview).toMatchObject({ fee_journal_entry_id: feeJe });
    expect(r.preview.fee_preview_id).toBeUndefined();
    // one preview row only: the bundle (receipt + fee entry), no per-object FINALIZE_DOCUMENT / POST_ENTRY previews
    const previews = await q<{ action_type: string; target_id: string }>(DB, A,
      `SELECT action_type, target_id FROM ledger.approval_previews WHERE request_id = (SELECT request_id FROM ledger.approval_previews WHERE id=$1)`,
      [r.previewId]);
    expect(previews).toEqual([{ action_type: 'MATCH_AR_PAYMENT', target_id: r.matchId }]);
    // the old second token is refused outright
    const twoTok = await agentCommit(pool, A, r.matchId, r.token, { fee_approval_token_id: randomUUID() });
    expect(twoTok.body).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
    const c = await agentCommit(pool, A, r.matchId, r.token, { expected_total_agorot: inv.total });
    expect(c.ok, JSON.stringify(c.body)).toBe(true);
    expect(c.body).toMatchObject({ status: 'COMMITTED', fee_agorot: fee, fee_journal_entry_id: feeJe });
    const [je] = await q<{ status: string; posted_by: string }>(DB, A, `SELECT status, posted_by FROM ledger.journal_entries WHERE id=$1`, [feeJe]);
    expect(je).toEqual({ status: 'POSTED', posted_by: A.agentUserId });
    expect(await glBal(DB, A, A.ar.feeGl) - feeBefore).toBe(fee);
    expect(await glBal(DB, A, A.ar.bankGl) - bankBefore).toBe(inv.total - fee);   // what actually arrived at the bank
    expect(await openOf(inv.docId)).toBe(0);
    expect(await triage(tx)).toBe('RECONCILED');
    const [ext] = await q<{ n: string; bank: string }>(DB, A,
      `SELECT (SELECT count(*) FROM ledger.reconciliation_lines WHERE reconciliation_id = r.id)::text n,
              (SELECT sum(allocated_signed_agorot) FROM ledger.external_recon_bank_lines WHERE reconciliation_id = r.id)::text bank
         FROM ledger.reconciliations r WHERE r.id = $1`, [c.body.external_reconciliation_id]);
    expect(ext).toEqual({ n: '2', bank: String(inv.total - fee) });
    const tokens = await q<{ action_type: string; consumed: boolean }>(DB, A,
      `SELECT action_type, consumed_at IS NOT NULL consumed FROM ledger.approval_tokens WHERE id = $1`, [r.token]);
    expect(tokens).toEqual([{ action_type: 'MATCH_AR_PAYMENT', consumed: true }]);
    // the one token opened exactly the receipt and the fee entry, in the commit transaction only
    const grants = await q<{ gated_action_type: string; target_id: string }>(DB, A,
      `SELECT gated_action_type, target_id FROM ledger.approval_bundle_grants WHERE approval_token_id = $1 ORDER BY gated_action_type`, [r.token]);
    expect(grants).toEqual([{ gated_action_type: 'FINALIZE_DOCUMENT', target_id: r.receiptId }, { gated_action_type: 'POST_ENTRY', target_id: feeJe }]);
    const [doc] = await q<{ status: string; approval_token_id: string }>(DB, A,
      `SELECT status, approval_token_id FROM ledger.documents WHERE id=$1`, [r.receiptId]);
    expect(doc).toEqual({ status: 'FINALIZED', approval_token_id: r.token });
  });

  it('explicit allocations from the agent across two invoices (partial on the second); the reference names both', async () => {
    const i1 = await invoice(DB, A, A.ar.twinA, 40_000);                     // 472.00
    const i2 = await invoice(DB, A, A.ar.twinA, 60_000);                     // 708.00
    const tx = await bankCredit(DB, A, { amount: 80_000, ref: `${i1.docNo} ${i2.docNo}` });
    const r = await readyAndApproved(DB, base, pool, A, tx, {
      allocations: [{ document_id: i1.docId, amount_agorot: i1.total }, { document_id: i2.docId, amount_agorot: 80_000 - i1.total }],
    });
    expect(r.match.customer_id).toBe(A.ar.twinA);
    const c = await agentCommit(pool, A, r.matchId, r.token);
    expect(c.ok, JSON.stringify(c.body)).toBe(true);
    expect(await openOf(i1.docId)).toBe(0);
    expect(await openOf(i2.docId)).toBe(i2.total - (80_000 - i1.total));
  });

  it('each mismatch stays NEEDS_REVIEW with no drafts, and cannot be previewed or committed', async () => {
    const tw = await invoice(DB, A, A.ar.twinB, 50_000);                    // 590.00
    const tw2 = await invoice(DB, A, A.ar.twinB, 50_000);                   // 590.00 (equal amounts)
    const th = await invoice(DB, A, A.ar.third, 70_000);                    // 826.00
    const cases: Array<{ name: string; credit: Parameters<typeof bankCredit>[2]; args?: Record<string, unknown>; code: string }> = [
      { name: 'no hint at all', credit: { amount: 10_000 }, code: 'CUSTOMER_UNIDENTIFIED' },
      { name: 'payer name shared by two customers', credit: { amount: tw.total, payer: TWIN_NAME }, code: 'CUSTOMER_AMBIGUOUS' },
      { name: 'reference names an invoice of another customer', credit: { amount: th.total, ref: th.docNo },
        args: { customer_id: A.ar.twinB }, code: 'CUSTOMER_HINT_CONFLICT' },
      { name: 'difference above the fee tolerance', credit: { amount: th.total - FEE_TOLERANCE - 1 },
        args: { customer_id: A.ar.third, allocations: [{ document_id: th.docId, amount_agorot: th.total }] }, code: 'DIFFERENCE_OUTSIDE_TOLERANCE' },
      { name: 'allocation above the open amount', credit: { amount: th.total + 100 },
        args: { customer_id: A.ar.third, allocations: [{ document_id: th.docId, amount_agorot: th.total + 100 }] }, code: 'ALLOCATION_EXCEEDS_OPEN' },
      { name: 'allocation to an invoice that is not open for this customer', credit: { amount: tw.total },
        args: { customer_id: A.ar.third, allocations: [{ document_id: tw.docId, amount_agorot: tw.total }] }, code: 'INVOICE_NOT_OPEN' },
      { name: 'payment above everything open', credit: { amount: th.total + 50_000 }, args: { customer_id: A.ar.third }, code: 'UNAPPLIED_AMOUNT' },
      { name: 'two equal invoices, payment equals one', credit: { amount: tw.total }, args: { customer_id: A.ar.twinB }, code: 'AMBIGUOUS_ALLOCATION' },
      { name: 'bank account on another GL than the receipt rule', credit: { amount: th.total, bank: A.ar.otherBankAccount },
        args: { customer_id: A.ar.third }, code: 'BANK_GL_MISMATCH' },
    ];
    await withAgent(pool, A, async (agent) => {
      for (const k of cases) {
        const tx = await bankCredit(DB, A, k.credit);
        const m = await agent.call('ar_payment_match', { bank_feed_tx_id: tx, idempotency_key: randomUUID(), ...(k.args ?? {}) });
        expect(m.ok, `${k.name}: ${JSON.stringify(m.body)}`).toBe(true);
        expect(m.body.status, k.name).toBe('NEEDS_REVIEW');
        expect(codes(m.body), k.name).toEqual([k.code]);
        expect(m.body).toMatchObject({ document_id: null, fee_journal_entry_id: null, allocations: [] });
        const pv = await agent.call('ar_payment_preview', { match_id: m.body.match_id });
        expect(pv.body, k.name).toMatchObject({ status: 409, code: 'AR_MATCH_NOT_READY' });
        const c = await agent.call('ar_payment_commit', { match_id: m.body.match_id, approval_token_id: randomUUID(), idempotency_key: randomUUID() });
        expect(c.ok, k.name).toBe(false);
      }
      // a fee inside the tolerance but no fee account configured
      await admin(DB, (c) => c.query(`UPDATE ledger.ar_payment_match_settings SET fee_gl_account_id = NULL WHERE tenant_id = $1`, [A.tenantId]));
      try {
        const tx = await bankCredit(DB, A, { amount: tw.total + tw2.total - 1_000, payer: TWIN_NAME });
        const m = await agent.call('ar_payment_match', { bank_feed_tx_id: tx, customer_id: A.ar.twinB, idempotency_key: randomUUID() });
        // explicit customer + the shared name: the explicit id is one of the name candidates -> a conflict, not a fee
        expect(codes(m.body)).toEqual(['CUSTOMER_HINT_CONFLICT']);
        const tx2 = await bankCredit(DB, A, { amount: tw.total + tw2.total - 1_000 });
        const m2 = await agent.call('ar_payment_match', { bank_feed_tx_id: tx2, customer_id: A.ar.twinB, idempotency_key: randomUUID() });
        expect(m2.body.status).toBe('NEEDS_REVIEW');
        expect(codes(m2.body)).toEqual(['FEE_ACCOUNT_MISSING']);
      } finally {
        await admin(DB, (c) => c.query(`UPDATE ledger.ar_payment_match_settings SET fee_gl_account_id = $2 WHERE tenant_id = $1`,
          [A.tenantId, A.ar.feeGl]));
      }
      // the agent re-proposes the out-of-tolerance line with a fitting allocation: the NEEDS_REVIEW row is superseded
      const tx = await bankCredit(DB, A, { amount: 50_000 });
      const bad = await agent.call('ar_payment_match', { bank_feed_tx_id: tx, customer_id: A.ar.third,
        allocations: [{ document_id: th.docId, amount_agorot: 60_000 }], idempotency_key: randomUUID() });
      expect(codes(bad.body)).toEqual(['DIFFERENCE_OUTSIDE_TOLERANCE']);
      const good = await agent.call('ar_payment_match', { bank_feed_tx_id: tx, customer_id: A.ar.third,
        allocations: [{ document_id: th.docId, amount_agorot: 50_000 }], idempotency_key: randomUUID() });
      expect(good.body.status, JSON.stringify(good.body)).toBe('READY_TO_COMMIT');
      const rows = await q<{ status: string }>(DB, A,
        `SELECT status FROM ledger.ar_payment_matches WHERE bank_feed_tx_id=$1 ORDER BY created_at`, [tx]);
      expect(rows.map((x) => x.status)).toEqual(['SUPERSEDED', 'READY_TO_COMMIT']);
      // the pending allocation is visible to the next proposal
      const open = await agent.call('ar_open_items', { customer_id: A.ar.third });
      expect((open.body as unknown as Array<{ document_id: string; pending_agorot: number }>).find((o) => o.document_id === th.docId))
        .toMatchObject({ pending_agorot: 50_000 });
    });
  });
});
