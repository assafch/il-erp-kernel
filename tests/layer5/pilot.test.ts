// Layer 5 pilot: an AI agent books a supplier invoice from the AP inbox through MCP only.
// The agent can read, match and preview; it cannot finalize until a human approves the preview in a console session.
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mcpToolOperations } from '../../src/layer5/operation-registry.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { jcsSha256 } from '../../src/layer5/jcs.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { glBal, q } from '../ring4/pack-a-harness.js';
import {
  admin, connectAgent, createConsoleSession, gatewayPool, http, inboxInvoice, type L5Fixture, receiveGoods, seedL5Tenant,
} from './l5-harness.js';

const DB = 'il_erp_l5_pilot_test';
let A: L5Fixture;
let pool: Pool;
let rest: Server;
let base: string;

describe('Layer 5 pilot — AP inbox booked by an AI agent with human approval', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברת פיילוט סינתטית בע"מ' });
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

  it('end to end: inbox -> match (draft 700 linked to the 600) -> preview -> console mint -> commit -> BOOKED, GRNI cleared', async () => {
    const gr = await receiveGoods(DB, A, 10, 10_000, '2026-06-10', true);   // PO 500 -> GRN 600: 10 x 100.00 = 1,000.00 net
    expect(gr.status).toBe('FINALIZED');
    const [poLink] = await q<{ source_line_id: string; link_kind: string }>(DB, A,
      `SELECT source_line_id, link_kind FROM ledger.document_line_links WHERE tenant_id=$1 AND target_doc_id=$2`, [A.tenantId, gr.docId]);
    expect(poLink).toEqual({ source_line_id: gr.poLineId, link_kind: 'FULFILLMENT' });
    const grniBefore = await glBal(DB, A, A.r4Accounts.grni);
    const inbox = await inboxInvoice(DB, A, { net: 100_000, vat: 18_000 });
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const tools = (await agent.client.listTools()).tools.map((t) => t.name).sort();
      expect(tools).toEqual(mcpToolOperations(ROUTE_MODULES).map((o) => o.name).sort());

      const got = await agent.call('ap_inbox_get', { inbox_id: inbox });
      expect(got.ok).toBe(true);
      expect(got.body.status).toBe('INBOX');
      const unbilled = await agent.call('grni_unbilled', { supplier_id: A.suppliers.local1 });
      expect((unbilled.body as unknown as Array<{ line_id: string }>).map((l) => l.line_id)).toContain(gr.lineId);

      const m = await agent.call('ap_inbox_match', { inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID() });
      expect(m.ok, JSON.stringify(m.body)).toBe(true);
      expect(m.body).toMatchObject({ status: 'READY_TO_BOOK', net_agorot: 100_000, vat_agorot: 18_000, total_agorot: 118_000, mismatches: [] });
      const draftId = m.body.document_id as string;
      const links = await q<{ source_line_id: string; link_kind: string; linked_qty_scaled4: string }>(DB, A,
        `SELECT source_line_id, link_kind, linked_qty_scaled4 FROM ledger.document_line_links WHERE tenant_id=$1 AND target_doc_id=$2`,
        [A.tenantId, draftId]);
      expect(links).toEqual([{ source_line_id: gr.lineId, link_kind: 'FULFILLMENT', linked_qty_scaled4: '100000' }]);

      // the agent cannot book without a human-approved token
      const noTok = await agent.call('ap_booking_commit', { inbox_id: inbox, approval_token_id: randomUUID(), idempotency_key: randomUUID() });
      expect(noTok.ok).toBe(false);
      expect(noTok.body).toMatchObject({ status: 403, code: 'APPROVAL_TOKEN_INVALID' });

      const pv = await agent.call('ap_booking_preview', { inbox_id: inbox });
      expect(pv.ok, JSON.stringify(pv.body)).toBe(true);
      const previewId = pv.body.preview_id as string;
      expect(pv.body.payload_sha256).toMatch(/^[0-9a-f]{64}$/);
      // the gateway can recompute exactly what the human will approve (JCS in TypeScript == JCS in the database)
      expect(jcsSha256(pv.body.payload).toString('hex')).toBe(pv.body.payload_sha256);
      expect(JSON.stringify(pv.body.payload)).toMatch(/שורה סינתטית/);
      const pending = await agent.call('preview_get', { preview_id: previewId });
      expect(pending.body).toMatchObject({ status: 'PENDING', approval_token_id: null });

      // a human approves in the console (owner, WebAuthn) — the only path that mints
      const owner = await createConsoleSession(DB, A, A.ownerId);
      const mint = await http(base, 'POST', '/v1/approvals/tokens', { cookie: owner.cookie, body: { preview_id: previewId } });
      expect(mint.status, JSON.stringify(mint.body)).toBe(201);
      expect(mint.body).toMatchObject({ approval_mode: 'DUAL', action_type: 'FINALIZE_DOCUMENT', target_id: draftId });
      // the agent learns the token by polling its own preview (no out-of-band hand-off)
      const polled = await agent.call('preview_get', { preview_id: previewId });
      expect(polled.body).toMatchObject({ status: 'APPROVED', approval_token_id: mint.body.approval_token_id });
      const token = polled.body.approval_token_id as string;

      const commit = await agent.call('ap_booking_commit', { inbox_id: inbox, approval_token_id: token, idempotency_key: randomUUID() });
      expect(commit.ok, JSON.stringify(commit.body)).toBe(true);
      expect(commit.body).toMatchObject({ status: 'BOOKED', document_id: draftId, document_status: 'FINALIZED', approved_by: A.ownerId });

      const [d] = await q<{ status: string; finalized_by: string; approval_token_id: string; created_by: string; doc_no: string | null }>(DB, A,
        `SELECT status, finalized_by, approval_token_id, created_by, doc_no FROM ledger.documents WHERE id=$1`, [draftId]);
      expect(d).toMatchObject({ status: 'FINALIZED', finalized_by: A.agentUserId, approval_token_id: token, created_by: A.agentUserId });
      expect(d!.doc_no).not.toBeNull();
      const [ib] = await q<{ status: string; booked_document_id: string; reviewed_by: string }>(DB, A,
        `SELECT status, booked_document_id, reviewed_by FROM ledger.ap_inbox_invoices WHERE id=$1`, [inbox]);
      expect(ib).toEqual({ status: 'BOOKED', booked_document_id: draftId, reviewed_by: A.ownerId });
      const [tok] = await q<{ consumed_by: string; approval_mode: string }>(DB, A,
        `SELECT consumed_by, approval_mode FROM ledger.approval_tokens WHERE id=$1 AND consumed_at IS NOT NULL`, [token]);
      expect(tok).toEqual({ consumed_by: A.agentUserId, approval_mode: 'DUAL' });

      // GRNI for the receipt line is cleared, and the GRNI account moved back by the received value
      const [u] = await q<{ invoiced: string; unbilled: string }>(DB, A,
        `SELECT invoiced_qty_scaled4 invoiced, unbilled_value_agorot unbilled FROM ledger.v_grni_unbilled_receipts WHERE line_id=$1`, [gr.lineId]);
      expect(u).toEqual({ invoiced: '100000', unbilled: '0' });
      expect(await glBal(DB, A, A.r4Accounts.grni) - grniBefore).toBe(100_000);

      // the same token can never be used again
      const again = await agent.call('ap_booking_commit', { inbox_id: inbox, approval_token_id: token, idempotency_key: randomUUID() });
      expect(again.body).toMatchObject({ status: 409, code: 'APPROVAL_TOKEN_REPLAYED' });
    } finally {
      await agent.close();
    }
  });

  it('mismatch: wrong supplier VAT id and an amount off by 1.00 stay NEEDS_REVIEW and cannot be previewed or booked', async () => {
    const gr = await receiveGoods(DB, A, 4, 25_000);                       // 4 x 250.00 = 1,000.00 net
    const inbox = await inboxInvoice(DB, A, { supplierVatId: '999999998', net: 100_100, vat: 18_018 });
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const m = await agent.call('ap_inbox_match', { inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID() });
      expect(m.ok, JSON.stringify(m.body)).toBe(true);
      expect(m.body.status).toBe('NEEDS_REVIEW');
      const codes = (m.body.mismatches as Array<{ code: string }>).map((x) => x.code).sort();
      expect(codes).toEqual(['NET_AMOUNT', 'SUPPLIER_VAT_ID', 'TOTAL_AMOUNT', 'VAT_AMOUNT']);
      const pv = await agent.call('ap_booking_preview', { inbox_id: inbox });
      expect(pv.body).toMatchObject({ status: 409, code: 'AP_INBOX_NOT_READY' });
      const c = await agent.call('ap_booking_commit', { inbox_id: inbox, approval_token_id: randomUUID(), idempotency_key: randomUUID() });
      expect(c.ok).toBe(false);
      const [ib] = await q<{ status: string; booked_document_id: string | null }>(DB, A,
        `SELECT status, booked_document_id FROM ledger.ap_inbox_invoices WHERE id=$1`, [inbox]);
      expect(ib).toEqual({ status: 'NEEDS_REVIEW', booked_document_id: null });
      const [d] = await admin(DB, async (cl) => (await cl.query(`SELECT d.status FROM ledger.documents d
        JOIN ledger.ap_inbox_invoices i ON i.proposed_document_id = d.id WHERE i.id = $1`, [inbox])).rows);
      expect(d.status).toBe('DRAFT');
    } finally {
      await agent.close();
    }
  });

  it('extracted lines drive the draft: quantity over the receipt (QTY_EXCEEDS_RECEIVED) and a wrong line price (LINE_AMOUNT) are flagged per line', async () => {
    const gr = await receiveGoods(DB, A, 5, 20_000);                       // 5 x 200.00
    const inbox = await inboxInvoice(DB, A, { net: 120_000, vat: 21_600 });
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const m = await agent.call('ap_inbox_match', {
        inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID(),
        extracted_lines: [{ grn_line_no: 1, quantity_scaled4: 60_000, line_total_ex_vat_agorot: 120_000 }],
      });
      expect(m.ok, JSON.stringify(m.body)).toBe(true);
      expect(m.body.status).toBe('NEEDS_REVIEW');
      expect((m.body.mismatches as Array<{ code: string }>).map((x) => x.code)).toEqual(['QTY_EXCEEDS_RECEIVED']);

      // quantity within the receipt, but the line is priced 250.00 a unit instead of 200.00
      const gr2 = await receiveGoods(DB, A, 5, 20_000);
      const inbox2 = await inboxInvoice(DB, A, { net: 75_000, vat: 13_500 });
      const m2 = await agent.call('ap_inbox_match', {
        inbox_id: inbox2, grn_document_id: gr2.docId, idempotency_key: randomUUID(),
        extracted_lines: [{ grn_line_no: 1, quantity_scaled4: 30_000, line_total_ex_vat_agorot: 75_000 }],
      });
      expect(m2.ok, JSON.stringify(m2.body)).toBe(true);
      expect(m2.body.status).toBe('NEEDS_REVIEW');
      expect(m2.body.mismatches).toEqual([{ code: 'LINE_AMOUNT', grn_line_no: 1, expected: 60_000, actual: 75_000 }]);
    } finally {
      await agent.close();
    }
  });
});
