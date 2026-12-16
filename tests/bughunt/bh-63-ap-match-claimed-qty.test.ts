// BH-63 (bug hunt round 4): a second AP inbox match against a goods receipt (600) that a DRAFT 700 already claims.
// POST /v1/ap-inbox/{a}/match answered 200 READY_TO_BOOK; POST /v1/ap-inbox/{b}/match with the same grn_document_id
// (new Idempotency-Key) answered 422 VALIDATION_FAILED with the raw Ring 4 trigger text
// 'ck_stock_link_qty: linked 200000 exceeds source quantity 100000'. Under 6-way / 12-way parallel load the losers got
// the same raw 422. Integrity held (one link, no over-billing).
// Rule: ledger.l5_ap_inbox_match (0681) says "the link never claims more than is still unbilled on the receipt", but its
// candidates came from v_grni_unbilled_receipts, which counts only FINALIZED 700 links. A constraint name is not an API
// answer.
// Fix (migration 0742): the candidate quantity is also bounded by the receipt line quantity minus every link already
// on that line (draft matches included, the quantity ck_stock_link_qty checks), so a serial second match answers the
// function's own domain results: AP_NOTHING_TO_BILL (422), or NEEDS_REVIEW with QTY_EXCEEDS_RECEIVED for a partial
// remainder. A race loser that the trigger still refuses gets 409 AP_GRN_CLAIMED_CONCURRENTLY, never the constraint.
// Kept: ck_stock_link_qty as the last line of defence; two half-quantity matches in parallel both succeed; the 0681
// SKU snapshot on the 700 lines.
// Synthetic data only.
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createRestServer } from '../../src/layer5/rest.js';
import { createFreshTestDatabase, dropTestDatabase, physicalDbName } from '../ring1/db-harness.js';
import { admin, gatewayPool, http, inboxInvoice, LOOPBACK, receiveGoods, seedL5Tenant, sha, type L5Fixture } from '../layer5/l5-harness.js';

const DB = 'il_erp_bh63_ap_match_claimed';
let f: L5Fixture;
let pool: Pool;
let rest: Server;
let base: string;

async function q<T extends Record<string, unknown>>(sql: string, args: unknown[] = []): Promise<T[]> {
  return admin(DB, async (c) => (await c.query<T>(sql, args)).rows);
}

const match = (inbox: string, body: Record<string, unknown>) =>
  http(base, 'POST', `/v1/ap-inbox/${inbox}/match`, { bearer: f.ownerIntegrationKey, idem: randomUUID(), body });

async function links(grnDoc: string) {
  const [r] = await q<{ n: number; qty: string }>(
    `SELECT count(*)::int n, COALESCE(sum(linked_qty_scaled4), 0)::text qty FROM ledger.document_line_links WHERE source_doc_id = $1`,
    [grnDoc]);
  return r!;
}

/** no answer carries a Ring 4 constraint name or a 5xx */
function noConstraintLeak(rs: Array<{ status: number; body: Record<string, unknown> }>) {
  for (const r of rs) {
    expect(r.status, JSON.stringify(r.body)).toBeLessThan(500);
    expect(JSON.stringify(r.body)).not.toMatch(/ck_stock_link_qty|exceeds source quantity|document_line_links/);
  }
}

describe('BH-63: a second AP match on a claimed goods receipt answers a domain result, never a constraint name', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    f = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברה סינתטית בע"מ' });
    pool = gatewayPool(DB, 16);
    rest = createRestServer({ pool, securityDrainIntervalMs: 0 });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, () => r()));
    base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
  }, 240_000);

  afterAll(async () => {
    if (rest) await new Promise<void>((r) => rest.close(() => r()));
    if (pool) await pool.end();
    await dropTestDatabase(DB);
  }, 60_000);

  it('serial: the first match books the whole receipt, the second answers 422 AP_NOTHING_TO_BILL (the r4 repro)', async () => {
    const gr = await receiveGoods(DB, f, 10, 10_000);
    const a = await inboxInvoice(DB, f, { net: 100_000, vat: 18_000 });
    const b = await inboxInvoice(DB, f, { net: 100_000, vat: 18_000 });
    const r1 = await match(a, { grn_document_id: gr.docId });
    expect(r1.status, JSON.stringify(r1.body)).toBe(200);
    expect(r1.body.status).toBe('READY_TO_BOOK');
    const r2 = await match(b, { grn_document_id: gr.docId });
    noConstraintLeak([r2]);
    expect(r2.status, JSON.stringify(r2.body)).toBe(422);
    expect(r2.body).toMatchObject({ code: 'AP_NOTHING_TO_BILL' });
    // the same with extracted lines for the full quantity
    const r3 = await match(b, { grn_document_id: gr.docId,
      extracted_lines: [{ grn_line_no: 1, quantity_scaled4: 100_000, line_total_ex_vat_agorot: 100_000 }] });
    noConstraintLeak([r3]);
    expect(r3.status, JSON.stringify(r3.body)).toBe(422);
    expect(r3.body).toMatchObject({ code: 'AP_NOTHING_TO_BILL' });
    expect(await links(gr.docId)).toEqual({ n: 1, qty: '100000' });
    // the second inbox row is untouched and still matchable
    const [ib] = await q<{ status: string; proposed_document_id: string | null }>(
      `SELECT status, proposed_document_id FROM ledger.ap_inbox_invoices WHERE id = $1`, [b]);
    expect(ib).toEqual({ status: 'INBOX', proposed_document_id: null });
  });

  it('serial, partial: 6 of 10 claimed by a draft; a second match for 6 is NEEDS_REVIEW QTY_EXCEEDS_RECEIVED, its link takes 4', async () => {
    const gr = await receiveGoods(DB, f, 10, 10_000);
    const a = await inboxInvoice(DB, f, { net: 60_000, vat: 10_800 });
    const b = await inboxInvoice(DB, f, { net: 60_000, vat: 10_800 });
    const six = [{ grn_line_no: 1, quantity_scaled4: 60_000, line_total_ex_vat_agorot: 60_000 }];
    const r1 = await match(a, { grn_document_id: gr.docId, extracted_lines: six });
    expect(r1.status, JSON.stringify(r1.body)).toBe(200);
    expect(r1.body.status).toBe('READY_TO_BOOK');
    const r2 = await match(b, { grn_document_id: gr.docId, extracted_lines: six });
    noConstraintLeak([r2]);
    expect(r2.status, JSON.stringify(r2.body)).toBe(200);
    expect(r2.body.status).toBe('NEEDS_REVIEW');
    expect(r2.body.mismatches).toContainEqual({ code: 'QTY_EXCEEDS_RECEIVED', grn_line_no: 1, expected: 40_000, actual: 60_000 });
    expect(await links(gr.docId)).toEqual({ n: 2, qty: '100000' });
    // without extracted lines the remainder is what the kernel proposes
    const gr2 = await receiveGoods(DB, f, 10, 10_000);
    const c = await inboxInvoice(DB, f, { net: 60_000, vat: 10_800 });
    const d = await inboxInvoice(DB, f, { net: 40_000, vat: 7_200 });
    expect((await match(c, { grn_document_id: gr2.docId, extracted_lines: six })).status).toBe(200);
    const r4 = await match(d, { grn_document_id: gr2.docId });
    expect(r4.status, JSON.stringify(r4.body)).toBe(200);
    expect(r4.body).toMatchObject({ status: 'READY_TO_BOOK', net_agorot: 40_000 });
    expect(await links(gr2.docId)).toEqual({ n: 2, qty: '100000' });
    // the 0681 SKU snapshot is still written on the 700 lines
    const skus = await q<{ ok: boolean }>(
      `SELECT dl.sku_snapshot IS NOT DISTINCT FROM it.internal_sku AND dl.sku_snapshot IS NOT NULL ok
         FROM ledger.document_lines dl JOIN ledger.items it ON it.tenant_id = dl.tenant_id AND it.id = dl.item_id
        WHERE dl.document_id = $1`, [r4.body.document_id]);
    expect(skus).toEqual([{ ok: true }]);
  });

  for (const n of [6, 12]) {
    it(`parallel: ${n} matches on one receipt -> one 200, the losers a domain 422 or a 409, never the constraint`, async () => {
      const gr = await receiveGoods(DB, f, 10, 10_000);
      const inboxes = await Promise.all(Array.from({ length: n }, () => inboxInvoice(DB, f, { net: 100_000, vat: 18_000 })));
      const rs = await Promise.all(inboxes.map((ib) => match(ib, { grn_document_id: gr.docId })));
      noConstraintLeak(rs);
      expect(rs.filter((r) => r.status === 200).length, JSON.stringify(rs.map((r) => [r.status, r.body.code]))).toBe(1);
      for (const r of rs.filter((x) => x.status !== 200)) {
        expect([[422, 'AP_NOTHING_TO_BILL'], [409, 'AP_GRN_CLAIMED_CONCURRENTLY']], JSON.stringify(r.body))
          .toContainEqual([r.status, r.body.code]);
      }
      expect(await links(gr.docId)).toEqual({ n: 1, qty: '100000' });
    }, 120_000);
  }

  it('race, deterministic: a match blocked behind an uncommitted first match gets 409 AP_GRN_CLAIMED_CONCURRENTLY', async () => {
    const gr = await receiveGoods(DB, f, 10, 10_000);
    const a = await inboxInvoice(DB, f, { net: 100_000, vat: 18_000 });
    const b = await inboxInvoice(DB, f, { net: 100_000, vat: 18_000 });
    // first match in an open gateway-role transaction (same request context as the gateway), not yet committed
    const c = await pool.connect();
    let second: Promise<{ status: number; body: Record<string, unknown> }> | null = null;
    try {
      await c.query('BEGIN');
      const key = f.ownerIntegrationKey;
      const id = (await c.query<{ api_key_id: string }>(`SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)`,
        [key.slice(0, key.lastIndexOf('_')), sha(key)])).rows[0]!.api_key_id;
      await c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'REST', NULL, NULL, $3::inet)`, [id, randomUUID(), LOOPBACK]);
      await c.query('SET LOCAL ROLE il_erp_tier3_post');
      const m1 = (await c.query<{ r: { status: string } }>(`SELECT ledger.l5_ap_inbox_match($1, $2, NULL) r`, [a, gr.docId])).rows[0]!.r;
      expect(m1.status).toBe('READY_TO_BOOK');
      // the second match reads the full remainder (the first link is not committed) and waits on the receipt line lock
      second = match(b, { grn_document_id: gr.docId });
      const deadline = Date.now() + 20_000;
      for (;;) {
        const [w] = await q<{ n: number }>(`SELECT count(*)::int n FROM pg_stat_activity WHERE datname = $1 AND wait_event_type = 'Lock'`,
          [physicalDbName(DB)]);
        if (w!.n > 0) break;
        if (Date.now() > deadline) throw new Error('the second match never waited on the receipt line');
        await new Promise((r) => setTimeout(r, 50));
      }
      await c.query('COMMIT');
    } catch (e) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw e;
    } finally {
      c.release();
    }
    const r2 = await second!;
    noConstraintLeak([r2]);
    expect(r2.status, JSON.stringify(r2.body)).toBe(409);
    expect(r2.body).toMatchObject({ code: 'AP_GRN_CLAIMED_CONCURRENTLY' });
    // the loser's request rolled back whole: no second draft, the inbox row unchanged; a retry answers the serial result
    expect(await links(gr.docId)).toEqual({ n: 1, qty: '100000' });
    const [ib] = await q<{ status: string; proposed_document_id: string | null }>(
      `SELECT status, proposed_document_id FROM ledger.ap_inbox_invoices WHERE id = $1`, [b]);
    expect(ib).toEqual({ status: 'INBOX', proposed_document_id: null });
    const retry = await match(b, { grn_document_id: gr.docId });
    expect(retry.status, JSON.stringify(retry.body)).toBe(422);
    expect(retry.body).toMatchObject({ code: 'AP_NOTHING_TO_BILL' });
  }, 60_000);

  it('control: two half-quantity matches on one receipt in parallel both succeed', async () => {
    const gr = await receiveGoods(DB, f, 10, 10_000);
    const [h1, h2] = await Promise.all([1, 2].map(() => inboxInvoice(DB, f, { net: 50_000, vat: 9_000 })));
    const half = [{ grn_line_no: 1, quantity_scaled4: 50_000, line_total_ex_vat_agorot: 50_000 }];
    const rs = await Promise.all([h1!, h2!].map((ib) => match(ib, { grn_document_id: gr.docId, extracted_lines: half })));
    noConstraintLeak(rs);
    expect(rs.map((r) => [r.status, r.body.status])).toEqual([[200, 'READY_TO_BOOK'], [200, 'READY_TO_BOOK']]);
    expect(await links(gr.docId)).toEqual({ n: 2, qty: '100000' });
  });

  it('last line of defence: ck_stock_link_qty still refuses an over-claiming link written outside the match', async () => {
    const gr = await receiveGoods(DB, f, 10, 10_000);
    const a = await inboxInvoice(DB, f, { net: 100_000, vat: 18_000 });
    const r1 = await match(a, { grn_document_id: gr.docId });
    expect(r1.status).toBe(200);
    const [tl] = await q<{ id: string }>(`SELECT id FROM ledger.document_lines WHERE document_id = $1`, [r1.body.document_id]);
    const err = await admin(DB, async (c) => {
      await c.query('BEGIN');
      try {
        await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [f.tenantId]);
        await c.query(`INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
                         link_kind, is_primary_base_doc, linked_qty_scaled4) VALUES ($1,$2,$3,$4,$5,'FULFILLMENT',false,1)`,
          [f.tenantId, gr.docId, gr.lineId, r1.body.document_id, tl!.id]);
        return null;
      } catch (e) {
        return e as { code?: string; message?: string };
      } finally {
        await c.query('ROLLBACK');
      }
    });
    expect(err?.message ?? '').toMatch(/^ck_stock_link_qty: linked 100001 exceeds source quantity 100000/);
  });
});
