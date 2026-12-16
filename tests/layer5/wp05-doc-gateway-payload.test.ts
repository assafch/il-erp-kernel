// WP-05 (doc-gateway-payload) Integration Tests:
// - Contract checks for DOC_PAYLOAD_MODULE (pg_proc, il_erp_guard, SECURITY DEFINER, search_path, not PUBLIC, MCP-safe)
// - Credit 330 draft with original_document_id, credit_reason, is_financial_credit, tax_point_date,
//   payment_terms_days -> computed due_date, explicit due_date, and clean C-01 finalization
// - Supplier invoice 700 draft with allocation_number (C-18), declaration_number (C-20), and line metadata
//   (item_family_code, line_account_id -> gl_account_override_id, original_unit_cost_micros)
// - Stock documents (810 / 820) draft + line upsert WITHOUT VAT-rule refusal bug, plus guard checks
// - N:M document_line_links via POST /v1/documents/:id/line-links and GET /v1/documents/:id/line-links
//   (200 delivery -> 305 invoice, C-23 over-link rejection, 305 -> 330 credit, and inline source_document_line_id)
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DOC_PAYLOAD_MODULE, DOC_PAYLOAD_OPERATIONS } from '../../src/layer5/doc-payload-routes.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx } from '../ring4/pack-a-harness.js';
import {
  admin,
  gatewayPool,
  http,
  type L5Fixture,
  LOOPBACK,
  receiveGoods,
  seedL5Tenant,
} from './l5-harness.js';

const DB = 'il_erp_wp05_doc_payload_test';
let A: L5Fixture;
let pool: Pool;
let server: Server;
let baseUrl = '';

describe('WP-05: Document gateway payload, line links, and stock VAT-rule fix', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000516',
      deductionsFileNo: '910000512',
      legalName: 'חברת שדות מסמך סינתטית בע"מ',
    });
    pool = gatewayPool(DB, 8);
    server = createRestServer({
      pool,
      modules: ROUTE_MODULES,
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    baseUrl = `http://${LOOPBACK}:${(server.address() as AddressInfo).port}`;
  }, 300_000);

  afterAll(async () => {
    if (server?.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Contract
  it('contract: DOC_PAYLOAD_MODULE operations match pg_proc (jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, MCP-safe)', async () => {
    const ops = Object.values(DOC_PAYLOAD_OPERATIONS) as Operation[];
    expect(ops.length).toBe(DOC_PAYLOAD_MODULE.routes.length);
    for (const op of ops) {
      expect(mcpToolViolations(op), op.name).toEqual([]);
      const sig = `${op.proc}(${op.argTypes.join(',')})`;
      const r = await admin(DB, (c) =>
        c.query<{ ret: string; owner: string; sd: boolean; pub: boolean; cfg: string[] | null }>(
          `SELECT p.prorettype::regtype::text ret, pg_get_userbyid(p.proowner) owner, p.prosecdef sd,
                  EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x WHERE x.grantee = 0) pub,
                  p.proconfig cfg
             FROM pg_proc p WHERE p.oid = to_regprocedure($1)`,
          [sig],
        ),
      );
      expect(r.rows, `${op.name}: ${sig} missing in pg_proc`).toHaveLength(1);
      expect(r.rows[0], sig).toMatchObject({ ret: 'jsonb', owner: 'il_erp_guard', sd: true, pub: false });
      expect((r.rows[0]!.cfg ?? []).some((x) => x.startsWith('search_path=')), `${sig} search_path`).toBe(true);
    }
  });

  // ------------------------------------------------------------------ 2. Credit 330 with C-01 fields + finalization
  it('creates a 330 credit draft with original_document_id, credit_reason, is_financial_credit, tax_point_date, payment_terms_days -> due_date, and finalizes cleanly (C-01)', async () => {
    // 1. Create & finalize original 305 invoice
    const invDraft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-15',
        payment_terms_days: 30,
        customer_id: A.customers.b2b1,
        lines: [
          {
            item_id: A.pa.items.svc,
            description: 'שירות מקורי לזיכוי',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 100_000_000,
            vat_rule_id: A.vatRules.output18,
          },
        ],
      },
    });
    expect(invDraft.status, JSON.stringify(invDraft.body)).toBe(201);
    expect(invDraft.body.due_date).toBe('2026-07-15');
    const origInvId = invDraft.body.document_id as string;

    const invFin = await http(baseUrl, 'POST', `/v1/documents/${origInvId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(invFin.status, JSON.stringify(invFin.body)).toBe(200);
    expect(invFin.body.final_status).toBe('FINALIZED');

    // 2. Create 330 credit draft referencing the finalized 305
    const creditDraft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '330',
        doc_date: '2026-06-18',
        tax_point_date: '2026-06-15',
        payment_terms_days: 15,
        due_date: '2026-07-05',
        customer_id: A.customers.b2b1,
        original_document_id: origInvId,
        credit_reason: 'הנחת מחיר מוסכמת לאחר הפקה',
        is_financial_credit: true,
        lines: [
          {
            item_id: A.pa.items.svc,
            description: 'זיכוי כספי חלקי',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 40_000_000,
            vat_rule_id: A.vatRules.output18,
          },
        ],
      },
    });
    expect(creditDraft.status, JSON.stringify(creditDraft.body)).toBe(201);
    expect(creditDraft.body).toMatchObject({
      doc_type: '330',
      status: 'DRAFT',
      original_document_id: origInvId,
      credit_reason: 'הנחת מחיר מוסכמת לאחר הפקה',
      tax_point_date: '2026-06-15',
      due_date: '2026-07-05',
      amount_before_discount_agorot: 4_000,
      vat_amount_agorot: 720,
      total_inc_vat_agorot: 4_720,
    });
    const creditId = creditDraft.body.document_id as string;

    // 3. Verify GET /v1/documents/:id exposes persisted header + line fields
    const got = await http(baseUrl, 'GET', `/v1/documents/${creditId}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(got.status, JSON.stringify(got.body)).toBe(200);
    expect(got.body).toMatchObject({
      original_document_id: origInvId,
      credit_reason: 'הנחת מחיר מוסכמת לאחר הפקה',
      tax_point_date: '2026-06-15',
      due_date: '2026-07-05',
    });
    const lines = got.body.lines as Array<Record<string, unknown>>;
    expect(lines).toHaveLength(1);
    expect(lines[0]!.is_financial_credit_only).toBe(true);

    // 4. Finalize 330 credit cleanly (C-01 structural link + credit_reason satisfied)
    const creditFin = await http(baseUrl, 'POST', `/v1/documents/${creditId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(creditFin.status, JSON.stringify(creditFin.body)).toBe(200);
    expect(creditFin.body.final_status).toBe('FINALIZED');
    expect(typeof creditFin.body.doc_no).toBe('string');
  });

  // ------------------------------------------------------------------ 3. Supplier 700 with C-18 allocation_number & C-20 declaration_number
  it('creates a 700 supplier invoice draft with allocation_number (C-18), declaration_number (C-20), and line account/family/original-cost fields', async () => {
    const expAccount = await adminTx(DB, A.tenantId, async (c) =>
      (
        await c.query<{ id: string }>(
          `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND is_active = true AND account_class = 'EXPENSE' LIMIT 1`,
          [A.tenantId],
        )
      ).rows[0]!.id,
    );

    const supDraft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '700',
        doc_date: '2026-06-20',
        tax_point_date: '2026-06-19',
        payment_terms_days: 45,
        supplier_id: A.suppliers.local1,
        supplier_doc_no: 'SUP-700-2026-01',
        allocation_number: '20260620000123456789',
        declaration_number: '26012345678901',
        lines: [
          {
            item_id: A.pa.items.svc,
            item_family_code: 'IMPORT_GOODS',
            description: 'חשבונית ספק יבוא',
            quantity_scaled4: 20_000,
            unit_price_ex_vat_micros: 50_000_000,
            vat_rule_id: A.vatRules.input18Full,
            line_account_id: expAccount,
            original_unit_cost_micros: 48_500_000,
          },
        ],
      },
    });
    expect(supDraft.status, JSON.stringify(supDraft.body)).toBe(201);
    expect(supDraft.body).toMatchObject({
      doc_type: '700',
      status: 'DRAFT',
      due_date: '2026-08-04',
      tax_point_date: '2026-06-19',
      customs_declaration_no: '26012345678901',
      supplier_allocation_number_full: '20260620000123456789',
    });

    const supId = supDraft.body.document_id as string;
    const got = await http(baseUrl, 'GET', `/v1/documents/${supId}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(got.status, JSON.stringify(got.body)).toBe(200);
    expect(got.body).toMatchObject({
      customs_declaration_no: '26012345678901',
      supplier_allocation_number_full: '20260620000123456789',
      supplier_doc_no: 'SUP-700-2026-01',
    });
    const lines = got.body.lines as Array<Record<string, unknown>>;
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({
      item_family_code: 'IMPORT_GOODS',
      gl_account_override_id: expAccount,
      original_unit_cost_micros: 48_500_000,
    });
  });

  // ------------------------------------------------------------------ 4. Stock documents (810 / 820) VAT-rule fix
  it('creates 810/820 stock document drafts and upserts lines cleanly without VAT-rule conflict, while still rejecting VAT on stock docs and missing VAT on commercial docs', async () => {
    const gr = await receiveGoods(DB, A, 5, 10_000, '2026-06-10');

    // 1. 810 stock receipt draft with inline line and NO vat_rule_id
    const stockIn = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '810',
        doc_date: '2026-06-21',
        lines: [
          {
            item_id: gr.item,
            description: 'קליטת מלאי פנימית 810',
            quantity_scaled4: 30_000,
            unit_price_ex_vat_micros: 100_000_000,
            warehouse_id: A.pa.wh.main,
          },
        ],
      },
    });
    expect(stockIn.status, JSON.stringify(stockIn.body)).toBe(201);
    expect(stockIn.body).toMatchObject({
      doc_type: '810',
      status: 'DRAFT',
      amount_before_discount_agorot: 30_000,
      vat_amount_agorot: 0,
      total_inc_vat_agorot: 30_000,
      line_count: 1,
    });

    const got810 = await http(baseUrl, 'GET', `/v1/documents/${stockIn.body.document_id}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(got810.status).toBe(200);
    const lines810 = got810.body.lines as Array<Record<string, unknown>>;
    expect(lines810[0]).toMatchObject({
      vat_rule_id: null,
      vat_rate_bps_snapshot: 0,
      line_vat_agorot: 0,
    });

    // 2. 820 stock issue draft + upsert line with vat_rule_id: null
    const stockOut = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '820',
        doc_date: '2026-06-21',
      },
    });
    expect(stockOut.status, JSON.stringify(stockOut.body)).toBe(201);
    const stockOutId = stockOut.body.document_id as string;

    const upserted = await http(baseUrl, 'POST', `/v1/documents/${stockOutId}/lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        item_id: gr.item,
        description: 'ניפוק מלאי פנימי 820',
        quantity_scaled4: 10_000,
        unit_price_ex_vat_micros: 100_000_000,
        vat_rule_id: null,
        warehouse_id: A.pa.wh.main,
      },
    });
    expect(upserted.status, JSON.stringify(upserted.body)).toBe(200);
    expect(upserted.body).toMatchObject({
      line_no: 1,
      line_total_ex_vat_agorot: 10_000,
      line_vat_agorot: 0,
      document_vat_amount_agorot: 0,
      document_total_inc_vat_agorot: 10_000,
    });

    // 3. Stock document WITH vat_rule_id must be rejected
    const badStock = await http(baseUrl, 'POST', `/v1/documents/${stockOutId}/lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        item_id: gr.item,
        description: 'ניפוק עם מעמ אסור',
        quantity_scaled4: 10_000,
        unit_price_ex_vat_micros: 100_000_000,
        vat_rule_id: A.vatRules.output18,
        warehouse_id: A.pa.wh.main,
      },
    });
    expect(badStock.status).toBeGreaterThanOrEqual(400);

    // 4. Commercial document (305) WITHOUT vat_rule_id must still be rejected
    const badInv = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-21',
        customer_id: A.customers.b2b1,
        lines: [
          {
            item_id: A.pa.items.svc,
            description: 'חשבונית ללא מעמ',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 100_000_000,
          },
        ],
      },
    });
    expect(badInv.status).toBeGreaterThanOrEqual(400);
  });

  // ------------------------------------------------------------------ 5. N:M document_line_links (200 -> 305 -> 330) + C-23 integrity
  it('adds and lists N:M document_line_links via /v1/documents/:id/line-links (200 -> 305 and 305 -> 330) and enforces C-23 single-stock-move qty limit', async () => {
    const gr = await receiveGoods(DB, A, 10, 10_000, '2026-06-10');

    // 1. Create & finalize 200 delivery note for 4 units
    const dnDraft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '200',
        doc_date: '2026-06-22',
        dispatch_timestamp: '2026-06-22T08:30:00Z',
        customer_id: A.customers.b2b1,
        lines: [
          {
            item_id: gr.item,
            description: 'תעודת משלוח סחורה',
            quantity_scaled4: 40_000,
            unit_price_ex_vat_micros: 150_000_000,
            vat_rule_id: A.vatRules.output18,
            warehouse_id: A.pa.wh.main,
          },
        ],
      },
    });
    expect(dnDraft.status, JSON.stringify(dnDraft.body)).toBe(201);
    const dnId = dnDraft.body.document_id as string;

    const dnGet = await http(baseUrl, 'GET', `/v1/documents/${dnId}`, { bearer: A.ownerIntegrationKey });
    const dnLineId = (dnGet.body.lines as Array<{ id: string }>)[0]!.id;

    const dnFin = await http(baseUrl, 'POST', `/v1/documents/${dnId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(dnFin.status, JSON.stringify(dnFin.body)).toBe(200);
    expect(dnFin.body.final_status).toBe('FINALIZED');

    // 2. Create 305 invoice draft for 4 units and link 200 -> 305 via POST /v1/documents/:id/line-links
    const invDraft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-23',
        tax_point_date: '2026-06-22',
        customer_id: A.customers.b2b1,
        lines: [
          {
            item_id: gr.item,
            description: 'חשבונית על בסיס משלוח',
            quantity_scaled4: 40_000,
            unit_price_ex_vat_micros: 150_000_000,
            vat_rule_id: A.vatRules.output18,
            warehouse_id: A.pa.wh.main,
          },
        ],
      },
    });
    expect(invDraft.status, JSON.stringify(invDraft.body)).toBe(201);
    const invId = invDraft.body.document_id as string;
    const invGet = await http(baseUrl, 'GET', `/v1/documents/${invId}`, { bearer: A.ownerIntegrationKey });
    const invLineId = (invGet.body.lines as Array<{ id: string }>)[0]!.id;

    const linkDnToInv = await http(baseUrl, 'POST', `/v1/documents/${invId}/line-links`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        source_doc_id: dnId,
        source_line_id: dnLineId,
        target_line_id: invLineId,
        link_kind: 'FULFILLMENT',
        is_primary_base_doc: true,
        linked_qty_scaled4: 40_000,
      },
    });
    expect(linkDnToInv.status, JSON.stringify(linkDnToInv.body)).toBe(201);
    expect(linkDnToInv.body).toMatchObject({
      source_doc_id: dnId,
      source_line_id: dnLineId,
      target_doc_id: invId,
      target_line_id: invLineId,
      link_kind: 'FULFILLMENT',
      is_primary_base_doc: true,
      linked_qty_scaled4: 40_000,
    });

    // 3. C-23 single-stock-move integrity: another draft trying to link 10_000 more from the already fully linked 200 line must fail
    const overDraft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-23',
        customer_id: A.customers.b2b1,
      },
    });
    expect(overDraft.status).toBe(201);
    const overLink = await http(baseUrl, 'POST', `/v1/documents/${overDraft.body.document_id}/line-links`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        source_line_id: dnLineId,
        link_kind: 'FULFILLMENT',
        linked_qty_scaled4: 10_000,
      },
    });
    expect(overLink.status).toBeGreaterThanOrEqual(400);

    // 4. Read back links via GET /v1/documents/:id/line-links on both 305 and 200
    const invLinks = await http(baseUrl, 'GET', `/v1/documents/${invId}/line-links`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(invLinks.status, JSON.stringify(invLinks.body)).toBe(200);
    expect((invLinks.body.incoming_links as unknown[]).length).toBe(1);
    expect((invLinks.body.outgoing_links as unknown[]).length).toBe(0);

    const dnLinks = await http(baseUrl, 'GET', `/v1/documents/${dnId}/line-links`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(dnLinks.status).toBe(200);
    expect((dnLinks.body.outgoing_links as unknown[]).length).toBe(1);

    // 5. Finalize 305 invoice, then create 330 credit draft and link 305 -> 330 via POST /v1/documents/:id/line-links
    const invFin = await http(baseUrl, 'POST', `/v1/documents/${invId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(invFin.status, JSON.stringify(invFin.body)).toBe(200);
    expect(invFin.body.final_status).toBe('FINALIZED');

    const crDraft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '330',
        doc_date: '2026-06-24',
        customer_id: A.customers.b2b1,
        original_document_id: invId,
        credit_reason: 'החזרת יחידה פגומה',
        is_financial_credit: true,
        lines: [
          {
            item_id: gr.item,
            description: 'זיכוי יחידה אחת',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 150_000_000,
            vat_rule_id: A.vatRules.output18,
            warehouse_id: A.pa.wh.main,
          },
        ],
      },
    });
    expect(crDraft.status, JSON.stringify(crDraft.body)).toBe(201);
    const crId = crDraft.body.document_id as string;
    const crGet = await http(baseUrl, 'GET', `/v1/documents/${crId}`, { bearer: A.ownerIntegrationKey });
    const crLineId = (crGet.body.lines as Array<{ id: string }>)[0]!.id;

    const linkInvToCr = await http(baseUrl, 'POST', `/v1/documents/${crId}/line-links`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        source_line_id: invLineId,
        target_line_id: crLineId,
        link_kind: 'CREDIT_AGAINST',
        linked_qty_scaled4: 10_000,
      },
    });
    expect(linkInvToCr.status, JSON.stringify(linkInvToCr.body)).toBe(201);
    expect(linkInvToCr.body).toMatchObject({
      source_doc_id: invId,
      source_line_id: invLineId,
      target_doc_id: crId,
      target_line_id: crLineId,
      link_kind: 'CREDIT_AGAINST',
      linked_qty_scaled4: 10_000,
    });

    const crLinks = await http(baseUrl, 'GET', `/v1/documents/${crId}/line-links`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(crLinks.status).toBe(200);
    expect((crLinks.body.incoming_links as Array<Record<string, unknown>>)[0]).toMatchObject({
      source_doc_id: invId,
      link_kind: 'CREDIT_AGAINST',
      linked_qty_scaled4: 10_000,
    });

    // 6. Finalize the 330 credit cleanly
    const crFin = await http(baseUrl, 'POST', `/v1/documents/${crId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(crFin.status, JSON.stringify(crFin.body)).toBe(200);
    expect(crFin.body.final_status).toBe('FINALIZED');
  });
});
