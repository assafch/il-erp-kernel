// WP-03 (quotations) Integration Tests:
// - Non-statutory `crm` schema (zero Core->Pack triggers or FKs from ledger to crm)
// - Auto-creation of system UNASSIGNED territory & non-statutory QT-000001 series
// - Server-side integer BIGINT agorot/micros calculations (Zero-Trust Client Boundary)
// - C-25(b): human owner_user_id on every quotation and created_by on converted draft 100 order
// - Tenant isolation (Tenant B cannot read/list Tenant A's quotes)
// - Status transitions (DRAFT -> SENT -> ACCEPTED) freezing crm_quote_lines
// - Conversion to real DRAFT doc_type='100' order, double-conversion rejection, and
//   PG15+ ON DELETE SET NULL (converted_document_id) reverting CONVERTED -> ACCEPTED
// - Tagged PDF/UA-1 print ("הצעת מחיר") with quote_no, valid_until, and non-statutory notice
// - End-to-end REST and MCP (createMcpServer) support
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  QUOTATION_NON_STATUTORY_NOTICE_HE,
  QUOTATION_TITLE_HE,
  STATUTORY_REPORT_END_MARKER,
  verifyPdfUaStructure,
} from '../../src/compliance/statutory-report-renderer.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx } from '../ring4/pack-a-harness.js';
import {
  connectAgent,
  gatewayPool,
  http,
  type L5Fixture,
  LOOPBACK,
  seedL5Tenant,
} from './l5-harness.js';

const DB = 'il_erp_wp03_quotations_test';
let A: L5Fixture;
let B: L5Fixture;
let pool: Pool;
let restServer: Server;
let restUrl = '';

describe('WP-03: Quotations kept in the kernel (C-25(b))', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000318',
      deductionsFileNo: '910000314',
      legalName: 'חברת הצעות מחיר א סינתטית בע"מ',
    });
    B = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000326',
      deductionsFileNo: '910000322',
      legalName: 'חברת הצעות מחיר ב סינתטית בע"מ',
    });
    pool = gatewayPool(DB, 8);
    restServer = createRestServer({
      pool,
      modules: ROUTE_MODULES,
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => restServer.listen(0, LOOPBACK, () => resolve()));
    restUrl = `http://${LOOPBACK}:${(restServer.address() as AddressInfo).port}`;
  }, 300_000);

  afterAll(async () => {
    if (restServer?.listening) await new Promise<void>((resolve) => restServer.close(() => resolve()));
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Schema isolation & RLS
  it('enforces FORCE RLS on all crm tables and zero Core->Pack FKs from ledger to crm', async () => {
    const check = await adminTx(DB, A.tenantId, async (c) => {
      const rls = await c.query<{ relname: string; rls: boolean; force: boolean; pol: boolean }>(
        `SELECT cl.relname, cl.relrowsecurity rls, cl.relforcerowsecurity force,
                EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = cl.oid AND p.polname = 'p_tenant_iso') pol
           FROM pg_class cl
          WHERE cl.relnamespace = 'crm'::regnamespace AND cl.relkind = 'r'
          ORDER BY 1`,
      );
      const coreToPackFks = await c.query<{ conname: string }>(
        `SELECT con.conname
           FROM pg_constraint con
           JOIN pg_class src ON src.oid = con.conrelid
           JOIN pg_class dst ON dst.oid = con.confrelid
          WHERE con.contype = 'f'
            AND src.relnamespace = 'ledger'::regnamespace
            AND dst.relnamespace = 'crm'::regnamespace`,
      );
      return { rls: rls.rows, coreToPackFks: coreToPackFks.rows };
    });

    expect(check.rls.map((r) => r.relname)).toEqual(
      expect.arrayContaining([
        'crm_number_series',
        'crm_quote_lines',
        'crm_quotes',
        'sales_territories',
      ]),
    );
    for (const row of check.rls) {
      expect(row, row.relname).toMatchObject({ rls: true, force: true, pol: true });
    }
    expect(check.coreToPackFks).toEqual([]);
  });

  // ------------------------------------------------------------------ 2. Create, UNASSIGNED territory, QT-000001, server totals, C-25(b)
  let quote1Id = '';

  it('POST /v1/quotations auto-creates UNASSIGNED territory, allocates QT-000001, computes integer totals server-side, and records human owner_user_id', async () => {
    // Line 1: qty 2.5000 (25000) * 100.0000 ILS (100_000_000 micros) = 250.00 ILS (25000 agorot), discount 10.00 ILS (1000) => net 24000 agorot
    // Line 2: qty 1.0000 (10000) * 50.0000 ILS (50_000_000 micros) = 50.00 ILS (5000 agorot)
    // Subtotal = 29000 agorot; header discount = 2000 agorot => net after discount = 27000 agorot
    // VAT @ 18% (1800 bps) = 4860 agorot => total = 31860 agorot
    const res = await http(restUrl, 'POST', '/v1/quotations', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b1,
        valid_until: '2026-07-31',
        discount_tx_minor: 2000,
        notes: 'הצעת מחיר לפרויקט סינתטי',
        lines: [
          {
            item_id: A.pa.items.svc,
            description: 'שירותי ייעוץ סינתטיים',
            extended_notes: 'פירוט מורחב לשורה ראשונה',
            quantity_scaled4: 25_000,
            unit_price_ex_vat_tx_micros: 100_000_000,
            line_discount_tx_minor: 1000,
            vat_rate_bps: 1800,
          },
          {
            description: 'הדרכה באתר הלקוח',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_tx_micros: 50_000_000,
            vat_rate_bps: 1800,
          },
        ],
      },
    });

    expect(res.status, JSON.stringify(res.body)).toBe(201);
    quote1Id = res.body.id as string;
    expect(res.body.quote_no).toBe('QT-000001');
    expect(res.body.status).toBe('DRAFT');
    expect(res.body.territory_code).toBe('UNASSIGNED');
    expect(res.body.is_system_unassigned).toBe(true);
    expect(res.body.owner_user_id).toBe(A.ownerId);
    expect(res.body.created_via_channel).toBe('REST');
    expect(res.body.subtotal_ex_vat_tx_minor).toBe(29000);
    expect(res.body.discount_tx_minor).toBe(2000);
    expect(res.body.vat_estimate_tx_minor).toBe(4860);
    expect(res.body.total_inc_vat_tx_minor).toBe(31860);
    expect((res.body.lines as unknown[]).length).toBe(2);
  });

  // ------------------------------------------------------------------ 3. Read, List & Tenant Isolation
  it('GET /v1/quotations/:id and GET /v1/quotations enforce strict tenant isolation', async () => {
    const getA = await http(restUrl, 'GET', `/v1/quotations/${quote1Id}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(getA.status).toBe(200);
    expect(getA.body.quote_no).toBe('QT-000001');

    const listA = await http(restUrl, 'GET', '/v1/quotations?status=DRAFT', {
      bearer: A.ownerIntegrationKey,
    });
    expect(listA.status).toBe(200);
    const quotesA = listA.body.quotations as Array<{ id: string }>;
    expect(quotesA.some((q) => q.id === quote1Id)).toBe(true);

    // Tenant B cannot GET Tenant A's quote (404)
    const getB = await http(restUrl, 'GET', `/v1/quotations/${quote1Id}`, {
      bearer: B.ownerIntegrationKey,
    });
    expect(getB.status).toBe(404);

    // Tenant B LIST does not return Tenant A's quotes
    const listB = await http(restUrl, 'GET', '/v1/quotations', {
      bearer: B.ownerIntegrationKey,
    });
    expect(listB.status).toBe(200);
    expect((listB.body.quotations as unknown[]).length).toBe(0);
  });

  // ------------------------------------------------------------------ 4. Status transitions & freeze trigger
  it('status transition DRAFT -> SENT -> ACCEPTED freezes crm_quote_lines', async () => {
    const sent = await http(restUrl, 'POST', `/v1/quotations/${quote1Id}/status`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { status: 'SENT' },
    });
    expect(sent.status, JSON.stringify(sent.body)).toBe(200);
    expect(sent.body.status).toBe('SENT');

    // Direct attempt to mutate crm_quote_lines while status = 'SENT' must be blocked by freeze trigger
    const freezeErr = await adminTx(DB, A.tenantId, async (c) => {
      try {
        await c.query(
          `UPDATE crm.crm_quote_lines SET description = 'שינוי אסור' WHERE tenant_id = $1 AND quote_id = $2`,
          [A.tenantId, quote1Id],
        );
        return null;
      } catch (e: unknown) {
        return e as { code?: string; message?: string };
      }
    });
    expect(freezeErr).not.toBeNull();
    expect(freezeErr?.code).toBe('L5409');
    expect(freezeErr?.message).toContain('QUOTE_LINES_FROZEN');

    const accepted = await http(restUrl, 'POST', `/v1/quotations/${quote1Id}/status`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { status: 'ACCEPTED' },
    });
    expect(accepted.status).toBe(200);
    expect(accepted.body.status).toBe('ACCEPTED');
  });

  // ------------------------------------------------------------------ 5. Print PDF ("הצעת מחיר")
  it('POST /v1/quotations/:id/print-pdf returns valid tagged %PDF- with "הצעת מחיר", quote_no, valid_until, and non-statutory notice', async () => {
    const res = await http(restUrl, 'POST', `/v1/quotations/${quote1Id}/print-pdf`, {
      bearer: A.ownerIntegrationKey,
      body: {},
    });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    expect(res.body.title_he).toBe(QUOTATION_TITLE_HE);
    expect(res.body.quote_no).toBe('QT-000001');
    expect(res.body.valid_until).toBe('2026-07-31');
    expect(res.body.content_type).toBe('application/pdf');
    expect(res.body.pdf_ua_tagged).toBe(true);

    const pdfBytes = Buffer.from(res.body.pdf_base64 as string, 'base64');
    expect(pdfBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');

    const verified = verifyPdfUaStructure(pdfBytes);
    expect(verified.valid, verified.errors.join('; ')).toBe(true);
    const pdfText = verified.extractedPageTexts.join('\n');
    expect(pdfText).toContain(QUOTATION_TITLE_HE);
    expect(pdfText).toContain('QT-000001');
    expect(pdfText).toContain('2026-07-31');
    expect(pdfText).toContain(QUOTATION_NON_STATUTORY_NOTICE_HE);
    expect(pdfText).toContain(STATUTORY_REPORT_END_MARKER);
  });

  // ------------------------------------------------------------------ 6. Convert to draft 100 order, reject double-convert, revert on draft delete
  it('POST /v1/quotations/:id/convert-to-order creates draft 100 order, blocks double conversion, and reverts to ACCEPTED when draft order is deleted', async () => {
    const conv = await http(restUrl, 'POST', `/v1/quotations/${quote1Id}/convert-to-order`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { doc_date: '2026-06-20' },
    });
    expect(conv.status, JSON.stringify(conv.body)).toBe(201);
    expect(conv.body.quote_status).toBe('CONVERTED');
    expect(conv.body.doc_type).toBe('100');
    expect(conv.body.document_status).toBe('DRAFT');
    expect(conv.body.actor_user_id).toBe(A.ownerId);
    expect(conv.body.amount_before_discount_agorot).toBe(29000);
    expect(conv.body.doc_discount_agorot).toBe(2000);
    expect(conv.body.amount_after_discount_agorot).toBe(27000);
    expect(conv.body.vat_amount_agorot).toBe(4860);
    expect(conv.body.total_inc_vat_agorot).toBe(31860);
    expect(conv.body.line_count).toBe(2);

    const draftOrderId = conv.body.document_id as string;

    // Verify real ledger.documents + ledger.document_lines rows
    const docCheck = await adminTx(DB, A.tenantId, async (c) => {
      const doc = await c.query<{
        doc_type: string;
        status: string;
        created_by: string;
        external_ref: string;
        total_inc_vat_agorot: string;
      }>(
        `SELECT btrim(doc_type) doc_type, status, created_by, external_ref, total_inc_vat_agorot::text
           FROM ledger.documents WHERE tenant_id = $1 AND id = $2`,
        [A.tenantId, draftOrderId],
      );
      const lines = await c.query<{ line_no: number; description: string; extended_description: string | null }>(
        `SELECT line_no, description, extended_description
           FROM ledger.document_lines WHERE tenant_id = $1 AND document_id = $2 ORDER BY line_no`,
        [A.tenantId, draftOrderId],
      );
      return { doc: doc.rows[0], lines: lines.rows };
    });
    expect(docCheck.doc).toMatchObject({
      doc_type: '100',
      status: 'DRAFT',
      created_by: A.ownerId,
      external_ref: 'QT-000001',
      total_inc_vat_agorot: '31860',
    });
    expect(docCheck.lines).toHaveLength(2);
    expect(docCheck.lines[0]?.extended_description).toBe('פירוט מורחב לשורה ראשונה');

    // Double conversion must fail with 409 QUOTE_ALREADY_CONVERTED
    const doubleConv = await http(restUrl, 'POST', `/v1/quotations/${quote1Id}/convert-to-order`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { doc_date: '2026-06-20' },
    });
    expect(doubleConv.status).toBe(409);

    // Deleting the draft order triggers PG15+ ON DELETE SET NULL (converted_document_id)
    // and tg_crm_quotes_before_update reverts CONVERTED -> ACCEPTED!
    await adminTx(DB, A.tenantId, async (c) => {
      await c.query(`DELETE FROM ledger.document_lines WHERE tenant_id = $1 AND document_id = $2`, [
        A.tenantId,
        draftOrderId,
      ]);
      await c.query(`DELETE FROM ledger.documents WHERE tenant_id = $1 AND id = $2`, [
        A.tenantId,
        draftOrderId,
      ]);
    });

    const afterDelete = await http(restUrl, 'GET', `/v1/quotations/${quote1Id}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(afterDelete.status).toBe(200);
    expect(afterDelete.body.status).toBe('ACCEPTED');
    expect(afterDelete.body.converted_document_id).toBeNull();
  });

  // ------------------------------------------------------------------ 7. MCP support (createMcpServer)
  it('MCP server exposes quote_create, quote_list, quote_get, quote_convert_to_order and executes end-to-end with human actor attribution', async () => {
    const agent = await connectAgent(pool, A.agentKey, 'wp03-quote-agent');
    try {
      const listed = await agent.client.listTools();
      const toolNames = listed.tools.map((t) => t.name);
      expect(toolNames).toContain('quote_create');
      expect(toolNames).toContain('quote_list');
      expect(toolNames).toContain('quote_get');
      expect(toolNames).toContain('quote_set_status');
      expect(toolNames).toContain('quote_convert_to_order');
      expect(toolNames).toContain('quote_print_pdf');

      const created = await agent.call('quote_create', {
        idempotency_key: randomUUID(),
        customer_id: A.customers.b2b1,
        valid_until: '2026-08-15',
        lines: [
          {
            description: 'שורה דרך MCP',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_tx_micros: 200_000_000,
            vat_rate_bps: 1800,
          },
        ],
      });
      expect(created.ok, JSON.stringify(created.body)).toBe(true);
      expect(created.body.quote_no).toBe('QT-000002');
      expect(created.body.created_via_channel).toBe('MCP');
      expect(created.body.actor_agent_id).toBe('wp03-quote-agent');
      expect(created.body.owner_user_id).toBe(A.agentUserId);
      expect(created.body.total_inc_vat_tx_minor).toBe(23600);

      const mcpQuoteId = created.body.id as string;

      const got = await agent.call('quote_get', { quote_id: mcpQuoteId });
      expect(got.ok).toBe(true);
      expect(got.body.quote_no).toBe('QT-000002');

      const listRes = await agent.call('quote_list', { customer_id: A.customers.b2b1 });
      expect(listRes.ok).toBe(true);
      expect((listRes.body.quotations as Array<{ id: string }>).some((q) => q.id === mcpQuoteId)).toBe(true);

      const converted = await agent.call('quote_convert_to_order', {
        idempotency_key: randomUUID(),
        quote_id: mcpQuoteId,
        doc_date: '2026-06-21',
      });
      expect(converted.ok, JSON.stringify(converted.body)).toBe(true);
      expect(converted.body.doc_type).toBe('100');
      expect(converted.body.document_status).toBe('DRAFT');
      expect(converted.body.actor_user_id).toBe(A.agentUserId);
      expect(converted.body.total_inc_vat_agorot).toBe(23600);
    } finally {
      await agent.close();
    }
  });
});
