// Priority 1.5: Due Date ("לתשלום עד") End-to-End Tests
// - Customer credit_days / payment_days / payment_term_id inheritance into new 305 due_date
// - Manual due_date override
// - Rejection of due_date < doc_date with HTTP 422 (application/problem+json)
// - Immutability of due_date on FINALIZED documents
// - GET /v1/documents & GET /v1/documents/:id returning due_date, payment_terms_days,
//   payment_term_code, payment_term_name, days_overdue
// - POST /v1/documents/:id/print-pdf rendering "לתשלום עד: DD/MM/YY", "תנאי תשלום: <name>",
//   "יתרה בהנה״ש: <amount>" on 305, and "שולם" (no due date) on paid-in-full 320/400
// - GET /v1/reports/aging and GET /v1/ar/open-items aging by due_date with due_date,
//   days_overdue, and ?overdue_only=true
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { verifyPdfUaStructure } from '../../src/compliance/statutory-report-renderer.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx } from '../ring4/pack-a-harness.js';
import { gatewayPool, http, type L5Fixture, LOOPBACK, seedL5Tenant } from './l5-harness.js';

const DB = `il_erp_p15_${randomUUID().slice(0, 8)}`;
let A: L5Fixture;
let pool: Pool;
let server: Server;
let baseUrl = '';

describe('Priority 1.5: Due Date ("לתשלום עד") on Sales Documents, PDF, and Aging', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510001514',
      deductionsFileNo: '910001510',
      legalName: 'חברת תאריך פירעון סינתטית בע"מ',
    });
    pool = gatewayPool(DB, 10);
    server = createRestServer({ pool, modules: ROUTE_MODULES, securityDrainIntervalMs: 0 });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    baseUrl = `http://${LOOPBACK}:${(server.address() as AddressInfo).port}`;
  }, 120_000);

  afterAll(async () => {
    if (server?.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('inherits customer payment_term_id / payment_days / credit_days, allows manual override, and rejects due_date < doc_date with 422', async () => {
    // Seed a Hebrew payment term ("שוטף+30" = NET 30 days)
    const ptId = await adminTx(DB, A.tenantId, async (c) => {
      const r = await c.query<{ id: string }>(
        `INSERT INTO ledger.payment_terms (tenant_id, term_code, term_name, basis, days_offset, months_offset, is_active)
         VALUES ($1, 'P15_NET30', 'שוטף+30', 'NET_DAYS', 30, 0, true)
         RETURNING id`,
        [A.tenantId],
      );
      return r.rows[0]!.id;
    });

    // Customer 1: has payment_term_id (P15_NET30) + credit_days=45, payment_days=30
    const c1 = await http(baseUrl, 'POST', '/v1/master/customers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_no: 'CUST-P15-PT',
        legal_name: 'לקוח תנאי תשלום בע"מ',
        customer_kind: 'B2C_PRIVATE',
        payment_term_id: ptId,
        credit_days: 45,
        payment_days: 30,
      },
    });
    expect(c1.status, JSON.stringify(c1.body)).toBe(201);
    expect(c1.body.credit_days).toBe(45);
    expect(c1.body.payment_days).toBe(30);
    const cust1Id = c1.body.id as string;

    // Customer 2: no payment_term_id, only payment_days=14 & credit_days=60
    const c2 = await http(baseUrl, 'POST', '/v1/master/customers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_no: 'CUST-P15-DAYS',
        legal_name: 'לקוח ימי תשלום בע"מ',
        customer_kind: 'B2C_PRIVATE',
        credit_days: 60,
        payment_days: 14,
      },
    });
    expect(c2.status, JSON.stringify(c2.body)).toBe(201);
    const cust2Id = c2.body.id as string;

    // Verify GET /v1/master/customers returns credit_days & payment_days
    const custList = await http(baseUrl, 'GET', `/v1/master/customers?customer_no=CUST-P15-PT`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(custList.status).toBe(200);
    const custItem = (custList.body.items as Array<Record<string, unknown>>)[0]!;
    expect(custItem.credit_days).toBe(45);
    expect(custItem.payment_days).toBe(30);

    // 1. Draft 305 for cust1 without due_date or payment_terms_days -> inherits NET30 (+30 days)
    const d1 = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-04-01',
        customer_id: cust1Id,
        lines: [{
          description: 'שירות ייעוץ',
          quantity_scaled4: 10000,
          unit_price_ex_vat_micros: 100000000,
          vat_rule_id: A.vatRules.output18,
        }],
      },
    });
    expect(d1.status, JSON.stringify(d1.body)).toBe(201);
    expect(d1.body.due_date).toBe('2026-05-01');
    const doc1Id = d1.body.document_id as string;

    // Check GET /v1/documents/:id returns all 5 Priority 1.5 fields
    const g1 = await http(baseUrl, 'GET', `/v1/documents/${doc1Id}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(g1.status).toBe(200);
    expect(g1.body).toMatchObject({
      due_date: '2026-05-01',
      payment_terms_days: 30,
      payment_term_code: 'P15_NET30',
      payment_term_name: 'שוטף+30',
    });
    expect(typeof g1.body.days_overdue).toBe('number');

    // Check GET /v1/documents AND GET /v1/documents/paged return the same 5 fields
    const listRes = await http(baseUrl, 'GET', `/v1/documents?doc_type=305`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(listRes.status).toBe(200);
    const listed1 = (listRes.body.items as Array<Record<string, unknown>>).find((x) => x.id === doc1Id)!;
    expect(listed1).toMatchObject({
      due_date: '2026-05-01',
      payment_terms_days: 30,
      payment_term_code: 'P15_NET30',
      payment_term_name: 'שוטף+30',
    });
    expect(typeof listed1.days_overdue).toBe('number');

    const pagedRes = await http(baseUrl, 'GET', `/v1/documents/paged?customer_id=${cust1Id}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(pagedRes.status).toBe(200);
    const paged1 = (pagedRes.body.items as Array<Record<string, unknown>>).find((x) => x.id === doc1Id)!;
    expect(paged1).toMatchObject({
      due_date: '2026-05-01',
      payment_terms_days: 30,
      payment_term_code: 'P15_NET30',
      payment_term_name: 'שוטף+30',
    });

    // 2. Draft 305 for cust2 without due_date -> inherits payment_days (14 days)
    const d2 = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-04-01',
        customer_id: cust2Id,
        lines: [{
          description: 'מוצר א',
          quantity_scaled4: 10000,
          unit_price_ex_vat_micros: 50000000,
          vat_rule_id: A.vatRules.output18,
        }],
      },
    });
    expect(d2.status, JSON.stringify(d2.body)).toBe(201);
    expect(d2.body.due_date).toBe('2026-04-15');

    // 3. Manual due_date override takes precedence over customer terms
    const dOverride = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-04-01',
        due_date: '2026-06-15',
        customer_id: cust1Id,
        lines: [{
          description: 'מוצר ב',
          quantity_scaled4: 10000,
          unit_price_ex_vat_micros: 50000000,
          vat_rule_id: A.vatRules.output18,
        }],
      },
    });
    expect(dOverride.status, JSON.stringify(dOverride.body)).toBe(201);
    expect(dOverride.body.due_date).toBe('2026-06-15');

    // 4. Reject due_date < doc_date with HTTP 422 (application/problem+json)
    const dBad = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-04-10',
        due_date: '2026-04-09',
        customer_id: cust1Id,
      },
    });
    expect(dBad.status).toBe(422);
    expect(dBad.headers.get('content-type')).toContain('application/problem+json');
    expect(dBad.body.code).toBe('DUE_DATE_BEFORE_DOC_DATE');
  });

  it('forbids mutating due_date on FINALIZED documents, prints due_date/terms/GL balance on 305 PDF, and prints "שולם" on 320 PDF', async () => {
    const cust = await http(baseUrl, 'POST', '/v1/master/customers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_no: 'CUST-P15-PDF',
        legal_name: 'לקוח הדפסה פירעון בע"מ',
        customer_kind: 'B2B_DEALER',
        vat_id: '510000318',
        payment_days: 30,
      },
    });
    expect(cust.status).toBe(201);
    const custId = cust.body.id as string;

    // Create & finalize a 305 invoice
    const d305 = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-05-01',
        due_date: '2026-05-31',
        customer_id: custId,
        lines: [{
          description: 'מכירת ציוד',
          quantity_scaled4: 10000,
          unit_price_ex_vat_micros: 100000000,
          vat_rule_id: A.vatRules.output18,
        }],
      },
    });
    expect(d305.status).toBe(201);
    const doc305Id = d305.body.document_id as string;

    const fin305 = await http(baseUrl, 'POST', `/v1/documents/${doc305Id}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(fin305.status, JSON.stringify(fin305.body)).toBe(200);

    // Immutability check: updating due_date on FINALIZED document MUST be blocked by DB trigger
    await expect(
      adminTx(DB, A.tenantId, async (c) => {
        await c.query(
          `UPDATE ledger.documents SET due_date = '2026-07-01' WHERE tenant_id = $1 AND id = $2`,
          [A.tenantId, doc305Id],
        );
      }),
    ).rejects.toThrow();

    // Print PDF for finalized 305 -> must contain "לתשלום עד: 31/05/26", "תנאי תשלום:", "יתרה בהנה״ש:"
    const pdf305Res = await http(baseUrl, 'POST', `/v1/documents/${doc305Id}/print-pdf`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(pdf305Res.status, JSON.stringify(pdf305Res.body)).toBe(200);
    const pdf305Buf = Buffer.from(pdf305Res.body.pdf_base64 as string, 'base64');
    const ver305 = verifyPdfUaStructure(pdf305Buf);
    expect(ver305.valid, ver305.errors.join('; ')).toBe(true);
    const text305 = ver305.extractedPageTexts.join('\n');
    expect(text305).toContain('לתשלום עד: 31/05/26');
    expect(text305).toContain('תנאי תשלום:');
    expect(text305).toContain('יתרה בהנה״ש:');

    // Create & finalize a 320 (tax invoice receipt, paid in full) -> must print "שולם" and NOT "לתשלום עד:"
    const d320 = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '320',
        doc_date: '2026-05-02',
        due_date: '2026-05-02',
        customer_id: custId,
        lines: [{
          description: 'מכירה במזומן',
          quantity_scaled4: 10000,
          unit_price_ex_vat_micros: 100000000,
          vat_rule_id: A.vatRules.output18,
        }],
      },
    });
    expect(d320.status).toBe(201);
    const doc320Id = d320.body.document_id as string;

    const pay320 = await http(baseUrl, 'POST', `/v1/documents/${doc320Id}/payment-lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        payment_method: '1',
        amount_agorot: Number(d320.body.total_inc_vat_agorot),
      },
    });
    expect(pay320.status, JSON.stringify(pay320.body)).toBe(200);

    const fin320 = await http(baseUrl, 'POST', `/v1/documents/${doc320Id}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(fin320.status, JSON.stringify(fin320.body)).toBe(200);

    const pdf320Res = await http(baseUrl, 'POST', `/v1/documents/${doc320Id}/print-pdf`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(pdf320Res.status, JSON.stringify(pdf320Res.body)).toBe(200);
    const pdf320Buf = Buffer.from(pdf320Res.body.pdf_base64 as string, 'base64');
    const ver320 = verifyPdfUaStructure(pdf320Buf);
    expect(ver320.valid, ver320.errors.join('; ')).toBe(true);
    const text320 = ver320.extractedPageTexts.join('\n');
    expect(text320).toContain('שולם');
    expect(text320).not.toContain('לתשלום עד:');
  });

  it('computes aging by due_date on GET /v1/reports/aging and GET /v1/ar/open-items with due_date, days_overdue, and overdue_only=true', async () => {
    const cust = await http(baseUrl, 'POST', '/v1/master/customers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_no: 'CUST-P15-AGE',
        legal_name: 'לקוח גיול לפי פירעון בע"מ',
        customer_kind: 'B2B_DEALER',
        vat_id: '510000417',
      },
    });
    expect(cust.status).toBe(201);
    const custId = cust.body.id as string;

    // Invoice A: doc_date = 2026-01-01, due_date = 2026-01-15 (overdue by 45 days as of 2026-03-01 -> bucket 31_60)
    const invA = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-01-01',
        due_date: '2026-01-15',
        customer_id: custId,
        lines: [{
          description: 'חשבונית בפיגור',
          quantity_scaled4: 10000,
          unit_price_ex_vat_micros: 100000000,
          vat_rule_id: A.vatRules.output18,
        }],
      },
    });
    expect(invA.status).toBe(201);
    const invAId = invA.body.document_id as string;
    const invATotal = Number(invA.body.total_inc_vat_agorot);
    expect((await http(baseUrl, 'POST', `/v1/documents/${invAId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    })).status).toBe(200);

    // Invoice B: doc_date = 2026-01-02, due_date = 2026-03-20 (NOT overdue as of 2026-03-01 -> bucket current, even though doc_date is 58 days old!)
    const invB = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-01-02',
        due_date: '2026-03-20',
        customer_id: custId,
        lines: [{
          description: 'חשבונית שוטפת עתידית',
          quantity_scaled4: 10000,
          unit_price_ex_vat_micros: 200000000,
          vat_rule_id: A.vatRules.output18,
        }],
      },
    });
    expect(invB.status).toBe(201);
    const invBId = invB.body.document_id as string;
    const invBTotal = Number(invB.body.total_inc_vat_agorot);
    expect((await http(baseUrl, 'POST', `/v1/documents/${invBId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    })).status).toBe(200);

    // 1. GET /v1/reports/aging as of 2026-03-01 (default basis = DUE_DATE)
    const agingAll = await http(baseUrl, 'GET', `/v1/reports/aging?party_id=${custId}&as_of_date=2026-03-01`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(agingAll.status, JSON.stringify(agingAll.body)).toBe(200);
    expect(agingAll.body.basis).toBe('DUE_DATE');
    const rowAll = (agingAll.body.rows as Array<Record<string, unknown>>)[0]!;
    expect(rowAll.current_agorot).toBe(invBTotal); // invB is current by due_date (2026-03-20 > 2026-03-01)
    expect(rowAll['31_60_agorot']).toBe(invATotal); // invA is 45 days overdue by due_date (2026-03-01 - 2026-01-15)
    expect(rowAll.due_date).toBe('2026-01-15');
    expect(rowAll.days_overdue).toBe(45);

    // 2. GET /v1/reports/aging?overdue_only=true excludes invB (current) and keeps only invA
    const agingOverdue = await http(baseUrl, 'GET', `/v1/reports/aging?party_id=${custId}&as_of_date=2026-03-01&overdue_only=true`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(agingOverdue.status).toBe(200);
    expect(agingOverdue.body.overdue_only).toBe(true);
    const rowOverdue = (agingOverdue.body.rows as Array<Record<string, unknown>>)[0]!;
    expect(rowOverdue.current_agorot).toBe(0);
    expect(rowOverdue['31_60_agorot']).toBe(invATotal);
    expect(rowOverdue.total_open_agorot).toBe(invATotal);

    // 3. GET /v1/ar/open-items returns due_date & days_overdue on every item
    const oiAll = await http(baseUrl, 'GET', `/v1/ar/open-items?customer_id=${custId}&as_of_date=2026-03-01`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(oiAll.status, JSON.stringify(oiAll.body)).toBe(200);
    const itemsAll = oiAll.body.items as Array<Record<string, unknown>>;
    expect(itemsAll).toHaveLength(2);
    const oiA = itemsAll.find((i) => i.source_doc_id === invAId)!;
    const oiB = itemsAll.find((i) => i.source_doc_id === invBId)!;
    expect(oiA.due_date).toBe('2026-01-15');
    expect(oiA.days_overdue).toBe(45);
    expect(oiB.due_date).toBe('2026-03-20');
    expect(oiB.days_overdue).toBe(0);

    // 4. GET /v1/ar/open-items?overdue_only=true returns only invA
    const oiOverdue = await http(baseUrl, 'GET', `/v1/ar/open-items?customer_id=${custId}&as_of_date=2026-03-01&overdue_only=true`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(oiOverdue.status).toBe(200);
    const itemsOverdue = oiOverdue.body.items as Array<Record<string, unknown>>;
    expect(itemsOverdue).toHaveLength(1);
    expect(itemsOverdue[0]!.source_doc_id).toBe(invAId);
    expect(itemsOverdue[0]!.days_overdue).toBe(45);
  });
});
