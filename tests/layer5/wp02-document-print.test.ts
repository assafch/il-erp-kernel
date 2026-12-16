// WP-02 (document-print) Integration Tests:
// - C-03: Draft watermark ('טיוטה') without claiming original
// - C-04: One-shot paper original ('מקור') then copy ('העתק') in PAPER_ORIGINAL_ONLY mode
// - C-05: All 6 Appendix E header fields + '*** סוף הפלט ***' inside real tagged %PDF-1.7 (PDF/UA-1)
// - C-12: record_delivery_paper_print for 200/205 with mandatory departure time + rendered departure time
// - Missing print titles for 340, 345, 410, and 800-910 stock documents
// - Audit Console /documents screen & POST /documents/:id/print returning application/pdf
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createConsoleServer } from '../../apps/console/src/server.js';
import {
  getStatutoryDocumentTitleHe,
  renderDocumentForChannel,
  STATUTORY_REPORT_END_MARKER,
  verifyPdfUaStructure,
} from '../../src/compliance/statutory-report-renderer.js';
import { DOCUMENT_PRINT_MODULE } from '../../src/layer5/document-print-routes.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { OPEN_FORMAT_APPENDIX1_DOC_TYPES } from '../../src/ring1/open-format-reports.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx } from '../ring4/pack-a-harness.js';
import {
  createConsoleSession,
  gatewayPool,
  type L5Fixture,
  LOOPBACK,
  receiveGoods,
  seedL5Tenant,
  UA,
} from './l5-harness.js';

const DB = 'il_erp_wp02_doc_print_test';
let A: L5Fixture;
let pool: Pool;
let restServer: Server;
let restUrl = '';
let consoleServer: Server;
let consoleUrl = '';

async function restHttp(
  method: 'GET' | 'POST' | 'PUT',
  path: string,
  opts: { bearer?: string; idemKey?: string; body?: unknown } = {},
): Promise<{ status: number; body: Record<string, unknown>; headers: Headers }> {
  const headers: Record<string, string> = {};
  if (opts.bearer) headers['authorization'] = `Bearer ${opts.bearer}`;
  if (opts.idemKey) headers['idempotency-key'] = opts.idemKey;
  if (opts.body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`${restUrl}${path}`, {
    method,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body, headers: res.headers };
}

describe('WP-02: Document print — paper original, copies, C-12 delivery print, titles, Console PDF', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000219',
      deductionsFileNo: '910000215',
      legalName: 'חברת הדפסת מסמכים סינתטית בע"מ',
    });
    pool = gatewayPool(DB, 8);
    restServer = createRestServer({
      pool,
      modules: ROUTE_MODULES,
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => restServer.listen(0, LOOPBACK, () => resolve()));
    restUrl = `http://${LOOPBACK}:${(restServer.address() as AddressInfo).port}`;

    consoleServer = createConsoleServer({ pool, devLogin: false });
    await new Promise<void>((resolve) => consoleServer.listen(0, LOOPBACK, () => resolve()));
    consoleUrl = `http://${LOOPBACK}:${(consoleServer.address() as AddressInfo).port}`;
  }, 300_000);

  afterAll(async () => {
    if (restServer?.listening) await new Promise<void>((resolve) => restServer.close(() => resolve()));
    if (consoleServer?.listening) await new Promise<void>((resolve) => consoleServer.close(() => resolve()));
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Print titles (340, 345, 410, 800-910)
  it('renders official Hebrew print titles for 340, 345, 410, and 800-910 stock documents into valid PDF/UA-1', () => {
    const requiredCodes = ['340', '345', '410', '800', '810', '820', '830', '840', '900', '910'];
    const appendix1Map = new Map(OPEN_FORMAT_APPENDIX1_DOC_TYPES.map((d) => [d.code, d.nameHe]));

    for (const code of requiredCodes) {
      const expectedTitle = appendix1Map.get(code);
      expect(expectedTitle, `code ${code} must exist in Appendix 1`).toBeTruthy();
      expect(getStatutoryDocumentTitleHe(code)).toBe(expectedTitle);

      const rendered = renderDocumentForChannel({
        status: 'FINALIZED',
        docType: code,
        docNo: `${code}000001`,
        draftUuid: randomUUID(),
        claimProof: null,
        deliveryMode: 'PAPER_ORIGINAL_ONLY',
        mandatoryPrintLegendCode: null,
        channel: 'PDF',
        taxpayerName: 'חברת הדפסת מסמכים סינתטית בע"מ',
        taxpayerVatId: A.tenantVatId,
        docDate: '2026-06-15',
        totalIncVatAgorot: 0n,
      });

      expect(rendered.pdfBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');
      expect(rendered.pdfUaTagged).toBe(true);
      const verified = verifyPdfUaStructure(rendered.pdfBytes);
      expect(verified.valid, `PDF/UA failed for ${code}: ${verified.errors.join('; ')}`).toBe(true);
      const pdfText = verified.extractedPageTexts.join('\n');
      expect(pdfText).toContain(expectedTitle!);
      expect(pdfText).toContain(STATUTORY_REPORT_END_MARKER);
    }
  });

  // ------------------------------------------------------------------ 2. Draft (C-03) & Finalized One-Shot Original/Copy (C-04, C-05)
  let invoiceId = '';

  it('C-03: draft document print returns valid %PDF- with "טיוטה" and does not claim original', async () => {
    const created = await restHttp('POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-15',
        customer_id: A.customers.b2b1,
        lines: [
          {
            item_id: A.pa.items.svc,
            description: 'שירותי הדפסה סינתטיים',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 100_000_000,
            vat_rule_id: A.vatRules.output18,
          },
        ],
      },
    });
    expect(created.status, JSON.stringify(created.body)).toBe(201);
    invoiceId = created.body.document_id as string;

    const draftPrint = await restHttp('POST', `/v1/documents/${invoiceId}/print-pdf`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(draftPrint.status, JSON.stringify(draftPrint.body)).toBe(200);
    expect(draftPrint.body).toMatchObject({
      document_id: invoiceId,
      doc_type: '305',
      status: 'DRAFT',
      copy_label: 'טיוטה',
      copy_status: 'draft',
      claimed_original: false,
      watermark_text: 'טיוטה',
      electronic_doc_label: null,
      content_type: 'application/pdf',
      pdf_ua_tagged: true,
    });

    const pdfBytes = Buffer.from(draftPrint.body.pdf_base64 as string, 'base64');
    expect(pdfBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');
    const verified = verifyPdfUaStructure(pdfBytes);
    expect(verified.valid, verified.errors.join('; ')).toBe(true);
    const pdfText = verified.extractedPageTexts.join('\n');
    expect(pdfText).toContain('טיוטה');
    expect(pdfText).toContain(STATUTORY_REPORT_END_MARKER);

    // No document_signatures row for a DRAFT
    const sigCount = await adminTx(DB, A.tenantId, async (c) =>
      Number((await c.query<{ n: string }>(`SELECT count(*)::text AS n FROM ledger.document_signatures WHERE document_id = $1`, [invoiceId])).rows[0]!.n),
    );
    expect(sigCount).toBe(0);
  });

  it('C-04 & C-05: first print of finalized invoice returns "מקור", second print returns "העתק" (one-shot invariant)', async () => {
    const fin = await restHttp('POST', `/v1/documents/${invoiceId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(fin.status, JSON.stringify(fin.body)).toBe(200);
    expect(fin.body.doc_no).toBeTruthy();

    const firstKey = randomUUID();
    const first = await restHttp('POST', `/v1/documents/${invoiceId}/print-pdf`, {
      bearer: A.ownerIntegrationKey,
      idemKey: firstKey,
      body: {},
    });
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(first.body).toMatchObject({
      document_id: invoiceId,
      doc_type: '305',
      status: 'FINALIZED',
      copy_label: 'מקור',
      copy_status: 'original',
      claimed_original: true,
      watermark_text: null,
      electronic_doc_label: null,
      delivery_mode: 'PAPER_ORIGINAL_ONLY',
      content_type: 'application/pdf',
      pdf_ua_tagged: true,
    });

    const firstPdf = Buffer.from(first.body.pdf_base64 as string, 'base64');
    expect(firstPdf.subarray(0, 5).toString('ascii')).toBe('%PDF-');
    const firstVerified = verifyPdfUaStructure(firstPdf);
    expect(firstVerified.valid, firstVerified.errors.join('; ')).toBe(true);
    const firstText = firstVerified.extractedPageTexts.join('\n');
    expect(firstText).toContain('מקור');
    expect(firstText).not.toContain('מסמך ממוחשב');
    expect(firstText).toContain(A.tenantVatId);
    expect(firstText).toContain('חשבונית מס');
    expect(firstText).toContain('עמוד 1 מתוך 1');
    expect(firstText).toContain(STATUTORY_REPORT_END_MARKER);

    // Second print with a new Idempotency-Key MUST return "העתק"
    const second = await restHttp('POST', `/v1/documents/${invoiceId}/print-pdf`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(second.status, JSON.stringify(second.body)).toBe(200);
    expect(second.body).toMatchObject({
      document_id: invoiceId,
      copy_label: 'העתק',
      copy_status: 'copy',
      claimed_original: false,
      delivery_mode: 'PAPER_ORIGINAL_ONLY',
      electronic_doc_label: null,
    });

    const secondPdf = Buffer.from(second.body.pdf_base64 as string, 'base64');
    expect(secondPdf.subarray(0, 5).toString('ascii')).toBe('%PDF-');
    const secondVerified = verifyPdfUaStructure(secondPdf);
    expect(secondVerified.valid, secondVerified.errors.join('; ')).toBe(true);
    const secondText = secondVerified.extractedPageTexts.join('\n');
    expect(secondText).toContain('העתק');
    expect(secondText).not.toContain('מקור');

    // Third print also returns "העתק" (idempotent read-copy invariant — never issues a second original)
    const third = await restHttp('POST', `/v1/documents/${invoiceId}/print-pdf`, {
      bearer: A.ownerIntegrationKey,
      body: {},
    });
    expect(third.status).toBe(200);
    expect(third.body.copy_label).toBe('העתק');
    expect(third.body.claimed_original).toBe(false);
  });

  // ------------------------------------------------------------------ 3. C-12: Delivery notes 200 & 205 paper print + departure time
  it('C-12: record_delivery_paper_print rejects missing departure_time on 200/205 and succeeds with departure_time; PDF renders departure time', async () => {
    const gr = await receiveGoods(DB, A, 10, 5_000, '2026-06-10');
    const dispatchIso = '2026-06-15T08:30:00+03:00';

    for (const docType of ['200', '205'] as const) {
      const created = await restHttp('POST', '/v1/documents', {
        bearer: A.ownerIntegrationKey,
        idemKey: randomUUID(),
        body: {
          doc_type: docType,
          doc_date: '2026-06-15',
          customer_id: A.customers.b2b1,
          dispatch_timestamp: dispatchIso,
          lines: [
            {
              item_id: gr.item,
              description: `משלוח ${docType} סינתטי`,
              quantity_scaled4: 10_000,
              unit_price_ex_vat_micros: 100_000_000,
              vat_rule_id: A.vatRules.output18,
              warehouse_id: A.pa.wh.main,
            },
          ],
        },
      });
      expect(created.status, JSON.stringify(created.body)).toBe(201);
      const delivId = created.body.document_id as string;

      const fin = await restHttp('POST', `/v1/documents/${delivId}/finalize`, {
        bearer: A.ownerIntegrationKey,
        idemKey: randomUUID(),
        body: {},
      });
      expect(fin.status, JSON.stringify(fin.body)).toBe(200);

      // Print PDF and verify departure time appears in PDF text
      const printed = await restHttp('POST', `/v1/documents/${delivId}/print-pdf`, {
        bearer: A.ownerIntegrationKey,
        idemKey: randomUUID(),
        body: {},
      });
      expect(printed.status, JSON.stringify(printed.body)).toBe(200);
      expect(printed.body.copy_label).toBe('מקור');
      const delivPdf = Buffer.from(printed.body.pdf_base64 as string, 'base64');
      const delivVerified = verifyPdfUaStructure(delivPdf);
      expect(delivVerified.valid, delivVerified.errors.join('; ')).toBe(true);
      expect(delivVerified.extractedPageTexts.join('\n')).toContain('שעת יציאת הטובין:');

      // Missing departure_time MUST be rejected (422 DISPATCH_TIMESTAMP_REQUIRED)
      const missingDep = await restHttp('POST', `/v1/documents/${delivId}/record-paper-print`, {
        bearer: A.ownerIntegrationKey,
        idemKey: randomUUID(),
        body: {},
      });
      expect(missingDep.status).toBe(422);
      expect(missingDep.body.code).toBe('DISPATCH_TIMESTAMP_REQUIRED');

      // With departure_time MUST succeed and stamp delivery_paper_printed_at
      const okDep = await restHttp('POST', `/v1/documents/${delivId}/record-paper-print`, {
        bearer: A.ownerIntegrationKey,
        idemKey: randomUUID(),
        body: { departure_time: dispatchIso },
      });
      expect(okDep.status, JSON.stringify(okDep.body)).toBe(200);
      expect(okDep.body.document_id).toBe(delivId);
      expect(okDep.body.doc_type).toBe(docType);
      expect(typeof okDep.body.delivery_paper_printed_at).toBe('string');
      expect(typeof okDep.body.dispatch_timestamp).toBe('string');

      // Second call MUST be rejected (write-once)
      const dupDep = await restHttp('POST', `/v1/documents/${delivId}/record-paper-print`, {
        bearer: A.ownerIntegrationKey,
        idemKey: randomUUID(),
        body: { departure_time: dispatchIso },
      });
      expect(dupDep.status).toBe(409);
      expect(dupDep.body.code).toBe('DELIVERY_PAPER_ALREADY_PRINTED');
    }
  });

  // ------------------------------------------------------------------ 4. Audit Console print button & application/pdf route
  it('Console: /documents lists documents with Print button and POST /documents/:id/print returns application/pdf (original then copy)', async () => {
    // Create and finalize a fresh invoice for console print testing
    const created = await restHttp('POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-15',
        customer_id: A.customers.b2b1,
        lines: [
          {
            item_id: A.pa.items.svc,
            description: 'חשבונית קונסולה סינתטית',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 50_000_000,
            vat_rule_id: A.vatRules.output18,
          },
        ],
      },
    });
    expect(created.status).toBe(201);
    const consoleDocId = created.body.document_id as string;

    const fin = await restHttp('POST', `/v1/documents/${consoleDocId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(fin.status).toBe(200);

    const sess = await createConsoleSession(DB, A, A.ownerId, {
      mfa: 'WEBAUTHN',
      stepup: 'WEBAUTHN',
      ip: LOOPBACK,
      ua: UA,
    });
    const listRes = await fetch(`${consoleUrl}/documents`, {
      headers: { cookie: sess.cookie, 'user-agent': UA },
    });
    expect(listRes.status).toBe(200);
    const listHtml = await listRes.text();
    expect(listHtml).toContain(`action="/documents/${consoleDocId}/print"`);
    expect(listHtml).toContain('הדפסת מקור (PDF)');

    const csrfMatch = new RegExp(`action="/documents/${consoleDocId}/print"><input type="hidden" name="csrf" value="([^"]+)"`).exec(listHtml);
    expect(csrfMatch, 'CSRF token must be present in print form').not.toBeNull();
    const csrf = csrfMatch![1]!;

    // First console print -> original application/pdf
    const firstPrint = await fetch(`${consoleUrl}/documents/${consoleDocId}/print`, {
      method: 'POST',
      headers: {
        cookie: sess.cookie,
        'user-agent': UA,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf }).toString(),
    });
    if (firstPrint.status !== 200) {
      throw new Error(`Console print failed ${firstPrint.status}: ${await firstPrint.text()}`);
    }
    expect(firstPrint.status).toBe(200);
    expect(firstPrint.headers.get('content-type')).toBe('application/pdf');
    expect(firstPrint.headers.get('content-disposition')).toMatch(/^inline; filename="doc-305-.*-original\.pdf"$/);
    expect(firstPrint.headers.get('x-copy-status')).toBe('original');
    const firstBuf = Buffer.from(await firstPrint.arrayBuffer());
    expect(firstBuf.subarray(0, 5).toString('ascii')).toBe('%PDF-');
    const v1 = verifyPdfUaStructure(firstBuf);
    expect(v1.valid, v1.errors.join('; ')).toBe(true);
    expect(v1.extractedPageTexts.join('\n')).toContain('מקור');

    // Second console print -> copy application/pdf
    const secondPrint = await fetch(`${consoleUrl}/documents/${consoleDocId}/print`, {
      method: 'POST',
      headers: {
        cookie: sess.cookie,
        'user-agent': UA,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf }).toString(),
    });
    expect(secondPrint.status).toBe(200);
    expect(secondPrint.headers.get('content-type')).toBe('application/pdf');
    expect(secondPrint.headers.get('content-disposition')).toMatch(/^inline; filename="doc-305-.*-copy\.pdf"$/);
    expect(secondPrint.headers.get('x-copy-status')).toBe('copy');
    const secondBuf = Buffer.from(await secondPrint.arrayBuffer());
    expect(secondBuf.subarray(0, 5).toString('ascii')).toBe('%PDF-');
    const v2 = verifyPdfUaStructure(secondBuf);
    expect(v2.valid, v2.errors.join('; ')).toBe(true);
    expect(v2.extractedPageTexts.join('\n')).toContain('העתק');
  });
});
