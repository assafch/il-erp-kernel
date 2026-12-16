// WP-03 (quotations): Non-statutory quotations kept in the kernel (C-25(b)).
// Exposes create, list, get, status transition, conversion to draft `100` sales order,
// and PDF/UA-1 print ("הצעת מחיר") over REST and MCP.
import { createHash } from 'node:crypto';
import type { ClientBase } from 'pg';
import { z } from 'zod';
import { renderQuotationPdf } from '../compliance/statutory-report-renderer.js';
import { ProblemError } from './errors.js';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const quoteLineInput = z
  .object({
    item_id: uuid().optional(),
    description: nonBlank(30),
    extended_notes: z.string().max(120).optional(),
    trans_uom_desc: nonBlank(20).optional(),
    uom_factor_micros: safeInt().min(1).optional(),
    quantity_scaled4: safeInt().min(1),
    unit_price_ex_vat_tx_micros: safeInt().min(0),
    line_discount_tx_minor: safeInt().min(0).optional(),
    vat_rate_bps: int32().min(0).max(9999).optional(),
  })
  .strict();

interface QuoteDbPayload {
  id: string;
  quote_no: string;
  customer_id: string;
  customer_name: string;
  customer_vat_id: string | null;
  currency_code: string;
  valid_until: string;
  status: string;
  subtotal_ex_vat_tx_minor: number;
  discount_tx_minor: number;
  vat_estimate_tx_minor: number;
  total_inc_vat_tx_minor: number;
  notes: string | null;
  taxpayer_name: string;
  taxpayer_vat_id: string;
  server_now: string;
  lines: Array<{
    line_no: number;
    description: string;
    extended_notes: string | null;
    trans_uom_desc: string;
    quantity_scaled4: number;
    unit_price_ex_vat_tx_micros: number;
    line_discount_tx_minor: number;
    line_total_ex_vat_tx_minor: number;
    vat_rate_bps: number;
  }>;
}

export interface QuotationPrintPdfResult {
  quote_id: string;
  quote_no: string;
  title_he: string;
  status: string;
  valid_until: string;
  non_statutory_notice_he: string;
  content_type: 'application/pdf';
  filename: string;
  pdf_sha256: string;
  pdf_byte_length: number;
  pdf_ua_tagged: boolean;
  pdf_base64: string;
}

function safeFileSegment(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_-]/g, '');
  return cleaned.length > 0 ? cleaned : 'quote';
}

export async function printQuotationPdf(
  client: ClientBase,
  quoteId: string,
): Promise<QuotationPrintPdfResult> {
  const res = await client.query<{ r: QuoteDbPayload | null }>(
    `SELECT crm.gw_quote_get($1::uuid) AS r`,
    [quoteId],
  );
  const q = res.rows[0]?.r;
  if (!q) {
    throw new ProblemError(404, 'NOT_FOUND', 'quotation not found');
  }

  const rendered = renderQuotationPdf({
    quoteNo: q.quote_no,
    status: q.status,
    validUntil: q.valid_until,
    currencyCode: q.currency_code,
    taxpayerName: q.taxpayer_name,
    taxpayerVatId: q.taxpayer_vat_id,
    customerName: q.customer_name,
    customerVatId: q.customer_vat_id,
    subtotalExVatTxMinor: q.subtotal_ex_vat_tx_minor,
    discountTxMinor: q.discount_tx_minor,
    vatEstimateTxMinor: q.vat_estimate_tx_minor,
    totalIncVatTxMinor: q.total_inc_vat_tx_minor,
    notes: q.notes,
    createdAtIso: new Date(q.server_now).toISOString(),
    lines: q.lines.map((ln) => ({
      lineNo: ln.line_no,
      description: ln.description,
      extendedNotes: ln.extended_notes,
      transUomDesc: ln.trans_uom_desc,
      quantityScaled4: ln.quantity_scaled4,
      unitPriceExVatTxMicros: ln.unit_price_ex_vat_tx_micros,
      lineDiscountTxMinor: ln.line_discount_tx_minor,
      lineTotalExVatTxMinor: ln.line_total_ex_vat_tx_minor,
      vatRateBps: ln.vat_rate_bps,
    })),
  });

  const pdfSha256 = createHash('sha256').update(rendered.pdfBytes).digest('hex');
  return {
    quote_id: q.id,
    quote_no: q.quote_no,
    title_he: rendered.titleHe,
    status: q.status,
    valid_until: q.valid_until,
    non_statutory_notice_he: rendered.nonStatutoryNoticeHe,
    content_type: 'application/pdf',
    filename: `quotation-${safeFileSegment(q.quote_no)}.pdf`,
    pdf_sha256: pdfSha256,
    pdf_byte_length: rendered.pdfBytes.length,
    pdf_ua_tagged: rendered.pdfUaTagged,
    pdf_base64: rendered.pdfBytes.toString('base64'),
  };
}

export const QUOTATIONS_OPERATIONS = {
  quote_create: {
    name: 'quote_create',
    description:
      'Create a non-statutory quotation in the kernel (C-25(b)). Auto-ensures system UNASSIGNED territory, allocates QT- series, and computes integer totals server-side.',
    proc: 'crm.gw_quote_create',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        customer_id: uuid(),
        shipping_address_id: uuid().optional(),
        territory_id: uuid().optional(),
        currency_code: z.string().regex(/^[A-Z]{3}$/, '3-letter ISO currency').optional(),
        indicative_fx_rate_micros: safeInt().min(1).optional(),
        indicative_fx_rate_unit: z.union([z.literal(1), z.literal(100), z.literal(1000)]).optional(),
        valid_until: isoDate(),
        discount_tx_minor: safeInt().min(0).optional(),
        notes: z.string().max(1000).optional(),
        lines: z.array(quoteLineInput).min(1).max(500),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  quote_list: {
    name: 'quote_list',
    description: 'List quotations for the authenticated tenant, optionally filtered by status, customer_id, valid_until range, and limit.',
    proc: 'crm.gw_quote_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        status: z.enum(['DRAFT', 'SENT', 'ACCEPTED', 'CONVERTED', 'EXPIRED', 'REJECTED']).optional(),
        customer_id: uuid().optional(),
        from: isoDate().optional(),
        to: isoDate().optional(),
        limit: int32().min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  quote_get: {
    name: 'quote_get',
    description: 'Read one quotation with its lines, territory, customer snapshot, and server-computed totals.',
    proc: 'crm.gw_quote_get',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ quote_id: uuid() }).strict(),
    toArgs: (i) => [i.quote_id],
  },
  quote_set_status: {
    name: 'quote_set_status',
    description: 'Transition a quotation status (DRAFT -> SENT -> ACCEPTED / REJECTED / EXPIRED). Leaving DRAFT freezes quotation lines.',
    proc: 'crm.gw_quote_set_status',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        quote_id: uuid(),
        status: z.enum(['DRAFT', 'SENT', 'ACCEPTED', 'EXPIRED', 'REJECTED']),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  quote_convert_to_order: {
    name: 'quote_convert_to_order',
    description:
      'Convert a DRAFT/SENT/ACCEPTED quotation into a real DRAFT doc_type=100 sales order in ledger.documents with copied lines and human actor attribution (C-25(b)).',
    proc: 'crm.gw_quote_convert_to_order',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        quote_id: uuid(),
        doc_date: isoDate().optional(),
        due_date: isoDate().optional(),
        branch_id: uuid().optional(),
        fx_rate_micros: safeInt().min(1).optional(),
        vat_rule_id: uuid().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  quote_print_pdf: {
    name: 'quote_print_pdf',
    description:
      'Render a quotation as a tagged PDF/UA-1 ("הצעת מחיר") with quote number, valid-until date, customer details, lines, totals, and non-statutory notice.',
    proc: 'crm.gw_quote_get',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ quote_id: uuid() }).strict(),
    toArgs: (i) => [i.quote_id],
    handler: (tx, i) => printQuotationPdf(tx.client, i.quote_id as string),
  },
} satisfies Record<string, Operation>;

export const QUOTATIONS_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: /^\/v1\/quotations$/,
    op: QUOTATIONS_OPERATIONS.quote_create,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/quotations$/,
    op: QUOTATIONS_OPERATIONS.quote_list,
    input: (_p, q) => fromQuery(q, ['status', 'customer_id', 'from', 'to', 'limit'], ['limit']),
  },
  {
    method: 'GET',
    pattern: new RegExp(`^/v1/quotations/(${UUID})$`),
    op: QUOTATIONS_OPERATIONS.quote_get,
    input: (p, q) => ({ ...fromQuery(q, []), quote_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/quotations/(${UUID})/status$`),
    op: QUOTATIONS_OPERATIONS.quote_set_status,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, quote_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/quotations/(${UUID})/convert-to-order$`),
    op: QUOTATIONS_OPERATIONS.quote_convert_to_order,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, quote_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/quotations/(${UUID})/print-pdf$`),
    op: QUOTATIONS_OPERATIONS.quote_print_pdf,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, quote_id: p[0] }),
  },
];

export const QUOTATIONS_MODULE: RouteModule = {
  name: 'wp03-quotations',
  operations: QUOTATIONS_OPERATIONS,
  routes: QUOTATIONS_ROUTES,
};
