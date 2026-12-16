// WP-02 (document-print): Paper original & copy PDF printing (C-03, C-04, C-05) and
// delivery-note paper print recording with mandatory departure time for 200/205 (C-12).
import { createHash } from 'node:crypto';
import type { ClientBase } from 'pg';
import { z } from 'zod';
import {
  claimAndRenderDocumentForChannel,
  getStatutoryDocumentTitleHe,
} from '../compliance/statutory-report-renderer.js';
import { ProblemError } from './errors.js';
import { isoDateTime } from './iso-date.js';
import type { Operation } from './operations.js';
import { refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();

export interface PrintActorContext {
  tenant_id: string;
  actor_user_id: string;
}

export interface DocumentPrintPdfMeta {
  document_id: string;
  doc_type: string;
  doc_title_he: string;
  doc_no: string | null;
  display_doc_no: string;
  status: string;
  copy_label: 'טיוטה' | 'מקור' | 'העתק';
  copy_status: 'draft' | 'original' | 'copy';
  claimed_original: boolean;
  watermark_text: string | null;
  electronic_doc_label: 'מסמך ממוחשב' | null;
  delivery_mode: 'PAPER_ORIGINAL_ONLY' | 'DIGITAL_CERTIFIED' | 'DIGITAL_SECURE';
  mandatory_legend_he: string | null;
  dispatch_timestamp: string | null;
  content_type: 'application/pdf';
  filename: string;
  pdf_sha256: string;
  pdf_byte_length: number;
  pdf_ua_tagged: boolean;
}

export interface DocumentPrintPdfResult extends DocumentPrintPdfMeta {
  pdf_base64: string;
}

export interface RecordPaperPrintResult {
  document_id: string;
  doc_type: string;
  doc_no: string | null;
  delivery_paper_printed_at: string;
  dispatch_timestamp: string | null;
  departure_time: string | null;
}

function copyStatusAscii(badge: 'טיוטה' | 'מקור' | 'העתק'): 'draft' | 'original' | 'copy' {
  if (badge === 'מקור') return 'original';
  if (badge === 'העתק') return 'copy';
  return 'draft';
}

function safeFileSegment(raw: string | null, fallback: string): string {
  const cleaned = (raw ?? '').replace(/[^A-Za-z0-9_-]/g, '');
  return cleaned.length > 0 ? cleaned : fallback;
}

/**
 * Claims (one-shot on first FINALIZED call) or reads original/copy status in PAPER_ORIGINAL_ONLY mode
 * and renders a tagged PDF/UA-1 binary. Draft documents render with 'טיוטה' and never claim an original.
 */
export async function printDocumentPdfBuffer(
  client: ClientBase,
  ctx: PrintActorContext,
  input: { document_id: string },
): Promise<{ meta: DocumentPrintPdfMeta; pdfBytes: Buffer }> {
  const docRes = await client.query<{
    doc_type: string;
    status: string;
    doc_no: string | null;
    dispatch_timestamp: Date | string | null;
  }>(
    `SELECT TRIM(doc_type)::text AS doc_type, status, doc_no, dispatch_timestamp
       FROM ledger.documents
      WHERE tenant_id = $1 AND id = $2
      LIMIT 1`,
    [ctx.tenant_id, input.document_id],
  );
  const doc = docRes.rows[0];
  if (!doc) {
    throw new ProblemError(404, 'NOT_FOUND', 'document not found');
  }

  const rendered = await claimAndRenderDocumentForChannel(client, {
    tenantId: ctx.tenant_id,
    documentId: input.document_id,
    actorUserId: ctx.actor_user_id,
    channel: 'PDF',
    deliveryMode: 'PAPER_ORIGINAL_ONLY',
  });

  const sigRes = await client.query<{
    delivery_mode: 'PAPER_ORIGINAL_ONLY' | 'DIGITAL_CERTIFIED' | 'DIGITAL_SECURE';
  }>(
    `SELECT delivery_mode
       FROM ledger.document_signatures
      WHERE tenant_id = $1 AND document_id = $2
      LIMIT 1`,
    [ctx.tenant_id, input.document_id],
  );
  const deliveryMode = sigRes.rows[0]?.delivery_mode ?? 'PAPER_ORIGINAL_ONLY';
  const copyStatus = copyStatusAscii(rendered.copyStatusBadge);
  const safeNo = safeFileSegment(doc.doc_no, input.document_id.slice(0, 8));
  const filename = `doc-${doc.doc_type}-${safeNo}-${copyStatus}.pdf`;
  const pdfSha256 = createHash('sha256').update(rendered.pdfBytes).digest('hex');

  const meta: DocumentPrintPdfMeta = {
    document_id: input.document_id,
    doc_type: doc.doc_type,
    doc_title_he: getStatutoryDocumentTitleHe(doc.doc_type),
    doc_no: doc.doc_no,
    display_doc_no: rendered.displayDocNo,
    status: doc.status,
    copy_label: rendered.copyStatusBadge,
    copy_status: copyStatus,
    claimed_original: Boolean(rendered.claimProof?.claimedOriginal),
    watermark_text: rendered.watermarkText,
    electronic_doc_label: rendered.electronicDocLabel,
    delivery_mode: deliveryMode,
    mandatory_legend_he: rendered.mandatoryLegendHe,
    dispatch_timestamp: doc.dispatch_timestamp ? new Date(doc.dispatch_timestamp).toISOString() : null,
    content_type: 'application/pdf',
    filename,
    pdf_sha256: pdfSha256,
    pdf_byte_length: rendered.pdfBytes.length,
    pdf_ua_tagged: rendered.pdfUaTagged,
  };

  return { meta, pdfBytes: rendered.pdfBytes };
}

/** REST/MCP JSON wrapper returning base64 PDF + statutory print metadata. */
export async function printDocumentPdf(
  client: ClientBase,
  ctx: PrintActorContext,
  input: { document_id: string },
): Promise<DocumentPrintPdfResult> {
  const { meta, pdfBytes } = await printDocumentPdfBuffer(client, ctx, input);
  return {
    ...meta,
    pdf_base64: pdfBytes.toString('base64'),
  };
}

/**
 * Records paper-print delivery for a FINALIZED document via ledger.record_delivery_paper_print.
 * For delivery notes 200 and 205 (C-12), departure_time (or dispatch_timestamp) is mandatory.
 */
export async function recordDeliveryPaperPrint(
  client: ClientBase,
  ctx: PrintActorContext,
  input: { document_id: string; departure_time?: string; dispatch_timestamp?: string },
): Promise<RecordPaperPrintResult> {
  const docRes = await client.query<{
    doc_type: string;
    status: string;
    doc_no: string | null;
    dispatch_timestamp: Date | string | null;
    delivery_paper_printed_at: Date | string | null;
  }>(
    `SELECT TRIM(doc_type)::text AS doc_type, status, doc_no, dispatch_timestamp, delivery_paper_printed_at
       FROM ledger.documents
      WHERE tenant_id = $1 AND id = $2
      LIMIT 1`,
    [ctx.tenant_id, input.document_id],
  );
  const doc = docRes.rows[0];
  if (!doc) {
    throw new ProblemError(404, 'NOT_FOUND', 'document not found');
  }
  if (doc.status !== 'FINALIZED') {
    throw new ProblemError(409, 'DOCUMENT_NOT_FINALIZED', 'only FINALIZED documents can record paper print');
  }
  if (doc.delivery_paper_printed_at !== null) {
    throw new ProblemError(409, 'DELIVERY_PAPER_ALREADY_PRINTED', 'paper print already recorded for this document');
  }

  const providedDeparture = input.departure_time ?? input.dispatch_timestamp ?? null;
  if (doc.doc_type === '200' || doc.doc_type === '205') {
    if (!providedDeparture) {
      throw new ProblemError(
        422,
        'DISPATCH_TIMESTAMP_REQUIRED',
        `Delivery note (${doc.doc_type}) requires departure_time (C-12)`,
      );
    }
    if (!doc.dispatch_timestamp) {
      throw new ProblemError(
        422,
        'DISPATCH_TIMESTAMP_REQUIRED',
        `Delivery note (${doc.doc_type}) is missing dispatch_timestamp (C-12)`,
      );
    }
  }

  const res = await client.query<{ printed_at: Date | string }>(
    `SELECT ledger.record_delivery_paper_print($1, $2, $3) AS printed_at`,
    [ctx.tenant_id, input.document_id, ctx.actor_user_id],
  );
  const printedAt = new Date(res.rows[0]!.printed_at).toISOString();
  const dbDispatchIso = doc.dispatch_timestamp ? new Date(doc.dispatch_timestamp).toISOString() : null;

  return {
    document_id: input.document_id,
    doc_type: doc.doc_type,
    doc_no: doc.doc_no,
    delivery_paper_printed_at: printedAt,
    dispatch_timestamp: dbDispatchIso,
    departure_time: providedDeparture ?? dbDispatchIso,
  };
}

export const DOCUMENT_PRINT_OPERATIONS = {
  doc_print_pdf: {
    name: 'doc_print_pdf',
    description:
      'Render a document as a tagged PDF/UA-1 in PAPER_ORIGINAL_ONLY mode: claims one-shot "מקור" on first finalized print, returns "העתק" on subsequent prints, and "טיוטה" on drafts.',
    proc: 'ledger.claim_or_read_document_original',
    argTypes: ['uuid', 'uuid', 'uuid', 'text', 'uuid', 'uuid', 'bytea', 'text'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ document_id: uuid() }).strict(),
    toArgs: (i) => [i.document_id],
    handler: (tx, i) => printDocumentPdf(tx.client, tx.ctx, { document_id: i.document_id as string }),
  },
  doc_record_paper_print: {
    name: 'doc_record_paper_print',
    description:
      'Record paper-print delivery for a finalized document via ledger.record_delivery_paper_print. Requires departure_time for delivery notes 200 and 205 (C-12).',
    proc: 'ledger.record_delivery_paper_print',
    argTypes: ['uuid', 'uuid', 'uuid'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        document_id: uuid(),
        departure_time: isoDateTime().optional(),
        dispatch_timestamp: isoDateTime().optional(),
      })
      .strict(),
    toArgs: (i) => [i.document_id],
    handler: (tx, i) =>
      recordDeliveryPaperPrint(tx.client, tx.ctx, {
        document_id: i.document_id as string,
        departure_time: i.departure_time as string | undefined,
        dispatch_timestamp: i.dispatch_timestamp as string | undefined,
      }),
  },
} satisfies Record<string, Operation>;

export const DOCUMENT_PRINT_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/documents/(${UUID})/print-pdf$`),
    op: DOCUMENT_PRINT_OPERATIONS.doc_print_pdf,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/documents/(${UUID})/record-paper-print$`),
    op: DOCUMENT_PRINT_OPERATIONS.doc_record_paper_print,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0] }),
  },
];

export const DOCUMENT_PRINT_MODULE: RouteModule = {
  name: 'wp02-document-print',
  operations: DOCUMENT_PRINT_OPERATIONS,
  routes: DOCUMENT_PRINT_ROUTES,
};
