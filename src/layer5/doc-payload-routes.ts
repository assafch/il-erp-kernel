// Document Gateway Payload RouteModule (WP-05).
// Exposes N:M document line-link endpoints (`POST /v1/documents/:id/line-links` and
// `GET /v1/documents/:id/line-links`) over REST and MCP with Zod validation, Layer 6 RBAC,
// and Idempotency-Key enforcement on writes.
import { z } from 'zod';
import type { Operation } from './operations.js';
import { fromQuery, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const LINK_KINDS = [
  'FULFILLMENT',
  'CONSOLIDATION',
  'CREDIT_AGAINST',
  'RETURN_AGAINST',
  'PROFORMA_CONVERT',
  'REVERSE_CHARGE_REISSUE',
  'RESERVATION_FULFILLMENT',
  'PAYMENT_AGAINST',
  'CORRECTION',
] as const;

export const DOC_PAYLOAD_OPERATIONS = {
  doc_add_line_link: {
    name: 'doc_add_line_link',
    description:
      'Add an N:M document_line_links row on a DRAFT document (e.g. 200 delivery -> 305 invoice, 305 invoice -> 330 credit). Enforces C-23 single-stock-move integrity.',
    proc: 'ledger.gw_doc_add_line_link',
    argTypes: ['uuid', 'jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.document_line_links'],
    input: z
      .object({
        document_id: uuid(),
        source_doc_id: uuid().optional(),
        source_line_id: uuid().optional(),
        source_document_line_id: uuid().optional(),
        target_line_id: uuid().optional(),
        link_kind: z.enum(LINK_KINDS).optional(),
        is_primary_base_doc: z.boolean().optional(),
        linked_qty_scaled4: safeInt().min(1).optional(),
        linked_amount_agorot: safeInt().min(1).optional(),
        override_approval_token_id: uuid().optional(),
      })
      .strict()
      .refine(
        (v) => v.source_doc_id !== undefined || v.source_line_id !== undefined || v.source_document_line_id !== undefined,
        'source_doc_id or source_line_id is required',
      )
      .refine(
        (v) => v.linked_qty_scaled4 !== undefined || v.linked_amount_agorot !== undefined,
        'linked_qty_scaled4 or linked_amount_agorot is required',
      ),
    toArgs: (i) => {
      const { document_id, ...payload } = i;
      return [document_id, JSON.stringify(payload)];
    },
  },
  doc_list_line_links: {
    name: 'doc_list_line_links',
    description: 'List incoming and outgoing N:M document_line_links for a document.',
    proc: 'ledger.gw_doc_list_line_links',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.document_line_links'],
    input: z.object({ document_id: uuid() }).strict(),
    toArgs: (i) => [i.document_id],
  },
} satisfies Record<string, Operation>;

export const DOC_PAYLOAD_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/documents/(${UUID})/line-links$`),
    op: DOC_PAYLOAD_OPERATIONS.doc_add_line_link,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0] }),
  },
  {
    method: 'GET',
    pattern: new RegExp(`^/v1/documents/(${UUID})/line-links$`),
    op: DOC_PAYLOAD_OPERATIONS.doc_list_line_links,
    input: (p, q) => ({ ...fromQuery(q, []), document_id: p[0] }),
  },
];

export const DOC_PAYLOAD_MODULE: RouteModule = {
  name: 'l5-doc-payload',
  operations: DOC_PAYLOAD_OPERATIONS,
  routes: DOC_PAYLOAD_ROUTES,
};
