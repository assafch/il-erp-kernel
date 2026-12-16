// WP-09 (document-digital-delivery): Customer e-sign consent (C-11), single statutory
// can_deliver_digital gate (C-09, C-10, C-11), and signed digital original PDF delivery.
import { z } from 'zod';
import { deliverDigitalDocument } from '../compliance/digital-delivery-service.js';
import { isoDateTime } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();

const CONSENT_EVENT_KINDS = ['GRANTED', 'REVOKED'] as const;
const CONSENT_METHODS = [
  'EMAIL_OPT_IN',
  'PORTAL_CLICK',
  'SIGNED_CONTRACT',
  'WRITTEN',
  'REVOCATION_REQUEST',
] as const;

export const DIGITAL_DELIVERY_OPERATIONS = {
  esign_consent_record: {
    name: 'esign_consent_record',
    description:
      'Record or revoke a customer e-sign consent event (append-only, s.18b(c) / C-11) with evidence metadata.',
    proc: 'ledger.gw_esign_consent_record',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    touches: ['ledger.customer_esign_consents'],
    input: z
      .object({
        customer_id: uuid(),
        event_kind: z.enum(CONSENT_EVENT_KINDS).optional(),
        consent_method: z.enum(CONSENT_METHODS).optional(),
        consented_email: nonBlank(320, 3),
        evidence_ref: nonBlank(500, 1),
        effective_at: isoDateTime().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  esign_consent_list: {
    name: 'esign_consent_list',
    description: 'List append-only customer e-sign consent events and latest status for a customer.',
    proc: 'ledger.gw_esign_consent_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.customer_esign_consents'],
    input: z
      .object({
        customer_id: uuid().optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  doc_can_deliver_digital: {
    name: 'doc_can_deliver_digital',
    description:
      'Evaluate the single statutory digital delivery gate (C-09, C-10, C-11) for a document.',
    proc: 'ledger.gw_doc_can_deliver_digital',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: [
      'ledger.documents',
      'ledger.customer_esign_consents',
      'ledger.tenant_signing_profiles',
      'ledger.document_payments',
    ],
    input: z.object({ document_id: uuid() }).strict(),
    toArgs: (i) => [i.document_id],
  },
  doc_deliver_digital: {
    name: 'doc_deliver_digital',
    description:
      'Run the statutory digital delivery gate, claim & render the digital original PDF/UA-1, sign with the tenant per-taxpayer certificate (PAdES-B-LT), and dispatch via mail outbox.',
    proc: 'ledger.gw_doc_queue_digital_delivery',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    touches: [
      'ledger.digital_delivery_jobs',
      'ledger.document_signatures',
      'ledger.customer_esign_consents',
      'ledger.tenant_signing_profiles',
    ],
    input: z
      .object({
        document_id: uuid(),
        recipient_email: nonBlank(320, 3).optional(),
        queue_only: z.boolean().optional(),
        include_pdf_base64: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
    handler: (tx, i) =>
      deliverDigitalDocument(tx.client, tx.ctx, {
        document_id: i.document_id as string,
        recipient_email: i.recipient_email as string | undefined,
        queue_only: i.queue_only as boolean | undefined,
        include_pdf_base64: i.include_pdf_base64 as boolean | undefined,
      }),
  },
} satisfies Record<string, Operation>;

export const DIGITAL_DELIVERY_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/customers/(${UUID})/esign-consents$`),
    op: DIGITAL_DELIVERY_OPERATIONS.esign_consent_record,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, customer_id: p[0] }),
  },
  {
    method: 'GET',
    pattern: new RegExp(`^/v1/customers/(${UUID})/esign-consents$`),
    op: DIGITAL_DELIVERY_OPERATIONS.esign_consent_list,
    input: (p, q) => ({ ...fromQuery(q, ['limit'], ['limit']), customer_id: p[0] }),
  },
  {
    method: 'GET',
    pattern: new RegExp(`^/v1/documents/(${UUID})/can-deliver-digital$`),
    op: DIGITAL_DELIVERY_OPERATIONS.doc_can_deliver_digital,
    input: (p, q) => ({ ...fromQuery(q, []), document_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/documents/(${UUID})/deliver-digital$`),
    op: DIGITAL_DELIVERY_OPERATIONS.doc_deliver_digital,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0] }),
  },
];

export const DIGITAL_DELIVERY_MODULE: RouteModule = {
  name: 'wp09-digital-delivery',
  operations: DIGITAL_DELIVERY_OPERATIONS,
  routes: DIGITAL_DELIVERY_ROUTES,
};
