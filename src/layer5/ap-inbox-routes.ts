// WP-17 (supplier-invoice-intake-and-verification):
// AP inbox ingestion (file upload / SHAAM pull with deduplication), filtered inbox listing,
// SHAAM allocation verification with proof enforcement (and CANCELLED_AFTER_VERIFY handling),
// and convert-to-draft 700 supplier invoice.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const SOURCE_CHANNELS = ['EMAIL', 'WHATSAPP', 'MANUAL_UPLOAD', 'SHAAM_MULTI_PULL'] as const;
const VERIFY_STATUSES = [
  'UNCHECKED',
  'UNDER_THRESHOLD',
  'VERIFIED_MATCH',
  'MISMATCH',
  'NOT_FOUND',
  'API_ERROR',
  'CANCELLED_AFTER_VERIFY',
] as const;
const RECORDABLE_VERIFY_STATUSES = [
  'VERIFIED_MATCH',
  'MISMATCH',
  'NOT_FOUND',
  'UNDER_THRESHOLD',
  'API_ERROR',
  'CANCELLED_AFTER_VERIFY',
] as const;
const INBOX_STATUSES = [
  'INBOX',
  'NEEDS_REVIEW',
  'READY_TO_BOOK',
  'BOOKED',
  'REJECTED_PERSONAL',
  'DUPLICATE',
] as const;

export const AP_INBOX_OPERATIONS = {
  ap_inbox_ingest: {
    name: 'ap_inbox_ingest',
    description:
      'Ingest a supplier invoice into ledger.ap_inbox_invoices (from file upload or SHAAM pull) with idempotent deduplication by allocation number or (supplier_vat_id, invoice_number, invoice_date). All amounts are exact integer agorot.',
    proc: 'ledger.gw_ap_inbox_ingest',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        source_channel: z.enum(SOURCE_CHANNELS).optional(),
        file_id: uuid().optional(),
        recipient_vat_id: z.string().regex(/^\d{9}$/).optional(),
        supplier_id: uuid().optional(),
        supplier_vat_id: z.string().regex(/^\d{9}$/),
        invoice_number: nonBlank(20),
        invoice_date: isoDate(),
        net_agorot: safeInt().min(0),
        vat_agorot: safeInt().min(0),
        total_agorot: safeInt().min(0).optional(),
        allocation_number: nonBlank(30).optional(),
        extracted_lines: z.array(z.record(z.string(), z.unknown())).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  ap_inbox_invoices_list: {
    name: 'ap_inbox_invoices_list',
    description:
      'List AP inbox supplier invoices for the current tenant with optional filters for verify_status, status, supplier_id, from_date, to_date, and limit.',
    proc: 'ledger.gw_ap_inbox_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        verify_status: z.enum(VERIFY_STATUSES).optional(),
        status: z.enum(INBOX_STATUSES).optional(),
        supplier_id: uuid().optional(),
        from_date: isoDate().optional(),
        to_date: isoDate().optional(),
        limit: int32().min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  ap_inbox_verify_shaam: {
    name: 'ap_inbox_verify_shaam',
    description:
      'Record SHAAM verification outcome on an ap_inbox_invoices row. VERIFIED_MATCH strictly requires a non-empty verification proof payload and valid allocation number; CANCELLED_AFTER_VERIFY flags previously verified allocations cancelled later by the supplier.',
    proc: 'ledger.gw_ap_inbox_verify_shaam',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    input: z
      .object({
        inbox_id: uuid(),
        verify_status: z.enum(RECORDABLE_VERIFY_STATUSES),
        allocation_number: nonBlank(30).optional(),
        proof: z.record(z.string(), z.unknown()).optional(),
        verified_at: z.string().min(10).max(64).optional(),
        reason: nonBlank(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  ap_inbox_convert_to_draft: {
    name: 'ap_inbox_convert_to_draft',
    description:
      'Convert an ap_inbox_invoices row into a DRAFT doc_type=700 supplier invoice in ledger.documents and ledger.document_lines, copying allocation_number, ap_inbox_invoice_id link, supplier, dates, and exact integer agorot totals.',
    proc: 'ledger.gw_ap_inbox_convert_to_draft',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        inbox_id: uuid(),
        supplier_id: uuid().optional(),
        vat_rule_id: uuid().optional(),
        description: nonBlank(250).optional(),
        posting_date: isoDate().optional(),
        value_date: isoDate().optional(),
        gl_account_override_id: uuid().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

const AP_INBOX_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: /^\/v1\/ap-inbox\/ingest$/,
    op: AP_INBOX_OPERATIONS.ap_inbox_ingest,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/ap-inbox\/invoices$/,
    op: AP_INBOX_OPERATIONS.ap_inbox_invoices_list,
    input: (_p, q) =>
      fromQuery(q, ['verify_status', 'status', 'supplier_id', 'from_date', 'to_date', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/ap-inbox/(${UUID})/verify-shaam$`),
    op: AP_INBOX_OPERATIONS.ap_inbox_verify_shaam,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, inbox_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/ap-inbox/(${UUID})/convert-to-draft$`),
    op: AP_INBOX_OPERATIONS.ap_inbox_convert_to_draft,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, inbox_id: p[0] }),
  },
];

export const AP_INBOX_MODULE: RouteModule = {
  name: 'wp17-ap-inbox',
  operations: AP_INBOX_OPERATIONS,
  routes: AP_INBOX_ROUTES,
};
