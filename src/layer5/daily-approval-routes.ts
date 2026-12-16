// WP-06 (daily-approval-actions): Approval previews for daily operations & statutory overrides,
// token-enforced void/close order, safe DRAFT discard, and two-step Journal Entry draft workflow.
// Exposes all 8 operations over REST and MCP with strict Zod validation, integer-only agorot,
// Layer 6 RBAC, and mandatory Idempotency-Key on every write mutation.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const DAILY_PREVIEW_ACTIONS = [
  'FINALIZE_DOCUMENT',
  'POST_ENTRY',
  'POST_JOURNAL',
  'VOID_ORDER',
  'CLOSE_ORDER_BALANCE',
  'CLOSE_ORDER',
  'REVERSE_JOURNAL',
  'OVERRIDE_INV_TIMING_14D',
  'OVERRIDE_AP_UNVERIFIED',
  'OVERRIDE_UNVERIFIED_SUPPLIER',
  'OVERRIDE_WHT_RATE',
  'OVERRIDE_CASH_UNLINKED',
  'OVERRIDE_CASH_DEAL_KIND',
  'OVERRIDE_CASH_LAW',
] as const;

const journalDraftLineInput = z
  .object({
    account_id: uuid(),
    side: z.enum(['DEBIT', 'CREDIT']),
    base_amount_agorot: safeInt().refine((n) => n !== 0, 'base_amount_agorot must be non-zero'),
    line_value_date: isoDate().optional(),
    line_ref_1: z.string().max(20).optional(),
    line_ref_2: z.string().max(20).optional(),
    line_memo: z.string().max(50).optional(),
  })
  .strict();

export const DAILY_APPROVAL_OPERATIONS = {
  daily_action_preview: {
    name: 'daily_action_preview',
    description:
      'Open an approval preview for a daily operation or statutory override (FINALIZE_DOCUMENT, POST_ENTRY/POST_JOURNAL, VOID_ORDER, CLOSE_ORDER_BALANCE/CLOSE_ORDER, REVERSE_JOURNAL, OVERRIDE_INV_TIMING_14D, OVERRIDE_AP_UNVERIFIED/OVERRIDE_UNVERIFIED_SUPPLIER, OVERRIDE_WHT_RATE, OVERRIDE_CASH_UNLINKED/OVERRIDE_CASH_DEAL_KIND/OVERRIDE_CASH_LAW). Returns a preview_id for human console approval.',
    proc: 'ledger.gw_preview_daily_action',
    argTypes: ['jsonb'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z
      .object({
        action_type: z.enum(DAILY_PREVIEW_ACTIONS),
        target_id: uuid(),
        params: z
          .object({
            document_line_id: uuid().optional(),
            closed_qty_scaled4: safeInt().min(1).optional(),
            posting_date: isoDate().optional(),
            applied_rate_pct: int32().min(0).max(100).optional(),
            cash_deal_kind: z
              .enum(['DEALER_ANY', 'TOURIST', 'PRIVATE_PERSON', 'PRIVATE_VEHICLE_SALE', 'SALARY_LOAN_DONATION'])
              .optional(),
            reason: z.string().max(120).optional(),
          })
          .strict()
          .optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  doc_void_order: {
    name: 'doc_void_order',
    description:
      'Void a FINALIZED sales or purchase order (100/500) that has no active downstream fulfillment links. Requires a single-use VOID_ORDER approval_token_id.',
    proc: 'ledger.gw_doc_void_order',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z
      .object({
        document_id: uuid(),
        approval_token_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  doc_close_order: {
    name: 'doc_close_order',
    description:
      'Close remaining unfulfilled balance on a FINALIZED order (100/500) — single line or all open lines. Requires a single-use CLOSE_ORDER_BALANCE approval_token_id.',
    proc: 'ledger.gw_doc_close_order',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z
      .object({
        document_id: uuid(),
        document_line_id: uuid().optional(),
        closed_qty_scaled4: safeInt().min(1).optional(),
        reason: nonBlank(120),
        approval_token_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  doc_discard_draft: {
    name: 'doc_discard_draft',
    description:
      'Safely discard a DRAFT document and its draft lines. Permanently refuses FINALIZED, PENDING_SHAAM, or any non-DRAFT document (Appendix E immutability).',
    proc: 'ledger.gw_doc_discard_draft',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z
      .object({
        document_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  journal_create_draft: {
    name: 'journal_create_draft',
    description:
      'Create a DRAFT manual journal entry with lines (integer BIGINT agorot only) for review, editing, or human approval before posting.',
    proc: 'ledger.gw_journal_create_draft',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        posting_date: isoDate(),
        doc_date: isoDate().optional(),
        value_date: isoDate().optional(),
        fiscal_period_id: uuid().optional(),
        branch_id: uuid().optional(),
        entry_mode: z.string().min(1).max(32).optional(),
        entry_type_label: nonBlank(15).optional(),
        ref_1: z.string().max(20).optional(),
        ref_2: z.string().max(20).optional(),
        description: z.string().max(50).optional(),
        external_ref: z.string().max(64).optional(),
        lines: z.array(journalDraftLineInput).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  journal_update_draft: {
    name: 'journal_update_draft',
    description:
      'Update header fields and/or replace lines on a DRAFT manual journal entry. Refuses POSTED entries (use storno reversal) and supersedes pending approval previews.',
    proc: 'ledger.gw_journal_update_draft',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        journal_entry_id: uuid(),
        posting_date: isoDate().optional(),
        doc_date: isoDate().optional(),
        value_date: isoDate().optional(),
        fiscal_period_id: uuid().optional(),
        branch_id: uuid().nullable().optional(),
        entry_mode: z.string().min(1).max(32).optional(),
        entry_type_label: nonBlank(15).optional(),
        ref_1: z.string().max(20).nullable().optional(),
        ref_2: z.string().max(20).nullable().optional(),
        description: z.string().max(50).nullable().optional(),
        external_ref: z.string().max(64).nullable().optional(),
        lines: z.array(journalDraftLineInput).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  journal_discard_draft: {
    name: 'journal_discard_draft',
    description:
      'Safely discard a DRAFT manual journal entry. Permanently refuses POSTED journal entries (Appendix E immutability).',
    proc: 'ledger.gw_journal_discard_draft',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z
      .object({
        journal_entry_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  journal_post_draft: {
    name: 'journal_post_draft',
    description:
      'Post an existing DRAFT manual journal entry (assigns gap-free entry_no, enforces balance and GL/VAT period locks, and requires a POST_ENTRY approval token for AGENT keys).',
    proc: 'ledger.gw_journal_post_draft',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z
      .object({
        journal_entry_id: uuid(),
        approval_token_id: uuid().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

const DAILY_APPROVAL_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: /^\/v1\/approvals\/daily-previews$/,
    op: DAILY_APPROVAL_OPERATIONS.daily_action_preview,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/documents/(${UUID})/void-order$`),
    op: DAILY_APPROVAL_OPERATIONS.doc_void_order,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/documents/(${UUID})/close-order$`),
    op: DAILY_APPROVAL_OPERATIONS.doc_close_order,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0] }),
  },
  {
    // Note: route-kit.ts Route.method union is 'GET' | 'POST' | 'PUT' (no DELETE/PATCH).
    method: 'POST',
    pattern: new RegExp(`^/v1/documents/(${UUID})/draft/discard$`),
    op: DAILY_APPROVAL_OPERATIONS.doc_discard_draft,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/journals\/drafts$/,
    op: DAILY_APPROVAL_OPERATIONS.journal_create_draft,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    // Note: route-kit.ts Route.method union is 'GET' | 'POST' | 'PUT' (no PATCH).
    method: 'PUT',
    pattern: new RegExp(`^/v1/journals/drafts/(${UUID})$`),
    op: DAILY_APPROVAL_OPERATIONS.journal_update_draft,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, journal_entry_id: p[0] }),
  },
  {
    // Note: route-kit.ts Route.method union is 'GET' | 'POST' | 'PUT' (no DELETE).
    method: 'POST',
    pattern: new RegExp(`^/v1/journals/drafts/(${UUID})/discard$`),
    op: DAILY_APPROVAL_OPERATIONS.journal_discard_draft,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, journal_entry_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/journals/drafts/(${UUID})/post$`),
    op: DAILY_APPROVAL_OPERATIONS.journal_post_draft,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, journal_entry_id: p[0] }),
  },
];

export const DAILY_APPROVAL_MODULE: RouteModule = {
  name: 'wp06-daily-approval-actions',
  operations: DAILY_APPROVAL_OPERATIONS,
  routes: DAILY_APPROVAL_ROUTES,
};
