// WP-10 (open-item-settlement): Gateway operations over ledger.v_open_items,
// internal reconciliation (create & cancel), AR settlement over opening journal
// lines with explicit on-account remainder support, and AP payment run allocation
// over opening journal lines.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const reconLineInput = z
  .object({
    journal_line_id: uuid(),
    allocated_signed_agorot: safeInt().refine((n) => n !== 0, 'allocated_signed_agorot must be non-zero'),
    allocated_fx_signed_minor: safeInt().optional(),
  })
  .strict();

const arSettlementAllocationInput = z
  .object({
    journal_line_id: uuid().optional(),
    document_id: uuid().optional(),
    amount_agorot: safeInt().min(1),
  })
  .strict()
  .refine(
    (v) => v.journal_line_id !== undefined || v.document_id !== undefined,
    'each allocation must provide journal_line_id or document_id',
  );

export const OPEN_ITEM_OPERATIONS = {
  open_items_list: {
    name: 'open_items_list',
    description:
      'List open ledger items from ledger.v_open_items (covering both finalized documents and OPENING_BALANCE journal lines from cutover), filterable by account_id, party_id, customer_id, supplier_id, entry_mode, as_of_date, only_open, and limit.',
    proc: 'ledger.gw_open_items_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        account_id: uuid().optional(),
        party_id: uuid().optional(),
        customer_id: uuid().optional(),
        supplier_id: uuid().optional(),
        party_kind: z.enum(['CUSTOMER', 'SUPPLIER']).optional(),
        entry_mode: nonBlank(40).optional(),
        as_of_date: isoDate().optional(),
        only_open: z.boolean().optional(),
        overdue_only: z.boolean().optional(),
        limit: int32().min(1).max(1000).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  reconciliation_create: {
    name: 'reconciliation_create',
    description:
      'Create an INTERNAL reconciliation matching two or more POSTED journal lines on the same account (including matching a 2027 receipt 400 or credit 330 against a 2026 OPENING_BALANCE journal line).',
    proc: 'ledger.gw_reconciliation_create',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        account_id: uuid().optional(),
        recon_date: isoDate().optional(),
        lines: z.array(reconLineInput).min(2),
        contra_entry_id: uuid().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  reconciliation_cancel: {
    name: 'reconciliation_cancel',
    description:
      'Cancel an ACTIVE internal reconciliation (with mandatory reason and audit trail), restoring open balances on the reconciled journal lines.',
    proc: 'ledger.gw_reconciliation_cancel',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    destructive: true,
    input: z
      .object({
        reconciliation_id: uuid(),
        reason: nonBlank(500, 3),
        reversal_period_id: uuid().optional(),
        reversal_date: isoDate().optional(),
        approval_token_id: uuid().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  ar_settle_open_items: {
    name: 'ar_settle_open_items',
    description:
      'Settle a customer payment/receipt journal line (or finalized receipt document) against one or more open AR items (both finalized 305/310 invoices and OPENING_BALANCE journal lines). Set allow_on_account_remainder=true to leave any unapplied credit open on account instead of rejecting with UNAPPLIED_AMOUNT.',
    proc: 'ledger.gw_ar_settle_open_items',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        customer_id: uuid(),
        payment_journal_line_id: uuid().optional(),
        payment_document_id: uuid().optional(),
        recon_date: isoDate().optional(),
        allow_on_account_remainder: z.boolean().optional(),
        allocations: z.array(arSettlementAllocationInput).min(1),
      })
      .strict()
      .refine(
        (v) => v.payment_journal_line_id !== undefined || v.payment_document_id !== undefined,
        'payment_journal_line_id or payment_document_id is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },

  payment_run_allocate_opening_je: {
    name: 'payment_run_allocate_opening_je',
    description:
      'Allocate a DRAFT supplier payment run item against an open AP OPENING_BALANCE journal line, validating allocated_gross_agorot <= open_amount_agorot.',
    proc: 'ledger.gw_payment_run_allocate_opening_je',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        payment_run_id: uuid(),
        payment_run_item_id: uuid(),
        opening_journal_line_id: uuid(),
        allocated_gross_agorot: safeInt().min(1),
        allocated_fx_minor: safeInt().min(1).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

const parseBoolQuery = (o: Record<string, unknown>, key: string): Record<string, unknown> => {
  if (o[key] === 'true') return { ...o, [key]: true };
  if (o[key] === 'false') return { ...o, [key]: false };
  return o;
};

export const OPEN_ITEM_ROUTES: Route[] = [
  {
    method: 'GET',
    pattern: /^\/v1\/open-items$/,
    op: OPEN_ITEM_OPERATIONS.open_items_list,
    input: (_p, q) =>
      parseBoolQuery(
        parseBoolQuery(
          fromQuery(
            q,
            ['account_id', 'party_id', 'customer_id', 'supplier_id', 'party_kind', 'entry_mode', 'as_of_date', 'only_open', 'overdue_only', 'limit'],
            ['limit'],
          ),
          'only_open',
        ),
        'overdue_only',
      ),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/ar\/open-items$/,
    op: OPEN_ITEM_OPERATIONS.open_items_list,
    input: (_p, q) => ({
      ...parseBoolQuery(
        parseBoolQuery(
          fromQuery(
            q,
            ['account_id', 'party_id', 'customer_id', 'entry_mode', 'as_of_date', 'only_open', 'overdue_only', 'limit'],
            ['limit'],
          ),
          'only_open',
        ),
        'overdue_only',
      ),
      party_kind: 'CUSTOMER',
    }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/reconciliations\/internal$/,
    op: OPEN_ITEM_OPERATIONS.reconciliation_create,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/reconciliations/internal/(${UUID})/cancel$`),
    op: OPEN_ITEM_OPERATIONS.reconciliation_cancel,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, reconciliation_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/ar\/settle-open-items$/,
    op: OPEN_ITEM_OPERATIONS.ar_settle_open_items,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/payment-runs/(${UUID})/items/(${UUID})/allocate-opening-je$`),
    op: OPEN_ITEM_OPERATIONS.payment_run_allocate_opening_je,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, payment_run_id: p[0], payment_run_item_id: p[1] }),
  },
];

export const OPEN_ITEM_MODULE: RouteModule = {
  name: 'wp10-open-item-settlement',
  operations: OPEN_ITEM_OPERATIONS,
  routes: OPEN_ITEM_ROUTES,
};
