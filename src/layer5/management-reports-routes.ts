// WP-16 (management-reports): Cursor-paged document & GL reads, P&L and Balance Sheet
// over Form 6111, sales summary with COGS/profit per customer/item/agent/period,
// as-of AR/AP aging by basis, and unverified VAT-ID report.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, type Route, type RouteModule } from './route-kit.js';

const uuid = () => z.uuid();

const DOC_TYPES = [
  '100', '200', '205', '210', '300', '305', '310', '320', '330', '332', '340', '345',
  '400', '405', '410', '420', '500', '600', '610', '700', '710',
  '800', '810', '820', '830', '840', '900', '910',
] as const;

const DOC_STATUSES = [
  'DRAFT',
  'PENDING_SHAAM',
  'FINALIZED',
  'CANCELLED_BEFORE_ISSUE',
  'VOIDED_ORDER',
] as const;

const SALES_GROUP_BY = ['CUSTOMER', 'ITEM', 'AGENT', 'PERIOD'] as const;
const PERIOD_GRANULARITIES = ['MONTH', 'QUARTER', 'YEAR'] as const;
const AGING_PARTY_KINDS = ['CUSTOMER', 'SUPPLIER'] as const;
const AGING_BASES = ['DUE_DATE', 'DOC_DATE'] as const;
const VAT_PARTY_KINDS = ['ALL', 'CUSTOMER', 'SUPPLIER'] as const;

const parseBoolQuery = (o: Record<string, unknown>, ...keys: string[]): Record<string, unknown> => {
  const out = { ...o };
  for (const key of keys) {
    if (out[key] === 'true') out[key] = true;
    else if (out[key] === 'false') out[key] = false;
  }
  return out;
};

export const MANAGEMENT_REPORTS_OPERATIONS = {
  documents_list_paged: {
    name: 'documents_list_paged',
    description:
      'Keyset cursor-paged list of statutory documents ordered by (doc_date DESC, id DESC) with limit up to 500 and filters for doc_type, status, customer_id, supplier_id, from_date, and to_date.',
    proc: 'ledger.gw_doc_list_paged',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        cursor: z.string().regex(/^[A-Za-z0-9_-]{1,256}$/).optional(),
        limit: int32().min(1).max(500).optional(),
        doc_type: z.enum(DOC_TYPES).optional(),
        status: z.enum(DOC_STATUSES).optional(),
        customer_id: uuid().optional(),
        supplier_id: uuid().optional(),
        from_date: isoDate().optional(),
        to_date: isoDate().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  report_gl_paged: {
    name: 'report_gl_paged',
    description:
      'Keyset cursor-paged General Ledger lines ordered by (posting_date ASC, entry_no ASC, line_no ASC, journal_line_id ASC) with limit up to 500 and filters for account_id, from_date, and to_date.',
    proc: 'ledger.gw_report_gl_paged',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        cursor: z.string().regex(/^[A-Za-z0-9_-]{1,256}$/).optional(),
        limit: int32().min(1).max(500).optional(),
        account_id: uuid().optional(),
        from_date: isoDate().optional(),
        to_date: isoDate().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  report_pnl: {
    name: 'report_pnl',
    description:
      'Profit & Loss summary over Form 6111 / account sections for from_date..to_date returning exact integer BIGINT agorot for revenue, COGS, gross profit, operating expenses, finance net, and net profit.',
    proc: 'ledger.gw_report_pnl',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        from_date: isoDate(),
        to_date: isoDate(),
        include_closing_entries: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  report_balance_sheet: {
    name: 'report_balance_sheet',
    description:
      'Balance Sheet as of as_of_date by Form 6111 / account section returning exact integer BIGINT agorot for assets, liabilities, equity, current-period net profit, and balance check.',
    proc: 'ledger.gw_report_balance_sheet',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        as_of_date: isoDate().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  report_sales_summary: {
    name: 'report_sales_summary',
    description:
      'Sales totals with exact COGS (nullable when no stock movement exists) and gross profit grouped by CUSTOMER, ITEM, AGENT, or PERIOD over finalized sales documents (305/310/320/330).',
    proc: 'ledger.gw_report_sales_summary',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        group_by: z.enum(SALES_GROUP_BY).optional(),
        period_granularity: z.enum(PERIOD_GRANULARITIES).optional(),
        from_date: isoDate().optional(),
        to_date: isoDate().optional(),
        customer_id: uuid().optional(),
        item_id: uuid().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  report_aging: {
    name: 'report_aging',
    description:
      'AR/AP aging buckets (current, 1_30, 31_60, 61_90, 90_plus) in exact integer agorot by party_kind (CUSTOMER/SUPPLIER), basis (DUE_DATE/DOC_DATE), and as_of_date.',
    proc: 'ledger.gw_report_aging',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        party_kind: z.enum(AGING_PARTY_KINDS).optional(),
        basis: z.enum(AGING_BASES).optional(),
        as_of_date: isoDate().optional(),
        party_id: uuid().optional(),
        overdue_only: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  report_unverified_vat_ids: {
    name: 'report_unverified_vat_ids',
    description:
      'List customers and/or suppliers with missing, invalid-checksum, unregistered, or unverified legacy VAT IDs.',
    proc: 'ledger.gw_report_unverified_vat_ids',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        party_kind: z.enum(VAT_PARTY_KINDS).optional(),
        include_inactive: z.boolean().optional(),
        include_exempt_kinds: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

export const MANAGEMENT_REPORTS_ROUTES: Route[] = [
  {
    method: 'GET',
    pattern: /^\/v1\/documents\/paged$/,
    op: MANAGEMENT_REPORTS_OPERATIONS.documents_list_paged,
    input: (_p, q) =>
      fromQuery(
        q,
        ['cursor', 'limit', 'doc_type', 'status', 'customer_id', 'supplier_id', 'from_date', 'to_date'],
        ['limit'],
      ),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/reports\/general-ledger\/paged$/,
    op: MANAGEMENT_REPORTS_OPERATIONS.report_gl_paged,
    input: (_p, q) =>
      fromQuery(
        q,
        ['cursor', 'limit', 'account_id', 'from_date', 'to_date'],
        ['limit'],
      ),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/reports\/pnl$/,
    op: MANAGEMENT_REPORTS_OPERATIONS.report_pnl,
    input: (_p, q) =>
      parseBoolQuery(
        fromQuery(q, ['from_date', 'to_date', 'include_closing_entries']),
        'include_closing_entries',
      ),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/reports\/balance-sheet$/,
    op: MANAGEMENT_REPORTS_OPERATIONS.report_balance_sheet,
    input: (_p, q) => fromQuery(q, ['as_of_date']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/reports\/sales-summary$/,
    op: MANAGEMENT_REPORTS_OPERATIONS.report_sales_summary,
    input: (_p, q) =>
      fromQuery(
        q,
        ['group_by', 'period_granularity', 'from_date', 'to_date', 'customer_id', 'item_id'],
      ),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/reports\/aging$/,
    op: MANAGEMENT_REPORTS_OPERATIONS.report_aging,
    input: (_p, q) =>
      parseBoolQuery(
        fromQuery(
          q,
          ['party_kind', 'basis', 'as_of_date', 'party_id', 'overdue_only'],
        ),
        'overdue_only',
      ),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/reports\/unverified-vat-ids$/,
    op: MANAGEMENT_REPORTS_OPERATIONS.report_unverified_vat_ids,
    input: (_p, q) =>
      parseBoolQuery(
        fromQuery(q, ['party_kind', 'include_inactive', 'include_exempt_kinds']),
        'include_inactive',
        'include_exempt_kinds',
      ),
  },
];

export const MANAGEMENT_REPORTS_MODULE: RouteModule = {
  name: 'wp16-management-reports',
  operations: MANAGEMENT_REPORTS_OPERATIONS,
  routes: MANAGEMENT_REPORTS_ROUTES,
};
