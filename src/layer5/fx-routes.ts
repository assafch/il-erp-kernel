// FX RouteModule (WP-14: fx-documents).
// Exposes daily FX rates CRUD, open foreign-currency balances read, and realized FX gain/loss posting
// over REST and MCP with Zod validation, Layer 6 RBAC, and Idempotency-Key enforcement on all writes.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, refuseDryRun, type Route, type RouteModule } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');
const isoCurrency = () => z.string().regex(/^[A-Z]{3}$/, '3-letter ISO currency');
const rateUnit = () => z.union([z.literal(1), z.literal(100), z.literal(1000)]);

export const FX_OPERATIONS = {
  fx_rate_upsert: {
    name: 'fx_rate_upsert',
    description: 'Insert or update a daily FX rate in ledger.fx_rates using exact integer rate_micros and rate_unit (1, 100, or 1000).',
    proc: 'ledger.gw_fx_rate_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.fx_rates'],
    input: z
      .object({
        currency_code: isoCurrency().optional(),
        from_currency: isoCurrency().optional(),
        to_currency: isoCurrency().optional(),
        rate_date: isoDate(),
        rate_micros: safeInt().min(1),
        rate_unit: rateUnit().optional(),
        source: z.enum(['BOI_OFFICIAL', 'MANUAL_OVERRIDE']).optional(),
      })
      .strict()
      .refine(
        (v) => v.currency_code !== undefined || v.from_currency !== undefined,
        'currency_code or from_currency is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  fx_rate_list: {
    name: 'fx_rate_list',
    description: 'List daily FX rates filtered by optional currency_code, from_date, to_date, source, and limit.',
    proc: 'ledger.gw_fx_rate_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.fx_rates'],
    input: z
      .object({
        currency_code: isoCurrency().optional(),
        from_currency: isoCurrency().optional(),
        from_date: isoDate().optional(),
        to_date: isoDate().optional(),
        source: z.enum(['BOI_OFFICIAL', 'MANUAL_OVERRIDE']).optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  fx_open_balances: {
    name: 'fx_open_balances',
    description: 'Read open foreign-currency balances (open_fx_minor and open_base_agorot) per account, customer/supplier party, and currency.',
    proc: 'ledger.gw_fx_open_balances',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.documents', 'ledger.journal_lines', 'ledger.reconciliation_lines'],
    input: z
      .object({
        as_of_date: isoDate().optional(),
        currency_code: isoCurrency().optional(),
        account_id: uuid().optional(),
        party_kind: z.enum(['CUSTOMER', 'SUPPLIER', 'ACCOUNT']).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  fx_realized_diff_post: {
    name: 'fx_realized_diff_post',
    description: 'Post a balanced realized FX gain/loss journal entry (entry_mode = FX_DIFF) in exact integer agorot upon settling a foreign-currency receipt or payment at a changed rate.',
    proc: 'ledger.gw_fx_realized_diff_post',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    touches: ['ledger.journal_entries', 'ledger.journal_lines'],
    input: z
      .object({
        posting_date: isoDate(),
        doc_date: isoDate().optional(),
        value_date: isoDate().optional(),
        direction: z.enum(['AR_RECEIPT', 'AP_PAYMENT']).optional(),
        document_id: uuid().optional(),
        counterparty_account_id: uuid().optional(),
        fx_diff_account_id: uuid().optional(),
        currency_code: isoCurrency().optional(),
        fx_amount_minor: safeInt().min(1).optional(),
        original_rate_micros: safeInt().min(1).optional(),
        settlement_rate_micros: safeInt().min(1).optional(),
        rate_unit: rateUnit().optional(),
        branch_id: uuid().optional(),
        ref_1: z.string().max(20).optional(),
        ref_2: z.string().max(20).optional(),
        description: z.string().max(50).optional(),
        external_ref: z.string().max(64).optional(),
        approval_token_id: uuid().optional(),
      })
      .strict()
      .refine(
        (v) => v.document_id !== undefined || v.counterparty_account_id !== undefined,
        'document_id or counterparty_account_id is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

export const FX_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: /^\/v1\/fx\/rates$/,
    op: FX_OPERATIONS.fx_rate_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/fx\/rates$/,
    op: FX_OPERATIONS.fx_rate_list,
    input: (_p, q) => fromQuery(q, ['currency_code', 'from_currency', 'from_date', 'to_date', 'source', 'limit'], ['limit']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/fx\/open-balances$/,
    op: FX_OPERATIONS.fx_open_balances,
    input: (_p, q) => fromQuery(q, ['as_of_date', 'currency_code', 'account_id', 'party_kind']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/fx\/realized-diff$/,
    op: FX_OPERATIONS.fx_realized_diff_post,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
];

export const FX_MODULE: RouteModule = {
  name: 'l5-fx',
  operations: FX_OPERATIONS,
  routes: FX_ROUTES,
};
