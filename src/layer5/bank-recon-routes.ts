// WP-15 (bank-statements-and-reconciliation): Bank statement import (BANK_CSV, MT940, CARD_CSV),
// open bank feed lines read, reconciliation rule creation, APPROVE_RECON_RULE approval preview &
// token-enforced approval, reconciliation suggestions generation, and bank recon difference entry.
import { z } from 'zod';
import {
  type BankStatementFormat,
  parseBankStatement,
} from '../ring3/bank-statement-parsers.js';
import { ProblemError } from './errors.js';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const SOURCE_KINDS = ['BANK_CSV', 'MT940', 'CARD_CSV'] as const;
const FEED_SCOPES = ['BANK_CHECKING', 'CORPORATE_CARD'] as const;
const MATCH_DIRECTIONS = ['INFLOW', 'OUTFLOW'] as const;
const MATCH_FIELDS = ['DESCRIPTION_NORM', 'COUNTERPARTY_RAW', 'BANK_OP_CODE', 'COMBINED'] as const;
const MATCH_OPERATORS = ['EXACT', 'CONTAINS', 'REGEX'] as const;
const TARGET_ACTIONS = [
  'IDENTIFY_CUSTOMER',
  'IDENTIFY_SUPPLIER',
  'IDENTIFY_INTERNAL_TRANSFER',
  'IDENTIFY_CARD_BILLING',
  'IDENTIFY_ACQUIRER_SETTLEMENT',
  'IDENTIFY_BANK_FEE',
  'IDENTIFY_FOREIGN_SERVICE_REG6D',
  'IDENTIFY_AUTHORITY',
  'IDENTIFY_LOAN',
] as const;
const DIFF_ENTRY_KINDS = ['BANK_FEE', 'BANK_INTEREST', 'ROUNDING_DIFFERENCE'] as const;

const parsedFeedLineSchema = z
  .object({
    booking_date: isoDate(),
    value_date: isoDate(),
    tx_date: isoDate().optional(),
    billing_cycle_date: isoDate().optional(),
    amount_agorot: safeInt().refine((n) => n !== 0, 'amount_agorot must be non-zero'),
    currency_code: z.string().regex(/^[A-Z]{3}$/).optional(),
    external_tx_id: nonBlank(120),
    description: nonBlank(250),
    reference: z.string().max(64).optional(),
    bank_op_code: z.string().max(20).optional(),
    counterparty: z.string().max(120).optional(),
    running_balance_agorot: safeInt().optional(),
    installment_no: int32().min(1).max(32767).optional(),
    installment_total: int32().min(1).max(32767).optional(),
    card_last4: z.string().regex(/^\d{4}$/).optional(),
  })
  .strict();

function normalizeBankFeedImportBody(body: Record<string, unknown>): Record<string, unknown> {
  const rawString =
    typeof body.content === 'string'
      ? body.content
      : typeof body.csv === 'string'
        ? body.csv
        : typeof body.mt940 === 'string'
          ? body.mt940
          : undefined;

  if (rawString === undefined) {
    return body;
  }

  let sourceKind = typeof body.source_kind === 'string' ? body.source_kind.trim().toUpperCase() : '';
  if (!sourceKind) {
    if (typeof body.mt940 === 'string') sourceKind = 'MT940';
    else if (body.corporate_card_id) sourceKind = 'CARD_CSV';
    else sourceKind = 'BANK_CSV';
  }
  if (!SOURCE_KINDS.includes(sourceKind as BankStatementFormat)) {
    throw new ProblemError(400, 'VALIDATION_FAILED', `unsupported source_kind: ${sourceKind}`);
  }

  let parsed;
  try {
    parsed = parseBankStatement(sourceKind as BankStatementFormat, rawString);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'failed to parse bank statement';
    throw new ProblemError(400, 'BANK_STATEMENT_PARSE_ERROR', message);
  }

  return {
    source_kind: parsed.source_kind,
    ...(body.bank_account_id !== undefined ? { bank_account_id: body.bank_account_id } : {}),
    ...(body.corporate_card_id !== undefined ? { corporate_card_id: body.corporate_card_id } : {}),
    period_from: body.period_from ?? parsed.period_from,
    period_to: body.period_to ?? parsed.period_to,
    currency_code: body.currency_code ?? parsed.currency_code,
    file_sha256_hex: parsed.file_sha256_hex,
    ...(parsed.opening_balance_agorot !== undefined
      ? { opening_balance_agorot: parsed.opening_balance_agorot }
      : {}),
    ...(parsed.closing_balance_agorot !== undefined
      ? { closing_balance_agorot: parsed.closing_balance_agorot }
      : {}),
    lines: parsed.lines,
  };
}

export const BANK_RECON_OPERATIONS = {
  bank_feed_import: {
    name: 'bank_feed_import',
    description:
      'Import a parsed BANK_CSV, MT940, or CARD_CSV statement batch into ledger.bank_feed_batches and ledger.bank_feed_transactions idempotently (deduplicating by batch SHA-256 and external_tx_id). All amounts are exact integer agorot.',
    proc: 'ledger.gw_bank_feed_import',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    input: z
      .object({
        source_kind: z.enum(SOURCE_KINDS),
        bank_account_id: uuid().optional(),
        corporate_card_id: uuid().optional(),
        period_from: isoDate(),
        period_to: isoDate(),
        currency_code: z.string().regex(/^[A-Z]{3}$/).optional(),
        file_sha256_hex: z.string().regex(/^[0-9a-f]{64}$/),
        opening_balance_agorot: safeInt().optional(),
        closing_balance_agorot: safeInt().optional(),
        lines: z.array(parsedFeedLineSchema).min(1).max(5000),
      })
      .strict()
      .refine(
        (v) =>
          (v.source_kind === 'CARD_CSV' && v.corporate_card_id !== undefined && v.bank_account_id === undefined) ||
          (v.source_kind !== 'CARD_CSV' && v.bank_account_id !== undefined && v.corporate_card_id === undefined),
        'BANK_CSV/MT940 require bank_account_id; CARD_CSV requires corporate_card_id',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },

  bank_feed_open_lines: {
    name: 'bank_feed_open_lines',
    description:
      'List unmatched/open BOOKED bank or corporate card feed transactions for the tenant, filterable by bank_account_id, corporate_card_id, from_date, to_date, direction, include_suspected_overlap, and limit.',
    proc: 'ledger.gw_bank_feed_open_lines',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        bank_account_id: uuid().optional(),
        corporate_card_id: uuid().optional(),
        from_date: isoDate().optional(),
        to_date: isoDate().optional(),
        direction: z.enum(MATCH_DIRECTIONS).optional(),
        include_suspected_overlap: z.boolean().optional(),
        limit: int32().min(1).max(1000).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  recon_rule_create: {
    name: 'recon_rule_create',
    description:
      'Create a new PENDING_APPROVAL bank/card reconciliation rule in ledger.recon_rules. A second approver (or solo-owner step-up) must approve it via APPROVE_RECON_RULE before it becomes ACTIVE.',
    proc: 'ledger.gw_recon_rule_create',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        rule_name: nonBlank(80),
        priority: int32().min(-32768).max(32767).optional(),
        feed_scope: z.enum(FEED_SCOPES).optional(),
        bank_account_id: uuid().optional(),
        corporate_card_id: uuid().optional(),
        match_direction: z.enum(MATCH_DIRECTIONS).optional(),
        match_field: z.enum(MATCH_FIELDS).optional(),
        match_operator: z.enum(MATCH_OPERATORS).optional(),
        match_pattern: nonBlank(200, 3),
        min_amount_agorot: safeInt().min(1).optional(),
        max_amount_agorot: safeInt().min(1).optional(),
        target_action: z.enum(TARGET_ACTIONS),
        target_gl_account_id: uuid().optional(),
        target_supplier_id: uuid().optional(),
        target_customer_id: uuid().optional(),
        target_cashflow_category_id: uuid().optional(),
        requires_tax_invoice: z.boolean().optional(),
        evidence_ref: nonBlank(500),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  recon_rule_preview: {
    name: 'recon_rule_preview',
    description:
      'Open an APPROVE_RECON_RULE approval preview for a PENDING_APPROVAL reconciliation rule so a human approver can mint a console token (enforcing non-self-approval outside solo-owner mode).',
    proc: 'ledger.gw_recon_rule_approve_preview',
    argTypes: ['jsonb'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z
      .object({
        rule_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  recon_rule_approve: {
    name: 'recon_rule_approve',
    description:
      'Approve and activate a PENDING_APPROVAL reconciliation rule via ledger.approve_recon_rule, consuming a single-use APPROVE_RECON_RULE console approval token and enforcing non-self-approval outside solo-owner mode.',
    proc: 'ledger.gw_recon_rule_approve',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    input: z
      .object({
        rule_id: uuid(),
        approval_token_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  recon_suggestions_generate: {
    name: 'recon_suggestions_generate',
    description:
      'Run ledger.generate_recon_suggestions for a bank account and date range and return ranked reconciliation suggestions and open GL match candidates.',
    proc: 'ledger.gw_recon_suggestions_generate',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        bank_account_id: uuid(),
        from_date: isoDate(),
        to_date: isoDate(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  bank_recon_difference_entry: {
    name: 'bank_recon_difference_entry',
    description:
      'Post a balanced bank fee, bank interest, or rounding difference journal entry between bank_account_gl_id and contra_account_id (integer BIGINT agorot only) and optionally claim/link a BOOKED bank feed transaction.',
    proc: 'ledger.gw_bank_recon_difference_entry',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    input: z
      .object({
        bank_account_id: uuid().optional(),
        bank_account_gl_id: uuid().optional(),
        contra_account_id: uuid(),
        amount_agorot: safeInt().refine((n) => n !== 0, 'amount_agorot must be non-zero'),
        posting_date: isoDate(),
        entry_kind: z.enum(DIFF_ENTRY_KINDS).optional(),
        description: nonBlank(50),
        external_ref: nonBlank(64).optional(),
        bank_feed_tx_id: uuid().optional(),
      })
      .strict()
      .refine(
        (v) => v.bank_account_id !== undefined || v.bank_account_gl_id !== undefined,
        'bank_account_id or bank_account_gl_id is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

const parseBoolQuery = (o: Record<string, unknown>, key: string): Record<string, unknown> => {
  if (o[key] === 'true') return { ...o, [key]: true };
  if (o[key] === 'false') return { ...o, [key]: false };
  return o;
};

export const BANK_RECON_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: /^\/v1\/bank-feeds\/import$/,
    op: BANK_RECON_OPERATIONS.bank_feed_import,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), normalizeBankFeedImportBody(b)),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/bank-feeds\/open-lines$/,
    op: BANK_RECON_OPERATIONS.bank_feed_open_lines,
    input: (_p, q) =>
      parseBoolQuery(
        fromQuery(
          q,
          ['bank_account_id', 'corporate_card_id', 'from_date', 'to_date', 'direction', 'include_suspected_overlap', 'limit'],
          ['limit'],
        ),
        'include_suspected_overlap',
      ),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/bank-recon\/rules$/,
    op: BANK_RECON_OPERATIONS.recon_rule_create,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/bank-recon/rules/(${UUID})/approve-preview$`),
    op: BANK_RECON_OPERATIONS.recon_rule_preview,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, rule_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/bank-recon/rules/(${UUID})/approve$`),
    op: BANK_RECON_OPERATIONS.recon_rule_approve,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, rule_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/bank-recon\/suggestions$/,
    op: BANK_RECON_OPERATIONS.recon_suggestions_generate,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/bank-recon\/difference-entry$/,
    op: BANK_RECON_OPERATIONS.bank_recon_difference_entry,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
];

export const BANK_RECON_MODULE: RouteModule = {
  name: 'wp15-bank-recon',
  operations: BANK_RECON_OPERATIONS,
  routes: BANK_RECON_ROUTES,
};
