// The closed list of ledger functions Layer 5 exposes. REST routes and MCP tools are both built from this manifest,
// and tests/layer5/manifest-pg-proc.test.ts checks every entry against pg_proc (name, argument types, jsonb return,
// EXECUTE grant to the role the gateway switches into).
import type { PoolClient } from 'pg';
import { z } from 'zod';
import { int32 } from './route-kit.js';

export type RoleKind = 'TIER' | 'PREVIEW' | 'GATEWAY';

export interface OperationExecContext {
  readonly client: PoolClient;
  readonly ctx: {
    tenant_id: string;
    environment: string;
    actor_user_id: string;
    credential_kind: string;
    key_class: string | null;
    effective_tier: string;
    request_id: string;
  };
}

export interface Operation {
  name: string;
  description: string;
  proc: string;
  argTypes: string[];
  roleKind: RoleKind;
  write: boolean;
  mcp: boolean;
  /** Console-only (06-iam spec §1.5): the gateway refuses it on channel MCP and for AGENT keys; never an MCP tool. */
  consoleOnly?: boolean;
  /** MCP tool annotation: destructiveHint. */
  destructive?: boolean;
  /** Tables / functions the operation reads or writes beyond `proc`; checked against the MCP hard-blocklist. */
  touches?: readonly string[];
  input: z.ZodObject;
  toArgs(input: Record<string, unknown>): unknown[];
  /** Optional gateway-side handler (runs inside the authenticated GatewayTx under the op's role, e.g. PDF rendering). */
  handler?: (tx: OperationExecContext, input: Record<string, unknown>) => Promise<unknown>;
}

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const extractedLine = z
  .object({
    grn_line_no: int32().min(1), // BH-119: an int4 in l5_ap_inbox_match
    quantity_scaled4: safeInt().min(1),
    line_total_ex_vat_agorot: safeInt().min(0),
  })
  .strict();

export const OPERATIONS = {
  ap_inbox_list: {
    name: 'ap_inbox_list',
    description: 'List supplier invoices in the AP inbox (optionally by status).',
    proc: 'ledger.l5_ap_inbox_list',
    argTypes: ['text', 'integer'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        status: z.enum(['INBOX', 'NEEDS_REVIEW', 'READY_TO_BOOK', 'BOOKED', 'REJECTED_PERSONAL', 'DUPLICATE']).optional(),
        limit: safeInt().min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [i.status ?? null, i.limit ?? null],
  },
  ap_inbox_get: {
    name: 'ap_inbox_get',
    description: 'Read one AP inbox invoice with its extracted fields and match result.',
    proc: 'ledger.l5_ap_inbox_get',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ inbox_id: uuid() }).strict(),
    toArgs: (i) => [i.inbox_id],
  },
  grni_unbilled: {
    name: 'grni_unbilled',
    description: 'Goods receipts (600) with quantity not yet billed by a supplier invoice.',
    proc: 'ledger.l5_grni_unbilled',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ supplier_id: uuid().optional() }).strict(),
    toArgs: (i) => [i.supplier_id ?? null],
  },
  ap_inbox_match: {
    name: 'ap_inbox_match',
    description:
      'Match an inbox invoice to a finalized goods receipt (600): creates a DRAFT 700 linked line-by-line and flags mismatches.',
    proc: 'ledger.l5_ap_inbox_match',
    argTypes: ['uuid', 'uuid', 'jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({ inbox_id: uuid(), grn_document_id: uuid(), extracted_lines: z.array(extractedLine).max(500).optional() })
      .strict(),
    toArgs: (i) => [i.inbox_id, i.grn_document_id, i.extracted_lines === undefined ? null : JSON.stringify(i.extracted_lines)],
  },
  ap_booking_preview: {
    name: 'ap_booking_preview',
    description: 'Preview booking a READY_TO_BOOK inbox invoice. Returns a preview_id a human approves in the console.',
    proc: 'ledger.preview_ap_inbox_booking',
    argTypes: ['uuid'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z.object({ inbox_id: uuid() }).strict(),
    toArgs: (i) => [i.inbox_id],
  },
  preview_get: {
    name: 'preview_get',
    description: 'Read an approval preview and its status (PENDING / APPROVED / ...).',
    proc: 'ledger.l5_preview_get',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ preview_id: uuid() }).strict(),
    toArgs: (i) => [i.preview_id],
  },
  ap_booking_commit: {
    name: 'ap_booking_commit',
    description: 'Book (finalize) the inbox invoice with a human-approved approval_token_id.',
    proc: 'ledger.commit_ap_inbox_booking',
    argTypes: ['uuid', 'uuid', 'bigint'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({ inbox_id: uuid(), approval_token_id: uuid(), expected_total_agorot: safeInt().min(0).optional() })
      .strict(),
    toArgs: (i) => [i.inbox_id, i.approval_token_id, i.expected_total_agorot ?? null],
  },
  ar_bank_credits_list: {
    name: 'ar_bank_credits_list',
    description: 'Incoming bank credits (booked ILS bank-feed lines) not yet settled against customer invoices.',
    proc: 'ledger.l5_ar_bank_credits_list',
    argTypes: ['integer'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ limit: safeInt().min(1).max(200).optional() }).strict(),
    toArgs: (i) => [i.limit ?? null],
  },
  ar_open_items: {
    name: 'ar_open_items',
    description: 'Open customer invoices (305/310) of one customer with the amount still open and the amount held by ready matches.',
    proc: 'ledger.l5_ar_open_items',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ customer_id: uuid() }).strict(),
    toArgs: (i) => [i.customer_id],
  },
  ar_payment_match: {
    name: 'ar_payment_match',
    description:
      'Propose how a bank credit settles open customer invoices (one payment for several invoices, partial payment, bank fee ' +
      'within the tenant tolerance). Uses the customer id, reference and payer-name hints. A clean match drafts the receipt ' +
      '(400) and any fee entry and is READY_TO_COMMIT; anything ambiguous or out of tolerance stays NEEDS_REVIEW.',
    proc: 'ledger.l5_ar_payment_match',
    argTypes: ['uuid', 'uuid', 'jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        bank_feed_tx_id: uuid(),
        customer_id: uuid().optional(),
        reference_hint: z.string().min(1).max(200).optional(),
        payer_name_hint: z.string().min(1).max(200).optional(),
        allocations: z
          .array(z.object({ document_id: uuid(), amount_agorot: safeInt().min(1) }).strict())
          .min(1)
          .max(100)
          .optional(),
      })
      .strict(),
    toArgs: (i) => {
      const proposal: Record<string, unknown> = {};
      for (const k of ['reference_hint', 'payer_name_hint', 'allocations']) if (i[k] !== undefined) proposal[k] = i[k];
      return [i.bank_feed_tx_id, i.customer_id ?? null, Object.keys(proposal).length ? JSON.stringify(proposal) : null];
    },
  },
  ar_payment_match_get: {
    name: 'ar_payment_match_get',
    description: 'Read one customer-payment match: status, allocations, fee, mismatches and evidence.',
    proc: 'ledger.l5_ar_payment_match_get',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ match_id: uuid() }).strict(),
    toArgs: (i) => [i.match_id],
  },
  ar_payment_preview: {
    name: 'ar_payment_preview',
    description:
      'Preview committing a READY_TO_COMMIT payment match. Returns ONE preview_id (MATCH_AR_PAYMENT) that covers the receipt ' +
      'and, with a bank fee, the fee entry; a human approves it once in the console.',
    proc: 'ledger.preview_ar_payment_match',
    argTypes: ['uuid'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z.object({ match_id: uuid() }).strict(),
    toArgs: (i) => [i.match_id],
  },
  ar_payment_commit: {
    name: 'ar_payment_commit',
    description:
      'Commit a payment match with the one human-approved approval_token_id (MATCH_AR_PAYMENT): finalizes the receipt, ' +
      'posts the fee entry, reconciles the customer account and the bank line. fee_approval_token_id is no longer used and is refused.',
    proc: 'ledger.commit_ar_payment_match',
    argTypes: ['uuid', 'uuid', 'uuid', 'bigint'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        match_id: uuid(),
        approval_token_id: uuid(),
        fee_approval_token_id: uuid().optional(),
        expected_total_agorot: safeInt().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [i.match_id, i.approval_token_id, i.fee_approval_token_id ?? null, i.expected_total_agorot ?? null],
  },
  pack_action_preview: {
    name: 'pack_action_preview',
    description:
      'Preview a pack action (ENABLE_PACK, UPDATE_PACK_SETTINGS, DISABLE_PACK) with its settings. Returns a preview_id a human ' +
      'approves in the console; the pack function then takes the approval token and refuses other settings.',
    proc: 'ledger.preview_pack_action',
    argTypes: ['text', 'text', 'jsonb'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: false,
    input: z
      .object({
        action_type: z.enum(['ENABLE_PACK', 'UPDATE_PACK_SETTINGS', 'DISABLE_PACK']),
        pack_code: z.enum(['PACK_INVENTORY_COMMERCE', 'PACK_IMPORT_LANDED_COST', 'PACK_FIXED_ASSETS', 'PACK_FINANCE_OPS']),
        settings: z.record(z.string(), z.union([z.string(), z.boolean()])).optional(),
      })
      .strict(),
    toArgs: (i) => [i.action_type, i.pack_code, i.settings === undefined ? null : JSON.stringify(i.settings)],
  },
  resource_metadata_put: {
    name: 'resource_metadata_put',
    description: 'Attach free-form metadata (<= 16KB) to a document or inbox invoice.',
    proc: 'ledger.l5_put_resource_metadata',
    argTypes: ['text', 'uuid', 'jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: false,
    input: z
      .object({
        resource_type: z.enum(['document', 'ap_inbox_invoice']),
        resource_id: uuid(),
        metadata: z.record(z.string(), z.unknown()),
      })
      .strict(),
    toArgs: (i) => [i.resource_type, i.resource_id, JSON.stringify(i.metadata)],
  },
  approval_mint: {
    name: 'approval_mint',
    description: 'Human console only: approve a preview and mint a single-use approval token.',
    proc: 'ledger.mint_approval_token',
    argTypes: ['uuid', 'integer'],
    roleKind: 'GATEWAY',
    write: false,
    mcp: false,
    input: z.object({ preview_id: uuid(), ttl_seconds: safeInt().min(60).max(900).optional() }).strict(),
    toArgs: (i) => [i.preview_id, i.ttl_seconds ?? null],
  },
} satisfies Record<string, Operation>;

export type OperationName = keyof typeof OPERATIONS;

/** Agents may preview and commit-with-token; minting and anything GATEWAY-scoped never reaches MCP. */
export const MCP_TOOL_NAMES = (Object.values(OPERATIONS) as Operation[])
  .filter((o) => o.mcp && o.roleKind !== 'GATEWAY')
  .map((o) => o.name);

export function sqlFor(op: Operation): string {
  const args = op.argTypes.map((t, i) => `$${i + 1}::${t}`).join(', ');
  return `SELECT ${op.proc}(${args}) AS r`;
}
