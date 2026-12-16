// WP-08 (`shaam-customer-allocation`): Gateway REST & MCP routes for SHAAM allocation lifecycle.
// Covers every `ledger.gw_shaam_*` function added in migration 1036:
//   - POST /v1/shaam/oauth/token        (`shaam_oauth_store_token`, console-only, C-16)
//   - GET  /v1/shaam/pending            (`shaam_list_pending`, read, MCP-enabled)
//   - POST /v1/shaam/outcomes           (`shaam_record_outcome`, Tier-3 write)
//   - POST /v1/shaam/decisions          (`shaam_decision`, Tier-3 write, C-17 & DECISIONS.md #5)
//   - POST /v1/shaam/emergency-numbers  (`shaam_emergency_numbers_load`, console-only)
//   - POST /v1/shaam/outages            (`shaam_outage_report`, Tier-3 write, Sec 40b)
import { z } from 'zod';
import { isoDateTime } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule } from './route-kit.js';

const uuid = () => z.uuid();

const SHAAM_ENVS = ['SANDBOX', 'PRODUCTION'] as const;
const ALLOC_STATUS_FILTERS = ['QUEUED', 'IN_FLIGHT', 'REFUSED_460', 'REFUSED_461', 'ERROR_RETRYABLE'] as const;
const OUTCOME_STATUSES = [
  'APPROVED',
  'REJECTED',
  'REFUSED_460',
  'REFUSED_461',
  'ERROR_RETRYABLE',
  'OUTAGE_EMERGENCY',
  'EMERGENCY_USED',
  'OUTAGE_40B',
] as const;
const TRANSPORT_OUTCOMES = ['NOT_SENT', 'SENT_NO_RESPONSE', 'RESPONDED'] as const;
const DECISIONS = [
  'CONTINUE',
  'CANCEL',
  'RETRY',
  'FURTHER_OBJECTION',
  'DECISION_CONTINUE',
  'DECISION_CANCEL',
  'DECISION_FURTHER_OBJECTION',
] as const;
const OUTAGE_ACTIONS = ['DECLARE', 'RESOLVE', 'STATUS'] as const;
const OUTAGE_WINDOW_KINDS = ['GT_5H_0800_2400', 'WINDOW_1300_1600', 'OFFICIAL_ITA_DECLARATION'] as const;

const emergencyNumberItem = z.union([
  nonBlank(30),
  z
    .object({
      emergency_number_full: nonBlank(30).optional(),
      number: nonBlank(30).optional(),
      expires_at: isoDateTime().optional(),
    })
    .strict()
    .refine((v) => Boolean(v.emergency_number_full || v.number), 'emergency_number_full or number is required'),
]);

export const SHAAM_OPERATIONS = {
  shaam_oauth_store_token: {
    name: 'shaam_oauth_store_token',
    description:
      'Store or rotate an encrypted SHAAM OAuth2 token pair under the per-tenant refresh lock (C-16). Console-only; never returns raw token bytes.',
    proc: 'ledger.gw_shaam_oauth_store_token',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: false,
    consoleOnly: true,
    touches: ['ledger.shaam_oauth_tokens'],
    input: z
      .object({
        shaam_env: z.enum(SHAAM_ENVS).optional(),
        scope: nonBlank(200).optional(),
        access_token_enc_b64: nonBlank(16_384),
        refresh_token_enc_b64: nonBlank(16_384),
        access_token_expires_at: isoDateTime(),
        refresh_token_issued_at: isoDateTime().optional(),
        refresh_token_expires_at: isoDateTime(),
        consented_on: isoDateTime().optional(),
        kms_key_version: int32().min(1).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  shaam_list_pending: {
    name: 'shaam_list_pending',
    description:
      'List documents awaiting SHAAM allocation (PENDING_SHAAM), including their 72-hour statutory deadline, latest allocation status, and retry count.',
    proc: 'ledger.gw_shaam_list_pending',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.documents', 'ledger.shaam_allocations'],
    input: z
      .object({
        allocation_status: z.enum(ALLOC_STATUS_FILTERS).optional(),
        limit: int32().min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  shaam_record_outcome: {
    name: 'shaam_record_outcome',
    description:
      'Record a SHAAM allocation outcome (APPROVED with allocation_number, REJECTED/REFUSED_460/REFUSED_461, ERROR_RETRYABLE, OUTAGE_EMERGENCY/EMERGENCY_USED, or OUTAGE_40B) for a pending document.',
    proc: 'ledger.gw_shaam_record_outcome',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    touches: ['ledger.documents', 'ledger.shaam_allocations', 'ledger.record_shaam_outcome'],
    input: z
      .object({
        document_id: uuid(),
        outcome_status: z.enum(OUTCOME_STATUSES),
        transport_outcome: z.enum(TRANSPORT_OUTCOMES).optional(),
        allocation_number: nonBlank(30).optional(),
        error_code: nonBlank(10).optional(),
        error_msg: z.string().max(2000).optional(),
        response_payload: z.record(z.string(), z.unknown()).optional(),
        approval_token_id: uuid().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  shaam_decision: {
    name: 'shaam_decision',
    description:
      'Record a human SHAAM refusal decision (CONTINUE, CANCEL, RETRY, or FURTHER_OBJECTION per C-17 & DECISIONS.md #5). CANCEL marks C100 field 1228=1 without a 330 credit memo or journal entry.',
    proc: 'ledger.gw_shaam_decision',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    destructive: true,
    touches: ['ledger.documents', 'ledger.shaam_allocations', 'ledger.record_shaam_outcome'],
    input: z
      .object({
        document_id: uuid(),
        decision: z.enum(DECISIONS),
        approval_token_id: uuid().optional(),
        transport_outcome: z.enum(TRANSPORT_OUTCOMES).optional(),
        reason: z.string().max(1000).optional(),
        response_payload: z.record(z.string(), z.unknown()).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  shaam_emergency_numbers_load: {
    name: 'shaam_emergency_numbers_load',
    description:
      'Load pre-allocated SHAAM emergency allocation numbers into the tenant outage fallback pool. Console-only.',
    proc: 'ledger.gw_shaam_emergency_numbers_load',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: false,
    consoleOnly: true,
    touches: ['ledger.shaam_emergency_numbers'],
    input: z
      .object({
        shaam_env: z.enum(SHAAM_ENVS).optional(),
        expires_at: isoDateTime().optional(),
        numbers: z.array(emergencyNumberItem).min(1).max(1000),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  shaam_outage_report: {
    name: 'shaam_outage_report',
    description:
      'Declare, resolve, or query Section 40b SHAAM outage windows and emergency-number fallback eligibility.',
    proc: 'ledger.gw_shaam_outage_report',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    touches: ['ledger.shaam_outage_declarations', 'ledger.shaam_emergency_numbers'],
    input: z
      .object({
        action: z.enum(OUTAGE_ACTIONS).optional(),
        outage_id: uuid().optional(),
        outage_window_kind: z.enum(OUTAGE_WINDOW_KINDS).optional(),
        declared_at: isoDateTime().optional(),
        started_at: isoDateTime().optional(),
        resolved_at: isoDateTime().optional(),
        duration_minutes: int32().min(1).max(100_000).optional(),
        ita_announcement_ref: nonBlank(500).optional(),
        error_id_sample: z.string().max(500).optional(),
        verified_outage_evidence_ref: z.string().max(1000).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

export const SHAAM_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: /^\/v1\/shaam\/oauth\/token$/,
    op: SHAAM_OPERATIONS.shaam_oauth_store_token,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/shaam\/pending$/,
    op: SHAAM_OPERATIONS.shaam_list_pending,
    input: (_p, q) => fromQuery(q, ['allocation_status', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/shaam\/outcomes$/,
    op: SHAAM_OPERATIONS.shaam_record_outcome,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/shaam\/decisions$/,
    op: SHAAM_OPERATIONS.shaam_decision,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/shaam\/emergency-numbers$/,
    op: SHAAM_OPERATIONS.shaam_emergency_numbers_load,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/shaam\/outages$/,
    op: SHAAM_OPERATIONS.shaam_outage_report,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
];

export const SHAAM_MODULE: RouteModule = {
  name: 'l5-shaam',
  operations: SHAAM_OPERATIONS,
  routes: SHAAM_ROUTES,
};
