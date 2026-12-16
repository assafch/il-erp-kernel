// Console-only REST routes for /v1/api-keys (WP-01, C-25(b), L5-ADJ-02, L6-ADJ-03).
// Every operation here has `consoleOnly: true` and `mcp: false`, and every database function calls
// `ledger.l6a_console_ctx()` (and `l6a_assert_can_manage_iam` for issue/revoke), so MCP, AGENT keys,
// and INTEGRATION/HUMAN_UI REST keys are refused in both the gateway and PostgreSQL.
import { z } from 'zod';
import { isoDateTime } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();

const TIERS = ['TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR'] as const;
const KEY_CLASSES = ['HUMAN_UI', 'AGENT', 'INTEGRATION'] as const;
const CHANNELS = ['REST', 'MCP'] as const;

const consoleKeyOp = (
  o: Omit<Operation, 'mcp' | 'consoleOnly' | 'write' | 'roleKind' | 'touches'>,
): Operation => ({
  ...o,
  roleKind: 'TIER',
  // Console sessions do not send Idempotency-Key; step-up MFA + audit trail govern mutations.
  write: false,
  mcp: false,
  consoleOnly: true,
  touches: ['ledger.api_keys'],
});

export const API_KEYS_OPERATIONS = {
  api_keys_list: consoleKeyOp({
    name: 'api_keys_list',
    description: 'List API keys for the tenant (iam.manage) or for the signed-in console user. Never returns key hashes.',
    proc: 'ledger.gw_api_key_list',
    argTypes: ['uuid', 'boolean'],
    input: z
      .object({
        actor_user_id: uuid().optional(),
        include_revoked: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [i.actor_user_id ?? null, i.include_revoked ?? false],
  }),
  api_keys_create: consoleKeyOp({
    name: 'api_keys_create',
    description: 'Issue a new API key bound to an active human actor_user_id (C-25(b)). Console-only with WebAuthn step-up.',
    proc: 'ledger.gw_api_key_create',
    argTypes: ['uuid', 'text', 'text', 'text[]', 'timestamptz'],
    input: z
      .object({
        actor_user_id: uuid(),
        tier: z.enum(TIERS),
        key_class: z.enum(KEY_CLASSES),
        allowed_channels: z.array(z.enum(CHANNELS)).min(1).max(2).optional(),
        expires_at: isoDateTime().optional(),
      })
      .strict(),
    toArgs: (i) => [
      i.actor_user_id,
      i.tier,
      i.key_class,
      i.allowed_channels ?? null,
      i.expires_at ?? null,
    ],
  }),
  api_keys_revoke: consoleKeyOp({
    name: 'api_keys_revoke',
    description: 'Revoke an active API key immediately with an audit_events record. Console-only with WebAuthn step-up.',
    proc: 'ledger.gw_api_key_revoke',
    argTypes: ['uuid', 'text'],
    input: z
      .object({
        api_key_id: uuid(),
        reason: nonBlank(500).optional(),
      })
      .strict(),
    toArgs: (i) => [i.api_key_id, i.reason ?? null],
  }),
} satisfies Record<string, Operation>;

function parseBoolQuery(v: unknown): boolean | unknown {
  if (v === 'true') return true;
  if (v === 'false') return false;
  return v;
}

export const API_KEYS_ROUTES: Route[] = [
  {
    method: 'GET',
    pattern: /^\/v1\/api-keys$/,
    op: API_KEYS_OPERATIONS.api_keys_list,
    input: (_p, q) => {
      const raw = fromQuery(q, ['actor_user_id', 'include_revoked']);
      if ('include_revoked' in raw) raw.include_revoked = parseBoolQuery(raw.include_revoked);
      return raw;
    },
  },
  {
    method: 'POST',
    pattern: /^\/v1\/api-keys$/,
    op: API_KEYS_OPERATIONS.api_keys_create,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/api-keys/(${UUID})/revoke$`),
    op: API_KEYS_OPERATIONS.api_keys_revoke,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, api_key_id: p[0] }),
  },
];

export const API_KEYS_MODULE: RouteModule = {
  name: 'l5-api-keys',
  operations: API_KEYS_OPERATIONS,
  routes: API_KEYS_ROUTES,
};
