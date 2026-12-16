// Layer 6 lane B — unified RBAC / IAM console routes (06-iam §1.1 items 3, 5, #26, #27). Every operation is
// console-only (consoleOnly: true, mcp: false): the gateway refuses it on channel MCP and for AGENT keys, and the
// database refuses MANAGE_IAM on those channels too (registry console_only). Commits are `write: false`: the single-use
// MANAGE_IAM approval token is the replay guard (recipe in db/migrations/0175).
//
//   GET  /v1/iam/roles                               iam_roles_list
//   GET  /v1/iam/permissions                         iam_permission_catalog
//   GET  /v1/iam/change-requests?status=&limit=      iam_change_requests_list
//   GET  /v1/iam/users/{id}/scope                    iam_user_scope
//   POST /v1/iam/users/{id}/check-access             iam_check_access       (the permission simulator, read-only)
//   POST /v1/previews/iam-change-set                 iam_change_set_preview (MANAGE_IAM preview)
//   POST /v1/iam/change-requests/{id}/commit         iam_change_set_commit  body {approval_token_id}
//   GET  /v1/iam/access-reviews/due?days=            iam_access_review_due
//   GET  /v1/iam/access-reviews                      iam_access_reviews_list
//   POST /v1/previews/iam-access-review              iam_access_review_preview
//   POST /v1/iam/access-reviews/{id}/commit          iam_access_review_commit body {approval_token_id}
//   GET  /v1/iam/tenant-mode                         iam_tenant_mode
//   POST /v1/previews/owner-stepup                   iam_owner_stepup_preview (I2: sole-OWNER step-up grant preview)
//   POST /v1/previews/supplier-bank-change           treasury_bank_change_preview (I2: console bank change approval)
//   POST /v1/treasury/supplier-bank-changes/{id}/approve  treasury_bank_change_approve body {approval_token_id}
import { z } from 'zod';
import type { Operation } from '../../layer5/operations.js';
import { fromQuery, refuseDryRun, type RouteModule, UUID } from '../../layer5/route-kit.js';

const IAM_TABLES = ['tenant_roles', 'iam_change_sets'] as const;
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');
const permissionCode = () => z.string().regex(/^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$/).max(50);

const scope = z
  .object({
    branch_id: z.uuid().optional(),
    warehouse_ids: z.array(z.uuid()).max(200).optional(),
    doc_type: z.string().min(1).max(40).optional(),
    amount_agorot: safeInt().optional(),
    counterparty_id: z.uuid().optional(),
  })
  .strict();

const read = (o: Omit<Operation, 'roleKind' | 'write' | 'mcp' | 'consoleOnly'>): Operation => ({
  ...o, roleKind: 'TIER', write: false, mcp: false, consoleOnly: true,
});

const iam_roles_list = read({
  name: 'iam_roles_list', description: 'List the tenant roles with their permissions and active user counts (needs iam.read).',
  proc: 'ledger.iam_list_roles', argTypes: [], touches: [...IAM_TABLES],
  input: z.object({}).strict(), toArgs: () => [],
});

const iam_permission_catalog = read({
  name: 'iam_permission_catalog', description: 'The closed permission catalog with its tier lattice (needs iam.read).',
  proc: 'ledger.iam_list_permission_catalog', argTypes: [],
  input: z.object({}).strict(), toArgs: () => [],
});

const iam_change_requests_list = read({
  name: 'iam_change_requests_list', description: 'IAM change requests and the change sets that applied them (needs iam.read).',
  proc: 'ledger.iam_list_change_requests', argTypes: ['text', 'integer'], touches: [...IAM_TABLES],
  input: z.object({ status: z.enum(['PENDING', 'COMMITTED', 'CANCELLED']).optional(), limit: safeInt().min(1).max(500).optional() }).strict(),
  toArgs: (i) => [i.status ?? null, i.limit ?? null],
});

const iam_user_scope = read({
  name: 'iam_user_scope', description: 'One user: role, active scope limits, last access review (needs iam.read).',
  proc: 'ledger.iam_user_scope', argTypes: ['uuid'], touches: [...IAM_TABLES],
  input: z.object({ user_id: z.uuid() }).strict(), toArgs: (i) => [i.user_id],
});

const iam_check_access = read({
  name: 'iam_check_access',
  description: 'Simulate the permission authority for a user, permission and scope (read-only; another user needs iam.read).',
  proc: 'ledger.iam_check_access', argTypes: ['uuid', 'text', 'jsonb'], touches: [...IAM_TABLES],
  input: z.object({ user_id: z.uuid(), permission_code: permissionCode(), scope: scope.optional() }).strict(),
  toArgs: (i) => [i.user_id, i.permission_code, JSON.stringify(i.scope ?? {})],
});

const iam_change_set_preview: Operation = {
  name: 'iam_change_set_preview',
  description: 'Open a MANAGE_IAM preview for a role, permission, user-role or scope change (needs iam.request_change).',
  proc: 'ledger.iam_preview_change_set', argTypes: ['text', 'uuid', 'uuid', 'jsonb'],
  roleKind: 'PREVIEW', write: false, mcp: false, consoleOnly: true, touches: [...IAM_TABLES],
  input: z
    .object({
      request_kind: z.enum(['ROLE_CREATE', 'ROLE_UPDATE', 'ROLE_PERMISSIONS_REPLACE', 'USER_ROLE_CHANGE', 'USER_SCOPE_CHANGE']),
      target_role_id: z.uuid().optional(),
      beneficiary_user_id: z.uuid().optional(),
      spec: z.record(z.string(), z.unknown()),
    })
    .strict(),
  toArgs: (i) => [i.request_kind, i.target_role_id ?? null, i.beneficiary_user_id ?? null, JSON.stringify(i.spec)],
};

const iam_change_set_commit: Operation = {
  name: 'iam_change_set_commit',
  description: 'Apply an approved IAM change request with its console-minted MANAGE_IAM token (OWNER approval).',
  proc: 'ledger.iam_commit_change_set', argTypes: ['uuid', 'uuid'],
  // write: false: console sessions have no Idempotency-Key support; the single-use token is the replay guard
  roleKind: 'TIER', write: false, mcp: false, consoleOnly: true, destructive: true, touches: [...IAM_TABLES],
  input: z.object({ change_request_id: z.uuid(), approval_token_id: z.uuid() }).strict(),
  toArgs: (i) => [i.change_request_id, i.approval_token_id],
};

const iam_access_review_due = read({
  name: 'iam_access_review_due', description: 'Active users due for an access review (default: not reviewed in 180 days).',
  proc: 'ledger.iam_access_review_due', argTypes: ['integer'], touches: [...IAM_TABLES],
  input: z.object({ days: safeInt().min(1).max(3650).optional() }).strict(), toArgs: (i) => [i.days ?? null],
});

const iam_access_reviews_list = read({
  name: 'iam_access_reviews_list', description: 'Signed access-review attestations of the tenant.',
  proc: 'ledger.iam_list_access_reviews', argTypes: [],
  input: z.object({}).strict(), toArgs: () => [],
});

const iam_access_review_preview: Operation = {
  name: 'iam_access_review_preview',
  description: 'Open a MANAGE_IAM preview that attests a periodic access review (needs iam.access_review).',
  proc: 'ledger.iam_preview_access_review', argTypes: ['text', 'uuid[]', 'uuid[]'],
  roleKind: 'PREVIEW', write: false, mcp: false, consoleOnly: true, touches: [...IAM_TABLES],
  input: z
    .object({
      review_period_label: z.string().regex(/^[0-9A-Za-z][0-9A-Za-z_.-]{0,19}$/),
      reviewed_user_ids: z.array(z.uuid()).min(1).max(5000),
      revoked_user_ids: z.array(z.uuid()).max(5000).optional(),
    })
    .strict(),
  toArgs: (i) => [i.review_period_label, i.reviewed_user_ids, i.revoked_user_ids ?? []],
};

const iam_access_review_commit: Operation = {
  name: 'iam_access_review_commit',
  description: 'Write the access-review attestation with its console-minted MANAGE_IAM token (OWNER approval).',
  proc: 'ledger.iam_commit_access_review', argTypes: ['uuid', 'uuid'],
  roleKind: 'TIER', write: false, mcp: false, consoleOnly: true, touches: [...IAM_TABLES],
  input: z.object({ change_request_id: z.uuid(), approval_token_id: z.uuid() }).strict(),
  toArgs: (i) => [i.change_request_id, i.approval_token_id],
};

const iam_tenant_mode = read({
  name: 'iam_tenant_mode', description: 'Current approval mode (DUAL / SOLO_OWNER) and the tenant-mode transition history.',
  proc: 'ledger.iam_mode_history', argTypes: [],
  input: z.object({}).strict(), toArgs: () => [],
});

// Integration lane I2 (item 8): the sole active OWNER of a DUAL tenant grants itself ONE self-approval of an OWNER-only
// security action (fresh hardware key, 24 h cooldown, security event). The grant is minted on this preview with
// POST /v1/approvals/tokens and consumed by the next mint of the action's own preview.
const iam_owner_stepup_preview: Operation = {
  name: 'iam_owner_stepup_preview',
  description: 'Open an OWNER_STEPUP_SELF_APPROVAL preview: the sole OWNER asks to self-approve ROTATE_KMS_KEY or MANAGE_IP_ALLOWLIST.',
  proc: 'ledger.iam_owner_stepup_preview', argTypes: ['text', 'text'],
  roleKind: 'PREVIEW', write: false, mcp: false, consoleOnly: true, touches: [...IAM_TABLES],
  input: z.object({
    for_action_type: z.enum(['ROTATE_KMS_KEY', 'MANAGE_IP_ALLOWLIST']), reason: z.string().trim().min(10).max(500),
  }).strict(),
  toArgs: (i) => [i.for_action_type, i.reason],
};

// Integration lane I2 (item 9): supplier bank change approval through the console mint (hardware key, recovery cooldown).
const treasury_bank_change_preview: Operation = {
  name: 'treasury_bank_change_preview',
  description: 'Open an APPROVE_SUPPLIER_BANK_CHANGE approval preview for a pending supplier bank change request.',
  proc: 'ledger.supplier_bank_change_approval_preview', argTypes: ['uuid'],
  roleKind: 'PREVIEW', write: false, mcp: false, consoleOnly: true,
  touches: ['ledger.supplier_bank_change_requests', 'ledger.approval_previews'],
  input: z.object({ request_id: z.uuid() }).strict(),
  toArgs: (i) => [i.request_id],
};

const treasury_bank_change_approve: Operation = {
  name: 'treasury_bank_change_approve',
  description: 'Apply an approved supplier bank change with its console-minted APPROVE_SUPPLIER_BANK_CHANGE token.',
  proc: 'ledger.approve_supplier_bank_change_console', argTypes: ['uuid', 'uuid'],
  // write: false: console sessions have no Idempotency-Key support; the single-use token is the replay guard
  roleKind: 'TIER', write: false, mcp: false, consoleOnly: true, destructive: true,
  touches: ['ledger.supplier_bank_change_requests', 'ledger.suppliers', 'ledger.approval_tokens'],
  input: z.object({ request_id: z.uuid(), approval_token_id: z.uuid() }).strict(),
  toArgs: (i) => [i.request_id, i.approval_token_id],
};

const noBody = (q: URLSearchParams, b: Record<string, unknown>) => (refuseDryRun(q, b), fromQuery(q, []));

export const RBAC_MODULE: RouteModule = {
  name: 'l6-rbac',
  operations: {
    iam_roles_list, iam_permission_catalog, iam_change_requests_list, iam_user_scope, iam_check_access,
    iam_change_set_preview, iam_change_set_commit, iam_access_review_due, iam_access_reviews_list,
    iam_access_review_preview, iam_access_review_commit, iam_tenant_mode,
    iam_owner_stepup_preview, treasury_bank_change_preview, treasury_bank_change_approve,
  },
  routes: [
    { method: 'GET', pattern: /^\/v1\/iam\/roles$/, op: iam_roles_list, input: (_p, q, b) => noBody(q, b) },
    { method: 'GET', pattern: /^\/v1\/iam\/permissions$/, op: iam_permission_catalog, input: (_p, q, b) => noBody(q, b) },
    { method: 'GET', pattern: /^\/v1\/iam\/change-requests$/, op: iam_change_requests_list,
      input: (_p, q) => fromQuery(q, ['status', 'limit'], ['limit']) },
    { method: 'GET', pattern: new RegExp(`^/v1/iam/users/(${UUID})/scope$`), op: iam_user_scope,
      input: (p, q) => ({ ...fromQuery(q, []), user_id: p[0] }) },
    { method: 'POST', pattern: new RegExp(`^/v1/iam/users/(${UUID})/check-access$`), op: iam_check_access,
      input: (p, q, b) => (refuseDryRun(q, b), { ...b, user_id: p[0] }) },
    { method: 'POST', pattern: /^\/v1\/previews\/(iam-change-set)$/, op: iam_change_set_preview, status: 201,
      input: (_p, q, b) => (refuseDryRun(q, b), b) },
    { method: 'POST', pattern: new RegExp(`^/v1/iam/change-requests/(${UUID})/commit$`), op: iam_change_set_commit,
      input: (p, q, b) => (refuseDryRun(q, b), { ...b, change_request_id: p[0] }) },
    { method: 'GET', pattern: /^\/v1\/iam\/access-reviews\/due$/, op: iam_access_review_due,
      input: (_p, q) => fromQuery(q, ['days'], ['days']) },
    { method: 'GET', pattern: /^\/v1\/iam\/access-reviews$/, op: iam_access_reviews_list, input: (_p, q, b) => noBody(q, b) },
    { method: 'POST', pattern: /^\/v1\/previews\/(iam-access-review)$/, op: iam_access_review_preview, status: 201,
      input: (_p, q, b) => (refuseDryRun(q, b), b) },
    { method: 'POST', pattern: new RegExp(`^/v1/iam/access-reviews/(${UUID})/commit$`), op: iam_access_review_commit,
      input: (p, q, b) => (refuseDryRun(q, b), { ...b, change_request_id: p[0] }) },
    { method: 'GET', pattern: /^\/v1\/iam\/tenant-mode$/, op: iam_tenant_mode, input: (_p, q, b) => noBody(q, b) },
    { method: 'POST', pattern: /^\/v1\/previews\/owner-stepup$/, op: iam_owner_stepup_preview, status: 201,
      input: (_p, q, b) => (refuseDryRun(q, b), b) },
    { method: 'POST', pattern: /^\/v1\/previews\/supplier-bank-change$/, op: treasury_bank_change_preview, status: 201,
      input: (_p, q, b) => (refuseDryRun(q, b), b) },
    { method: 'POST', pattern: new RegExp(`^/v1/treasury/supplier-bank-changes/(${UUID})/approve$`), op: treasury_bank_change_approve,
      input: (p, q, b) => (refuseDryRun(q, b), { ...b, request_id: p[0] }) },
  ],
};
