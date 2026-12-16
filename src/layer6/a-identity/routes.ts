// Layer 6 lane A — identity console routes (06-iam spec §1.2 L6-ADJ-03..07). Every operation here is console-only:
// consoleOnly: true, mcp: false. The database adds its own gate (ledger.l6a_console_ctx(): CONSOLE channel + console
// session, FULL scope), so an AGENT key, an MCP call or a REST API key is refused twice.
//
// Operations that need gateway-side secrets (challenges, session tokens, invitation tokens, OOB codes, recovery codes,
// TOTP secrets) are not plain routes: IdentityService (identity-service.ts) generates the secret, hands the DB only its
// hash, and runs the same operations below through withRequest(). Pre-auth flows (login, invitation accept, recovery
// from a recovery-code session) run on the gateway pool without a request context.
import { z } from 'zod';
import type { Operation } from '../../layer5/operations.js';
import { isoDateTime } from '../../layer5/iso-date.js';
import { int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from '../../layer5/route-kit.js';

const TOUCH_IAM = ['ledger.user_mfa_factors', 'ledger.user_invitations', 'ledger.mfa_recovery_requests', 'ledger.user_offboardings'];

const consoleOp = (o: Omit<Operation, 'mcp' | 'consoleOnly' | 'write' | 'roleKind'> & { roleKind?: Operation['roleKind'] }): Operation => ({
  roleKind: 'TIER',
  ...o,
  // console sessions have no Idempotency-Key support: single-use tokens / challenges are the replay guards
  write: false,
  mcp: false,
  consoleOnly: true,
  touches: o.touches ?? TOUCH_IAM,
});

const reason = (min: number) => z.string().trim().min(min).max(500);
const b64 = () => z.string().regex(/^[A-Za-z0-9_-]+={0,2}$/).max(4096);

export const IDENTITY_OPERATIONS = {
  identity_me: consoleOp({
    name: 'identity_me', description: 'My factors, trusted devices and recovery codes left (console only).',
    proc: 'ledger.l6a_my_identity', argTypes: [], input: z.object({}).strict(), toArgs: () => [],
  }),
  identity_factor_revoke: consoleOp({
    name: 'identity_factor_revoke', description: 'Revoke one of my MFA factors (never the last one).',
    proc: 'ledger.l6a_factor_revoke', argTypes: ['uuid', 'text'],
    input: z.object({ factor_id: z.uuid(), reason: reason(3) }).strict(), toArgs: (i) => [i.factor_id, i.reason],
  }),
  identity_trusted_device_revoke: consoleOp({
    name: 'identity_trusted_device_revoke', description: 'Revoke one of my trusted devices.',
    proc: 'ledger.l6a_trusted_device_revoke', argTypes: ['uuid'],
    input: z.object({ device_id: z.uuid() }).strict(), toArgs: (i) => [i.device_id],
  }),
  identity_invitations_list: consoleOp({
    name: 'identity_invitations_list', description: 'List user invitations (OWNER with step-up).',
    proc: 'ledger.l6a_invitations_list', argTypes: [], input: z.object({}).strict(), toArgs: () => [],
  }),
  identity_invitation_revoke: consoleOp({
    name: 'identity_invitation_revoke', description: 'Revoke a pending invitation (OWNER with step-up).',
    proc: 'ledger.l6a_invitation_revoke', argTypes: ['uuid'],
    input: z.object({ invitation_id: z.uuid() }).strict(), toArgs: (i) => [i.invitation_id],
  }),
  identity_lock_unlock: consoleOp({
    name: 'identity_lock_unlock', description: 'Lift a brute-force lock of one identity in this tenant (OWNER with step-up).',
    proc: 'ledger.l6a_identity_lock_unlock', argTypes: ['uuid', 'text', 'text'],
    input: z.object({ global_identity_id: z.uuid(), environment: z.enum(['LIVE', 'SANDBOX']), reason: reason(10) }).strict(),
    toArgs: (i) => [i.global_identity_id, i.environment, i.reason],
  }),
  identity_mfa_rollout_grace: consoleOp({
    name: 'identity_mfa_rollout_grace', description: 'Set the end of the MFA rollout grace (at most 90 days; OWNER with step-up).',
    proc: 'ledger.l6a_set_mfa_rollout_grace', argTypes: ['timestamptz'],
    input: z.object({ until: isoDateTime() }).strict(), toArgs: (i) => [i.until],
  }),
  identity_money_freeze: consoleOp({
    name: 'identity_money_freeze', description: 'Freeze payment runs, supplier bank changes and treasury transfers (never shortened).',
    proc: 'ledger.l6a_money_freeze_extend', argTypes: ['integer', 'text'],
    input: z.object({ hours: z.int().min(1).max(168), reason: reason(10) }).strict(), toArgs: (i) => [i.hours, i.reason],
  }),
  identity_offboard_preview: consoleOp({
    name: 'identity_offboard_preview', description: 'Open an OFFBOARD_USER approval preview (console only).',
    proc: 'ledger.l6a_offboard_preview', argTypes: ['uuid', 'text', 'uuid', 'boolean'], roleKind: 'PREVIEW',
    input: z.object({
      target_user_id: z.uuid(), reason: reason(10), handover_user_id: z.uuid().optional(),
      force_revoke_integration_keys: z.boolean().optional(),
    }).strict(),
    toArgs: (i) => [i.target_user_id, i.reason, i.handover_user_id ?? null, i.force_revoke_integration_keys ?? false],
  }),
  identity_offboard_commit: consoleOp({
    name: 'identity_offboard_commit',
    description: 'Offboard a user with a human-approved OFFBOARD_USER token: revokes sessions, keys, factors, invitations, engagements, webhooks; history is kept.',
    proc: 'ledger.l6a_offboard_user', argTypes: ['uuid', 'text', 'uuid', 'uuid', 'boolean'],
    input: z.object({
      target_user_id: z.uuid(), reason: reason(10), approval_token_id: z.uuid().optional(), handover_user_id: z.uuid().optional(),
      force_revoke_integration_keys: z.boolean().optional(),
    }).strict(),
    toArgs: (i) => [i.target_user_id, i.reason, i.approval_token_id ?? null, i.handover_user_id ?? null,
      i.force_revoke_integration_keys ?? false],
    touches: [...TOUCH_IAM, 'ledger.api_keys', 'ledger.console_sessions', 'ledger.cpa_engagements', 'ledger.webhook_endpoints'],
  }),
  identity_recovery_preview: consoleOp({
    name: 'identity_recovery_preview', description: 'Open an ENROLL_MFA_RECOVERY approval preview for a user who lost every factor.',
    proc: 'ledger.l6a_recovery_preview', argTypes: ['uuid'], roleKind: 'PREVIEW',
    input: z.object({ target_user_id: z.uuid() }).strict(), toArgs: (i) => [i.target_user_id],
  }),
  identity_recovery_commit: consoleOp({
    name: 'identity_recovery_commit', description: 'Open an OWNER_APPROVED MFA recovery with a human-approved token (24 h mint cooldown).',
    proc: 'ledger.l6a_recovery_commit', argTypes: ['uuid', 'uuid'],
    input: z.object({ target_user_id: z.uuid(), approval_token_id: z.uuid() }).strict(),
    toArgs: (i) => [i.target_user_id, i.approval_token_id],
  }),
  identity_recovery_cancel: consoleOp({
    name: 'identity_recovery_cancel', description: 'Cancel an open MFA recovery request (the user, or an OWNER with step-up).',
    proc: 'ledger.l6a_recovery_cancel', argTypes: ['uuid', 'text'],
    input: z.object({ recovery_request_id: z.uuid(), reason: reason(3) }).strict(), toArgs: (i) => [i.recovery_request_id, i.reason],
  }),
  // ------------------------------------------------- used by IdentityService (the gateway makes the secret, DB stores the hash)
  identity_stepup_begin: consoleOp({
    name: 'identity_stepup_begin', description: 'Internal: store a step-up challenge hash.',
    proc: 'ledger.l6a_stepup_begin', argTypes: ['bytea', 'text', 'text'],
    input: z.object({ challenge_sha: b64(), rp_id: z.string(), origin: z.string() }).strict(),
    toArgs: (i) => [Buffer.from(i.challenge_sha as string, 'base64url'), i.rp_id, i.origin],
  }),
  identity_stepup_complete: consoleOp({
    name: 'identity_stepup_complete', description: 'Internal: record a verified WebAuthn step-up assertion.',
    proc: 'ledger.l6a_stepup_complete_webauthn', argTypes: ['bytea', 'bytea', 'bigint'],
    input: z.object({ challenge_sha: b64(), credential_id: b64(), sign_count: z.int().min(0) }).strict(),
    toArgs: (i) => [Buffer.from(i.challenge_sha as string, 'base64url'), Buffer.from(i.credential_id as string, 'base64url'), i.sign_count],
  }),
  identity_enroll_begin: consoleOp({
    name: 'identity_enroll_begin', description: 'Internal: store a WebAuthn enrolment challenge hash (anti-downgrade ladder).',
    proc: 'ledger.l6a_enroll_begin', argTypes: ['text', 'bytea', 'text', 'text'],
    input: z.object({ factor_kind: z.enum(['WEBAUTHN_ROAMING_HW', 'WEBAUTHN_PLATFORM']), challenge_sha: b64(), rp_id: z.string(), origin: z.string() }).strict(),
    toArgs: (i) => [i.factor_kind, Buffer.from(i.challenge_sha as string, 'base64url'), i.rp_id, i.origin],
  }),
  identity_enroll_totp: consoleOp({
    name: 'identity_enroll_totp', description: 'Internal: store an encrypted TOTP secret after the first matching code.',
    proc: 'ledger.l6a_enroll_totp', argTypes: ['bytea', 'integer', 'bigint', 'text'],
    input: z.object({ secret_enc: b64(), key_version: int32().min(1), matched_timestep: z.int().nullable(), friendly_name: z.string().max(50) }).strict(),
    toArgs: (i) => [Buffer.from(i.secret_enc as string, 'base64url'), i.key_version, i.matched_timestep, i.friendly_name],
  }),
  identity_recovery_codes_issue: consoleOp({
    name: 'identity_recovery_codes_issue', description: 'Internal: store the HMACs of 8 new recovery codes (old batch revoked).',
    proc: 'ledger.l6a_recovery_codes_issue', argTypes: ['bytea[]', 'integer'],
    input: z.object({ code_hmacs: z.array(b64()).length(8), key_version: int32().min(1) }).strict(),
    toArgs: (i) => [(i.code_hmacs as string[]).map((h) => Buffer.from(h, 'base64url')), i.key_version],
  }),
  identity_invite: consoleOp({
    name: 'identity_invite', description: 'Internal: store a closed-onboarding invitation (token and OOB code hashes only).',
    proc: 'ledger.l6a_invite_user',
    argTypes: ['text', 'text', 'text', 'text', 'text', 'bytea', 'bytea', 'integer', 'text', 'text', 'text', 'text[]', 'timestamptz'],
    input: z.object({
      email: z.email(), oidc_issuer: z.string().min(8).max(200),
      target_role: z.enum(['OWNER', 'BOOKKEEPER', 'CPA_AUDITOR', 'OPERATOR', 'READONLY']),
      target_username: nonBlank(9), target_full_name: nonBlank(80), // BH-119: CHECK length(btrim(target_full_name)) > 0
      token_hash: b64(), oob_code_hash: b64(), ttl_hours: z.int().min(1).max(72).optional(),
      cpa_firm_name: z.string().max(80).optional(), cpa_license_no: z.string().max(30).optional(),
      cpa_engagement_ref: z.string().max(40).optional(),
      cpa_allowed_scopes: z.array(z.enum(['REPORTS', 'EXPORTS', 'PERIOD_13_DRAFTS'])).min(1).optional(),
      cpa_engagement_expires_at: isoDateTime().optional(),
    }).strict(),
    toArgs: (i) => [i.email, i.oidc_issuer, i.target_role, i.target_username, i.target_full_name,
      Buffer.from(i.token_hash as string, 'base64url'), Buffer.from(i.oob_code_hash as string, 'base64url'), i.ttl_hours ?? 72,
      i.cpa_firm_name ?? null, i.cpa_license_no ?? null, i.cpa_engagement_ref ?? null, i.cpa_allowed_scopes ?? null,
      i.cpa_engagement_expires_at ?? null],
  }),
} satisfies Record<string, Operation>;

const O = IDENTITY_OPERATIONS;
const body = (b: Record<string, unknown>) => b;

const routes: Route[] = [
  { method: 'GET', pattern: /^\/v1\/identity\/me$/, op: O.identity_me, input: () => ({}) },
  { method: 'POST', pattern: new RegExp(`^/v1/identity/factors/(${UUID})/revoke$`), op: O.identity_factor_revoke,
    input: (p, q, b) => (refuseDryRun(q, b), { ...body(b), factor_id: p[0] }) },
  { method: 'POST', pattern: new RegExp(`^/v1/identity/trusted-devices/(${UUID})/revoke$`), op: O.identity_trusted_device_revoke,
    input: (p, q, b) => (refuseDryRun(q, b), { ...body(b), device_id: p[0] }) },
  { method: 'GET', pattern: /^\/v1\/identity\/invitations$/, op: O.identity_invitations_list, input: () => ({}) },
  { method: 'POST', pattern: new RegExp(`^/v1/identity/invitations/(${UUID})/revoke$`), op: O.identity_invitation_revoke,
    input: (p, q, b) => (refuseDryRun(q, b), { ...body(b), invitation_id: p[0] }) },
  { method: 'POST', pattern: /^\/v1\/identity\/locks\/unlock$/, op: O.identity_lock_unlock, input: (_p, q, b) => (refuseDryRun(q, b), b) },
  { method: 'PUT', pattern: /^\/v1\/identity\/mfa-rollout-grace$/, op: O.identity_mfa_rollout_grace, input: (_p, q, b) => (refuseDryRun(q, b), b) },
  { method: 'POST', pattern: /^\/v1\/identity\/money-freeze$/, op: O.identity_money_freeze, input: (_p, q, b) => (refuseDryRun(q, b), b) },
  { method: 'POST', pattern: /^\/v1\/previews\/offboard-user$/, op: O.identity_offboard_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b) },
  { method: 'POST', pattern: new RegExp(`^/v1/identity/users/(${UUID})/offboard$`), op: O.identity_offboard_commit,
    input: (p, q, b) => (refuseDryRun(q, b), { ...body(b), target_user_id: p[0] }) },
  { method: 'POST', pattern: /^\/v1\/previews\/enroll-mfa-recovery$/, op: O.identity_recovery_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b) },
  { method: 'POST', pattern: new RegExp(`^/v1/identity/users/(${UUID})/mfa-recovery$`), op: O.identity_recovery_commit, status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...body(b), target_user_id: p[0] }) },
  { method: 'POST', pattern: new RegExp(`^/v1/identity/mfa-recovery/(${UUID})/cancel$`), op: O.identity_recovery_cancel,
    input: (p, q, b) => (refuseDryRun(q, b), { ...body(b), recovery_request_id: p[0] }) },
];

export const IDENTITY_MODULE: RouteModule = {
  name: 'l6-identity',
  operations: IDENTITY_OPERATIONS,
  routes,
};
