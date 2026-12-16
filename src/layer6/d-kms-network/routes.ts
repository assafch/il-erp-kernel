// Layer 6 lane D — security console routes: KMS keys, IP allowlists, bypass grants, attachment scan jobs.
// Every operation is console-only (consoleOnly: true, mcp: false): never an MCP tool, refused for AGENT keys.
//
//   GET  /v1/security/kms/keys                                  l6d_kms_keys_list
//   GET  /v1/security/kms/events                                l6d_kms_events_list      (?kms_key_id=&limit=)
//   POST /v1/previews/kms-key-change                            l6d_kms_preview          -> ROTATE_KMS_KEY preview
//   POST /v1/security/kms/changes/commit                        l6d_kms_commit           (change + approval_token_id)
//   GET  /v1/security/ip-allowlists                             l6d_ipal_list
//   POST /v1/previews/ip-allowlist-change                       l6d_ipal_preview         -> MANAGE_IP_ALLOWLIST preview
//   POST /v1/security/ip-allowlists/commit                      l6d_ipal_commit          (change + approval_token_id)
//   POST /v1/security/ip-allowlists/bypass-grants               l6d_ipal_bypass_request  (OWNER, hardware key)
//   POST /v1/security/ip-allowlists/bypass-grants/{id}/cancel   l6d_ipal_bypass_cancel   (any active OWNER)
//   GET  /v1/security/attachment-scans                          l6d_scan_jobs_list       (?status=&limit=)
//
// Commits and bypass actions are `write: false`: console sessions have no Idempotency-Key support; the single-use
// approval token is the replay guard for commits (0175 recipe).
import { z } from 'zod';
import type { Operation } from '../../layer5/operations.js';
import { isoDate, isoDateTime } from '../../layer5/iso-date.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type RouteModule, UUID } from '../../layer5/route-kit.js';

const uuid = () => z.uuid();
const limit = () => z.int().min(1).max(500);
const purpose = z.enum(['SECRETS_VAULT', 'OAUTH_SECRETS', 'MFA_SECRETS', 'CRM_CONSENT_HMAC', 'AP_ATTACHMENTS', 'BACKUP_ENCRYPT']);
const hex = z.string().regex(/^[0-9a-f]{32,8192}$/);

/** Mirrors ledger._l6d_kms_change_payload(): the database re-validates every field. */
export const kmsChange = z.discriminatedUnion('op', [
  z.object({
    op: z.enum(['PROVISION', 'ROTATE']),
    key_purpose: purpose,
    retention_tax_year: z.int().min(2020).max(2100).optional(),
    kms_provider: z.enum(['AWS_KMS_IL', 'GCP_KMS_IL', 'AZURE_KEYVAULT_IL', 'HASHICORP_VAULT', 'LOCAL_HSM_PKCS11']),
    kms_key_ref: z.string().min(1).max(400),
    secondary_wrap_provider: z.enum(['GCP_KMS_ME_WEST1', 'AWS_KMS_IL', 'AZURE_KEYVAULT_IL', 'OFFLINE_HSM_IL']).optional(),
    secondary_key_ref: z.string().min(1).max(400).optional(),
    wrapped_dek_hex: hex.optional(),
    secondary_wrapped_dek_hex: hex.optional(),
    protects_until: isoDate().optional(),
  }).strict(),
  z.object({
    op: z.enum(['RETIRE', 'SHRED']),
    key_purpose: purpose,
    key_version: int32().min(1), // BH-119: an int4 in the database
    retention_tax_year: z.int().min(2020).max(2100).optional(),
  }).strict(),
]);

const channel = z.enum(['CONSOLE', 'REST', 'MCP']);
/** Mirrors ledger._l6d_ipal_change_payload(). */
export const ipalChange = z.discriminatedUnion('op', [
  z.object({
    op: z.literal('ADD'),
    channel,
    cidr: z.string().min(3).max(64),
    label: nonBlank(60), // BH-119: CHECK length(btrim(label)) >= 1
    applies_to_role: z.enum(['OWNER', 'BOOKKEEPER', 'CPA_AUDITOR', 'OPERATOR', 'READONLY']).optional(),
    expires_at: isoDateTime().optional(),
  }).strict(),
  z.object({ op: z.literal('DEACTIVATE'), allowlist_id: uuid() }).strict(),
  z.object({ op: z.literal('SET_MODE'), channel, mode: z.enum(['OFF', 'ENFORCE']) }).strict(),
]);

const SECURITY_DOMAIN = ['tenant_kms_keys', 'tenant_ip_allowlists'] as const;

const op = (o: Omit<Operation, 'mcp' | 'consoleOnly' | 'touches'>): Operation => ({
  ...o, mcp: false, consoleOnly: true, touches: SECURITY_DOMAIN,
});

const l6d_kms_keys_list = op({
  name: 'l6d_kms_keys_list', description: 'Security console: KMS key metadata (never key material or wrapped DEKs).',
  proc: 'ledger.l6d_kms_keys_list', argTypes: [], roleKind: 'TIER', write: false,
  input: z.object({}).strict(), toArgs: () => [],
});
const l6d_kms_events_list = op({
  name: 'l6d_kms_events_list', description: 'Security console: the append-only KMS lifecycle log.',
  proc: 'ledger.l6d_kms_events_list', argTypes: ['uuid', 'integer'], roleKind: 'TIER', write: false,
  input: z.object({ kms_key_id: uuid().optional(), limit: limit().optional() }).strict(),
  toArgs: (i) => [i.kms_key_id ?? null, i.limit ?? null],
});
const l6d_kms_preview = op({
  name: 'l6d_kms_preview',
  description: 'Preview a KMS change (PROVISION / ROTATE / RETIRE / SHRED). An OWNER other than the requester approves it.',
  proc: 'ledger.l6d_kms_preview', argTypes: ['jsonb'], roleKind: 'PREVIEW', write: false,
  input: z.object({ change: kmsChange }).strict(), toArgs: (i) => [JSON.stringify(i.change)],
});
const l6d_kms_commit = op({
  name: 'l6d_kms_commit', description: 'Commit an approved KMS change with its single-use ROTATE_KMS_KEY token.',
  proc: 'ledger.l6d_kms_commit', argTypes: ['jsonb', 'uuid'], roleKind: 'TIER', write: false, destructive: true,
  input: z.object({ change: kmsChange, approval_token_id: uuid() }).strict(),
  toArgs: (i) => [JSON.stringify(i.change), i.approval_token_id],
});
const l6d_ipal_list = op({
  name: 'l6d_ipal_list', description: 'Security console: IP allowlist rows, channel modes and bypass grants.',
  proc: 'ledger.l6d_ipal_list', argTypes: [], roleKind: 'TIER', write: false,
  input: z.object({}).strict(), toArgs: () => [],
});
const l6d_ipal_preview = op({
  name: 'l6d_ipal_preview', description: 'Preview an IP allowlist change (ADD / DEACTIVATE / SET_MODE).',
  proc: 'ledger.l6d_ipal_preview', argTypes: ['jsonb'], roleKind: 'PREVIEW', write: false,
  input: z.object({ change: ipalChange }).strict(), toArgs: (i) => [JSON.stringify(i.change)],
});
const l6d_ipal_commit = op({
  name: 'l6d_ipal_commit', description: 'Commit an approved IP allowlist change with its single-use MANAGE_IP_ALLOWLIST token.',
  proc: 'ledger.l6d_ipal_commit', argTypes: ['jsonb', 'uuid'], roleKind: 'TIER', write: false, destructive: true,
  input: z.object({ change: ipalChange, approval_token_id: uuid() }).strict(),
  toArgs: (i) => [JSON.stringify(i.change), i.approval_token_id],
});
const l6d_ipal_bypass_request = op({
  name: 'l6d_ipal_bypass_request',
  description: 'OWNER only: request a CONSOLE allowlist bypass, usable 24 h later for 2 h. Needs a hardware WebAuthn key.',
  proc: 'ledger.l6d_ipal_bypass_request', argTypes: ['uuid'], roleKind: 'TIER', write: false,
  input: z.object({ hw_mfa_factor_id: uuid() }).strict(), toArgs: (i) => [i.hw_mfa_factor_id],
});
const l6d_ipal_bypass_cancel = op({
  name: 'l6d_ipal_bypass_cancel', description: 'OWNER only: cancel a pending bypass grant.',
  proc: 'ledger.l6d_ipal_bypass_cancel', argTypes: ['uuid'], roleKind: 'TIER', write: false,
  input: z.object({ bypass_grant_id: uuid() }).strict(), toArgs: (i) => [i.bypass_grant_id],
});
const l6d_scan_jobs_list = op({
  name: 'l6d_scan_jobs_list', description: 'Security console: attachment malware-scan / CDR jobs.',
  proc: 'ledger.l6d_scan_jobs_list', argTypes: ['text', 'integer'], roleKind: 'TIER', write: false,
  input: z.object({
    status: z.enum(['QUARANTINED', 'SCANNING', 'CLEAN_CDR_READY', 'MALWARE_BLOCKED', 'SCAN_FAILED']).optional(),
    limit: limit().optional(),
  }).strict(),
  toArgs: (i) => [i.status ?? null, i.limit ?? null],
});

export const KMS_NETWORK_MODULE: RouteModule = {
  name: 'l6-kms-network',
  operations: {
    l6d_kms_keys_list, l6d_kms_events_list, l6d_kms_preview, l6d_kms_commit, l6d_ipal_list, l6d_ipal_preview,
    l6d_ipal_commit, l6d_ipal_bypass_request, l6d_ipal_bypass_cancel, l6d_scan_jobs_list,
  },
  routes: [
    { method: 'GET', pattern: /^\/v1\/security\/kms\/keys$/, op: l6d_kms_keys_list, input: (_p, q) => fromQuery(q, []) },
    { method: 'GET', pattern: /^\/v1\/security\/kms\/events$/, op: l6d_kms_events_list,
      input: (_p, q) => fromQuery(q, ['kms_key_id', 'limit'], ['limit']) },
    { method: 'POST', pattern: /^\/v1\/previews\/(kms-key-change)$/, op: l6d_kms_preview, status: 201,
      input: (_p, q, b) => (refuseDryRun(q, b), b) },
    { method: 'POST', pattern: /^\/v1\/security\/kms\/changes\/commit$/, op: l6d_kms_commit,
      input: (_p, q, b) => (refuseDryRun(q, b), b) },
    { method: 'GET', pattern: /^\/v1\/security\/ip-allowlists$/, op: l6d_ipal_list, input: (_p, q) => fromQuery(q, []) },
    { method: 'POST', pattern: /^\/v1\/previews\/(ip-allowlist-change)$/, op: l6d_ipal_preview, status: 201,
      input: (_p, q, b) => (refuseDryRun(q, b), b) },
    { method: 'POST', pattern: /^\/v1\/security\/ip-allowlists\/commit$/, op: l6d_ipal_commit,
      input: (_p, q, b) => (refuseDryRun(q, b), b) },
    { method: 'POST', pattern: /^\/v1\/security\/ip-allowlists\/bypass-grants$/, op: l6d_ipal_bypass_request, status: 201,
      input: (_p, q, b) => (refuseDryRun(q, b), b) },
    { method: 'POST', pattern: new RegExp(`^/v1/security/ip-allowlists/bypass-grants/(${UUID})/cancel$`), op: l6d_ipal_bypass_cancel,
      input: (p, q, b) => (refuseDryRun(q, b), { ...b, bypass_grant_id: p[0] }) },
    { method: 'GET', pattern: /^\/v1\/security\/attachment-scans$/, op: l6d_scan_jobs_list,
      input: (_p, q) => fromQuery(q, ['status', 'limit'], ['limit']) },
  ],
};
