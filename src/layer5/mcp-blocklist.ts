// MCP hard-blocklist (06-iam-cybersecurity-privacy-spec.md §1.5 item 2): no MCP tool or resource may read or change the
// security domain. Any operation that references one of these names is refused on channel MCP with
// 403 MCP_BLOCKED_SECURITY_DOMAIN, and createMcpServer() refuses to register it as a tool.
// "References" = the operation's proc name or any name in its `touches` list (tables / functions it reads or writes).
import type { Operation } from './operations.js';

/** Table and function name patterns (anchored, lower-case identifiers, schema prefix ignored). */
export const MCP_HARD_BLOCKLIST: readonly RegExp[] = Object.freeze([
  // tables (spec §1.5 item 2)
  /^tenant_roles$/,
  /^iam_change_sets$/,
  /^user_invitations$/,
  /^user_mfa_factors$/,
  /^mfa_recovery_[a-z0-9_]*$/,
  /^user_offboardings$/,
  /^tenant_kms_keys$/,
  /^tenant_ip_allowlists$/,
  /^break_glass_[a-z0-9_]*$/,
  /^security_events$/,
  /^pii_access_logs$/,
  /^security_incidents$/,
  /^privacy_dsar_requests$/,
  // functions: the console-only previews of spec §1.5 item 1 and anything named after a blocked table
  /^preview_(manage_iam|offboard_user|enroll_mfa_recovery|rotate_kms_key|manage_ip_allowlist|declare_security_incident)$/,
  /^(offboard_user|rotate_kms_key|enroll_mfa_recovery|declare_security_incident)$/,
]);

/** The identifiers the blocklist is matched against, for body scans: every blocked TABLE name or prefix. */
export const MCP_BLOCKED_IDENTIFIER_SCAN = /\b(tenant_roles|iam_change_sets|user_invitations|user_mfa_factors|mfa_recovery_[a-z0-9_]*|user_offboardings|tenant_kms_keys|tenant_ip_allowlists|break_glass_[a-z0-9_]*|security_events|pii_access_logs|security_incidents|privacy_dsar_requests)\b/g;

const bare = (name: string) => name.trim().toLowerCase().replace(/^.*\./, '').replace(/\(.*$/, '');

export function isMcpBlockedName(name: string): boolean {
  const n = bare(name);
  return MCP_HARD_BLOCKLIST.some((re) => re.test(n));
}

/** Blocklisted names an operation references (empty = allowed on MCP). Pure; used by mcp.ts, gateway.ts and tests. */
export function mcpBlockedReferences(op: Pick<Operation, 'proc' | 'touches'>): string[] {
  return [op.proc, ...(op.touches ?? [])].filter(isMcpBlockedName).map(bare);
}

/** Why an operation may not be an MCP tool ([] = it may). */
export function mcpToolViolations(op: Operation): string[] {
  const v: string[] = [];
  if (op.consoleOnly) v.push(`${op.name}: consoleOnly operations are never MCP tools`);
  if (op.roleKind === 'GATEWAY') v.push(`${op.name}: GATEWAY-scoped operations are never MCP tools`);
  for (const n of mcpBlockedReferences(op)) v.push(`${op.name}: references MCP-blocklisted ${n}`);
  return v;
}
