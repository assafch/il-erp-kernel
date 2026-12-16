// Break-glass (06-iam spec #8-#10, §2.3): time-limited (1..60 min), two platform operators, logged in
// security_events, mandatory out-of-band notification BEFORE the session can start, revocable at any time, and no
// irreversible action from a break-glass context (DB trigger on documents / journal tables + sec_assert_not_break_glass).
//
// Seams (no external calls in this lane):
//   BreakGlassNotifier       e-mail / SMS / SOC webhook transport -> LocalBreakGlassNotifier stub
//   PrivacyOfficerResolver   lane E owns privacy_officers         -> StaticPrivacyOfficerResolver stub
// The notifier gets opaque references only (user id, officer id, SOC queue id); it resolves addresses itself, so no
// address or phone number is ever stored (break_glass_notifications.recipient_ref CHECK).
import type { Pool } from 'pg';
import { guardPoolClient } from '../../layer5/pool-client-guard.js';
import { drainSecurityEvents, recordBreakGlassRefusal } from './security-events.js';

export type BreakGlassScope = 'TENANT_READ_ONLY' | 'TENANT_EMERGENCY_WRITE' | 'PLATFORM_CLUSTER_MAINT';
export type RecipientRole = 'TENANT_OWNER' | 'PRIVACY_OFFICER' | 'PLATFORM_SOC';
export type NotifyChannel = 'EMAIL' | 'SMS' | 'WEBHOOK_SOC';

export interface BreakGlassNotice {
  breakGlassId: string;
  scopeKind: BreakGlassScope;
  targetTenantId: string | null;
  expiresAt: string;
  recipientRole: RecipientRole;
  recipientRef: string;
  channel: NotifyChannel;
}

export interface NotifyResult {
  status: 'DISPATCHED' | 'DELIVERED' | 'FAILED';
  providerMessageId?: string | null;
}

export interface BreakGlassNotifier {
  notify(n: BreakGlassNotice): Promise<NotifyResult>;
}

/** Local stub: records every notice; `fail` makes chosen roles fail (to test that a failed notice blocks the session). */
export class LocalBreakGlassNotifier implements BreakGlassNotifier {
  readonly sent: BreakGlassNotice[] = [];
  constructor(private readonly fail: ReadonlySet<RecipientRole> = new Set()) {}
  async notify(n: BreakGlassNotice): Promise<NotifyResult> {
    this.sent.push(n);
    if (this.fail.has(n.recipientRole)) return { status: 'FAILED' };
    return { status: 'DISPATCHED', providerMessageId: `local-${this.sent.length}` };
  }
}

export interface PrivacyOfficerResolver {
  /**
   * The officer who gets a break-glass NOTICE, as an opaque reference ('PRIVACY_OFFICER:<uuid>'): the tenant's own
   * officer, else the platform DPO (owner decision 2: notices only), else null.
   */
  resolve(tenantId: string): Promise<string | null>;
  /**
   * The tenant's OWN officer ('PRIVACY_OFFICER:<uuid>'), or null. Steps that need a DPO (incident DPO_REVIEWED, the
   * break-glass PII grant) accept only this officer (P3, migrations 0361-0362).
   */
  resolveOwn(tenantId: string): Promise<string | null>;
}

export class StaticPrivacyOfficerResolver implements PrivacyOfficerResolver {
  /** byTenant: the tenant's own officers; platformOfficerId: the platform DPO used for notices when a tenant has none */
  constructor(private readonly byTenant: ReadonlyMap<string, string>, private readonly platformOfficerId?: string) {}
  async resolve(tenantId: string): Promise<string | null> {
    const id = this.byTenant.get(tenantId) ?? this.platformOfficerId;
    return id ? `PRIVACY_OFFICER:${id}` : null;
  }
  async resolveOwn(tenantId: string): Promise<string | null> {
    const id = this.byTenant.get(tenantId);
    return id ? `PRIVACY_OFFICER:${id}` : null;
  }
}

/**
 * Lane E's privacy-officer table: resolve() through ledger.l6e_resolve_privacy_officer (I3, 0252: own officer, else
 * the platform DPO, else null); resolveOwn() through ledger.l6e_tenant_privacy_officer (P3, 0361: own officer only).
 * Runs as il_erp_break_glass_admin in its own short transaction. openBreakGlass uses it by default.
 */
export class DbPrivacyOfficerResolver implements PrivacyOfficerResolver {
  constructor(private readonly pool: Pool) {}
  async resolve(tenantId: string): Promise<string | null> {
    const id = await asRole<string | null>(this.pool, ADMIN, 'SELECT ledger.l6e_resolve_privacy_officer($1::uuid) AS r', [tenantId]);
    return id ? `PRIVACY_OFFICER:${id}` : null;
  }
  async resolveOwn(tenantId: string): Promise<string | null> {
    const id = await asRole<string | null>(this.pool, ADMIN, 'SELECT ledger.l6e_tenant_privacy_officer($1::uuid) AS r', [tenantId]);
    return id ? `PRIVACY_OFFICER:${id}` : null;
  }
}

export interface OpenBreakGlassInput {
  targetTenantId: string | null;
  scopeKind: BreakGlassScope;
  operatorId: string;
  coApproverId: string;
  /** SHA-256 of each operator's verified WebAuthn challenge (32 bytes each) */
  operatorChallengeSha256: Buffer;
  coApproverChallengeSha256: Buffer;
  incidentTicketRef: string;
  justification: string;
  ttlMinutes: number;
  clientIp: string;
}

export interface OpenedBreakGlass {
  breakGlassId: string;
  /** shown once; only its SHA-256 is stored */
  sessionToken: string;
  expiresAt: string;
  requiredRoles: RecipientRole[];
  notifications: Array<{ role: RecipientRole; ref: string; status: NotifyResult['status'] }>;
  /** true when every required role has a non-FAILED notice: only then can sec_begin_break_glass_session() start */
  notified: boolean;
}

async function asRole<T>(pool: Pool, role: string, sql: string, args: unknown[]): Promise<T> {
  const c = await pool.connect();
  const release = guardPoolClient(c); // BH-71
  try {
    await c.query('BEGIN');
    await c.query(`SET LOCAL ROLE ${role}`);
    const r = await c.query<{ r: T }>(sql, args);
    await c.query('COMMIT');
    return r.rows[0]!.r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    release();
  }
}

const ADMIN = 'il_erp_break_glass_admin';

export async function recordBreakGlassNotification(pool: Pool, breakGlassId: string, n: Omit<BreakGlassNotice,
  'breakGlassId' | 'scopeKind' | 'targetTenantId' | 'expiresAt'>, res: NotifyResult): Promise<{ notified_roles: string[] }> {
  return asRole(pool, ADMIN,
    'SELECT ledger.sec_break_glass_record_notification($1::uuid, $2::text, $3::text, $4::text, $5::text, $6::text) AS r',
    [breakGlassId, n.channel, n.recipientRole, n.recipientRef, res.status, res.providerMessageId ?? null]);
}

/**
 * Opens the grant (DB), then notifies every required recipient and records each result. The session cannot start
 * until every required role has a non-FAILED record (checked again in sec_begin_break_glass_session).
 * A tenant without its own privacy officer: the platform DPO gets the notice (owner decision 2) and the DB stages a
 * DPO_MISSING warning for the tenant (0362). With no officer at all, no PRIVACY_OFFICER notice: the grant stays unusable.
 */
export async function openBreakGlass(
  pool: Pool,
  input: OpenBreakGlassInput,
  deps: { notifier: BreakGlassNotifier; privacyOfficers?: PrivacyOfficerResolver; socQueueId?: string },
): Promise<OpenedBreakGlass> {
  // P3: the DB resolver is the default (lane E's privacy_officers); tests may still pass a static one
  const privacyOfficers = deps.privacyOfficers ?? new DbPrivacyOfficerResolver(pool);
  const r = await asRole<{
    break_glass_id: string; session_token: string; expires_at: string; required_recipient_roles: RecipientRole[];
    tenant_owner_user_ids: string[];
  }>(pool, ADMIN,
    `SELECT ledger.sec_break_glass_open($1::uuid, $2::text, $3::uuid, $4::uuid, $5::bytea, $6::bytea, $7::text, $8::text,
                                        $9::integer, $10::inet) AS r`,
    [input.targetTenantId, input.scopeKind, input.operatorId, input.coApproverId, input.operatorChallengeSha256,
      input.coApproverChallengeSha256, input.incidentTicketRef, input.justification, input.ttlMinutes, input.clientIp]);

  const targets: Array<{ role: RecipientRole; ref: string; channel: NotifyChannel }> = [];
  for (const role of r.required_recipient_roles) {
    if (role === 'TENANT_OWNER') {
      for (const id of r.tenant_owner_user_ids) targets.push({ role, ref: id, channel: 'EMAIL' });
    } else if (role === 'PRIVACY_OFFICER' && input.targetTenantId) {
      const ref = await privacyOfficers.resolve(input.targetTenantId);
      if (ref) targets.push({ role, ref, channel: 'EMAIL' });
    } else if (role === 'PLATFORM_SOC') {
      targets.push({ role, ref: `PLATFORM_SOC:${deps.socQueueId ?? '00000000-0000-0000-0000-000000000000'}`, channel: 'WEBHOOK_SOC' });
    }
  }
  const notifications: OpenedBreakGlass['notifications'] = [];
  let notifiedRoles: string[] = [];
  for (const t of targets) {
    const notice: BreakGlassNotice = {
      breakGlassId: r.break_glass_id, scopeKind: input.scopeKind, targetTenantId: input.targetTenantId,
      expiresAt: r.expires_at, recipientRole: t.role, recipientRef: t.ref, channel: t.channel,
    };
    let res: NotifyResult;
    try {
      res = await deps.notifier.notify(notice);
    } catch {
      res = { status: 'FAILED' };
    }
    notifiedRoles = (await recordBreakGlassNotification(pool, r.break_glass_id,
      { recipientRole: t.role, recipientRef: t.ref, channel: t.channel }, res)).notified_roles;
    notifications.push({ role: t.role, ref: t.ref, status: res.status });
  }
  await drainSecurityEvents(pool).catch(() => undefined);   // best effort: the SIEM exporter drains anyway
  return {
    breakGlassId: r.break_glass_id, sessionToken: r.session_token, expiresAt: r.expires_at,
    requiredRoles: r.required_recipient_roles, notifications,
    notified: r.required_recipient_roles.every((x) => notifiedRoles.includes(x)),
  };
}

export async function revokeBreakGlassByOperator(pool: Pool, breakGlassId: string, operatorId: string, reason: string) {
  const r = await asRole<Record<string, unknown>>(pool, ADMIN,
    'SELECT ledger.sec_break_glass_revoke_by_operator($1::uuid, $2::uuid, $3::text) AS r', [breakGlassId, operatorId, reason]);
  await drainSecurityEvents(pool).catch(() => undefined);
  return r;
}

/**
 * Runs `fn` inside one break-glass request: a BREAK_GLASS request_context bound to this transaction, role
 * il_erp_break_glass (no table grants; reads only through guard functions that re-check expiry and revocation).
 * The transaction is rolled back unless fn succeeds. Events the guard functions stage in this transaction commit with
 * it and are chained into security_events right after the commit (the session never holds the chain lock).
 */
export async function withBreakGlassSession<T>(
  pool: Pool,
  sessionToken: string,
  requestId: string,
  clientIp: string,
  fn: (c: import('pg').PoolClient) => Promise<T>,
): Promise<T> {
  const c = await pool.connect();
  const release = guardPoolClient(c); // BH-71
  let released = false;
  let breakGlassId: string | null = null;
  try {
    await c.query('BEGIN');
    const begun = await c.query<{ break_glass_id: string }>(
      'SELECT * FROM ledger.sec_begin_break_glass_session($1::text, $2::uuid, $3::inet)',
      [sessionToken, requestId, clientIp]);
    breakGlassId = begun.rows[0]?.break_glass_id ?? null;
    await c.query('SET LOCAL ROLE il_erp_break_glass');
    const out = await fn(c);
    await c.query('RESET ROLE');
    await c.query('COMMIT');
    release();
    released = true;
    await drainSecurityEvents(pool).catch(() => undefined);
    return out;
  } catch (e) {
    if (!released) {
      await c.query('ROLLBACK').catch(() => undefined);
      release();
      released = true;
    }
    // The rollback removed the staged session events: write the refusal on an independent line.
    if (breakGlassId) {
      const err = e as { code?: unknown; message?: unknown };
      const sqlstate = typeof err.code === 'string' ? err.code : null;
      const reason = typeof err.message === 'string' ? (/^([A-Z][A-Z0-9_]{2,59})\b/.exec(err.message)?.[1] ?? null) : null;
      await recordBreakGlassRefusal(pool, breakGlassId, requestId, sqlstate, reason, clientIp).catch(() => undefined);
    }
    throw e;
  } finally {
    if (!released) release();
  }
}
