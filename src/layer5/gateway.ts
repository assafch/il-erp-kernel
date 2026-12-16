// One request = one transaction on an il_erp_gateway connection:
//   BEGIN -> authenticate (constant-time, in the DB) -> ledger.begin_request(..., client_ip) -> [idem_acquire]
//   -> SET LOCAL ROLE <tier role from a closed map | il_erp_preview> -> the ledger function -> RESET ROLE
//   -> [idem_complete] -> COMMIT.
// The gateway never computes identity itself: tenant, actor, tier and key class come back from begin_request().
// Client address (L6-ADJ-13, lane I1): every request calls the 7-argument begin_request() with the edge-derived client
// address. The database enforces the tenant IP allowlist with it (403 IP_BLOCKED) and stores it in request_context.
//   REST     the socket peer, or the rightmost X-Forwarded-For hop outside the trusted proxies (rest.ts clientAddressOf)
//   CONSOLE  the same address (it is also the session-binding address)
//   MCP      the transport peer; a local (stdio / in-process) transport is LOCAL_PEER
//   no network peer at all (an in-process call with an API key) -> LOCAL_PEER
// LOCAL_PEER is loopback, which tenant_ip_allowlists can never contain (CIDR CHECK), so it fails closed under ENFORCE.
// After the request: 404 / 429 answers go to security_events as gateway telemetry, and staged events are drained.
import { createHash, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import type { Pool, PoolClient } from 'pg';
import { durableRefusalOf, recordDurableRefusal } from '../layer6/c-security/durable-refusals.js';
import { recordGatewayTelemetry, requestSecurityEventDrain } from '../layer6/c-security/security-events.js';
import { connectionLostProblem, isConnectionLoss, ProblemError, toProblemError } from './errors.js';
import { jcsSha256 } from './jcs.js';
import { mcpBlockedReferences } from './mcp-blocklist.js';
import { type Operation, sqlFor } from './operations.js';
import { guardPool, watchPoolClient } from './pool-client-guard.js';
import { sanitizeDeep } from './sanitize.js';

export type Channel = 'REST' | 'MCP' | 'CONSOLE';

export type Credential =
  | { kind: 'API_KEY'; bearer: string }
  | { kind: 'CONSOLE_SESSION'; sessionToken: string; ip: string; userAgent: string };

export interface RequestContext {
  tenant_id: string;
  environment: string;
  actor_user_id: string;
  credential_kind: string;
  key_class: string | null;
  effective_tier: string;
  request_id: string;
}

export const TIER_ROLE: Readonly<Record<string, string>> = Object.freeze({
  TIER1_READ: 'il_erp_tier1_ro',
  TIER2_DRAFT: 'il_erp_tier2_draft',
  TIER2_ISSUE: 'il_erp_tier2_issue',
  TIER3_POST: 'il_erp_tier3_post',
  CPA_AUDITOR: 'il_erp_cpa_auditor',
});

const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest();

/** The address of a caller with no network peer (stdio / in-process). Never allowlistable (fail-closed under ENFORCE). */
export const LOCAL_PEER = '127.0.0.1';

/** Canonical client address: an IPv4-mapped IPv6 address becomes plain IPv4 (so IPv4 allowlist rows match it). */
export function normalizeIp(raw: string | undefined | null): string {
  let ip = (raw ?? '').trim();
  if (!ip) throw new ProblemError(400, 'CLIENT_IP_UNKNOWN', 'the client address is unknown');
  const zone = ip.indexOf('%');
  if (zone > 0) ip = ip.slice(0, zone);
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (mapped) ip = mapped[1]!;
  if (!isIP(ip)) throw new ProblemError(400, 'CLIENT_IP_INVALID', 'the client address is not an IP address');
  return ip.toLowerCase();
}

/**
 * The address a console session is bound to, in canonical form (lane P2): an IPv4-mapped IPv6 peer (::ffff:192.0.2.7 on
 * a dual-stack listener) and the plain IPv4 form hash the same, so a session opened on one socket family keeps working
 * on the other. Login (IdentityService), the console server and authenticate_console_session all hash this form.
 */
export function sessionBindingIp(raw: string | undefined | null): string {
  return normalizeIp(raw);
}

/** `sk_<...>_<secret>`: the stored key_prefix is everything before the last '_'; the stored hash is SHA-256(full token). */
export function parseBearer(token: string): { prefix: string; hash: Buffer } {
  const cut = token.lastIndexOf('_');
  if (!/^sk_[A-Za-z0-9_]{8,200}$/.test(token) || cut < 3 || cut === token.length - 1) {
    throw new ProblemError(401, 'AUTH_INVALID', 'malformed API key');
  }
  return { prefix: token.slice(0, cut), hash: sha256(token) };
}

export class GatewayTx {
  constructor(
    readonly client: PoolClient,
    readonly ctx: RequestContext,
  ) {}

  async run(op: Operation, input: Record<string, unknown>): Promise<unknown> {
    let role: string | null = null;
    if (op.roleKind === 'TIER') {
      role = TIER_ROLE[this.ctx.effective_tier] ?? null;
      if (!role) throw new ProblemError(403, 'TIER_INSUFFICIENT', 'no database role for this tier');
    } else if (op.roleKind === 'PREVIEW') {
      role = 'il_erp_preview';
    }
    if (role) await this.client.query(`SET LOCAL ROLE ${role}`);
    // previews validate deferred constraints now, inside their own statement, instead of at COMMIT
    if (op.roleKind === 'PREVIEW') await this.client.query('SET CONSTRAINTS ALL IMMEDIATE');
    // on error the transaction is rolled back as a whole, so the role is only reset on the success path
    const out = op.handler
      ? await op.handler(this, input)
      : (await this.client.query<{ r: unknown }>(sqlFor(op), op.toArgs(input))).rows[0]?.r ?? null;
    if (role) await this.client.query('RESET ROLE');
    return out;
  }
}

export interface RequestMeta {
  requestId?: string;
  agentId?: string;
  agentSessionId?: string;
  /** edge-derived client address. Default: the console credential's address, else LOCAL_PEER (no network peer). */
  clientIp?: string;
  /** names the request in gateway telemetry (allow-listed detail keys only) */
  operation?: string;
  method?: string;
}

/** The address withRequest() passes to begin_request(). */
export function requestClientIp(cred: Credential, meta: RequestMeta): string {
  return normalizeIp(meta.clientIp ?? (cred.kind === 'CONSOLE_SESSION' ? cred.ip : LOCAL_PEER));
}

const TELEMETRY: Readonly<Record<number, 'CROSS_TENANT_PROBE' | 'RATE_LIMIT_HIT'>> = { 404: 'CROSS_TENANT_PROBE', 429: 'RATE_LIMIT_HIT' };

/** 404 / 429 after begin_request(): one security_events row on its own connection. Best effort: never masks the answer. */
async function recordTelemetry(pool: Pool, ctx: RequestContext, channel: Channel, meta: RequestMeta, clientIp: string, status: number) {
  const eventType = TELEMETRY[status];
  if (!eventType) return;
  const details: Record<string, unknown> = { http_status: status, request_id: ctx.request_id, channel };
  if (meta.operation) details.operation = meta.operation;
  if (meta.method) details.method = meta.method;
  await recordGatewayTelemetry(pool, { eventType, tenantId: ctx.tenant_id, actorUserId: ctx.actor_user_id, details, clientIp })
    .catch((e: unknown) => {
      if (process.env.L5_DEBUG) console.error('[layer5] gateway telemetry failed', e);
    });
}

export async function withRequest<T>(
  pool: Pool,
  cred: Credential,
  channel: Channel,
  meta: RequestMeta,
  fn: (tx: GatewayTx) => Promise<T>,
): Promise<T> {
  const requestId = meta.requestId ?? randomUUID();
  const clientIp = requestClientIp(cred, meta);
  let ctx: RequestContext | null = null;
  let failure: ProblemError | null = null;
  let rawError: unknown = null;
  let credentialId: string | null = null;
  // BH-89 / BH-90 (C-07): the pool keeps an idle-client error listener, and the checked-out client carries one for the
  // whole request, so a connection the database ends fails only this request (503 DB_CONNECTION_LOST), never the process.
  guardPool(pool, 'gateway');
  let client: PoolClient;
  try {
    client = await pool.connect();
  } catch (e) {
    throw toProblemError(e);
  }
  const watch = watchPoolClient(client);
  /** set when the connection is (or may be) unusable: the client is then destroyed, never handed to the next request */
  let brokenBy: unknown;
  /** set once COMMIT is sent: a connection lost from then on leaves the outcome unknown */
  let committing = false;
  try {
    await client.query('BEGIN');
    if (cred.kind === 'API_KEY') {
      const { prefix, hash } = parseBearer(cred.bearer);
      const a = await client.query<{ api_key_id: string }>(`SELECT api_key_id FROM ledger.authenticate_api_key($1, $2)`, [
        prefix,
        hash,
      ]);
      credentialId = a.rows[0]!.api_key_id;
    } else {
      const s = await client.query<{ console_session_id: string }>(
        `SELECT console_session_id FROM ledger.authenticate_console_session($1, $2, $3)`,
        [sha256(cred.sessionToken), sha256(sessionBindingIp(cred.ip)), sha256(cred.userAgent)],
      );
      credentialId = s.rows[0]!.console_session_id;
    }
    const b = await client.query<Omit<RequestContext, 'request_id'>>(
      `SELECT * FROM ledger.begin_request($1, $2, $3, $4, $5, $6, $7::inet)`,
      [cred.kind, credentialId, requestId, channel, meta.agentId ?? null, meta.agentSessionId ?? null, clientIp],
    );
    ctx = { ...b.rows[0]!, request_id: requestId };
    const out = await fn(new GatewayTx(client, ctx));
    committing = true;
    await client.query('COMMIT');
    return out;
  } catch (e) {
    if (isConnectionLoss(e)) brokenBy = e;
    await client.query('ROLLBACK').catch((rollbackError: unknown) => {
      brokenBy ??= rollbackError;
    });
    rawError = e;
    failure = toProblemError(e);
    // the connection died under the statement: an otherwise unmapped error is the lost connection, not a server fault
    if (watch.lost() && failure.status === 500) failure = connectionLostProblem(committing);
    else if (failure.code === 'DB_CONNECTION_LOST' && committing) failure = connectionLostProblem(true);
    throw failure;
  } finally {
    watch.release(brokenBy);
    // a refused PII read / DLP auto-block rolled back with the request: record it again in its own transaction
    // (I3, 0251). The PG error DETAIL carries what to record; toProblemError() never shows DETAIL to the client.
    const refusal = ctx && rawError ? durableRefusalOf(rawError) : null;
    if (refusal && ctx) {
      await recordDurableRefusal(pool, {
        tenantId: ctx.tenant_id, actorUserId: ctx.actor_user_id,
        credentialKind: cred.kind, credentialId, requestId: ctx.request_id, clientIp,
      }, refusal).catch((err: unknown) => {
        if (process.env.L5_DEBUG) console.error('[layer5] durable refusal record failed', err);
      });
    }
    // after the request connection is back in the pool: telemetry for an authenticated 404 / 429, then the drain of
    // events the request staged (security_event_outbox -> security_events; coalesced, never blocks the answer)
    if (failure && ctx) await recordTelemetry(pool, ctx, channel, meta, clientIp, failure.status);
    if (ctx && !failure) void requestSecurityEventDrain(pool);
  }
}

export function parseInput(op: Operation, raw: unknown): Record<string, unknown> {
  const parsed = op.input.safeParse(sanitizeDeep(raw ?? {}));
  if (!parsed.success) {
    throw new ProblemError(400, 'VALIDATION_FAILED', 'request does not match the schema', {
      errors: parsed.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message, code: i.code })),
    });
  }
  return parsed.data as Record<string, unknown>;
}

/**
 * Operation-level channel rules, checked after authentication and begin_request (so a refused credential still gets
 * 401/403 from the DB first) and before the body is parsed:
 *   consoleOnly       -> refused on channel MCP and for AGENT and INTEGRATION keys (403 CONSOLE_ONLY_OPERATION).
 *                        Owner decision (10 Dec 2026, lane P2): a console-only operation never runs on an INTEGRATION
 *                        key, whatever its tier or channel. The database keeps its own checks (l6a_console_ctx,
 *                        _approval_registry_gate) as a second line.
 *   MCP hard-blocklist -> refused on channel MCP (403 MCP_BLOCKED_SECURITY_DOMAIN)
 */
export const CONSOLE_ONLY_REFUSED_KEY_CLASSES: ReadonlySet<string> = new Set(['AGENT', 'INTEGRATION']);

export function assertChannelAllowed(op: Operation, channel: Channel, ctx: Pick<RequestContext, 'key_class'>): void {
  if (op.consoleOnly && (channel === 'MCP' || (ctx.key_class !== null && CONSOLE_ONLY_REFUSED_KEY_CLASSES.has(ctx.key_class)))) {
    throw new ProblemError(403, 'CONSOLE_ONLY_OPERATION', `${op.name} is console-only (no MCP, no AGENT or INTEGRATION keys)`);
  }
  if (channel === 'MCP' && mcpBlockedReferences(op).length > 0) {
    throw new ProblemError(403, 'MCP_BLOCKED_SECURITY_DOMAIN', `${op.name} touches the security domain and is not available over MCP`);
  }
}

export interface ExecResult {
  status: number;
  body: unknown;
  replayed: boolean;
}

/**
 * Runs one operation. Write operations need an Idempotency-Key: the key row is acquired and completed inside the same
 * transaction as the business change, so a crash before COMMIT leaves nothing behind and a replay returns the stored body.
 */
export async function executeOperation(
  pool: Pool,
  cred: Credential,
  channel: Channel,
  meta: RequestMeta,
  op: Operation,
  /** the request body, or a thunk that parses it (so malformed JSON is reported only after authentication) */
  rawInput: unknown,
  idem: { key: string | undefined; method: 'POST' | 'MCP'; path: string } | null,
  successStatus = 200,
): Promise<ExecResult> {
  // authentication and begin_request (channel and key-class checks) run first, so a refused credential
  // never learns whether its body would have validated
  return withRequest(pool, cred, channel, { ...meta, operation: meta.operation ?? op.name }, async (tx) => {
    assertChannelAllowed(op, channel, tx.ctx);
    const input = parseInput(op, typeof rawInput === 'function' ? (rawInput as () => unknown)() : rawInput);
    if (op.write && !idem?.key) throw new ProblemError(400, 'IDEMPOTENCY_KEY_REQUIRED', 'Idempotency-Key is required');
    if (op.write && idem?.key) {
      const fp = jcsSha256({ method: idem.method, path: idem.path, body: input });
      const a = await tx.client.query<{ outcome: string; response_status: number | null; response_body: unknown }>(
        `SELECT * FROM ledger.idem_acquire($1, $2, $3, $4)`,
        [idem.key, idem.method, idem.path, fp],
      );
      const row = a.rows[0]!;
      if (row.outcome === 'REPLAY') return { status: row.response_status ?? 200, body: row.response_body, replayed: true };
      if (row.outcome === 'IN_PROGRESS') {
        throw new ProblemError(409, 'IDEMPOTENCY_IN_PROGRESS', 'a request with this Idempotency-Key is still running');
      }
      const body = await tx.run(op, input);
      await tx.client.query(`SELECT ledger.idem_complete($1, 'COMPLETED', $2::smallint, $3::jsonb, NULL)`, [
        idem.key,
        successStatus,
        JSON.stringify(body),
      ]);
      return { status: successStatus, body, replayed: false };
    }
    return { status: successStatus, body: await tx.run(op, input), replayed: false };
  });
}
