// security_events writers (06-iam spec #12). Every write goes through a guard function; no role inserts rows.
// Each call runs in its OWN short transaction on its own connection (SET LOCAL ROLE il_erp_security_writer), so the
// event survives when the request that triggered it rolls back (a 429, a 404 probe, a failed login).
//
// Gateway wiring (lane I1, src/layer5/gateway.ts withRequest):
//   an authenticated 429 -> recordGatewayTelemetry(pool, { eventType: 'RATE_LIMIT_HIT', ... })
//   an authenticated 404 -> recordGatewayTelemetry(pool, { eventType: 'CROSS_TENANT_PROBE', ... })
//                           (the gateway answers every 42501 / P0002 with the same 404, so each one is a possible probe)
//   every committed request -> requestSecurityEventDrain(pool)   (coalesced: at most one drain per pool at a time)
//   createRestServer        -> startSecurityEventDrainTimer(pool) (a timer catches anything a drain missed)
// Both telemetry types go to security_events, never to audit_events.
import type { Pool } from 'pg';
import { guardPoolClient } from '../../layer5/pool-client-guard.js';

export type GatewayTelemetryType = 'RATE_LIMIT_HIT' | 'CROSS_TENANT_PROBE';

export interface GatewayTelemetry {
  eventType: GatewayTelemetryType;
  tenantId: string;
  actorUserId?: string | null;
  /** allow-listed keys only (route, method, operation, status, request_id, ...); the DB drops and redacts the rest */
  details?: Record<string, unknown>;
  /** the caller's IP. The DB stores only its keyed HMAC (ip_hash), never the address. */
  clientIp?: string | null;
}

export interface SecurityEventInput {
  scope: 'TENANT' | 'PLATFORM';
  tenantId: string | null;
  eventType: string;
  severity: 'INFO' | 'WARN' | 'HIGH' | 'CRITICAL';
  details?: Record<string, unknown>;
  clientIp?: string | null;
  actorUserId?: string | null;
  globalIdentityId?: string | null;
  countryCode?: string | null;
  occurrenceCount?: number;
}

export interface RecordedEvent {
  event_id: string;
  event_seq: number;
}

async function asSecurityWriter<T>(pool: Pool, sql: string, args: unknown[]): Promise<T> {
  const c = await pool.connect();
  const release = guardPoolClient(c); // BH-71
  try {
    await c.query('BEGIN');
    await c.query('SET LOCAL ROLE il_erp_security_writer');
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

export function recordGatewayTelemetry(pool: Pool, t: GatewayTelemetry): Promise<RecordedEvent> {
  return asSecurityWriter(pool,
    'SELECT ledger.sec_record_gateway_telemetry($1::text, $2::uuid, $3::uuid, $4::jsonb, $5::inet) AS r',
    [t.eventType, t.tenantId, t.actorUserId ?? null, JSON.stringify(t.details ?? {}), t.clientIp ?? null]);
}

export function recordSecurityEvent(pool: Pool, e: SecurityEventInput): Promise<RecordedEvent> {
  return asSecurityWriter(pool,
    `SELECT ledger.sec_record_event($1::text, $2::uuid, $3::text, $4::text, $5::jsonb, $6::inet, $7::uuid, $8::uuid,
                                    $9::text, $10::integer) AS r`,
    [e.scope, e.tenantId, e.eventType, e.severity, JSON.stringify(e.details ?? {}), e.clientIp ?? null,
      e.actorUserId ?? null, e.globalIdentityId ?? null, e.countryCode ?? null, e.occurrenceCount ?? 1]);
}

export function recordLoginFailure(pool: Pool, globalIdentityId: string | null, reason: string, clientIp: string | null) {
  return asSecurityWriter<RecordedEvent>(pool,
    'SELECT ledger.sec_record_login_failure($1::uuid, $2::text, $3::inet) AS r', [globalIdentityId, reason, clientIp]);
}

/**
 * Chains staged in-request events (security_event_outbox) into security_events, in staging order, in one short
 * transaction. Run it after a request that staged events, and before every SIEM fetch (runSiemExport does).
 */
export function drainSecurityEvents(pool: Pool, limit = 500): Promise<{ drained: number; pending: number }> {
  return asSecurityWriter(pool, 'SELECT ledger.sec_drain_security_events($1::integer) AS r', [limit]);
}

/**
 * Records a refused break-glass action in its own transaction. The refused request rolls back (with its staged
 * events), so this is the only trace of the attempt. Codes only: SQLSTATE and an UPPER_SNAKE reason code.
 */
export function recordBreakGlassRefusal(pool: Pool, breakGlassId: string, requestId: string, sqlstate: string | null,
  reasonCode: string | null, clientIp: string | null): Promise<RecordedEvent> {
  return asSecurityWriter(pool,
    'SELECT ledger.sec_break_glass_record_refusal($1::uuid, $2::uuid, $3::text, $4::text, $5::inet) AS r',
    [breakGlassId, requestId, sqlstate, reasonCode, clientIp]);
}

// ---------------------------------------------------------------- drain scheduling (lane I1)
interface DrainState {
  done: Promise<void>;
  again: boolean;
}
const drains = new WeakMap<Pool, DrainState>();

/**
 * Asks for a drain of staged events. Coalesced per pool: while a drain runs, further requests only mark it to run once
 * more. Never rejects (a failed drain is retried by the next request or the timer). Resolves when the drain is idle.
 */
export function requestSecurityEventDrain(pool: Pool): Promise<void> {
  const running = drains.get(pool);
  if (running) {
    running.again = true;
    return running.done;
  }
  const state: DrainState = { done: Promise.resolve(), again: false };
  drains.set(pool, state);
  state.done = (async () => {
    try {
      do {
        state.again = false;
        await drainSecurityEvents(pool).catch((e: unknown) => {
          if (process.env.L5_DEBUG) console.error('[layer6] security event drain failed', e);
        });
      } while (state.again);
    } finally {
      drains.delete(pool);
    }
  })();
  return state.done;
}

/** Resolves when no drain is running for this pool (tests, graceful shutdown). */
export function securityEventDrainIdle(pool: Pool): Promise<void> {
  return drains.get(pool)?.done ?? Promise.resolve();
}

/** A periodic drain (unref'd: it never keeps the process alive). Returns the stop function. */
export function startSecurityEventDrainTimer(pool: Pool, intervalMs = 5_000): () => void {
  if (!(intervalMs > 0)) return () => undefined;
  const t = setInterval(() => void requestSecurityEventDrain(pool), intervalMs);
  t.unref();
  return () => clearInterval(t);
}
