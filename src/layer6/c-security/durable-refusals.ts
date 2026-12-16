// Durable records of refused PII reads and DLP auto-blocks (integration lane I3, migration 0251).
//
// A refused request rolls back, and PostgreSQL has no autonomous transactions: the DENY row in pii_access_logs, the
// staged security event and the DLP incident written inside the request are gone after the ROLLBACK. The database
// puts what is needed to write them again into the PG error DETAIL (jsonb text with key "l6_durable"); clients never
// see DETAIL (src/layer5/errors.ts maps the message only). After the ROLLBACK, the caller passes the error and the
// request's identity here, and this module records the refusal in its OWN short transaction on its own connection as
// il_erp_security_writer (ledger.l6e_record_refusal): a pii_access_logs DENY row (+ DLP flag and CRITICAL incident for
// an auto-block) and one chained security_events row (PII_READ_REFUSED / DLP_AUTO_BLOCKED).
//
// INTEGRATION NEEDED (I1 owns src/layer5/gateway.ts): in withRequest's catch, keep the raw error, ROLLBACK, then
//   const r = durableRefusalOf(e); if (r) await recordDurableRefusal(pool, identityOfThisRequest, r).catch(log);
// before converting the error with toProblemError (which drops DETAIL).
import type { Pool } from 'pg';
import { guardPoolClient } from '../../layer5/pool-client-guard.js';
import { type RecordedEvent, recordSecurityEvent } from './security-events.js';

export type DurableRefusalKind = 'PII_READ_REFUSED' | 'DLP_AUTO_BLOCKED';

export interface DurableRefusal {
  l6_durable: DurableRefusalKind;
  dataset_kind: string;
  endpoint: string;
  permission?: string;
  action_kind?: string;
  target?: string | null;
  row_count?: number;
}

/** Who made the refused request (the gateway knows it before the ROLLBACK). */
export interface RefusedRequestIdentity {
  tenantId: string;
  actorUserId: string | null;
  credentialKind: 'API_KEY' | 'CONSOLE_SESSION' | 'WORKER' | 'BREAK_GLASS';
  /** api key id or console session id; null for WORKER and BREAK_GLASS */
  credentialId: string | null;
  breakGlassId?: string | null;
  requestId: string;
  clientIp: string | null;
}

/** The durable refusal carried by a PG error, or null (any other error, or a DETAIL that is not ours). */
export function durableRefusalOf(e: unknown): DurableRefusal | null {
  const detail = (e as { detail?: unknown } | null)?.detail;
  if (typeof detail !== 'string' || !detail.includes('l6_durable')) return null;
  try {
    const d = JSON.parse(detail) as Partial<DurableRefusal>;
    if ((d.l6_durable === 'PII_READ_REFUSED' || d.l6_durable === 'DLP_AUTO_BLOCKED')
        && typeof d.dataset_kind === 'string' && typeof d.endpoint === 'string') {
      return d as DurableRefusal;
    }
  } catch {
    // not JSON: not ours
  }
  return null;
}

export interface RecordedRefusal {
  pii_access_log_id: string;
  event_id: string;
  event_seq: number;
  incident_opened: boolean;
}

export async function recordDurableRefusal(pool: Pool, who: RefusedRequestIdentity, refusal: DurableRefusal): Promise<RecordedRefusal> {
  const c = await pool.connect();
  const release = guardPoolClient(c); // BH-71
  try {
    await c.query('BEGIN');
    await c.query('SET LOCAL ROLE il_erp_security_writer');
    const r = await c.query<{ r: RecordedRefusal }>(
      `SELECT ledger.l6e_record_refusal($1::uuid, $2::uuid, $3::text, $4::uuid, $5::uuid, $6::uuid, $7::inet, $8::jsonb) AS r`,
      [who.tenantId, who.actorUserId, who.credentialKind, who.credentialId, who.breakGlassId ?? null, who.requestId,
        who.clientIp, JSON.stringify(refusal)]);
    await c.query('COMMIT');
    return r.rows[0]!.r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    release();
  }
}

/** What ledger.l6a_emit_security_event returns (0251): the event it staged in the request transaction. */
export interface LaneAEmittedEvent {
  event_type: string;
  severity: 'INFO' | 'WARN' | 'HIGH' | 'CRITICAL';
  tenant_id: string | null;
  details?: Record<string, unknown> | null;
}

/**
 * Lane A's staged security event dies when its request rolls back. The caller passes the jsonb that
 * l6a_emit_security_event returned, after the ROLLBACK; this writes the same event in its own short transaction
 * (sec_record_event, il_erp_security_writer). The DB keeps only allow-listed detail keys, as for every event.
 */
export function reRecordLaneASecurityEvent(pool: Pool, emitted: LaneAEmittedEvent): Promise<RecordedEvent> {
  return recordSecurityEvent(pool, {
    scope: emitted.tenant_id ? 'TENANT' : 'PLATFORM', tenantId: emitted.tenant_id, eventType: emitted.event_type,
    severity: emitted.severity, details: emitted.details ?? {},
  });
}
