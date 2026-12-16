// SIEM export (06-iam spec #13): watermark-based, exactly-once BY SEQUENCE.
//   1. fetch   events after the stream watermark (il_erp_siem_exporter, own transaction)
//   2. deliver the batch to the sink with a deterministic batch key  <stream>:<from_seq>-<through_seq>
//   3. ack     compare-and-set on the watermark (expected_last_seq), with the event count and the stored row_hash of
//              the last event; the DB re-verifies the hash chain of the acknowledged range.
// A crash between 2 and 3 re-sends the same events (same event_seq / event_id) on the next run; the sink drops what it
// already holds. Two exporters on one stream: the slower ack gets 409 SIEM_WATERMARK_CONFLICT and nothing moves twice.
// Real SIEM transports implement SiemSink; this lane ships only the local stub (no external calls).
import type { Pool } from 'pg';
import { guardPoolClient } from '../../layer5/pool-client-guard.js';

export type SiemStream = 'SIEM_PRIMARY' | 'SOC_ARCHIVE';

export interface SiemEvent {
  event_seq: number;
  event_id: string;
  scope: string;
  tenant_id: string | null;
  event_type: string;
  severity: string;
  row_hash: string;
  prev_hash: string;
  [k: string]: unknown;
}

export interface SiemBatch {
  stream: SiemStream;
  /** idempotency key for the sink: identical for a re-sent range */
  batchKey: string;
  fromSeq: number;
  throughSeq: number;
  events: SiemEvent[];
}

export interface SiemSink {
  /** Must be idempotent by (stream, event_seq) — event_id is unique too. Throw to leave the watermark where it is. */
  deliver(batch: SiemBatch): Promise<void>;
}

/**
 * Local stub. It keeps events in memory and drops an event_seq it already holds for that stream. Deduplication is per
 * event, not per batch key: a re-sent range can be longer than the first send when new events arrived in between.
 */
export class LocalSiemSink implements SiemSink {
  private readonly byStream = new Map<SiemStream, Map<number, SiemEvent>>();
  readonly batchKeys: string[] = [];
  duplicates = 0;
  async deliver(batch: SiemBatch): Promise<void> {
    this.batchKeys.push(batch.batchKey);
    let m = this.byStream.get(batch.stream);
    if (!m) this.byStream.set(batch.stream, (m = new Map()));
    for (const e of batch.events) {
      const seq = Number(e.event_seq);
      if (m.has(seq)) this.duplicates += 1;
      else m.set(seq, e);
    }
  }
  /** every distinct event_seq delivered on a stream, ascending */
  seqs(stream: SiemStream): number[] {
    return [...(this.byStream.get(stream)?.keys() ?? [])].sort((a, b) => a - b);
  }
}

async function asExporter<T>(pool: Pool, sql: string, args: unknown[]): Promise<T> {
  const c = await pool.connect();
  const release = guardPoolClient(c); // BH-71
  try {
    await c.query('BEGIN');
    await c.query('SET LOCAL ROLE il_erp_siem_exporter');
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

export interface SiemFetch {
  stream: SiemStream;
  from_seq: number;
  from_row_hash: string;
  events: SiemEvent[];
}

export function siemFetch(pool: Pool, stream: SiemStream, limit = 500): Promise<SiemFetch> {
  return asExporter(pool, 'SELECT ledger.sec_siem_fetch($1::text, $2::integer) AS r', [stream, limit]);
}

export function siemAck(pool: Pool, stream: SiemStream, expectedLastSeq: number, throughSeq: number, throughRowHashHex: string,
  count: number): Promise<{ stream: string; last_event_seq: number; acknowledged: number }> {
  return asExporter(pool,
    `SELECT ledger.sec_siem_ack($1::text, $2::bigint, $3::bigint, decode($4::text, 'hex'), $5::integer) AS r`,
    [stream, expectedLastSeq, throughSeq, throughRowHashHex, count]);
}

export interface SiemRunResult {
  batches: number;
  events: number;
  lastSeq: number;
}

/**
 * Export until the stream is caught up (or maxBatches). `afterDeliver` is a test seam that runs between delivery and
 * ack (a crash there must not lose or double-count events).
 */
export async function runSiemExport(
  pool: Pool,
  sink: SiemSink,
  stream: SiemStream,
  o: { batchSize?: number; maxBatches?: number; afterDeliver?: (b: SiemBatch) => Promise<void> } = {},
): Promise<SiemRunResult> {
  const out: SiemRunResult = { batches: 0, events: 0, lastSeq: 0 };
  for (let i = 0; i < (o.maxBatches ?? 1000); i++) {
    // staged in-request events join the chain first (short transaction, exporter role)
    await asExporter(pool, 'SELECT ledger.sec_drain_security_events($1::integer) AS r', [o.batchSize ?? 500]);
    const f = await siemFetch(pool, stream, o.batchSize ?? 500);
    out.lastSeq = Number(f.from_seq);
    if (f.events.length === 0) break;
    const last = f.events[f.events.length - 1]!;
    const batch: SiemBatch = {
      stream, batchKey: `${stream}:${f.from_seq}-${last.event_seq}`, fromSeq: Number(f.from_seq),
      throughSeq: Number(last.event_seq), events: f.events,
    };
    await sink.deliver(batch);
    if (o.afterDeliver) await o.afterDeliver(batch);
    const a = await siemAck(pool, stream, batch.fromSeq, batch.throughSeq, last.row_hash, f.events.length);
    out.batches += 1;
    out.events += a.acknowledged;
    out.lastSeq = Number(a.last_event_seq);
  }
  return out;
}
