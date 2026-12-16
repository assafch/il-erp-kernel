// PII_ACCESS_ARCHIVE stream (integration lane I3, migration 0253): pii_access_logs -> SIEM / SOC archive.
//   1. fetch   rows after each tenant's cursor (il_erp_siem_exporter, own transaction)
//   2. deliver one batch per tenant to the sink, batch key PII_ACCESS_ARCHIVE:<tenant>:<from>-<through>
//   3. ack     compare-and-set on the tenant cursor; the DB re-verifies the chain links and the last row_hash
// A crash between 2 and 3 re-sends the same rows (same tenant + chain_seq); the sink drops what it already holds.
// Exported rows carry ids, codes, counts and hashes only: no query filter and no subject ids (they can name a person).
// Real transports implement PiiArchiveSink; this lane ships only the local stub (no external calls).
import type { Pool } from 'pg';
import { guardPoolClient } from '../../layer5/pool-client-guard.js';

export interface PiiArchiveRow {
  tenant_id: string;
  id: string;
  chain_seq: number;
  prev_hash: string;
  row_hash: string;
  dataset_kind: string;
  outcome: string;
  [k: string]: unknown;
}

export interface PiiArchiveBatch {
  tenantId: string;
  batchKey: string;
  fromSeq: number;
  throughSeq: number;
  rows: PiiArchiveRow[];
}

export interface PiiArchiveSink {
  /** Must be idempotent by (tenant_id, chain_seq). Throw to leave the cursor where it is. */
  deliver(batch: PiiArchiveBatch): Promise<void>;
}

export class LocalPiiArchiveSink implements PiiArchiveSink {
  readonly rows = new Map<string, PiiArchiveRow>();
  duplicates = 0;
  async deliver(batch: PiiArchiveBatch): Promise<void> {
    for (const r of batch.rows) {
      const k = `${r.tenant_id}:${r.chain_seq}`;
      if (this.rows.has(k)) this.duplicates += 1;
      else this.rows.set(k, r);
    }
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

export interface PiiArchiveFetch {
  stream: 'PII_ACCESS_ARCHIVE';
  cursors: Record<string, number>;
  rows: PiiArchiveRow[];
  /** the per-tenant ack function (lane C's single-watermark sec_siem_ack refuses this stream: SIEM_STREAM_ROUTED) */
  ack_with?: string;
}

/** Lane C's SIEM fetch serves this stream since P3 (0363); it returns lane E's l6e_pii_archive_fetch rows. */
export function piiArchiveFetch(pool: Pool, limit = 500): Promise<PiiArchiveFetch> {
  return asExporter(pool, `SELECT ledger.sec_siem_fetch('PII_ACCESS_ARCHIVE', $1::integer) AS r`, [limit]);
}

export function piiArchiveAck(pool: Pool, tenantId: string, expectedLastSeq: number, throughSeq: number,
  throughRowHashHex: string, count: number): Promise<{ tenant_id: string; last_chain_seq: number; acknowledged: number }> {
  return asExporter(pool,
    `SELECT ledger.l6e_pii_archive_ack($1::uuid, $2::bigint, $3::bigint, decode($4::text, 'hex'), $5::integer) AS r`,
    [tenantId, expectedLastSeq, throughSeq, throughRowHashHex, count]);
}

/** Export until caught up (or maxBatches). `afterDeliver` is a test seam between delivery and ack. */
export async function runPiiArchiveExport(
  pool: Pool,
  sink: PiiArchiveSink,
  o: { batchSize?: number; maxBatches?: number; afterDeliver?: (b: PiiArchiveBatch) => Promise<void> } = {},
): Promise<{ batches: number; rows: number }> {
  const out = { batches: 0, rows: 0 };
  for (let i = 0; i < (o.maxBatches ?? 1000); i++) {
    const f = await piiArchiveFetch(pool, o.batchSize ?? 500);
    if (f.rows.length === 0) break;
    const byTenant = new Map<string, PiiArchiveRow[]>();
    for (const r of f.rows) {
      const list = byTenant.get(r.tenant_id) ?? [];
      list.push(r);
      byTenant.set(r.tenant_id, list);
    }
    for (const [tenantId, rows] of byTenant) {
      const from = Number(f.cursors[tenantId] ?? 0);
      const last = rows[rows.length - 1]!;
      const batch: PiiArchiveBatch = {
        tenantId, batchKey: `PII_ACCESS_ARCHIVE:${tenantId}:${from + 1}-${last.chain_seq}`,
        fromSeq: from + 1, throughSeq: Number(last.chain_seq), rows,
      };
      await sink.deliver(batch);
      if (o.afterDeliver) await o.afterDeliver(batch);
      await piiArchiveAck(pool, tenantId, from, Number(last.chain_seq), last.row_hash, rows.length);
      out.batches += 1;
      out.rows += rows.length;
    }
  }
  return out;
}
