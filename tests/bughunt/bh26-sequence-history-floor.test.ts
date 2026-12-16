// BH-26 (migration 0613): check_sequence_integrity on a cut-over tenant. Imported rows (import_batch_id set) hold numbers
// below the first live number: imported journal entries keep sparse legacy entry numbers, and imported documents that the
// importer finalizes hold series numbers and permanent_record_seq values. The check now starts each expected range after
// the highest imported number (the history floor), so complete numbering is OK, and a real gap is still ANOMALY_DETECTED.
// Synthetic data only.
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Client } from 'pg';
import { createFreshTestDatabase, dropTestDatabase, seedRing2Tenant, type Ring2TenantFixture } from '../ring2/db-harness.js';
import { admin, createApiKey } from '../layer5/l5-harness.js';
import { ilId } from '../helpers/il-id.js';
import { draftDoc, inRequest, type Key } from './bhfix5-harness.js';

const DB = 'il_erp_bh26_seq_floor_test';

interface Row { sequence_kind: string; series_label: string; expected_count: string; actual_count: string; gap_count: string; status: string;
  sample_anomalies: string[] | null }
interface T { f: Ring2TenantFixture; key: Key }

const asT3 = <R>(t: T, fn: (c: Client) => Promise<R>) => inRequest(DB, t.key, 'il_erp_tier3_post', fn);

/** check_sequence_integrity as the compliance tests run it (admin login, tenant context); `before` runs first, all rolled back */
const check = (t: T, before?: (c: Client) => Promise<unknown>) => admin(DB, async (c) => {
  await c.query('BEGIN');
  try {
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.f.tenantId]);
    if (before) await before(c);
    return (await c.query<Row>(`SELECT * FROM ledger.check_sequence_integrity($1)`, [t.f.tenantId])).rows;
  } finally {
    await c.query('ROLLBACK');
  }
});
const pick = (rows: Row[], kind: string, label?: string) => {
  const r = rows.find((x) => x.sequence_kind === kind && (label === undefined || x.series_label.startsWith(`${label}:`)))!;
  return [Number(r.expected_count), Number(r.actual_count), Number(r.gap_count), r.status, (r.sample_anomalies ?? []).map(Number)];
};

/** one LIVE tenant per database (uq_v1_single_live_tenant): the others are SANDBOX */
async function tenant(env: 'LIVE' | 'SANDBOX', vat8: string, ded8: string): Promise<T> {
  const f = await seedRing2Tenant(DB, { environment: env, vatId: ilId(vat8), deductionsFileNo: ilId(ded8), legalName: 'חברת היסטוריה סינתטית בע"מ' });
  const key = await createApiKey(DB, { tenantId: f.tenantId, env }, f.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  return { f, key };
}

const batchOf = (t: T) => asT3(t, async (c) => (await c.query<{ id: string }>(
  `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
   VALUES ($1,'PRIORITY','synthetic-history',$2,'UTF8',$3) RETURNING id`, [t.f.tenantId, crypto.randomBytes(32), t.f.ownerId])).rows[0]!.id);

/** an imported journal entry with a legacy entry number (ledger.import_journal_entry, before the seal) */
const importJe = (t: T, batch: string, legacyNo: number) => asT3(t, async (c) => (await c.query<{ entry_no: string }>(
  `SELECT * FROM ledger.import_journal_entry($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7)`,
  [t.f.tenantId, batch, t.f.fy2026Id, t.f.periods2026[1], JSON.stringify({
    posting_date: '2026-01-15', entry_mode: 'GENERAL', entry_type_label: 'היסטוריה סינתטית', description: 'היסטוריה סינתטית',
    source_system: 'PRIORITY', external_ref: `HIST:${legacyNo}`, legacy_entry_no: legacyNo }),
  JSON.stringify([
    { line_no: 1, account_id: t.f.accounts.cash, side: 'DEBIT', base_amount_agorot: 5000 },
    { line_no: 2, account_id: t.f.accounts.accruedLiab, side: 'CREDIT', base_amount_agorot: 5000 }]),
  t.f.ownerId])).rows[0]!.entry_no);

/** an imported document finalized by the importer (as the type-800 opening stock): series number + permanent_record_seq */
const importFinalized = (t: T, batch: string, docType: string, n: number) => asT3(t, async (c) => {
  const d = await draftDoc(c, t.f, { docType, net: 1_000n, vat: 180n,
    imported: { batchId: batch, externalRef: `HISTDOC:${docType}:${n}` } });
  await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.f.tenantId, d.docId, t.f.ownerId]);
});

const liveDoc = (t: T) => asT3(t, async (c) => {
  const d = await draftDoc(c, t.f, { docType: '305', net: 2_000n, vat: 360n });
  await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.f.tenantId, d.docId, t.f.ownerId]);
});

const liveJe = (t: T) => asT3(t, async (c) => {
  const je = (await c.query<{ id: string }>(
    `INSERT INTO ledger.journal_entries (tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode, entry_type_label,
       posting_date, doc_date, value_date, description, created_by)
     VALUES ($1,$2,$3,'DRAFT','POSITIVE','GENERAL','פקודת יומן',$4,$4,$4,'synthetic',$5) RETURNING id`,
    [t.f.tenantId, t.f.fy2026Id, t.f.periods2026[6], '2026-06-10', t.f.ownerId])).rows[0]!.id;
  await c.query(`INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
                 VALUES ($1,$2,1,$3,'DEBIT',7000),($1,$2,2,$4,'CREDIT',7000)`, [t.f.tenantId, je, t.f.accounts.cash, t.f.accounts.accruedLiab]);
  await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.f.tenantId, je, t.f.ownerId]);
});

describe('BH-26 — check_sequence_integrity counts from the history floor', () => {
  let H: T;   // cut-over tenant: imported JEs 3, 7, 12; imported 305 x3 and 100 x2 (finalized); then live 305 x2 and live JEs
  let G: T;   // cut-over tenant whose first live JE number is missing
  let N: T;   // no history
  let L: T;   // live numbers, then a row flagged as imported above a live gap

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    H = await tenant('LIVE', '51360001', '91360001');
    G = await tenant('SANDBOX', '51360002', '91360002');
    N = await tenant('SANDBOX', '51360003', '91360003');

    const b = await batchOf(H);
    expect([await importJe(H, b, 3), await importJe(H, b, 7), await importJe(H, b, 12)]).toEqual(['3', '7', '12']);
    for (let i = 1; i <= 3; i++) await importFinalized(H, b, '305', i);
    for (let i = 1; i <= 2; i++) await importFinalized(H, b, '100', i);
    await liveDoc(H);
    await liveDoc(H);
    await liveJe(H);
    await liveJe(H);

    const g = await batchOf(G);
    await importJe(G, g, 5);
    // the JE counter moves past 6 with no entry 6: the first live entry takes 7
    await admin(DB, (c) => c.query(`UPDATE ledger.sequence_counters SET last_value = 6 WHERE tenant_id = $1 AND scope_key = 'JE'`, [G.f.tenantId]));
    await liveJe(G);

    await liveDoc(N);
    await liveDoc(N);
    await liveJe(N);

    // L: live 305 numbers 1, 2; the series counter skips 3; then a request inserts a document flagged as imported, which
    // takes 4 (and permanent_record_seq 3). The flag must not move the floor over the live gap.
    L = await tenant('SANDBOX', '51360004', '91360004');
    await liveDoc(L);
    await liveDoc(L);
    await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`ALTER TABLE ledger.document_series DISABLE TRIGGER trg_document_series_seq_guard`);
      await c.query(`UPDATE ledger.document_series SET last_number = last_number + 1 WHERE tenant_id = $1 AND id = $2`,
        [L.f.tenantId, L.f.series['305']]);
      await c.query(`ALTER TABLE ledger.document_series ENABLE TRIGGER trg_document_series_seq_guard`);
      await c.query('COMMIT');
    });
    await importFinalized(L, await batchOf(L), '305', 99);
  }, 300_000);

  it('a row flagged as imported above the first live number does not hide a live gap', async () => {
    const nums = await admin(DB, async (c) => (await c.query<{ n: string; imp: boolean }>(
      `SELECT doc_no_numeric::text n, import_batch_id IS NOT NULL imp FROM ledger.documents
        WHERE tenant_id = $1 AND status <> 'DRAFT' ORDER BY doc_no_numeric`, [L.f.tenantId])).rows);
    expect(nums).toEqual([{ n: '1', imp: false }, { n: '2', imp: false }, { n: '4', imp: true }]);
    const s = pick(await check(L), 'DOCUMENT_SERIES', '305');
    expect(s[3]).toBe('ANOMALY_DETECTED');
    expect(s[4]).toContain(3);
  });

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  it('setup: imported rows carry import_batch_id and hold the low numbers', async () => {
    const r = await admin(DB, async (c) => (await c.query<{ k: string; imp: boolean; nums: string[] }>(
      `SELECT doc_type k, import_batch_id IS NOT NULL imp, array_agg(doc_no_numeric::text ORDER BY doc_no_numeric) nums
         FROM ledger.documents WHERE tenant_id = $1 AND status <> 'DRAFT' GROUP BY 1, 2
       UNION ALL
       SELECT 'JE', import_batch_id IS NOT NULL, array_agg(entry_no::text ORDER BY entry_no)
         FROM ledger.journal_entries WHERE tenant_id = $1 AND entry_no IS NOT NULL AND import_batch_id IS NOT NULL GROUP BY 1, 2
       ORDER BY 1, 2`, [H.f.tenantId])).rows);
    expect(r).toEqual([
      { k: '100', imp: true, nums: ['1', '2'] },
      { k: '305', imp: false, nums: ['4', '5'] },
      { k: '305', imp: true, nums: ['1', '2', '3'] },
      { k: 'JE', imp: true, nums: ['3', '7', '12'] },
    ]);
  });

  it('a complete cut-over tenant is OK: series, permanent record sequence and journal entries', async () => {
    const rows = await check(H);
    expect(pick(rows, 'DOCUMENT_SERIES', '305')).toEqual([2, 2, 0, 'OK', []]);
    expect(pick(rows, 'DOCUMENT_SERIES', '100')).toEqual([0, 0, 0, 'EMPTY_OK', []]);
    expect(pick(rows, 'PERMANENT_RECORD_SEQ')).toEqual([2, 2, 0, 'OK', []]);
    const je = pick(rows, 'JOURNAL_ENTRIES');
    expect(je[3]).toBe('OK');
    expect(je[0]).toBe(je[1]);
    expect(rows.filter((r) => !['OK', 'EMPTY_OK'].includes(r.status))).toEqual([]);
  });

  it('a real gap above the floor is still ANOMALY_DETECTED (series counter, JE counter)', async () => {
    const series = await check(H, async (c) => {
      await c.query(`ALTER TABLE ledger.document_series DISABLE TRIGGER trg_document_series_seq_guard`);
      await c.query(`UPDATE ledger.document_series SET last_number = last_number + 1 WHERE tenant_id = $1 AND id = $2`,
        [H.f.tenantId, H.f.series['305']]);
    });
    expect(pick(series, 'DOCUMENT_SERIES', '305')).toEqual([3, 2, 1, 'ANOMALY_DETECTED', [6]]);

    const je = await check(H, (c) => c.query(
      `UPDATE ledger.sequence_counters SET last_value = last_value + 1 WHERE tenant_id = $1 AND scope_key = 'JE'`, [H.f.tenantId]));
    const j = pick(je, 'JOURNAL_ENTRIES');
    expect(j[3]).toBe('ANOMALY_DETECTED');
    expect(j[2]).toBe(1);
  });

  it('a missing first live number (right after the floor) is ANOMALY_DETECTED', async () => {
    expect(pick(await check(G), 'JOURNAL_ENTRIES')).toEqual([2, 1, 1, 'ANOMALY_DETECTED', [6]]);
  });

  it('a tenant with no history: the result is unchanged (floor 0)', async () => {
    const rows = await check(N);
    expect(pick(rows, 'DOCUMENT_SERIES', '305')).toEqual([2, 2, 0, 'OK', []]);
    expect(pick(rows, 'PERMANENT_RECORD_SEQ')).toEqual([2, 2, 0, 'OK', []]);
    expect(pick(rows, 'JOURNAL_ENTRIES')[3]).toBe('OK');
    const gap = await check(N, (c) => c.query(
      `UPDATE ledger.sequence_counters SET last_value = last_value + 2 WHERE tenant_id = $1 AND scope_key = 'JE'`, [N.f.tenantId]));
    expect(pick(gap, 'JOURNAL_ENTRIES')[3]).toBe('ANOMALY_DETECTED');
  });
});
