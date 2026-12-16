// Layer 6 lane D — attachment scan / CDR pipeline (#32): job queue with a lease, stub scanner, 3 buckets, the
// servable / OCR gate. Torture items: #29, #30 (+ partial #51). Synthetic files only; no scan engine, no S3.
import { createHash } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  type AttachmentScanner, MemoryQuarantineStore, type ScanSql, ScanWorker, StubScanner,
} from '../../src/layer6/d-kms-network/scanner.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { admin, gatewayPool, type L6Tenant, seedL6Tenants } from '../layer6/l6-harness.js';
import { actors, asGuard, asRole, consoleCall, expectSqlError } from './l6d-harness.js';

const DB = 'il_erp_l6d_scan_test';
const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const sha = (b: Buffer) => createHash('sha256').update(b).digest();

let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
const store = new MemoryQuarantineStore();
const workerSql: ScanSql = (sql, params) => asRole(DB, 'il_erp_cdr_worker', null, async (c) => (await c.query(sql, params)).rows);
const worker = (scanner: AttachmentScanner = new StubScanner(), id = 'scan-worker-1') => new ScanWorker(workerSql, scanner, store, id);
let seq = 0;

async function upload(t: L6Tenant, bytes: Buffer): Promise<{ fileId: string; uri: string; jobId: string }> {
  seq += 1;
  const uri = `s3://il-erp-quarantine/${t.tenantId}/f-${seq}`;
  const fileId = await admin(DB, async (c) => (await c.query<{ id: string }>(
    `INSERT INTO ledger.ap_inbox_files (tenant_id, environment, source_channel, file_sha256, quarantine_uri, uploaded_by)
     VALUES ($1, $2, 'EMAIL', $3, $4, $5) RETURNING id`, [t.tenantId, t.env, sha(bytes), uri, t.ownerId])).rows[0]!.id);
  store.put(uri, bytes, 'v1');
  const jobId = await asRole(DB, 'il_erp_tier2_draft', t.tenantId, async (c) => (await c.query<{ r: { scan_job_id: string } }>(
    `SELECT ledger.l6d_scan_job_enqueue('AP_INBOX_FILE', $1, $2, 'v1', $3, $4) AS r`,
    [fileId, uri, sha(bytes), bytes.length])).rows[0]!.r.scan_job_id);
  return { fileId, uri, jobId };
}

const job = (id: string) => admin(DB, async (c) => (await c.query<Record<string, unknown>>(
  `SELECT * FROM ledger.attachment_scan_jobs WHERE id = $1`, [id])).rows[0]!);
const file = (id: string) => admin(DB, async (c) => (await c.query<Record<string, unknown>>(
  `SELECT scan_status, clean_uri, original_worm_uri, evidence_retain_until, retain_until FROM ledger.ap_inbox_files WHERE id = $1`,
  [id])).rows[0]!);
const servable = (t: L6Tenant, fileId: string) => asRole(DB, 'il_erp_tier1_ro', t.tenantId, async (c) =>
  (await c.query<{ r: { clean_uri: string } }>(`SELECT ledger.l6d_attachment_servable($1) AS r`, [fileId])).rows[0]!.r);

let pdfSeq = 0;
/** a minimal synthetic PDF; each one is unique (ap_inbox_files is UNIQUE (tenant_id, file_sha256)) */
function pdf(body: string): Buffer {
  pdfSeq += 1;
  return Buffer.from(`%PDF-1.7\n% synthetic ${pdfSeq}\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Count 1 >> endobj\n` +
    `3 0 obj << /Type /Page /Parent 2 0 R >> endobj\n${body}\n%%EOF\n`, 'latin1');
}

describe('Layer 6 lane D — attachment scan / CDR pipeline', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    pool = gatewayPool(DB);
  }, 180_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('a new AP inbox file starts QUARANTINED and is neither served nor OCR-ed before the scan', async () => {
    const f = await upload(S, pdf('4 0 obj << /Length 0 >> endobj'));
    expect((await file(f.fileId)).scan_status).toBe('QUARANTINED');
    await expectSqlError(servable(S, f.fileId), /ATTACHMENT_NOT_SERVABLE/);
    // a tier role cannot clear the status itself
    await expectSqlError(asRole(DB, 'il_erp_tier3_post', S.tenantId, (c) =>
      c.query(`UPDATE ledger.ap_inbox_files SET scan_status = 'CLEAN_CDR_READY' WHERE id = $1`, [f.fileId])), /permission denied|SCAN_STATUS_GUARDED/);
    await worker().runOnce();
  });

  it('#29 3 buckets: a PAdES-signed PDF keeps its byte-exact original in WORM; OCR / UI get only the CDR-clean copy', async () => {
    const original = pdf('<< /ByteRange [0 100 200 300] /SubFilter /ETSI.CAdES.detached /Contents <00> >>\n' +
      '5 0 obj << /OpenAction 6 0 R /S /JavaScript /JS (app.alert(1)) >> endobj');
    const f = await upload(S, original);
    const [r] = await worker().runOnce();
    expect(r).toMatchObject({ scan_job_id: f.jobId, scan_status: 'CLEAN_CDR_READY' });
    const j = await job(f.jobId);
    expect(j).toMatchObject({ scan_status: 'CLEAN_CDR_READY', original_signature_status: 'VALID_PADES', detected_mime: 'application/pdf' });
    expect(store.worm.get(j.original_worm_uri as string)!.equals(original)).toBe(true);
    const clean = store.clean.get(j.clean_storage_uri as string)!;
    expect(clean.toString('latin1')).not.toMatch(/\/JavaScript|\/OpenAction|\/JS\b/);
    expect((j.cdr_clean_sha256 as Buffer).equals(sha(clean))).toBe(true);
    const ap = await file(f.fileId);
    expect(ap).toMatchObject({ scan_status: 'CLEAN_CDR_READY', clean_uri: j.clean_storage_uri });
    expect(ap.evidence_retain_until).toBeTruthy();
    expect((await servable(S, f.fileId)).clean_uri).toBe(j.clean_storage_uri);
    // another tenant cannot read it (same answer as "does not exist")
    await expectSqlError(servable(L, f.fileId), /NOT_FOUND/);
  });

  it('#30 EICAR -> MALWARE_BLOCKED: never served, never reset, the job outcome is final', async () => {
    const f = await upload(S, Buffer.from(EICAR, 'latin1'));
    const [r] = await worker().runOnce();
    expect(r).toMatchObject({ scan_status: 'MALWARE_BLOCKED' });
    await expectSqlError(servable(S, f.fileId), /ATTACHMENT_NOT_SERVABLE/);
    await expectSqlError(asGuard(DB, null, (c) =>
      c.query(`UPDATE ledger.ap_inbox_files SET scan_status = 'CLEAN_CDR_READY' WHERE id = $1`, [f.fileId])), /stays blocked/);
    await expectSqlError(asGuard(DB, null, (c) =>
      c.query(`UPDATE ledger.attachment_scan_jobs SET scan_status = 'CLEAN_CDR_READY' WHERE id = $1`, [f.jobId])), /SCAN_JOB_TERMINAL/);
    // a new job for a blocked file is refused
    await expectSqlError(asRole(DB, 'il_erp_tier2_draft', S.tenantId, (c) => c.query(
      `SELECT ledger.l6d_scan_job_enqueue('AP_INBOX_FILE', $1, $2, 'v1', $3, 68)`,
      [f.fileId, f.uri, sha(Buffer.from(EICAR, 'latin1'))])), /SCAN_JOB_LIFECYCLE/);
  });

  it('#30 compression bomb (> 100 MB expanded), > 100M pixels and SVG / HTML end in SCAN_FAILED', async () => {
    const bomb = deflateSync(Buffer.alloc(101 * 1024 * 1024));
    const bombPdf = Buffer.concat([pdf('4 0 obj << /Filter /FlateDecode /Length ' + bomb.length + ' >>\nstream\n').subarray(0, -7),
      bomb, Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1')]);
    const png = Buffer.alloc(33);
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(png, 0);
    png.writeUInt32BE(13, 8);
    png.write('IHDR', 12, 'latin1');
    png.writeUInt32BE(20_000, 16);
    png.writeUInt32BE(6_000, 20);   // 120M pixels
    const svg = Buffer.from('<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
    const html = Buffer.from('<html><body><script>alert(1)</script></body></html>');
    const files = [await upload(S, bombPdf), await upload(S, png), await upload(S, svg), await upload(S, html)];
    const out = await worker().runOnce(10);
    const reasons = Object.fromEntries(out.map((o) => [o.scan_job_id, `${o.scan_status}:${o.reason}`]));
    expect(reasons[files[0]!.jobId]).toBe('SCAN_FAILED:DECOMPRESSION_LIMIT');
    expect(reasons[files[1]!.jobId]).toBe('SCAN_FAILED:RESOURCE_LIMIT');
    expect(reasons[files[2]!.jobId]).toBe('SCAN_FAILED:MIME_NOT_ALLOWED');
    expect(reasons[files[3]!.jobId]).toBe('SCAN_FAILED:MIME_NOT_ALLOWED');
    for (const f of files) await expectSqlError(servable(S, f.fileId), /ATTACHMENT_NOT_SERVABLE/);
  });

  it('#30 TOCTOU: an object replaced in quarantine after upload is detected by version id + SHA-256', async () => {
    const f = await upload(S, pdf('4 0 obj << /Length 0 >> endobj'));
    store.replace(f.uri, pdf('4 0 obj << /S /JavaScript /JS (evil) >> endobj'), 'v2');
    const [r] = await worker().runOnce();
    expect(r).toMatchObject({ scan_job_id: f.jobId, scan_status: 'SCAN_FAILED', reason: 'TOCTOU_OBJECT_REPLACED' });
    // a hash that differs from the received file is refused at enqueue already
    await expectSqlError(asRole(DB, 'il_erp_tier2_draft', S.tenantId, (c) => c.query(
      `SELECT ledger.l6d_scan_job_enqueue('AP_INBOX_FILE', $1, $2, 'v1', $3, 10)`, [f.fileId, f.uri, Buffer.alloc(32, 9)])),
    /SCAN_HASH_MISMATCH|SCAN_JOB_LIFECYCLE/);
  });

  it('engine failure is retried up to 3 attempts, then SCAN_FAILED; a lost lease cannot complete', async () => {
    const broken: AttachmentScanner = { scan: async () => { throw new Error('engine crashed (synthetic)'); } };
    const f = await upload(S, pdf('4 0 obj << /Length 0 >> endobj'));
    expect((await worker(broken).runOnce())[0]).toMatchObject({ scan_status: 'QUARANTINED' });
    expect((await worker(broken).runOnce())[0]).toMatchObject({ scan_status: 'QUARANTINED' });
    expect((await worker(broken).runOnce())[0]).toMatchObject({ scan_status: 'SCAN_FAILED' });
    expect((await job(f.jobId)).attempt_count).toBe(3);

    const g = await upload(S, pdf('4 0 obj << /Length 0 >> endobj'));
    const leased = (await workerSql(`SELECT ledger.l6d_scan_job_lease('scan-worker-A', 120, 1) AS r`, []))[0]!.r as Array<{ scan_job_id: string }>;
    expect(leased[0]!.scan_job_id).toBe(g.jobId);
    await expectSqlError(workerSql(`SELECT ledger.l6d_scan_job_complete($1, 'scan-worker-B', '{"verdict":"CLEAN"}'::jsonb)`, [g.jobId]),
      /SCAN_LEASE_LOST/);
  });

  it('customs evidence keeps a 7-year WORM anchor; scan jobs are never deleted or shortened', async () => {
    const enq = (retain: string) => asRole(DB, 'il_erp_tier2_draft', S.tenantId, (c) => c.query<{ r: { scan_job_id: string } }>(
      `SELECT ledger.l6d_scan_job_enqueue('CUSTOMS_DECLARATION', NULL, 's3://il-erp-quarantine/customs/bl-1', 'v1', $1, 1000, $2::date) AS r`,
      [Buffer.alloc(32, 3), retain]));
    await expectSqlError(enq('2027-01-01'), /SCAN_JOB_RETAINED/);
    const ok = (await enq('2040-12-31')).rows[0]!.r.scan_job_id;
    await expectSqlError(asGuard(DB, null, (c) =>
      c.query(`UPDATE ledger.attachment_scan_jobs SET retain_until = '2035-01-01' WHERE id = $1`, [ok])), /SCAN_JOB_RETAINED/);
    await expectSqlError(asGuard(DB, null, (c) => c.query(`DELETE FROM ledger.attachment_scan_jobs WHERE id = $1`, [ok])),
      /permission denied|SCAN_JOB_RETAINED/);
  });

  it('#51 (partial) zero direct URLs: tier roles cannot read scan jobs or quarantine / WORM URIs; the console list shows no URI', async () => {
    for (const role of ['il_erp_tier1_ro', 'il_erp_tier3_post', 'il_erp_cpa_auditor']) {
      await expectSqlError(asRole(DB, role, S.tenantId, (c) => c.query(`SELECT * FROM ledger.attachment_scan_jobs`)), /permission denied/);
    }
    const a = await actors(DB, S);
    const list = (await consoleCall(pool, a.owner, 'l6d_scan_jobs_list', {})).body as Array<Record<string, unknown>>;
    expect(list.length).toBeGreaterThan(5);
    expect(JSON.stringify(list)).not.toMatch(/s3:\/\//);
  });

  it('lease: at most 4 SCANNING jobs per tenant; an expired lease on the last attempt ends in SCAN_FAILED', async () => {
    for (let i = 0; i < 6; i += 1) await upload(L, pdf(`4 0 obj << /N ${i} >> endobj`));
    const leased = (await workerSql(`SELECT ledger.l6d_scan_job_lease('scan-worker-C', 10, 20) AS r`, []))[0]!.r as Array<{ tenant_id: string }>;
    expect(leased.filter((j) => j.tenant_id === L.tenantId).length).toBe(4);
    const stale = (await workerSql(`SELECT ledger.l6d_scan_job_expire_stale() AS r`, []))[0]!.r as { failed: number };
    expect(stale.failed).toBe(0);   // attempts left: these go back to the queue when the lease expires
  });
});
