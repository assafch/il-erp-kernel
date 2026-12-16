// Layer 6 lane D — attachment malware scan + CDR (06-iam spec §2.2, L6-ADJ-12): interface, LOCAL STUB, worker loop.
//
//   AttachmentScanner   scan(bytes) -> verdict CLEAN | INFECTED | FAILED + facts (MIME by magic bytes, expanded size,
//                       pages, pixels, PAdES presence) + the CDR-clean derivative
//   StubScanner         no engine, no network: EICAR -> INFECTED; magic-byte MIME sniffing (SVG / HTML / scripts get
//                       no allowed MIME); Flate streams are inflated with a hard output cap (compression bombs);
//                       PNG IHDR pixel count; PDF /Type /Page count; CDR strips active PDF content
//   QuarantineStore     the 3 buckets: quarantine (versioned) -> verified-original WORM vault -> CDR-clean bucket
//   ScanWorker          lease -> fetch the exact quarantined object version -> scan -> store -> complete
//
// The database decides the outcome (ledger.l6d_scan_job_complete): it re-checks the object version and SHA-256 (TOCTOU),
// the MIME allowlist and every resource cap, so a buggy or compromised scanner cannot mark a file clean on its own.
import { createHash } from 'node:crypto';
import { inflateSync } from 'node:zlib';

export type ScanVerdict = 'CLEAN' | 'INFECTED' | 'FAILED';
export type AllowedMime = 'application/pdf' | 'image/jpeg' | 'image/png' | 'image/tiff' | 'image/heic' | 'application/xml' | 'text/xml';

export const LIMITS = Object.freeze({
  maxFileBytes: 26_214_400,
  maxExpandedBytes: 104_857_600,
  maxRatio: 100,
  maxPages: 500,
  maxPixels: 100_000_000,
});

/** The p_result document ledger.l6d_scan_job_complete() takes. */
export interface ScanResult {
  verdict: ScanVerdict;
  engine_name: string;
  engine_version: string;
  signatures_version: string;
  cdr_version?: string;
  observed_object_version_id: string;
  observed_sha256: string;
  detected_mime: AllowedMime | null;
  expanded_bytes: number;
  page_count?: number;
  max_image_pixels?: number;
  original_signature_status: 'NONE' | 'VALID_PADES' | 'INVALID_PADES' | 'NON_PDF';
  original_worm_uri?: string;
  clean_storage_uri?: string;
  cdr_clean_sha256?: string;
  detail?: Record<string, string | number | boolean | null>;
}

export interface ScanOutcome {
  result: Omit<ScanResult, 'observed_object_version_id' | 'original_worm_uri' | 'clean_storage_uri'>;
  /** the CDR-clean derivative (only when verdict = CLEAN) */
  clean?: Buffer;
}

export interface AttachmentScanner {
  scan(bytes: Buffer): Promise<ScanOutcome>;
}

const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const sha256hex = (b: Buffer) => createHash('sha256').update(b).digest('hex');

export function sniffMime(b: Buffer): AllowedMime | null {
  if (b.subarray(0, 5).toString('latin1') === '%PDF-') return 'application/pdf';
  if (b.length >= 8 && b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  const h4 = b.subarray(0, 4).toString('latin1');
  if (h4 === 'II*\u0000' || h4 === 'MM\u0000*') return 'image/tiff';
  if (b.length >= 12 && b.subarray(4, 8).toString('latin1') === 'ftyp' && /^(heic|heix|mif1)$/.test(b.subarray(8, 12).toString('latin1'))) {
    return 'image/heic';
  }
  const head = b.subarray(0, 512).toString('utf8').replace(/^﻿/, '').trimStart().toLowerCase();
  // SVG / HTML / XHTML can carry script: they never get an allowed MIME, even inside an XML prolog
  if (head.startsWith('<?xml') && !/<(svg|html|script)[\s>]/.test(b.toString('utf8').toLowerCase())) return 'application/xml';
  return null;
}

function pngPixels(b: Buffer): number | undefined {
  // IHDR is the first chunk: 8 (signature) + 4 (len) + 4 ('IHDR') + 4 (width) + 4 (height)
  if (b.length < 24 || b.subarray(12, 16).toString('latin1') !== 'IHDR') return undefined;
  return b.readUInt32BE(16) * b.readUInt32BE(20);
}

/** Inflates every FlateDecode stream with a hard output cap; returns the total expanded size (capped + 1 on overflow). */
function pdfExpandedBytes(b: Buffer): { expanded: number; bomb: boolean } {
  const s = b.toString('latin1');
  let total = b.length;
  const re = /stream\r?\n/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(s)) !== null) {
    const start = m.index + m[0].length;
    const end = s.indexOf('endstream', start);
    if (end < 0) break;
    const dict = s.slice(Math.max(0, m.index - 300), m.index);
    if (!/\/FlateDecode/.test(dict)) continue;
    const remaining = LIMITS.maxExpandedBytes - total + 1;
    if (remaining <= 0) return { expanded: LIMITS.maxExpandedBytes + 1, bomb: true };
    try {
      total += inflateSync(b.subarray(start, end), { maxOutputLength: remaining }).length;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'ERR_BUFFER_TOO_LARGE') return { expanded: LIMITS.maxExpandedBytes + 1, bomb: true };
      // a corrupt stream is counted as-is; CDR rebuilds the document anyway
    }
    re.lastIndex = end;
  }
  return { expanded: total, bomb: false };
}

/** Stub CDR for PDF: neutralise active content tokens (same length, so offsets stay valid). Images pass unchanged. */
function cdrPdf(b: Buffer): Buffer {
  const s = b.toString('latin1').replace(/\/(JavaScript|JS|OpenAction|AA|Launch|EmbeddedFile|RichMedia|XFA|SubmitForm)\b/g,
    (t) => '/' + 'X'.repeat(t.length - 1));
  return Buffer.from(s, 'latin1');
}

export class StubScanner implements AttachmentScanner {
  readonly engine = { engine_name: 'stub-av', engine_version: '1.0.0', signatures_version: 'stub-sigs-2026-12-01', cdr_version: 'stub-cdr-1' };

  async scan(bytes: Buffer): Promise<ScanOutcome> {
    const base = { ...this.engine, observed_sha256: sha256hex(bytes) };
    if (bytes.includes(Buffer.from(EICAR, 'latin1'))) {
      return { result: { ...base, verdict: 'INFECTED', detected_mime: sniffMime(bytes), expanded_bytes: bytes.length,
        original_signature_status: 'NONE', detail: { signature: 'EICAR-Test-File' } } };
    }
    const mime = sniffMime(bytes);
    let expanded = bytes.length;
    let pages: number | undefined;
    let pixels: number | undefined;
    let sig: ScanResult['original_signature_status'] = 'NON_PDF';
    if (mime === 'application/pdf') {
      const x = pdfExpandedBytes(bytes);
      expanded = x.expanded;
      const s = bytes.toString('latin1');
      pages = (s.match(/\/Type\s*\/Page(?!s)/g) ?? []).length;
      // the stub only detects a PAdES signature dictionary; real verification is the signature worker's job
      sig = /\/ByteRange/.test(s) && /\/(ETSI\.CAdES\.detached|adbe\.pkcs7\.detached)/.test(s) ? 'VALID_PADES' : 'NONE';
    } else if (mime === 'image/png') {
      pixels = pngPixels(bytes);
    }
    const clean = mime === 'application/pdf' ? cdrPdf(bytes) : bytes;
    return {
      result: { ...base, verdict: 'CLEAN', detected_mime: mime, expanded_bytes: expanded, page_count: pages, max_image_pixels: pixels,
        original_signature_status: sig, cdr_clean_sha256: sha256hex(clean) },
      clean,
    };
  }
}

export interface QuarantineStore {
  /** the exact object version the job pinned; returns the version id actually read */
  get(uri: string, versionId: string): Promise<{ bytes: Buffer; versionId: string }>;
  putWorm(tenantId: string, sha256: string, bytes: Buffer): Promise<string>;
  putClean(tenantId: string, sha256: string, bytes: Buffer): Promise<string>;
}

/** In-memory 3-bucket store (tests and local runs). `replace()` simulates an object swapped after upload (TOCTOU). */
export class MemoryQuarantineStore implements QuarantineStore {
  private readonly objects = new Map<string, { bytes: Buffer; versionId: string }>();
  readonly worm = new Map<string, Buffer>();
  readonly clean = new Map<string, Buffer>();

  put(uri: string, bytes: Buffer, versionId: string): void {
    this.objects.set(uri, { bytes, versionId });
  }
  replace(uri: string, bytes: Buffer, versionId: string): void {
    this.objects.set(uri, { bytes, versionId });
  }
  async get(uri: string): Promise<{ bytes: Buffer; versionId: string }> {
    const o = this.objects.get(uri);
    if (!o) throw new Error(`no object ${uri}`);
    return o;
  }
  async putWorm(tenantId: string, sha: string, bytes: Buffer): Promise<string> {
    const uri = `s3://il-erp-worm-originals/${tenantId}/${sha}`;
    this.worm.set(uri, bytes);
    return uri;
  }
  async putClean(tenantId: string, sha: string, bytes: Buffer): Promise<string> {
    const uri = `s3://il-erp-cdr-clean/${tenantId}/${sha}`;
    this.clean.set(uri, bytes);
    return uri;
  }
}

export interface LeasedJob {
  scan_job_id: string;
  tenant_id: string;
  source_kind: string;
  quarantine_storage_uri: string;
  quarantine_object_version_id: string;
  original_sha256: string;
  file_size_bytes: number;
  attempt: number;
}

/** Runs one SQL statement as the scan worker role and returns rows. */
export type ScanSql = (sql: string, params: unknown[]) => Promise<Array<Record<string, unknown>>>;

export class ScanWorker {
  constructor(
    private readonly sql: ScanSql,
    private readonly scanner: AttachmentScanner,
    private readonly store: QuarantineStore,
    readonly workerId: string,
  ) {}

  async runOnce(limit = 4): Promise<Array<{ scan_job_id: string; scan_status: string; reason?: string | null }>> {
    const leased = (await this.sql('SELECT ledger.l6d_scan_job_lease($1, $2, $3) AS r', [this.workerId, 120, limit]))[0]!
      .r as LeasedJob[];
    const out: Array<{ scan_job_id: string; scan_status: string; reason?: string | null }> = [];
    for (const job of leased) {
      let result: ScanResult;
      try {
        const obj = await this.store.get(job.quarantine_storage_uri, job.quarantine_object_version_id);
        const scanned = await this.scanner.scan(obj.bytes);
        result = { ...scanned.result, observed_object_version_id: obj.versionId };
        if (scanned.result.verdict === 'CLEAN' && scanned.clean) {
          result.original_worm_uri = await this.store.putWorm(job.tenant_id, scanned.result.observed_sha256, obj.bytes);
          result.clean_storage_uri = await this.store.putClean(job.tenant_id, scanned.result.cdr_clean_sha256!, scanned.clean);
        }
      } catch (e) {
        result = { verdict: 'FAILED', engine_name: 'stub-av', engine_version: '1.0.0', signatures_version: 'n/a',
          observed_object_version_id: job.quarantine_object_version_id, observed_sha256: job.original_sha256,
          detected_mime: null, expanded_bytes: 0, original_signature_status: 'NONE',
          detail: { error: String((e as Error).message).slice(0, 200) } };
      }
      const r = (await this.sql('SELECT ledger.l6d_scan_job_complete($1, $2, $3::jsonb) AS r',
        [job.scan_job_id, this.workerId, JSON.stringify(result)]))[0]!.r as { scan_job_id: string; scan_status: string; reason?: string };
      out.push(r);
    }
    return out;
  }
}
