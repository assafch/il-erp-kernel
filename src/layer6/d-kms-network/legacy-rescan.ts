// Legacy AP files (integration lane I3, migration 0254): rows with scan_status CLEAN_CDR_READY but no clean_uri were
// never CDR-cleaned. l6d_attachment_servable refuses them (ATTACHMENT_RESCAN_REQUIRED). This job, run by the cdr
// worker (il_erp_cdr_worker), sends them back through the scan pipeline:
//   1. list     the legacy rows and their source objects (read-only; they are refused already)
//   2. read     the worker reads the object once, for its current version id and size
//   3. enqueue  one transaction: the row goes back to QUARANTINED and a normal scan job is pinned to that version
//               (the DB re-checks the SHA-256 against the file row). A failure leaves the row as it was: still refused,
//               listed again on the next run.
// The regular ScanWorker then scans and CDR-cleans it like any new upload.
import type { QuarantineStore, ScanSql } from './scanner.js';

export interface LegacyRescanItem {
  tenant_id: string;
  ap_inbox_file_id: string;
  source_uri: string;
  file_sha256: string;
}

export async function requeueLegacyCleanFiles(sql: ScanSql, store: QuarantineStore, limit = 100):
Promise<Array<{ ap_inbox_file_id: string; scan_job_id?: string; error?: string }>> {
  const listed = (await sql('SELECT ledger.l6d_legacy_rescan_list($1) AS r', [limit]))[0]!.r as LegacyRescanItem[];
  const out: Array<{ ap_inbox_file_id: string; scan_job_id?: string; error?: string }> = [];
  for (const f of listed) {
    try {
      const obj = await store.get(f.source_uri, '');   // '' = the current version
      const r = (await sql('SELECT ledger.l6d_legacy_rescan_enqueue($1, $2, $3, $4, $5) AS r',
        [f.tenant_id, f.ap_inbox_file_id, f.source_uri, obj.versionId, obj.bytes.length]))[0]!.r as { scan_job_id: string };
      out.push({ ap_inbox_file_id: f.ap_inbox_file_id, scan_job_id: r.scan_job_id });
    } catch (e) {
      // nothing changed for this row: still refused by l6d_attachment_servable, listed again next run
      out.push({ ap_inbox_file_id: f.ap_inbox_file_id, error: String((e as Error).message).slice(0, 200) });
    }
  }
  return out;
}
