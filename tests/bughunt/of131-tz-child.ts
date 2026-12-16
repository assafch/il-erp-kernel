// Child process for the BH-12 test: runs one 1.31 export under the TZ the parent set, prints the files as JSON.
// usage: tsx of131-tz-child.ts <adminUrl> <tenantId> <dateFrom> <dateTo> <nowIso>
// Read-only: the transaction is rolled back. The fixed clock keeps the export log out (deterministic folder minute).
import { Client } from 'pg';
import { exportOpenFormat131 } from '../../src/ring1/open-format-131.js';

const [url, tenantId, dateFrom, dateTo, nowIso] = process.argv.slice(2) as [string, string, string, string, string];
const c = new Client({ connectionString: url });
await c.connect();
try {
  await c.query('BEGIN');
  await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
  const exp = await exportOpenFormat131(c, {
    tenantId, dateFrom, dateTo, includeDocuments: true, allowSelfUseZeroCert: true,
    now: new Date(nowIso), primaryId15Override: '900000000000001',
  });
  process.stdout.write(JSON.stringify({
    tz: process.env.TZ ?? '',
    hostOffsetMin: new Date(`${dateFrom}T00:00:00`).getTimezoneOffset(),
    ini: exp.iniTxt.toString('base64'),
    bkmv: exp.bkmvdataTxt.toString('base64'),
    exportPath: exp.exportPath,
    exportDirTimestamp: exp.exportDirTimestamp,
    exportLog: exp.exportLog.status,
    completion: exp.completionReport.text,
    docSummary: exp.documentsSummaryReport.text,
  }));
} finally {
  await c.query('ROLLBACK').catch(() => undefined);
  await c.end();
}
