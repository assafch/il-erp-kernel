// Bug hunt 2026-12-12 round 8. Synthetic data only.
//   BH-145 exportOpenFormat131 checked only the order of dateFrom / dateTo and that they are not in the future, by
//          string compare. A string that is not a real calendar date in YYYY-MM-DD form (month 00, day 32, 2026-02-30,
//          'abc', a longer string) passed those checks and reached `$n::date`, so the caller got a raw PostgreSQL error
//          (SQLSTATE 22008 / 22007), not a named refusal. Rule: a refusal has a named code, never a raw database error;
//          1.31 spec research/03-gov-specs/01 section 1.3 and fields 1024-1025 (the export period). Fix: both strings
//          are checked before any query and before the folder-minute reserve step: exact shape YYYY-MM-DD (ASCII
//          digits) and a real calendar date (UTC round trip, years 0001-9999). Refusal: OF131_INVALID_DATE, naming
//          the field. The range and future checks keep their codes.
//   (unfiled note, same class) runPcn874PreFlight threw a raw RangeError ('Invalid time value') for a report period
//          such as 'abc' or six full-width digits, while other malformed strings gave the PERIOD_FORMAT finding. Fix:
//          every string that is not six ASCII digits with month 01-12 gives the PERIOD_FORMAT finding.
// Client path: the gateway DB login, an authenticated request (owner API key), SET LOCAL ROLE to a tier role.
// Every test builds its own inputs; clocks are injected (no dependence on the run clock or the session time zone).
import crypto from 'node:crypto';
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { exportOpenFormat131 } from '../../src/ring1/open-format-131.js';
import { runPcn874PreFlight } from '../../src/ring1/pcn874.js';
import { ilId } from '../helpers/il-id.js';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase, gatewayDbUrl } from '../ring1/db-harness.js';
import { type Ring2TenantFixture, seedRing2Tenant } from '../ring2/db-harness.js';
import { createApiKey } from '../layer5/l5-harness.js';

const DB = 'il_erp_bh145_of131_date_r8';
const NOW = new Date('2026-12-12T08:00:00Z');
const sha = (s: string) => crypto.createHash('sha256').update(s).digest();

let t: Ring2TenantFixture;
let ownerKey: { id: string; token: string };

/** one authenticated gateway request of the owner key, as `role`; committed (a refusal is caught inside fn) */
async function asClient<X>(role: 'il_erp_tier1_ro' | 'il_erp_tier3_post', fn: (c: Client) => Promise<X>): Promise<X> {
  const c = new Client({ connectionString: gatewayDbUrl(DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    const prefix = ownerKey.token.slice(0, ownerKey.token.lastIndexOf('_'));
    const auth = await c.query<{ api_key_id: string }>('SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)', [prefix, sha(ownerKey.token)]);
    await c.query(`SELECT * FROM ledger.begin_request('API_KEY',$1,$2,'REST',NULL,NULL,'127.0.0.1'::inet)`,
      [auth.rows[0]!.api_key_id, crypto.randomUUID()]);
    await c.query(`SET LOCAL ROLE ${role}`);
    const out = await fn(c);
    await c.query('COMMIT');
    return out;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    await c.end();
  }
}

async function logRows(): Promise<number> {
  const c = new Client({ connectionString: adminDbUrl(DB) });
  await c.connect();
  try {
    return Number((await c.query<{ n: number }>(`SELECT count(*)::int AS n FROM ledger.open_format_export_log`)).rows[0]!.n);
  } finally {
    await c.end();
  }
}

/** the export of [dateFrom, dateTo] with the folder-minute reserve step on; the refusal (if any) and a probe query after it */
const tryExport = (dateFrom: string, dateTo: string) => asClient('il_erp_tier1_ro', async (c) => {
  let err: (Error & { code?: string }) | null = null;
  let ok = false;
  try {
    await exportOpenFormat131(c, {
      tenantId: t.tenantId, dateFrom, dateTo, now: NOW, reserveExportMinute: true, allowSelfUseZeroCert: true,
      primaryId15Override: '100000000000145',
    });
    ok = true;
  } catch (e) {
    err = e as Error & { code?: string };
  }
  // the transaction is still usable: no SQL statement failed inside it
  const probe = (await c.query<{ one: number }>('SELECT 1 AS one')).rows[0]!.one;
  return { ok, err, probe };
});

describe('BH-145: named refusal of a malformed 1.31 export date; PCN874 pre-flight PERIOD_FORMAT (PG16)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    t = await seedRing2Tenant(DB, {
      environment: 'LIVE', vatId: ilId('51014501'), deductionsFileNo: ilId('91014502'), legalName: 'חברה סינתטית תאריכים בע"מ',
    });
    const admin = new Client({ connectionString: adminDbUrl(DB) });
    await admin.connect();
    try {
      await admin.query('BEGIN');
      await admin.query('SET LOCAL ROLE il_erp_owner');
      await admin.query(`UPDATE ledger.software_release_metadata SET developer_vat_id = $1 WHERE id = true`, [ilId('51014501')]);
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }
    ownerKey = await createApiKey(DB, { tenantId: t.tenantId, env: 'LIVE' }, t.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST', channels: ['REST'] });
  }, 180_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  const MALFORMED = [
    '2026-00-01', '2026-13-01', '2026-01-00', '2026-01-32', '2026-02-30', '2026-04-31', '2025-02-29', '0000-01-01',
    'abc', '', '2026-1-01', '2026-01-1', '20260101', '2026/01/01', '2026-01-01T00:00:00', '2026-01-01 ', ' 2026-01-01',
    '2026-01-01\n', '２０２６-０１-０１', '+2026-01-01', '2026-01-01x', '2026-01-01\u0000',
  ];

  it('the repro: dateFrom 2026-00-01, dateTo 2026-00-31 (tier1_ro) is OF131_INVALID_DATE, no raw database error, no reserve row', async () => {
    const before = await logRows();
    const r = await tryExport('2026-00-01', '2026-00-31');
    expect(r.ok).toBe(false);
    expect(r.err!.code).toBeUndefined();
    expect(r.err!.message).toMatch(/^OF131_INVALID_DATE: dateFrom \("2026-00-01"\) is not a real calendar date in YYYY-MM-DD form/);
    expect(r.probe).toBe(1);
    expect(await logRows()).toBe(before);
  });

  it('every malformed dateFrom and dateTo is OF131_INVALID_DATE naming the field; nothing reaches the database', async () => {
    const before = await logRows();
    const seen: string[] = [];
    for (const bad of MALFORMED) {
      for (const field of ['dateFrom', 'dateTo'] as const) {
        const r = field === 'dateFrom' ? await tryExport(bad, '2026-05-31') : await tryExport('2026-05-01', bad);
        expect(r.ok, `${field}=${JSON.stringify(bad)}`).toBe(false);
        expect(r.err!.code, `${field}=${JSON.stringify(bad)}: ${r.err!.message}`).toBeUndefined();
        expect(r.err!.message.startsWith(`OF131_INVALID_DATE: ${field} (${JSON.stringify(bad)}) `), `${field}=${JSON.stringify(bad)}: ${r.err!.message}`)
          .toBe(true);
        expect(r.probe).toBe(1);
        seen.push(`${field}=${bad}`);
      }
    }
    expect(seen).toHaveLength(MALFORMED.length * 2);
    expect(await logRows()).toBe(before);
    // a value that is not a string at all (an untyped caller) is refused the same way
    const nonString = await tryExport(20260501 as unknown as string, '2026-05-31');
    expect(nonString.err!.message).toMatch(/^OF131_INVALID_DATE: dateFrom \(20260501\) /);
    expect(await logRows()).toBe(before);
  });

  it('valid ranges still export (leap day, first and last day); range and future checks keep their codes', async () => {
    const before = await logRows();
    for (const [a, b] of [['2024-02-29', '2026-05-31'], ['2026-01-01', '2026-12-12'], ['2026-12-12', '2026-12-12']] as const) {
      const r = await tryExport(a, b);
      expect(r.err, `${a}..${b}`).toBeNull();
      expect(r.ok).toBe(true);
    }
    expect(await logRows()).toBe(before + 3);
    const range = await tryExport('2026-05-31', '2026-05-01');
    expect(range.err!.message).toMatch(/^OF131_INVALID_DATE_RANGE: dateFrom \(2026-05-31\) > dateTo \(2026-05-01\)/);
    const future = await tryExport('2026-12-01', '2026-12-13');
    expect(future.err!.message).toMatch(/^OF131_FUTURE_DATE_FORBIDDEN: /);
    expect(await logRows()).toBe(before + 3);
  });

  // Before the fix 'abc' and non-ASCII digits threw a RangeError, 999913 / 999999 a raw 22009 and a NUL byte a raw 22021;
  // '', '2026-5', '202613' and the other strings returned PERIOD_FORMAT and PCN874_NOT_A_REPORT_PERIOD. Every malformed
  // string now returns the PERIOD_FORMAT finding alone, and no query runs with it.
  it('runPcn874PreFlight: every period that is not six ASCII digits with month 01-12 gives the PERIOD_FORMAT finding, no throw', async () => {
    const BAD = ['abc', '２０２６０５', '٢٠٢٦٠٥', '20260５', '', '2026-5', '20265', '2026051', '202613', '202600', '999913', '999999', '000000',
      '2026 05', '202605\n', ' 202605', 'abc\u0000', '202605\u0000'];
    const out = await asClient('il_erp_tier3_post', async (c) => {
      const rows: { p: string; err: string | null; passed?: boolean; codes?: string[]; msg?: string }[] = [];
      for (const p of BAD) {
        await c.query('SAVEPOINT p');
        try {
          const r = await runPcn874PreFlight(c, { tenantId: t.tenantId, vatReportPeriod: p, now: NOW });
          rows.push({ p, err: null, passed: r.passed, codes: r.findings.map((f) => f.errorCode), msg: r.findings[0]?.message });
          await c.query('RELEASE SAVEPOINT p');
        } catch (e) {
          rows.push({ p, err: `${(e as Error).name} ${(e as { code?: string }).code ?? ''}: ${(e as Error).message}` });
          await c.query('ROLLBACK TO SAVEPOINT p');
        }
      }
      const good = await runPcn874PreFlight(c, { tenantId: t.tenantId, vatReportPeriod: '202605', now: NOW });
      return { rows, good: good.findings.map((f) => f.errorCode) };
    });
    for (const r of out.rows) {
      expect(r.err, JSON.stringify(r.p)).toBeNull();
      expect(r.passed, JSON.stringify(r.p)).toBe(false);
      expect(r.codes, JSON.stringify(r.p)).toEqual(['PERIOD_FORMAT']);
      expect(r.msg).toBe(`PERIOD_FORMAT: report period '${r.p}' is not YYYYMM (spec 02 §3.1 field 3, §6.1 errors 111-114)`);
    }
    expect(out.good).not.toContain('PERIOD_FORMAT');
  });
});
