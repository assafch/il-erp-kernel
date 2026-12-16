// Bug hunt 2026-12-12 round 7 (statutory files). Synthetic data only.
//   BH-132 a BIMONTHLY tenant reports May and June in 202606. generatePcn874 for 202605 returned a 145-byte nil file
//          (gate OK, notForTransmission false), validatePcn874 said valid and runPcn874PreFlight passed; the May sale is in
//          the 202606 file. The same nil file came for any month that no fiscal period of the tenant reports in.
//          Rule: spec 02 §3.1 field 3 (a bimonthly dealer reports on the even month), §6.1 errors 151 and 152; BH-85 (a
//          file that SHAAM rejects never leaves the generator as a clean file). Fix: the generator refuses
//          (PCN874_NOT_A_REPORT_PERIOD, naming the report period that holds the month) and the pre-flight reports it.
//   BH-133 a period more than 8 years before the current Israeli month generated with notForTransmission false and the
//          pre-flight passed, while validatePcn874 rejected the file (PERIOD_OLDER_THAN_8_YEARS). Rule: spec 02 §6.1
//          errors 111-114, pre-flight column. Fix: the archive re-print stays, but it is notForTransmission with the
//          reason PERIOD_OLDER_THAN_8_YEARS; the pre-flight reports the period (old or future) and does not pass.
//   BH-131 (and the export side of BH-135) exportOpenFormat131 threw a raw RangeError from fmtSignedScaled when a value
//          did not fit its field (B110[1415]: two entries of one account, each inside the bound, sum above it). Rule:
//          spec 01 §4 field widths; BH-123 (a named refusal, never a raw overflow). Fix: OPEN_FORMAT_131_FIELD_OVERFLOW
//          names the record type, the field number and the account / document / item; no file and no reserved folder
//          minute is left behind; fmtSignedScaled stays strict.
// Every test builds its own inputs; clocks are injected (no dependence on the run clock or the session time zone).
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { fmtSignedScaled } from '../../src/ring1/encoding.js';
import {
  buildM100Record, exportOpenFormat131, OpenFormat131FieldError, validateOpenFormat131,
} from '../../src/ring1/open-format-131.js';
import { generatePcn874, Pcn874RefusedError, runPcn874PreFlight, validatePcn874 } from '../../src/ring1/pcn874.js';
import { ilId } from '../helpers/il-id.js';
import { createDraftJE } from '../ring1/db-harness.js';
import {
  adminDbUrl, createFreshTestDatabase, dropTestDatabase, type Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx,
} from '../ring2/db-harness.js';

const DB = 'il_erp_bh131_133_statutory_r7';
const NOW = new Date('2026-12-12T08:00:00Z');

/** runs fn in a tier3 transaction of tenant t that is always rolled back */
async function rolledBack<X>(t: Ring2TenantFixture, fn: (c: Client) => Promise<X>): Promise<X> {
  const ROLLBACK = new Error('rollback');
  let out: X | undefined;
  await withRing2RoleTx(DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
    out = await fn(c);
    throw ROLLBACK;
  }).catch((e) => { if (e !== ROLLBACK) throw e; });
  return out as X;
}

async function refusal(p: Promise<unknown>): Promise<Error> {
  try {
    await p;
  } catch (e) {
    return e as Error;
  }
  throw new Error('expected a refusal, got a result');
}

describe('BH-131, BH-132, BH-133: statutory generators (PG16)', () => {
  let bim: Ring2TenantFixture;
  let live: Ring2TenantFixture;

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    bim = await seedRing2Tenant(DB, {
      environment: 'LIVE', vatId: ilId('51013201'), deductionsFileNo: ilId('91013202'),
      legalName: 'חברה סינתטית דו חודשית בע"מ', vatFilingFrequency: 'BIMONTHLY',
    });
    // one LIVE tenant per database (uq_v1_single_live_tenant): the 1.31 cases use the same tenant (self-use deployment)
    live = bim;
    const admin = new Client({ connectionString: adminDbUrl(DB) });
    await admin.connect();
    try {
      await admin.query('BEGIN');
      await admin.query('SET LOCAL ROLE il_erp_owner');
      await admin.query(`UPDATE ledger.software_release_metadata SET developer_vat_id = $1 WHERE id = true`, [ilId('51013201')]);
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }
    // two finalized 305 sales of the bimonthly tenant: 10 May (fiscal period 5) and 10 June (fiscal period 6)
    for (const [date, m, net] of [['2026-05-10', 5, 10_000n], ['2026-06-10', 6, 20_000n]] as const) {
      await withRing2RoleTx(DB, 'il_erp_tier3_post', bim.tenantId, async (c) => {
        const vat = (net * 18n + 50n) / 100n;
        const id = (await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, is_reverse_charge, force_shaam_allocation,
             doc_date, posting_date, value_date, vat_period_id, amount_before_discount_agorot, doc_discount_agorot,
             rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
           VALUES ($1,'305',$2,'DRAFT',$3,false,false,$4,$4,$4,$5,$6,0,0,$6,$7,$8,0,$9) RETURNING id`,
          [bim.tenantId, bim.series['305'], bim.customers.b2b1, date, bim.periods2026[m], String(net), String(vat), String(net + vat), bim.ownerId],
        )).rows[0]!.id;
        await c.query(
          `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, line_doc_discount_alloc_agorot, vat_rule_id,
             vat_rate_bps_snapshot, line_vat_agorot)
           VALUES ($1,$2,1,'2','שורה סינתטית',10000,$3,0,$4,0,$5,1800,$6)`,
          [bim.tenantId, id, String(net * 10000n), String(net), bim.vatRules.output18, String(vat)],
        );
        const r = (await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [bim.tenantId, id, bim.ownerId])).rows[0]!;
        expect(r.final_status).toBe('FINALIZED');
      });
    }
    // two posted entries of one expense account, each 600,000,000,000.00 ILS (inside X9(12)v99), in May and June 2026:
    // the May..June B110[1415] total of the account (1,200,000,000,000.00 ILS) does not fit X9(12)v99. The credit sides go
    // to two different accounts, so the expense debit total is the only field that does not fit.
    for (const [date, m, credit] of [['2026-05-12', 5, 'accruedLiab'], ['2026-06-12', 6, 'bank']] as const) {
      await withRing2RoleTx(DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const je = await createDraftJE(c, {
          tenantId: live.tenantId, fyId: live.fy2026Id, fpId: live.periods2026[m]!, postingDate: date, createdBy: live.ownerId,
          lines: [
            { accountId: live.accounts.expense, side: 'DEBIT', amount: 60_000_000_000_000n },
            { accountId: live.accounts[credit], side: 'CREDIT', amount: 60_000_000_000_000n },
          ],
        });
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [live.tenantId, je.jeId, live.ownerId]);
      });
    }
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  }, 60_000);

  // ------------------------------------------------------------------------------------------------------------ BH-132
  it('BH-132: the odd month of a bimonthly tenant is refused and names its report period; the even month holds the sale', async () => {
    const r = await rolledBack(bim, async (c) => {
      const may = await refusal(generatePcn874(c, { tenantId: bim.tenantId, vatReportPeriod: '202605', now: NOW }));
      const mayPf = await runPcn874PreFlight(c, { tenantId: bim.tenantId, vatReportPeriod: '202605', now: NOW });
      const june = await generatePcn874(c, { tenantId: bim.tenantId, vatReportPeriod: '202606', now: NOW });
      const junePf = await runPcn874PreFlight(c, { tenantId: bim.tenantId, vatReportPeriod: '202606', now: NOW });
      const april = await generatePcn874(c, { tenantId: bim.tenantId, vatReportPeriod: '202604', now: NOW });
      return { may, mayPf, june, junePf, april };
    });
    expect(r.may).toBeInstanceOf(Pcn874RefusedError);
    expect((r.may as Pcn874RefusedError).code).toBe('PCN874_NOT_A_REPORT_PERIOD');
    expect(r.may.message).toMatch(
      /^PCN874_NOT_A_REPORT_PERIOD: 202605 is not a VAT report period of the tenant: the month 202605 is reported in the report period 202606 /);
    expect(r.mayPf.passed).toBe(false);
    expect(r.mayPf.findings.map((f) => f.errorCode)).toEqual(['PCN874_NOT_A_REPORT_PERIOD']);
    expect(r.mayPf.findings[0]!.message).toContain('reported in the report period 202606');
    // the even month: both sales, a clean file, a passing pre-flight
    expect(r.june.header.salesRecordsCount).toBe(2);
    expect(r.june.header.taxableSalesNis).toBe(300n);
    expect(r.june.notForTransmission).toBe(false);
    expect(r.june.notForTransmissionReasons).toEqual([]);
    expect(validatePcn874(r.june.fileBuffer, { now: NOW }).valid).toBe(true);
    expect(r.junePf.passed).toBe(true);
    // an even month without activity is a report period: its nil file stays a valid file
    expect(r.april.header.salesRecordsCount).toBe(0);
    expect(r.april.notForTransmission).toBe(false);
  });

  it('BH-132: a month in which no fiscal period of the tenant reports is refused (generator and pre-flight)', async () => {
    const r = await rolledBack(live, async (c) => {
      const out: Record<string, { gen: Error; pf: string[]; passed: boolean }> = {};
      for (const p of ['202412', '201812']) {
        out[p] = {
          gen: await refusal(generatePcn874(c, { tenantId: live.tenantId, vatReportPeriod: p, now: NOW })),
          ...(await runPcn874PreFlight(c, { tenantId: live.tenantId, vatReportPeriod: p, now: NOW }).then((x) => ({
            pf: x.findings.map((f) => f.errorCode), passed: x.passed,
          }))),
        };
      }
      // the tenant's own report periods still generate
      const nov = await generatePcn874(c, { tenantId: live.tenantId, vatReportPeriod: '202610', now: NOW });
      return { out, nov };
    });
    for (const p of ['202412', '201812']) {
      expect((r.out[p]!.gen as Pcn874RefusedError).code, p).toBe('PCN874_NOT_A_REPORT_PERIOD');
      expect(r.out[p]!.gen.message, p).toBe(
        `PCN874_NOT_A_REPORT_PERIOD: ${p} is not a VAT report period of the tenant: no fiscal period of the tenant reports in the month ${p} (spec 02 §3.1 field 3, §6.1 errors 151-152)`);
      expect(r.out[p]!.passed, p).toBe(false);
      expect(r.out[p]!.pf, p).toEqual(['PCN874_NOT_A_REPORT_PERIOD']);
    }
    expect(r.nov.notForTransmission).toBe(false);
  });

  // ------------------------------------------------------------------------------------------------------------ BH-133
  it('BH-133: a report period more than 8 years back is generated for the archive, marked notForTransmission; the pre-flight fails', async () => {
    // Israeli month 203406: 202606 is 96 months back (allowed). 2034-06-30 21:30 UTC is 1 July 2034 00:30 in Israel: 97
    // months back (more than 8 years).
    const at96 = new Date('2034-06-15T09:00:00Z');
    const at97 = new Date('2034-06-30T21:30:00Z');
    const r = await rolledBack(bim, async (c) => ({
      g96: await generatePcn874(c, { tenantId: bim.tenantId, vatReportPeriod: '202606', now: at96 }),
      pf96: await runPcn874PreFlight(c, { tenantId: bim.tenantId, vatReportPeriod: '202606', now: at96 }),
      g97: await generatePcn874(c, { tenantId: bim.tenantId, vatReportPeriod: '202606', now: at97 }),
      pf97: await runPcn874PreFlight(c, { tenantId: bim.tenantId, vatReportPeriod: '202606', now: at97 }),
    }));
    expect(r.g96.notForTransmission).toBe(false);
    expect(r.g96.notForTransmissionReasons).toEqual([]);
    expect(r.pf96.passed).toBe(true);
    expect(validatePcn874(r.g96.fileBuffer, { now: at96 }).valid).toBe(true);

    expect(r.g97.glGate.status).toBe('OK');
    expect(r.g97.notForTransmission).toBe(true);
    expect(r.g97.notForTransmissionReasons).toEqual(['PERIOD_OLDER_THAN_8_YEARS']);
    expect(r.g97.header.salesRecordsCount).toBe(2);
    expect(validatePcn874(r.g97.fileBuffer, { now: at97 }).findings.map((f) => f.code)).toEqual(['PERIOD_OLDER_THAN_8_YEARS']);
    // the archive file has the same detail lines as the file of the allowed clock (only O[5], the generation date, moves)
    const body = (b: Buffer) => b.toString('latin1').split('\r\n').slice(1).join('\r\n');
    expect(body(r.g97.fileBuffer)).toBe(body(r.g96.fileBuffer));
    expect(r.pf97.passed).toBe(false);
    expect(r.pf97.findings.map((f) => f.errorCode)).toEqual(['PERIOD_OLDER_THAN_8_YEARS']);
    expect(r.pf97.findings[0]!.message).toMatch(/^PERIOD_OLDER_THAN_8_YEARS: report period 202606 is more than 8 years \(96 months\) before the current Israeli month 203407/);
  });

  it('BH-133: the pre-flight reports a future period (the generator still refuses it before it reads the database)', async () => {
    const r = await rolledBack(bim, async (c) => ({
      pf: await runPcn874PreFlight(c, { tenantId: bim.tenantId, vatReportPeriod: '202612', now: new Date('2026-11-30T21:59:00Z') }),
      pfIl: await runPcn874PreFlight(c, { tenantId: bim.tenantId, vatReportPeriod: '202612', now: new Date('2026-11-30T22:30:00Z') }),
      gen: await refusal(generatePcn874(c, { tenantId: bim.tenantId, vatReportPeriod: '202612', now: new Date('2026-11-30T21:59:00Z') })),
    }));
    // 2026-11-30 21:59 UTC is 23:59 on 30 November in Israel: 202612 is in the future
    expect(r.pf.passed).toBe(false);
    expect(r.pf.findings.map((f) => f.errorCode)).toEqual(['PERIOD_FUTURE']);
    expect(r.gen.message).toMatch(/^PCN874_PERIOD_IN_FUTURE: report period 202612 is after the current Israeli month 202611/);
    // 2026-11-30 22:30 UTC is 1 December 00:30 in Israel: 202612 is the current month
    expect(r.pfIl.passed).toBe(true);
  });

  // ------------------------------------------------------------------------------------------------------------ BH-131
  it('BH-131: a B110 total that does not fit X9(12)v99 is a named refusal (record, field, account); each month alone exports', async () => {
    const accountNo = await rolledBack(live, async (c) =>
      (await c.query<{ account_no: string }>(`SELECT account_no FROM ledger.gl_accounts WHERE id = $1`, [live.accounts.expense])).rows[0]!.account_no);
    const run = (dateFrom: string, dateTo: string, reserve: boolean) => rolledBack(live, async (c) => {
      const logBefore = Number((await c.query<{ n: number }>(`SELECT count(*)::int AS n FROM ledger.open_format_export_log`)).rows[0]!.n);
      try {
        const exp = await exportOpenFormat131(c, {
          tenantId: live.tenantId, dateFrom, dateTo, includeDocuments: true, now: NOW, reserveExportMinute: reserve,
          allowSelfUseZeroCert: true, primaryId15Override: '100000000000001',
        });
        const logAfter = Number((await c.query<{ n: number }>(`SELECT count(*)::int AS n FROM ledger.open_format_export_log`)).rows[0]!.n);
        return { exp, err: null as Error | null, logRows: logAfter - logBefore };
      } catch (e) {
        const logAfter = Number((await c.query<{ n: number }>(`SELECT count(*)::int AS n FROM ledger.open_format_export_log`)).rows[0]!.n);
        return { exp: null, err: e as Error, logRows: logAfter - logBefore };
      }
    });

    for (const [a, b] of [['2026-05-01', '2026-05-31'], ['2026-06-01', '2026-06-30']] as const) {
      const one = await run(a, b, false);
      expect(one.err, `${a}..${b}`).toBeNull();
      expect(validateOpenFormat131(one.exp!.iniTxt, one.exp!.bkmvdataTxt, { now: NOW }).errors.filter((e) => /1415|overflow/i.test(e))).toEqual([]);
    }
    // in this session an export that succeeds does reserve its folder minute (so the 0 below is a real check)
    const reserved = await run('2026-05-01', '2026-05-31', true);
    expect(reserved.err).toBeNull();
    expect(reserved.exp!.exportLog.status).toBe('RESERVED');
    expect(reserved.logRows).toBe(1);
    for (const reserve of [false, true]) {
      const both = await run('2026-05-01', '2026-06-30', reserve);
      expect(both.err, `reserve=${reserve}`).toBeInstanceOf(OpenFormat131FieldError);
      const fe = both.err as OpenFormat131FieldError;
      expect(fe.code).toBe('OPEN_FORMAT_131_FIELD_OVERFLOW');
      expect(fe.recordType).toBe('B110');
      expect(fe.fieldNo).toBe(1415);
      expect(fe.recordKey).toBe(`account ${accountNo}`);
      expect(fe.message).toMatch(new RegExp(`^OPEN_FORMAT_131_FIELD_OVERFLOW: B110\\[1415\\] of account ${accountNo}: `));
      // no reserved folder minute is left behind by a refused export
      expect(both.logRows, `reserve=${reserve}`).toBe(0);
    }
  });

  it('BH-131 / BH-135: an M100 quantity or unit cost that does not fit its field is a named refusal; the formatter stays strict', async () => {
    const item = {
      catalogSku: 'ZZ-SKU-1', itemName: 'פריט סינתטי', uomName: 'יחידה', openingQtyScaled2: 0n, totalInQtyScaled2: 0n,
      totalOutQtyScaled2: 0n, unitCostAgorot: 0n,
    };
    // the largest values that fit still build a 298-byte record
    expect(buildM100Record(1, ilId('51013201'), { ...item, openingQtyScaled2: 99_999_999_999n, unitCostAgorot: 9_999_999_999n }).length).toBe(298);
    const cases: Array<[Partial<typeof item>, number]> = [
      [{ openingQtyScaled2: 100_000_000_000n }, 1460],
      [{ openingQtyScaled2: -100_000_000_000n }, 1460],
      [{ totalInQtyScaled2: 100_000_000_000n }, 1461],
      [{ totalOutQtyScaled2: 100_000_000_000n }, 1462],
      [{ unitCostAgorot: 10_000_000_000n }, 1463],
    ];
    for (const [over, field] of cases) {
      let err: unknown = null;
      try {
        buildM100Record(1, ilId('51013201'), { ...item, ...over });
      } catch (e) {
        err = e;
      }
      expect(err, String(field)).toBeInstanceOf(OpenFormat131FieldError);
      expect((err as OpenFormat131FieldError).code).toBe('OPEN_FORMAT_131_FIELD_OVERFLOW');
      expect((err as Error).message).toMatch(new RegExp(`^OPEN_FORMAT_131_FIELD_OVERFLOW: M100\\[${field}\\] of item ZZ-SKU-1: `));
    }
    // the export path: the same refusal through inventoryItems, no file
    const r = await rolledBack(live, async (c) => refusal(exportOpenFormat131(c, {
      tenantId: live.tenantId, dateFrom: '2026-05-01', dateTo: '2026-05-31', includeDocuments: true, now: NOW,
      allowSelfUseZeroCert: true, primaryId15Override: '100000000000002',
      inventoryItems: [{ ...item, totalInQtyScaled2: 100_000_000_000n }],
    })));
    expect(r).toBeInstanceOf(OpenFormat131FieldError);
    expect(r.message).toMatch(/^OPEN_FORMAT_131_FIELD_OVERFLOW: M100\[1461\] of item ZZ-SKU-1: /);
    // fmtSignedScaled never truncates or wraps
    expect(() => fmtSignedScaled(100_000_000_000_000n, 12, 2)).toThrow(RangeError);
    expect(fmtSignedScaled(99_999_999_999_999n, 12, 2).toString('ascii')).toBe('+99999999999999');
    expect(fmtSignedScaled(-99_999_999_999_999n, 12, 2).toString('ascii')).toBe('-99999999999999');
  });
});
