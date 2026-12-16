// BH-08: validatePcn874() and runPcn874PreFlight() must apply the spec 02 §6.2 detail rules
// (201/202/204 counterparty id, 205 ref number, 210/211 numeric amounts, 212 VAT ceiling by date, 214 duplicate line)
// and report every error with its code and line. Synthetic data only.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createDraftJE,
  createFreshTestDatabase,
  dropTestDatabase,
  seedSyntheticTenant,
  TenantFixture,
  withRoleTx,
} from '../ring1/db-harness.js';
import { generatePcn874, runPcn874PreFlight, statutoryVatRateBpsOn, validatePcn874 } from '../../src/ring1/pcn874.js';

const z = (v: number | string, w: number) => String(v).padStart(w, '0');
const DEALER = '510000011'; // synthetic, valid check digit
const CP_A = '510000029'; // synthetic, valid check digit
const CP_B = '510000037'; // synthetic, valid check digit

const SALES = new Set(['S', 'L', 'M', 'Y', 'I']);

/** One 60-byte detail line. */
function det(tx: string, cp: string, date: string, ref: string | number, vat: number | string, sign: '+' | '-', net: number | string, alloc = 0): string {
  const line =
    tx + cp + date + '0000' + (typeof ref === 'number' ? z(ref, 9) : ref) +
    (typeof vat === 'number' ? z(vat, 9) : vat) + sign + (typeof net === 'number' ? z(net, 10) : net) + z(alloc, 9);
  expect(line.length).toBe(60);
  return line;
}

/** A file whose O header and X footer agree with its detail lines, so only the detail rules can fail. */
function file(details: string[], period = '202606'): Buffer {
  let taxSales = 0n, taxSalesVat = 0n, exempt = 0n, inVat = 0n, salesCnt = 0, inCnt = 0;
  for (const d of details) {
    const tx = d[0]!;
    const sgn = d[40] === '-' ? -1n : 1n;
    const vat = /^[0-9]{9}$/.test(d.slice(31, 40)) ? BigInt(d.slice(31, 40)) : 0n;
    const net = /^[0-9]{10}$/.test(d.slice(41, 51)) ? BigInt(d.slice(41, 51)) : 0n;
    if (SALES.has(tx)) {
      salesCnt += 1;
      if (vat !== 0n) { taxSales += sgn * net; taxSalesVat += sgn * vat; } else { exempt += sgn * net; }
    } else {
      inCnt += 1;
      inVat += sgn * vat;
    }
  }
  const netVat = taxSalesVat - inVat;
  const O = 'O' + DEALER + period + '1' + '20260701' + '+' + z(String(taxSales), 11) + '+' + z(String(taxSalesVat), 9) +
    '+' + z(0, 11) + '+' + z(0, 9) + z(salesCnt, 9) + '+' + z(String(exempt), 11) + '+' + z(String(inVat), 9) +
    '+' + z(0, 9) + z(inCnt, 9) + (netVat < 0n ? '-' : '+') + z(String(netVat < 0n ? -netVat : netVat), 11);
  expect(O.length).toBe(131);
  return Buffer.from([O, ...details, 'X' + DEALER].join('\r\n') + '\r\n', 'ascii');
}

const codesAt = (r: ReturnType<typeof validatePcn874>) => r.findings.map((f) => `${f.code}@${f.line}`).sort();

describe('BH-08 PCN874 detail rules of spec 02 §6.2 (validator, synthetic bytes)', () => {
  it('the BLIND-VAT synthetic file (zero ids on S/T, VAT above net x 18%, a duplicate T) is invalid with coded findings', () => {
    const r = validatePcn874(
      file([
        det('S', '000000000', '20260210', 1001, 18, '+', 100),
        det('T', '000000000', '20260211', 2002, 500, '+', 100),
        det('T', '000000000', '20260211', 2002, 500, '+', 100),
      ], '202602')
    );
    expect(r.valid).toBe(false);
    expect(codesAt(r)).toEqual(['202@2', '202@3', '202@4', '212@3', '212@4', '214@4'].sort());
    expect(r.errors).toHaveLength(r.findings.length);
    expect(r.findings.every((f) => f.message.startsWith(`Error ${f.code}`))).toBe(true);
  });

  it('201 / 202 / 204 apply to every code that carries a real VAT id; L, K, Y and R keep their own id rules', () => {
    const bad = validatePcn874(
      file([
        det('S', '51000002X', '20260605', 11, 18, '+', 100), // 201 not numeric
        det('M', '000000000', '20260605', 12, 18, '+', 100), // 202
        det('I', '510000028', '20260605', 13, 18, '+', 100), // 204 check digit
        det('C', '510000028', '20260605', 14, 18, '+', 100), // 204
        det('P', '000000000', '20260605', 15, 16, '+', 100), // 202
        det('H', '510000028', '20260605', 16, 18, '+', 100), // 204
      ])
    );
    // 215: the C line has no matching M line (existing rule, still reported)
    expect(codesAt(bad)).toEqual(['201@2', '202@3', '204@4', '204@5', '202@6', '204@7', '215@null'].sort());

    const good = validatePcn874(
      file([
        det('S', CP_A, '20260605', 21, 18, '+', 100),
        det('L', '000000000', '20260630', 25, 90, '+', 500), // L: zeros + a count in field 5
        det('Y', '999999999', '20260605', 22, 0, '+', 800), // Y: export without declaration
        det('Y', '000000000', '20260606', 23, 0, '+', 800), // Y: note D zeros
        det('R', '612345674', '20260619', '000000000', 90, '+', 500), // R: declaration, ref zero
        det('K', '000000000', '20260620', 5, 36, '+', 200), // K: zeros + count
        det('T', CP_B, '20260616', 24, 18, '+', 100),
        det('H', CP_B, '20260622', '000000000', 9, '+', 50), // H: ref may be zero (§4.2)
      ])
    );
    expect(good.errors).toEqual([]);
    expect(good.valid).toBe(true);
  });

  it('205: the invoice number may not be zero or non-numeric (R keeps zero; H may be zero)', () => {
    const r = validatePcn874(
      file([
        det('S', CP_A, '20260605', 0, 18, '+', 100),
        det('T', CP_B, '20260605', '00000A123', 18, '+', 100),
        det('L', '000000000', '20260630', 0, 18, '+', 100),
      ])
    );
    expect(codesAt(r)).toEqual(['205@2', '205@3', '205@4'].sort());
  });

  it('212: VAT ceiling is net x the statutory rate of the line date (+1 NIS); credits keep the rate of their invoice', () => {
    expect(statutoryVatRateBpsOn('20241231')).toBe(1700n);
    expect(statutoryVatRateBpsOn('20250101')).toBe(1800n);

    const r = validatePcn874(
      file([
        det('S', CP_A, '20241215', 31, 18000, '+', 100000), // 18% in 2024 -> above 17% ceiling
        det('S', CP_A, '20241216', 32, 17000, '+', 100000), // 17% in 2024 -> ok
        det('S', CP_A, '20250105', 33, 18000, '+', 100000), // 18% in 2025 -> ok
        det('S', CP_A, '20250106', 34, 18002, '+', 100000), // 2 NIS above -> 212
        det('S', CP_A, '20250107', 35, 18001, '+', 100000), // 1 NIS rounding room -> ok
        det('S', CP_A, '20260606', 36, 1700, '-', 10000), // 2026 credit of a 2024 (17%) invoice -> ok
        det('T', CP_B, '20260616', 37, 1200, '+', 10000), // Reg 18 2/3 deduction -> lower VAT is legal
        det('S', CP_A, '20160110', 38, 1800, '-', 10000), // 2016 credit of an 18% (2015) invoice -> ok
      ])
    );
    expect(codesAt(r)).toEqual(['212@2', '212@5']);
  });

  it('214: a repeated line is a duplicate; a cancellation (same line, sign -) and L consolidations are not', () => {
    const line = det('T', CP_B, '20260611', 2002, 18, '+', 100);
    const r = validatePcn874(
      file([
        line,
        det('T', CP_B, '20260611', 2002, 18, '-', 100), // correction step 1 (§4.3 item 3)
        det('L', '000000000', '20260630', 3, 9, '+', 50),
        det('L', '000000000', '20260630', 3, 9, '+', 50),
        line,
      ])
    );
    expect(codesAt(r)).toEqual(['214@6']);
    expect(r.findings[0]!.message).toContain('duplicates detail line 2');
  });

  it('210 / 211: non-numeric amounts are coded errors, not a crash', () => {
    const r = validatePcn874(file([det('S', CP_A, '20260605', 41, '0000001X8', '+', 'ABCDEFGHIJ')]));
    expect(r.valid).toBe(false);
    expect(r.findings.map((f) => f.code)).toEqual(expect.arrayContaining(['210', '211']));
  });

  it('counts every error: no cap hides errors', () => {
    const lines = Array.from({ length: 40 }, (_, i) => det('T', '000000000', '20260611', 5000 + i, 18, '+', 100));
    const r = validatePcn874(file(lines));
    expect(r.findings.filter((f) => f.code === '202')).toHaveLength(40);
    expect(r.errors).toHaveLength(40);
  });
});

const TEST_DB = 'bh_fix_2_r1_bh08_pcn874';

describe('BH-08 runPcn874PreFlight applies the same detail rules to the lines the generator writes (PG16)', () => {
  let t: TenantFixture;

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedSyntheticTenant(TEST_DB, { environment: 'LIVE', vatId: DEALER, legalName: 'חברה סינתטית לבדיקה בע"מ' });
  });
  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('S with id 000000000, T with VAT above net x 18% and two identical T lines block the pre-flight with 202/212/214', async () => {
    const fp = t.periods2026[6]!;
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      // GL and facts agree, so only the detail rules can fail.
      const sale = async (cp: string, ref: string, base: bigint, vat: bigint) => {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp, postingDate: '2026-06-05', createdBy: t.ownerId,
          entryMode: 'SALES_INVOICE',
          lines: [
            { accountId: t.accounts.arCustomer, side: 'DEBIT', amount: base + vat },
            { accountId: t.accounts.revenue, side: 'CREDIT', amount: base },
            { accountId: t.accounts.vatOutput, side: 'CREDIT', amount: vat },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'S',$6,'2026-06-05','2026-06-05',$7,$8,$9,$9,0,1800,1,1)`,
          [t.tenantId, je.jeId, je.lineIds[2], fp, t.vatRules.output18, cp, ref, base, vat]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      };
      const purchase = async (ref: string, base: bigint, vat: bigint) => {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp, postingDate: '2026-06-11', createdBy: t.ownerId,
          entryMode: 'SUPPLIER_INVOICE',
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: base },
            { accountId: t.accounts.vatInputOther, side: 'DEBIT', amount: vat },
            { accountId: t.accounts.apSupplier, side: 'CREDIT', amount: base + vat },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'T','OTHER',$6,'2026-06-11','2026-06-11',$7,$8,$9,$9,0,1800,1,1)`,
          [t.tenantId, je.jeId, je.lineIds[1], fp, t.vatRules.input18Full, CP_B, ref, base, vat]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      };

      await sale(CP_A, 'OK-1', 10000n, 1800n); // clean line
      await sale('000000000', 'ZERO-1', 10000n, 1800n); // 202
      await purchase('HIGH-1', 10000n, 5000n); // 212: 50 NIS VAT on 100 NIS net
      await purchase('DUP-1', 10000n, 1800n); // 214 (twice, two separate entries)
      await purchase('DUP-1', 10000n, 1800n);
    });

    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const pf = await runPcn874PreFlight(c, {
        tenantId: t.tenantId,
        vatReportPeriod: '202606',
        validCustomsDeclarations: new Map(),
      });
      expect(pf.passed).toBe(false);
      const codes = pf.findings.filter((f) => f.severity === 'ERROR').map((f) => f.errorCode).sort();
      expect(codes).toEqual(['202', '212', '214', 'BELOW_98_PCT']);
      for (const f of pf.findings.filter((x) => ['202', '212', '214'].includes(x.errorCode))) {
        expect(f.line).toBeGreaterThanOrEqual(2);
        expect(f.factId).toMatch(/^[0-9a-f-]{36}$/);
        expect(f.message).toMatch(new RegExp(`^Error ${f.errorCode}: detail line ${f.line} `));
      }
      // the input lines with an error count as invalid input VAT (validity ratio)
      expect(pf.invalidInputVatAgorot).toBe(5000n + 1800n);

      // the generator's file shows the same codes on the same lines
      const gen = await generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202606' });
      const v = validatePcn874(gen.fileBuffer);
      expect(v.valid).toBe(false);
      const fileCodes = v.findings.map((f) => `${f.code}@${f.line}`).sort();
      const pfCodes = pf.findings
        .filter((f) => ['202', '212', '214'].includes(f.errorCode))
        .map((f) => `${f.errorCode}@${f.line}`)
        .sort();
      expect(fileCodes).toEqual(pfCodes);
    });
  });
});
