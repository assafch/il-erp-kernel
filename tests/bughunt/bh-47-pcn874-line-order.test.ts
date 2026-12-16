// BH-47: generatePcn874() orders the detail lines by data (type, date, reference, counterparty, VAT, net, further
// stored keys) and uses the fact id (UUID v7, random bits) only as the last tie-break. The same facts, inserted in a
// different order into two databases, give byte-equal files. Synthetic data only.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createDraftJE,
  createFreshTestDatabase,
  dropTestDatabase,
  seedSyntheticTenant,
  TenantFixture,
  withRoleTx,
} from '../ring1/db-harness.js';
import { generatePcn874, runPcn874PreFlight } from '../../src/ring1/pcn874.js';

const DEALER = '510000011'; // synthetic, valid check digit
const CP_A = '510000029'; // synthetic, valid check digit
const CP_B = '510000037'; // synthetic, valid check digit
const NOW = new Date('2026-07-10T08:00:00Z');

type Fact = { base: bigint; vat: bigint; cat?: 'OTHER' | 'EQUIPMENT' };
/** One journal entry (one invoice) with one or more VAT facts of the same type, counterparty, date and reference. */
type Invoice = { tx: 'S' | 'T'; cp: string; date: string; ref: string; facts: Fact[] };

// Many lines share type and date; two multi-line invoices; two entries with the same reference, counterparty and
// date whose first facts tie on every data key but whose totals differ; one exact duplicate pair.
const INVOICES: Invoice[] = [
  { tx: 'S', cp: CP_A, date: '2026-06-05', ref: '1003', facts: [{ base: 10000n, vat: 1800n }] },
  { tx: 'S', cp: CP_B, date: '2026-06-05', ref: '1001', facts: [{ base: 20000n, vat: 3600n }] },
  { tx: 'S', cp: CP_A, date: '2026-06-05', ref: '1002', facts: [{ base: 5000n, vat: 900n }] },
  { tx: 'S', cp: CP_A, date: '2026-06-05', ref: '1001', facts: [{ base: 7000n, vat: 1260n }] },
  { tx: 'S', cp: CP_B, date: '2026-06-07', ref: '1010', facts: [{ base: 10000n, vat: 1800n }, { base: 2500n, vat: 450n }] },
  { tx: 'T', cp: CP_B, date: '2026-06-11', ref: '2001', facts: [{ base: 10000n, vat: 1800n, cat: 'OTHER' }] },
  { tx: 'T', cp: CP_A, date: '2026-06-11', ref: '2001', facts: [{ base: 30000n, vat: 5400n, cat: 'EQUIPMENT' }] },
  // the smallest fact of both entries ties on every data key, so only the line sort (not the SQL order) fixes them
  { tx: 'T', cp: CP_A, date: '2026-06-12', ref: '2005', facts: [{ base: 10000n, vat: 1800n, cat: 'OTHER' }, { base: 20000n, vat: 3600n, cat: 'OTHER' }] },
  { tx: 'T', cp: CP_A, date: '2026-06-12', ref: '2005', facts: [{ base: 10000n, vat: 1800n, cat: 'OTHER' }, { base: 30000n, vat: 5400n, cat: 'OTHER' }] },
  { tx: 'T', cp: CP_B, date: '2026-06-13', ref: '2009', facts: [{ base: 10000n, vat: 1800n, cat: 'OTHER' }] },
  { tx: 'T', cp: CP_B, date: '2026-06-13', ref: '2009', facts: [{ base: 10000n, vat: 1800n, cat: 'OTHER' }] },
  { tx: 'T', cp: CP_B, date: '2026-06-14', ref: '2010', facts: [{ base: 10000n, vat: 1800n, cat: 'OTHER' }, { base: 4000n, vat: 720n, cat: 'EQUIPMENT' }] },
];

const DB_FWD = 'bh_fix_4_r3_bh47_fwd';
const DB_REV = 'bh_fix_4_r3_bh47_rev';

async function seed(db: string, order: Invoice[]): Promise<TenantFixture> {
  await createFreshTestDatabase(db);
  const t = await seedSyntheticTenant(db, { environment: 'LIVE', vatId: DEALER, legalName: 'חברה סינתטית לבדיקה בע"מ' });
  const fp = t.periods2026[6]!;
  await withRoleTx(db, 'il_erp_tier3_post', t.tenantId, async (c) => {
    for (const inv of order) {
      const total = inv.facts.reduce((a, f) => a + f.base + f.vat, 0n);
      const vatAccount = (f: Fact) =>
        inv.tx === 'S' ? t.accounts.vatOutput : f.cat === 'EQUIPMENT' ? t.accounts.vatInputEquip : t.accounts.vatInputOther;
      const lines =
        inv.tx === 'S'
          ? [
              { accountId: t.accounts.arCustomer, side: 'DEBIT' as const, amount: total },
              ...inv.facts.flatMap((f) => [
                { accountId: t.accounts.revenue, side: 'CREDIT' as const, amount: f.base },
                { accountId: vatAccount(f), side: 'CREDIT' as const, amount: f.vat },
              ]),
            ]
          : [
              ...inv.facts.flatMap((f) => [
                { accountId: t.accounts.expense, side: 'DEBIT' as const, amount: f.base },
                { accountId: vatAccount(f), side: 'DEBIT' as const, amount: f.vat },
              ]),
              { accountId: t.accounts.apSupplier, side: 'CREDIT' as const, amount: total },
            ];
      const je = await createDraftJE(c, {
        tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp, postingDate: inv.date, createdBy: t.ownerId,
        entryMode: inv.tx === 'S' ? 'SALES_INVOICE' : 'SUPPLIER_INVOICE',
        lines,
      });
      for (let i = 0; i < inv.facts.length; i++) {
        const f = inv.facts[i]!;
        const vatLineId = inv.tx === 'S' ? je.lineIds[2 + 2 * i]! : je.lineIds[1 + 2 * i]!;
        const rule =
          inv.tx === 'S' ? t.vatRules.output18 : f.cat === 'EQUIPMENT' ? t.vatRules.input18Equip : t.vatRules.input18Full;
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$10,$11,$12,$12,0,1800,1,1)`,
          [t.tenantId, je.jeId, vatLineId, fp, rule, inv.tx, f.cat ?? null, inv.cp, inv.date, inv.ref, f.base, f.vat]
        );
      }
      await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
    }
  });
  return t;
}

const generate = (db: string, t: TenantFixture) =>
  withRoleTx(db, 'il_erp_tier3_post', t.tenantId, (c) =>
    generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202606', now: NOW })
  );

describe('BH-47 PCN874 detail lines follow the data, not the random fact id (PG16)', () => {
  let tFwd: TenantFixture;
  let tRev: TenantFixture;

  beforeAll(async () => {
    // forward order in one DB; reversed invoices with reversed facts in the other
    tFwd = await seed(DB_FWD, INVOICES);
    tRev = await seed(DB_REV, [...INVOICES].reverse().map((inv) => ({ ...inv, facts: [...inv.facts].reverse() })));
  }, 180_000);
  afterAll(async () => {
    await dropTestDatabase(DB_FWD);
    await dropTestDatabase(DB_REV);
  });

  it('the same facts inserted in another order give a byte-equal file', async () => {
    const a = await generate(DB_FWD, tFwd);
    const b = await generate(DB_REV, tRev);
    expect(a.glGate.status).toBe('OK');
    const lines = (buf: Buffer) => buf.toString('ascii').split('\r\n').filter((l) => l.length > 0);
    // 1 O header + 13 detail lines + 1 X record: one line per invoice, except the 2010 invoice that mixes OTHER and
    // EQUIPMENT input VAT (one line per O header bucket)
    expect(lines(a.fileBuffer)).toHaveLength(15);
    expect(lines(a.fileBuffer).slice().sort()).toEqual(lines(b.fileBuffer).slice().sort());
    expect(a.fileBuffer.equals(b.fileBuffer)).toBe(true);
  });

  it('lines run by type, date, reference and counterparty; equal keys run by VAT and net', async () => {
    const out = await generate(DB_FWD, tFwd);
    const det = out.fileBuffer
      .toString('ascii')
      .split('\r\n')
      .filter((l) => /^[ST]/.test(l))
      .map((l) => [l.slice(0, 1), l.slice(10, 18), l.slice(22, 31), l.slice(1, 10), l.slice(31, 40), l.slice(41, 51)].join(' '));
    expect(det).toEqual([
      `S 20260605 000001001 ${CP_A} 000000013 0000000070`,
      `S 20260605 000001001 ${CP_B} 000000036 0000000200`,
      `S 20260605 000001002 ${CP_A} 000000009 0000000050`,
      `S 20260605 000001003 ${CP_A} 000000018 0000000100`,
      `S 20260607 000001010 ${CP_B} 000000023 0000000125`,
      `T 20260611 000002001 ${CP_A} 000000054 0000000300`,
      `T 20260611 000002001 ${CP_B} 000000018 0000000100`,
      `T 20260612 000002005 ${CP_A} 000000054 0000000300`,
      `T 20260612 000002005 ${CP_A} 000000072 0000000400`,
      `T 20260613 000002009 ${CP_B} 000000018 0000000100`,
      `T 20260613 000002009 ${CP_B} 000000018 0000000100`,
      `T 20260614 000002010 ${CP_B} 000000018 0000000100`,
      `T 20260614 000002010 ${CP_B} 000000007 0000000040`,
    ].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0)));
  });

  it('the pre-flight reports the same line numbers in both databases', async () => {
    const pf = async (db: string, t: TenantFixture) =>
      withRoleTx(db, 'il_erp_tier3_post', t.tenantId, async (c) => {
        const r = await runPcn874PreFlight(c, { tenantId: t.tenantId, vatReportPeriod: '202606', validCustomsDeclarations: new Map() });
        return r.findings.map((f) => `${f.errorCode}@${f.line ?? '-'}`).sort();
      });
    const fwd = await pf(DB_FWD, tFwd);
    expect(fwd).toContain('214@12'); // the exact duplicate pair: the second copy is file line 12 (O header = line 1)
    expect(await pf(DB_REV, tRev)).toEqual(fwd);
  });
});
