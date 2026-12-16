// Bug hunt 2026-12-12, round 6, task 1: document money at finalize (migrations 0850, 0851, 0852).
//   BH-108  the document rounding is at most the 1.31 validator room (10 agorot): ROUNDING_ADJUSTMENT_OUT_OF_RANGE.
//   BH-120  the kernel owns line_doc_discount_alloc_agorot: reset to 0, recomputed, SUM = the document discount
//           (DOC_DISCOUNT_ALLOCATION_MISMATCH); a live header addition is refused (HEADER_ADDITION_IMPORT_ONLY).
//   BH-122  header VAT = SUM(line VAT) on 700 / 710 too (VAT_AMOUNT_MISMATCH), reverse charge included.
//   BH-121  700 / 710 lines post signed (a negative line on the other side, no journal line for 0); balanced entry.
//   BH-123  an amount above the largest 1.31 amount is refused by name (AMOUNT_OUT_OF_RANGE), never raw 22003.
//   BH-109  an allocation request with doc_date more than one month after the Israeli issue day is refused
//           (SHAAM_INVOICE_DATE_TOO_FAR_AHEAD) before a number is taken.
//   BH-126  the allocation threshold compares the invoice VAT with min_vat_amount_agorot, >= (equality requests one).
// Each test builds its own documents. Dates relative to the issue day are taken from the database clock in the same
// transaction as the finalize (no dependence on the test clock or the session time zone).
// Synthetic data only: synthetic tenant, customers, suppliers and invented amounts.
import crypto from 'node:crypto';
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { fmtSignedScaled } from '../../src/ring1/encoding.js';
import { exportOpenFormat131, MAX_D110_ROUNDING_AGOROT, validateOpenFormat131 } from '../../src/ring1/open-format-131.js';
import { generatePcn874, validatePcn874 } from '../../src/ring1/pcn874.js';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx } from '../ring2/db-harness.js';

const TEST_DB = 'il_erp_bughunt_bh108_r6_test';
const CLOCK = new Date('2026-12-01T10:00:00Z');
const MAX_AMT = 99_999_999_999_999n;

interface Ln {
  net: bigint;
  vat: bigint;
  rule?: string;
  bps?: number;
  share?: bigint;
  qty?: bigint;
  price?: bigint;
}

interface DraftOpts {
  type: '305' | '320' | '700' | '710';
  customer?: string;
  supplier?: string;
  rc?: boolean;
  date: string;
  posting?: string;
  period: string;
  lines: Ln[];
  discount?: bigint;
  rounding?: bigint;
  headerVat?: bigint;
  force?: boolean;
  importBatch?: string;
  headerAddition?: bigint;
}

const halfUp = (net: bigint, bps = 1800n): bigint => {
  const e = net * bps;
  const a = e < 0n ? -e : e;
  const r = (a + 5_000n) / 10_000n;
  return e < 0n ? -r : r;
};

async function draft(c: Client, t: Ring2TenantFixture, o: DraftOpts): Promise<string> {
  const sumNet = o.lines.reduce((s, l) => s + l.net, 0n);
  const before = sumNet + (o.rounding ?? 0n);
  const disc = o.discount ?? 0n;
  const after = before - disc + (o.headerAddition ?? 0n);
  const vat = o.headerVat ?? o.lines.reduce((s, l) => s + l.vat, 0n);
  const supplierSide = o.type === '700' || o.type === '710';
  const d = await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, supplier_id, supplier_doc_no,
       is_reverse_charge, force_shaam_allocation, doc_date, posting_date, value_date, vat_period_id,
       amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
       vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by, import_batch_id, header_addition_agorot)
     VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$8,$9,$10,$10,$11,$12,$13,$14,$15,$16,$17,0,$18,$19,$20) RETURNING id`,
    [t.tenantId, o.type, t.series[o.type], supplierSide ? null : (o.customer ?? t.customers.b2b1),
     supplierSide ? (o.supplier ?? t.suppliers.local1) : null,
     supplierSide ? `SYN-${crypto.randomUUID().slice(0, 12)}` : null,
     o.rc ?? false, o.force ?? false, o.date, o.posting ?? o.date, o.period,
     before.toString(), disc.toString(), (o.rounding ?? 0n).toString(), after.toString(), vat.toString(), (after + vat).toString(),
     t.ownerId, o.importBatch ?? null, (o.headerAddition ?? 0n).toString()]
  );
  const id = d.rows[0]!.id;
  let n = 0;
  for (const l of o.lines) {
    const neg = l.net < 0n;
    await c.query(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, line_doc_discount_alloc_agorot,
         vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,$3,'2','שורה סינתטית',$4,$5,0,$6,$7,$8,$9,$10)`,
      [t.tenantId, id, ++n, (l.qty ?? (neg ? -10_000n : 10_000n)).toString(), (l.price ?? (neg ? -l.net : l.net) * 10_000n).toString(), l.net.toString(),
       (l.share ?? 0n).toString(), l.rule ?? (supplierSide ? t.vatRules.input18Full : t.vatRules.output18), l.bps ?? 1800,
       l.vat.toString()]
    );
  }
  return id;
}

interface Fin {
  id: string;
  final_status: string;
  doc_no: string;
  shaam_allocation_id: string | null;
}

async function finalizeIn(c: Client, t: Ring2TenantFixture, o: DraftOpts): Promise<Fin> {
  const id = await draft(c, t, o);
  const r = await c.query<Omit<Fin, 'id'>>(
    `SELECT final_status, doc_no, shaam_allocation_id FROM ledger.finalize_document($1,$2,$3)`,
    [t.tenantId, id, t.ownerId]
  );
  return { id, ...r.rows[0]! };
}

interface JeLine {
  account_id: string;
  side: string;
  amt: string;
  line_id: string | null;
}

async function entryOf(c: Client, docId: string) {
  const lines = await c.query<JeLine>(
    `SELECT jl.account_id, jl.side, jl.base_amount_agorot::text AS amt, jl.source_doc_line_id AS line_id
       FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
      WHERE je.source_doc_id = $1 ORDER BY jl.line_no`,
    [docId]
  );
  const facts = await c.query<{ t: string; b: string; v: string; d: string }>(
    `SELECT f.pcn874_tx_type::text AS t, f.base_agorot::text AS b, f.vat_total_agorot::text AS v, f.vat_deductible_agorot::text AS d
       FROM ledger.journal_vat_facts f JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id
      WHERE je.source_doc_id = $1 ORDER BY f.pcn874_tx_type, f.base_agorot`,
    [docId]
  );
  let dr = 0n;
  let cr = 0n;
  for (const l of lines.rows) {
    if (l.side === 'DEBIT') dr += BigInt(l.amt);
    else cr += BigInt(l.amt);
  }
  return { lines: lines.rows, facts: facts.rows, dr, cr };
}

describe('BH-108 / 109 / 120 / 121 / 122 / 123 / 126: document money at finalize (round 6)', () => {
  let t: Ring2TenantFixture;
  let batchId: string;

  const tx = <T>(fn: (c: Client) => Promise<T>) => withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, fn);
  const fin = (o: DraftOpts) => tx((c) => finalizeIn(c, t, o));
  const admin = async <T>(fn: (c: Client) => Promise<T>): Promise<T> => {
    const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await c.connect();
    try {
      await c.query('BEGIN');
      const r = await fn(c);
      await c.query('COMMIT');
      return r;
    } catch (e) {
      await c.query('ROLLBACK').catch(() => {});
      throw e;
    } finally {
      await c.end();
    }
  };

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000011',
      deductionsFileNo: '910000017',
      legalName: 'חברה סינתטית כספים בע"מ',
    });
    await admin(async (c) => {
      await c.query('SET LOCAL ROLE il_erp_owner');
      await c.query(`UPDATE ledger.software_release_metadata SET developer_vat_id = '510000011' WHERE id = true`);
    });
    // an import batch of the tenant (history object): a tier role can name any batch id of its tenant on INSERT
    batchId = await tx(async (c) =>
      (await c.query<{ id: string }>(
        `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
         VALUES ($1, 'LEGACY_131', 'synthetic.zip', $2, 'UTF8', $3) RETURNING id`,
        [t.tenantId, crypto.randomBytes(32), t.ownerId])).rows[0]!.id);
  }, 180_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  }, 60_000);

  it('catalog: the three replaced functions keep owner, definer, volatility, search path and ACL; the helpers are guard-only', async () => {
    const r = await admin((c) =>
      c.query<{ f: string; owner: string; secdef: boolean; vol: string; cfg: string[]; acl: string }>(
        `SELECT p.oid::regprocedure::text AS f, pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS secdef,
                p.provolatile::text AS vol, p.proconfig AS cfg, p.proacl::text AS acl
           FROM pg_proc p
          WHERE p.pronamespace = 'ledger'::regnamespace
            AND p.proname IN ('_r2_finalize_document_core', '_kernel_check_document_line_math', '_post_document_to_gl',
                              '_kernel_max_doc_rounding_agorot', '_kernel_max_doc_amount_agorot')
          ORDER BY 1`
      )
    );
    const byName = Object.fromEntries(r.rows.map((x) => [x.f.replace(/\(.*$/, ''), x]));
    for (const [f, vol] of [
      ['ledger._r2_finalize_document_core', 'v'],
      ['ledger._kernel_check_document_line_math', 's'],
      ['ledger._post_document_to_gl', 'v'],
    ] as const) {
      expect(byName[f]).toMatchObject({
        owner: 'il_erp_guard', secdef: true, vol, cfg: ['search_path=pg_catalog, public, ledger'], acl: '{il_erp_guard=X/il_erp_guard}',
      });
    }
    for (const f of ['ledger._kernel_max_doc_rounding_agorot', 'ledger._kernel_max_doc_amount_agorot']) {
      expect(byName[f]).toMatchObject({ owner: 'il_erp_guard', secdef: true, vol: 'i', cfg: ['search_path=pg_catalog, ledger'] });
      expect(byName[f]!.acl).not.toMatch(/(^|[{,])=X/); // no PUBLIC execute
    }
  });

  describe('BH-108 rounding bound', () => {
    it('the database room equals the 1.31 validator room (one constant)', async () => {
      const r = await admin((c) => c.query<{ v: string }>(`SELECT ledger._kernel_max_doc_rounding_agorot()::text AS v`));
      expect(BigInt(r.rows[0]!.v)).toBe(MAX_D110_ROUNDING_AGOROT);
      expect(MAX_D110_ROUNDING_AGOROT).toBe(10n);
    });

    it('refuses a 305 whose rounding is 11 or -11 agorot, and the 5.00 ILS / 10,000 ILS shapes of the repro', async () => {
      for (const rounding of [11n, -11n, 500n, 1_000_000n]) {
        await expect(
          fin({ type: '305', date: '2026-06-15', period: t.periods2026[6]!, lines: [{ net: 10_030n, vat: 1_805n }], rounding })
        ).rejects.toThrow(/ROUNDING_ADJUSTMENT_OUT_OF_RANGE/);
      }
    });

    it('refuses a 700 whose rounding is above the room', async () => {
      await expect(
        fin({ type: '700', date: '2026-06-15', period: t.periods2026[6]!, lines: [{ net: 10_030n, vat: 1_805n }], rounding: 11n })
      ).rejects.toThrow(/ROUNDING_ADJUSTMENT_OUT_OF_RANGE/);
    });

    it('accepts rounding exactly at the room (+10 / -10 on a 305, +10 on a 700); the 1.31 export of the month is valid', async () => {
      for (const [type, rounding] of [['305', 10n], ['305', -10n], ['700', 10n]] as const) {
        const f = await fin({ type, date: '2026-06-15', period: t.periods2026[6]!, lines: [{ net: 10_030n, vat: 1_805n }], rounding });
        expect(f.final_status).toBe('FINALIZED');
        const e = await tx((c) => entryOf(c, f.id));
        expect(e.dr).toBe(e.cr);
      }
      const exp = await tx((c) =>
        exportOpenFormat131(c, { tenantId: t.tenantId, dateFrom: '2026-06-01', dateTo: '2026-06-30', now: CLOCK, allowSelfUseZeroCert: true })
      );
      const v = validateOpenFormat131(exp.iniTxt, exp.bkmvdataTxt, { now: CLOCK });
      expect(v.errors.filter((x) => x.startsWith('D110 sum'))).toEqual([]);
      expect(v.valid).toBe(true);
    });
  });

  describe('BH-120 kernel-owned document discount shares', () => {
    it('no document discount: a client share equal to the line total is reset to 0; VAT 0 on the taxable line is refused', async () => {
      await expect(
        fin({ type: '305', date: '2026-07-15', period: t.periods2026[7]!, lines: [{ net: 10_000n, vat: 0n, share: 10_000n }] })
      ).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
    });

    it('no document discount: the same line with its true VAT finalizes; the share is 0 and the VAT fact holds the full base', async () => {
      const r = await tx(async (c) => {
        const f = await finalizeIn(c, t, {
          type: '305', date: '2026-07-15', period: t.periods2026[7]!, lines: [{ net: 10_000n, vat: 1_800n, share: 10_000n }],
        });
        const s = await c.query<{ s: string }>(
          `SELECT line_doc_discount_alloc_agorot::text AS s FROM ledger.document_lines WHERE document_id = $1`, [f.id]);
        return { f, shares: s.rows.map((x) => x.s), e: await entryOf(c, f.id) };
      });
      expect(r.f.final_status).toBe('FINALIZED');
      expect(r.shares).toEqual(['0']);
      expect(r.e.facts).toEqual([{ t: 'S', b: '10000', v: '1800', d: '1800' }]);
    });

    it('a document discount on lines that sum to 0 is refused: DOC_DISCOUNT_ALLOCATION_MISMATCH', async () => {
      await expect(
        fin({ type: '305', date: '2026-07-15', period: t.periods2026[7]!, lines: [{ net: 0n, vat: 0n }], discount: 1_000n })
      ).rejects.toThrow(/DOC_DISCOUNT_ALLOCATION_MISMATCH/);
    });

    it('a real document discount: the kernel computes the shares (client shares ignored); VAT on the discounted base', async () => {
      // lines 100.00 + 50.00, discount 15.00 -> shares 10.00 + 5.00; VAT 18% of 90.00 and 45.00 = 16.20 + 8.10
      const r = await tx(async (c) => {
        const f = await finalizeIn(c, t, {
          type: '305', date: '2026-07-15', period: t.periods2026[7]!, discount: 1_500n,
          lines: [{ net: 10_000n, vat: 1_620n, share: 1_500n }, { net: 5_000n, vat: 810n, share: 0n }],
        });
        const s = await c.query<{ s: string }>(
          `SELECT line_doc_discount_alloc_agorot::text AS s FROM ledger.document_lines WHERE document_id = $1 ORDER BY line_no`, [f.id]);
        return { f, shares: s.rows.map((x) => x.s), e: await entryOf(c, f.id) };
      });
      expect(r.f.final_status).toBe('FINALIZED');
      expect(r.shares).toEqual(['1000', '500']);
      expect(r.e.dr).toBe(r.e.cr);
      expect(r.e.facts).toEqual([{ t: 'S', b: '4500', v: '810', d: '810' }, { t: 'S', b: '9000', v: '1620', d: '1620' }]);
    });

    it('a live document with a header addition (INSERT-able with any import batch of the tenant) is refused', async () => {
      // the import batch of beforeAll (made before the first live posting seals the migration window)
      await expect(
        tx(async (c) => {
          const id = await draft(c, t, { type: '305', date: '2026-07-15', period: t.periods2026[7]!,
            lines: [{ net: 10_000n, vat: 1_800n }], importBatch: batchId, headerAddition: 500n });
          return c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.tenantId, id, t.ownerId]);
        })
      ).rejects.toThrow(/^HEADER_ADDITION_IMPORT_ONLY: /);
    });
  });

  describe('BH-122 header VAT = SUM(line VAT) on supplier documents', () => {
    it('refuses a reverse-charge 700 whose header VAT is far from its line VAT (VAT_AMOUNT_MISMATCH)', async () => {
      await expect(
        fin({ type: '700', supplier: t.suppliers.foreign1, rc: true, date: '2026-09-15', period: t.periods2026[9]!,
          lines: [{ net: 10_000n, vat: 1_800n }], headerVat: 999_999n })
      ).rejects.toThrow(/VAT_AMOUNT_MISMATCH: header VAT 999999 agorot != SUM\(line VAT\) 1800 agorot/);
    });

    it('refuses a local 700 and a 710 whose header VAT differs from SUM(line VAT) by 1 agora', async () => {
      for (const type of ['700', '710'] as const) {
        await expect(
          fin({ type, date: '2026-09-15', period: t.periods2026[9]!, lines: [{ net: 10_000n, vat: 1_800n }], headerVat: 1_801n })
        ).rejects.toThrow(/VAT_AMOUNT_MISMATCH: header VAT/);
      }
    });

    // Round 8 (BH-143, 0971): M and C carry the VAT id of the supplier. foreign1 has no Israeli VAT id and is now refused
    // (VAT_FACT_COUNTERPARTY_ID_REQUIRED); this posting case uses local2, which has a valid Israeli VAT id.
    it('accepts a correct reverse-charge 700: the supplier gets the net, M and C facts carry the line VAT', async () => {
      const r = await tx(async (c) => {
        const f = await finalizeIn(c, t, {
          type: '700', supplier: t.suppliers.local2, rc: true, date: '2026-09-15', period: t.periods2026[9]!,
          lines: [{ net: 10_000n, vat: 1_800n }],
        });
        return { f, e: await entryOf(c, f.id) };
      });
      expect(r.f.final_status).toBe('FINALIZED');
      expect(r.e.dr).toBe(11_800n);
      expect(r.e.cr).toBe(11_800n);
      expect(r.e.lines.find((l) => l.account_id === t.r2Accounts.apSupplier2)).toMatchObject({ side: 'CREDIT', amt: '10000' });
      expect(r.e.facts).toEqual([{ t: 'C', b: '10000', v: '1800', d: '1800' }, { t: 'M', b: '10000', v: '1800', d: '1800' }]);
    });
  });

  describe('BH-121 supplier lines post signed', () => {
    it('a 700 with a discount line posts balanced; the facts carry the signed amounts; PCN874 of the month is valid', async () => {
      const r = await tx(async (c) => {
        const f = await finalizeIn(c, t, {
          type: '700', date: '2026-08-15', period: t.periods2026[8]!, lines: [{ net: 10_000n, vat: 1_800n }, { net: -2_000n, vat: -360n }],
        });
        return { f, e: await entryOf(c, f.id) };
      });
      expect(r.f.final_status).toBe('FINALIZED');
      expect(r.e.dr).toBe(r.e.cr);
      const sides = r.e.lines.map((l) => `${l.account_id === t.accounts.apSupplier ? 'AP' : l.account_id === t.accounts.expense ? 'EXP' : l.account_id === t.accounts.vatInputOther ? 'VAT' : l.account_id}:${l.side}:${l.amt}`);
      expect(sides).toEqual(['AP:CREDIT:9440', 'EXP:DEBIT:10000', 'VAT:DEBIT:1800', 'EXP:CREDIT:2000', 'VAT:CREDIT:360']);
      expect(r.e.facts).toEqual([{ t: 'T', b: '-2000', v: '-360', d: '-360' }, { t: 'T', b: '10000', v: '1800', d: '1800' }]);
      const gen = await tx((c) => generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202608', now: CLOCK }));
      expect(validatePcn874(gen.fileBuffer).valid).toBe(true);
    });

    it('a 700 with a zero-amount line posts no journal line for it', async () => {
      const r = await tx(async (c) => {
        const f = await finalizeIn(c, t, {
          type: '700', date: '2026-08-15', period: t.periods2026[8]!, lines: [{ net: 10_000n, vat: 1_800n }, { net: 0n, vat: 0n }],
        });
        const zero = await c.query<{ id: string }>(`SELECT id FROM ledger.document_lines WHERE document_id = $1 AND line_no = 2`, [f.id]);
        return { f, e: await entryOf(c, f.id), zeroLine: zero.rows[0]!.id };
      });
      expect(r.f.final_status).toBe('FINALIZED');
      expect(r.e.dr).toBe(11_800n);
      expect(r.e.cr).toBe(11_800n);
      expect(r.e.lines.filter((l) => l.line_id === r.zeroLine)).toEqual([]);
      expect(r.e.lines.every((l) => BigInt(l.amt) > 0n)).toBe(true);
    });

    it('a 710 with a negative line posts balanced on the reversed sides', async () => {
      const r = await tx(async (c) => {
        const f = await finalizeIn(c, t, {
          type: '710', date: '2026-08-15', period: t.periods2026[8]!, lines: [{ net: 5_000n, vat: 900n }, { net: -1_000n, vat: -180n }],
        });
        return { f, e: await entryOf(c, f.id) };
      });
      expect(r.f.final_status).toBe('FINALIZED');
      expect(r.e.dr).toBe(r.e.cr);
      const sides = r.e.lines.map((l) => `${l.account_id === t.accounts.apSupplier ? 'AP' : l.account_id === t.accounts.expense ? 'EXP' : l.account_id === t.accounts.vatInputOther ? 'VAT' : l.account_id}:${l.side}:${l.amt}`);
      expect(sides).toEqual(['AP:DEBIT:4720', 'EXP:CREDIT:5000', 'VAT:CREDIT:900', 'EXP:DEBIT:1000', 'VAT:DEBIT:180']);
      expect(r.e.facts).toEqual([{ t: 'T', b: '-5000', v: '-900', d: '-900' }, { t: 'T', b: '1000', v: '180', d: '180' }]);
    });

    // Round 8 (BH-143, 0971): a supplier with a valid Israeli VAT id (local2); foreign1 has none and is now refused
    it('a reverse-charge 700 with a discount line posts balanced; output VAT and the M / C facts are signed', async () => {
      const r = await tx(async (c) => {
        const f = await finalizeIn(c, t, {
          type: '700', supplier: t.suppliers.local2, rc: true, date: '2026-08-20', period: t.periods2026[8]!,
          lines: [{ net: 10_000n, vat: 1_800n }, { net: -2_000n, vat: -360n }],
        });
        return { f, e: await entryOf(c, f.id) };
      });
      expect(r.f.final_status).toBe('FINALIZED');
      expect(r.e.dr).toBe(r.e.cr);
      const out = r.e.lines.filter((l) => l.account_id === t.accounts.vatOutput).map((l) => `${l.side}:${l.amt}`);
      expect(out).toEqual(['CREDIT:1800', 'DEBIT:360']);
      expect(r.e.lines.find((l) => l.account_id === t.r2Accounts.apSupplier2)).toMatchObject({ side: 'CREDIT', amt: '8000' });
      expect(r.e.facts).toEqual([
        { t: 'C', b: '-2000', v: '-360', d: '-360' }, { t: 'C', b: '10000', v: '1800', d: '1800' },
        { t: 'M', b: '-2000', v: '-360', d: '-360' }, { t: 'M', b: '10000', v: '1800', d: '1800' },
      ]);
    });

    it('refuses a reverse-charge 710 with line VAT by name (no posting path), not as an unbalanced entry', async () => {
      await expect(
        fin({ type: '710', supplier: t.suppliers.foreign1, rc: true, date: '2026-08-21', period: t.periods2026[8]!,
          lines: [{ net: 10_000n, vat: 1_800n }] })
      ).rejects.toThrow(/^REVERSE_CHARGE_CREDIT_UNSUPPORTED: /);
    });
  });

  describe('BH-123 amounts near the top of BIGINT', () => {
    it('the stated maximum is the largest 1.31 amount X9(12)v99', async () => {
      const r = await admin((c) => c.query<{ v: string }>(`SELECT ledger._kernel_max_doc_amount_agorot()::text AS v`));
      expect(BigInt(r.rows[0]!.v)).toBe(MAX_AMT);
      expect(fmtSignedScaled(MAX_AMT, 12, 2).toString('latin1')).toBe('+99999999999999');
      expect(() => fmtSignedScaled(MAX_AMT + 1n, 12, 2)).toThrow(RangeError);
    });

    it('refuses the three shapes of the repro by name, never with SQLSTATE 22003', async () => {
      const shapes: Array<() => Promise<unknown>> = [
        // 320 with a cash line: the cash-law percent product
        () => tx(async (c) => {
          const id = await draft(c, t, { type: '320', date: '2026-11-15', period: t.periods2026[11]!,
            lines: [{ net: 10_000_000_000_000_000n, vat: 1_800_000_000_000_000n, qty: 10_000_000_000n, price: 100_000_000_000_000n }] });
          await c.query(
            `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot, due_date)
             VALUES ($1,$2,1,'1',100,'2026-11-15'), ($1,$2,2,'4',11799999999999900,'2026-11-15')`, [t.tenantId, id]);
          return c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.tenantId, id, t.ownerId]);
        }),
        // 700 type R import VAT: the rule-212 product
        () => fin({ type: '700', supplier: t.suppliers.foreign1, date: '2026-11-15', period: t.periods2026[11]!,
          lines: [{ net: 6_000_000_000_000_000_000n, vat: 1_080_000_000_000_000_000n, rule: t.vatRules.input18ImportR,
            qty: 10_000_000_000_000n, price: 60_000_000_000_000n }] }),
        // 305 with two opposite lines and a document discount: SUM(ABS(line totals))
        () => fin({ type: '305', date: '2026-11-15', period: t.periods2026[11]!, discount: 100n,
          lines: [{ net: 5_000_000_000_000_000_000n, vat: 899_999_999_999_999_991n, qty: 10_000_000_000_000n, price: 50_000_000_000_000n },
                  { net: -5_000_000_000_000_000_000n, vat: -900_000_000_000_000_009n, qty: -10_000_000_000_000n, price: 50_000_000_000_000n }] }),
      ];
      for (const s of shapes) {
        let err: { code?: string; message?: string } = {};
        try {
          await s();
        } catch (e) {
          err = e as { code?: string; message?: string };
        }
        expect({ code: err.code, message: err.message }).toMatchObject({ code: '23514', message: expect.stringMatching(/^AMOUNT_OUT_OF_RANGE: /) });
      }
    });

    it('accepts a 0% document whose total is exactly the maximum', async () => {
      const f = await fin({ type: '305', date: '2026-11-15', period: t.periods2026[11]!,
        lines: [{ net: MAX_AMT, vat: 0n, rule: t.r2VatRules.output0S, bps: 0 }] });
      expect(f.final_status).toBe('FINALIZED');
    });

    it('refuses one agora above the maximum', async () => {
      await expect(fin({ type: '305', date: '2026-11-15', period: t.periods2026[11]!,
        lines: [{ net: MAX_AMT + 1n, vat: 0n, rule: t.r2VatRules.output0S, bps: 0 }] })).rejects.toThrow(/AMOUNT_OUT_OF_RANGE/);
    });
  });

  describe('BH-109 allocation request date bound', () => {
    // net 30,000.00 at 18%: VAT 5,400.00 is above the minimum VAT amount of every threshold row
    const NET = 3_000_000n;
    const issueDates = (c: Client) =>
      c.query<{ edge: string; over: string; today: string }>(
        `SELECT (((now() AT TIME ZONE 'Asia/Jerusalem')::date + INTERVAL '1 month')::date)::text AS edge,
                (((now() AT TIME ZONE 'Asia/Jerusalem')::date + INTERVAL '1 month')::date + 1)::text AS over,
                ((now() AT TIME ZONE 'Asia/Jerusalem')::date)::text AS today`).then((r) => r.rows[0]!);
    const lastNumber = (c: Client) =>
      c.query<{ n: string }>(`SELECT last_number::text AS n FROM ledger.document_series WHERE id = $1`, [t.series['305']]).then((r) => r.rows[0]!.n);

    it('refuses an allocation request dated one day after issue day + 1 month, before the number is taken', async () => {
      const r = await tx(async (c) => {
        const d = await issueDates(c);
        const before = await lastNumber(c);
        await c.query('SAVEPOINT s');
        let msg = '';
        try {
          await finalizeIn(c, t, { type: '305', customer: t.customers.b2b1, date: d.over, posting: '2026-06-15', period: t.periods2026[6]!,
            lines: [{ net: NET, vat: halfUp(NET) }] });
        } catch (e) {
          msg = (e as Error).message;
        }
        await c.query('ROLLBACK TO SAVEPOINT s');
        return { msg, before, after: await lastNumber(c) };
      });
      expect(r.msg).toMatch(/^SHAAM_INVOICE_DATE_TOO_FAR_AHEAD: /);
      expect(r.after).toBe(r.before);
    });

    it('accepts an allocation request dated exactly issue day + 1 month (PENDING_SHAAM; the request holds that date)', async () => {
      const r = await tx(async (c) => {
        const d = await issueDates(c);
        const f = await finalizeIn(c, t, { type: '305', customer: t.customers.b2b1, date: d.edge, posting: '2026-06-15', period: t.periods2026[6]!,
          lines: [{ net: NET, vat: halfUp(NET) }] });
        const p = await c.query<{ inv: string; iss: string }>(
          `SELECT request_payload->>'invoice_date' AS inv, request_payload->>'invoice_issuance_date' AS iss
             FROM ledger.shaam_allocations WHERE document_id = $1`, [f.id]);
        return { d, f, p: p.rows[0]! };
      });
      expect(r.f.final_status).toBe('PENDING_SHAAM');
      expect(r.p).toEqual({ inv: r.d.edge, iss: r.d.today });
    });

    it('a document with no allocation request is not bounded by this rule (owner question)', async () => {
      const r = await tx(async (c) => {
        const d = await issueDates(c);
        return finalizeIn(c, t, { type: '305', customer: t.customers.b2c, date: d.over, posting: '2026-06-15', period: t.periods2026[6]!,
          lines: [{ net: NET, vat: halfUp(NET), rule: t.r2VatRules.outputL }] });
      });
      expect(r.final_status).toBe('FINALIZED');
    });
  });

  describe('BH-126 allocation threshold on the invoice VAT (>=)', () => {
    // row in force on 2026-10-15 (PRODUCTION, LIVE tenant): min_vat_amount_agorot 90,000, min_net_reference_agorot 500,000
    const sale = (net: bigint, vat: bigint, extra: Partial<DraftOpts> = {}) =>
      fin({ type: '305', customer: t.customers.b2b1, date: '2026-10-15', period: t.periods2026[10]!, lines: [{ net, vat }], ...extra });

    it('reads the threshold row from the table (never hard-coded)', async () => {
      const r = await admin((c) => c.query<{ v: string; n: string }>(
        `SELECT min_vat_amount_agorot::text AS v, min_net_reference_agorot::text AS n FROM ledger.shaam_minimum_amounts
          WHERE shaam_env = 'PRODUCTION' AND DATE '2026-10-15' BETWEEN effective_from AND COALESCE(effective_to, 'infinity')`));
      expect(r.rows).toEqual([{ v: '90000', n: '500000' }]);
    });

    it('VAT equal to the minimum, net at the reference: PENDING_SHAAM (the equality requests an allocation)', async () => {
      const f = await sale(500_000n, 90_000n);
      expect(f.final_status).toBe('PENDING_SHAAM');
      expect(f.shaam_allocation_id).not.toBeNull();
    });

    it('VAT equal to the minimum, net 2 agorot below the reference (VAT rounds up): PENDING_SHAAM', async () => {
      expect(halfUp(499_998n)).toBe(90_000n);
      const f = await sale(499_998n, 90_000n);
      expect(f.final_status).toBe('PENDING_SHAAM');
    });

    it('VAT one agora below the minimum: FINALIZED with no allocation request', async () => {
      expect(halfUp(499_994n)).toBe(89_999n);
      const f = await sale(499_994n, 89_999n);
      expect(f.final_status).toBe('FINALIZED');
      expect(f.shaam_allocation_id).toBeNull();
    });

    it('net above the reference but VAT below the minimum (mixed rates): FINALIZED with no allocation request', async () => {
      const f = await fin({ type: '305', customer: t.customers.b2b1, date: '2026-10-15', period: t.periods2026[10]!,
        lines: [{ net: 100_000n, vat: 18_000n }, { net: 500_000n, vat: 0n, rule: t.r2VatRules.output0S, bps: 0 }] });
      expect(f.final_status).toBe('FINALIZED');
    });

    it('force_shaam_allocation below the minimum still requests an allocation', async () => {
      const f = await sale(10_000n, 1_800n, { force: true });
      expect(f.final_status).toBe('PENDING_SHAAM');
    });

    it('fails closed with no threshold row for the date (reads the VAT amount column)', async () => {
      const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
      await c.connect();
      try {
        await c.query('BEGIN');
        await c.query(`DELETE FROM ledger.shaam_minimum_amounts WHERE shaam_env = 'PRODUCTION' AND effective_from = '2026-06-01'`);
        await c.query('SET LOCAL ROLE il_erp_tier3_post');
        await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
        await expect(finalizeIn(c, t, { type: '305', customer: t.customers.b2b1, date: '2026-10-15', period: t.periods2026[10]!,
          lines: [{ net: 10_000n, vat: 1_800n }] })).rejects.toThrow(/SHAAM_THRESHOLD_UNAVAILABLE/);
      } finally {
        await c.query('ROLLBACK').catch(() => {});
        await c.end();
      }
    });

    it('the 700 supplier gate is unchanged: net exactly at the reference needs no verified allocation (OQ-41)', async () => {
      const f = await fin({ type: '700', date: '2026-10-15', period: t.periods2026[10]!, lines: [{ net: 500_000n, vat: 90_000n }] });
      expect(f.final_status).toBe('FINALIZED');
      await expect(
        fin({ type: '700', date: '2026-10-15', period: t.periods2026[10]!, lines: [{ net: 500_001n, vat: 90_000n }] })
      ).rejects.toThrow(/AP_SHAAM_VERIFICATION_REQUIRED/);
    });
  });
});
