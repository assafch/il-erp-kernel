// Bug hunt 2026-12-12, round 2: BH-29 — the 1 agora per-line VAT tolerance must not accumulate over the lines.
// Before migration 0620 a customer-side document with N lines could carry up to N agorot of client-chosen VAT: each line
// passed the |line VAT - half-up| <= 1 test and the header was only compared with SUM(line VAT).
// Rule (CLAUDE.md zero-trust boundary; 02-headless-kernel-architecture.md section 1 rule 1; C-20): the kernel
// calculates VAT. Per kernel VAT rate, SUM(line VAT) must equal the sum of the kernel per-line half-up VAT, or the
// half-up VAT of the summed base (one rounding of the document VAT, spread over the lines), or that VAT truncated toward
// zero (kept for the existing bh-03 test of one line 100.03 at 18% with VAT 18.00).
// Synthetic data only: synthetic tenant and customer, invented amounts.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx } from '../ring2/db-harness.js';

const TEST_DB = 'il_erp_bughunt_bh29_test';

interface L {
  net: bigint;
  vat: bigint;
  ruleId?: string;
  bps?: number;
}

const halfUp18 = (net: bigint): bigint => (net * 1800n + 5_000n) / 10_000n;

async function draft(c: Client, t: Ring2TenantFixture, lines: L[], opts: { docDiscount?: bigint; headerVat?: bigint } = {}) {
  const before = lines.reduce((s, l) => s + l.net, 0n);
  const disc = opts.docDiscount ?? 0n;
  const after = before - disc;
  const vat = opts.headerVat ?? lines.reduce((s, l) => s + l.vat, 0n);
  const d = await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
       vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
       amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
     VALUES ($1,'305',$2,'DRAFT',$3,'2026-06-16','2026-06-16','2026-06-16',$4,$5,$6,0,$7,$8,$9,0,$10) RETURNING id`,
    [t.tenantId, t.series['305'], t.customers.b2b1, t.periods2026[6], before.toString(), disc.toString(), after.toString(),
     vat.toString(), (after + vat).toString(), t.ownerId]
  );
  const docId = d.rows[0]!.id;
  let n = 0;
  for (const l of lines) {
    await c.query(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,$3,'2','שורה סינתטית',10000,$4,0,$5,$6,$7,$8)`,
      [t.tenantId, docId, ++n, (l.net * 10_000n).toString(), l.net.toString(), l.ruleId ?? t.vatRules.output18,
       l.bps ?? 1800, l.vat.toString()]
    );
  }
  return docId;
}

async function finalize(t: Ring2TenantFixture, lines: L[], opts: { docDiscount?: bigint; headerVat?: bigint } = {}) {
  return withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
    const id = await draft(c, t, lines, opts);
    const r = await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [
      t.tenantId,
      id,
      t.ownerId,
    ]);
    const v = await c.query<{ vat_amount_agorot: string }>(`SELECT vat_amount_agorot FROM ledger.documents WHERE id = $1`, [id]);
    return { status: r.rows[0]!.final_status, vat: BigInt(v.rows[0]!.vat_amount_agorot) };
  });
}

describe('BH-29 document VAT: the per-line tolerance does not accumulate', () => {
  let t: Ring2TenantFixture;

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000037',
      deductionsFileNo: '910000033',
      legalName: 'חברה סינתטית עיגול בע"מ',
    });
  }, 120_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('refuses 5 lines that each carry half-up + 1 agora (header = SUM(lines))', async () => {
    const lines = [11_000n, 12_000n, 13_000n, 14_000n, 15_000n].map((net) => ({ net, vat: halfUp18(net) + 1n }));
    await expect(finalize(t, lines)).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
  });

  it('refuses 2 lines that each carry 1 agora less than half-up, below the one document rounding', async () => {
    // 100.03 x 18% = 18.0054 per line; per line 18.01 + 18.01, per document 36.01 (36.0108); the client says 36.00.
    await expect(finalize(t, [{ net: 10_003n, vat: 1_800n }, { net: 10_003n, vat: 1_800n }])).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
  });

  it('refuses one line whose VAT is above both rounding methods (100.02 x 18% = 18.0036; 18.01)', async () => {
    await expect(finalize(t, [{ net: 10_002n, vat: 1_801n }])).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
  });

  it('accepts one line whose VAT is the summed base truncated toward zero (100.03 x 18% = 18.0054; 18.00)', async () => {
    const r = await finalize(t, [{ net: 10_003n, vat: 1_800n }]);
    expect(r.status).toBe('FINALIZED');
  });

  it('refuses 1 agora of VAT on a 0% line next to an 18% line (the test runs per VAT rate)', async () => {
    await expect(
      finalize(t, [
        { net: 20_000n, vat: 3_600n },
        { net: 5_000n, vat: 1n, ruleId: t.r2VatRules.output0S, bps: 0 },
      ])
    ).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
  });

  it('accepts per-line half-up VAT', async () => {
    const lines = [10_003n, 10_003n, 10_003n].map((net) => ({ net, vat: halfUp18(net) }));
    const r = await finalize(t, lines);
    expect(r.status).toBe('FINALIZED');
    expect(r.vat).toBe(5_403n);
  });

  it('accepts one half-up rounding of the document VAT spread over the lines', async () => {
    // 3 x 100.03 = 300.09 x 18% = 54.0162 -> 54.02, spread as 18.01 + 18.01 + 18.00
    const r = await finalize(t, [{ net: 10_003n, vat: 1_801n }, { net: 10_003n, vat: 1_801n }, { net: 10_003n, vat: 1_800n }]);
    expect(r.status).toBe('FINALIZED');
    expect(r.vat).toBe(5_402n);
  });

  it('accepts a document discount allocated over the lines (VAT on the allocated base)', async () => {
    // 100.00 + 200.00 - 30.00 document discount -> bases 90.00 and 180.00 -> VAT 16.20 + 32.40
    const r = await finalize(t, [{ net: 10_000n, vat: 1_620n }, { net: 20_000n, vat: 3_240n }], { docDiscount: 3_000n });
    expect(r.status).toBe('FINALIZED');
    expect(r.vat).toBe(4_860n);
  });

  it('still refuses a header VAT that is not SUM(line VAT)', async () => {
    await expect(finalize(t, [{ net: 10_000n, vat: 1_800n }], { headerVat: 1_801n })).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
  });
});
