// Bug hunt 2026-12-12, round 3: BH-48 and BH-49 (migrations 0680 and 0681).
//
// BH-48. A purchase invoice (700) or a supplier credit (710) had no test of the line VAT amount: a line with a base of
//   25.00 at the 18% rule and a line VAT of 20.00 or 50.00 finalized, posted to the input VAT account, wrote a T fact,
//   and the PCN874 file then failed the kernel's own validator with error 212 (VAT above net x statutory rate).
//   Rule: CLAUDE.md zero-trust boundary (the kernel calculates VAT); spec 02 section 3.2 field 6 and section 6.2 error 212.
//   Fix: on 700 / 710 an UPPER BOUND, not an equality (lower input VAT is legal): |line VAT| <= half-up(base x rate) + 1,
//   the line VAT has the sign of the base, and per rate |SUM(line VAT)| does not pass the BH-29 document bound.
//   Import VAT (PCN874 type R) is computed on the customs value, not on the line base: an R line is not bounded.
//   The history import path (ledger.import_document) does not run the check.
// BH-49. No kernel path wrote document_lines.sku_snapshot from the item: D110[1259] (1.31 spec section 4.5) was blank
//   for stock items, or held a client text that is not the item SKU. Fix: the kernel owns the snapshot. A line with
//   item_id gets the item SKU; a client value that differs is refused (SKU_SNAPSHOT_MISMATCH, 23514).
//   ledger.l5_ap_inbox_match writes the snapshot. The history import keeps the legacy SKU text as loaded.
//
// Synthetic data only: synthetic tenants, suppliers, items and invented amounts.
import { randomBytes, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { adminDbUrl } from '../ring1/db-harness.js';
import { Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx } from '../ring2/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase, withR3 } from '../ring4/db-harness.js';
import { adminTx, finalize, newItem, q } from '../ring4/pack-a-harness.js';
import { connectAgent, gatewayPool, inboxInvoice, L5Fixture, receiveGoods, seedL5Tenant } from '../layer5/l5-harness.js';

const DB = 'il_erp_bughunt_bh48_49_test';

interface Ln {
  base: number;
  vat: number;
  bps?: number;
  rule?: string;
  item?: string | null;
  sku?: string | null;
}

interface DocIn {
  type: '305' | '700' | '710';
  lines: Ln[];
  original?: string | null;
  date?: string;
  customsDeclNo?: string;
}

let seq = 0;

/** A DRAFT with header totals that agree with the lines (qty 1, unit price = base). */
async function draft(c: Client, f: L5Fixture, d: DocIn): Promise<{ docId: string; lineIds: string[] }> {
  const date = d.date ?? '2026-06-15';
  const purchase = d.type !== '305';
  const net = d.lines.reduce((s, l) => s + l.base, 0);
  const vat = d.lines.reduce((s, l) => s + l.vat, 0);
  const docId = (await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, supplier_id, supplier_doc_no,
       doc_date, posting_date, value_date, vat_period_id, currency_code, amount_before_discount_agorot, doc_discount_agorot,
       rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot,
       created_by)
     VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$7,$7,$8,'ILS',$9,0,0,$9,$10,$11,0,$12) RETURNING id`,
    [f.tenantId, d.type, f.series[d.type], purchase ? null : f.customers.b2b1, purchase ? f.suppliers.local1 : null,
     purchase ? `SYN-BH48-${++seq}` : null, date, f.periods2026[Number(date.slice(5, 7))], net, vat, net + vat, f.ownerId],
  )).rows[0]!.id;
  if (d.type === '710' && d.original) {
    await c.query(`UPDATE ledger.documents SET original_document_id = $2, credit_reason = 'זיכוי ספק סינתטי' WHERE id = $1`,
      [docId, d.original]);
  }
  if (d.customsDeclNo) {
    await c.query(`UPDATE ledger.documents SET customs_declaration_no = $2 WHERE id = $1`, [docId, d.customsDeclNo]);
  }
  const lineIds: string[] = [];
  let n = 0;
  for (const l of d.lines) {
    const rule = l.rule ?? (purchase ? f.vatRules.input18Full : f.vatRules.output18);
    lineIds.push((await c.query<{ id: string }>(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, description,
         quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id,
         vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,$3,'2',$4,$5,'שורה סינתטית',10000,$6,0,$7,$8,$9,$10) RETURNING id`,
      [f.tenantId, docId, ++n, l.item ?? null, l.sku ?? null, l.base * 10_000, l.base, rule, l.bps ?? 1800, l.vat],
    )).rows[0]!.id);
  }
  return { docId, lineIds };
}

const asU1 = <T>(f: L5Fixture, fn: (c: Client) => Promise<T>) => withR3(DB, 'il_erp_tier3_post', f.tenantId, f.keys.u1, fn);

async function finalizeNew(f: L5Fixture, d: DocIn): Promise<{ docId: string; status: string }> {
  return asU1(f, async (c) => {
    const { docId } = await draft(c, f, d);
    return { docId, status: await finalize(c, f, docId) };
  });
}

async function pgError(p: Promise<unknown>): Promise<{ code?: string; message: string }> {
  try {
    await p;
  } catch (e) {
    const err = e as { code?: string; message: string };
    return { code: err.code, message: err.message };
  }
  throw new Error('expected a refusal, the call was accepted');
}

const halfUp18 = (base: number) => Math.round((base * 1800) / 10_000);

describe('BH-48 / BH-49 — input VAT upper bound on 700 / 710 and the kernel-owned SKU snapshot', () => {
  let f: L5Fixture;
  let h: Ring2TenantFixture;
  let pool: Pool;

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    // h: a history tenant, still open for ledger.import_document (no posting before the import tests)
    h = await seedRing2Tenant(DB, { environment: 'SANDBOX', vatId: '510000094', deductionsFileNo: '910000058', legalName: 'חברה סינתטית היסטוריה בע"מ' });
    f = await seedL5Tenant(DB, { env: 'LIVE', vatId: '510000037', deductionsFileNo: '910000033', legalName: 'חברה סינתטית תשומות בע"מ' });
    pool = gatewayPool(DB);
  }, 240_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ history import
  describe('history import (ledger.import_document) keeps legacy data as loaded', () => {
    it('a legacy 700 line with VAT above base x rate loads, and its legacy SKU text stays exactly as loaded', async () => {
      const docId = await withRing2RoleTx(DB, 'il_erp_tier3_post', h.tenantId, async (c) => {
        const b = (await c.query<{ id: string }>(
          `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
           VALUES ($1,'LEGACY_131','hist-synthetic.zip',$2,'CP862_VISUAL',$3) RETURNING id`,
          [h.tenantId, randomBytes(32), h.ownerId])).rows[0]!.id;
        return (await c.query<{ id: string }>(
          `SELECT ledger.import_document($1,$2,$3::jsonb,$4::jsonb,'[]'::jsonb,$5) AS id`,
          [h.tenantId, b, JSON.stringify({
            doc_type: '700', doc_no: 'H700000901', supplier_id: h.suppliers.local1, supplier_doc_no: 'SYN-LEG-1',
            snapshot_name: 'ספק היסטורי סינתטי', snapshot_vat_id: '510000060', doc_date: '2025-03-10',
            amount_before_discount_agorot: 2500, doc_discount_agorot: 0, amount_after_discount_agorot: 2500,
            vat_amount_agorot: 5000, total_inc_vat_agorot: 7500,
          }), JSON.stringify([{
            line_no: 1, transaction_type: '2', sku_snapshot: 'LEGACY-SKU 7', description: 'שורה היסטורית',
            quantity_scaled4: 10000, unit_price_ex_vat_micros: 25_000_000, line_total_ex_vat_agorot: 2500,
            vat_rule_id: h.vatRules.input18Full, vat_rate_bps_snapshot: 1800, line_vat_agorot: 5000,
          }]), h.ownerId])).rows[0]!.id;
      });
      const c = new Client({ connectionString: adminDbUrl(DB) });
      await c.connect();
      try {
        const r = (await c.query<{ status: string; sku_snapshot: string; item_id: string | null; line_vat_agorot: string }>(
          `SELECT d.status, dl.sku_snapshot, dl.item_id, dl.line_vat_agorot::text
             FROM ledger.documents d JOIN ledger.document_lines dl ON dl.document_id = d.id WHERE d.id = $1`, [docId])).rows[0]!;
        expect(r).toEqual({ status: 'FINALIZED', sku_snapshot: 'LEGACY-SKU 7', item_id: null, line_vat_agorot: '5000' });
      } finally {
        await c.end();
      }
    });
  });

  // ------------------------------------------------------------------------------------------------ BH-48
  describe('BH-48 input VAT upper bound', () => {
    it('refuses a 700 line of base 25.00 at 18% with VAT 20.00 and with VAT 50.00 (VAT_AMOUNT_MISMATCH, 23514)', async () => {
      for (const vat of [2_000, 5_000]) {
        const e = await pgError(finalizeNew(f, { type: '700', lines: [{ base: 2_500, vat }] }));
        expect(e.message).toMatch(/^VAT_AMOUNT_MISMATCH/);
        expect(e.code).toBe('23514');
      }
    });

    it('refuses one line at half-up + 2, and one line at half-up + 1 (the document bound of BH-29 applies per rate)', async () => {
      await expect(finalizeNew(f, { type: '700', lines: [{ base: 2_500, vat: 452 }] })).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
      await expect(finalizeNew(f, { type: '700', lines: [{ base: 10_002, vat: 1_801 }] })).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
    });

    it('refuses 5 lines that each carry half-up + 1 agora (the per-line tolerance does not accumulate)', async () => {
      const lines = [11_000, 12_000, 13_000, 14_000, 15_000].map((base) => ({ base, vat: halfUp18(base) + 1 }));
      await expect(finalizeNew(f, { type: '700', lines })).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
    });

    it('refuses a line VAT whose sign is not the sign of the base, and VAT on a base of 0', async () => {
      await expect(finalizeNew(f, { type: '700', lines: [{ base: 2_500, vat: 0 }, { base: 2_000, vat: -360 }] }))
        .rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
      await expect(finalizeNew(f, { type: '700', lines: [{ base: 2_500, vat: 450 }, { base: 0, vat: 1 }] }))
        .rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
    });

    it('refuses a 710 supplier credit with VAT above the bound', async () => {
      const inv = await finalizeNew(f, { type: '700', lines: [{ base: 50_000, vat: 9_000 }] });
      expect(inv.status).toBe('FINALIZED');
      await expect(finalizeNew(f, { type: '710', original: inv.docId, lines: [{ base: 2_500, vat: 2_000 }] }))
        .rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
    });

    it('accepts the kernel VAT, one rounding of the document VAT spread over the lines, and a 710 at the rate', async () => {
      expect((await finalizeNew(f, { type: '700', lines: [{ base: 2_500, vat: 450 }] })).status).toBe('FINALIZED');
      // 3 x 100.03 = 300.09 x 18% = 54.0162 -> 54.02, spread as 18.01 + 18.01 + 18.00
      const spread = await finalizeNew(f, { type: '700', lines: [{ base: 10_003, vat: 1_801 }, { base: 10_003, vat: 1_801 }, { base: 10_003, vat: 1_800 }] });
      expect(spread.status).toBe('FINALIZED');
      const inv = await finalizeNew(f, { type: '700', lines: [{ base: 40_000, vat: 7_200 }] });
      expect((await finalizeNew(f, { type: '710', original: inv.docId, lines: [{ base: 2_500, vat: 450 }] })).status).toBe('FINALIZED');
    });

    it('keeps lower input VAT legal: part of the VAT, and snapshot 0 with VAT 0 at the 18% rule', async () => {
      expect((await finalizeNew(f, { type: '700', lines: [{ base: 2_500, vat: 300 }] })).status).toBe('FINALIZED');
      expect((await finalizeNew(f, { type: '700', lines: [{ base: 2_500, vat: 0, bps: 0 }] })).status).toBe('FINALIZED');
    });

    it('import VAT: a 700 line under the PCN874 type R rule is not bounded per agora; it posts to the import VAT account', async () => {
      // Customs computes the import VAT on the customs value and rounds it to whole shekels: 25.00 x 18% = 4.50 is paid
      // as 5.00. The agora bound would refuse it. The R fact shape (ck_jvf_r_shape: |VAT| <= half-up + 1.00 ILS) stays
      // the limit of an R line. The kernel decides by the rule's PCN874 type R, never by a client flag.
      const r = await finalizeNew(f, { type: '700', customsDeclNo: '612345674', lines: [{ base: 2_500, vat: 500, rule: f.vatRules.input18ImportR }] });
      expect(['FINALIZED', 'PENDING_SHAAM']).toContain(r.status);
      const jl = await q<{ amt: string }>(DB, f,
        `SELECT COALESCE(sum(jl.base_amount_agorot), 0)::text AS amt
           FROM ledger.journal_entries je JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
          WHERE je.tenant_id = $1 AND je.source_doc_id = $2 AND jl.account_id = $3 AND jl.side = 'DEBIT'`,
        [f.tenantId, r.docId, f.accounts.vatInputImportOther]);
      expect(jl[0]!.amt).toBe('500');
      // the same VAT under the plain input rule (type T) is refused by the new bound
      await expect(finalizeNew(f, { type: '700', lines: [{ base: 2_500, vat: 500 }] })).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
      // the R rule is still bound to its rate: a wrong snapshot is refused as before
      await expect(finalizeNew(f, { type: '700', customsDeclNo: '612345674', lines: [{ base: 2_500, vat: 500, rule: f.vatRules.input18ImportR, bps: 1700 }] }))
        .rejects.toThrow(/VAT_RATE_MISMATCH/);
    });

    it('customer documents keep the BH-03 / BH-29 tests unchanged', async () => {
      await expect(finalizeNew(f, { type: '305', lines: [{ base: 2_500, vat: 452 }] })).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
      await expect(finalizeNew(f, { type: '305', lines: [{ base: 2_500, vat: 300 }] })).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
      expect((await finalizeNew(f, { type: '305', lines: [{ base: 10_003, vat: 1_800 }] })).status).toBe('FINALIZED');
    });

    it('keeps owner, SECURITY DEFINER, STABLE, search_path and grants of ledger._kernel_check_document_line_math', async () => {
      const r = await q<{ owner: string; secdef: boolean; vol: string; cfg: string[]; acl: string }>(DB, f,
        `SELECT pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS secdef, p.provolatile::text AS vol, p.proconfig AS cfg,
                p.proacl::text AS acl
           FROM pg_proc p WHERE p.oid = 'ledger._kernel_check_document_line_math(uuid,uuid)'::regprocedure`);
      expect(r[0]).toEqual({
        owner: 'il_erp_guard', secdef: true, vol: 's', cfg: ['search_path=pg_catalog, public, ledger'],
        acl: '{il_erp_guard=X/il_erp_guard}',
      });
    });
  });

  // ------------------------------------------------------------------------------------------------ BH-49
  describe('BH-49 the kernel owns document_lines.sku_snapshot', () => {
    const skuOf = async (itemId: string) =>
      (await q<{ s: string }>(DB, f, `SELECT internal_sku AS s FROM ledger.items WHERE id = $1`, [itemId]))[0]!.s;
    const lineSku = async (lineId: string) =>
      (await q<{ s: string | null }>(DB, f, `SELECT sku_snapshot AS s FROM ledger.document_lines WHERE id = $1`, [lineId]))[0]!.s;

    it('a client line with item_id and no snapshot gets the item SKU, and the FINALIZED document keeps it', async () => {
      const item = await newItem(DB, f, 'SERVICE');
      const { docId, lineIds } = await asU1(f, async (c) => {
        const d = await draft(c, f, { type: '305', lines: [{ base: 10_000, vat: 1_800, item }] });
        await finalize(c, f, d.docId);
        return d;
      });
      const st = await q<{ status: string }>(DB, f, `SELECT status FROM ledger.documents WHERE id = $1`, [docId]);
      expect(st[0]!.status).toBe('FINALIZED');
      expect(await lineSku(lineIds[0]!)).toBe(await skuOf(item));
    });

    it('refuses a client snapshot that is not the item SKU (SKU_SNAPSHOT_MISMATCH, 23514), at insert and at update', async () => {
      const item = await newItem(DB, f, 'SERVICE');
      const e = await pgError(asU1(f, (c) => draft(c, f, { type: '305', lines: [{ base: 10_000, vat: 1_800, item, sku: 'WRONG-SKU-X' }] })));
      expect(e.message).toMatch(/^SKU_SNAPSHOT_MISMATCH/);
      expect(e.code).toBe('23514');
      const d = await asU1(f, (c) => draft(c, f, { type: '305', lines: [{ base: 10_000, vat: 1_800, item }] }));
      const e2 = await pgError(asU1(f, (c) => c.query(`UPDATE ledger.document_lines SET sku_snapshot = 'ZZ-NOT-AN-ITEM' WHERE id = $1`, [d.lineIds[0]])));
      expect(e2.message).toMatch(/^SKU_SNAPSHOT_MISMATCH/);
      expect(e2.code).toBe('23514');
    });

    it('accepts a client snapshot equal to the item SKU; a line without item keeps its client text', async () => {
      const item = await newItem(DB, f, 'SERVICE');
      const sku = await skuOf(item);
      const d = await asU1(f, (c) => draft(c, f, { type: '305', lines: [{ base: 10_000, vat: 1_800, item, sku }, { base: 5_000, vat: 900, sku: 'FREE-TXT-1' }] }));
      expect(await lineSku(d.lineIds[0]!)).toBe(sku);
      expect(await lineSku(d.lineIds[1]!)).toBe('FREE-TXT-1');
    });

    it('a draft line moved to another item takes the new item SKU when the client leaves the snapshot alone', async () => {
      const a = await newItem(DB, f, 'SERVICE');
      const b = await newItem(DB, f, 'SERVICE');
      const d = await asU1(f, (c) => draft(c, f, { type: '305', lines: [{ base: 10_000, vat: 1_800, item: a }] }));
      expect(await lineSku(d.lineIds[0]!)).toBe(await skuOf(a));
      await asU1(f, (c) => c.query(`UPDATE ledger.document_lines SET item_id = $2 WHERE id = $1`, [d.lineIds[0], b]));
      expect(await lineSku(d.lineIds[0]!)).toBe(await skuOf(b));
    });

    it('ap_inbox_match writes the item SKU on the lines of the DRAFT 700 (and the 600 line has it too)', async () => {
      const gr = await receiveGoods(DB, f, 2, 9_000);
      const inbox = await inboxInvoice(DB, f, { net: 18_000, vat: 3_240 });
      const agent = await connectAgent(pool, f.agentKey);
      let docId: string;
      try {
        const m = await agent.call('ap_inbox_match', { inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID() });
        expect(m.body.status, JSON.stringify(m.body)).toBe('READY_TO_BOOK');
        docId = m.body.document_id as string;
      } finally {
        await agent.close();
      }
      const sku = await skuOf(gr.item);
      const rows = await q<{ doc_type: string; s: string | null }>(DB, f,
        `SELECT d.doc_type, dl.sku_snapshot AS s FROM ledger.document_lines dl JOIN ledger.documents d ON d.id = dl.document_id
          WHERE dl.document_id IN ($1, $2) ORDER BY d.doc_type`, [gr.docId, docId]);
      expect(rows).toEqual([{ doc_type: '600', s: sku }, { doc_type: '700', s: sku }]);
    });

    it('no FINALIZED native line with an item has a snapshot that differs from the item SKU', async () => {
      const bad = await adminTx(DB, null, async (c) => (await c.query(
        `SELECT dl.id FROM ledger.document_lines dl
           JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
           JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id
          WHERE d.status = 'FINALIZED' AND d.import_batch_id IS NULL AND dl.sku_snapshot IS DISTINCT FROM i.internal_sku`)).rows);
      expect(bad).toEqual([]);
    });
  });
});
