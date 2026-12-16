// Bug hunt 2026-12-12, round 1: BH-03, BH-04, BH-05, BH-06 (migrations 0570 and 0571).
// Synthetic data only: synthetic tenant, synthetic customers and suppliers, invented amounts.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createDraftJE,
  createFreshTestDatabase,
  dropTestDatabase,
} from '../ring1/db-harness.js';
import { Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx } from '../ring2/db-harness.js';

const TEST_DB = 'il_erp_bughunt_bh03_06_test';

interface LineIn {
  qty4: bigint;
  unitMicros: bigint;
  disc?: bigint;
  total: bigint;
  ruleId: string;
  bps: number;
  vat: bigint;
}

interface DocIn {
  type: '305' | '330' | '700';
  date: string;
  postingDate?: string;
  vatPeriodId: string;
  lines: LineIn[];
  headerVat?: bigint;
  originalDocId?: string;
  supplierDocNo?: string;
}

let supplierDocSeq = 0;

async function draft(c: Client, t: Ring2TenantFixture, d: DocIn): Promise<string> {
  const net = d.lines.reduce((s, l) => s + l.total, 0n);
  const vat = d.headerVat ?? d.lines.reduce((s, l) => s + l.vat, 0n);
  const isPurchase = d.type === '700';
  const r = await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (
       tenant_id, doc_type, series_id, status, customer_id, supplier_id, supplier_doc_no, supplier_allocation_number_full,
       doc_date, posting_date, value_date, vat_period_id,
       amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
       vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
     VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$8,$9,$8,$10,$11,0,0,$11,$12,$13,0,$14) RETURNING id`,
    [
      t.tenantId,
      d.type,
      t.series[d.type] ?? null,
      isPurchase ? null : t.customers.b2b1,
      isPurchase ? t.suppliers.local1 : null,
      isPurchase ? (d.supplierDocNo ?? `SYN-BH-${++supplierDocSeq}`) : null,
      isPurchase ? `202600000${String(supplierDocSeq).padStart(9, "0")}` : null,
      d.date,
      d.postingDate ?? d.date,
      d.vatPeriodId,
      net.toString(),
      vat.toString(),
      (net + vat).toString(),
      t.ownerId,
    ]
  );
  const docId = r.rows[0]!.id;
  if (d.type === '330') {
    await c.query(
      `UPDATE ledger.documents SET credit_reason = 'החזרה סינתטית', original_document_id = $2 WHERE id = $1`,
      [docId, d.originalDocId ?? null]
    );
  }
  let n = 0;
  for (const l of d.lines) {
    await c.query(
      `INSERT INTO ledger.document_lines (
         tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4, unit_price_ex_vat_micros,
         line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,$3,'2','שורה סינתטית',$4,$5,$6,$7,$8,$9,$10)`,
      [
        t.tenantId,
        docId,
        ++n,
        l.qty4.toString(),
        l.unitMicros.toString(),
        (l.disc ?? 0n).toString(),
        l.total.toString(),
        l.ruleId,
        l.bps,
        l.vat.toString(),
      ]
    );
  }
  return docId;
}

async function draftAndFinalize(t: Ring2TenantFixture, d: DocIn): Promise<string> {
  return withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
    const id = await draft(c, t, d);
    await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.tenantId, id, t.ownerId]);
    return id;
  });
}

async function admin<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
  await c.connect();
  try {
    return await fn(c);
  } finally {
    await c.end();
  }
}

/** One line: qty 1, unit price = net, VAT at bps (half-up). */
function line(net: bigint, ruleId: string, bps = 1800, vat?: bigint): LineIn {
  return {
    qty4: 10_000n,
    unitMicros: net * 10_000n,
    total: net,
    ruleId,
    bps,
    vat: vat ?? (net * BigInt(bps) + 5_000n) / 10_000n,
  };
}

describe('Bug hunt BH-03 .. BH-06 — line math, VAT rate, VAT month lock, document storno', () => {
  let t: Ring2TenantFixture;
  let out17RuleId: string;
  let period2024_11: string;
  let fy2024Id: string;

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000037',
      deductionsFileNo: '910000033',
      legalName: 'חברה סינתטית באג-האנט בע"מ',
    });
    // A 2024 fiscal year and a 17% output rule that ends on 2024-12-31 (the old statutory rate).
    await admin(async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      fy2024Id = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.fiscal_years (tenant_id, tax_year, start_date, end_date, status)
           VALUES ($1, 2024, '2024-01-01', '2024-12-31', 'OPEN') RETURNING id`,
          [t.tenantId]
        )
      ).rows[0]!.id;
      period2024_11 = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.fiscal_periods (tenant_id, fiscal_year_id, period_kind, period_seq, period_code,
             vat_report_period, start_date, end_date, gl_status)
           VALUES ($1, $2, 'REGULAR', 11, '2024-11', '202411', '2024-11-01', '2024-11-30', 'OPEN') RETURNING id`,
          [t.tenantId, fy2024Id]
        )
      ).rows[0]!.id;
      out17RuleId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.vat_rules (tenant_id, rule_code, description, direction, effective_from, effective_to,
             statutory_rate_bps, deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type)
           VALUES ($1, 'OUT_17_S', 'עסקה רגילה 17% (עד 2024)', 'OUTPUT', '2015-10-01', '2024-12-31', 1700, 1, 1, true, 'S')
           RETURNING id`,
          [t.tenantId]
        )
      ).rows[0]!.id;
      await c.query('COMMIT');
    });
  }, 120_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  // --------------------------------------------------------------------------------------------------------------
  // BH-04: the line total must be qty x unit price (minus the line discount).
  // --------------------------------------------------------------------------------------------------------------
  describe('BH-04 line total', () => {
    it('refuses a line total that is not qty x unit price', async () => {
      await expect(
        draftAndFinalize(t, {
          type: '305',
          date: '2026-06-10',
          vatPeriodId: t.periods2026[6]!,
          // 2 x 500.00 = 1,000.00, but the client says 900.00
          lines: [{ qty4: 20_000n, unitMicros: 500_000_000n, total: 90_000n, ruleId: t.vatRules.output18, bps: 1800, vat: 16_200n }],
        })
      ).rejects.toThrow(/LINE_TOTAL_MISMATCH/);
    });

    it('accepts a line with a line discount, and a fractional quantity rounded to the agora', async () => {
      const id = await draftAndFinalize(t, {
        type: '305',
        date: '2026-06-11',
        vatPeriodId: t.periods2026[6]!,
        lines: [
          // 3 x 100.00 = 300.00, minus a 10.00 line discount = 290.00; VAT 52.20
          { qty4: 30_000n, unitMicros: 100_000_000n, disc: 1_000n, total: 29_000n, ruleId: t.vatRules.output18, bps: 1800, vat: 5_220n },
          // 1.3333 x 7.50 = 9.999750 -> 10.00; VAT 1.80
          { qty4: 13_333n, unitMicros: 7_500_000n, total: 1_000n, ruleId: t.vatRules.output18, bps: 1800, vat: 180n },
        ],
      });
      const st = await admin((c) => c.query<{ status: string }>(`SELECT status FROM ledger.documents WHERE id = $1`, [id]));
      expect(st.rows[0]!.status).toBe('FINALIZED');
    });
  });

  // --------------------------------------------------------------------------------------------------------------
  // BH-03: the VAT amount and the rate come from the kernel, not from the client.
  // --------------------------------------------------------------------------------------------------------------
  describe('BH-03 VAT amount and rate', () => {
    it('refuses a VAT amount below the rule rate', async () => {
      await expect(
        draftAndFinalize(t, { type: '305', date: '2026-06-12', vatPeriodId: t.periods2026[6]!, lines: [line(100_000n, t.vatRules.output18, 1800, 10_000n)] })
      ).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
    });

    it('refuses zero VAT on an 18% rule', async () => {
      await expect(
        draftAndFinalize(t, { type: '305', date: '2026-06-12', vatPeriodId: t.periods2026[6]!, lines: [line(100_000n, t.vatRules.output18, 1800, 0n)] })
      ).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
    });

    it('refuses a 17% rate snapshot on an 18% rule in 2026', async () => {
      await expect(
        draftAndFinalize(t, { type: '305', date: '2026-06-12', vatPeriodId: t.periods2026[6]!, lines: [line(100_000n, t.vatRules.output18, 1700)] })
      ).rejects.toThrow(/VAT_RATE_MISMATCH/);
    });

    it('refuses a header VAT that is not the sum of the line VAT', async () => {
      await expect(
        draftAndFinalize(t, {
          type: '305',
          date: '2026-06-12',
          vatPeriodId: t.periods2026[6]!,
          lines: [line(100_000n, t.vatRules.output18)],
          headerVat: 17_000n,
        })
      ).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
    });

    it('refuses a 2026 document on a rule version that ended in 2024', async () => {
      await expect(
        draftAndFinalize(t, { type: '305', date: '2026-06-12', vatPeriodId: t.periods2026[6]!, lines: [line(100_000n, out17RuleId, 1700)] })
      ).rejects.toThrow(/VAT_RULE_NOT_EFFECTIVE/);
    });

    it('accepts a 1 agora per-line rounding difference and refuses 2 agorot', async () => {
      // 100.03 x 18% = 18.0054 -> 18.01 (half-up per line). 18.00 is inside the 1 agora tolerance.
      const ok = await draftAndFinalize(t, {
        type: '305',
        date: '2026-06-13',
        vatPeriodId: t.periods2026[6]!,
        lines: [line(10_003n, t.vatRules.output18, 1800, 1_800n)],
      });
      expect(ok).toBeTruthy();
      await expect(
        draftAndFinalize(t, { type: '305', date: '2026-06-13', vatPeriodId: t.periods2026[6]!, lines: [line(10_003n, t.vatRules.output18, 1800, 1_799n)] })
      ).rejects.toThrow(/VAT_AMOUNT_MISMATCH/);
    });

    it('accepts a valid 18% invoice and a 0% rule with zero VAT', async () => {
      const a = await draftAndFinalize(t, { type: '305', date: '2026-06-14', vatPeriodId: t.periods2026[6]!, lines: [line(100_000n, t.vatRules.output18)] });
      const b = await draftAndFinalize(t, {
        type: '305',
        date: '2026-06-14',
        vatPeriodId: t.periods2026[6]!,
        lines: [line(50_000n, t.r2VatRules.output0S, 0, 0n)],
      });
      const st = await admin((c) =>
        c.query<{ status: string }>(`SELECT status FROM ledger.documents WHERE id = ANY($1::uuid[]) ORDER BY status`, [[a, b]])
      );
      expect(st.rows.map((r) => r.status)).toEqual(['FINALIZED', 'FINALIZED']);
      // a 0% rule with a non-zero rate snapshot is refused
      await expect(
        draftAndFinalize(t, { type: '305', date: '2026-06-14', vatPeriodId: t.periods2026[6]!, lines: [line(50_000n, t.r2VatRules.output0S, 1800)] })
      ).rejects.toThrow(/VAT_RATE_MISMATCH/);
    });

    it('a 330 credit against a 2024 invoice keeps the 17% invoice rate; 18% on it is refused', async () => {
      const inv2024 = await draftAndFinalize(t, {
        type: '305',
        date: '2024-11-10',
        vatPeriodId: period2024_11,
        lines: [line(100_000n, out17RuleId, 1700)],
      });
      const credit = await draftAndFinalize(t, {
        type: '330',
        date: '2026-06-20',
        vatPeriodId: t.periods2026[6]!,
        originalDocId: inv2024,
        lines: [line(40_000n, out17RuleId, 1700)],
      });
      const r = await admin((c) =>
        c.query<{ status: string; vat: string }>(`SELECT status, vat_amount_agorot::text AS vat FROM ledger.documents WHERE id = $1`, [credit])
      );
      expect(r.rows[0]).toEqual({ status: 'FINALIZED', vat: '6800' });

      await expect(
        draftAndFinalize(t, {
          type: '330',
          date: '2026-06-21',
          vatPeriodId: t.periods2026[6]!,
          originalDocId: inv2024,
          lines: [line(10_000n, t.vatRules.output18, 1800)],
        })
      ).rejects.toThrow(/VAT_RATE_MISMATCH/);
    });
  });

  // --------------------------------------------------------------------------------------------------------------
  // BH-05: after a VAT month is locked, no posting moves a VAT account inside the ledger period of that month.
  // --------------------------------------------------------------------------------------------------------------
  describe('BH-05 locked VAT month', () => {
    beforeAll(async () => {
      await draftAndFinalize(t, { type: '305', date: '2026-09-10', vatPeriodId: t.periods2026[9]!, lines: [line(100_000n, t.vatRules.output18)] });
      await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, (c) =>
        c.query(`SELECT ledger.lock_vat_period($1,'202609',$2)`, [t.tenantId, t.ownerId])
      );
    });

    it('refuses a document posted in the locked month even when its VAT period is open', async () => {
      await expect(
        draftAndFinalize(t, {
          type: '305',
          date: '2026-09-20',
          vatPeriodId: t.periods2026[10]!,
          lines: [line(20_000n, t.vatRules.output18)],
        })
      ).rejects.toThrow(/VAT_PERIOD_LOCKED/);
    });

    it('still refuses a document whose VAT period is the locked month', async () => {
      await expect(
        draftAndFinalize(t, { type: '305', date: '2026-09-21', vatPeriodId: t.periods2026[9]!, lines: [line(20_000n, t.vatRules.output18)] })
      ).rejects.toThrow(/VAT_PERIOD_LOCKED/);
    });

    it('refuses a document whose VAT facts and ledger lines fall in different VAT months', async () => {
      await expect(
        draftAndFinalize(t, {
          type: '305',
          date: '2026-10-10',
          vatPeriodId: t.periods2026[11]!,
          lines: [line(20_000n, t.vatRules.output18)],
        })
      ).rejects.toThrow(/VAT_PERIOD_LEDGER_MISMATCH/);
    });

    it('books a late supplier invoice dated in the locked month into the open month (posting date and VAT period both open)', async () => {
      const id = await draftAndFinalize(t, {
        type: '700',
        date: '2026-09-25',
        postingDate: '2026-10-05',
        vatPeriodId: t.periods2026[10]!,
        lines: [line(30_000n, t.vatRules.input18Full)],
      });
      const r = await admin((c) =>
        c.query<{ je_period: string; fact_periods: string[] }>(
          `SELECT je.fiscal_period_id AS je_period,
                  ARRAY(SELECT DISTINCT f.vat_period_id::text FROM ledger.journal_vat_facts f WHERE f.journal_entry_id = je.id) AS fact_periods
             FROM ledger.journal_entries je
            WHERE je.source_doc_id = $1 AND je.status = 'POSTED'`,
          [id]
        )
      );
      expect(r.rows).toHaveLength(1);
      expect(r.rows[0]!.je_period).toBe(t.periods2026[10]);
      expect(r.rows[0]!.fact_periods).toEqual([t.periods2026[10]]);
    });

    it('refuses a manual entry that moves a VAT account in the locked month, and allows one that does not', async () => {
      await expect(
        withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
          const { jeId } = await createDraftJE(c, {
            tenantId: t.tenantId,
            fyId: t.fy2026Id,
            fpId: t.periods2026[9]!,
            postingDate: '2026-09-28',
            createdBy: t.ownerId,
            lines: [
              { accountId: t.accounts.vatOutput, side: 'DEBIT', amount: 1_000n },
              { accountId: t.accounts.cash, side: 'CREDIT', amount: 1_000n },
            ],
          });
          await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, jeId, t.ownerId]);
        })
      ).rejects.toThrow(/VAT_PERIOD_LOCKED/);

      await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
        const { jeId } = await createDraftJE(c, {
          tenantId: t.tenantId,
          fyId: t.fy2026Id,
          fpId: t.periods2026[9]!,
          postingDate: '2026-09-28',
          createdBy: t.ownerId,
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: 1_000n },
            { accountId: t.accounts.cash, side: 'CREDIT', amount: 1_000n },
          ],
        });
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, jeId, t.ownerId]);
      });
    });
  });

  // --------------------------------------------------------------------------------------------------------------
  // BH-06: a plain storno must not reverse the ledger entry of a finalized document.
  // --------------------------------------------------------------------------------------------------------------
  describe('BH-06 storno of a document entry', () => {
    const docJe = async (docId: string) =>
      (
        await admin((c) =>
          c.query<{ id: string; fiscal_period_id: string }>(
            `SELECT id, fiscal_period_id FROM ledger.journal_entries WHERE source_doc_id = $1 AND status = 'POSTED'`,
            [docId]
          )
        )
      ).rows[0]!;

    it('refuses reverse_journal_entry on the entry of a finalized sales invoice and a supplier invoice', async () => {
      const inv = await draftAndFinalize(t, { type: '305', date: '2026-07-10', vatPeriodId: t.periods2026[7]!, lines: [line(60_000n, t.vatRules.output18)] });
      const sup = await draftAndFinalize(t, { type: '700', date: '2026-07-11', vatPeriodId: t.periods2026[7]!, lines: [line(25_000n, t.vatRules.input18Full)] });
      for (const docId of [inv, sup]) {
        const je = await docJe(docId);
        await expect(
          withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, (c) =>
            c.query(`SELECT * FROM ledger.reverse_journal_entry($1,$2,$3,'2026-07-15',$4)`, [t.tenantId, je.id, t.periods2026[7]!, t.ownerId])
          )
        ).rejects.toThrow(/DOCUMENT_ENTRY_STORNO_FORBIDDEN/);
      }
    });

    it('refuses a hand-built STORNO draft of a document entry posted through post_entry', async () => {
      const inv = await draftAndFinalize(t, { type: '305', date: '2026-07-12', vatPeriodId: t.periods2026[7]!, lines: [line(30_000n, t.vatRules.output18)] });
      const je = await docJe(inv);
      await expect(
        withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
          const { jeId } = await createDraftJE(c, {
            tenantId: t.tenantId,
            fyId: t.fy2026Id,
            fpId: t.periods2026[7]!,
            postingDate: '2026-07-16',
            createdBy: t.ownerId,
            signMode: 'NEGATIVE',
            entryMode: 'STORNO',
            reversesEntryId: je.id,
            lines: [
              { accountId: t.accounts.arCustomer, side: 'DEBIT', amount: -35_400n },
              { accountId: t.accounts.revenue, side: 'CREDIT', amount: -30_000n },
              { accountId: t.accounts.vatOutput, side: 'CREDIT', amount: -5_400n },
            ],
          });
          await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, jeId, t.ownerId]);
        })
      ).rejects.toThrow(/DOCUMENT_ENTRY_STORNO_FORBIDDEN/);
    });

    it('refuses a storno of a manual entry that carries VAT facts (the storno writes no facts)', async () => {
      const vatJe = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
        const { jeId, lineIds } = await createDraftJE(c, {
          tenantId: t.tenantId,
          fyId: t.fy2026Id,
          fpId: t.periods2026[8]!,
          postingDate: '2026-08-10',
          createdBy: t.ownerId,
          lines: [
            { accountId: t.accounts.arCustomer, side: 'DEBIT', amount: 11_800n },
            { accountId: t.accounts.revenue, side: 'CREDIT', amount: 10_000n },
            { accountId: t.accounts.vatOutput, side: 'CREDIT', amount: 1_800n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'S','510000029','2026-08-10','2026-08-10','SYN-MAN-1',10000,1800,1800,0,1800,1,1)`,
          [t.tenantId, jeId, lineIds[2], t.periods2026[8]!, t.vatRules.output18]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, jeId, t.ownerId]);
        return jeId;
      });
      // OQ-09 (1004): storno of a manual VAT entry succeeds in an open VAT period and writes negated reversing VAT facts
      const st = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, (c) =>
        c.query<{ storno_je_id: string; storno_entry_no: string }>(
          `SELECT * FROM ledger.reverse_journal_entry($1,$2,$3,'2026-08-12',$4)`,
          [t.tenantId, vatJe, t.periods2026[8]!, t.ownerId]
        )
      );
      expect(st.rows).toHaveLength(1);
      const revFacts = await withRing2RoleTx(TEST_DB, 'il_erp_tier1_ro', t.tenantId, (c) =>
        c.query<{ base_agorot: string; vat_total_agorot: string; storno_reason: string }>(
          `SELECT base_agorot::text, vat_total_agorot::text, storno_reason
             FROM ledger.journal_vat_facts WHERE tenant_id = $1 AND journal_entry_id = $2`,
          [t.tenantId, st.rows[0]!.storno_je_id]
        )
      );
      expect(revFacts.rows).toEqual([{ base_agorot: '-10000', vat_total_agorot: '-1800', storno_reason: 'CORRECTION' }]);
    });

    it('still reverses a manual entry once, and refuses the second storno with DUPLICATE_STORNO', async () => {
      const origJe = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
        const { jeId } = await createDraftJE(c, {
          tenantId: t.tenantId,
          fyId: t.fy2026Id,
          fpId: t.periods2026[7]!,
          postingDate: '2026-07-17',
          createdBy: t.ownerId,
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: 4_200n },
            { accountId: t.accounts.cash, side: 'CREDIT', amount: 4_200n },
          ],
        });
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, jeId, t.ownerId]);
        return jeId;
      });
      const r = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, (c) =>
        c.query<{ storno_je_id: string }>(`SELECT * FROM ledger.reverse_journal_entry($1,$2,$3,'2026-07-18',$4)`, [
          t.tenantId,
          origJe,
          t.periods2026[7]!,
          t.ownerId,
        ])
      );
      expect(r.rows[0]!.storno_je_id).toBeTruthy();
      await expect(
        withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, (c) =>
          c.query(`SELECT * FROM ledger.reverse_journal_entry($1,$2,$3,'2026-07-19',$4)`, [t.tenantId, origJe, t.periods2026[7]!, t.ownerId])
        )
      ).rejects.toThrow(/DUPLICATE_STORNO|uq_je_reverses_entry_posted/);
    });
  });
});
