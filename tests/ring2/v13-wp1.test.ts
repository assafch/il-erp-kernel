import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  issueApprovalToken,
  Ring2TenantFixture,
  seedRing2Tenant,
  withRing2RoleTx,
} from './db-harness.js';

const TEST_DB = 'il_erp_ring2_v13_wp1_test';

interface DraftDocInput {
  docType: string;
  seriesId?: string;
  customerId?: string | null;
  supplierId?: string | null;
  supplierDocNo?: string | null;
  supplierAllocNo?: string | null;
  docDate?: string;
  postingDate?: string;
  valueDate?: string;
  vatPeriodId?: string | null;
  dispatchTimestamp?: string | null;
  amountBeforeDisc: bigint;
  docDiscount?: bigint;
  roundingAdj?: bigint;
  vatAmount: bigint;
  isReverseCharge?: boolean;
  isCasualTransaction?: boolean;
  lines?: Array<{
    lineNo: number;
    desc: string;
    qtyScaled4: bigint;
    unitPriceMicros: bigint;
    lineDiscount?: bigint;
    lineTotalExVat: bigint;
    vatRuleId: string;
    vatRateBps: number;
    lineVat: bigint;
  }>;
}

async function insertDraftDoc(
  c: Client,
  t: Ring2TenantFixture,
  inp: DraftDocInput
): Promise<{ docId: string; lineIds: string[] }> {
  const docDate = inp.docDate ?? '2026-06-15';
  const postingDate = inp.postingDate ?? docDate;
  const valueDate = inp.valueDate ?? docDate;
  const disc = inp.docDiscount ?? 0n;
  const roundAdj = inp.roundingAdj ?? 0n;
  const afterDisc = inp.amountBeforeDisc - disc;
  const totalIncVat = afterDisc + inp.vatAmount;
  const seriesId = inp.seriesId ?? t.series[inp.docType] ?? null;

  const dRes = await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (
       tenant_id, doc_type, series_id, status,
       customer_id, supplier_id, supplier_doc_no, supplier_allocation_number_full,
       doc_date, posting_date, value_date, vat_period_id, dispatch_timestamp,
       amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
       amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
       is_reverse_charge, is_casual_transaction, created_by
     ) VALUES (
       $1,$2,$3,'DRAFT',
       $4,$5,$6,$7,
       $8,$9,$10,$11,$12,
       $13,$14,$15,
       $16,$17,$18,
       $19,$20,$21
     ) RETURNING id`,
    [
      t.tenantId,
      inp.docType,
      seriesId,
      inp.customerId ?? null,
      inp.supplierId ?? null,
      inp.supplierDocNo ?? null,
      inp.supplierAllocNo ?? null,
      docDate,
      postingDate,
      valueDate,
      inp.vatPeriodId === undefined ? t.periods2026[6]! : inp.vatPeriodId,
      inp.dispatchTimestamp ?? null,
      inp.amountBeforeDisc.toString(),
      disc.toString(),
      roundAdj.toString(),
      afterDisc.toString(),
      inp.vatAmount.toString(),
      totalIncVat.toString(),
      inp.isReverseCharge ?? false,
      inp.isCasualTransaction ?? false,
      t.ownerId,
    ]
  );
  const docId = dRes.rows[0]!.id;
  const lineIds: string[] = [];

  for (const ln of inp.lines ?? []) {
    const lRes = await c.query<{ id: string }>(
      `INSERT INTO ledger.document_lines (
         tenant_id, document_id, line_no, transaction_type, description,
         quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot,
         line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
       ) VALUES ($1,$2,$3,'2',$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
      [
        t.tenantId,
        docId,
        ln.lineNo,
        ln.desc,
        ln.qtyScaled4.toString(),
        ln.unitPriceMicros.toString(),
        (ln.lineDiscount ?? 0n).toString(),
        ln.lineTotalExVat.toString(),
        ln.vatRuleId,
        ln.vatRateBps,
        ln.lineVat.toString(),
      ]
    );
    lineIds.push(lRes.rows[0]!.id);
  }
  return { docId, lineIds };
}

async function postManualJe(
  c: Client,
  t: Ring2TenantFixture,
  opts: {
    fyId: string;
    fpId: string;
    postingDate: string;
    entryMode?: string;
    desc: string;
    lines: Array<{ accountId: string; side: 'DEBIT' | 'CREDIT'; amount: bigint }>;
  }
): Promise<{ jeId: string; entryNo: string }> {
  const jeRes = await c.query<{ id: string }>(
    `INSERT INTO ledger.journal_entries (
       tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
       entry_type_label, posting_date, doc_date, value_date, description, created_by
     ) VALUES ($1,$2,$3,'DRAFT','POSITIVE',$4,'פקודה ידנית',$5,$5,$5,$6,$7)
     RETURNING id`,
    [
      t.tenantId,
      opts.fyId,
      opts.fpId,
      opts.entryMode ?? 'GENERAL',
      opts.postingDate,
      opts.desc,
      t.ownerId,
    ]
  );
  const jeId = jeRes.rows[0]!.id;
  for (let i = 0; i < opts.lines.length; i++) {
    const ln = opts.lines[i]!;
    await c.query(
      `INSERT INTO ledger.journal_lines (
         tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot
       ) VALUES ($1,$2,$3,$4,$5,$6)`,
      [t.tenantId, jeId, i + 1, ln.accountId, ln.side, ln.amount.toString()]
    );
  }
  const pRes = await c.query<{ post_entry: string }>(
    `SELECT ledger.post_entry($1,$2,$3,NULL,NULL) AS post_entry`,
    [t.tenantId, jeId, t.ownerId]
  );
  return { jeId, entryNo: pRes.rows[0]!.post_entry };
}

describe('Ring 1-2 v1.3 WP-1 Additive Patch Torture Suite (0010)', () => {
  let tA: Ring2TenantFixture;
  let tB: Ring2TenantFixture;
  let tTb: Ring2TenantFixture;
  let tWo: Ring2TenantFixture;
  let tArch: Ring2TenantFixture;

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    tA = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000011',
      deductionsFileNo: '910000017',
      legalName: 'חברה סינתטית v1.3 א בע"מ',
    });
    tB = await seedRing2Tenant(TEST_DB, {
      environment: 'SANDBOX',
      vatId: '510000029',
      deductionsFileNo: '910000025',
      legalName: 'חברה סינתטית v1.3 ב בע"מ',
    });
    tTb = await seedRing2Tenant(TEST_DB, {
      environment: 'SANDBOX',
      vatId: '510000086',
      deductionsFileNo: '910000033',
      legalName: 'חברה סינתטית מאזן דינמי בע"מ',
    });
    tWo = await seedRing2Tenant(TEST_DB, {
      environment: 'SANDBOX',
      vatId: '510000094',
      deductionsFileNo: '910000041',
      legalName: 'חברה סינתטית יתרות זניחות בע"מ',
    });
    tArch = await seedRing2Tenant(TEST_DB, {
      environment: 'SANDBOX',
      vatId: '510000102',
      deductionsFileNo: '910000058',
      legalName: 'חברה סינתטית ארכיון בע"מ',
    });
  }, 60_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  // --------------------------------------------------------------------------
  // TEST 1: PAIN-29 / PAIN-68 — VAT Union ID (PCN874 vs Legal/856/1.31)
  // --------------------------------------------------------------------------
  it('T01 [PAIN-29/68]: vat_union_id routes PCN874 facts while preserving legal vat_id on documents', async () => {
    // Reject invalid check-digit VAT Union ID
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
        await c.query(
          `UPDATE ledger.suppliers SET vat_union_id = '558000015' WHERE id = $1`,
          [tA.suppliers.local1]
        );
      })
    ).rejects.toThrow();

    // Set valid synthetic VAT Union IDs (558000014 for supplier, 558000022 for customer)
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
      await c.query(
        `UPDATE ledger.suppliers SET vat_union_id = '558000014' WHERE id = $1`,
        [tA.suppliers.local1]
      );
      await c.query(
        `UPDATE ledger.customers SET vat_union_id = '558000022' WHERE id = $1`,
        [tA.customers.b2b1]
      );

      // Finalize Supplier 700 (below SHAAM threshold)
      const { docId: supDocId } = await insertDraftDoc(c, tA, {
        docType: '700',
        supplierId: tA.suppliers.local1,
        supplierDocNo: 'SUP-UNI-001',
        amountBeforeDisc: 10_000n,
        vatAmount: 1_800n,
        lines: [
          {
            lineNo: 1,
            desc: 'רכש מספק באיחוד עוסקים',
            qtyScaled4: 10_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: tA.vatRules.input18Full,
            vatRateBps: 1800,
            lineVat: 1_800n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tA.tenantId, supDocId, tA.ownerId]);

      const supSnap = await c.query<{ snapshot_vat_id: string }>(
        `SELECT snapshot_vat_id FROM ledger.documents WHERE id = $1`,
        [supDocId]
      );
      expect(supSnap.rows[0]!.snapshot_vat_id).toBe('510000060'); // Legal entity ID preserved for 856 & 1.31!

      const supJvf = await c.query<{ counterparty_vat_id: string }>(
        `SELECT jvf.counterparty_vat_id
           FROM ledger.journal_vat_facts jvf
           JOIN ledger.journal_entries je ON je.id = jvf.journal_entry_id
          WHERE je.source_doc_id = $1`,
        [supDocId]
      );
      expect(supJvf.rows).toHaveLength(1);
      expect(supJvf.rows[0]!.counterparty_vat_id).toBe('558000014'); // PCN874 uses VAT Union ID!

      // Finalize Customer 305 (below SHAAM threshold)
      const { docId: custDocId } = await insertDraftDoc(c, tA, {
        docType: '305',
        customerId: tA.customers.b2b1,
        amountBeforeDisc: 10_000n,
        vatAmount: 1_800n,
        lines: [
          {
            lineNo: 1,
            desc: 'מכירה ללקוח באיחוד עוסקים',
            qtyScaled4: 10_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: tA.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 1_800n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tA.tenantId, custDocId, tA.ownerId]);

      const custSnap = await c.query<{ snapshot_vat_id: string }>(
        `SELECT snapshot_vat_id FROM ledger.documents WHERE id = $1`,
        [custDocId]
      );
      expect(custSnap.rows[0]!.snapshot_vat_id).toBe('510000037'); // Legal entity ID preserved!

      const custJvf = await c.query<{ counterparty_vat_id: string }>(
        `SELECT jvf.counterparty_vat_id
           FROM ledger.journal_vat_facts jvf
           JOIN ledger.journal_entries je ON je.id = jvf.journal_entry_id
          WHERE je.source_doc_id = $1`,
        [custDocId]
      );
      expect(custJvf.rows).toHaveLength(1);
      expect(custJvf.rows[0]!.counterparty_vat_id).toBe('558000022'); // PCN874 uses VAT Union ID!
    });
  });

  // --------------------------------------------------------------------------
  // TEST 2: PAIN-68 — Casual Transaction ('עסקת אקראי') Self-Invoice 700
  // --------------------------------------------------------------------------
  it('T02 [PAIN-68]: casual transaction 700 enforces reverse charge and emits M+C VAT facts without SHAAM block', async () => {
    // 700 with is_casual_transaction=true & is_reverse_charge=false MUST fail CHECK!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
        await insertDraftDoc(c, tA, {
          docType: '700',
          supplierId: tA.suppliers.local2,
          supplierDocNo: 'CASUAL-BAD',
          amountBeforeDisc: 500_000n,
          vatAmount: 90_000n,
          isCasualTransaction: true,
          isReverseCharge: false,
        });
      })
    ).rejects.toThrow(/chk_documents_casual_tx/);

    // 700 with is_casual_transaction=true & is_reverse_charge=true ABOVE 5,000 ILS threshold succeeds & emits M + C!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
      const { docId } = await insertDraftDoc(c, tA, {
        docType: '700',
        supplierId: tA.suppliers.local2,
        supplierDocNo: 'CASUAL-OK-1',
        amountBeforeDisc: 600_000n, // 6,000 ILS ex-VAT (above 2026 SHAAM threshold)
        vatAmount: 108_000n,
        isCasualTransaction: true,
        isReverseCharge: true,
        lines: [
          {
            lineNo: 1,
            desc: 'עסקת אקראי - שכירות מאדם פרטי',
            qtyScaled4: 10_000n,
            unitPriceMicros: 6_000_000_000n,
            lineTotalExVat: 600_000n,
            vatRuleId: tA.vatRules.input18Full,
            vatRateBps: 1800,
            lineVat: 108_000n,
          },
        ],
      });

      // Also verify draft UPDATE on is_casual_transaction is granted to tier2_draft/tier3_post
      await c.query(`UPDATE ledger.documents SET is_casual_transaction = true WHERE id = $1`, [docId]);

      const fin = await c.query<{ final_status: string; journal_entry_no: string }>(
        `SELECT final_status, journal_entry_no FROM ledger.finalize_document($1,$2,$3)`,
        [tA.tenantId, docId, tA.ownerId]
      );
      expect(fin.rows[0]!.final_status).toBe('FINALIZED');

      const jvf = await c.query<{ pcn874_tx_type: string; base_agorot: string; vat_total_agorot: string }>(
        `SELECT jvf.pcn874_tx_type, jvf.base_agorot, jvf.vat_total_agorot
           FROM ledger.journal_vat_facts jvf
           JOIN ledger.journal_entries je ON je.id = jvf.journal_entry_id
          WHERE je.source_doc_id = $1
          ORDER BY jvf.pcn874_tx_type`,
        [docId]
      );
      expect(jvf.rows.map((r) => r.pcn874_tx_type)).toEqual(['C', 'M']);
      expect(jvf.rows[0]!.vat_total_agorot).toBe('108000');
      expect(jvf.rows[1]!.vat_total_agorot).toBe('108000');
    });
  });

  // --------------------------------------------------------------------------
  // TEST 3: PAIN-75 — Partial Order Line Balance Closure + Obligo + Over-Fulfill Block
  // --------------------------------------------------------------------------
  it('T03 [PAIN-75]: close_order_line_balance releases obligo, blocks over-close & post-close fulfillment, and is append-only', async () => {
    let orderId = '';
    let orderLineId = '';

    // 1. Create & finalize 100 Sales Order for 100 units = 1,000,000 ex-VAT + 180,000 VAT = 1,180,000 inc-VAT
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
      const ord = await insertDraftDoc(c, tA, {
        docType: '100',
        customerId: tA.customers.billingParent,
        amountBeforeDisc: 1_000_000n,
        vatAmount: 180_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'פריט להזמנת לקוח 100 יחידות',
            qtyScaled4: 1_000_000n, // 100.0000 units
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 1_000_000n,
            vatRuleId: tA.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 180_000n,
          },
        ],
      });
      orderId = ord.docId;
      orderLineId = ord.lineIds[0]!;
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tA.tenantId, orderId, tA.ownerId]);

      const ob1 = await c.query<{ open_orders_agorot: string }>(
        `SELECT open_orders_agorot FROM ledger.v_customer_obligo WHERE credit_group_id = $1`,
        [tA.customers.billingParent]
      );
      expect(BigInt(ob1.rows[0]!.open_orders_agorot)).toBe(1_180_000n);

      // 2. Fulfill 60 units via finalized 200 Delivery Note
      const dn = await insertDraftDoc(c, tA, {
        docType: '200',
        customerId: tA.customers.billingParent,
        dispatchTimestamp: '2026-06-15T10:00:00Z',
        amountBeforeDisc: 600_000n,
        vatAmount: 108_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'משלוח חלקי 60 יחידות',
            qtyScaled4: 600_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 600_000n,
            vatRuleId: tA.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 108_000n,
          },
        ],
      });
      await c.query(
        `INSERT INTO ledger.document_line_links (
           tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
           link_kind, linked_qty_scaled4
         ) VALUES ($1,$2,$3,$4,$5,'FULFILLMENT',600000)`,
        [tA.tenantId, orderId, orderLineId, dn.docId, dn.lineIds[0]!]
      );
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tA.tenantId, dn.docId, tA.ownerId]);

      const ob2 = await c.query<{ open_orders_agorot: string; open_delivery_notes_agorot: string }>(
        `SELECT open_orders_agorot, open_delivery_notes_agorot
           FROM ledger.v_customer_obligo WHERE credit_group_id = $1`,
        [tA.customers.billingParent]
      );
      expect(BigInt(ob2.rows[0]!.open_orders_agorot)).toBe(472_000n); // 40% remaining!
      expect(BigInt(ob2.rows[0]!.open_delivery_notes_agorot)).toBe(708_000n);
    });

    // 3. void_order() MUST still fail because order is partially fulfilled!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
        await c.query(`SELECT ledger.void_order($1,$2,$3,NULL)`, [tA.tenantId, orderId, tA.ownerId]);
      })
    ).rejects.toThrow();

    // 4. Over-closing 50 units (only 40 remaining) MUST fail!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', tA.tenantId, async (c) => {
        await c.query(
          `SELECT * FROM ledger.close_order_line_balance($1,$2,500000,'סגירת יתרה מופרזת',$3,NULL)`,
          [tA.tenantId, orderLineId, tA.ownerId]
        );
      })
    ).rejects.toThrow(/OVER_CLOSE_ORDER_BALANCE/);

    // 5. Closing exact remaining 40 units succeeds and drops open_orders_agorot to 0!
    let closureId = '';
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
      const tok = await issueApprovalToken(c, tA.tenantId, 'CLOSE_ORDER_BALANCE', tA.ownerId, orderLineId);
      const res = await c.query<{ closure_id: string; remaining_qty_scaled4: string }>(
        `SELECT * FROM ledger.close_order_line_balance($1,$2,400000,'ביטול יתרת לקוח',$3,$4)`,
        [tA.tenantId, orderLineId, tA.ownerId, tok]
      );
      closureId = res.rows[0]!.closure_id;
      expect(BigInt(res.rows[0]!.remaining_qty_scaled4)).toBe(0n);

      const ob3 = await c.query<{ open_orders_agorot: string }>(
        `SELECT open_orders_agorot FROM ledger.v_customer_obligo WHERE credit_group_id = $1`,
        [tA.customers.billingParent]
      );
      expect(BigInt(ob3.rows[0]!.open_orders_agorot)).toBe(0n);
    });

    // 6. Post-closure fulfillment attempt (10 more units without override token) MUST fail!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
        const dn2 = await insertDraftDoc(c, tA, {
          docType: '200',
          customerId: tA.customers.billingParent,
          dispatchTimestamp: '2026-06-16T10:00:00Z',
          amountBeforeDisc: 100_000n,
          vatAmount: 18_000n,
          lines: [
            {
              lineNo: 1,
              desc: 'ניסיון סיפוק לאחר סגירת יתרה',
              qtyScaled4: 100_000n,
              unitPriceMicros: 100_000_000n,
              lineTotalExVat: 100_000n,
              vatRuleId: tA.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 18_000n,
            },
          ],
        });
        await c.query(
          `INSERT INTO ledger.document_line_links (
             tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
             link_kind, linked_qty_scaled4
           ) VALUES ($1,$2,$3,$4,$5,'FULFILLMENT',100000)`,
          [tA.tenantId, orderId, orderLineId, dn2.docId, dn2.lineIds[0]!]
        );
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tA.tenantId, dn2.docId, tA.ownerId]);
      })
    ).rejects.toThrow(/OVER_FULFILLMENT_CLOSED_BALANCE/);

    // 7. Direct INSERT / UPDATE / DELETE on document_line_balance_closures MUST fail!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
        await c.query(`DELETE FROM ledger.document_line_balance_closures WHERE id = $1`, [closureId]);
      })
    ).rejects.toThrow();

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
        await c.query(
          `UPDATE ledger.document_line_balance_closures SET reason = 'tampered' WHERE id = $1`,
          [closureId]
        );
      })
    ).rejects.toThrow();
  });

  // --------------------------------------------------------------------------
  // TEST 4: PAIN-67 — Partial AP Disputes & v_ap_payable_ceiling
  // --------------------------------------------------------------------------
  it('T04 [PAIN-67]: AP partial dispute reduces v_ap_payable_ceiling and requires finalized 710 for RESOLVED_CREDITED', async () => {
    let inv700Id = '';
    let disputeId = '';
    let draft710Id = '';

    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
      const inv = await insertDraftDoc(c, tA, {
        docType: '700',
        supplierId: tA.suppliers.local2,
        supplierDocNo: 'SUP-DISP-100',
        amountBeforeDisc: 100_000n,
        vatAmount: 18_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'חשבונית ספק עם מחלוקת מחיר',
            qtyScaled4: 10_000n,
            unitPriceMicros: 1_000_000_000n,
            lineTotalExVat: 100_000n,
            vatRuleId: tA.vatRules.input18Full,
            vatRateBps: 1800,
            lineVat: 18_000n,
          },
        ],
      });
      inv700Id = inv.docId;
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tA.tenantId, inv700Id, tA.ownerId]);

      const ceil0 = await c.query<{ open_disputed_agorot: string; max_payable_agorot: string }>(
        `SELECT open_disputed_agorot, max_payable_agorot
           FROM ledger.v_ap_payable_ceiling WHERE supplier_document_id = $1`,
        [inv700Id]
      );
      expect(BigInt(ceil0.rows[0]!.open_disputed_agorot)).toBe(0n);
      expect(BigInt(ceil0.rows[0]!.max_payable_agorot)).toBe(118_000n);
    });

    // Disputing more than invoice total MUST fail!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', tA.tenantId, async (c) => {
        await c.query(
          `SELECT ledger.open_ap_dispute($1,'DISP-BAD',$2,NULL,'PRICE_VARIANCE',120000,'סכום גבוה מדי',$3)`,
          [tA.tenantId, inv700Id, tA.ownerId]
        );
      })
    ).rejects.toThrow(/AP_DISPUTE_EXCEEDS_INVOICE/);

    // Open partial dispute of 23,600 agorot (236 ILS)
    await withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', tA.tenantId, async (c) => {
      const r = await c.query<{ open_ap_dispute: string }>(
        `SELECT ledger.open_ap_dispute($1,'DISP-2026-001',$2,NULL,'PRICE_VARIANCE',23600,'פער מחיר 200 ש"ח + מע"מ',$3)`,
        [tA.tenantId, inv700Id, tA.ownerId]
      );
      disputeId = r.rows[0]!.open_ap_dispute;

      const ceil1 = await c.query<{
        open_disputed_agorot: string;
        open_dispute_count: number;
        max_payable_agorot: string;
      }>(
        `SELECT open_disputed_agorot, open_dispute_count, max_payable_agorot
           FROM ledger.v_ap_payable_ceiling WHERE supplier_document_id = $1`,
        [inv700Id]
      );
      expect(BigInt(ceil1.rows[0]!.open_disputed_agorot)).toBe(23_600n);
      expect(ceil1.rows[0]!.open_dispute_count).toBe(1);
      expect(BigInt(ceil1.rows[0]!.max_payable_agorot)).toBe(94_400n); // Exact undisputed ceiling!
    });

    // Create a DRAFT 710 credit note
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
      const cr = await insertDraftDoc(c, tA, {
        docType: '710',
        supplierId: tA.suppliers.local2,
        supplierDocNo: 'SUP-CR-100',
        amountBeforeDisc: 20_000n,
        vatAmount: 3_600n,
        lines: [
          {
            lineNo: 1,
            desc: 'זיכוי ספק לסגירת מחלוקת',
            qtyScaled4: 10_000n,
            unitPriceMicros: 200_000_000n,
            lineTotalExVat: 20_000n,
            vatRuleId: tA.vatRules.input18Full,
            vatRateBps: 1800,
            lineVat: 3_600n,
          },
        ],
      });
      draft710Id = cr.docId;
    });

    // Resolving with DRAFT (unfinalized) 710 MUST fail!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
        await c.query(
          `SELECT ledger.resolve_ap_dispute($1,$2,'RESOLVED_CREDITED',$3,$4)`,
          [tA.tenantId, disputeId, draft710Id, tA.ownerId]
        );
      })
    ).rejects.toThrow(/FINALIZED 710/);

    // Finalize 710 and resolve dispute cleanly
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tA.tenantId, draft710Id, tA.ownerId]);
      await c.query(
        `SELECT ledger.resolve_ap_dispute($1,$2,'RESOLVED_CREDITED',$3,$4)`,
        [tA.tenantId, disputeId, draft710Id, tA.ownerId]
      );

      const dRow = await c.query<{ status: string; revision: string; resolution_credit_doc_id: string }>(
        `SELECT status, revision, resolution_credit_doc_id FROM ledger.ap_disputes WHERE id = $1`,
        [disputeId]
      );
      expect(dRow.rows[0]!.status).toBe('RESOLVED_CREDITED');
      expect(dRow.rows[0]!.revision).toBe('1');
      expect(dRow.rows[0]!.resolution_credit_doc_id).toBe(draft710Id);

      const ceil2 = await c.query<{ open_dispute_count: number; max_payable_agorot: string }>(
        `SELECT open_dispute_count, max_payable_agorot
           FROM ledger.v_ap_payable_ceiling WHERE supplier_document_id = $1`,
        [inv700Id]
      );
      expect(ceil2.rows[0]!.open_dispute_count).toBe(0);
      expect(BigInt(ceil2.rows[0]!.max_payable_agorot)).toBe(118_000n);
    });

    // Re-resolving terminal dispute & direct DELETE MUST fail!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
        await c.query(
          `SELECT ledger.resolve_ap_dispute($1,$2,'REJECTED',NULL,$3)`,
          [tA.tenantId, disputeId, tA.ownerId]
        );
      })
    ).rejects.toThrow(/terminal/);

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
        await c.query(`DELETE FROM ledger.ap_disputes WHERE id = $1`, [disputeId]);
      })
    ).rejects.toThrow();
  });

  // --------------------------------------------------------------------------
  // TEST 5: PAIN-67 — 1-Click Customer <-> Supplier Netting (PARTY_NETTING + Dual Recons)
  // --------------------------------------------------------------------------
  it('T05 [PAIN-67]: net_customer_supplier_balances posts PARTY_NETTING JE and reconciles both subledgers atomically', async () => {
    // Must fail before suppliers.linked_customer_id is set!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tB.tenantId, async (c) => {
        await c.query(
          `SELECT * FROM ledger.net_customer_supplier_balances($1,$2,$3,'2026-06-20',10000,NULL,NULL,$4,NULL,NULL)`,
          [tB.tenantId, tB.suppliers.local2, tB.periods2026[6]!, tB.ownerId]
        );
      })
    ).rejects.toThrow(/SUPPLIER_NOT_LINKED_TO_CUSTOMER/);

    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tB.tenantId, async (c) => {
      // Link supplier local2 <-> customer b2b2
      await c.query(
        `UPDATE ledger.suppliers SET linked_customer_id = $2 WHERE id = $1`,
        [tB.suppliers.local2, tB.customers.b2b2]
      );

      // Post AR 305 = 118,000 agorot (DR arCustomer2 +118,000)
      const arDoc = await insertDraftDoc(c, tB, {
        docType: '305',
        customerId: tB.customers.b2b2,
        docDate: '2026-06-15',
        amountBeforeDisc: 100_000n,
        vatAmount: 18_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'מכירה ללקוח שהוא גם ספק',
            qtyScaled4: 10_000n,
            unitPriceMicros: 1_000_000_000n,
            lineTotalExVat: 100_000n,
            vatRuleId: tB.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 18_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tB.tenantId, arDoc.docId, tB.ownerId]);

      // Post AP 700 = 59,000 agorot (CR apSupplier2 -59,000)
      const apDoc = await insertDraftDoc(c, tB, {
        docType: '700',
        supplierId: tB.suppliers.local2,
        supplierDocNo: 'NET-SUP-01',
        docDate: '2026-06-16',
        amountBeforeDisc: 50_000n,
        vatAmount: 9_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'רכש מספק שהוא גם לקוח',
            qtyScaled4: 10_000n,
            unitPriceMicros: 500_000_000n,
            lineTotalExVat: 50_000n,
            vatRuleId: tB.vatRules.input18Full,
            vatRateBps: 1800,
            lineVat: 9_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tB.tenantId, apDoc.docId, tB.ownerId]);

      const arOpen = await c.query<{ journal_line_id: string; open_signed_agorot: string }>(
        `SELECT journal_line_id, open_signed_agorot FROM ledger.v_open_items WHERE account_id = $1`,
        [tB.r2Accounts.arCustomer2]
      );
      const apOpen = await c.query<{ journal_line_id: string; open_signed_agorot: string }>(
        `SELECT journal_line_id, open_signed_agorot FROM ledger.v_open_items WHERE account_id = $1`,
        [tB.r2Accounts.apSupplier2]
      );
      expect(BigInt(arOpen.rows[0]!.open_signed_agorot)).toBe(118_000n);
      expect(BigInt(apOpen.rows[0]!.open_signed_agorot)).toBe(-59_000n);

      const tok = await issueApprovalToken(c, tB.tenantId, 'NET_CUSTOMER_SUPPLIER', tB.ownerId, tB.suppliers.local2);

      const netRes = await c.query<{
        netting_je_id: string;
        netting_entry_no: string;
        customer_recon_id: string;
        supplier_recon_id: string;
      }>(
        `SELECT * FROM ledger.net_customer_supplier_balances($1,$2,$3,'2026-06-20',59000,$4::jsonb,$5::jsonb,$6,NULL,$7)`,
        [
          tB.tenantId,
          tB.suppliers.local2,
          tB.periods2026[6]!,
          JSON.stringify([{ journal_line_id: arOpen.rows[0]!.journal_line_id, allocated_signed_agorot: 59000 }]),
          JSON.stringify([{ journal_line_id: apOpen.rows[0]!.journal_line_id, allocated_signed_agorot: -59000 }]),
          tB.ownerId,
          tok,
        ]
      );
      expect(netRes.rows[0]!.customer_recon_id).toBeTruthy();
      expect(netRes.rows[0]!.supplier_recon_id).toBeTruthy();

      const jeRow = await c.query<{ entry_mode: string; status: string }>(
        `SELECT entry_mode, status FROM ledger.journal_entries WHERE id = $1`,
        [netRes.rows[0]!.netting_je_id]
      );
      expect(jeRow.rows[0]!.entry_mode).toBe('PARTY_NETTING');
      expect(jeRow.rows[0]!.status).toBe('POSTED');

      // Supplier AP must now be 0 open rows! Customer AR must have exact 59,000 remaining!
      const apAfter = await c.query<{ open_signed_agorot: string }>(
        `SELECT open_signed_agorot FROM ledger.v_open_items WHERE account_id = $1`,
        [tB.r2Accounts.apSupplier2]
      );
      expect(apAfter.rows).toHaveLength(0);

      const arAfter = await c.query<{ open_signed_agorot: string }>(
        `SELECT open_signed_agorot FROM ledger.v_open_items WHERE account_id = $1`,
        [tB.r2Accounts.arCustomer2]
      );
      expect(arAfter.rows).toHaveLength(1);
      expect(BigInt(arAfter.rows[0]!.open_signed_agorot)).toBe(59_000n);
    });
  });

  // --------------------------------------------------------------------------
  // TEST 6: PAIN-24 — Bulk Small-Balance Write-Off
  // --------------------------------------------------------------------------
  it('T06 [PAIN-24]: bulk_writeoff_small_balances enforces cap and clears multiple tiny balances in 1 RECON_ADJ JE', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tWo.tenantId, async (c) => {
      // Seed 3 open balances: arCustomer (+24 agorot), apSupplier (-150 agorot), arCustomer2 (+50,000 agorot)
      await postManualJe(c, tWo, {
        fyId: tWo.fy2026Id,
        fpId: tWo.periods2026[6]!,
        postingDate: '2026-06-10',
        desc: 'הפרשי עיגול פתוחים',
        lines: [
          { accountId: tWo.accounts.arCustomer, side: 'DEBIT', amount: 24n },
          { accountId: tWo.accounts.apSupplier, side: 'CREDIT', amount: 150n },
          { accountId: tWo.r2Accounts.arCustomer2, side: 'DEBIT', amount: 50_000n },
          { accountId: tWo.accounts.revenue, side: 'CREDIT', amount: 49_874n },
        ],
      });
    });

    // Attempting to include the 500 ILS account (+50,000) under a 300 ILS cap (30,000) MUST fail!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tWo.tenantId, async (c) => {
        await c.query(
          `SELECT * FROM ledger.bulk_writeoff_small_balances($1,$2,'2026-06-30',$3::uuid[],30000,$4,'ביטול יתרות',$5,NULL,NULL)`,
          [
            tWo.tenantId,
            tWo.periods2026[6]!,
            [tWo.accounts.arCustomer, tWo.r2Accounts.arCustomer2],
            tWo.accounts.reconAdj,
            tWo.ownerId,
          ]
        );
      })
    ).rejects.toThrow(/SMALL_BALANCE_EXCEEDS_CAP/);

    // Write off the 2 tiny balances (+24 and -150) atomically
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tWo.tenantId, async (c) => {
      const tok = await issueApprovalToken(c, tWo.tenantId, 'BULK_SMALL_BALANCE_WRITEOFF', tWo.ownerId, tWo.periods2026[6]!);
      const res = await c.query<{
        writeoff_je_id: string;
        writeoff_entry_no: string;
        accounts_cleared_count: number;
        net_writeoff_agorot: string;
      }>(
        `SELECT * FROM ledger.bulk_writeoff_small_balances($1,$2,'2026-06-30',$3::uuid[],30000,$4,'ניקוי אגורות Q2',$5,NULL,$6)`,
        [
          tWo.tenantId,
          tWo.periods2026[6]!,
          [tWo.accounts.arCustomer, tWo.accounts.apSupplier],
          tWo.accounts.reconAdj,
          tWo.ownerId,
          tok,
        ]
      );
      expect(res.rows[0]!.accounts_cleared_count).toBe(2);
      expect(BigInt(res.rows[0]!.net_writeoff_agorot)).toBe(-126n); // +24 + (-150)

      // Both cleared accounts must now have ZERO open items!
      const rem = await c.query<{ account_id: string }>(
        `SELECT account_id FROM ledger.v_open_items WHERE account_id = ANY($1::uuid[])`,
        [[tWo.accounts.arCustomer, tWo.accounts.apSupplier]]
      );
      expect(rem.rows).toHaveLength(0);

      // The 500 ILS account must remain untouched!
      const big = await c.query<{ open_signed_agorot: string }>(
        `SELECT open_signed_agorot FROM ledger.v_open_items WHERE account_id = $1`,
        [tWo.r2Accounts.arCustomer2]
      );
      expect(BigInt(big.rows[0]!.open_signed_agorot)).toBe(50_000n);
    });
  });

  // --------------------------------------------------------------------------
  // TEST 7: PAIN-67 — v_trial_balance_dynamic() Live Prior-Year Roll-Forward & Zero Double-Count
  // --------------------------------------------------------------------------
  it('T07 [PAIN-67]: v_trial_balance_dynamic rolls unclosed prior P&L into RETAINED_EARNINGS live with zero double-counting after close', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tTb.tenantId, async (c) => {
      // 2025 activity (FY 2025 is OPEN): Revenue -100,000, Expense +40,000, Net Cash +60,000
      await postManualJe(c, tTb, {
        fyId: tTb.fy2025Id,
        fpId: tTb.periods2025[6]!,
        postingDate: '2025-06-15',
        desc: 'הכנסות 2025',
        lines: [
          { accountId: tTb.accounts.cash, side: 'DEBIT', amount: 100_000n },
          { accountId: tTb.accounts.revenue, side: 'CREDIT', amount: 100_000n },
        ],
      });
      await postManualJe(c, tTb, {
        fyId: tTb.fy2025Id,
        fpId: tTb.periods2025[7]!,
        postingDate: '2025-07-15',
        desc: 'הוצאות 2025',
        lines: [
          { accountId: tTb.accounts.expense, side: 'DEBIT', amount: 40_000n },
          { accountId: tTb.accounts.cash, side: 'CREDIT', amount: 40_000n },
        ],
      });
    });

    const getTbMap = async (from: string, to: string) =>
      withRing2RoleTx(TEST_DB, 'il_erp_tier1_ro', tTb.tenantId, async (c) => {
        const res = await c.query<{
          account_id: string;
          opening_balance_agorot: string;
          closing_balance_agorot: string;
        }>(`SELECT account_id, opening_balance_agorot, closing_balance_agorot FROM ledger.v_trial_balance_dynamic($1,$2,false)`, [
          from,
          to,
        ]);
        const map = new Map<string, { open: bigint; close: bigint }>();
        let sumOpen = 0n;
        let sumClose = 0n;
        for (const r of res.rows) {
          const open = BigInt(r.opening_balance_agorot);
          const close = BigInt(r.closing_balance_agorot);
          map.set(r.account_id, { open, close });
          sumOpen += open;
          sumClose += close;
        }
        return { map, sumOpen, sumClose };
      });

    // Phase A: Year 2025 STILL OPEN -> 2026 dynamic TB must auto-roll -60,000 into RETAINED_EARNINGS & 0 on P&L!
    const tbA = await getTbMap('2026-01-01', '2026-01-31');
    expect(tbA.sumOpen).toBe(0n);
    expect(tbA.sumClose).toBe(0n);
    expect(tbA.map.get(tTb.accounts.revenue)!.open).toBe(0n);
    expect(tbA.map.get(tTb.accounts.expense)!.open).toBe(0n);
    expect(tbA.map.get(tTb.accounts.retainedEarnings)!.open).toBe(-60_000n);
    expect(tbA.map.get(tTb.accounts.cash)!.open).toBe(60_000n);

    // Phase B: Period 13 adjusting entry in 2025 (+5,000 expense / -5,000 accrued liab) while 2025 STILL OPEN
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tTb.tenantId, async (c) => {
      await postManualJe(c, tTb, {
        fyId: tTb.fy2025Id,
        fpId: tTb.periods2025[13]!,
        postingDate: '2025-12-31',
        entryMode: 'ADJUSTING',
        desc: 'התאמת רו"ח תקופה 13',
        lines: [
          { accountId: tTb.accounts.expense, side: 'DEBIT', amount: 5_000n },
          { accountId: tTb.accounts.accruedLiab, side: 'CREDIT', amount: 5_000n },
        ],
      });
    });

    const tbB = await getTbMap('2026-01-01', '2026-01-31');
    expect(tbB.sumOpen).toBe(0n);
    expect(tbB.map.get(tTb.accounts.retainedEarnings)!.open).toBe(-55_000n); // Updated live with ZERO batch sync!
    expect(tbB.map.get(tTb.accounts.accruedLiab)!.open).toBe(-5_000n);

    // Phase C: Officially close FY 2025 -> RETAINED_EARNINGS must STILL be -55,000 (ZERO double-counting!)
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tTb.tenantId, async (c) => {
      const tok = await issueApprovalToken(c, tTb.tenantId, 'CLOSE_YEAR', tTb.ownerId, tTb.fy2025Id);
      await c.query(`SELECT * FROM ledger.close_fiscal_year($1,$2,$3,NULL,$4)`, [
        tTb.tenantId,
        tTb.fy2025Id,
        tTb.ownerId,
        tok,
      ]);
    });

    const tbC = await getTbMap('2026-01-01', '2026-01-31');
    expect(tbC.sumOpen).toBe(0n);
    expect(tbC.map.get(tTb.accounts.retainedEarnings)!.open).toBe(-55_000n);
    expect(tbC.map.get(tTb.accounts.revenue)!.open).toBe(0n);
    expect(tbC.map.get(tTb.accounts.expense)!.open).toBe(0n);

    // Phase D: Post Jan 2026 activity -> Feb 2026 dynamic TB preserves Jan 2026 P&L in opening!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tTb.tenantId, async (c) => {
      await postManualJe(c, tTb, {
        fyId: tTb.fy2026Id,
        fpId: tTb.periods2026[1]!,
        postingDate: '2026-01-15',
        desc: 'הכנסה ינואר 2026',
        lines: [
          { accountId: tTb.accounts.cash, side: 'DEBIT', amount: 20_000n },
          { accountId: tTb.accounts.revenue, side: 'CREDIT', amount: 20_000n },
        ],
      });
    });

    const tbD = await getTbMap('2026-02-01', '2026-02-28');
    expect(tbD.sumOpen).toBe(0n);
    expect(tbD.map.get(tTb.accounts.revenue)!.open).toBe(-20_000n);
    expect(tbD.map.get(tTb.accounts.retainedEarnings)!.open).toBe(-55_000n);
    expect(tbD.map.get(tTb.accounts.cash)!.open).toBe(80_000n);
  });

  // --------------------------------------------------------------------------
  // TEST 8: PAIN-66 — Opt-In Tenant Feature Flags
  // --------------------------------------------------------------------------
  it('T08 [PAIN-66]: opt-in feature flags default off, enforce negative-qty & date-monotonicity when enabled, and block direct DML', async () => {
    // 1. Default OFF: negative quantity rebate line + out-of-order doc_date BOTH succeed!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tB.tenantId, async (c) => {
      const d1 = await insertDraftDoc(c, tB, {
        docType: '305',
        customerId: tB.customers.b2b1,
        docDate: '2026-06-20',
        amountBeforeDisc: 9_000n,
        vatAmount: 1_620n,
        lines: [
          {
            lineNo: 1,
            desc: 'שורה חיובית',
            qtyScaled4: 100_000n,
            unitPriceMicros: 10_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: tB.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 1_800n,
          },
          {
            lineNo: 2,
            desc: 'החזר אריזה כמות שלילית',
            qtyScaled4: -10_000n,
            unitPriceMicros: 10_000_000n,
            lineTotalExVat: -1_000n,
            vatRuleId: tB.vatRules.output18,
            vatRateBps: 1800,
            lineVat: -180n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tB.tenantId, d1.docId, tB.ownerId]);

      const d2 = await insertDraftDoc(c, tB, {
        docType: '305',
        customerId: tB.customers.b2b1,
        docDate: '2026-06-12', // Earlier than 2026-06-20 -> allowed while flag is OFF!
        amountBeforeDisc: 5_000n,
        vatAmount: 900n,
        lines: [
          {
            lineNo: 1,
            desc: 'חשבונית בתאריך מוקדם יותר',
            qtyScaled4: 10_000n,
            unitPriceMicros: 50_000_000n,
            lineTotalExVat: 5_000n,
            vatRuleId: tB.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 900n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tB.tenantId, d2.docId, tB.ownerId]);
    });

    // 2. Non-OWNER/BOOKKEEPER cannot toggle flags, and direct INSERT fails!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tB.tenantId, async (c) => {
        await c.query(
          `SELECT ledger.set_tenant_feature_flag($1,'disallow_negative_doc_qty',true,$2,NULL)`,
          [tB.tenantId, tB.operatorId]
        );
      })
    ).rejects.toThrow(/OWNER\/BOOKKEEPER/);

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tB.tenantId, async (c) => {
        await c.query(
          `INSERT INTO ledger.tenant_feature_flags (tenant_id, flag_key, is_enabled) VALUES ($1,'disallow_negative_doc_qty',true)`,
          [tB.tenantId]
        );
      })
    ).rejects.toThrow();

    // 3. OWNER enables BOTH flags via Guard
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tB.tenantId, async (c) => {
      const tok = await issueApprovalToken(c, tB.tenantId, 'MANAGE_FEATURE_FLAGS', tB.ownerId, tB.tenantId);
      await c.query(
        `SELECT ledger.set_tenant_feature_flag($1,'disallow_negative_doc_qty',true,$2,$3)`,
        [tB.tenantId, tB.ownerId, tok]
      );
      await c.query(
        `SELECT ledger.set_tenant_feature_flag($1,'enforce_doc_date_monotonicity',true,$2,NULL)`,
        [tB.tenantId, tB.ownerId]
      );
    });

    // 4. Negative line qty MUST now be blocked!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tB.tenantId, async (c) => {
        const dNeg = await insertDraftDoc(c, tB, {
          docType: '305',
          customerId: tB.customers.b2b1,
          docDate: '2026-06-21',
          amountBeforeDisc: 9_000n,
          vatAmount: 1_620n,
          lines: [
            {
              lineNo: 1,
              desc: 'חיובי',
              qtyScaled4: 100_000n,
              unitPriceMicros: 10_000_000n,
              lineTotalExVat: 10_000n,
              vatRuleId: tB.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 1_800n,
            },
            {
              lineNo: 2,
              desc: 'שלילי חסום',
              qtyScaled4: -10_000n,
              unitPriceMicros: 10_000_000n,
              lineTotalExVat: -1_000n,
              vatRuleId: tB.vatRules.output18,
              vatRateBps: 1800,
              lineVat: -180n,
            },
          ],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tB.tenantId, dNeg.docId, tB.ownerId]);
      })
    ).rejects.toThrow(/FEATURE_FLAG_NEGATIVE_QTY_BLOCKED/);

    // 5. Out-of-order doc_date (< 2026-06-20) MUST now be blocked, while >= 2026-06-21 succeeds!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tB.tenantId, async (c) => {
        const dOld = await insertDraftDoc(c, tB, {
          docType: '305',
          customerId: tB.customers.b2b1,
          docDate: '2026-06-18',
          amountBeforeDisc: 5_000n,
          vatAmount: 900n,
          lines: [
            {
              lineNo: 1,
              desc: 'תאריך נסוג חסום',
              qtyScaled4: 10_000n,
              unitPriceMicros: 50_000_000n,
              lineTotalExVat: 5_000n,
              vatRuleId: tB.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 900n,
            },
          ],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tB.tenantId, dOld.docId, tB.ownerId]);
      })
    ).rejects.toThrow(/FEATURE_FLAG_DOC_DATE_REGRESSION/);

    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tB.tenantId, async (c) => {
      const dOk = await insertDraftDoc(c, tB, {
        docType: '305',
        customerId: tB.customers.b2b1,
        docDate: '2026-06-21',
        amountBeforeDisc: 5_000n,
        vatAmount: 900n,
        lines: [
          {
            lineNo: 1,
            desc: 'תאריך תקין עולה',
            qtyScaled4: 10_000n,
            unitPriceMicros: 50_000_000n,
            lineTotalExVat: 5_000n,
            vatRuleId: tB.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 900n,
          },
        ],
      });
      const fin = await c.query<{ final_status: string }>(
        `SELECT final_status FROM ledger.finalize_document($1,$2,$3)`,
        [tB.tenantId, dOk.docId, tB.ownerId]
      );
      expect(fin.rows[0]!.final_status).toBe('FINALIZED');
    });
  });

  // --------------------------------------------------------------------------
  // TEST 9: PAIN-61 — READ_ONLY_ARCHIVE Mode (7-Year Zero-Hostage Statutory Access)
  // --------------------------------------------------------------------------
  it('T09 [PAIN-61]: READ_ONLY_ARCHIVE blocks all financial writes while keeping statutory reports & exports readable', async () => {
    // Seed 1 finalized document while ACTIVE
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tArch.tenantId, async (c) => {
      const d = await insertDraftDoc(c, tArch, {
        docType: '305',
        customerId: tArch.customers.b2b1,
        docDate: '2026-06-15',
        amountBeforeDisc: 10_000n,
        vatAmount: 1_800n,
        lines: [
          {
            lineNo: 1,
            desc: 'חשבונית לפני מעבר לארכיון',
            qtyScaled4: 10_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: tArch.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 1_800n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [tArch.tenantId, d.docId, tArch.ownerId]);
    });

    // Non-OWNER cannot archive tenant!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tArch.tenantId, async (c) => {
        await c.query(
          `SELECT ledger.set_tenant_lifecycle_status($1,'READ_ONLY_ARCHIVE',$2,NULL)`,
          [tArch.tenantId, tArch.cpaId]
        );
      })
    ).rejects.toThrow(/OWNER/);

    // OWNER switches tenant to READ_ONLY_ARCHIVE
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tArch.tenantId, async (c) => {
      const tok = await issueApprovalToken(c, tArch.tenantId, 'MANAGE_TENANT_LIFECYCLE', tArch.ownerId, tArch.tenantId);
      await c.query(
        `SELECT ledger.set_tenant_lifecycle_status($1,'READ_ONLY_ARCHIVE',$2,$3)`,
        [tArch.tenantId, tArch.ownerId, tok]
      );
    });

    // ALL writes MUST fail with TENANT_NOT_ACTIVE!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tArch.tenantId, async (c) => {
        await insertDraftDoc(c, tArch, {
          docType: '305',
          customerId: tArch.customers.b2b1,
          amountBeforeDisc: 1_000n,
          vatAmount: 180n,
        });
      })
    ).rejects.toThrow(/TENANT_NOT_ACTIVE/);

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tArch.tenantId, async (c) => {
        await postManualJe(c, tArch, {
          fyId: tArch.fy2026Id,
          fpId: tArch.periods2026[6]!,
          postingDate: '2026-06-16',
          desc: 'פקודה חסומה בארכיון',
          lines: [
            { accountId: tArch.accounts.cash, side: 'DEBIT', amount: 100n },
            { accountId: tArch.accounts.revenue, side: 'CREDIT', amount: 100n },
          ],
        });
      })
    ).rejects.toThrow(/TENANT_NOT_ACTIVE/);

    // ALL statutory reads MUST continue working 100%!
    await withRing2RoleTx(TEST_DB, 'il_erp_cpa_auditor', tArch.tenantId, async (c) => {
      const tb = await c.query(`SELECT COUNT(*)::int AS cnt FROM ledger.v_trial_balance_dynamic('2026-01-01','2026-12-31',false)`);
      expect(tb.rows[0]!.cnt).toBeGreaterThan(0);

      const c100 = await c.query(`SELECT COUNT(*)::int AS cnt FROM ledger.v_doc_export_c100('2026-01-01','2026-12-31')`);
      expect(c100.rows[0]!.cnt).toBe(1);
    });
  });

  // --------------------------------------------------------------------------
  // TEST 10: PAIN-03 Multi-Provider KMS + Cross-Tenant FORCE RLS + TRUNCATE Block
  // --------------------------------------------------------------------------
  it('T10 [PAIN-03/RLS]: Multi-Provider signing profiles succeed, FORCE RLS isolates all 3 new tables, and TRUNCATE is blocked', async () => {
    // Multi-provider KMS profiles: TENANT_AZURE_KV & TENANT_LOCAL_HSM
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', tA.tenantId, async (c) => {
      await c.query(
        `INSERT INTO ledger.tenant_signing_profiles (
           tenant_id, signature_level, provider_name, kms_key_arn_or_ref,
           cert_serial_number, cert_subject_vat_id, cert_issuer_dn,
           valid_from, valid_to, is_active
         ) VALUES
           ($1,'SECURE_PADES','TENANT_AZURE_KV','https://vault-syn.vault.azure.net/keys/sign1','SER-AZ-001',$2,'CN=Synthetic Azure CA','2026-01-01','2028-01-01',true),
           ($1,'SECURE_PADES','TENANT_LOCAL_HSM','pkcs11:slot=0;id=01','SER-HSM-001',$2,'CN=Synthetic HSM CA','2026-01-01','2028-01-01',true)`,
        [tA.tenantId, tA.vatId]
      );
      const cnt = await c.query<{ cnt: number }>(
        `SELECT COUNT(*)::int AS cnt FROM ledger.tenant_signing_profiles WHERE provider_name IN ('TENANT_AZURE_KV','TENANT_LOCAL_HSM')`
      );
      expect(cnt.rows[0]!.cnt).toBe(2);
    });

    // Cross-tenant FORCE RLS check: Tenant B sees 0 rows of Tenant A's closures & disputes; Tenant A sees 0 of Tenant B's flags!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier1_ro', tB.tenantId, async (c) => {
      const closures = await c.query<{ cnt: number }>(`SELECT COUNT(*)::int AS cnt FROM ledger.document_line_balance_closures`);
      const disputes = await c.query<{ cnt: number }>(`SELECT COUNT(*)::int AS cnt FROM ledger.ap_disputes`);
      expect(closures.rows[0]!.cnt).toBe(0);
      expect(disputes.rows[0]!.cnt).toBe(0);
    });

    await withRing2RoleTx(TEST_DB, 'il_erp_tier1_ro', tA.tenantId, async (c) => {
      const flags = await c.query<{ cnt: number }>(`SELECT COUNT(*)::int AS cnt FROM ledger.tenant_feature_flags`);
      expect(flags.rows[0]!.cnt).toBe(0);
    });

    // TRUNCATE immunity even as superuser/owner (ENABLE ALWAYS trigger!)
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      for (const tbl of ['document_line_balance_closures', 'ap_disputes', 'tenant_feature_flags']) {
        await expect(admin.query(`TRUNCATE TABLE ledger.${tbl}`)).rejects.toThrow();
      }
    } finally {
      await admin.end();
    }
  });
});
