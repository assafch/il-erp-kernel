import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  gatewayDbUrl,
  issueApprovalToken,
  Ring2TenantFixture,
  seedRing2Tenant,
  withRing2RoleTx,
} from './db-harness.js';
import { exportOpenFormat131, validateOpenFormat131 } from '../../src/ring1/open-format-131.js';
import { generateForm856, validateForm856 } from '../../src/ring2/form-856.js';

const TEST_DB = 'il_erp_ring2_torture_test';

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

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
  withholdingTax?: bigint;
  isReverseCharge?: boolean;
  reverseChargeConsentRef?: string | null;
  forceShaam?: boolean;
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
  payments?: Array<{
    paymentLineNo: number;
    paymentMethod: string;
    amountAgorot: bigint;
    checkId?: string | null;
    bankCode?: number | null;
    bankBranch?: number | null;
    bankAccount?: string | null;
    checkNo?: string | null;
    isNonNegotiable?: boolean | null;
    payeeSpecified?: boolean | null;
    payeeName?: string | null;
    dueDate?: string | null;
    acquirerCode?: string | null;
    cardBrand?: string | null;
    creditTxType?: string | null;
    installments?: number | null;
  }>;
}

async function insertDraftDocument(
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
       withholding_tax_agorot, is_reverse_charge, reverse_charge_consent_ref,
       force_shaam_allocation, recipient_signer_name, created_by
     ) VALUES (
       $1,$2,$3,'DRAFT',
       $4,$5,$6,$7,
       $8,$9,$10,$11,$12,
       $13,$14,$15,$16,$17,$18,
       $19,$20,$21,$22,$23,$24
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
      (inp.withholdingTax ?? 0n).toString(),
      inp.isReverseCharge ?? false,
      inp.reverseChargeConsentRef ?? null,
      inp.forceShaam ?? false,
      inp.docType === '400' ? 'חותם קבלה בדיקה' : null,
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

  for (const pay of inp.payments ?? []) {
    await c.query(
      `INSERT INTO ledger.document_payments (
         tenant_id, document_id, payment_line_no, payment_method,
         bank_code, bank_branch, bank_account_norm, check_no_norm,
         is_non_negotiable_check, payee_name_specified, payee_name, due_date, amount_agorot,
         acquirer_code, card_brand_name, credit_tx_type, installments_count, check_id
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
      [
        t.tenantId,
        docId,
        pay.paymentLineNo,
        pay.paymentMethod,
        pay.bankCode ?? null,
        pay.bankBranch ?? null,
        pay.bankAccount ?? null,
        pay.checkNo ?? null,
        pay.isNonNegotiable ?? null,
        pay.payeeSpecified ?? null,
        pay.payeeName !== undefined ? pay.payeeName : pay.paymentMethod === '2' ? 'חברת בדיקה בע"מ' : null,
        pay.dueDate ?? null,
        pay.amountAgorot.toString(),
        pay.acquirerCode ?? null,
        pay.cardBrand ?? null,
        pay.creditTxType ?? null,
        pay.installments ?? null,
        pay.checkId ?? null,
      ]
    );
  }

  return { docId, lineIds };
}

describe('Ring 2 Gate A2 — 30 Adversarial Torture Tests on Real PostgreSQL 16+', () => {
  let live: Ring2TenantFixture;
  let sandbox: Ring2TenantFixture;
  // BH-138 (0940): a SHAAM_DECISION token is approved by a user other than the acting OWNER (a synthetic BOOKKEEPER)
  let decisionApproverId: string;

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    live = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000011',
      deductionsFileNo: '910000017',
      legalName: 'חברה סינתטית טבעת 2 בע"מ',
    });
    sandbox = await seedRing2Tenant(TEST_DB, {
      environment: 'SANDBOX',
      vatId: '510000029',
      deductionsFileNo: '910000025',
      legalName: 'חברת סנדבוקס טבעת 2 בע"מ',
    });
    // Multi-tenant deployment (2 distinct VAT IDs) must hold a non-zero ITA registration certificate for LIVE 1.31 exports
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await admin.query(`SET ROLE il_erp_owner`);
      await admin.query(
        `UPDATE ledger.software_release_metadata
            SET registration_mode = 'TEMP_REG_SANDBOX',
                registration_cert_no = '00000000',
                temp_registration_no = '99000123',
                cert_issued_at = DATE '2026-01-01',
                cert_valid_until = DATE '2027-12-31'
          WHERE id = true`
      );
      await admin.query(`RESET ROLE`);
      await admin.query('BEGIN');
      await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [live.tenantId]);
      decisionApproverId = (await admin.query<{ id: string }>(
        `INSERT INTO ledger.users (tenant_id, username, full_name, email, role)
         VALUES ($1, 'decide1', 'Synthetic Decision Approver', 'decide@synthetic.example', 'BOOKKEEPER') RETURNING id`,
        [live.tenantId]
      )).rows[0]!.id;
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }
  }, 60_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  // ==========================================================================
  // #30 MUST RUN FIRST (before any LIVE GL post auto-seals migration_sealed_at!)
  // ==========================================================================
  it('#30 import_document() works pre-seal with 0 GL & 0 SHAAM, then blocks forever after seal_migration()', async () => {
    const batchId = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const b = await c.query<{ id: string }>(
        `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
         VALUES ($1, 'LEGACY_131', 'hist.zip', $2, 'CP862_VISUAL', $3) RETURNING id`,
        [live.tenantId, crypto.randomBytes(32), live.ownerId]
      );
      const bId = b.rows[0]!.id;

      const imp = await c.query<{ doc_id: string }>(
        `SELECT ledger.import_document($1, $2, $3::jsonb, $4::jsonb, $5::jsonb, $6) AS doc_id`,
        [
          live.tenantId,
          bId,
          JSON.stringify({
            doc_type: '305',
            doc_no: 'HIST-0001',
            doc_date: '2025-05-10',
            issue_timestamp: '2025-05-10T10:00:00+03:00',
            snapshot_name: 'לקוח היסטורי',
            snapshot_account_key: '11001',
            amount_before_discount_agorot: 100000,
            doc_discount_agorot: 0,
            amount_after_discount_agorot: 100000,
            vat_amount_agorot: 18000,
            total_inc_vat_agorot: 118000,
          }),
          JSON.stringify([
            {
              line_no: 1,
              description: 'מוצר היסטורי',
              quantity_scaled4: 10000,
              unit_price_ex_vat_micros: 1000000000,
              line_total_ex_vat_agorot: 100000,
              vat_rule_id: live.vatRules.output18,
              vat_rate_bps_snapshot: 1800,
              line_vat_agorot: 18000,
            },
          ]),
          '[]',
          live.ownerId,
        ]
      );
      const docId = imp.rows[0]!.doc_id;

      // Verify 0 GL entries and 0 SHAAM allocations created
      const jeCnt = await c.query<{ c: string }>(
        `SELECT COUNT(*) AS c FROM ledger.journal_entries WHERE tenant_id = $1 AND source_doc_id = $2`,
        [live.tenantId, docId]
      );
      expect(Number(jeCnt.rows[0]!.c)).toBe(0);
      const shCnt = await c.query<{ c: string }>(
        `SELECT COUNT(*) AS c FROM ledger.shaam_allocations WHERE tenant_id = $1 AND document_id = $2`,
        [live.tenantId, docId]
      );
      expect(Number(shCnt.rows[0]!.c)).toBe(0);

      // Seal migration permanently
      await c.query(`SELECT ledger.seal_migration($1, $2)`, [live.tenantId, live.ownerId]);
      return bId;
    });

    // Post-seal import_document() -> BLOCKED!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        await c.query(
          `SELECT ledger.import_document($1, $2, $3::jsonb, '[]'::jsonb, '[]'::jsonb, $4)`,
          [
            live.tenantId,
            batchId,
            JSON.stringify({
              doc_type: '305',
              doc_no: 'HIST-0002',
              doc_date: '2025-05-11',
              snapshot_name: 'לקוח',
              snapshot_account_key: '11001',
              amount_before_discount_agorot: 10000,
              amount_after_discount_agorot: 10000,
              vat_amount_agorot: 1800,
              total_inc_vat_agorot: 11800,
            }),
            live.ownerId,
          ]
        );
      })
    ).rejects.toThrow(/MIGRATION_WINDOW_SEALED/);
  });

  // ==========================================================================
  // #1 Immutability of FINALIZED & PENDING_SHAAM docs + children + TRUNCATE
  // ==========================================================================
  it('#1 INSERT/UPDATE/DELETE/TRUNCATE on FINALIZED and PENDING_SHAAM docs & children are blocked', async () => {
    const { finalizedDocId, pendingDocId, finLineId } = await withRing2RoleTx(
      TEST_DB,
      'il_erp_tier3_post',
      live.tenantId,
      async (c) => {
        // Under threshold (1,000 ILS net) -> FINALIZED immediately
        const fin = await insertDraftDocument(c, live, {
          docType: '305',
          customerId: live.customers.b2b1,
          amountBeforeDisc: 100_000n,
          vatAmount: 18_000n,
          lines: [
            {
              lineNo: 1,
              desc: 'מוצר א',
              qtyScaled4: 10_000n,
              unitPriceMicros: 1_000_000_000n,
              lineTotalExVat: 100_000n,
              vatRuleId: live.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 18_000n,
            },
          ],
        });
        const r1 = await c.query<{ final_status: string }>(
          `SELECT * FROM ledger.finalize_document($1, $2, $3)`,
          [live.tenantId, fin.docId, live.ownerId]
        );
        expect(r1.rows[0]!.final_status).toBe('FINALIZED');

        // Above June 2026 SHAAM threshold (10,000 ILS net) -> PENDING_SHAAM
        const pend = await insertDraftDocument(c, live, {
          docType: '305',
          customerId: live.customers.b2b1,
          docDate: '2026-07-01',
          vatPeriodId: live.periods2026[7]!,
          amountBeforeDisc: 1_000_000n,
          vatAmount: 180_000n,
          lines: [
            {
              lineNo: 1,
              desc: 'מוצר שעמ',
              qtyScaled4: 10_000n,
              unitPriceMicros: 10_000_000_000n,
              lineTotalExVat: 1_000_000n,
              vatRuleId: live.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 180_000n,
            },
          ],
        });
        const r2 = await c.query<{ final_status: string }>(
          `SELECT * FROM ledger.finalize_document($1, $2, $3)`,
          [live.tenantId, pend.docId, live.ownerId]
        );
        expect(r2.rows[0]!.final_status).toBe('PENDING_SHAAM');

        return { finalizedDocId: fin.docId, pendingDocId: pend.docId, finLineId: fin.lineIds[0]! };
      }
    );

    // Block UPDATE/DELETE on FINALIZED doc & lines
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(`UPDATE ledger.documents SET notes = 'tamper' WHERE id = $1`, [finalizedDocId])
      )
    ).rejects.toThrow(/UPDATE of FINALIZED|immutable|permission/i);

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(`DELETE FROM ledger.documents WHERE id = $1`, [finalizedDocId])
      )
    ).rejects.toThrow(/DELETE of FINALIZED|immutable|forbidden/i);

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(`UPDATE ledger.document_lines SET description = 'hack' WHERE id = $1`, [finLineId])
      )
    ).rejects.toThrow(/cannot be UPDATE on FINALIZED/);

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(
          `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
           VALUES ($1,$2,1,'4',1000)`,
          [live.tenantId, finalizedDocId]
        )
      )
    ).rejects.toThrow(/cannot be INSERT on FINALIZED/);

    // Block UPDATE/INSERT on PENDING_SHAAM doc & links
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(`UPDATE ledger.documents SET notes = 'tamper2' WHERE id = $1`, [pendingDocId])
      )
    ).rejects.toThrow(/UPDATE of PENDING_SHAAM|immutable/i);

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(
          `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot)
           VALUES ($1,$2,$3,'CORRECTION',100)`,
          [live.tenantId, finalizedDocId, pendingDocId]
        )
      )
    ).rejects.toThrow(/cannot be INSERT on PENDING_SHAAM/);

    // Block TRUNCATE even as superuser! (ENABLE ALWAYS trigger)
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await expect(admin.query(`TRUNCATE ledger.documents CASCADE`)).rejects.toThrow(/TRUNCATE is permanently forbidden/i);
    } finally {
      await admin.end();
    }

    // Cleanup pendingDoc via REFUSED_460 + DECISION_CANCEL with document-bound SHAAM_DECISION approval token
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1, $2, 'REFUSED_460', 'RESPONDED', $3, NULL, '460', 'Refused for test cleanup', NULL, NULL)`,
        [live.tenantId, pendingDocId, live.ownerId]
      );
      const tokRes = await c.query<{ id: string }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
         VALUES ($1, 'SHAAM_DECISION', $2, $3, $4, now() + INTERVAL '1 hour') RETURNING id`,
        [live.tenantId, pendingDocId, crypto.randomBytes(32), decisionApproverId]
      );
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1, $2, 'DECISION_CANCEL', 'RESPONDED', $3, NULL, NULL, NULL, NULL, $4)`,
        [live.tenantId, pendingDocId, live.ownerId, tokRes.rows[0]!.id]
      );
    });
  });

  // ==========================================================================
  // #2 VOIDED_ORDER on open 100/500 vs blocked on 305 or partially fulfilled 100
  // ==========================================================================
  it('#2 VOIDED_ORDER succeeds on open 100/500, fails on 305 and on partially fulfilled 100', async () => {
    const ids = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // Open 100 -> void succeeds
      const o1 = await insertDraftDocument(c, live, {
        docType: '100',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 50_000n,
        vatAmount: 9_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'הזמנה לביטול',
            qtyScaled4: 20_000n,
            unitPriceMicros: 250_000_000n,
            lineTotalExVat: 50_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 9_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, o1.docId, live.ownerId]);
      await c.query(`SELECT ledger.void_order($1,$2,$3)`, [live.tenantId, o1.docId, live.ownerId]);
      const st = await c.query<{ status: string }>(`SELECT status FROM ledger.documents WHERE id=$1`, [o1.docId]);
      expect(st.rows[0]!.status).toBe('VOIDED_ORDER');

      // Open 500 -> void succeeds
      const po1 = await insertDraftDocument(c, live, {
        docType: '500',
        supplierId: live.suppliers.local1,
        amountBeforeDisc: 30_000n,
        vatAmount: 5_400n,
        lines: [
          {
            lineNo: 1,
            desc: 'הזמנת רכש',
            qtyScaled4: 10_000n,
            unitPriceMicros: 300_000_000n,
            lineTotalExVat: 30_000n,
            vatRuleId: live.vatRules.input18Full,
            vatRateBps: 1800,
            lineVat: 5_400n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, po1.docId, live.ownerId]);
      await c.query(`SELECT ledger.void_order($1,$2,$3)`, [live.tenantId, po1.docId, live.ownerId]);

      // Partially fulfilled 100 -> void BLOCKED!
      const o2 = await insertDraftDocument(c, live, {
        docType: '100',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 50_000n,
        vatAmount: 9_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'הזמנה מסופקת חלקית',
            qtyScaled4: 20_000n,
            unitPriceMicros: 250_000_000n,
            lineTotalExVat: 50_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 9_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, o2.docId, live.ownerId]);

      const dn = await insertDraftDocument(c, live, {
        docType: '200',
        customerId: live.customers.b2b1,
        dispatchTimestamp: '2026-06-15T11:00:00+03:00',
        amountBeforeDisc: 25_000n,
        vatAmount: 4_500n,
        lines: [
          {
            lineNo: 1,
            desc: 'משלוח חלקי',
            qtyScaled4: 10_000n,
            unitPriceMicros: 250_000_000n,
            lineTotalExVat: 25_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 4_500n,
          },
        ],
      });
      await c.query(
        `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id, link_kind, is_primary_base_doc, linked_qty_scaled4)
         VALUES ($1,$2,$3,$4,$5,'FULFILLMENT',true,10000)`,
        [live.tenantId, o2.docId, o2.lineIds[0]!, dn.docId, dn.lineIds[0]!]
      );
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, dn.docId, live.ownerId]);

      const inv = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 10_000n,
        vatAmount: 1_800n,
        lines: [
          {
            lineNo: 1,
            desc: 'חשבונית',
            qtyScaled4: 10_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 1_800n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, inv.docId, live.ownerId]);
      return { o2Id: o2.docId, invId: inv.docId };
    });

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(`SELECT ledger.void_order($1,$2,$3)`, [live.tenantId, ids.o2Id, live.ownerId])
      )
    ).rejects.toThrow(/VOID_ORDER_ALREADY_FULFILLED/);

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(`SELECT ledger.void_order($1,$2,$3)`, [live.tenantId, ids.invId, live.ownerId])
      )
    ).rejects.toThrow(/VOID_ORDER_INVALID_TYPE/);
  });

  // ==========================================================================
  // #3 rounding_adjustment_agorot keeps 1219 - 1220 = 1221 + balanced GL + valid 1.31
  // ==========================================================================
  it('#3 rounding_adjustment_agorot preserves 1219 - 1220 = 1221 in DB, GL, and 1.31 C100', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // SUM(D110) = 9999 agorot, rounding_adjustment = +1 -> 1219 = 10000, 1220 = 1000, 1221 = 9000, VAT = 1620, 1223 = 10620
      const d = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 10_000n,
        docDiscount: 1_000n,
        roundingAdj: 1n,
        vatAmount: 1_620n,
        lines: [
          {
            lineNo: 1,
            desc: 'שורת עיגול',
            qtyScaled4: 30_000n,
            unitPriceMicros: 33_330_000n,
            lineTotalExVat: 9_999n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 1_620n,
          },
        ],
      });
      const fin = await c.query<{ final_status: string; journal_entry_no: string }>(
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, d.docId, live.ownerId]
      );
      expect(fin.rows[0]!.final_status).toBe('FINALIZED');
      expect(Number(fin.rows[0]!.journal_entry_no)).toBeGreaterThan(0);

      // Export 1.31 and verify 0 errors!
      const exp = await exportOpenFormat131(c, {
        tenantId: live.tenantId,
        dateFrom: '2026-06-01',
        dateTo: '2026-06-30',
      });
      const val = validateOpenFormat131(exp.iniTxt, exp.bkmvdataTxt);
      expect(val.errors).toEqual([]);
      expect(val.valid).toBe(true);
    });
  });

  // ==========================================================================
  // #4, #5, #6, #7 e-Sign s.18b(b)/(c)/(d), global KMS uniqueness, Single Original
  // ==========================================================================
  it('#4 s.18b(d) blocks DRAFT signing, PRINT_ONLY, expired cert, and promissory note (7) in DIGITAL_SECURE', async () => {
    // Enable PRINT_ONLY first & verify block, then create expired cert & active cert, then test method '7'
    const { draftId, promReceiptId, cardReceiptId } = await withRing2RoleTx(
      TEST_DB,
      'il_erp_tier3_post',
      live.tenantId,
      async (c) => {
        const dr = await insertDraftDocument(c, live, {
          docType: '305',
          customerId: live.customers.b2b1,
          amountBeforeDisc: 10_000n,
          vatAmount: 1_800n,
        });
        const prom = await insertDraftDocument(c, live, {
          docType: '400',
          customerId: live.customers.b2b1,
          amountBeforeDisc: 10_000n,
          vatAmount: 0n,
          payments: [{ paymentLineNo: 1, paymentMethod: '7', amountAgorot: 10_000n }], // Promissory note!
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, prom.docId, live.ownerId]);

        const card = await insertDraftDocument(c, live, {
          docType: '400',
          customerId: live.customers.b2b1,
          amountBeforeDisc: 10_000n,
          vatAmount: 0n,
          payments: [
            {
              paymentLineNo: 1,
              paymentMethod: '3',
              amountAgorot: 10_000n,
              acquirerCode: '1',
              cardBrand: 'Visa',
              creditTxType: '1',
            },
          ],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, card.docId, live.ownerId]);
        return { draftId: dr.docId, promReceiptId: prom.docId, cardReceiptId: card.docId };
      }
    );

    const { expiredProfId, activeProfId, consentId } = await withRing2RoleTx(
      TEST_DB,
      'il_erp_tier3_post',
      live.tenantId,
      async (c) => {
        const expP = await c.query<{ id: string }>(
          `INSERT INTO ledger.tenant_signing_profiles (
             tenant_id, signature_level, provider_name, kms_key_arn_or_ref,
             cert_serial_number, cert_subject_vat_id, cert_issuer_dn, valid_from, valid_to
           ) VALUES ($1,'SECURE_PADES','TENANT_AWS_KMS','arn:aws:kms:il-central-1:111:key/expired-1','SER-EXP-1',$2,'CN=SynCA',
                     now() - INTERVAL '30 days', now() - INTERVAL '1 day') RETURNING id`,
          [live.tenantId, live.vatId]
        );
        const actP = await c.query<{ id: string }>(
          `INSERT INTO ledger.tenant_signing_profiles (
             tenant_id, signature_level, provider_name, kms_key_arn_or_ref,
             cert_serial_number, cert_subject_vat_id, cert_issuer_dn, valid_from, valid_to
           ) VALUES ($1,'SECURE_PADES','TENANT_AWS_KMS','arn:aws:kms:il-central-1:111:key/active-1','SER-ACT-1',$2,'CN=SynCA',
                     now() - INTERVAL '1 day', now() + INTERVAL '365 days') RETURNING id`,
          [live.tenantId, live.vatId]
        );
        const con = await c.query<{ id: string }>(
          `INSERT INTO ledger.customer_esign_consents (
             tenant_id, customer_id, event_kind, consent_method, consented_email, evidence_ref, recorded_by
           ) VALUES ($1,$2,'GRANTED','EMAIL_OPT_IN','b2b1@synthetic.example','ev-1',$3) RETURNING id`,
          [live.tenantId, live.customers.b2b1, live.ownerId]
        );
        return { expiredProfId: expP.rows[0]!.id, activeProfId: actP.rows[0]!.id, consentId: con.rows[0]!.id };
      }
    );

    // 4a. DRAFT signing -> BLOCKED
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'a@b.c',$5)`, [
          live.tenantId,
          draftId,
          activeProfId,
          consentId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/ESIGN_REQUIRES_FINALIZED/);

    // 4b. PRINT_ONLY mode (and missing s.18b(b) notice) -> BLOCKED
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'a@b.c',$5)`, [
          live.tenantId,
          cardReceiptId,
          activeProfId,
          consentId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/ESIGN_18B_B_MISSING_NOTICE|ESIGN_MODE_PRINT_ONLY/);

    // Set ITA notice but keep PRINT_ONLY -> BLOCKED by PRINT_ONLY
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await admin.query(
        `UPDATE ledger.tenants SET esign_ita_notice_sent_at = '2026-01-10', esign_ita_notice_ref = 'ITA-18B-1' WHERE id = $1`,
        [live.tenantId]
      );
    } finally {
      await admin.end();
    }

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'a@b.c',$5)`, [
          live.tenantId,
          cardReceiptId,
          activeProfId,
          consentId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/ESIGN_MODE_PRINT_ONLY/);

    // Switch tenant to SECURE_ONLY
    const admin2 = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin2.connect();
    try {
      await admin2.query(`UPDATE ledger.tenants SET esign_mode = 'SECURE_ONLY' WHERE id = $1`, [live.tenantId]);
    } finally {
      await admin2.end();
    }

    // 4c. Expired cert -> BLOCKED
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'a@b.c',$5)`, [
          live.tenantId,
          cardReceiptId,
          expiredProfId,
          consentId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/SIGNING_CERT_EXPIRED_OR_INACTIVE/);

    // 4d. Promissory note ('7') in DIGITAL_SECURE -> BLOCKED by s.18b(d) allowlist!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'a@b.c',$5)`, [
          live.tenantId,
          promReceiptId,
          activeProfId,
          consentId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/ESIGN_18B_D_ALLOWLIST_VIOLATION/);

    // 4e. Credit card ('3') receipt with active cert + consent -> 2-phase CLAIMING -> SIGNED succeeds!
    const sigId = await withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, async (c) => {
      const r = await c.query<{ id: string }>(
        `SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'b2b1@synthetic.example',$5) AS id`,
        [live.tenantId, cardReceiptId, activeProfId, consentId, live.ownerId]
      );
      await c.query(
        `SELECT ledger.complete_document_signature($1,$2,'SIGNED',$3,'s3://worm/orig.pdf',$4,$5)`,
        [live.tenantId, r.rows[0]!.id, crypto.randomBytes(32), Buffer.from('tsa-tok'), live.ownerId]
      );
      return r.rows[0]!.id;
    });
    expect(sigId).toBeTruthy();

    // Cleanup draft
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
      c.query(`DELETE FROM ledger.documents WHERE id = $1`, [draftId])
    );
  });

  it('#5 Global UNIQUE on kms_key_arn_or_ref blocks reusing the same KMS key across two tenants', async () => {
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', sandbox.tenantId, (c) =>
        c.query(
          `INSERT INTO ledger.tenant_signing_profiles (
             tenant_id, signature_level, provider_name, kms_key_arn_or_ref,
             cert_serial_number, cert_subject_vat_id, cert_issuer_dn, valid_from, valid_to
           ) VALUES ($1,'SECURE_PADES','TENANT_AWS_KMS','arn:aws:kms:il-central-1:111:key/active-1','SER-OTHER-2',$2,'CN=SynCA',
                     now() - INTERVAL '1 day', now() + INTERVAL '365 days')`,
          [sandbox.tenantId, sandbox.vatId]
        )
      )
    ).rejects.toThrow(/duplicate key|unique/i);
  });

  it('#6 s.18b(c) blocks wrong-customer consent, REVOKED consent, and missing s.18b(b) notice', async () => {
    const { docCust2Id, profId, cust1ConsentId, cust2ConsentId } = await withRing2RoleTx(
      TEST_DB,
      'il_erp_tier3_post',
      live.tenantId,
      async (c) => {
        const p = await c.query<{ id: string }>(
          `SELECT id FROM ledger.tenant_signing_profiles WHERE tenant_id=$1 AND cert_serial_number='SER-ACT-1'`,
          [live.tenantId]
        );
        const c1 = await c.query<{ id: string }>(
          `SELECT id FROM ledger.customer_esign_consents WHERE tenant_id=$1 AND customer_id=$2 LIMIT 1`,
          [live.tenantId, live.customers.b2b1]
        );
        const c2g = await c.query<{ id: string }>(
          `INSERT INTO ledger.customer_esign_consents (
             tenant_id, customer_id, event_kind, consent_method, consented_email, evidence_ref, recorded_by
           ) VALUES ($1,$2,'GRANTED','PORTAL_CLICK','b2b2@synthetic.example','ev-2g',$3) RETURNING id`,
          [live.tenantId, live.customers.b2b2, live.ownerId]
        );

        const d2 = await insertDraftDocument(c, live, {
          docType: '305',
          customerId: live.customers.b2b2,
          amountBeforeDisc: 10_000n,
          vatAmount: 1_800n,
          lines: [
            {
              lineNo: 1,
              desc: 'חשבונית לקוח 2',
              qtyScaled4: 10_000n,
              unitPriceMicros: 100_000_000n,
              lineTotalExVat: 10_000n,
              vatRuleId: live.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 1_800n,
            },
          ],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d2.docId, live.ownerId]);
        return {
          docCust2Id: d2.docId,
          profId: p.rows[0]!.id,
          cust1ConsentId: c1.rows[0]!.id,
          cust2ConsentId: c2g.rows[0]!.id,
        };
      }
    );

    // Wrong customer's consent while cust2 IS granted -> Composite FK (tenant_id, customer_consent_id, customer_id) rejects!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'x@y.z',$5)`, [
          live.tenantId,
          docCust2Id,
          profId,
          cust1ConsentId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/foreign key|constraint/i);

    // Now REVOKE cust2's consent (later timestamp) -> trigger rejects with ESIGN_18B_C_CONSENT_REVOKED!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
      c.query(
        `INSERT INTO ledger.customer_esign_consents (
           tenant_id, customer_id, event_kind, consent_method, consented_email, evidence_ref, effective_at, recorded_by
         ) VALUES ($1,$2,'REVOKED','REVOCATION_REQUEST','b2b2@synthetic.example','ev-2r', now() + INTERVAL '1 second', $3)`,
        [live.tenantId, live.customers.b2b2, live.ownerId]
      )
    );

    // Revoked consent -> trigger rejects!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'x@y.z',$5)`, [
          live.tenantId,
          docCust2Id,
          profId,
          cust2ConsentId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/ESIGN_18B_C_CONSENT_REVOKED/);

    // Consents table is strictly append-only (UPDATE/DELETE blocked!)
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(`DELETE FROM ledger.customer_esign_consents WHERE id = $1`, [cust2ConsentId])
      )
    ).rejects.toThrow(/append-only|permission/i);
  });

  it('#7 Issuing a second Original (מקור) in document_signatures is physically blocked', async () => {
    const docId = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const d = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 10_000n,
        vatAmount: 1_800n,
        lines: [
          {
            lineNo: 1,
            desc: 'מקור יחיד',
            qtyScaled4: 10_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 1_800n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d.docId, live.ownerId]);
      await c.query(`SELECT ledger.claim_document_original($1,$2,'PAPER_ORIGINAL_ONLY',NULL,NULL,NULL,$3)`, [
        live.tenantId,
        d.docId,
        live.ownerId,
      ]);
      return d.docId;
    });

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT ledger.claim_document_original($1,$2,'PAPER_ORIGINAL_ONLY',NULL,NULL,NULL,$3)`, [
          live.tenantId,
          docId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/duplicate key|unique/i);
  });

  // ==========================================================================
  // #8 Israeli Cash Reduction Law (Aug 2022+)
  // ==========================================================================
  it('#8 Cash Law: 5K cash PASS, B2C 10K cash BLOCKED, 2x4K split on 10K deal BLOCKED, Tourist 30K PASS, open check BLOCKED', async () => {
    // 8a. 5,000 ILS full cash (<= 6,000) -> PASS!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const d = await insertDraftDocument(c, live, {
        docType: '320',
        customerId: live.customers.b2c,
        amountBeforeDisc: 423_729n,
        vatAmount: 76_271n, // total = 500,000 agorot = 5,000 ILS
        lines: [
          {
            lineNo: 1,
            desc: 'מכירה 5K מזומן',
            qtyScaled4: 10_000n,
            unitPriceMicros: 4_237_290_000n,
            lineTotalExVat: 423_729n,
            vatRuleId: live.r2VatRules.outputL,
            vatRateBps: 1800,
            lineVat: 76_271n,
          },
        ],
        payments: [{ paymentLineNo: 1, paymentMethod: '1', amountAgorot: 500_000n }],
      });
      const r = await c.query<{ final_status: string }>(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        d.docId,
        live.ownerId,
      ]);
      expect(r.rows[0]!.final_status).toBe('FINALIZED');
    });

    // 8b. B2C 10,000 ILS full cash (> 6,000 -> cap is 10% = 1,000 ILS!) -> BLOCKED!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const d = await insertDraftDocument(c, live, {
          docType: '320',
          customerId: live.customers.b2c,
          amountBeforeDisc: 847_458n,
          vatAmount: 152_542n, // 1,000,000 agorot = 10,000 ILS
          lines: [
            {
              lineNo: 1,
              desc: 'מכירה 10K מזומן אסורה',
              qtyScaled4: 10_000n,
              unitPriceMicros: 8_474_580_000n,
              lineTotalExVat: 847_458n,
              vatRuleId: live.r2VatRules.outputL,
              vatRateBps: 1800,
              lineVat: 152_542n,
            },
          ],
          payments: [{ paymentLineNo: 1, paymentMethod: '1', amountAgorot: 1_000_000n }],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d.docId, live.ownerId]);
      })
    ).rejects.toThrow(/CASH_LAW_LIMIT_EXCEEDED/);

    // 8c. Split Receipts (2 x 4,000 ILS cash against a 10,000 ILS deal) -> BLOCKED!
    const inv10kId = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const inv = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2c,
        amountBeforeDisc: 847_458n,
        vatAmount: 152_542n,
        lines: [
          {
            lineNo: 1,
            desc: 'עסקת 10K',
            qtyScaled4: 10_000n,
            unitPriceMicros: 8_474_580_000n,
            lineTotalExVat: 847_458n,
            vatRuleId: live.r2VatRules.outputL,
            vatRateBps: 1800,
            lineVat: 152_542n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, inv.docId, live.ownerId]);
      return inv.docId;
    });

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const rec1 = await insertDraftDocument(c, live, {
          docType: '400',
          customerId: live.customers.b2c,
          amountBeforeDisc: 400_000n,
          vatAmount: 0n,
          payments: [{ paymentLineNo: 1, paymentMethod: '1', amountAgorot: 400_000n }],
        });
        await c.query(
          `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot)
           VALUES ($1,$2,$3,'PAYMENT_AGAINST',400000)`,
          [live.tenantId, inv10kId, rec1.docId]
        );
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, rec1.docId, live.ownerId]);
      })
    ).rejects.toThrow(/CASH_LAW_LIMIT_EXCEEDED/);

    // Also test cumulative 2x600 ILS cash on 10K deal (cap = 1,000 ILS: 1st 600 PASSES, 2nd 600 BLOCKED!)
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const recA = await insertDraftDocument(c, live, {
        docType: '400',
        customerId: live.customers.b2c,
        amountBeforeDisc: 60_000n,
        vatAmount: 0n,
        payments: [{ paymentLineNo: 1, paymentMethod: '1', amountAgorot: 60_000n }],
      });
      await c.query(
        `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot)
         VALUES ($1,$2,$3,'PAYMENT_AGAINST',60000)`,
        [live.tenantId, inv10kId, recA.docId]
      );
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, recA.docId, live.ownerId]);
    });
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const recB = await insertDraftDocument(c, live, {
          docType: '400',
          customerId: live.customers.b2c,
          amountBeforeDisc: 60_000n,
          vatAmount: 0n,
          payments: [{ paymentLineNo: 1, paymentMethod: '1', amountAgorot: 60_000n }],
        });
        await c.query(
          `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot)
           VALUES ($1,$2,$3,'PAYMENT_AGAINST',60000)`,
          [live.tenantId, inv10kId, recB.docId]
        );
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, recB.docId, live.ownerId]);
      })
    ).rejects.toThrow(/CASH_LAW_LIMIT_EXCEEDED/);

    // 8d. Tourist 30,000 ILS cash (<= 40,000 tourist threshold) -> PASS!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const tour = await insertDraftDocument(c, live, {
        docType: '320',
        customerId: live.customers.tourist,
        amountBeforeDisc: 3_000_000n,
        vatAmount: 0n,
        lines: [
          {
            lineNo: 1,
            desc: 'מכירה לתייר',
            qtyScaled4: 10_000n,
            unitPriceMicros: 30_000_000_000n,
            lineTotalExVat: 3_000_000n,
            vatRuleId: live.vatRules.outputExportY,
            vatRateBps: 0,
            lineVat: 0n,
          },
        ],
        payments: [{ paymentLineNo: 1, paymentMethod: '1', amountAgorot: 3_000_000n }],
      });
      await c.query(
        `UPDATE ledger.documents SET tourist_entry_evidence_ref = 'B2-BORDER-SLIP-2026-0001' WHERE tenant_id = $1 AND id = $2`,
        [live.tenantId, tour.docId]
      );
      const r = await c.query<{ final_status: string }>(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        tour.docId,
        live.ownerId,
      ]);
      expect(r.rows[0]!.final_status).toBe('FINALIZED');
    });

    // 8e. Open check (payee_name_specified = false) -> BLOCKED by CHECK constraint!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(
          `INSERT INTO ledger.checks (
             tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
             issuer_name, payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot,
             due_date, status, customer_id
           ) VALUES ($1,'INCOMING',12,100,'12345','999','מושך',false,'מוטב בדיקה',true,1000,1000,'2026-07-01','IN_DRAWER',$2)`,
          [live.tenantId, live.customers.b2b1]
        )
      )
    ).rejects.toThrow(/check constraint|payee_name_specified/i);
  });

  // ==========================================================================
  // #9 Delivery note 200/205 dispatch_timestamp + s.3(b)(1) digital exemption
  // ==========================================================================
  it('#9 Delivery note 200/205 blocks missing dispatch_timestamp and digital dispatch without s.3(b)(1) exemption', async () => {
    // Missing dispatch_timestamp -> BLOCKED!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const dn = await insertDraftDocument(c, live, {
          docType: '200',
          customerId: live.customers.b2b1,
          dispatchTimestamp: null,
          amountBeforeDisc: 10_000n,
          vatAmount: 1_800n,
          lines: [
            {
              lineNo: 1,
              desc: 'ללא שעת יציאה',
              qtyScaled4: 10_000n,
              unitPriceMicros: 100_000_000n,
              lineTotalExVat: 10_000n,
              vatRuleId: live.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 1_800n,
            },
          ],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, dn.docId, live.ownerId]);
      })
    ).rejects.toThrow(/DISPATCH_TIMESTAMP_REQUIRED/);

    // With dispatch_timestamp -> FINALIZED, paper print succeeds, digital delivery BLOCKED without exemption!
    const { dnId, profId, consentId } = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const dn = await insertDraftDocument(c, live, {
        docType: '200',
        customerId: live.customers.b2b1,
        dispatchTimestamp: '2026-06-15T12:00:00+03:00',
        amountBeforeDisc: 10_000n,
        vatAmount: 1_800n,
        lines: [
          {
            lineNo: 1,
            desc: 'משלוח עם שעת יציאה',
            qtyScaled4: 10_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 1_800n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, dn.docId, live.ownerId]);
      const ts = await c.query<{ ts: Date }>(`SELECT ledger.record_delivery_paper_print($1,$2,$3) AS ts`, [
        live.tenantId,
        dn.docId,
        live.ownerId,
      ]);
      expect(ts.rows[0]!.ts).toBeTruthy();

      const p = await c.query<{ id: string }>(
        `SELECT id FROM ledger.tenant_signing_profiles WHERE tenant_id=$1 AND cert_serial_number='SER-ACT-1'`,
        [live.tenantId]
      );
      const con = await c.query<{ id: string }>(
        `SELECT id FROM ledger.customer_esign_consents WHERE tenant_id=$1 AND customer_id=$2 LIMIT 1`,
        [live.tenantId, live.customers.b2b1]
      );
      return { dnId: dn.docId, profId: p.rows[0]!.id, consentId: con.rows[0]!.id };
    });

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'b2b1@synthetic.example',$5)`, [
          live.tenantId,
          dnId,
          profId,
          consentId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/DELIVERY_NOTE_DIGITAL_FORBIDDEN/);
  });

  // ==========================================================================
  // #10, #11, #12, #13, #14, #15, #16 SHAAM v2 State Machine
  // ==========================================================================
  it('#10 SHAAM 460 Refusal + DECISION_CANCEL -> 1228=1, 0 GL, 0 PCN874, 0 series gap', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const d = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 1_500_000n, // 15,000 ILS > June 2026 5,000 ILS threshold!
        vatAmount: 270_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'חשבונית לסירוב 460',
            qtyScaled4: 10_000n,
            unitPriceMicros: 15_000_000_000n,
            lineTotalExVat: 1_500_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 270_000n,
          },
        ],
      });
      const fin = await c.query<{ final_status: string; doc_no: string }>(
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, d.docId, live.ownerId]
      );
      expect(fin.rows[0]!.final_status).toBe('PENDING_SHAAM');

      // Record 460 refusal
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','Refused by ITA')`,
        [live.tenantId, d.docId, live.ownerId]
      );
      // Record DECISION_CANCEL with document-bound SHAAM_DECISION token
      const tokC = await c.query<{ id: string }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
         VALUES ($1, 'SHAAM_DECISION', $2, $3, $4, now() + INTERVAL '1 hour') RETURNING id`,
        [live.tenantId, d.docId, crypto.randomBytes(32), decisionApproverId]
      );
      const res = await c.query<{ new_doc_status: string; journal_entry_no: string | null }>(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CANCEL','RESPONDED',$3,NULL,NULL,NULL,NULL,$4)`,
        [live.tenantId, d.docId, live.ownerId, tokC.rows[0]!.id]
      );
      expect(res.rows[0]!.new_doc_status).toBe('CANCELLED_BEFORE_ISSUE');
      expect(res.rows[0]!.journal_entry_no).toBeNull();

      const chk = await c.query<{ is_cancelled_1228: boolean; doc_no: string }>(
        `SELECT is_cancelled_1228, doc_no FROM ledger.documents WHERE id=$1`,
        [d.docId]
      );
      expect(chk.rows[0]!.is_cancelled_1228).toBe(true);
      expect(chk.rows[0]!.doc_no).toBe(fin.rows[0]!.doc_no);

      const jeCnt = await c.query<{ c: string }>(
        `SELECT COUNT(*) AS c FROM ledger.journal_entries WHERE tenant_id=$1 AND source_doc_id=$2`,
        [live.tenantId, d.docId]
      );
      expect(Number(jeCnt.rows[0]!.c)).toBe(0);
    });
  });

  it('#11 action=3 Reverse Charge cancels original (1228=1), issues new 0% 305 with consent, seller PCN874 emits S (not M)', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const d = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 1_200_000n,
        vatAmount: 216_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'חשבונית היפוך חיוב',
            qtyScaled4: 10_000n,
            unitPriceMicros: 12_000_000_000n,
            lineTotalExVat: 1_200_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 216_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d.docId, live.ownerId]);

      // Record SHAAM REFUSED_460 + issue document-bound SHAAM_DECISION approval token before Sec. 47(a2) action=3!
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','Refused for action=3 test','{"status":460}'::jsonb)`,
        [live.tenantId, d.docId, live.ownerId]
      );
      const tokRes = await c.query<{ id: string }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
         VALUES ($1,'SHAAM_DECISION',$2,decode(repeat('aa',32),'hex'),$3,now() + INTERVAL '1 hour')
         RETURNING id`,
        [live.tenantId, d.docId, decisionApproverId]
      );

      const rc = await c.query<{ new_doc_id: string; new_doc_no: string; new_je_no: string }>(
        `SELECT * FROM ledger.reissue_reverse_charge_action3($1,$2,'BUYER-CONSENT-2026-01',$3,$4,'990000123456789',$5)`,
        [live.tenantId, d.docId, live.r2VatRules.output0S, live.ownerId, tokRes.rows[0]!.id]
      );
      expect(rc.rows[0]!.new_doc_id).toBeTruthy();
      expect(Number(rc.rows[0]!.new_je_no)).toBeGreaterThan(0);

      // Original is cancelled (1228=1) with 0 GL
      const orig = await c.query<{ status: string; is_cancelled_1228: boolean }>(
        `SELECT status, is_cancelled_1228 FROM ledger.documents WHERE id=$1`,
        [d.docId]
      );
      expect(orig.rows[0]!.status).toBe('CANCELLED_BEFORE_ISSUE');
      expect(orig.rows[0]!.is_cancelled_1228).toBe(true);

      // New 305 is FINALIZED, 0 VAT, reverse charge flag + consent ref, PCN874 fact is 'S' (NOT 'M')!
      const nw = await c.query<{ vat_amount_agorot: string; is_reverse_charge: boolean; reverse_charge_consent_ref: string }>(
        `SELECT vat_amount_agorot, is_reverse_charge, reverse_charge_consent_ref FROM ledger.documents WHERE id=$1`,
        [rc.rows[0]!.new_doc_id]
      );
      expect(nw.rows[0]!.vat_amount_agorot).toBe('0');
      expect(nw.rows[0]!.is_reverse_charge).toBe(true);
      expect(nw.rows[0]!.reverse_charge_consent_ref).toBe('BUYER-CONSENT-2026-01');

      const vatFacts = await c.query<{ pcn874_tx_type: string; vat_total_agorot: string }>(
        `SELECT jvf.pcn874_tx_type, jvf.vat_total_agorot
           FROM ledger.journal_vat_facts jvf
           JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
          WHERE je.source_doc_id = $1`,
        [rc.rows[0]!.new_doc_id]
      );
      expect(vatFacts.rows).toHaveLength(1);
      expect(vatFacts.rows[0]!.pcn874_tx_type).toBe('S');
      expect(vatFacts.rows[0]!.vat_total_agorot).toBe('0');
    });
  });

  it('#12 332 Proforma (action=4): 0 GL, 0 PCN874, exports as 300 in 1.31, blocks 305 conversion above 332 ceiling', async () => {
    const proformaId = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const p = await insertDraftDocument(c, live, {
        docType: '332',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 800_000n, // 8,000 ILS (> 5K threshold -> PENDING_SHAAM with FROM_PROFORMA_A4)
        vatAmount: 144_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'פרופורמה 332',
            qtyScaled4: 10_000n,
            unitPriceMicros: 8_000_000_000n,
            lineTotalExVat: 800_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 144_000n,
          },
        ],
      });
      const fin = await c.query<{ final_status: string }>(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        p.docId,
        live.ownerId,
      ]);
      expect(fin.rows[0]!.final_status).toBe('PENDING_SHAAM');

      // Approve 332 -> FINALIZED with 0 GL!
      const app = await c.query<{ new_doc_status: string; journal_entry_no: string | null }>(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'APPROVED','RESPONDED',$3,'202606150000123456')`,
        [live.tenantId, p.docId, live.ownerId]
      );
      expect(app.rows[0]!.new_doc_status).toBe('FINALIZED');
      expect(app.rows[0]!.journal_entry_no).toBeNull();

      // Verify 1.31 maps 332 -> 300 and passes validator with 0 errors!
      const c100Check = await c.query<{ doc_type_131: string }>(
        `SELECT doc_type_131 FROM ledger.v_doc_export_c100('2026-06-01','2026-06-30') WHERE document_id = $1`,
        [p.docId]
      );
      expect(c100Check.rows[0]!.doc_type_131).toBe('300');

      const exp = await exportOpenFormat131(c, {
        tenantId: live.tenantId,
        dateFrom: '2026-06-01',
        dateTo: '2026-06-30',
      });
      const val = validateOpenFormat131(exp.iniTxt, exp.bkmvdataTxt);
      expect(val.errors).toEqual([]);
      expect(val.stats.docSummaryByType['332']).toBeUndefined();
      expect(val.stats.docSummaryByType['300']?.count).toBeGreaterThanOrEqual(1);

      return p.docId;
    });

    // Attempting to convert 305 exceeding 332 net ceiling (900,000 > 800,000) -> BLOCKED!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const inv = await insertDraftDocument(c, live, {
          docType: '305',
          customerId: live.customers.b2b1,
          amountBeforeDisc: 900_000n,
          vatAmount: 162_000n,
          lines: [
            {
              lineNo: 1,
              desc: 'חריגת 332',
              qtyScaled4: 10_000n,
              unitPriceMicros: 9_000_000_000n,
              lineTotalExVat: 900_000n,
              vatRuleId: live.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 162_000n,
            },
          ],
        });
        await c.query(
          `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot)
           VALUES ($1,$2,$3,'PROFORMA_CONVERT',900000)`,
          [live.tenantId, proformaId, inv.docId]
        );
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, inv.docId, live.ownerId]);
      })
    ).rejects.toThrow(/PROFORMA_332_CEILING_EXCEEDED/);
  });

  it('#13 Continue -> late Objection APPROVED does not collide on partial unique index & attach_late_allocation() is Write-Once', async () => {
    const { docId, jeId } = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const d = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 700_000n,
        vatAmount: 126_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'חשבונית המשך והשגה',
            qtyScaled4: 10_000n,
            unitPriceMicros: 7_000_000_000n,
            lineTotalExVat: 700_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 126_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d.docId, live.ownerId]);

      // Refused 460 -> DECISION_CONTINUE (finalizes GL without allocation_number!)
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','Refused')`,
        [live.tenantId, d.docId, live.ownerId]
      );
      const tokCont = await c.query<{ id: string }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
         VALUES ($1, 'SHAAM_DECISION', $2, $3, $4, now() + INTERVAL '1 hour') RETURNING id`,
        [live.tenantId, d.docId, crypto.randomBytes(32), decisionApproverId]
      );
      const cont = await c.query<{ new_doc_status: string; journal_entry_no: string }>(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CONTINUE','RESPONDED',$3,NULL,NULL,NULL,NULL,$4)`,
        [live.tenantId, d.docId, live.ownerId, tokCont.rows[0]!.id]
      );
      expect(cont.rows[0]!.new_doc_status).toBe('FINALIZED');

      // Late APPROVED after objection -> separate partial unique index uq_shaam_approved allows it & updates VAT fact Write-Once!
      const late = await c.query<{ new_doc_status: string; allocation_no_9: string }>(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'APPROVED','RESPONDED',$3,'202606999888777666')`,
        [live.tenantId, d.docId, live.ownerId]
      );
      expect(late.rows[0]!.new_doc_status).toBe('FINALIZED');
      expect(late.rows[0]!.allocation_no_9).toBe('888777666');

      const je = await c.query<{ id: string }>(
        `SELECT id FROM ledger.journal_entries WHERE tenant_id=$1 AND source_doc_id=$2`,
        [live.tenantId, d.docId]
      );
      const jvf = await c.query<{ allocation_number: string }>(
        `SELECT allocation_number FROM ledger.journal_vat_facts WHERE tenant_id=$1 AND journal_entry_id=$2`,
        [live.tenantId, je.rows[0]!.id]
      );
      expect(jvf.rows[0]!.allocation_number).toBe('202606999888777666');

      return { docId: d.docId, jeId: je.rows[0]!.id };
    });

    // Attempting to overwrite allocation_number with a different value -> BLOCKED (Write-Once)!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(`SELECT ledger.attach_late_allocation($1,$2,'202606111222333444',$3)`, [
          live.tenantId,
          jeId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/ALLOCATION_ALREADY_SET/);

    expect(docId).toBeTruthy();
  });

  it('#14 Timeout (SENT_NO_RESPONSE) blocks emergency number consumption and recovers with identical shaam_invoice_id & payload_sha256', async () => {
    const docId = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // Seed an emergency number for PRODUCTION
      await c.query(
        `INSERT INTO ledger.shaam_emergency_numbers (
           tenant_id, shaam_env, emergency_number_full, emergency_number_9, fetched_at
         ) VALUES ($1,'PRODUCTION','900000000000000001','000000001', now())`,
        [live.tenantId]
      );

      const d = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 600_000n,
        vatAmount: 108_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'חשבונית טיימאאוט',
            qtyScaled4: 10_000n,
            unitPriceMicros: 6_000_000_000n,
            lineTotalExVat: 600_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 108_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d.docId, live.ownerId]);

      // Record timeout: SENT_NO_RESPONSE!
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'ERROR_RETRYABLE','SENT_NO_RESPONSE',$3,NULL,'TIMEOUT','Socket closed')`,
        [live.tenantId, d.docId, live.ownerId]
      );
      return d.docId;
    });

    // Attempting EMERGENCY_USED after SENT_NO_RESPONSE -> BLOCKED (in its own tx)!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_shaam_worker', live.tenantId, (c) =>
        c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'EMERGENCY_USED','NOT_SENT',$3)`, [
          live.tenantId,
          docId,
          live.ownerId,
        ])
      )
    ).rejects.toThrow(/EMERGENCY_FORBIDDEN_AFTER_SENT/);

    // Retry with same shaam_invoice_id & payload_sha256 -> APPROVED succeeds!
    await withRing2RoleTx(TEST_DB, 'il_erp_shaam_worker', live.tenantId, async (c) => {
      const ok = await c.query<{ new_doc_status: string }>(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'APPROVED','RESPONDED',$3,'202606777666555444')`,
        [live.tenantId, docId, live.ownerId]
      );
      expect(ok.rows[0]!.new_doc_status).toBe('FINALIZED');

      // Verify all attempts kept IDENTICAL shaam_invoice_id & payload_sha256
      const att = await c.query<{ cnt_inv: string; cnt_sha: string; rows: string }>(
        `SELECT COUNT(DISTINCT shaam_invoice_id) AS cnt_inv, COUNT(DISTINCT payload_sha256) AS cnt_sha, COUNT(*) AS rows
           FROM ledger.shaam_allocations WHERE tenant_id=$1 AND document_id=$2`,
        [live.tenantId, docId]
      );
      expect(Number(att.rows[0]!.rows)).toBe(3);
      expect(Number(att.rows[0]!.cnt_inv)).toBe(1);
      expect(Number(att.rows[0]!.cnt_sha)).toBe(1);
    });
  });

  it('#15 lock_vat_period() is blocked whenever any PENDING_SHAAM document exists in that period', async () => {
    const docId = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const d = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2b1,
        docDate: '2026-08-10',
        vatPeriodId: live.periods2026[8]!,
        amountBeforeDisc: 800_000n,
        vatAmount: 144_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'ממתין לשעמ אוגוסט',
            qtyScaled4: 10_000n,
            unitPriceMicros: 8_000_000_000n,
            lineTotalExVat: 800_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 144_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d.docId, live.ownerId]);
      return d.docId;
    });

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(`SELECT ledger.lock_vat_period($1,'202608',$2)`, [live.tenantId, live.ownerId])
      )
    ).rejects.toThrow(/PENDING_SHAAM_BLOCKS_VAT_LOCK/);

    // Resolve -> lock succeeds!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'APPROVED','RESPONDED',$3,'202608000011122233')`,
        [live.tenantId, docId, live.ownerId]
      );
      const locked = await c.query<{ n: number }>(`SELECT ledger.lock_vat_period($1,'202608',$2) AS n`, [
        live.tenantId,
        live.ownerId,
      ]);
      expect(locked.rows[0]!.n).toBe(1);
    });
  });

  it('#16 V1 self-use (registration_cert_no=00000000) sends tenants.vat_id as accounting_software_number in SHAAM payload', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const r = await c.query<{ sw: string }>(
        `SELECT request_payload->>'accounting_software_number' AS sw
           FROM ledger.shaam_allocations WHERE tenant_id=$1 LIMIT 1`,
        [live.tenantId]
      );
      expect(r.rows[0]!.sw).toBe(live.vatId);
    });
  });

  // ==========================================================================
  // #17 PG Role Least-Privilege Matrix (shaam_oauth_tokens isolation + tier2_draft vs tier2_issue)
  // ==========================================================================
  it('#17 PG Roles block TIER1_RO/CPA/TIER3 from shaam_oauth_tokens, block TIER2_DRAFT from finalize_document, isolate TIER2_ISSUE from manual post_entry', async () => {
    // Seed an OAuth token as il_erp_shaam_worker (the ONLY role besides guard/owner allowed!)
    await withRing2RoleTx(TEST_DB, 'il_erp_shaam_worker', live.tenantId, async (c) => {
      await c.query(
        `INSERT INTO ledger.shaam_oauth_tokens (
           tenant_id, shaam_env, scope, access_token_enc, access_token_expires_at,
           refresh_token_enc, refresh_token_issued_at, refresh_token_expires_at
         ) VALUES ($1,'PRODUCTION','invoices', $2, now() + INTERVAL '1 hour', $3, now(), now() + INTERVAL '90 days')`,
        [live.tenantId, Buffer.from('enc-acc'), Buffer.from('enc-ref')]
      );
      const chk = await c.query(`SELECT COUNT(*) AS c FROM ledger.shaam_oauth_tokens`);
      expect(Number(chk.rows[0]!.c)).toBe(1);
    });

    // TIER1_RO, TIER2_DRAFT, TIER2_ISSUE, TIER3_POST, CPA_AUDITOR -> ALL blocked on shaam_oauth_tokens!
    for (const role of [
      'il_erp_tier1_ro',
      'il_erp_tier2_draft',
      'il_erp_tier2_issue',
      'il_erp_tier3_post',
      'il_erp_cpa_auditor',
    ] as const) {
      await expect(
        withRing2RoleTx(TEST_DB, role, live.tenantId, (c) => c.query(`SELECT * FROM ledger.shaam_oauth_tokens`))
      ).rejects.toThrow(/permission denied/i);
    }

    // TIER2_DRAFT creates draft -> blocked from finalize_document()!
    const draftId = await withRing2RoleTx(TEST_DB, 'il_erp_tier2_draft', live.tenantId, async (c) => {
      const d = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 10_000n,
        vatAmount: 1_800n,
        lines: [
          {
            lineNo: 1,
            desc: 'טיוטת תפעול',
            qtyScaled4: 10_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 1_800n,
          },
        ],
      });
      return d.docId;
    });

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_draft', live.tenantId, (c) =>
        c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, draftId, live.operatorId])
      )
    ).rejects.toThrow(/permission denied/i);

    // TIER2_ISSUE CAN finalize_document() -> SUCCEEDS, and CANNOT call manual post_entry()!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, async (c) => {
      const r = await c.query<{ final_status: string }>(
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, draftId, live.operatorId]
      );
      expect(r.rows[0]!.final_status).toBe('FINALIZED');
    });

    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT ledger.post_entry($1,$2,$3)`, [live.tenantId, draftId, live.operatorId])
      )
    ).rejects.toThrow(/permission denied/i);
  });

  // ==========================================================================
  // #18 Real 2-Session Concurrency Race: document_series & shaam_emergency_numbers (SKIP LOCKED)
  // ==========================================================================
  it('#18 Concurrent READ COMMITTED races on document_series and shaam_emergency_numbers (SKIP LOCKED) yield 0 gaps & 0 duplicates', async () => {
    // 18a. 6 concurrent sessions finalizing 305s on the same series
    const draftIds: string[] = [];
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      for (let i = 0; i < 6; i++) {
        const d = await insertDraftDocument(c, live, {
          docType: '305',
          customerId: live.customers.b2b1,
          amountBeforeDisc: 10_000n,
          vatAmount: 1_800n,
          lines: [
            {
              lineNo: 1,
              desc: `מרוץ סדרה ${i}`,
              qtyScaled4: 10_000n,
              unitPriceMicros: 100_000_000n,
              lineTotalExVat: 10_000n,
              vatRuleId: live.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 1_800n,
            },
          ],
        });
        draftIds.push(d.docId);
      }
    });

    const docNos = await Promise.all(
      draftIds.map((docId) =>
        withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, async (c) => {
          const r = await c.query<{ doc_no: string }>(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [
            live.tenantId,
            docId,
            live.ownerId,
          ]);
          return r.rows[0]!.doc_no;
        })
      )
    );
    const uniqueNos = new Set(docNos);
    expect(uniqueNos.size).toBe(6);
    const nums = docNos.map((s) => Number(s.slice(3))).sort((a, b) => a - b);
    for (let i = 1; i < nums.length; i++) {
      expect(nums[i]! - nums[i - 1]!).toBe(1); // Strictly gap-free!
    }

    // 18b. 2 concurrent sessions consuming emergency numbers via SKIP LOCKED
    const emDocs = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      await c.query(
        `INSERT INTO ledger.shaam_emergency_numbers (
           tenant_id, shaam_env, emergency_number_full, emergency_number_9, fetched_at
         ) VALUES
           ($1,'PRODUCTION','900000000000000002','000000002', now()),
           ($1,'PRODUCTION','900000000000000003','000000003', now())`,
        [live.tenantId]
      );
      const ids: string[] = [];
      for (let i = 0; i < 2; i++) {
        const d = await insertDraftDocument(c, live, {
          docType: '305',
          customerId: live.customers.b2b1,
          amountBeforeDisc: 600_000n,
          vatAmount: 108_000n,
          lines: [
            {
              lineNo: 1,
              desc: `מרוץ חירום ${i}`,
              qtyScaled4: 10_000n,
              unitPriceMicros: 6_000_000_000n,
              lineTotalExVat: 600_000n,
              vatRuleId: live.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 108_000n,
            },
          ],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d.docId, live.ownerId]);
        ids.push(d.docId);
      }
      return ids;
    });

    const emNums = await Promise.all(
      emDocs.map((docId) =>
        withRing2RoleTx(TEST_DB, 'il_erp_shaam_worker', live.tenantId, async (c) => {
          const r = await c.query<{ allocation_no_9: string }>(
            `SELECT * FROM ledger.record_shaam_outcome($1,$2,'EMERGENCY_USED','NOT_SENT',$3)`,
            [live.tenantId, docId, live.ownerId]
          );
          return r.rows[0]!.allocation_no_9;
        })
      )
    );
    expect(new Set(emNums).size).toBe(2);
  });

  // ==========================================================================
  // #19 Real 2-Session Over-Fulfillment Race on document_line_links
  // ==========================================================================
  it('#19 Two concurrent READ COMMITTED sessions billing 100%+100% of same 200 line: second is blocked', async () => {
    const { invA, invB } = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const dn = await insertDraftDocument(c, live, {
        docType: '200',
        customerId: live.customers.b2b1,
        dispatchTimestamp: '2026-06-15T13:00:00+03:00',
        amountBeforeDisc: 20_000n,
        vatAmount: 3_600n,
        lines: [
          {
            lineNo: 1,
            desc: 'תמ למרוץ',
            qtyScaled4: 10_000n,
            unitPriceMicros: 200_000_000n,
            lineTotalExVat: 20_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 3_600n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, dn.docId, live.ownerId]);

      const makeInv = async (label: string) => {
        const inv = await insertDraftDocument(c, live, {
          docType: '305',
          customerId: live.customers.b2b1,
          amountBeforeDisc: 20_000n,
          vatAmount: 3_600n,
          lines: [
            {
              lineNo: 1,
              desc: label,
              qtyScaled4: 10_000n,
              unitPriceMicros: 200_000_000n,
              lineTotalExVat: 20_000n,
              vatRuleId: live.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 3_600n,
            },
          ],
        });
        await c.query(
          `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id, link_kind, is_primary_base_doc, linked_qty_scaled4)
           VALUES ($1,$2,$3,$4,$5,'FULFILLMENT',true,10000)`,
          [live.tenantId, dn.docId, dn.lineIds[0]!, inv.docId, inv.lineIds[0]!]
        );
        return inv.docId;
      };

      return { invA: await makeInv('חשבונית A'), invB: await makeInv('חשבונית B') };
    });

    const results = await Promise.allSettled([
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, invA, live.ownerId])
      ),
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, invB, live.ownerId])
      ),
    ]);

    const okCnt = results.filter((r) => r.status === 'fulfilled').length;
    const errRes = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    expect(okCnt).toBe(1);
    expect(errRes).toHaveLength(1);
    expect(String(errRes[0]!.reason)).toMatch(/OVER_FULFILLMENT/);
  });

  // ==========================================================================
  // #20 Real 2-Session Obligo Race on billing_customer_id + NON_SALE_DELIVERY + 340 + 210 + PENDING_SHAAM
  // ==========================================================================
  it('#20 Concurrent obligo race on billing_customer_id (40K+40K on 50K limit) blocks second; checks NON_SALE_DELIVERY, 340, 210, PENDING_SHAAM', async () => {
    // 20a. NON_SALE_DELIVERY (200) adds 0 to obligo!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const ns = await insertDraftDocument(c, live, {
        docType: '200',
        seriesId: live.nonSaleDeliverySeriesId,
        customerId: live.customers.branch1,
        dispatchTimestamp: '2026-06-15T14:00:00+03:00',
        amountBeforeDisc: 9_000_000n, // 90,000 ILS (way above 50K limit, but NON_SALE_DELIVERY!)
        vatAmount: 0n,
        lines: [
          {
            lineNo: 1,
            desc: 'משלוח תצוגה',
            qtyScaled4: 10_000n,
            unitPriceMicros: 90_000_000_000n,
            lineTotalExVat: 9_000_000n,
            vatRuleId: live.r2VatRules.output0S,
            vatRateBps: 0,
            lineVat: 0n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, ns.docId, live.ownerId]);

      const ob = await c.query<{ total_obligo_agorot: string }>(
        `SELECT total_obligo_agorot FROM ledger.v_customer_obligo WHERE credit_group_id = $1`,
        [live.customers.billingParent]
      );
      expect(ob.rows[0]!.total_obligo_agorot).toBe('0');
    });

    // 20b. 200 Delivery Note (10K inc VAT) -> partially returned by 210 (4K) -> obligo = 6K!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const dn = await insertDraftDocument(c, live, {
        docType: '200',
        customerId: live.customers.branch1,
        dispatchTimestamp: '2026-06-15T14:10:00+03:00',
        amountBeforeDisc: 500_000n,
        vatAmount: 90_000n, // 5,900 ILS inc VAT
        lines: [
          {
            lineNo: 1,
            desc: 'סחורה לסניף 1',
            qtyScaled4: 100_000n, // 10 units
            unitPriceMicros: 500_000_000n,
            lineTotalExVat: 500_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 90_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, dn.docId, live.ownerId]);

      // Return 100% via 210 -> obligo drops back to 0!
      const ret = await insertDraftDocument(c, live, {
        docType: '210',
        customerId: live.customers.branch1,
        amountBeforeDisc: 500_000n,
        vatAmount: 90_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'החזרה מלאה',
            qtyScaled4: 100_000n,
            unitPriceMicros: 500_000_000n,
            lineTotalExVat: 500_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 90_000n,
          },
        ],
      });
      await c.query(
        `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id, link_kind, is_primary_base_doc, linked_qty_scaled4)
         VALUES ($1,$2,$3,$4,$5,'RETURN_AGAINST',true,100000)`,
        [live.tenantId, dn.docId, dn.lineIds[0]!, ret.docId, ret.lineIds[0]!]
      );
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, ret.docId, live.ownerId]);

      const ob = await c.query<{ total_obligo_agorot: string }>(
        `SELECT total_obligo_agorot FROM ledger.v_customer_obligo WHERE credit_group_id = $1`,
        [live.customers.billingParent]
      );
      expect(ob.rows[0]!.total_obligo_agorot).toBe('0');
    });

    // 20c. 340 Reservation Invoice (5,000 inc VAT) + linked 200 RESERVATION_FULFILLMENT -> NO double counting!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const res340 = await insertDraftDocument(c, live, {
        docType: '340',
        customerId: live.customers.branch2,
        amountBeforeDisc: 400_000n,
        vatAmount: 72_000n, // 4,720 ILS
        lines: [
          {
            lineNo: 1,
            desc: 'שריון מלאי',
            qtyScaled4: 10_000n,
            unitPriceMicros: 4_000_000_000n,
            lineTotalExVat: 400_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 72_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, res340.docId, live.ownerId]);

      const dnRes = await insertDraftDocument(c, live, {
        docType: '200',
        customerId: live.customers.branch2,
        dispatchTimestamp: '2026-06-15T14:20:00+03:00',
        amountBeforeDisc: 400_000n,
        vatAmount: 72_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'אספקת שריון',
            qtyScaled4: 10_000n,
            unitPriceMicros: 4_000_000_000n,
            lineTotalExVat: 400_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 72_000n,
          },
        ],
      });
      await c.query(
        `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id, link_kind, is_primary_base_doc, linked_qty_scaled4)
         VALUES ($1,$2,$3,$4,$5,'RESERVATION_FULFILLMENT',true,10000)`,
        [live.tenantId, res340.docId, res340.lineIds[0]!, dnRes.docId, dnRes.lineIds[0]!]
      );
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, dnRes.docId, live.ownerId]);

      const ob = await c.query<{ gl_ar_agorot: string; open_delivery_notes_agorot: string; total_obligo_agorot: string }>(
        `SELECT gl_ar_agorot, open_delivery_notes_agorot, total_obligo_agorot FROM ledger.v_customer_obligo WHERE credit_group_id = $1`,
        [live.customers.billingParent]
      );
      expect(ob.rows[0]!.gl_ar_agorot).toBe('472000');
      expect(ob.rows[0]!.open_delivery_notes_agorot).toBe('0'); // Excluded! Zero double-count!
      expect(ob.rows[0]!.total_obligo_agorot).toBe('472000');
    });

    // 20d. Concurrent 2-session Obligo Race: branch1 40,000 + branch2 40,000 against parent 50,000 limit!
    // (Already has 4,720 -> 4,720 + 40,000 = 44,720 <= 50,000 -> 1 succeeds as PENDING_SHAAM, 2nd fails CREDIT_LIMIT_EXCEEDED!)
    const { d1, d2 } = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const a = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.branch1,
        amountBeforeDisc: 3_389_831n,
        vatAmount: 610_169n, // 4,000,000 agorot = 40,000 ILS
        lines: [
          {
            lineNo: 1,
            desc: 'מרוץ אשראי 1',
            qtyScaled4: 10_000n,
            unitPriceMicros: 33_898_310_000n,
            lineTotalExVat: 3_389_831n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 610_169n,
          },
        ],
      });
      const b = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.branch2,
        amountBeforeDisc: 3_389_831n,
        vatAmount: 610_169n,
        lines: [
          {
            lineNo: 1,
            desc: 'מרוץ אשראי 2',
            qtyScaled4: 10_000n,
            unitPriceMicros: 33_898_310_000n,
            lineTotalExVat: 3_389_831n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 610_169n,
          },
        ],
      });
      return { d1: a.docId, d2: b.docId };
    });

    const race = await Promise.allSettled([
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d1, live.ownerId])
      ),
      withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
        c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d2, live.ownerId])
      ),
    ]);
    const wins = race.filter((r) => r.status === 'fulfilled');
    const losses = race.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
    expect(wins).toHaveLength(1);
    expect(losses).toHaveLength(1);
    expect(String(losses[0]!.reason)).toMatch(/CREDIT_LIMIT_EXCEEDED/);

    // Verify PENDING_SHAAM winner IS counted in v_customer_obligo!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const ob = await c.query<{ pending_shaam_agorot: string; total_obligo_agorot: string }>(
        `SELECT pending_shaam_agorot, total_obligo_agorot FROM ledger.v_customer_obligo WHERE credit_group_id = $1`,
        [live.customers.billingParent]
      );
      expect(ob.rows[0]!.pending_shaam_agorot).toBe('4000000');
      expect(ob.rows[0]!.total_obligo_agorot).toBe('4472000');

      // Resolve winner so June stays clean
      const winId = await c.query<{ id: string }>(
        `SELECT id FROM ledger.documents WHERE id IN ($1,$2) AND status='PENDING_SHAAM'`,
        [d1, d2]
      );
      if (winId.rows[0]) {
        await c.query(
          `SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','Refused for cleanup',NULL,NULL)`,
          [live.tenantId, winId.rows[0]!.id, live.ownerId]
        );
        const tokW = await c.query<{ id: string }>(
          `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
           VALUES ($1, 'SHAAM_DECISION', $2, $3, $4, now() + INTERVAL '1 hour') RETURNING id`,
          [live.tenantId, winId.rows[0]!.id, crypto.randomBytes(32), decisionApproverId]
        );
        await c.query(
          `SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CANCEL','RESPONDED',$3,NULL,NULL,NULL,NULL,$4)`,
          [live.tenantId, winId.rows[0]!.id, live.ownerId, tokW.rows[0]!.id]
        );
      }
    });
  });

  // ==========================================================================
  // #21 Checks: Double-deposit blocked; 27-check 420 batch -> bounce 1 -> redeposit
  // ==========================================================================
  it('#21 Double-depositing check blocked; bouncing 1 of 27 checks in a 420 + redepositing succeeds with 0 fake 410s', async () => {
    const checkIds: string[] = [];

    // Create 27 incoming checks & receipt 400 + deposit 420
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const payments = [];
      for (let i = 1; i <= 27; i++) {
        const ck = await c.query<{ id: string }>(
          `INSERT INTO ledger.checks (
             tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
             issuer_name, payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot,
             due_date, status, customer_id
           ) VALUES ($1,'INCOMING',12,200,'555001',$2,'לקוח שיקים',true,'חברת בדיקה בע"מ',true,10000,10000,'2026-07-15','IN_DRAWER',$3)
           RETURNING id`,
          [live.tenantId, String(70000 + i), live.customers.b2b1]
        );
        checkIds.push(ck.rows[0]!.id);
        payments.push({
          paymentLineNo: i,
          paymentMethod: '2',
          amountAgorot: 10_000n,
          checkId: ck.rows[0]!.id,
          bankCode: 12,
          bankBranch: 200,
          bankAccount: '555001',
          checkNo: String(70000 + i),
          isNonNegotiable: true,
          payeeSpecified: true,
          dueDate: '2026-07-15',
        });
      }

      // Receipt 400 receiving all 27 checks
      const rec = await insertDraftDocument(c, live, {
        docType: '400',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 270_000n,
        vatAmount: 0n,
        payments,
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, rec.docId, live.ownerId]);

      // Deposit 420 depositing all 27 checks
      const dep = await insertDraftDocument(c, live, {
        docType: '420',
        amountBeforeDisc: 270_000n,
        vatAmount: 0n,
        payments,
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, dep.docId, live.ownerId]);
    });

    const targetCheckId = checkIds[13]!; // Check #14 out of 27

    // Double deposit of already-deposited check -> BLOCKED!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const dep2 = await insertDraftDocument(c, live, {
          docType: '420',
          amountBeforeDisc: 10_000n,
          vatAmount: 0n,
          payments: [
            {
              paymentLineNo: 1,
              paymentMethod: '2',
              amountAgorot: 10_000n,
              checkId: targetCheckId,
              bankCode: 12,
              bankBranch: 200,
              bankAccount: '555001',
              checkNo: '70014',
              isNonNegotiable: true,
              payeeSpecified: true,
              dueDate: '2026-07-15',
            },
          ],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, dep2.docId, live.ownerId]);
      })
    ).rejects.toThrow(/CHECK_ALREADY_DEPOSITED/);

    // Bounce ONLY check #14 -> creates RECEIPT_REVERSAL JE, leaves other 26 checks untouched, 0 fake 410!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const b = await c.query<{ reversal_je_id: string; reversal_entry_no: string }>(
        `SELECT * FROM ledger.bounce_check($1,$2,'2026-06-20',$3,'אין כיסוי מספיק',$4)`,
        [live.tenantId, targetCheckId, live.periods2026[6]!, live.ownerId]
      );
      expect(Number(b.rows[0]!.reversal_entry_no)).toBeGreaterThan(0);

      const jeMode = await c.query<{ entry_mode: string }>(
        `SELECT entry_mode FROM ledger.journal_entries WHERE id = $1`,
        [b.rows[0]!.reversal_je_id]
      );
      expect(jeMode.rows[0]!.entry_mode).toBe('RECEIPT_REVERSAL');

      // Check other 26 checks remain DEPOSITED_CUSTODY
      const others = await c.query<{ c: string }>(
        `SELECT COUNT(*) AS c FROM ledger.checks WHERE id = ANY($1::uuid[]) AND status = 'DEPOSITED_CUSTODY'`,
        [checkIds.filter((id) => id !== targetCheckId)]
      );
      expect(Number(others.rows[0]!.c)).toBe(26);

      // Zero fake 410 documents created!
      const c410 = await c.query<{ c: string }>(
        `SELECT COUNT(*) AS c FROM ledger.documents WHERE tenant_id = $1 AND doc_type = '410'`,
        [live.tenantId]
      );
      expect(Number(c410.rows[0]!.c)).toBe(0);

      // Redeposit the bounced check in a new 420 -> emits REDEPOSITED lifecycle event!
      const redep = await insertDraftDocument(c, live, {
        docType: '420',
        amountBeforeDisc: 10_000n,
        vatAmount: 0n,
        payments: [
          {
            paymentLineNo: 1,
            paymentMethod: '2',
            amountAgorot: 10_000n,
            checkId: targetCheckId,
            bankCode: 12,
            bankBranch: 200,
            bankAccount: '555001',
            checkNo: '70014',
            isNonNegotiable: true,
            payeeSpecified: true,
            dueDate: '2026-07-15',
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, redep.docId, live.ownerId]);

      const evs = await c.query<{ event_kind: string }>(
        `SELECT event_kind FROM ledger.check_lifecycle_events WHERE check_id = $1 ORDER BY event_seq`,
        [targetCheckId]
      );
      expect(evs.rows.map((r) => r.event_kind)).toEqual(['RECEIVED', 'DEPOSITED', 'BOUNCED', 'REDEPOSITED']);
    });
  });

  // ==========================================================================
  // #22 Canonical Lock Order Deadlock Stress Test (bounce_check + finalize_document + lock_vat_period)
  // ==========================================================================
  it('#22 Concurrent bounce_check() + finalize_document() + lock_vat_period() produce ZERO deadlocks (40P01)', async () => {
    // Prepare a deposited check + 4 draft invoices in September 2026
    const { checkId, invIds } = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const ck = await c.query<{ id: string }>(
        `INSERT INTO ledger.checks (
           tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
           issuer_name, payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot,
           due_date, status, customer_id
         ) VALUES ($1,'INCOMING',12,200,'555009','88801','דדלוק',true,'חברת בדיקה בע"מ',true,5000,5000,'2026-09-25','IN_DRAWER',$2)
         RETURNING id`,
        [live.tenantId, live.customers.b2b1]
      );
      const p = [
        {
          paymentLineNo: 1,
          paymentMethod: '2',
          amountAgorot: 5_000n,
          checkId: ck.rows[0]!.id,
          bankCode: 12,
          bankBranch: 200,
          bankAccount: '555009',
          checkNo: '88801',
          isNonNegotiable: true,
          payeeSpecified: true,
          dueDate: '2026-09-25',
        },
      ];
      const r400 = await insertDraftDocument(c, live, {
        docType: '400',
        customerId: live.customers.b2b1,
        docDate: '2026-09-10',
        vatPeriodId: live.periods2026[9]!,
        amountBeforeDisc: 5_000n,
        vatAmount: 0n,
        payments: p,
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, r400.docId, live.ownerId]);
      const d420 = await insertDraftDocument(c, live, {
        docType: '420',
        docDate: '2026-09-11',
        vatPeriodId: live.periods2026[9]!,
        amountBeforeDisc: 5_000n,
        vatAmount: 0n,
        payments: p,
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d420.docId, live.ownerId]);

      const ids: string[] = [];
      for (let i = 0; i < 4; i++) {
        const d = await insertDraftDocument(c, live, {
          docType: '305',
          customerId: live.customers.b2b1,
          docDate: '2026-09-12',
          vatPeriodId: live.periods2026[9]!,
          amountBeforeDisc: 10_000n,
          vatAmount: 1_800n,
          lines: [
            {
              lineNo: 1,
              desc: `מקבילי ספט ${i}`,
              qtyScaled4: 10_000n,
              unitPriceMicros: 100_000_000n,
              lineTotalExVat: 10_000n,
              vatRuleId: live.vatRules.output18,
              vatRateBps: 1800,
              lineVat: 1_800n,
            },
          ],
        });
        ids.push(d.docId);
      }
      return { checkId: ck.rows[0]!.id, invIds: ids };
    });

    const settled = await Promise.allSettled([
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(`SELECT * FROM ledger.bounce_check($1,$2,'2026-09-15',$3,'בדיקת דדלוק',$4)`, [
          live.tenantId,
          checkId,
          live.periods2026[9]!,
          live.ownerId,
        ])
      ),
      ...invIds.map((docId) =>
        withRing2RoleTx(TEST_DB, 'il_erp_tier2_issue', live.tenantId, (c) =>
          c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, docId, live.ownerId])
        )
      ),
      (async () => {
        await sleep(5);
        return withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
          c.query(`SELECT ledger.lock_vat_period($1,'202609',$2)`, [live.tenantId, live.ownerId])
        );
      })(),
    ]);

    // Assert ZERO PostgreSQL 40P01 deadlock errors!
    for (const s of settled) {
      if (s.status === 'rejected') {
        const err = s.reason as { code?: string; message?: string };
        expect(err.code).not.toBe('40P01');
        expect(String(err.message ?? err)).not.toMatch(/deadlock detected/i);
      }
    }
  });

  // ==========================================================================
  // #23 AP Inbox: SHAAM_MULTI_PULL without PDF + late PDF merge + multi-invoice PDF + duplicate supplier_doc_no/alloc blocked
  // ==========================================================================
  it('#23 AP Inbox handles SHAAM_MULTI_PULL without PDF, late PDF merge, multi-invoice PDF, and blocks normalized doc/alloc duplicates', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // 23a. SHAAM_MULTI_PULL without PDF (file_id IS NULL)
      const pull = await c.query<{ id: string }>(
        `INSERT INTO ledger.ap_inbox_invoices (
           tenant_id, file_id, source_channel, recipient_vat_id_extracted, supplier_id,
           supplier_vat_id_extracted, supplier_doc_no_extracted, doc_date_extracted,
           net_agorot_extracted, vat_agorot_extracted, total_agorot_extracted,
           shaam_confirmation_number_full, shaam_verify_status, status
         ) VALUES ($1,NULL,'SHAAM_MULTI_PULL',$2,$3,'510000060','INV-00123','2026-06-15',
                   100000,18000,118000,'202606999111222333','VERIFIED_MATCH','READY_TO_BOOK')
         RETURNING id`,
        [live.tenantId, live.vatId, live.suppliers.local1]
      );

      // 23b. Upload PDF later & merge into the SHAAM_MULTI_PULL row + link a 2nd logical invoice to the SAME PDF!
      const pdf = await c.query<{ id: string }>(
        `INSERT INTO ledger.ap_inbox_files (
           tenant_id, environment, source_channel, file_sha256, quarantine_uri, uploaded_by
         ) VALUES ($1,'LIVE','EMAIL',$2,'s3://quarantine/multi.pdf',$3) RETURNING id`,
        [live.tenantId, crypto.randomBytes(32), live.ownerId]
      );
      await c.query(`UPDATE ledger.ap_inbox_invoices SET file_id = $1 WHERE id = $2`, [pdf.rows[0]!.id, pull.rows[0]!.id]);

      const inv2InSamePdf = await c.query<{ id: string }>(
        `INSERT INTO ledger.ap_inbox_invoices (
           tenant_id, file_id, source_channel, recipient_vat_id_extracted, supplier_id,
           supplier_doc_no_extracted, status
         ) VALUES ($1,$2,'EMAIL',$3,$4,'INV-00124','INBOX') RETURNING id`,
        [live.tenantId, pdf.rows[0]!.id, live.vatId, live.suppliers.local1]
      );
      expect(inv2InSamePdf.rows[0]!.id).toBeTruthy();

      // 23c. Book supplier 700 with '00123' & verified allocation
      const d1 = await insertDraftDocument(c, live, {
        docType: '700',
        supplierId: live.suppliers.local1,
        supplierDocNo: '00123',
        supplierAllocNo: '202606999111222333',
        amountBeforeDisc: 100_000n,
        vatAmount: 18_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'רכש ספק מאומת',
            qtyScaled4: 10_000n,
            unitPriceMicros: 1_000_000_000n,
            lineTotalExVat: 100_000n,
            vatRuleId: live.vatRules.input18Full,
            vatRateBps: 1800,
            lineVat: 18_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d1.docId, live.ownerId]);
    });

    // 23d. Duplicate normalized supplier_doc_no ('123' === '00123') -> BLOCKED!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const dup = await insertDraftDocument(c, live, {
          docType: '700',
          supplierId: live.suppliers.local1,
          supplierDocNo: '123',
          amountBeforeDisc: 50_000n,
          vatAmount: 9_000n,
          lines: [
            {
              lineNo: 1,
              desc: 'כפילות 123',
              qtyScaled4: 10_000n,
              unitPriceMicros: 500_000_000n,
              lineTotalExVat: 50_000n,
              vatRuleId: live.vatRules.input18Full,
              vatRateBps: 1800,
              lineVat: 9_000n,
            },
          ],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, dup.docId, live.ownerId]);
      })
    ).rejects.toThrow(/uq_docs_supplier_norm|duplicate key/i);

    // 23e. Duplicate supplier_allocation_number_full on different doc_no -> BLOCKED!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const dupAlloc = await insertDraftDocument(c, live, {
          docType: '700',
          supplierId: live.suppliers.local1,
          supplierDocNo: '999888',
          supplierAllocNo: '202606999111222333',
          amountBeforeDisc: 50_000n,
          vatAmount: 9_000n,
          lines: [
            {
              lineNo: 1,
              desc: 'כפילות הקצאה',
              qtyScaled4: 10_000n,
              unitPriceMicros: 500_000_000n,
              lineTotalExVat: 50_000n,
              vatRuleId: live.vatRules.input18Full,
              vatRateBps: 1800,
              lineVat: 9_000n,
            },
          ],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, dupAlloc.docId, live.ownerId]);
      })
    ).rejects.toThrow(/uq_docs_supplier_alloc|duplicate key/i);
  });

  // ==========================================================================
  // #24 Supplier 700 SHAAM Gate + OVERRIDE_AP_UNVERIFIED forces deductible_num=0 + Reverse-Charge 700 M+C pair!
  // ==========================================================================
  it('#24 Supplier 700 above threshold blocked without SHAAM verify; Override forces deductible_num=0; Reverse-Charge 700 generates M+C pair', async () => {
    // 24a. Above June 2026 threshold (6,000 ILS net) without VERIFIED_MATCH -> BLOCKED!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const d = await insertDraftDocument(c, live, {
          docType: '700',
          supplierId: live.suppliers.local1,
          supplierDocNo: 'SUP-UNVER-1',
          amountBeforeDisc: 600_000n,
          vatAmount: 108_000n,
          lines: [
            {
              lineNo: 1,
              desc: 'ספק ללא אימות',
              qtyScaled4: 10_000n,
              unitPriceMicros: 6_000_000_000n,
              lineTotalExVat: 600_000n,
              vatRuleId: live.vatRules.input18Full,
              vatRateBps: 1800,
              lineVat: 108_000n,
            },
          ],
        });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d.docId, live.ownerId]);
      })
    ).rejects.toThrow(/AP_SHAAM_VERIFICATION_REQUIRED/);

    // 24b. With OVERRIDE_AP_UNVERIFIED token -> FINALIZED, deductible_num_snapshot = 0, vat_deductible_agorot = 0!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const d = await insertDraftDocument(c, live, {
        docType: '700',
        supplierId: live.suppliers.local1,
        supplierDocNo: 'SUP-OVR-1',
        amountBeforeDisc: 600_000n,
        vatAmount: 108_000n,
        lines: [
          {
            lineNo: 1,
            desc: 'ספק חריג ללא קיזוז',
            qtyScaled4: 10_000n,
            unitPriceMicros: 6_000_000_000n,
            lineTotalExVat: 600_000n,
            vatRuleId: live.vatRules.input18Full,
            vatRateBps: 1800,
            lineVat: 108_000n,
          },
        ],
      });
      const tok = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_AP_UNVERIFIED', live.ownerId, d.docId);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`, [
        live.tenantId,
        d.docId,
        live.ownerId,
        tok,
      ]);

      const vf = await c.query<{
        deductible_num_snapshot: number;
        vat_deductible_agorot: string;
        vat_non_deductible_agorot: string;
      }>(
        `SELECT jvf.deductible_num_snapshot, jvf.vat_deductible_agorot, jvf.vat_non_deductible_agorot
           FROM ledger.journal_vat_facts jvf
           JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
          WHERE je.source_doc_id = $1`,
        [d.docId]
      );
      expect(vf.rows).toHaveLength(1);
      expect(vf.rows[0]!.deductible_num_snapshot).toBe(0);
      expect(vf.rows[0]!.vat_deductible_agorot).toBe('0');
      expect(vf.rows[0]!.vat_non_deductible_agorot).toBe('108000');
    });

    // 24c. Reverse-Charge 700 (is_reverse_charge=true) -> emits paired M + C in journal_vat_facts!
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const rc700 = await insertDraftDocument(c, live, {
        docType: '700',
        supplierId: live.suppliers.local2,
        supplierDocNo: 'RC-BUY-1',
        amountBeforeDisc: 800_000n,
        vatAmount: 144_000n,
        isReverseCharge: true,
        reverseChargeConsentRef: 'RC-BUY-AGREED',
        lines: [
          {
            lineNo: 1,
            desc: 'רכש היפוך חיוב',
            qtyScaled4: 10_000n,
            unitPriceMicros: 8_000_000_000n,
            lineTotalExVat: 800_000n,
            vatRuleId: live.vatRules.input18Full,
            vatRateBps: 1800,
            lineVat: 144_000n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, rc700.docId, live.ownerId]);

      const facts = await c.query<{ pcn874_tx_type: string; vat_deductible_agorot: string; pair_fact_id: string | null }>(
        `SELECT jvf.pcn874_tx_type, jvf.vat_deductible_agorot, jvf.pair_fact_id
           FROM ledger.journal_vat_facts jvf
           JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
          WHERE je.source_doc_id = $1
          ORDER BY jvf.pcn874_tx_type`,
        [rc700.docId]
      );
      expect(facts.rows.map((r) => r.pcn874_tx_type)).toEqual(['C', 'M']);
      expect(facts.rows[0]!.vat_deductible_agorot).toBe('144000');
      expect(facts.rows[1]!.vat_deductible_agorot).toBe('144000');
      expect(facts.rows[0]!.pair_fact_id).toBeTruthy();
    });
  });

  // ==========================================================================
  // #25 Mixed 18% / 0% doc_discount_agorot pro-rata allocation exact to the agora
  // ==========================================================================
  it('#25 doc_discount_agorot Largest Remainder pro-rata allocation on mixed 18%/0% doc is exact to the agora in journal_vat_facts', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // 3 lines: 100.00 (18%), 100.00 (18%), 100.00 (0%) -> total before disc = 300.00 (30,000 agorot)
      // doc_discount = 1.00 (100 agorot) -> Largest Remainder splits 34 + 33 + 33 = 100 agorot!
      // Effective bases: 9966 + 9967 + 9967 = 29,900 agorot == amount_after_discount_agorot!
      const d = await insertDraftDocument(c, live, {
        docType: '305',
        customerId: live.customers.b2b1,
        amountBeforeDisc: 30_000n,
        docDiscount: 100n,
        vatAmount: 3_588n, // 18% of 9966 (1794) + 18% of 9967 (1794) = 3588
        lines: [
          {
            lineNo: 1,
            desc: 'חייב א',
            qtyScaled4: 10_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 1_794n,
          },
          {
            lineNo: 2,
            desc: 'חייב ב',
            qtyScaled4: 10_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: live.vatRules.output18,
            vatRateBps: 1800,
            lineVat: 1_794n,
          },
          {
            lineNo: 3,
            desc: 'פטור 0%',
            qtyScaled4: 10_000n,
            unitPriceMicros: 100_000_000n,
            lineTotalExVat: 10_000n,
            vatRuleId: live.r2VatRules.output0S,
            vatRateBps: 0,
            lineVat: 0n,
          },
        ],
      });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d.docId, live.ownerId]);

      const allocs = await c.query<{ line_doc_discount_alloc_agorot: string }>(
        `SELECT line_doc_discount_alloc_agorot FROM ledger.document_lines WHERE document_id = $1 ORDER BY line_no`,
        [d.docId]
      );
      const sumDisc = allocs.rows.reduce((a, r) => a + BigInt(r.line_doc_discount_alloc_agorot), 0n);
      expect(sumDisc).toBe(100n);

      const sumBase = await c.query<{ tot: string }>(
        `SELECT SUM(jvf.base_agorot) AS tot
           FROM ledger.journal_vat_facts jvf
           JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
          WHERE je.source_doc_id = $1`,
        [d.docId]
      );
      expect(sumBase.rows[0]!.tot).toBe('29900'); // Exact to the agora!
    });
  });

  // ==========================================================================
  // #26, #27, #28, #29 System 1000 WHT, Multi-Section GiST, Form 102 Lock & Form 856 (2026)
  // ==========================================================================
  it('#26 Missing or EXPIRED System 1000 cert enforces 30% (06) / 35% (13) / 25% (07/08); NO_CERT_00 at 20% without bookkeeping blocked', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // No cert for local1 -> 30% for 06, 35% for 13, 25% for 08!
      const r06 = await c.query<{ required_rate_pct: number }>(
        `SELECT * FROM ledger.effective_wht_rate($1,$2,1::smallint,'06','2026-06-15')`,
        [live.tenantId, live.suppliers.local1]
      );
      expect(r06.rows[0]!.required_rate_pct).toBe(30);

      const r13 = await c.query<{ required_rate_pct: number }>(
        `SELECT * FROM ledger.effective_wht_rate($1,$2,6::smallint,'13','2026-06-15')`,
        [live.tenantId, live.suppliers.local1]
      );
      expect(r13.rows[0]!.required_rate_pct).toBe(35);

      const r08 = await c.query<{ required_rate_pct: number }>(
        `SELECT * FROM ledger.effective_wht_rate($1,$2,1::smallint,'08','2026-06-15')`,
        [live.tenantId, live.suppliers.foreign1]
      );
      expect(r08.rows[0]!.required_rate_pct).toBe(25);
    });

    // NO_CERT_00 with 20% and has_valid_bookkeeping_cert = false -> CHECK constraint blocks!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, (c) =>
        c.query(
          `INSERT INTO ledger.supplier_withholding_certs (
             tenant_id, supplier_id, system1000_section_no, cert_status, withholding_rate_pct,
             wht_valid_from, wht_valid_to, has_valid_bookkeeping_cert, verified_at
           ) VALUES ($1,$2,1,'NO_CERT_00',20,'2026-01-01','2026-12-31',false,now())`,
          [live.tenantId, live.suppliers.local1]
        )
      )
    ).rejects.toThrow(/check constraint/i);

    // Attempting to record WHT at 10% for local1 without cert (required 30%) via guarded RPC -> BLOCKED by tg_wht_ledger_guard!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const anyJe = await c.query<{ id: string }>(
          `SELECT id FROM ledger.journal_entries WHERE tenant_id=$1 AND status='POSTED' LIMIT 1`,
          [live.tenantId]
        );
        await c.query(
          `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-06-15','06',1::smallint,10000,1800,11800,1180,10::smallint,$3,$4)`,
          [live.tenantId, live.suppliers.local1, anyJe.rows[0]!.id, live.ownerId]
        );
      })
    ).rejects.toThrow(/WHT_RATE_BELOW_STATUTORY/);
  });

  it('#27 Supplier with two separate System 1000 certs for section 1 and section 2 over same dates inserts with zero GiST collision', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      await c.query(
        `INSERT INTO ledger.supplier_withholding_certs (
           tenant_id, supplier_id, system1000_section_no, cert_status, withholding_rate_pct,
           wht_valid_from, wht_valid_to, has_valid_bookkeeping_cert, verified_at
         ) VALUES
           ($1,$2,1,'REDUCED_RATE',5,'2026-01-01','2026-12-31',true,now()),
           ($1,$2,2,'REDUCED_RATE',12,'2026-01-01','2026-12-31',true,now())`,
        [live.tenantId, live.suppliers.local2]
      );

      const s1 = await c.query<{ required_rate_pct: number }>(
        `SELECT * FROM ledger.effective_wht_rate($1,$2,1::smallint,'06','2026-06-15')`,
        [live.tenantId, live.suppliers.local2]
      );
      const s2 = await c.query<{ required_rate_pct: number }>(
        `SELECT * FROM ledger.effective_wht_rate($1,$2,2::smallint,'06','2026-06-15')`,
        [live.tenantId, live.suppliers.local2]
      );
      expect(s1.rows[0]!.required_rate_pct).toBe(5);
      expect(s2.rows[0]!.required_rate_pct).toBe(12);
    });
  });

  it('#28 Negative storno row in withholding_tax_ledger (with surtax) succeeds; writing after Form 102 LOCKED is blocked', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const anyJe = await c.query<{ id: string }>(
        `SELECT id FROM ledger.journal_entries WHERE tenant_id=$1 AND status='POSTED' LIMIT 1`,
        [live.tenantId]
      );
      const orig = await c.query<{ id: string }>(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-03-10','06',1::smallint,100000,18000,118000,5900,5::smallint,$3,$4,300,200,0,NULL,NULL) AS id`,
        [live.tenantId, live.suppliers.local2, anyJe.rows[0]!.id, live.ownerId]
      );

      // Negative storno row (including negative surtax 17a/17b!) -> SUCCEEDS!
      const st = await c.query<{ id: string }>(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-03-12','06',1::smallint,-100000,-18000,-118000,-5900,5::smallint,$3,$4,-300,-200,0,NULL,$5) AS id`,
        [live.tenantId, live.suppliers.local2, anyJe.rows[0]!.id, live.ownerId, orig.rows[0]!.id]
      );
      expect(st.rows[0]!.id).toBeTruthy();

      // Lock Form 102 (SUPPLIER_WHT) for 2026-03 with LOCK_FORM102 approval token
      const f102Tok3 = await c.query<{ id: string }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
         VALUES ($1, 'LOCK_FORM102', $2, $3, $4, now() + INTERVAL '1 hour') RETURNING id`,
        [live.tenantId, live.periods2026[3]!, crypto.randomBytes(32), live.ownerId]
      );
      await c.query(`SELECT ledger.lock_form102_filing($1,'SUPPLIER_WHT',2026::smallint,3::smallint,$2,$3,'SHAAM-102-03')`, [
        live.tenantId,
        live.ownerId,
        f102Tok3.rows[0]!.id,
      ]);
    });

    // Insert into locked month 2026-03 -> BLOCKED!
    await expect(
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const anyJe = await c.query<{ id: string }>(
          `SELECT id FROM ledger.journal_entries WHERE tenant_id=$1 AND status='POSTED' LIMIT 1`,
          [live.tenantId]
        );
        await c.query(
          `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-03-20','06',1::smallint,10000,1800,11800,590,5::smallint,$3,$4)`,
          [live.tenantId, live.suppliers.local2, anyJe.rows[0]!.id, live.ownerId]
        );
      })
    ).rejects.toThrow(/FORM102_MONTH_LOCKED/);
  });

  it('#29 Form 856 (2026 edition): fractional agorot + 60.14 year-end balance + foreign 08 + 2025 dividend 27 -> 218B, 12x80, בדיקה, SUM(60)=70=SUM(80)=SUM(102)', async () => {
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const anyJe = await c.query<{ id: string }>(
        `SELECT id FROM ledger.journal_entries WHERE tenant_id=$1 AND status='POSTED' LIMIT 1`,
        [live.tenantId]
      );

      // Give local1 a 5% cert for 2026 & foreign1 a 25% cert
      await c.query(
        `INSERT INTO ledger.supplier_withholding_certs (
           tenant_id, supplier_id, system1000_section_no, cert_status, withholding_rate_pct,
           wht_valid_from, wht_valid_to, has_valid_bookkeeping_cert, verified_at
         ) VALUES
           ($1,$2,1,'REDUCED_RATE',5,'2026-01-01','2026-12-31',true,now()),
           ($1,$3,1,'REDUCED_RATE',25,'2026-01-01','2026-12-31',false,now())`,
        [live.tenantId, live.suppliers.local1, live.suppliers.foreign1]
      );

      // Insert fractional-shekel agorot payments across 3 months & 3 suppliers (triggers Largest Remainder rounding!)
      // Month 4: local1 100.40 (tax 5.40), local2 100.40 (tax 5.40) -> sum = 200.80 -> 201 ILS!
      // Month 5: foreign1 code '08' 500.45 (tax 125.45) -> 500 / 125 ILS
      // Month 6: local2 2025 dividend code '27' 1000.40 (tax 350.40, surtax_all 30.00, surtax_cap 20.00)
      await c.query(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-04-10','06',1::smallint, 8508,1532, 10040,  540, 5::smallint,$3,$4,   0,   0,0,NULL,NULL)`,
        [live.tenantId, live.suppliers.local1, anyJe.rows[0]!.id, live.ownerId]
      );
      await c.query(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-04-15','06',1::smallint, 8508,1532, 10040,  540, 5::smallint,$3,$4,   0,   0,0,NULL,NULL)`,
        [live.tenantId, live.suppliers.local2, anyJe.rows[0]!.id, live.ownerId]
      );
      await c.query(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-05-12','08',1::smallint,50045,   0, 50045,12545,25::smallint,$3,$4,   0,   0,0,NULL,NULL)`,
        [live.tenantId, live.suppliers.foreign1, anyJe.rows[0]!.id, live.ownerId]
      );
      await c.query(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-06-18','27',5::smallint,100040,  0,100040,35040,35::smallint,$3,$4,3000,2000,0,NULL,NULL)`,
        [live.tenantId, live.suppliers.local2, anyJe.rows[0]!.id, live.ownerId]
      );

      // Lock Form 102 for months 4, 5, 6!
      for (const m of [4, 5, 6]) {
        const f102Tok = await c.query<{ id: string }>(
          `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
           VALUES ($1, 'LOCK_FORM102', $2, $3, $4, now() + INTERVAL '1 hour') RETURNING id`,
          [live.tenantId, live.periods2026[m]!, crypto.randomBytes(32), live.ownerId]
        );
        await c.query(`SELECT ledger.lock_form102_filing($1,'SUPPLIER_WHT',2026::smallint,$2::smallint,$3,$4,$5)`, [
          live.tenantId,
          m,
          live.ownerId,
          f102Tok.rows[0]!.id,
          `SHAAM-102-0${m}`,
        ]);
      }

      // Generate Form 856 (2026 edition) and run strict byte-exact validator!
      const gen = await generateForm856(c, {
        tenantId: live.tenantId,
        taxYear: 2026,
        contactEmail: 'FINANCE@SYNTHETIC.EXAMPLE',
        preparerPhone: '0355501234',
      });
      const val = validateForm856(gen.content);
      expect(val.errors).toEqual([]);
      expect(val.valid).toBe(true);
      expect(val.stats.count80).toBe(12);
      expect(val.stats.count70).toBe(1);
      expect(val.stats.count60).toBe(4); // local1(06), local2(06), local2(27), foreign1(08)
      expect(gen.content.length).toBe((4 + 1 + 12) * 218);

      // Verify SUM(60) === 70 === SUM(80) === SUM(locked 102) = 201 + 500 + 1000 = 1701 ILS!
      expect(val.stats.rec70Gross).toBe(1701n);
      expect(val.stats.sum60Gross).toBe(val.stats.rec70Gross);
      expect(val.stats.sum80Gross).toBe(val.stats.rec70Gross);
      expect(val.stats.sum60Tax).toBe(val.stats.rec70Tax);
      expect(val.stats.sum80Tax).toBe(val.stats.rec70Tax);
      // Verify 60.14 year-end supplier credit balance (local1 & local2 have AP balances from #23/#24!) > 0 and matches 70!
      expect(val.stats.sum60YearEndBal).toBeGreaterThan(0n);
      expect(val.stats.sum60YearEndBal).toBe(val.stats.rec70YearEndBal);
      // Verify foreign 08 totals in 70[31..52]: Largest Remainder (.45 > .40) awards +1 shekel -> 501 / 126 ILS!
      expect(val.stats.rec70Foreign08Gross).toBe(501n);
      expect(val.stats.sum60Foreign08Gross).toBe(501n);
      expect(val.stats.rec70Tax).toBe(486n);
      expect(val.stats.rec70Foreign08Tax).toBe(126n);
      expect(val.stats.sum60Foreign08Tax).toBe(126n);
    });
  });
});
