import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createDraftJE,
  createFreshTestDatabase,
  dropTestDatabase,
  seedSyntheticTenant,
  TenantFixture,
  withRoleTx,
} from './db-harness.js';
import { exportOpenFormat131, validateOpenFormat131 } from '../../src/ring1/open-format-131.js';
import { generatePcn874, validatePcn874 } from '../../src/ring1/pcn874.js';

const TEST_DB = 'il_erp_ring1_pcn874_6111_test';

describe('Ring 1 Gate B Track 2 — Deterministic PCN874 (all 11 codes) + Form 6111 + Open Format 1.31 Suite', () => {
  let t: TenantFixture;
  // Additional VAT rule IDs covering all 11 PCN874 tx types + Reg 18 1/4 + 17% 2024 credit
  let rules: Record<string, string> = {};

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedSyntheticTenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000011',
      legalName: 'חברת אימות סינתטית בע"מ',
    });

    // Pin verified self-use developer_vat_id for single-tenant self-use 1.31 export test (REG-06)
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await admin.query('BEGIN');
      await admin.query('SET LOCAL ROLE il_erp_owner');
      await admin.query(`UPDATE ledger.software_release_metadata SET developer_vat_id = '510000011' WHERE id = true`);
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }

    // Seed remaining VAT rules for all 11 PCN874 codes (S, L, M, Y, I, T, K, R, P, H, C) + 17% 2024 + 1/4 Reg 18 + non-PCN874 foreign goods
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const addRule = async (
        code: string,
        desc: string,
        dir: 'OUTPUT' | 'INPUT',
        from: string,
        to: string | null,
        bps: number,
        num: number,
        den: number,
        tx: string | null,
        cat: 'OTHER' | 'EQUIPMENT' | null,
        report = true
      ) => {
        const r = await c.query<{ id: string }>(
          `INSERT INTO ledger.vat_rules (
             tenant_id, rule_code, description, direction, effective_from, effective_to,
             statutory_rate_bps, deductible_num, deductible_den,
             report_in_pcn874, pcn874_tx_type, default_input_category
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
          [t.tenantId, code, desc, dir, from, to, bps, num, den, report, tx, cat]
        );
        rules[code] = r.rows[0]!.id;
      };

      await addRule('OUT_18_L', 'B2C קופה מרוכזת', 'OUTPUT', '2025-01-01', null, 1800, 1, 1, 'L', null);
      await addRule('OUT_18_I', 'עסקת לקוח רש"פ I', 'OUTPUT', '2025-01-01', null, 1800, 1, 1, 'I', null);
      await addRule('OUT_17_S_2024', 'עסקה 17% 2024 לזיכוי חוצה שנה', 'OUTPUT', '2020-01-01', '2024-12-31', 1700, 1, 1, 'S', null);
      await addRule('IN_18_K', 'קופה קטנה K', 'INPUT', '2025-01-01', null, 1800, 1, 1, 'K', 'OTHER');
      await addRule('IN_18_T_1_4', 'תקנה 18 רבע 1/4', 'INPUT', '2025-01-01', null, 1800, 1, 4, 'T', 'OTHER');
      await addRule('IN_18_R_EQP', 'רשימון יבוא ציוד R', 'INPUT', '2025-01-01', null, 1800, 1, 1, 'R', 'EQUIPMENT');
      await addRule('IN_16_P', 'חשבונית רש"פ P', 'INPUT', '2025-01-01', null, 1600, 1, 1, 'P', 'OTHER');
      await addRule('IN_18_H', 'מסמך אחר עפ"י חוק H', 'INPUT', '2025-01-01', null, 1800, 1, 1, 'H', 'OTHER');
      await addRule('IN_0_FOREIGN_NO_PCN', 'רכש חו"ל 0% ללא PCN874', 'INPUT', '2025-01-01', null, 0, 1, 1, null, null, false);
    });
  });

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('Generates & validates byte-exact PCN874 covering all 11 tx codes, Reg 18 (2/3 & 1/4), 17% cross-year credit, R(14->9), O[20] equipment, line-by-line HALF_UP, and ALLOCATION_REJECTED omission', async () => {
    const fp6 = t.periods2026[6]!; // 202606 (18% VAT, 5,000 ILS allocation threshold!)

    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      // 1. S — Identified B2B Sale: 10,000.40 net + 1,800.07 VAT (tests line-by-line HALF_UP -> 10,000 / 1,800) + short alloc 9 digits
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-05', createdBy: t.ownerId,
          entryMode: 'SALES_INVOICE',
          lines: [
            { accountId: t.accounts.arCustomer, side: 'DEBIT', amount: 1180047n },
            { accountId: t.accounts.revenue, side: 'CREDIT', amount: 1000040n },
            { accountId: t.accounts.vatOutput, side: 'CREDIT', amount: 180007n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number
           ) VALUES ($1,$2,$3,$4,$5,'S','510000029','2026-06-05','2026-06-05','INV-10001',1000040,180007,180007,0,1800,1,1,'20260605190682851')`,
          [t.tenantId, je.jeId, je.lineIds[2], fp6, t.vatRules.output18]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 2. S (Cross-year 17% credit in 2026 for 2024 invoice!): -1,000.00 net, -170.00 VAT (tax_point_date = 2024-12-20!)
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-06', createdBy: t.ownerId,
          signMode: 'NEGATIVE', entryMode: 'SALES_CREDIT',
          lines: [
            { accountId: t.accounts.arCustomer, side: 'DEBIT', amount: -117000n },
            { accountId: t.accounts.revenue, side: 'CREDIT', amount: -100000n },
            { accountId: t.accounts.vatOutput, side: 'CREDIT', amount: -17000n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'S','510000029','2026-06-06','2024-12-20','CR-20001',-100000,-17000,-17000,0,1700,1,1)`,
          [t.tenantId, je.jeId, je.lineIds[2], fp6, rules['OUT_17_S_2024']]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 3. L — Unidentified B2C Z-Report consolidation (25 invoices): 5,000.50 net + 900.09 VAT -> HALF_UP 5,001 / 900
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-30', createdBy: t.ownerId,
          entryMode: 'SALES_INVOICE',
          lines: [
            { accountId: t.accounts.cash, side: 'DEBIT', amount: 590059n },
            { accountId: t.accounts.revenue, side: 'CREDIT', amount: 500050n },
            { accountId: t.accounts.vatOutput, side: 'CREDIT', amount: 90009n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref, doc_count,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'L','000000000','2026-06-30','2026-06-30','Z-06',25,500050,90009,90009,0,1800,1,1)`,
          [t.tenantId, je.jeId, je.lineIds[2], fp6, rules['OUT_18_L']]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 4. Y — Zero-rated Export (8,000.00 net, 0 VAT)
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-12', createdBy: t.ownerId,
          entryMode: 'SALES_INVOICE',
          lines: [
            { accountId: t.accounts.arCustomer, side: 'DEBIT', amount: 800000n },
            { accountId: t.accounts.revenue, side: 'CREDIT', amount: 800000n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,NULL,$3,$4,'Y','999999999','2026-06-12','2026-06-12','EXP-10002',800000,0,0,0,0,1,1)`,
          [t.tenantId, je.jeId, fp6, t.vatRules.outputExportY]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 5. I — Palestinian Authority Customer Invoice (2,000.00 net + 360.00 VAT)
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-14', createdBy: t.ownerId,
          entryMode: 'SALES_INVOICE',
          lines: [
            { accountId: t.accounts.arCustomer, side: 'DEBIT', amount: 236000n },
            { accountId: t.accounts.revenue, side: 'CREDIT', amount: 200000n },
            { accountId: t.accounts.vatOutput, side: 'CREDIT', amount: 36000n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'I','510000045','2026-06-14','2026-06-14','PA-30001',200000,36000,36000,0,1800,1,1)`,
          [t.tenantId, je.jeId, je.lineIds[2], fp6, rules['OUT_18_I']]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 6. M <-> C Self-Invoice Pair (3,000.00 net + 540.00 VAT output M + 540.00 VAT input C)
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-15', createdBy: t.ownerId,
          entryMode: 'SELF_INVOICE',
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: 300000n },
            { accountId: t.accounts.vatInputOther, side: 'DEBIT', amount: 54000n },
            { accountId: t.accounts.apSupplier, side: 'CREDIT', amount: 300000n },
            { accountId: t.accounts.vatOutput, side: 'CREDIT', amount: 54000n },
          ],
        });
        const mRes = await c.query<{ id: string }>(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number
           ) VALUES ($1,$2,$3,$4,$5,'M','510000037','2026-06-15','2026-06-15','SELF-701',300000,54000,54000,0,1800,1,1,'888777666')
           RETURNING id`,
          [t.tenantId, je.jeId, je.lineIds[3], fp6, t.vatRules.selfInvM]
        );
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number, pair_fact_id
           ) VALUES ($1,$2,$3,$4,$5,'C','OTHER','510000037','2026-06-15','2026-06-15','SELF-701',300000,54000,54000,0,1800,1,1,'888777666',$6)`,
          [t.tenantId, je.jeId, je.lineIds[1], fp6, t.vatRules.selfInvC, mRes.rows[0]!.id]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 7. T (Reg 18 2/3 vehicle expense: 1,000 net + 180 VAT -> 120 deductible, 60 non-deductible, 100% net in PCN874!)
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-16', createdBy: t.ownerId,
          entryMode: 'SUPPLIER_INVOICE',
          lines: [
            { accountId: t.accounts.vehicleExpense, side: 'DEBIT', amount: 106000n },
            { accountId: t.accounts.vatInputOther, side: 'DEBIT', amount: 12000n },
            { accountId: t.accounts.apSupplier, side: 'CREDIT', amount: 118000n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'T','OTHER','510000037','2026-06-16','2026-06-16','FUEL-111',100000,18000,12000,6000,1800,2,3)`,
          [t.tenantId, je.jeId, je.lineIds[1], fp6, t.vatRules.input18Reg18TwoThirds]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 8. T (Reg 18 1/4: 400 net + 72 VAT -> 18 deductible, 54 non-deductible)
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-17', createdBy: t.ownerId,
          entryMode: 'SUPPLIER_INVOICE',
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: 45400n },
            { accountId: t.accounts.vatInputOther, side: 'DEBIT', amount: 1800n },
            { accountId: t.accounts.apSupplier, side: 'CREDIT', amount: 47200n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'T','OTHER','510000037','2026-06-17','2026-06-17','CELL-222',40000,7200,1800,5400,1800,1,4)`,
          [t.tenantId, je.jeId, je.lineIds[1], fp6, rules['IN_18_T_1_4']]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 9. T + EQUIPMENT (O[20]!): 4,000 net + 720 VAT -> VAT_INPUT_EQUIPMENT
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-18', createdBy: t.ownerId,
          entryMode: 'SUPPLIER_INVOICE',
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: 400000n },
            { accountId: t.accounts.vatInputEquip, side: 'DEBIT', amount: 72000n },
            { accountId: t.accounts.apSupplier, side: 'CREDIT', amount: 472000n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'T','EQUIPMENT','510000037','2026-06-18','2026-06-18','EQP-4412',400000,72000,72000,0,1800,1,1)`,
          [t.tenantId, je.jeId, je.lineIds[1], fp6, t.vatRules.input18Equip]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 10. R + EQUIPMENT (14-digit Global Gate customs declaration -> 9 rightmost digits; O[20]!): 5,000 net + 900 VAT
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-19', createdBy: t.ownerId,
          entryMode: 'SUPPLIER_INVOICE',
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: 500000n },
            { accountId: t.accounts.vatInputImportEquip, side: 'DEBIT', amount: 90000n },
            { accountId: t.accounts.apSupplier, side: 'CREDIT', amount: 590000n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, customs_declaration_no
           ) VALUES ($1,$2,$3,$4,$5,'R','EQUIPMENT','000000000','2026-06-19','2026-06-19','IMP-1',500000,90000,90000,0,1800,1,1,'26041612345674')`,
          [t.tenantId, je.jeId, je.lineIds[1], fp6, rules['IN_18_R_EQP']]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 11. K (Petty Cash — 5 receipts, 200 net + 36 VAT, OTHER)
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-20', createdBy: t.ownerId,
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: 20000n },
            { accountId: t.accounts.vatInputOther, side: 'DEBIT', amount: 3600n },
            { accountId: t.accounts.cash, side: 'CREDIT', amount: 23600n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref, doc_count,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'K','OTHER','000000000','2026-06-20','2026-06-20','PC-01',5,20000,3600,3600,0,1800,1,1)`,
          [t.tenantId, je.jeId, je.lineIds[1], fp6, rules['IN_18_K']]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 12. P (Palestinian Authority supplier invoice, 16%: 1,000 net + 160 VAT)
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-21', createdBy: t.ownerId,
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: 100000n },
            { accountId: t.accounts.vatInputOther, side: 'DEBIT', amount: 16000n },
            { accountId: t.accounts.apSupplier, side: 'CREDIT', amount: 116000n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'P','OTHER','510000052','2026-06-21','2026-06-21','PA-IN-55',100000,16000,16000,0,1600,1,1)`,
          [t.tenantId, je.jeId, je.lineIds[1], fp6, rules['IN_16_P']]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 13. H (Other statutory input document: 500 net + 90 VAT)
      {
        const je = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-22', createdBy: t.ownerId,
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: 50000n },
            { accountId: t.accounts.vatInputOther, side: 'DEBIT', amount: 9000n },
            { accountId: t.accounts.bank, side: 'CREDIT', amount: 59000n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'H','OTHER','510000060','2026-06-22','2026-06-22','OTH-88',50000,9000,9000,0,1800,1,1)`,
          [t.tenantId, je.jeId, je.lineIds[1], fp6, rules['IN_18_H']]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      }

      // 14. ALLOCATION_REJECTED pair (T +6,000/+1,080 and Storno T -6,000/-1,080 -> BOTH omitted from PCN874!)
      {
        const jeOrig = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-23', createdBy: t.ownerId,
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: 600000n },
            { accountId: t.accounts.vatInputOther, side: 'DEBIT', amount: 108000n },
            { accountId: t.accounts.apSupplier, side: 'CREDIT', amount: 708000n },
          ],
        });
        const fOrig = await c.query<{ id: string }>(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'T','OTHER','510000037','2026-06-23','2026-06-23','REJ-999',600000,108000,108000,0,1800,1,1)
           RETURNING id`,
          [t.tenantId, jeOrig.jeId, jeOrig.lineIds[1], fp6, t.vatRules.input18Full]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, jeOrig.jeId, t.ownerId]);

        const jeStorno = await createDraftJE(c, {
          tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp6, postingDate: '2026-06-24', createdBy: t.ownerId,
          signMode: 'NEGATIVE', entryMode: 'SUPPLIER_CREDIT',
          lines: [
            { accountId: t.accounts.expense, side: 'DEBIT', amount: -600000n },
            { accountId: t.accounts.vatInputOther, side: 'DEBIT', amount: -108000n },
            { accountId: t.accounts.apSupplier, side: 'CREDIT', amount: -708000n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, pair_fact_id, storno_reason
           ) VALUES ($1,$2,$3,$4,$5,'T','OTHER','510000037','2026-06-23','2026-06-23','REJ-999',-600000,-108000,-108000,0,1800,1,1,$6,'ALLOCATION_REJECTED')`,
          [t.tenantId, jeStorno.jeId, jeStorno.lineIds[1], fp6, t.vatRules.input18Full, fOrig.rows[0]!.id]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, jeStorno.jeId, t.ownerId]);
      }

      // Generate PCN874 for 202606 and strictly validate!
      const pcn = await generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202606' });
      const report = validatePcn874(pcn.fileBuffer);
      expect(report.errors).toEqual([]);
      expect(report.valid).toBe(true);

      // Verify ALLOCATION_REJECTED pair (2 facts) omitted cleanly
      expect(pcn.omittedAllocationRejectedCount).toBe(2);

      // Verify ALL 11 PCN874 tx types are present in output file!
      const lines = pcn.fileBuffer.toString('ascii').trim().split('\r\n');
      const detailLines = lines.slice(1, -1);
      const txSet = new Set(detailLines.map((l) => l[0]));
      expect([...txSet].sort()).toEqual(['C', 'H', 'I', 'K', 'L', 'M', 'P', 'R', 'S', 'T', 'Y']);

      // Verify exact line-by-line rounded O header arithmetic:
      // Taxable sales: S(+10000) + S(-1000) + L(+5001) + I(+2000) + M(+3000) = 19,001 NIS
      // Taxable sales VAT: S(+1800) + S(-170) + L(+900) + I(+360) + M(+540) = 3,430 NIS
      // Exempt/zero sales: Y(+8000) = 8,000 NIS
      // Other inputs VAT (O[18]): C(540) + T_2/3(120) + T_1/4(18) + K(36) + P(160) + H(90) = 964 NIS
      // Equipment inputs VAT (O[20]): T_eqp(720) + R_eqp(900) = 1,620 NIS
      // Net VAT payable: 3430 - (964 + 1620) = +846 NIS!
      expect(pcn.header.taxableSalesNis).toBe(19001n);
      expect(pcn.header.taxableSalesVatNis).toBe(3430n);
      expect(pcn.header.exemptZeroSalesNis).toBe(8000n);
      expect(pcn.header.otherInputsVatNis).toBe(964n);
      expect(pcn.header.equipmentInputsVatNis).toBe(1620n);
      expect(pcn.header.vatNetNis).toBe(846n);
      expect(pcn.header.salesRecordsCount).toBe(6);  // S, S-, L, Y, I, M
      expect(pcn.header.inputsRecordsCount).toBe(8); // C, T(2/3), T(1/4), T(eqp), R(eqp), K, P, H

      // Verify R line has 9 rightmost digits of 14-digit declaration '26041612345674' -> '612345674' and ref_num '000000000'
      const rLine = detailLines.find((l) => l.startsWith('R'))!;
      expect(rLine.slice(1, 10)).toBe('612345674');
      expect(rLine.slice(22, 31)).toBe('000000000');

      // Verify S line has 9 rightmost digits of allocation '20260605190682851' -> '190682851'
      const sPosLine = detailLines.find((l) => l.startsWith('S') && l[40] === '+')!;
      expect(sPosLine.slice(51, 60)).toBe('190682851');

      // Verify T (2/3 Reg 18) line reports 100% net = 1,000 NIS and deductible VAT = 120 NIS!
      const tFuelLine = detailLines.find((l) => l.startsWith('T') && l.slice(22, 31) === '000000111')!;
      expect(BigInt(tFuelLine.slice(31, 40))).toBe(120n);
      expect(BigInt(tFuelLine.slice(41, 51))).toBe(1000n);

      // Verify Form 6111 Bank Overdraft Reclassification (Bank has CREDIT balance -59,000 agorot -> 8110 Short-term Bank Credit, NOT 7110 Cash!)
      const f6111 = await c.query<{ form_6111_code: string; amount_agorot: string }>(
        `SELECT form_6111_code, amount_agorot FROM ledger.v_form_6111_report('2026-01-01', '2026-12-31')`
      );
      const map6111 = new Map(f6111.rows.map((r) => [r.form_6111_code, BigInt(r.amount_agorot)]));
      expect(map6111.get('8110')).toBe(59000n);  // Bank overdraft dynamically mapped to 8110!
      expect(map6111.has('7110')).toBe(false);   // NOT mapped to 7110 asset!

      // Verify Open Format 1.31 Exporter + Strict Validator on this entire 2026 dataset -> 0 errors!
      const exp = await exportOpenFormat131(c, {
        tenantId: t.tenantId,
        dateFrom: '2026-01-01',
        dateTo: '2026-06-30',
        allowSelfUseZeroCert: true,
      });
      const val131 = validateOpenFormat131(exp.iniTxt, exp.bkmvdataTxt);
      expect(val131.errors).toEqual([]);
      expect(val131.valid).toBe(true);
      expect(val131.stats.charsetCode).toBe('1'); // ISO-8859-8-i logical!
      expect(val131.stats.totalB100DebitAgorot).toBe(val131.stats.totalB100CreditAgorot);
    });
  });
});
