import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import {
  createFreshTestDatabase,
  directSqlDbUrl,
  dropTestDatabase,
  issueApprovalToken,
  seedRing2Tenant,
  withRing2RoleTx,
} from '../tests/ring2/db-harness.js';
import {
  exportOpenFormat131,
  M100ItemInput,
  validateOpenFormat131,
} from '../src/ring1/open-format-131.js';

// ============================================================================
// REG-06 & REG-07 Regulatory Demo Seed Generator (>= 2,500 records for CI!)
//   - Generates a deterministic synthetic business corpus with >= 2,500 records
//     across ALL supported doc types: sales (305, 320), credits (330, 331),
//     receipts (400), delivery notes (200), orders (100, 500), supplier docs
//     (700, 710), manual journal entries (B100/B110), and inventory (M100)!
//   - Runs the LOCAL internal pre-flight validator (`validateOpenFormat131`)
//     against both profile bounds (`LEGACY_4MB` >=2,000 recs / <=4 MiB and
//     `NEW_2026_50MB` <=50 MiB).
//   - IMPORTANT: Local pre-flight validation is NOT official ITA government
//     simulator acceptance; official ITA Legacy and New 2026 simulator runs
//     must be executed externally and archived separately.
// ============================================================================

export interface DemoCorpusSummary {
  validationScope: 'LOCAL_PREFLIGHT_VALIDATOR';
  officialItaSimulatorAcceptance: 'EXTERNAL_MANUAL_REQUIRED';
  disclaimer: string;
  totalRecords: number;
  bkmvBytes: number;
  iniBytes: number;
  countsByCode: Record<string, number>;
  docTypesIncluded: string[];
  manualJournalEntries: number;
  localPreflightLegacy4mbValid: boolean;
  localPreflightNew202650mbValid: boolean;
  /** @deprecated Local internal pre-flight alias only (NOT official ITA simulator acceptance). */
  legacy4mbValid: boolean;
  /** @deprecated Local internal pre-flight alias only (NOT official ITA simulator acceptance). */
  new202650mbValid: boolean;
  fileSha256Map: {
    'INI.TXT': string;
    'BKMVDATA.TXT': string;
    'BKMVDATA.ZIP': string;
  };
  errors: string[];
}

export async function generateRegulatoryDemoCorpus(
  dbName = 'il_erp_reg_demo_seed_ci'
): Promise<DemoCorpusSummary> {
  await createFreshTestDatabase(dbName);
  try {
    const t = await seedRing2Tenant(dbName, {
      environment: 'LIVE',
      vatId: '510000011',
      deductionsFileNo: '910000017',
      legalName: 'חברת הדגמה רגולטורית בע"מ',
    });

    // Issue EDITION_CHANGE approval token as tenant owner, then update edition strictly as il_erp_vendor_admin!
    let editionTokId = '';
    await withRing2RoleTx(dbName, 'il_erp_tier3_post', t.tenantId, async (c) => {
      editionTokId = await issueApprovalToken(c, t.tenantId, 'EDITION_CHANGE', t.ownerId, t.tenantId);
    });
    await withRing2RoleTx(dbName, 'il_erp_vendor_admin', t.tenantId, async (c) => {
      await c.query(
        `SELECT ledger.update_software_release_edition(
           $1, $2, $3, 'TEMP_REG_SANDBOX', '00000000', '99000123',
           '1.4.0-reg-ci', 'ITA-SANDBOX-REG-2026', '2026-01-01', '2027-12-31', NULL
         )`,
        [t.tenantId, editionTokId, t.ownerId]
      );
    });

    const manualJournalEntries = 10;

    // Create series for 331 (all other doc_types seeded by harness). Fixture setup runs as the
    // admin connection, like the harness: migration 0531 revoked direct series DML from tier3.
    {
      const adminClient = new pg.Client({ connectionString: directSqlDbUrl(dbName) });
      await adminClient.connect();
      try {
        await adminClient.query(
          `INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default)
           VALUES ($1,'331','S331','STANDARD','331',6,true)`,
          [t.tenantId]
        );
      } finally {
        await adminClient.end();
      }
    }

    await withRing2RoleTx(dbName, 'il_erp_tier3_post', t.tenantId, async (c) => {

      const makeDoc = async (
        docType: string,
        i: number,
        net: bigint,
        vat: bigint,
        opts: {
          cust?: string;
          sup?: string;
          dispatch?: string;
          reason?: string;
          origDocId?: string;
          withPayment?: boolean;
        } = {}
      ): Promise<string> => {
        const dRes = await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, customer_id, supplier_id, supplier_doc_no,
             original_document_id,
             doc_date, posting_date, value_date, vat_period_id, dispatch_timestamp,
             credit_reason, credit_return_evidence_ref, recipient_signer_name,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,$2,'DRAFT',$3,$4,$5,$6,'2026-06-15','2026-06-15','2026-06-15',$7,$8,$9,$10,$11,$12,0,0,$12,$13,$14,$15)
           RETURNING id`,
          [
            t.tenantId,
            docType,
            opts.cust ?? null,
            opts.sup ?? null,
            opts.sup ? `S${docType}-${i}` : null,
            opts.origDocId ?? null,
            t.periods2026[6]!,
            opts.dispatch ?? null,
            opts.reason ?? null,
            opts.reason ? `RET-PROOF-${docType}-${i}` : null,
            docType === '400' ? 'חותם דמו רגולטורי' : null,
            net.toString(),
            vat.toString(),
            (net + vat).toString(),
            t.ownerId,
          ]
        );
        const docId = dRes.rows[0]!.id;
        if (docType !== '400') {
          await c.query(
            `INSERT INTO ledger.document_lines (
               tenant_id, document_id, line_no, transaction_type, description,
               quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot,
               line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
             ) VALUES ($1,$2,1,'2',$3,10000,$4,0,$5,$6,1800,$7)`,
            [
              t.tenantId,
              docId,
              `פריט דמו ${docType}-${i}`,
              (net * 10_000n).toString(),
              net.toString(),
              opts.sup ? t.vatRules.input18Full : t.vatRules.output18,
              vat.toString(),
            ]
          );
        }
        if (docType === '400' || docType === '320' || opts.withPayment) {
          await c.query(
            `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
             VALUES ($1,$2,1,'4',$3)`,
            [t.tenantId, docId, (net + vat).toString()]
          );
        }
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.tenantId, docId, t.ownerId]);
        return docId;
      };

      const finalized305Ids: string[] = [];
      for (let i = 1; i <= 240; i++) {
        const id = await makeDoc('305', i, 10_000n, 1_800n, { cust: t.customers.b2b1 });
        finalized305Ids.push(id);
      }
      for (let i = 1; i <= 40; i++) {
        await makeDoc('320', i, 10_000n, 1_800n, { cust: t.customers.b2b1, withPayment: true });
      }
      for (let i = 1; i <= 40; i++) {
        await makeDoc('330', i, 5_000n, 900n, {
          cust: t.customers.b2b1,
          origDocId: finalized305Ids[i - 1],
          reason: 'זיכוי מס רגולטורי דמו',
        });
      }
      for (let i = 1; i <= 25; i++) {
        await makeDoc('331', i, 2_000n, 360n, {
          cust: t.customers.b2b1,
          origDocId: finalized305Ids[i - 1],
          reason: 'החזרת סחורה דמו',
        });
      }
      for (let i = 1; i <= 80; i++) {
        await makeDoc('200', i, 10_000n, 1_800n, { cust: t.customers.b2b1, dispatch: '2026-06-15T09:00:00Z' });
      }
      for (let i = 1; i <= 80; i++) {
        await makeDoc('400', i, 11_800n, 0n, { cust: t.customers.b2b1 });
      }
      for (let i = 1; i <= 20; i++) {
        await makeDoc('100', i, 10_000n, 1_800n, { cust: t.customers.b2b1 });
      }
      for (let i = 1; i <= 20; i++) {
        await makeDoc('500', i, 10_000n, 1_800n, { sup: t.suppliers.local1 });
      }
      for (let i = 1; i <= 70; i++) {
        await makeDoc('700', i, 10_000n, 1_800n, { sup: t.suppliers.local1 });
      }
      for (let i = 1; i <= 15; i++) {
        await makeDoc('710', i, 4_000n, 720n, { sup: t.suppliers.local1 });
      }

      // Post 10 manual balanced journal entries directly in Ring 1 (DR Cash / CR Bank)
      for (let i = 1; i <= manualJournalEntries; i++) {
        const jeRes = await c.query<{ id: string }>(
          `INSERT INTO ledger.journal_entries (
             tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
             entry_type_label, posting_date, doc_date, value_date, ref_1, description, created_by
           ) VALUES ($1,$2,$3,'DRAFT','POSITIVE','GENERAL','פקודה ידנית','2026-06-20','2026-06-20','2026-06-20',$4,$5,$6)
           RETURNING id`,
          [t.tenantId, t.fy2026Id, t.periods2026[6]!, `MAN-${i}`, `פקודת יומן ידנית דמו ${i}`, t.ownerId]
        );
        const jeId = jeRes.rows[0]!.id;
        await c.query(
          `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
           VALUES ($1,$2,1,$3,'DEBIT',5000), ($1,$2,2,$4,'CREDIT',5000)`,
          [t.tenantId, jeId, t.accounts.cash, t.accounts.bank]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, jeId, t.ownerId]);
      }
    });

    const m100Items: M100ItemInput[] = Array.from({ length: 50 }, (_, idx) => ({
      catalogSku: `SKU-DEMO-${String(idx + 1).padStart(4, '0')}`,
      itemName: `מוצר דמו רגולטורי ${idx + 1}`,
      uomName: 'יחידה',
      openingQtyScaled2: 10000n,
      totalInQtyScaled2: 5000n,
      totalOutQtyScaled2: 2000n,
      unitCostAgorot: 2500n,
    }));

    const exportDir = process.env.DEMO_SEED_EXPORT_DIR?.trim();
    const summary = await withRing2RoleTx(dbName, 'il_erp_tier1_ro', t.tenantId, async (c) => {
      const exp = await exportOpenFormat131(c, {
        tenantId: t.tenantId,
        dateFrom: '2026-06-01',
        dateTo: '2026-06-30',
        now: new Date('2026-06-30T12:00:00Z'),
        primaryId15Override: '202606300000001',
        includeDocuments: true,
        inventoryItems: m100Items,
      });
      if (exportDir) {
        fs.mkdirSync(exportDir, { recursive: true });
        fs.writeFileSync(path.join(exportDir, 'INI.TXT'), exp.iniTxt);
        fs.writeFileSync(path.join(exportDir, 'BKMVDATA.TXT'), exp.bkmvdataTxt);
        fs.writeFileSync(path.join(exportDir, 'BKMVDATA.ZIP'), exp.bkmvdataZip);
      }
      // Local internal pre-flight checks ONLY — NEVER a substitute for external official ITA simulator acceptance!
      const vLegacyLocal = validateOpenFormat131(exp.iniTxt, exp.bkmvdataTxt, { simulatorTier: 'LEGACY_4MB' });
      const vNewLocal = validateOpenFormat131(exp.iniTxt, exp.bkmvdataTxt, { simulatorTier: 'NEW_2026_50MB' });
      return {
        validationScope: 'LOCAL_PREFLIGHT_VALIDATOR' as const,
        officialItaSimulatorAcceptance: 'EXTERNAL_MANUAL_REQUIRED' as const,
        disclaimer:
          'Local internal pre-flight validation only (validateOpenFormat131). Does NOT constitute official ITA Legacy (4MB) or New 2026 (50MB) government simulator acceptance; external official ITA simulator execution and archived acceptance receipts are required.',
        totalRecords: exp.recordCounts.total,
        bkmvBytes: exp.bkmvdataTxt.length,
        iniBytes: exp.iniTxt.length,
        countsByCode: vNewLocal.stats.countsByCode,
        docTypesIncluded: Object.keys(vNewLocal.stats.docSummaryByType).sort(),
        manualJournalEntries,
        localPreflightLegacy4mbValid: vLegacyLocal.valid,
        localPreflightNew202650mbValid: vNewLocal.valid,
        legacy4mbValid: vLegacyLocal.valid,
        new202650mbValid: vNewLocal.valid,
        fileSha256Map: exp.fileSha256Map,
        packageSha256: exp.fileSha256Map.PACKAGE,
        errors: [...vLegacyLocal.errors, ...vNewLocal.errors],
      };
    });

    return summary;
  } finally {
    await dropTestDatabase(dbName);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  generateRegulatoryDemoCorpus()
    .then((s) => {
      console.log('[REG-06/07 Demo Seed — Local Pre-Flight Validator Only]', JSON.stringify(s, null, 2));
      if (s.totalRecords < 2500 || !s.localPreflightLegacy4mbValid || !s.localPreflightNew202650mbValid) {
        process.exit(1);
      }
    })
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}
