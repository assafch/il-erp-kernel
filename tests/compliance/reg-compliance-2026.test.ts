import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { buildDefaultHttpS3Transport } from '../../scripts/run-quarterly-backups.js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  issueApprovalToken,
  seedRing2Tenant,
  withRing2RoleTx,
} from '../ring2/db-harness.js';
import { unzipSync, zipSync } from 'fflate';
import {
  buildM100Record,
  buildOpenFormatDirPath,
  computeOpenFormatPackageSha256,
  exportOpenFormat131,
  extractOpenFormatFromZip,
  validateOpenFormat131,
} from '../../src/ring1/open-format-131.js';
import {
  buildPcn874RepresentativeEnvelope,
  generatePcn874,
  runPcn874PreFlight,
  validatePcn874RepresentativeEnvelope,
} from '../../src/ring1/pcn874.js';
import { fmtAlpha } from '../../src/ring1/encoding.js';
import { generateForm856, validateForm856 } from '../../src/ring2/form-856.js';
import { generateForm857, generateForm857BatchForYear } from '../../src/ring2/form-857.js';
import {
  exportSystem1000Batches,
  parseSystem1000ReturnFile,
  syncSystem1000ReturnToDb,
  SYSTEM_1000_MAX_RECORDS_PER_FILE,
  SYSTEM_1000_MAX_TOTAL_SUPPLIERS,
} from '../../src/ring2/system-1000.js';
import {
  formatShaamDate,
  getShaamEndpoints,
  HttpTransport,
  isValidShaamText,
  selectOpenFormatChunkSizeBytes,
  serializeShaamPayload,
  ShaamCircuitBreaker,
  ShaamClient,
  ShaamOAuthTokenVault,
} from '../../src/ring2/shaam-client.js';
import {
  claimAndRenderDocumentForChannel,
  computeContrastRatio,
  exportSequenceIntegrityReport,
  MANDATORY_PRINT_LEGENDS_HE,
  renderDocumentForChannel,
  renderStatutoryReport,
  STATUTORY_REPORT_END_MARKER,
  validateWcagPalette,
  verifyPdfUaStructure,
} from '../../src/compliance/statutory-report-renderer.js';
import {
  assertWormStorageUriMatchesReadbackCoordinates,
  buildDualQualifiedScannedArchive,
  buildWormObjectLockConfirmation,
  computeMigrationFidelityHmacHex,
  computeWormConfirmationHmacHex,
  confirmWormObjectLockFromProvider,
  createProductionSigV4WormReadbackTransport,
  verifyAndConfirmMigratedWormArchive,
  verifyAndConfirmWormObjectLockFromProvider,
  createIsraeliCaTrustAnchor,
  createTrustStoreFromCa,
  issueQualifiedCertificate,
  issueRfc3161TimestampToken,
  loadProductionQualifiedTrustStore,
  PRODUCTION_ISRAELI_QUALIFIED_CA_PINS,
  signDocumentPdf,
  verifyAllPdfSignatures,
  verifyAndRecordApInboxSignature,
  verifySignedPdf,
} from '../../src/compliance/signing-service.js';
import {
  assertIsraeliResidencyPolicy,
  DurableFsWormOffsiteBackupStore,
  executeAndVerifyQuarterlyBackup,
  InMemoryOffsiteBackupStore,
  S3ObjectLockOffsiteBackupStore,
  triggerOnDemandBackup,
  validateRegistrationMarketingCopy,
} from '../../src/compliance/quarterly-backup-verifier.js';
import {
  encodeCp862Visual,
  generateMasavFile,
  isValidIlBankAccount,
  OFFICIAL_MASAV_RETURN_CODES,
  parseMasavReturnFile,
  reorderMasavVisualHebrew,
  SUPPORTED_BOI_BANK_CODES,
  validateMasavFile,
} from '../../src/compliance/masav-and-bank-validator.js';

const COMP_DB = 'il_erp_reg_compliance_2026';
const REVIEWER_USER_ID = '00000000-0000-7000-8000-000000000222';
const PERIOD_2027_07_ID = '00000000-0000-7000-8000-000000002027';

// Helper to create synthetic Israeli IDs with Mod-10 check digit
function makeValidIlId(prefix8: string): string {
  const digits = prefix8.padStart(8, '0').slice(0, 8);
  let sum = 0;
  for (let i = 0; i < 8; i++) {
    let d = Number(digits[i]!) * ((i % 2) + 1);
    if (d > 9) d -= 9;
    sum += d;
  }
  const check = (10 - (sum % 10)) % 10;
  return `${digits}${check}`;
}

/**
 * Non-vacuous SQL rejection assertion: `pattern` is REQUIRED so every negative test
 * MUST assert the exact intended SQL constraint, trigger, or privilege error code/message!
 */
async function expectSqlReject(
  c: Client,
  sql: string,
  params: unknown[],
  pattern: RegExp,
  expectedCode?: string
): Promise<void> {
  await c.query('SAVEPOINT sp_neg_check');
  let caught: unknown = null;
  try {
    await c.query(sql, params);
  } catch (err) {
    caught = err;
    await c.query('ROLLBACK TO SAVEPOINT sp_neg_check');
  }
  await c.query('RELEASE SAVEPOINT sp_neg_check');
  if (!caught) {
    throw new Error(`Expected SQL query to reject matching ${pattern}, but it succeeded: ${sql.slice(0, 120)}`);
  }
  const pgErr = caught as { code?: string; message?: string; constraint?: string };
  const haystack = `${pgErr.code ?? ''} ${pgErr.constraint ?? ''} ${pgErr.message ?? String(caught)}`;
  expect(haystack).toMatch(pattern);
  if (expectedCode) {
    expect(pgErr.code).toBe(expectedCode);
  }
}

async function withAdminClient<T>(fn: (c: Client) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(COMP_DB) });
  await c.connect();
  try {
    return await fn(c);
  } finally {
    await c.end();
  }
}

describe('Israeli Regulatory Compliance 2026-2027 (REG-01..REG-23) Hardened Verification Suite', () => {
  let live: Awaited<ReturnType<typeof seedRing2Tenant>>;
  let signingProfileId = '';
  let vatInputImportOtherId = '';
  let vatInputImportEquipId = '';
  let vatRuleImportREquipId = '';
  let cbSupAcctId = '';
  let otherUnionCustAcctId = '';
  let b2cVehCustAcctId = '';
  // BH-138 (0940): a SHAAM_DECISION token is approved by a user other than the acting OWNER (a synthetic BOOKKEEPER)
  let decisionApproverId = '';

  beforeAll(async () => {
    await createFreshTestDatabase(COMP_DB);
    live = await seedRing2Tenant(COMP_DB, {
      environment: 'LIVE',
      vatId: '510000011',
      deductionsFileNo: '910000017',
      legalName: 'חברת ציות בדיקה בע"מ',
    });

    await withAdminClient(async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [live.tenantId]);

      decisionApproverId = (await c.query<{ id: string }>(
        `INSERT INTO ledger.users (tenant_id, username, full_name, email, role)
         VALUES ($1, 'decide1', 'Synthetic Decision Approver', 'decide@synthetic.example', 'BOOKKEEPER') RETURNING id`,
        [live.tenantId]
      )).rows[0]!.id;

      await c.query(
        `UPDATE ledger.tenants
            SET esign_mode = 'CERTIFIED',
                esign_ita_notice_sent_at = '2026-01-01',
                esign_ita_notice_ref = 'ITA-18B-2026'
          WHERE id = $1`,
        [live.tenantId]
      );

      const sp = await c.query<{ id: string }>(
        `INSERT INTO ledger.tenant_signing_profiles (
           tenant_id, signature_level, provider_name, kms_key_arn_or_ref,
           cert_serial_number, cert_subject_vat_id, cert_issuer_dn, valid_from, valid_to, is_active
         ) VALUES (
           $1, 'CERTIFIED_PADES', 'COMSIGN', 'arn:aws:kms:il-central-1:111122223333:key/reg-test-1',
           'CERT-REG-001', '510000011', 'CN=Comsign Israeli Qualified CA, O=Comsign Ltd, C=IL',
           '2025-01-01T00:00:00Z', '2028-12-31T23:59:59Z', true
         ) RETURNING id`,
        [live.tenantId]
      );
      signingProfileId = sp.rows[0]!.id;

      // Seed series 331, 405, 410
      for (const [dt, code, prefix] of [
        ['331', 'S331', '331'],
        ['405', 'S405', '405'],
        ['410', 'S410', '410'],
      ] as const) {
        await c.query(
          `INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default)
           VALUES ($1,$2,$3,'STANDARD',$4,6,true)`,
          [live.tenantId, dt, code, prefix]
        );
      }

      // Seed GL posting rules for outgoing supplier disbursement 410
      for (const tc of ['IL_STANDARD', 'FOREIGN_IMPORT']) {
        for (const [role, acct] of [
          ['CASH', live.accounts.cash],
          ['CHECK_BOX', live.r2Accounts.checkBox],
          ['CARD_CLEARING', live.r2Accounts.cardClearing],
          ['BANK', live.accounts.bank],
        ] as const) {
          await c.query(
            `INSERT INTO ledger.gl_posting_rules (
               tenant_id, doc_type, counterparty_tax_class, line_role, target_gl_account_id, effective_from
             ) VALUES ($1,'410',$2,$3,$4,'2020-01-01')`,
            [live.tenantId, tc, role, acct]
          );
        }
      }

      // Seed second reviewer user for Annex F dual-signature workflow
      await c.query(
        `INSERT INTO ledger.users (id, tenant_id, username, full_name, email, role, is_system, is_active)
         VALUES ($1, $2, 'rev2', 'בודק שני סינתטי', 'rev2@synthetic.example', 'BOOKKEEPER', false, true)`,
        [REVIEWER_USER_ID, live.tenantId]
      );

      // Seed 2027 fiscal year + July 2027 period for intra-VAT-union 1.7.2027 cut-over testing
      const fy27 = await c.query<{ id: string }>(
        `INSERT INTO ledger.fiscal_years (tenant_id, tax_year, start_date, end_date, status)
         VALUES ($1, 2027, '2027-01-01', '2027-12-31', 'OPEN') RETURNING id`,
        [live.tenantId]
      );
      await c.query(
        `INSERT INTO ledger.fiscal_periods (
           id, tenant_id, fiscal_year_id, period_kind, period_seq, period_code, vat_report_period, start_date, end_date, gl_status, vat_status
         ) VALUES (
           $1, $2, $3, 'REGULAR', 7, '2027-07', '202707', '2027-07-01', '2027-07-31', 'OPEN', 'OPEN'
         )`,
        [PERIOD_2027_07_ID, live.tenantId, fy27.rows[0]!.id]
      );

      // Dedicated Import VAT GL accounts are now seeded in base tenant harness (REG-15)
      vatInputImportOtherId = live.accounts.vatInputImportOther;
      vatInputImportEquipId = live.accounts.vatInputImportEquip;

      // Seed active WHT_PAYABLE GL account (REG-12) + dedicated sub-ledger accounts for extra test counterparties
      await c.query(
        `INSERT INTO ledger.gl_accounts (
           tenant_id, account_no, account_name, account_class, normal_side,
           subledger_kind, system_role, trial_balance_code, trial_balance_desc,
           form_6111_code, default_currency, is_single_fx_currency, allow_manual_posting
         ) VALUES ($1,'2295','ניכוי מס במקור לשלם','LIABILITY','CREDIT','GENERAL','WHT_PAYABLE','240','מסים לשלם','8420','ILS',false,true)`,
        [live.tenantId]
      );
      cbSupAcctId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.gl_accounts (
             tenant_id, account_no, account_name, account_class, normal_side,
             subledger_kind, trial_balance_code, trial_balance_desc,
             form_6111_code, default_currency, is_single_fx_currency, counterparty_vat_id, allow_manual_posting
           ) VALUES ($1,'2105','עמיל מכס בדיקה','LIABILITY','CREDIT','SUPPLIER','220','ספקים','8210','ILS',false,'510000052',true) RETURNING id`,
          [live.tenantId]
        )
      ).rows[0]!.id;
      otherUnionCustAcctId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.gl_accounts (
             tenant_id, account_no, account_name, account_class, normal_side,
             subledger_kind, trial_balance_code, trial_balance_desc,
             form_6111_code, default_currency, is_single_fx_currency, allow_manual_posting
           ) VALUES ($1,'1305','לקוח איחוד חיצוני','ASSET','DEBIT','CUSTOMER','120','לקוחות','7210','ILS',false,true) RETURNING id`,
          [live.tenantId]
        )
      ).rows[0]!.id;
      b2cVehCustAcctId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.gl_accounts (
             tenant_id, account_no, account_name, account_class, normal_side,
             subledger_kind, trial_balance_code, trial_balance_desc,
             form_6111_code, default_currency, is_single_fx_currency, allow_manual_posting
           ) VALUES ($1,'1306','קונה פרטי רכב','ASSET','DEBIT','CUSTOMER','120','לקוחות','7210','ILS',false,true) RETURNING id`,
          [live.tenantId]
        )
      ).rows[0]!.id;

      const vrImpEqp = await c.query<{ id: string }>(
        `INSERT INTO ledger.vat_rules (
           tenant_id, rule_code, description, direction, effective_from,
           statutory_rate_bps, deductible_num, deductible_den,
           report_in_pcn874, pcn874_tx_type, default_input_category
         ) VALUES ($1,'IN_18_R_EQP','רשימון יבוא ציוד 18%','INPUT','2024-01-01',1800,1,1,true,'R','EQUIPMENT')
         RETURNING id`,
        [live.tenantId]
      );
      vatRuleImportREquipId = vrImpEqp.rows[0]!.id;

      // Seed Israel residency row & DLP policies
      await c.query(
        `INSERT INTO ledger.tenant_residency_and_retention (
           tenant_id, db_region, object_storage_region, offsite_backup_region,
           primary_language, accounting_retention_years, statistical_retention_years
         ) VALUES ($1,'il-central-1','il-central-1','me-west1','he',10,3)`,
        [live.tenantId]
      );

      await c.query(
        `INSERT INTO ledger.dlp_alert_policies (tenant_id, resource_component, max_rows_per_query, max_rows_rolling_24h)
         VALUES ($1,'customers.pii',100,150),
                ($1,'suppliers.pii',100,150)`,
        [live.tenantId]
      );
    });
  }, 30_000);

  afterAll(async () => {
    await dropTestDatabase(COMP_DB);
  });

  // ==========================================================================
  // REG-01: document_series guard, permanent_record_seq, claimAndRenderDocumentForChannel, real gap detection
  // ==========================================================================
  it('REG-01: locks document_series.last_number, allocates immutable permanent_record_seq, binds single Original across UI/PDF/API, and detects leading/mid/trailing sequence gaps', async () => {
    const multiRows = Array.from({ length: 65 }, (_, i) => [String(i + 1), `תנועה ${i + 1}`, '100.00']);
    const report = renderStatutoryReport(
      {
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        periodLabel: '01/06/2026 - 30/06/2026',
        outputNature: 'מאזן בוחן תנועות',
        generatedAtIso: '2026-06-30T10:00:00Z',
        logoAltTextHe: 'לוגו חברת ציות בדיקה',
      },
      ['מספר', 'תיאור', 'סכום'],
      multiRows,
      30
    );

    expect(report.pages.length).toBe(3);
    expect(report.pages[0]!.footerText).not.toContain(STATUTORY_REPORT_END_MARKER);
    expect(report.pages[1]!.footerText).not.toContain(STATUTORY_REPORT_END_MARKER);
    expect(report.pages[2]!.footerText).toContain(STATUTORY_REPORT_END_MARKER);
    expect(report.pages[0]!.footerText).toContain('עמוד 1 מתוך 3');
    expect(report.pages[2]!.footerText).toContain('עמוד 3 מתוך 3');
    expect(report.plainText).toContain('חברת ציות בדיקה בע"מ');
    expect(report.plainText).toContain('מאזן בוחן תנועות');
    expect(report.plainText).toContain(STATUTORY_REPORT_END_MARKER);

    // Anti-spoofing: DRAFT watermark + renderDocumentForChannel IGNORES caller-spoofed isFirstOriginalClaim: true without authoritative claimProof!
    for (const ch of ['UI', 'PDF', 'API'] as const) {
      const draft = renderDocumentForChannel({
        status: 'DRAFT',
        docType: '305',
        docNo: null,
        draftUuid: 'abc-123',
        isElectronicDocument: true,
        mandatoryPrintLegendCode: null,
        channel: ch,
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        docDate: '2026-06-15',
        totalIncVatAgorot: 118_000n,
      });
      expect(draft.copyStatusBadge).toBe('טיוטה');
      expect(draft.watermarkText).toBe('טיוטה');
      expect(draft.displayDocNo).toBe('DRAFT-abc-123');

      const spoofed = renderDocumentForChannel({
        status: 'FINALIZED',
        docType: '305',
        docNo: '305000001',
        draftUuid: 'abc-123',
        originalIssueCount: 0,
        isFirstOriginalClaim: true, // Spoofed boolean WITHOUT authoritative claimProof!
        claimProof: null,
        isElectronicDocument: true,
        mandatoryPrintLegendCode: null,
        channel: ch,
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        docDate: '2026-06-15',
        totalIncVatAgorot: 118_000n,
      });
      expect(spoofed.copyStatusBadge).toBe('העתק');

      // REG-01 Round 4: Forged/fabricated original claimProof MUST THROW REG01_FORGED_ORIGINAL_CLAIM_PROOF!
      expect(() =>
        renderDocumentForChannel({
          status: 'FINALIZED',
          docType: '305',
          docNo: '305000001',
          draftUuid: 'abc-123',
          isFirstOriginalClaim: true,
          claimProof: {
            claimedOriginal: true,
            signatureId: 'sig-forged-1',
            originalIssuedAtIso: '2026-06-15T10:00:00Z',
            labelHe: 'מקור',
          },
          isElectronicDocument: true,
          mandatoryPrintLegendCode: null,
          channel: ch,
          taxpayerName: 'חברת ציות בדיקה בע"מ',
          taxpayerVatId: '510000011',
          docDate: '2026-06-15',
          totalIncVatAgorot: 118_000n,
        })
      ).toThrow(/REG01_FORGED_ORIGINAL_CLAIM_PROOF/);

      expect(() =>
        renderDocumentForChannel({
          status: 'FINALIZED',
          docType: '305',
          docNo: '305000001',
          draftUuid: 'abc-123',
          isFirstOriginalClaim: true,
          claimProof: {
            claimedOriginal: false,
            signatureId: 'sig-1',
            originalIssuedAtIso: '2026-06-15T10:00:00Z',
            labelHe: 'מקור',
          },
          isElectronicDocument: true,
          mandatoryPrintLegendCode: null,
          channel: ch,
          taxpayerName: 'חברת ציות בדיקה בע"מ',
          taxpayerVatId: '510000011',
          docDate: '2026-06-15',
          totalIncVatAgorot: 118_000n,
        })
      ).toThrow(/REG01_FORGED_ORIGINAL_CLAIM_PROOF/);

      // Non-original copy proof renders cleanly as 'העתק'
      const copyProof = renderDocumentForChannel({
        status: 'FINALIZED',
        docType: '305',
        docNo: '305000001',
        draftUuid: 'abc-123',
        claimProof: {
          claimedOriginal: false,
          signatureId: 'sig-1',
          originalIssuedAtIso: '2026-06-15T10:00:00Z',
          labelHe: 'העתק',
        },
        isElectronicDocument: true,
        mandatoryPrintLegendCode: null,
        channel: ch,
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        docDate: '2026-06-15',
        totalIncVatAgorot: 118_000n,
      });
      expect(copyProof.copyStatusBadge).toBe('העתק');
    }

    expect(() =>
      renderDocumentForChannel({
        status: 'DRAFT',
        docType: '305',
        docNo: '305000001',
        draftUuid: 'abc-123',
        mandatoryPrintLegendCode: null,
        channel: 'PDF',
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        docDate: '2026-06-15',
        totalIncVatAgorot: 118_000n,
      })
    ).toThrow(/REG01_DRAFT_MUST_NOT_CARRY_FINAL_DOC_NO/);

    let receiptIds: string[] = [];
    let receiptDocNos: string[] = [];

    // Live PG16: document_series.last_number jump/rewind -> 42501, permanent_record_seq 1..3, claimAndRenderDocumentForChannel across PDF/UI/API
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // 1. il_erp_tier3_post CANNOT jump or rewind document_series.last_number!
      await expectSqlReject(
        c,
        `UPDATE ledger.document_series SET last_number = last_number + 5 WHERE tenant_id = $1 AND doc_type = '305'`,
        [live.tenantId],
        /permission denied/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `UPDATE ledger.document_series SET last_number = 0 WHERE tenant_id = $1 AND doc_type = '305'`,
        [live.tenantId],
        /permission denied/i,
        '42501'
      );

      // 2. Finalize 3 receipts (400) -> verify gap-free permanent_record_seq (1, 2, 3), separate from doc_no, and immutable after FINALIZED!
      for (let i = 1; i <= 3; i++) {
        const rDoc = await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
             recipient_signer_name,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'400','DRAFT',$2,'2026-06-10','2026-06-10','2026-06-10',$3,'חותם קבלה',100000,0,0,100000,0,100000,$4)
           RETURNING id`,
          [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
        );
        await c.query(
          `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
           VALUES ($1,$2,1,'4',100000)`,
          [live.tenantId, rDoc.rows[0]!.id]
        );
        const fin = await c.query<{ doc_no: string }>(`SELECT doc_no FROM ledger.finalize_document($1,$2,$3)`, [
          live.tenantId,
          rDoc.rows[0]!.id,
          live.ownerId,
        ]);
        receiptIds.push(rDoc.rows[0]!.id);
        receiptDocNos.push(fin.rows[0]!.doc_no);
      }

      const permRes = await c.query<{ id: string; doc_no: string; permanent_record_seq: string }>(
        `SELECT id, doc_no, permanent_record_seq::text
           FROM ledger.documents
          WHERE id = ANY($1::uuid[])
          ORDER BY permanent_record_seq ASC`,
        [receiptIds]
      );
      expect(permRes.rows.map((r) => Number(r.permanent_record_seq))).toEqual([1, 2, 3]);
      expect(permRes.rows[0]!.doc_no).not.toBe('1'); // separate from doc_no!

      // permanent_record_seq is immutable after FINALIZED
      await expectSqlReject(
        c,
        `UPDATE ledger.documents SET permanent_record_seq = 99 WHERE id = $1`,
        [receiptIds[0]!],
        /permission denied|permanently immutable/i,
        '42501'
      );

      // v_receipts check
      const vRec = await c.query<{ receipt_document_id: string; doc_type: string }>(
        `SELECT receipt_document_id, doc_type FROM ledger.v_receipts WHERE receipt_document_id = $1`,
        [receiptIds[0]!]
      );
      expect(vRec.rows).toHaveLength(1);
      expect(vRec.rows[0]!.doc_type).toBe('400');

      // 3. Authoritative DB-bound claimAndRenderDocumentForChannel: 1st = 'מקור', 2nd & 3rd = 'העתק' across PDF / UI / API!
      const render1Pdf = await claimAndRenderDocumentForChannel(c, {
        tenantId: live.tenantId,
        documentId: receiptIds[0]!,
        actorUserId: live.ownerId,
        deliveryMode: 'PAPER_ORIGINAL_ONLY',
        status: 'FINALIZED',
        docType: '400',
        docNo: receiptDocNos[0]!,
        draftUuid: receiptIds[0]!,
        isElectronicDocument: false,
        mandatoryPrintLegendCode: null,
        channel: 'PDF',
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        docDate: '2026-06-10',
        totalIncVatAgorot: 100_000n,
      });
      expect(render1Pdf.copyStatusBadge).toBe('מקור');
      expect(render1Pdf.claimProof?.claimedOriginal).toBe(true);
      expect(render1Pdf.pdfUaTagged).toBe(true);
      expect(verifyPdfUaStructure(render1Pdf.pdfBytes).valid).toBe(true);

      const render2Ui = await claimAndRenderDocumentForChannel(c, {
        tenantId: live.tenantId,
        documentId: receiptIds[0]!,
        actorUserId: live.ownerId,
        deliveryMode: 'PAPER_ORIGINAL_ONLY',
        status: 'FINALIZED',
        docType: '400',
        docNo: receiptDocNos[0]!,
        draftUuid: receiptIds[0]!,
        isElectronicDocument: false,
        mandatoryPrintLegendCode: null,
        channel: 'UI',
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        docDate: '2026-06-10',
        totalIncVatAgorot: 100_000n,
      });
      expect(render2Ui.copyStatusBadge).toBe('העתק');
      expect(render2Ui.claimProof?.claimedOriginal).toBe(false);

      const render3Api = await claimAndRenderDocumentForChannel(c, {
        tenantId: live.tenantId,
        documentId: receiptIds[0]!,
        actorUserId: live.ownerId,
        deliveryMode: 'PAPER_ORIGINAL_ONLY',
        status: 'FINALIZED',
        docType: '400',
        docNo: receiptDocNos[0]!,
        draftUuid: receiptIds[0]!,
        isElectronicDocument: false,
        mandatoryPrintLegendCode: null,
        channel: 'API',
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        docDate: '2026-06-10',
        totalIncVatAgorot: 100_000n,
      });
      expect(render3Api.copyStatusBadge).toBe('העתק');
      expect(render3Api.claimProof?.claimedOriginal).toBe(false);

      // 4. Clean check_sequence_integrity includes PERMANENT_RECORD_SEQ with status='OK'
      const seqClean = await c.query<{
        sequence_kind: string;
        series_label: string;
        expected_count: string;
        actual_count: string;
        gap_count: string;
        duplicate_count: string;
        min_number: string | null;
        max_number: string | null;
        status: string;
        sample_anomalies: string[];
      }>(`SELECT * FROM ledger.check_sequence_integrity($1)`, [live.tenantId]);
      const permAudit = seqClean.rows.find((r) => r.sequence_kind === 'PERMANENT_RECORD_SEQ');
      expect(permAudit).toBeDefined();
      expect(permAudit!.status).toBe('OK');
      expect(Number(permAudit!.expected_count)).toBe(3);
      expect(Number(permAudit!.gap_count)).toBe(0);

      const exportedClean = exportSequenceIntegrityReport(
        {
          taxpayerName: 'חברת ציות בדיקה בע"מ',
          taxpayerVatId: '510000011',
          periodLabel: '2026',
          generatedAtIso: '2026-06-30T10:00:00Z',
        },
        seqClean.rows
      );
      expect(exportedClean.hasAnomalies).toBe(false);
      expect(exportedClean.csv).toContain(STATUTORY_REPORT_END_MARKER);
      expect(exportedClean.report.plainText).toContain(STATUTORY_REPORT_END_MARKER);
    });

    // 5. Real sequence gap injection (leading, mid, AND trailing gaps) in isolated rolled-back admin transaction!
    await withAdminClient(async (ac) => {
      await ac.query('BEGIN');
      try {
        await ac.query(`SELECT set_config('app.tenant_id', $1, true)`, [live.tenantId]);
        await ac.query(`ALTER TABLE ledger.document_series DISABLE TRIGGER trg_document_series_seq_guard`);
        await ac.query(`ALTER TABLE ledger.documents DISABLE TRIGGER trg_documents_guard`);

        // (a) Leading gap on 100:S100: jump counter to 6 with only doc #6 present -> missing [1,2,3,4,5]!
        await ac.query(
          `UPDATE ledger.document_series SET last_number = 6 WHERE tenant_id = $1 AND id = $2`,
          [live.tenantId, live.series['100']]
        );
        await ac.query(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, series_id, status, doc_no, doc_no_numeric, issue_timestamp,
             customer_id, doc_date, posting_date, value_date, vat_period_id,
             snapshot_name, snapshot_account_key, finalized_by,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'100',$2,'FINALIZED','100000006',6,now(),$3,'2026-06-10','2026-06-10','2026-06-10',$4,
                     'לקוח בדיקה','CUST-001',$5,
                     10000,0,0,10000,1800,11800,$5)`,
          [live.tenantId, live.series['100'], live.customers.b2b1, live.periods2026[6]!, live.ownerId]
        );

        // (b) Mid gap on 400:S400: move receipt #2 to #4 and advance counter to 4 -> missing [2]!
        await ac.query(
          `UPDATE ledger.documents SET doc_no = '400000004', doc_no_numeric = 4 WHERE id = $1`,
          [receiptIds[1]!]
        );
        await ac.query(
          `UPDATE ledger.document_series SET last_number = 4 WHERE tenant_id = $1 AND id = $2`,
          [live.tenantId, live.series['400']]
        );

        // (c) Trailing gap on 200:S200: doc #1 exists, counter jumped to 3 -> missing [2,3]!
        await ac.query(
          `UPDATE ledger.document_series SET last_number = 3 WHERE tenant_id = $1 AND id = $2`,
          [live.tenantId, live.series['200']]
        );
        await ac.query(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, series_id, status, doc_no, doc_no_numeric, issue_timestamp, dispatch_timestamp,
             customer_id, doc_date, posting_date, value_date, vat_period_id,
             snapshot_name, snapshot_account_key, finalized_by,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'200',$2,'FINALIZED','200000001',1,now(),now(),$3,'2026-06-10','2026-06-10','2026-06-10',$4,
                     'לקוח בדיקה','CUST-001',$5,
                     10000,0,0,10000,1800,11800,$5)`,
          [live.tenantId, live.series['200'], live.customers.b2b1, live.periods2026[6]!, live.ownerId]
        );

        const seqGapRes = await ac.query<{
          sequence_kind: string;
          series_label: string;
          expected_count: string;
          actual_count: string;
          gap_count: string;
          duplicate_count: string;
          min_number: string | null;
          max_number: string | null;
          status: string;
          sample_anomalies: string[];
        }>(`SELECT * FROM ledger.check_sequence_integrity($1)`, [live.tenantId]);

        const leadingRow = seqGapRes.rows.find((r) => r.series_label === '100:S100')!;
        expect(leadingRow.status).toBe('ANOMALY_DETECTED');
        expect(Number(leadingRow.gap_count)).toBe(5);
        expect(leadingRow.sample_anomalies.map(Number)).toEqual([1, 2, 3, 4, 5]);

        const midRow = seqGapRes.rows.find((r) => r.series_label === '400:S400')!;
        expect(midRow.status).toBe('ANOMALY_DETECTED');
        expect(Number(midRow.gap_count)).toBe(1);
        expect(midRow.sample_anomalies.map(Number)).toEqual([2]);

        const trailingRow = seqGapRes.rows.find((r) => r.series_label === '200:S200')!;
        expect(trailingRow.status).toBe('ANOMALY_DETECTED');
        expect(Number(trailingRow.gap_count)).toBe(2);
        expect(trailingRow.sample_anomalies.map(Number)).toEqual([2, 3]);

        const exportedGap = exportSequenceIntegrityReport(
          {
            taxpayerName: 'חברת ציות בדיקה בע"מ',
            taxpayerVatId: '510000011',
            periodLabel: '2026',
            generatedAtIso: '2026-06-30T10:00:00Z',
          },
          seqGapRes.rows
        );
        expect(exportedGap.hasAnomalies).toBe(true);
        expect(exportedGap.csv).toContain('ANOMALY_DETECTED');
        expect(exportedGap.csv).toContain('100:S100');
        expect(exportedGap.csv).toContain('400:S400');
        expect(exportedGap.csv).toContain('200:S200');
        expect(exportedGap.report.pdfUaTagged).toBe(true);
        expect(verifyPdfUaStructure(exportedGap.report.pdfBytes).valid).toBe(true);
        expect(exportedGap.report.plainText).toContain('ANOMALY_DETECTED');

        // (d) REG-01 Round 3: Multi-year JE sequence (FY-2025 + FY-2026) stays tenant-wide monotonic 'OK' AND trailing JE counter gap is detected!
        const jeBefore = await ac.query<{ sequence_kind: string; series_label: string; status: string; gap_count: string }>(
          `SELECT sequence_kind, series_label, status, gap_count::text FROM ledger.check_sequence_integrity($1) WHERE sequence_kind = 'JOURNAL_ENTRIES'`,
          [live.tenantId]
        );
        expect(jeBefore.rows).toHaveLength(1);
        expect(jeBefore.rows[0]!.series_label).toBe('ALL');
        expect(jeBefore.rows[0]!.status).toBe('OK');
        expect(Number(jeBefore.rows[0]!.gap_count)).toBe(0);

        // Trailing JE counter jump (sequence_counters['JE'] ahead of MAX(entry_no)) -> ANOMALY_DETECTED!
        await ac.query(
          `UPDATE ledger.sequence_counters SET last_value = last_value + 2 WHERE tenant_id = $1 AND scope_key = 'JE'`,
          [live.tenantId]
        );
        const jeAfterJump = await ac.query<{ status: string; gap_count: string }>(
          `SELECT status, gap_count::text FROM ledger.check_sequence_integrity($1) WHERE sequence_kind = 'JOURNAL_ENTRIES'`,
          [live.tenantId]
        );
        expect(jeAfterJump.rows[0]!.status).toBe('ANOMALY_DETECTED');
        expect(Number(jeAfterJump.rows[0]!.gap_count)).toBe(2);
      } finally {
        await ac.query('ROLLBACK');
      }
    });

    // (e) REG-01 Round 3: il_erp_tier3_post CANNOT insert document_series with last_number > 0 OR delete used series (direct DML revoked in 0531)!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      await expectSqlReject(
        c,
        `INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, prefix, padding_width, last_number, is_default, is_active)
         VALUES ($1, '305', 'JUMP500', 'JP', 7, 500, false, true)`,
        [live.tenantId],
        // 0531 revoked the direct INSERT; the trigger still guards il_erp_guard callers
        /DOC_SERIES_SEQ_INIT_FORBIDDEN|permission denied/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `DELETE FROM ledger.document_series WHERE tenant_id = $1 AND id = $2`,
        [live.tenantId, live.series['400']],
        /DOC_SERIES_DELETE_FORBIDDEN|permission denied/i,
        '42501'
      );
    });
  });

  // ==========================================================================
  // REG-02: 330 & 331 structural link, 14-day derived tax-point + token, recipient signer, reverse bank completeness
  // ==========================================================================
  it('REG-02: enforces 330/331 credit_reason & original invoice link, derived 14-day timing + OVERRIDE_INV_TIMING_14D token, write-once signer & 400 policy, and reverse bank completeness', async () => {
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // 0. Base FINALIZED 305 for b2b1 to credit against
      const base305 = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'305','DRAFT',$2,'2026-06-05','2026-06-05','2026-06-05',$3,
                   100000,0,0,100000,18000,118000,$4)
         RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_lines (
           tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
           vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
         ) VALUES ($1,$2,1,'2','מכירה בסיסית',10000,1000000000,0,100000,$3,1800,18000)`,
        [live.tenantId, base305.rows[0]!.id, live.vatRules.output18]
      );
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        base305.rows[0]!.id,
        live.ownerId,
      ]);

      // 1. BOTH 330 AND 331 reject missing credit_reason AND missing structural original_document_id/line link (even if credit_return_evidence_ref is set!)
      for (const dt of ['330', '331'] as const) {
        const dCred = await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
             credit_return_evidence_ref,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,$2,'DRAFT',$3,'2026-06-12','2026-06-12','2026-06-12',$4,'RET-EVIDENCE-ONLY',
                     50000,0,0,50000,9000,59000,$5)
           RETURNING id`,
          [live.tenantId, dt, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
        );
        await c.query(
          `INSERT INTO ledger.document_lines (
             tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
             vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
           ) VALUES ($1,$2,1,'2','זיכוי',10000,500000000,0,50000,$3,1800,9000)`,
          [live.tenantId, dCred.rows[0]!.id, live.vatRules.output18]
        );

        // (a) Missing credit_reason -> CREDIT_REASON_REQUIRED
        await expectSqlReject(
          c,
          `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, dCred.rows[0]!.id, live.ownerId],
          /CREDIT_REASON_REQUIRED/
        );

        // (b) credit_reason + credit_return_evidence_ref WITHOUT structural link -> CREDIT_ORIGINAL_INVOICE_LINK_REQUIRED
        await c.query(`UPDATE ledger.documents SET credit_reason = 'החזרת טובין' WHERE id = $1`, [
          dCred.rows[0]!.id,
        ]);
        await expectSqlReject(
          c,
          `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, dCred.rows[0]!.id, live.ownerId],
          /CREDIT_ORIGINAL_INVOICE_LINK_REQUIRED/
        );

        // (c) Link to FINALIZED 305 of same customer -> SUCCEEDS!
        await c.query(`UPDATE ledger.documents SET original_document_id = $2 WHERE id = $1`, [
          dCred.rows[0]!.id,
          base305.rows[0]!.id,
        ]);
        const finCred = await c.query<{ final_status: string; journal_entry_no: string }>(
          `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, dCred.rows[0]!.id, live.ownerId]
        );
        expect(finCred.rows[0]!.final_status).toBe('FINALIZED');
        expect(Number(finCred.rows[0]!.journal_entry_no)).toBeGreaterThan(0);

        if (dt === '331') {
          const c100 = await c.query<{ doc_type_131: string }>(
            `SELECT doc_type_131 FROM ledger.v_doc_export_c100('2026-06-01','2026-06-30') WHERE document_id = $1`,
            [dCred.rows[0]!.id]
          );
          expect(c100.rows[0]!.doc_type_131).toBe('330');
        }
      }

      // 2. 14-day timing rule: derived from linked 200 dispatch_timestamp even when tax_point_date IS NULL + requires OVERRIDE_INV_TIMING_14D token!
      const dn200 = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           dispatch_timestamp,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'200','DRAFT',$2,'2026-06-01','2026-06-01','2026-06-01',$3,'2026-06-01T08:00:00Z',
                   10000,0,0,10000,1800,11800,$4)
         RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      const dnLine = await c.query<{ id: string }>(
        `INSERT INTO ledger.document_lines (
           tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
           vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
         ) VALUES ($1,$2,1,'2','משלוח 200',10000,100000000,0,10000,$3,1800,1800)
         RETURNING id`,
        [live.tenantId, dn200.rows[0]!.id, live.vatRules.output18]
      );
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        dn200.rows[0]!.id,
        live.ownerId,
      ]);

      const dLate = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, tax_point_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'305','DRAFT',$2,'2026-06-25','2026-06-25','2026-06-25',NULL,$3,
                   10000,0,0,10000,1800,11800,$4)
         RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      const dLateLine = await c.query<{ id: string }>(
        `INSERT INTO ledger.document_lines (
           tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
           vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
         ) VALUES ($1,$2,1,'2','חשבונית מאוחרת',10000,100000000,0,10000,$3,1800,1800)
         RETURNING id`,
        [live.tenantId, dLate.rows[0]!.id, live.vatRules.output18]
      );
      await c.query(
        `INSERT INTO ledger.document_line_links (
           tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id, link_kind, linked_qty_scaled4
         ) VALUES ($1,$2,$3,$4,$5,'FULFILLMENT',10000)`,
        [live.tenantId, dn200.rows[0]!.id, dnLine.rows[0]!.id, dLate.rows[0]!.id, dLateLine.rows[0]!.id]
      );

      // (a) Derived tax_point_date (2026-06-01) from linked 200 -> 24d > 14d -> INVOICE_14_DAY_TIMING_VIOLATION!
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, dLate.rows[0]!.id, live.ownerId],
        /INVOICE_14_DAY_TIMING_VIOLATION/
      );

      // (b) Reason WITHOUT OVERRIDE_INV_TIMING_14D token -> INVOICE_14_DAY_OVERRIDE_TOKEN_REQUIRED!
      await c.query(
        `UPDATE ledger.documents SET tax_point_override_reason = 'עסקת בסיס מזומן מאושרת' WHERE id = $1`,
        [dLate.rows[0]!.id]
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, dLate.rows[0]!.id, live.ownerId],
        /INVOICE_14_DAY_OVERRIDE_TOKEN_REQUIRED/
      );

      // (c) Valid OVERRIDE_INV_TIMING_14D token -> FINALIZED, token consumed, INVOICE_14D_TIMING_OVERRIDE logged in audit_events!
      const tok14d = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_INV_TIMING_14D', live.ownerId, dLate.rows[0]!.id);
      const finLate = await c.query<{ final_status: string }>(
        `SELECT final_status FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`,
        [live.tenantId, dLate.rows[0]!.id, live.ownerId, tok14d]
      );
      expect(finLate.rows[0]!.final_status).toBe('FINALIZED');

      const tokConsumed = await c.query<{ consumed_at: Date | null }>(
        `SELECT consumed_at FROM ledger.approval_tokens WHERE id = $1`,
        [tok14d]
      );
      expect(tokConsumed.rows[0]!.consumed_at).not.toBeNull();

      const audit14d = await c.query<{ event_type: string }>(
        `SELECT event_type FROM ledger.audit_events WHERE tenant_id = $1 AND entity_id = $2 AND event_type = 'INVOICE_14D_TIMING_OVERRIDE'`,
        [live.tenantId, dLate.rows[0]!.id]
      );
      expect(audit14d.rows).toHaveLength(1);

      // 3. Write-once recipient/courier signature capture on FINALIZED 200 & 400 + tenants.require_receipt_400_signer policy!
      await c.query(
        `SELECT ledger.confirm_document_delivery_signature($1,$2,'שליח סינתטי','ACK-200-01',$3)`,
        [live.tenantId, dn200.rows[0]!.id, live.ownerId]
      );
      await expectSqlReject(
        c,
        `SELECT ledger.confirm_document_delivery_signature($1,$2,'ניסיון דריסה','ACK-200-02',$3)`,
        [live.tenantId, dn200.rows[0]!.id, live.ownerId],
        /DELIVERY_SIGNATURE_ALREADY_CAPTURED/,
        '42501'
      );

      // REG-02 Round 4: Receipt 400 mandatory signer policy is DEFAULT ON and immutable to il_erp_tier3_post!
      const defaultPolicy = await c.query<{ require_receipt_400_signer: boolean }>(
        `SELECT require_receipt_400_signer FROM ledger.tenants WHERE id = $1`,
        [live.tenantId]
      );
      expect(defaultPolicy.rows[0]!.require_receipt_400_signer).toBe(true);
      await expectSqlReject(
        c,
        `UPDATE ledger.tenants SET require_receipt_400_signer = false WHERE id = $1`,
        [live.tenantId],
        /permission denied/i,
        '42501'
      );

      const r400 = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'400','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,50000,0,0,50000,0,50000,$4)
         RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
         VALUES ($1,$2,1,'4',50000)`,
        [live.tenantId, r400.rows[0]!.id]
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, r400.rows[0]!.id, live.ownerId],
        /RECEIPT_400_SIGNER_REQUIRED/
      );

      // Invalid statutory exemption (REMOTE_CARD_CLEARING on bank wire) -> RECEIPT_400_EXEMPTION_INVALID!
      await c.query(
        `UPDATE ledger.documents SET receipt_signer_exemption_kind = 'REMOTE_CARD_CLEARING' WHERE id = $1`,
        [r400.rows[0]!.id]
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, r400.rows[0]!.id, live.ownerId],
        /RECEIPT_400_EXEMPTION_INVALID/
      );
      await c.query(
        `UPDATE ledger.documents SET receipt_signer_exemption_kind = NULL, recipient_signer_name = 'מקבל קבלה סינתטי' WHERE id = $1`,
        [r400.rows[0]!.id]
      );
      const fin400 = await c.query<{ final_status: string }>(
        `SELECT final_status FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, r400.rows[0]!.id, live.ownerId]
      );
      expect(fin400.rows[0]!.final_status).toBe('FINALIZED');

      // Valid statutory exemption BANK_STANDING_ORDER on bank wire ('4') -> FINALIZED without physical signature!
      const r400Exemp = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           receipt_signer_exemption_kind,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'400','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,'BANK_STANDING_ORDER',25000,0,0,25000,0,25000,$4)
         RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
         VALUES ($1,$2,1,'4',25000)`,
        [live.tenantId, r400Exemp.rows[0]!.id]
      );
      const fin400Exemp = await c.query<{ final_status: string }>(
        `SELECT final_status FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, r400Exemp.rows[0]!.id, live.ownerId]
      );
      expect(fin400Exemp.rows[0]!.final_status).toBe('FINALIZED');

      // Capture write-once signature timestamp on finalized 400 and block overwrite
      await c.query(
        `SELECT ledger.confirm_document_delivery_signature($1,$2,'מקבל קבלה סינתטי','ACK-400-01',$3)`,
        [live.tenantId, r400.rows[0]!.id, live.ownerId]
      );
      await expectSqlReject(
        c,
        `SELECT ledger.confirm_document_delivery_signature($1,$2,'דריסה 400','ACK-400-02',$3)`,
        [live.tenantId, r400.rows[0]!.id, live.ownerId],
        /DELIVERY_SIGNATURE_ALREADY_CAPTURED/,
        '42501'
      );
    });

    // 4. Reverse bank completeness check (Instruction 19(c)): active BANK_MAIN GL missing from business_bank_accounts -> INCOMPLETE_UNREGISTERED_BANK_GL -> flips to OK once registered!
    await withAdminClient(async (ac) => {
      await ac.query(`SELECT set_config('app.tenant_id', $1, false)`, [live.tenantId]);
      await ac.query(`UPDATE ledger.gl_accounts SET system_role = 'BANK_MAIN' WHERE tenant_id = $1 AND id = $2`, [
        live.tenantId,
        live.accounts.bank,
      ]);
    });

    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // Register a secondary non-BANK_MAIN asset GL first so total_active_bank_accounts > 0 while BANK_MAIN is still unregistered!
      await c.query(
        `INSERT INTO ledger.business_bank_accounts (
           tenant_id, bank_code, branch_no, account_no, currency_code, gl_account_id, is_active
         ) VALUES ($1, 10, 100, '100005', 'ILS', $2, true)`,
        [live.tenantId, live.r2Accounts.bankCustody]
      );
      const incomplete = await c.query<{ status: string; unregistered_bank_gl_count: number }>(
        `SELECT status, unregistered_bank_gl_count FROM ledger.check_bank_accounts_completeness($1)`,
        [live.tenantId]
      );
      expect(incomplete.rows[0]!.status).toBe('INCOMPLETE_UNREGISTERED_BANK_GL');
      expect(incomplete.rows[0]!.unregistered_bank_gl_count).toBeGreaterThan(0);

      // Register the BANK_MAIN GL account + foreign JPY subledger_kind='BANK' GL account -> flips cleanly to 'OK'!
      await c.query(
        `INSERT INTO ledger.business_bank_accounts (
           tenant_id, bank_code, branch_no, account_no, currency_code, gl_account_id, is_active
         ) VALUES ($1, 12, 610, '123450', 'ILS', $2, true)`,
        [live.tenantId, live.accounts.bank]
      );
      // jpyBank has subledger_kind='BANK' with system_role IS NULL -> still INCOMPLETE until registered!
      const stillIncomplete = await c.query<{ status: string; unregistered_bank_gl_count: number }>(
        `SELECT status, unregistered_bank_gl_count FROM ledger.check_bank_accounts_completeness($1)`,
        [live.tenantId]
      );
      expect(stillIncomplete.rows[0]!.status).toBe('INCOMPLETE_UNREGISTERED_BANK_GL');
      expect(stillIncomplete.rows[0]!.unregistered_bank_gl_count).toBe(1);

      await c.query(
        `INSERT INTO ledger.business_bank_accounts (
           tenant_id, bank_code, branch_no, account_no, currency_code, is_foreign, gl_account_id, is_active
         ) VALUES ($1, 12, 610, '99887766', 'JPY', true, $2, true)`,
        [live.tenantId, live.accounts.jpyBank]
      );
      const complete = await c.query<{ status: string; unregistered_bank_gl_count: number }>(
        `SELECT status, unregistered_bank_gl_count FROM ledger.check_bank_accounts_completeness($1)`,
        [live.tenantId]
      );
      expect(complete.rows[0]!.status).toBe('OK');
      expect(complete.rows[0]!.unregistered_bank_gl_count).toBe(0);
    });
  });

  // ==========================================================================
  // REG-03: REAL PAdES-B-LT/LTV binary embedding, zero-trust TSA time, tamper/backdate/revoked/missing-legend, ap_inbox_files locks
  // ==========================================================================
  it('REG-03: embeds real PAdES-B-LT/LTV incrementally in PDF/UA-1, enforces zero-trust TSA time & CA OID derivation, detects tamper/backdate/revoked/untrusted/missing-legend, and locks ap_inbox_files', async () => {
    const ca = createIsraeliCaTrustAnchor();
    const rogueCa = createIsraeliCaTrustAnchor({
      caId: 'UNTRUSTED-CA-99',
      authorityName: 'Untrusted Authority',
      issuerDn: 'CN=Untrusted CA, C=ZZ',
      caCertSerial: 'UNTRUSTED-ROOT-999',
      tsaCertSerial: 'UNTRUSTED-TSA-999',
    });
    const trustStore = createTrustStoreFromCa(ca);

    const validCert = issueQualifiedCertificate(ca, {
      serialNumber: 'CERT-QUAL-2026-01',
      subjectVatId: '510000011',
      level: 'CERTIFIED_PADES',
      validFrom: new Date('2025-01-01T00:00:00Z'),
      validTo: new Date('2028-12-31T23:59:59Z'),
    });
    const secureCert = issueQualifiedCertificate(ca, {
      serialNumber: 'CERT-SEC-2026-02',
      subjectVatId: '510000011',
      level: 'SECURE_PADES',
      validFrom: new Date('2025-01-01T00:00:00Z'),
      validTo: new Date('2028-12-31T23:59:59Z'),
    });
    // Attempt self-declared level spoofing on SECURE cert -> verifier MUST derive SECURE_PADES from CA-signed OID/QCStatements!
    const spoofedSecureCert = { ...secureCert, level: 'CERTIFIED_PADES' as const };

    const expiredCert = issueQualifiedCertificate(ca, {
      serialNumber: 'CERT-EXP-2020-03',
      subjectVatId: '510000011',
      level: 'CERTIFIED_PADES',
      validFrom: new Date('2020-01-01T00:00:00Z'),
      validTo: new Date('2021-01-01T00:00:00Z'),
    });
    const untrustedCert = issueQualifiedCertificate(rogueCa, {
      serialNumber: 'CERT-ROGUE-2026-04',
      subjectVatId: '510000011',
      level: 'CERTIFIED_PADES',
      validFrom: new Date('2025-01-01T00:00:00Z'),
      validTo: new Date('2028-12-31T23:59:59Z'),
    });

    // REG-03 Round 4: Production CA pin metadata, fail-closed missing anchor, and NODE_ENV=production synthetic-CA block!
    expect(PRODUCTION_ISRAELI_QUALIFIED_CA_PINS.length).toBeGreaterThanOrEqual(2);
    expect(PRODUCTION_ISRAELI_QUALIFIED_CA_PINS.some((p) => /ComSign/i.test(p.authorityName))).toBe(true);
    expect(PRODUCTION_ISRAELI_QUALIFIED_CA_PINS.some((p) => /PersonalID/i.test(p.authorityName))).toBe(true);
    expect(() =>
      loadProductionQualifiedTrustStore({ caCertPems: ['-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----'] })
    ).toThrow(/PRIVATE_KEY|INVALID|PEM|PIN/i);

    const prevNodeEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      expect(() => createIsraeliCaTrustAnchor()).toThrow(/SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION/);
      expect(() =>
        issueQualifiedCertificate(ca, {
          serialNumber: 'PROD-BLOCK',
          subjectVatId: '510000011',
          level: 'CERTIFIED_PADES',
          validFrom: new Date('2025-01-01T00:00:00Z'),
          validTo: new Date('2028-12-31T23:59:59Z'),
        })
      ).toThrow(/SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION/);
    } finally {
      if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prevNodeEnv;
    }

    // Generate REAL tagged PDF/UA-1 document via renderDocumentForChannel (copy render; original requires DB capability!)
    const renderedDoc = renderDocumentForChannel({
      status: 'FINALIZED',
      docType: '305',
      docNo: '305000099',
      draftUuid: 'pades-doc-99',
      isElectronicDocument: true,
      mandatoryPrintLegendCode: null,
      channel: 'PDF',
      taxpayerName: 'חברת ציות בדיקה בע"מ',
      taxpayerVatId: '510000011',
      docDate: '2026-06-15',
      totalIncVatAgorot: 118_000n,
    });
    expect(verifyPdfUaStructure(renderedDoc.pdfBytes).valid).toBe(true);

    // Omitting caTrustAnchor MUST fail closed (no silent fallback to generated default CA!)
    expect(() =>
      signDocumentPdf({
        pdfBytes: renderedDoc.pdfBytes,
        cert: validCert,
        documentLabel: 'מקור',
        isElectronicDocument: true,
      })
    ).toThrow(/SIGNING_TRUST_ANCHOR_REQUIRED/);

    // Sign with real PAdES-B-LT/LTV incremental update + explicit RFC 3161 TSA token
    const signedEnv = signDocumentPdf({
      pdfBytes: renderedDoc.pdfBytes,
      cert: validCert,
      documentLabel: 'מקור',
      isElectronicDocument: true,
      caTrustAnchor: ca,
      tsaSigner: (digestHex) => issueRfc3161TimestampToken(ca, digestHex),
    });

    // Assert PDF bytes were genuinely modified via incremental update with PAdES-B-LT/LTV markers AND remain valid PDF/UA-1!
    expect(signedEnv.signedPdfBytes.length).toBeGreaterThan(renderedDoc.pdfBytes.length);
    const signedLatin = signedEnv.signedPdfBytes.toString('latin1');
    expect(signedLatin).toContain('/ByteRange');
    expect(signedLatin).toContain('/SubFilter /ETSI.CAdES.detached');
    expect(signedLatin).toContain('/DSS');
    expect(signedLatin).toContain('/VRI');
    expect(verifyPdfUaStructure(signedEnv.signedPdfBytes).valid).toBe(true);

    // Zero-trust verification -> VALID_QUALIFIED, derivedLevel === 'CERTIFIED_PADES'
    const okRes = verifySignedPdf(signedEnv.signedPdfBytes, trustStore);
    expect(okRes.valid).toBe(true);
    expect(okRes.status).toBe('VALID_QUALIFIED');
    expect(okRes.verdict).toBe('VALID');
    expect(okRes.derivedLevel).toBe('CERTIFIED_PADES');
    expect(okRes.hasDssLtv).toBe(true);
    expect(okRes.hasElectronicLegend).toBe(true);
    expect(okRes.hasDocumentLabel).toBe(true);

    // Self-declared .level spoofing is ignored: CA-signed policyOid/QCStatements determine derivedLevel!
    const secEnv = signDocumentPdf({
      pdfBytes: renderedDoc.pdfBytes,
      cert: spoofedSecureCert,
      documentLabel: 'מקור',
      isElectronicDocument: true,
      caTrustAnchor: ca,
    });
    const secRes = verifySignedPdf(secEnv.signedPdfBytes, trustStore);
    expect(secRes.valid).toBe(true);
    expect(secRes.status).toBe('VALID_SECURE');
    expect(secRes.derivedLevel).toBe('SECURE_PADES');

    // Negative 1: 1-byte tamper in signed PDF body -> TAMPERED_HASH / TAMPERED
    const tamperedBytes = Buffer.from(signedEnv.signedPdfBytes);
    const bodyIdx = tamperedBytes.indexOf(Buffer.from('DavidLibre', 'ascii'));
    expect(bodyIdx).toBeGreaterThan(0);
    tamperedBytes[bodyIdx] = tamperedBytes[bodyIdx]! ^ 0x01;
    const tamperRes = verifySignedPdf(tamperedBytes, trustStore);
    expect(tamperRes.valid).toBe(false);
    expect(tamperRes.status).toBe('TAMPERED_HASH');
    expect(tamperRes.verdict).toBe('TAMPERED');

    // Negative 2: Backdating attempt on expired cert (valid 2020-2021, TSA signed in 2026) -> EXPIRED_CERT / EXPIRED!
    expect(() =>
      signDocumentPdf({
        pdfBytes: renderedDoc.pdfBytes,
        cert: expiredCert,
        documentLabel: 'מקור',
        isElectronicDocument: true,
        caTrustAnchor: ca,
        now: new Date('2020-06-01T12:00:00Z'),
      })
    ).toThrow(/SIGNING_CERT_EXPIRED_OR_NOT_YET_VALID/);
    const forcedExpiredEnv = signDocumentPdf({
      pdfBytes: renderedDoc.pdfBytes,
      cert: expiredCert,
      documentLabel: 'מקור',
      isElectronicDocument: true,
      caTrustAnchor: ca,
      enforceCertValidityAtSign: false,
      now: new Date('2020-06-01T12:00:00Z'), // ignored! TSA time is real 2026 UTC!
    });
    const expRes = verifySignedPdf(forcedExpiredEnv.signedPdfBytes, trustStore);
    expect(expRes.valid).toBe(false);
    expect(expRes.status).toBe('EXPIRED_CERT');
    expect(expRes.verdict).toBe('EXPIRED');

    // Negative 3: Revoked cert in trustStore.revokedSerials -> REVOKED_CERT / REVOKED!
    const revokedStore = createTrustStoreFromCa(ca, new Set(['CERT-QUAL-2026-01']));
    const revRes = verifySignedPdf(signedEnv.signedPdfBytes, revokedStore);
    expect(revRes.valid).toBe(false);

    // Negative 3b (REG-03 Round 3): Signed documentLabel ('העתק') mismatches visible PDF text ('מקור' only) -> VISIBLE_LABEL_MISMATCH_WITH_SIGNED_ATTRS!
    const origOnlyPdf = renderStatutoryReport(
      {
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        periodLabel: '2026-06',
        outputNature: 'חשבונית מס 305 — מסמך ממוחשב — מקור',
        generatedAtIso: '2026-06-15T10:00:00Z',
      },
      ['שדה', 'ערך'],
      [['סכום', '1,180.00']]
    );
    const mismatchedLabelEnv = signDocumentPdf({
      pdfBytes: origOnlyPdf.pdfBytes,
      cert: validCert,
      documentLabel: 'העתק',
      isElectronicDocument: true,
      skipVisibleLegendStamp: true,
      caTrustAnchor: ca,
    });
    const mismatchRes = verifySignedPdf(mismatchedLabelEnv.signedPdfBytes, trustStore);
    expect(mismatchRes.valid).toBe(false);
    expect(mismatchRes.reason).toContain('VISIBLE_LABEL_MISMATCH_WITH_SIGNED_ATTRS');
    expect(revRes.status).toBe('REVOKED_CERT');
    expect(revRes.verdict).toBe('REVOKED');

    // Negative 4: Untrusted CA cert -> INVALID_SIGNATURE!
    const rogueEnv = signDocumentPdf({
      pdfBytes: renderedDoc.pdfBytes,
      cert: untrustedCert,
      documentLabel: 'מקור',
      isElectronicDocument: true,
      caTrustAnchor: rogueCa,
    });
    const untrustedRes = verifySignedPdf(rogueEnv.signedPdfBytes, trustStore);
    expect(untrustedRes.valid).toBe(false);
    expect(untrustedRes.status).toBe('INVALID_SIGNATURE');

    // Negative 5: Signed PDF missing 'מסמך ממוחשב' / 'מקור' inside signed content -> INVALID_SIGNATURE!
    const plainReport = renderStatutoryReport(
      {
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        periodLabel: '2026',
        outputNature: 'דוח ללא חותמת',
        generatedAtIso: '2026-06-15T10:00:00Z',
      },
      ['עמודה'],
      [['ערך']]
    );
    const noLegendEnv = signDocumentPdf({
      pdfBytes: plainReport.pdfBytes,
      cert: validCert,
      documentLabel: 'מקור',
      isElectronicDocument: true,
      caTrustAnchor: ca,
      skipVisibleLegendStamp: true,
    });
    const noLegendRes = verifySignedPdf(noLegendEnv.signedPdfBytes, trustStore);
    expect(noLegendRes.valid).toBe(false);
    expect(noLegendRes.status).toBe('INVALID_SIGNATURE');
    expect(noLegendRes.missingLegend).toBe(true);

    // Negative 6: Unsigned PDF -> UNSIGNED!
    const unsignedRes = verifySignedPdf(renderedDoc.pdfBytes, trustStore);
    expect(unsignedRes.valid).toBe(false);
    expect(unsignedRes.status).toBe('UNSIGNED');
    expect(unsignedRes.verdict).toBe('UNSIGNED');

    // Live PG16: 18b(a)(2),(4) delivery block + ap_inbox_files direct UPDATE/DELETE lock + record_ap_inbox_signature_verification
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const consent = await c.query<{ id: string }>(
        `INSERT INTO ledger.customer_esign_consents (
           tenant_id, customer_id, event_kind, consent_method, consented_email, evidence_ref,
           consent_ip, retention_until, consent_proof_sha256, recorded_by
         ) VALUES ($1,$2,'GRANTED','PORTAL_CLICK','buyer@synthetic.example','CLICK-1','203.0.113.10'::inet,'2034-12-31',$3,$4)
         RETURNING id`,
        [live.tenantId, live.customers.b2b1, crypto.randomBytes(32), live.ownerId]
      );
      const d = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           serves_as_delivery_note,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'305','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,true,10000,0,0,10000,1800,11800,$4)
         RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_lines (
           tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
           vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
         ) VALUES ($1,$2,1,'2','מוצר מלווה',10000,100000000,0,10000,$3,1800,1800)`,
        [live.tenantId, d.rows[0]!.id, live.vatRules.output18]
      );
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d.rows[0]!.id, live.ownerId]);

      await expectSqlReject(
        c,
        `SELECT ledger.claim_document_original($1,$2,'DIGITAL_CERTIFIED',$3,$4,'buyer@synthetic.example',$5)`,
        [live.tenantId, d.rows[0]!.id, signingProfileId, consent.rows[0]!.id, live.ownerId],
        /ESIGN_18B_A2_DELIVERY_INVOICE_FORBIDDEN/
      );

      // Insert AP inbox file -> direct UPDATE of supplier_sig_verify_status / retain_until & DELETE MUST FAIL with 42501!
      const apf = await c.query<{ id: string; supplier_sig_verify_status: string; retain_until: string }>(
        `INSERT INTO ledger.ap_inbox_files (
           tenant_id, environment, source_channel, file_sha256, quarantine_uri, original_worm_uri, uploaded_by
         ) VALUES ($1,'LIVE','EMAIL',$2,'s3://q/1.pdf','s3://worm/1.pdf',$3)
         RETURNING id, supplier_sig_verify_status, retain_until::text`,
        [live.tenantId, signedEnv.pdfSha256, live.ownerId]
      );
      expect(apf.rows[0]!.supplier_sig_verify_status).toBe('NOT_CHECKED');
      expect(apf.rows[0]!.retain_until).toBeTruthy();

      await expectSqlReject(
        c,
        `UPDATE ledger.ap_inbox_files SET supplier_sig_verify_status = 'VALID_QUALIFIED' WHERE id = $1`,
        [apf.rows[0]!.id],
        /permission denied/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `UPDATE ledger.ap_inbox_files SET retain_until = NULL WHERE id = $1`,
        [apf.rows[0]!.id],
        /permission denied/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `DELETE FROM ledger.ap_inbox_files WHERE id = $1`,
        [apf.rows[0]!.id],
        /permission denied/i,
        '42501'
      );

      // REG-03 Round 4: il_erp_tier3_post CANNOT call record_ap_inbox_signature_verification() (revoked to il_erp_sig_verifier ONLY!)
      await expectSqlReject(
        c,
        `SELECT ledger.record_ap_inbox_signature_verification($1, $2, $3::jsonb, $4) AS status`,
        [live.tenantId, apf.rows[0]!.id, JSON.stringify(okRes.evidenceJson), live.ownerId],
        /permission denied/i,
        '42501'
      );

      // REG-03/REG-05 Round 3: legal_hold set via guarded RPC, direct tier3_post UPDATE(legal_hold=false) BLOCKED, lifting requires target-bound LIFT_LEGAL_HOLD token!
      await c.query(
        `SELECT ledger.set_record_legal_hold($1, 'ap_inbox_files', $2, true, $3, NULL)`,
        [live.tenantId, apf.rows[0]!.id, live.ownerId]
      );
      await expectSqlReject(
        c,
        `UPDATE ledger.ap_inbox_files SET legal_hold = false WHERE id = $1`,
        [apf.rows[0]!.id],
        /permission denied|RETENTION_LEGAL_HOLD_IMMUTABLE/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `SELECT ledger.set_record_legal_hold($1, 'ap_inbox_files', $2, false, $3, NULL)`,
        [live.tenantId, apf.rows[0]!.id, live.ownerId],
        /RETENTION_LEGAL_HOLD_TOKEN_REQUIRED/,
        '42501'
      );
      const liftTok = await issueApprovalToken(c, live.tenantId, 'LIFT_LEGAL_HOLD', live.ownerId, apf.rows[0]!.id);
      await c.query(
        `SELECT ledger.set_record_legal_hold($1, 'ap_inbox_files', $2, false, $3, $4)`,
        [live.tenantId, apf.rows[0]!.id, live.ownerId, liftTok]
      );
      const lhAfter = await c.query<{ legal_hold: boolean }>(
        `SELECT legal_hold FROM ledger.ap_inbox_files WHERE id = $1`,
        [apf.rows[0]!.id]
      );
      expect(lhAfter.rows[0]!.legal_hold).toBe(false);
    });

    // REG-03 Round 4: Authoritative verification via dedicated il_erp_sig_verifier role + cryptographic file-hash & CA-pin binding!
    let apFileIdForSig = '';
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const r = await c.query<{ id: string }>(
        `SELECT id FROM ledger.ap_inbox_files WHERE tenant_id = $1 AND file_sha256 = $2`,
        [live.tenantId, signedEnv.pdfSha256]
      );
      apFileIdForSig = r.rows[0]!.id;
    });

    await withRing2RoleTx(COMP_DB, 'il_erp_sig_verifier', live.tenantId, async (vc) => {
      // Mismatched verifiedFileSha256Hex -> AP_SIG_FILE_HASH_MISMATCH!
      await expectSqlReject(
        vc,
        `SELECT ledger.record_ap_inbox_signature_verification($1, $2, $3::jsonb, $4)`,
        [
          live.tenantId,
          apFileIdForSig,
          JSON.stringify({ ...okRes.evidenceJson, verifiedFileSha256Hex: '0'.repeat(64) }),
          live.ownerId,
        ],
        /AP_SIG_FILE_HASH_MISMATCH/,
        '23514'
      );

      // Missing cryptographic caPinSha256/cmsDigestHex -> AP_SIG_CRYPTO_EVIDENCE_INCOMPLETE!
      await expectSqlReject(
        vc,
        `SELECT ledger.record_ap_inbox_signature_verification($1, $2, $3::jsonb, $4)`,
        [
          live.tenantId,
          apFileIdForSig,
          JSON.stringify({
            hasSignature: true,
            byteRangeHashValid: true,
            revoked: false,
            tsaTimeWithinCertValidity: true,
            caChainValid: true,
            tsaSignatureValid: true,
            isQualifiedQcStatement: true,
            verifiedFileSha256Hex: signedEnv.pdfSha256.toString('hex'),
          }),
          live.ownerId,
        ],
        /AP_SIG_CRYPTO_EVIDENCE_INCOMPLETE/,
        '23514'
      );

      // LIVE tenant MUST reject synthetic test CA root (REG-03 Round 5 fail-closed!)
      await expect(
        verifyAndRecordApInboxSignature(vc, {
          tenantId: live.tenantId,
          apInboxFileId: apFileIdForSig,
          pdfBytes: signedEnv.signedPdfBytes,
          trustStore,
          actorUserId: live.ownerId,
        })
      ).rejects.toThrow(/SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION/);

      // Forged { isProductionPinned: true } trust store MUST be rejected in LIVE (REG-03 Round 6 fail-closed!)
      const forgedStore = {
        ...trustStore,
        trustedCaRoots: trustStore.trustedCaRoots.map((r) => ({ ...r, isSyntheticTestAnchor: false })),
        isProductionPinned: true,
      };
      expect(() => verifySignedPdf(signedEnv.signedPdfBytes, forgedStore, { tenantEnvironment: 'LIVE' })).toThrow(
        /SIGNING_PRODUCTION_TRUST_STORE_UNPINNED/
      );

      // Unpinned CA SPKI in LIVE tenant MUST fail closed even when qualified_ca_spki_pins is empty!
      const sbxVerify = verifySignedPdf(signedEnv.signedPdfBytes, trustStore, { tenantEnvironment: 'SANDBOX' });
      expect(sbxVerify.status).toBe('VALID_QUALIFIED');
      await expectSqlReject(
        vc,
        `SELECT ledger.record_ap_inbox_signature_verification($1, $2, $3::jsonb, $4)`,
        [live.tenantId, apFileIdForSig, JSON.stringify(sbxVerify.evidenceJson), live.ownerId],
        /AP_SIG_UNPINNED_CA_SPKI/,
        '23514'
      );

      // Register active PRODUCTION CA SPKI pin via il_erp_vendor_admin -> record_ap_inbox_signature_verification now SUCCEEDS!
      await withRing2RoleTx(COMP_DB, 'il_erp_vendor_admin', live.tenantId, async (va) => {
        await va.query(
          `SELECT ledger.register_qualified_ca_spki_pin($1, 'Pinned Test CA 03', '0.4.0.194112.1.2', 'PRODUCTION', true)`,
          [String(sbxVerify.evidenceJson.caPinSha256)]
        );
      });
      const recRes = await vc.query<{ status: string }>(
        `SELECT ledger.record_ap_inbox_signature_verification($1, $2, $3::jsonb, $4) AS status`,
        [live.tenantId, apFileIdForSig, JSON.stringify(sbxVerify.evidenceJson), live.ownerId]
      );
      expect(recRes.rows[0]!.status).toBe('VALID_QUALIFIED');

      const readback = await vc.query<{ supplier_sig_verify_status: string }>(
        `SELECT supplier_sig_verify_status FROM ledger.ap_inbox_files WHERE id = $1`,
        [apFileIdForSig]
      );
      expect(readback.rows[0]!.supplier_sig_verify_status).toBe('VALID_QUALIFIED');
    });
  });

  // ==========================================================================
  // REG-04: Visible 'מסמך סרוק' PDF pages, dual PAdES signatures, posted doc link, REAL s.131 annual return & SAME tax_year check
  // ==========================================================================
  it('REG-04: stamps visible scanned watermark inside %PDF-1.7, chains dual qualified PAdES signatures, enforces posted doc link & same-year s.131/856 paper destruction gates', async () => {
    const ca = createIsraeliCaTrustAnchor();
    const trustStore = createTrustStoreFromCa(ca);
    const c1 = issueQualifiedCertificate(ca, {
      serialNumber: 'SCANNER-Q-101',
      subjectVatId: '200000019',
      level: 'CERTIFIED_PADES',
      validFrom: new Date('2025-01-01T00:00:00Z'),
      validTo: new Date('2028-12-31T23:59:59Z'),
    });
    const c2 = issueQualifiedCertificate(ca, {
      serialNumber: 'REVIEWER-Q-102',
      subjectVatId: '300000026',
      level: 'CERTIFIED_PADES',
      validFrom: new Date('2025-01-01T00:00:00Z'),
      validTo: new Date('2028-12-31T23:59:59Z'),
    });
    const cSamePerson = issueQualifiedCertificate(ca, {
      serialNumber: 'SCANNER-ALT-Q-104',
      subjectVatId: '200000019',
      level: 'CERTIFIED_PADES',
      validFrom: new Date('2025-01-01T00:00:00Z'),
      validTo: new Date('2028-12-31T23:59:59Z'),
    });
    const cSecure = issueQualifiedCertificate(ca, {
      serialNumber: 'SEC-NOT-QUAL-103',
      subjectVatId: '200000019',
      level: 'SECURE_PADES',
      validFrom: new Date('2025-01-01T00:00:00Z'),
      validTo: new Date('2028-12-31T23:59:59Z'),
    });

    const rawPdf = renderStatutoryReport(
      {
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        periodLabel: '2026',
        outputNature: 'סריקת חשבונית נייר',
        generatedAtIso: '2026-06-15T10:00:00Z',
      },
      ['שדה', 'ערך'],
      [['חשבונית ספק', '400.00']]
    ).pdfBytes;

    // Same user blocked; non-qualified cert blocked
    expect(() =>
      buildDualQualifiedScannedArchive({
        rawScanBytes: rawPdf,
        scannerUserId: live.ownerId,
        scannerCert: c1,
        reviewerUserId: live.ownerId,
        reviewerCert: c2,
        caTrustAnchor: ca,
        trustStore,
      })
    ).toThrow(/ANNEX_F_DUAL_SIGNER_VIOLATION/);

    expect(() =>
      buildDualQualifiedScannedArchive({
        rawScanBytes: rawPdf,
        scannerUserId: live.ownerId,
        scannerCert: cSecure,
        reviewerUserId: REVIEWER_USER_ID,
        reviewerCert: c2,
        caTrustAnchor: ca,
        trustStore,
      })
    ).toThrow(/ANNEX_F_QUALIFIED_CERT_REQUIRED/);

    // Same natural person with two accounts & two certs -> ANNEX_F_SAME_PERSON_DUAL_SIGN_FORBIDDEN!
    expect(() =>
      buildDualQualifiedScannedArchive({
        rawScanBytes: rawPdf,
        scannerUserId: live.ownerId,
        scannerCert: c1,
        reviewerUserId: REVIEWER_USER_ID,
        reviewerCert: cSamePerson,
        caTrustAnchor: ca,
        trustStore,
      })
    ).toThrow(/ANNEX_F_SAME_PERSON_DUAL_SIGN_FORBIDDEN/);

    // Distinct qualified signers on real %PDF-1.7
    const dual = buildDualQualifiedScannedArchive({
      rawScanBytes: rawPdf,
      scannerUserId: live.ownerId,
      scannerCert: c1,
      reviewerUserId: REVIEWER_USER_ID,
      reviewerCert: c2,
      caTrustAnchor: ca,
      trustStore,
    });

    // Starts with %PDF-1.7 (NEVER raw comment before header!)
    expect(dual.watermarkedBytes.subarray(0, 8).toString('latin1')).toBe('%PDF-1.7');
    expect(dual.dualSignedPdfBytes.subarray(0, 8).toString('latin1')).toBe('%PDF-1.7');
    expect(dual.watermarkedBytes.toString('utf8')).toContain('מסמך סרוק');

    // BOTH chained signatures verify VALID_QUALIFIED via verifyAllPdfSignatures()
    const allSigs = verifyAllPdfSignatures(dual.dualSignedPdfBytes, trustStore, {
      requireElectronicLegend: false,
    });
    expect(allSigs).toHaveLength(2);
    expect(allSigs[0]!.valid).toBe(true);
    expect(allSigs[0]!.status).toBe('VALID_QUALIFIED');
    expect(allSigs[0]!.derivedLevel).toBe('CERTIFIED_PADES');
    expect(allSigs[1]!.valid).toBe(true);
    expect(allSigs[1]!.status).toBe('VALID_QUALIFIED');
    expect(allSigs[1]!.derivedLevel).toBe('CERTIFIED_PADES');

    // REG-04 Round 4: Faithful PNG image-to-PDF rendering (/XObject /Image) + fail-closed rejection of unrenderable binary!
    expect(() =>
      buildDualQualifiedScannedArchive({
        rawScanBytes: Buffer.from('UNSUPPORTED_RAW_GARBAGE_BYTES_0123456789'),
        scannerUserId: live.ownerId,
        scannerCert: c1,
        reviewerUserId: REVIEWER_USER_ID,
        reviewerCert: c2,
        caTrustAnchor: ca,
        trustStore,
      })
    ).toThrow(/ANNEX_F_UNRENDERABLE_SOURCE_FORMAT/);

    // Minimal valid 2x2 RGB PNG image -> faithfully rendered as visible /XObject /Image page with 'מסמך סרוק'!
    const { deflateSync } = await import('node:zlib');
    const crc32Png = (buf: Buffer): number => {
      let crc = 0xffffffff;
      for (let i = 0; i < buf.length; i++) {
        crc ^= buf[i]!;
        for (let b = 0; b < 8; b++) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
      }
      return (crc ^ 0xffffffff) >>> 0;
    };
    const pngChunk = (type: string, data: Buffer): Buffer => {
      const len = Buffer.alloc(4);
      len.writeUInt32BE(data.length, 0);
      const tBuf = Buffer.from(type, 'ascii');
      const crc = Buffer.alloc(4);
      crc.writeUInt32BE(crc32Png(Buffer.concat([tBuf, data])), 0);
      return Buffer.concat([len, tBuf, data, crc]);
    };
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(2, 0);
    ihdr.writeUInt32BE(2, 4);
    ihdr[8] = 8; // 8-bit
    ihdr[9] = 2; // RGB
    const rawScanlines = Buffer.from([0, 220, 20, 60, 20, 60, 220, 0, 20, 180, 60, 240, 200, 10]);
    const validPng = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      pngChunk('IHDR', ihdr),
      pngChunk('IDAT', deflateSync(rawScanlines)),
      pngChunk('IEND', Buffer.alloc(0)),
    ]);
    const pngDual = buildDualQualifiedScannedArchive({
      rawScanBytes: validPng,
      scannerUserId: live.ownerId,
      scannerCert: c1,
      reviewerUserId: REVIEWER_USER_ID,
      reviewerCert: c2,
      caTrustAnchor: ca,
      trustStore,
    });
    const pngPdfLatin = pngDual.watermarkedBytes.toString('latin1');
    expect(pngPdfLatin).toContain('/Subtype /Image');
    expect(pngPdfLatin).toContain('/Im1 Do');
    expect(pngDual.dualSignatureEvidenceJson.sourcePageCount).toBe(1);
    expect(pngDual.dualSignatureEvidenceJson.archivePageCount).toBe(1);

    // Seed Form 856 statutory exports for 2025 (prior year), 2026 partial (Jan-Jun -> MUST BE REJECTED!), and 2026 full year (Jan 1..Dec 31)
    let e856_2025 = '';
    let e856_2026_partial = '';
    let e856_2026 = '';
    await withAdminClient(async (ac) => {
      await ac.query(`SELECT set_config('app.tenant_id', $1, false)`, [live.tenantId]);
      const r25 = await ac.query<{ id: string }>(
        `INSERT INTO ledger.statutory_exports (
           tenant_id, export_type, primary_id_15, period_from, period_to, registered_edition, build_id,
           record_counts, summary_totals, file_sha256_map, audit_chain_head_hash,
           transmission_status, submission_receipt_ref, submitted_at, exported_by
         ) VALUES ($1,'FORM_856','222222222222225','2025-01-01','2025-12-31','v1.4','b1','{}','{}','{}',$2,'TRANSMITTED','RCPT-856-2025',now(),$3)
         RETURNING id`,
        [live.tenantId, crypto.randomBytes(32), live.ownerId]
      );
      const r26Partial = await ac.query<{ id: string }>(
        `INSERT INTO ledger.statutory_exports (
           tenant_id, export_type, primary_id_15, period_from, period_to, registered_edition, build_id,
           record_counts, summary_totals, file_sha256_map, audit_chain_head_hash,
           transmission_status, submission_receipt_ref, submitted_at, exported_by
         ) VALUES ($1,'FORM_856','222222222222227','2026-01-01','2026-06-30','v1.4','b1','{}','{}','{}',$2,'TRANSMITTED','RCPT-856-2026-H1',now(),$3)
         RETURNING id`,
        [live.tenantId, crypto.randomBytes(32), live.ownerId]
      );
      const r26 = await ac.query<{ id: string }>(
        `INSERT INTO ledger.statutory_exports (
           tenant_id, export_type, primary_id_15, period_from, period_to, registered_edition, build_id,
           record_counts, summary_totals, file_sha256_map, audit_chain_head_hash,
           transmission_status, submission_receipt_ref, submitted_at, exported_by
         ) VALUES ($1,'FORM_856','222222222222226','2026-01-01','2026-12-31','v1.4','b1','{}','{}','{}',$2,'TRANSMITTED','RCPT-856-2026',now(),$3)
         RETURNING id`,
        [live.tenantId, crypto.randomBytes(32), live.ownerId]
      );
      e856_2025 = r25.rows[0]!.id;
      e856_2026_partial = r26Partial.rows[0]!.id;
      e856_2026 = r26.rows[0]!.id;
    });

    let apFileId = '';
    let draft700Id = '';
    let booked700Id = '';
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const apFile = await c.query<{ id: string }>(
        `INSERT INTO ledger.ap_inbox_files (
           tenant_id, environment, source_channel, file_sha256, quarantine_uri, is_scanned_paper, uploaded_by
         ) VALUES ($1,'LIVE','MANUAL_UPLOAD',$2,'s3://q/paper-scan-1.pdf',true,$3)
         RETURNING id`,
        [live.tenantId, crypto.createHash('sha256').update(rawPdf).digest(), live.ownerId]
      );
      apFileId = apFile.rows[0]!.id;

      // Create DRAFT 700 (unposted) & FINALIZED 700 (booked)
      const draft700 = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, supplier_id, supplier_doc_no, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'700','DRAFT',$2,'SUP-DRAFT-700','2026-06-15','2026-06-15','2026-06-15',$3,
                   100000,0,0,100000,18000,118000,$4)
         RETURNING id`,
        [live.tenantId, live.suppliers.local1, live.periods2026[6]!, live.ownerId]
      );
      draft700Id = draft700.rows[0]!.id;
      const booked700 = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, supplier_id, supplier_doc_no, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'700','DRAFT',$2,'SUP-BOOKED-700','2026-06-15','2026-06-15','2026-06-15',$3,
                   100000,0,0,100000,18000,118000,$4)
         RETURNING id`,
        [live.tenantId, live.suppliers.local1, live.periods2026[6]!, live.ownerId]
      );
      booked700Id = booked700.rows[0]!.id;
      await c.query(
        `INSERT INTO ledger.document_lines (
           tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
           vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
         ) VALUES ($1,$2,1,'2','הוצאה סרוקה',10000,1000000000,0,100000,$3,1800,18000)`,
        [live.tenantId, booked700Id, live.vatRules.input18Full]
      );
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        booked700Id,
        live.ownerId,
      ]);

      // Direct INSERT AND RPC calls on scanned_document_archives by il_erp_tier3_post -> 42501 permission denied!
      await expectSqlReject(
        c,
        `INSERT INTO ledger.scanned_document_archives (
           tenant_id, ap_inbox_file_id, linked_document_id, tax_year, watermarked_storage_uri,
           watermarked_sha256, scanner_user_id, scanner_qualified_sig_ref, status
         ) VALUES ($1,$2,$3,2026,'s3://worm/direct.pdf',$4,$5,'SIG-DIRECT','PENDING_SECOND_REVIEW')`,
        [live.tenantId, apFileId, booked700Id, dual.watermarkedSha256, live.ownerId],
        /permission denied/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `SELECT ledger.create_scanned_document_archive($1,$2,$3,2026::smallint,'מסמך סרוק','s3://worm/scan-1.pdf',$4,$5,'SIG-SCAN-1',$6::jsonb)`,
        [
          live.tenantId,
          apFileId,
          booked700Id,
          dual.watermarkedSha256,
          live.ownerId,
          JSON.stringify(dual.scannerVerification.evidenceJson),
        ],
        /permission denied/i,
        '42501'
      );
    });

    // Dedicated il_erp_sig_verifier executes scanner archive + dual-review + provider-verified WORM Object Lock COMPLIANCE confirmation!
    let scanId = '';
    const wormUri = 's3://worm/scan1-dual.pdf';
    const dualSignedSha256Hex = crypto.createHash('sha256').update(dual.dualSignedPdfBytes).digest('hex');
    expect(dual.reviewerVerification.evidenceJson.verifiedFileSha256Hex).toBe(dualSignedSha256Hex);
    expect(dual.reviewerVerification.evidenceJson.sourceArchiveSha256Hex).toBe(dual.watermarkedSha256.toString('hex'));

    // Local file:// URI strictly rejected by provider-verified WORM confirmation!
    expect(() =>
      confirmWormObjectLockFromProvider({
        wormStorageUri: 'file:///tmp/local-scan.pdf',
        watermarkedSha256Hex: dualSignedSha256Hex,
        providerProof: {
          provider: 'AWS_S3_IL_CENTRAL_1',
          providerRegionIl: 'il-central-1',
          versionId: 'v-il-0001',
          providerRequestId: 'req-il-0001',
          objectLockMode: 'COMPLIANCE',
          retainUntilDate: '2036-12-31',
          readbackSha256Hex: dualSignedSha256Hex,
        },
      })
    ).toThrow(/ANNEX_G_LOCAL_FILE_WORM_FORBIDDEN_IN_LIVE/);

    // REG-04 Round 8: Live provider readback verification (hashes exact returned PDF bytes + COMPLIANCE + Israeli region!)
    const validWormConfirm = await verifyAndConfirmWormObjectLockFromProvider({
      provider: 'AWS_S3_IL_CENTRAL_1',
      providerRegionIl: 'il-central-1',
      bucket: 'worm',
      key: 'scan1-dual.pdf',
      versionId: 'v-il-scan1-0001',
      wormStorageUri: wormUri,
      expectedDualSignedSha256Hex: dualSignedSha256Hex,
      requiredRetainUntilDate: '2036-12-31',
      transport: {
        async getObjectWithLock() {
          return {
            body: dual.dualSignedPdfBytes,
            objectLockMode: 'COMPLIANCE',
            retainUntilIso: '2036-12-31T23:59:59Z',
            versionId: 'v-il-scan1-0001',
            providerRequestId: 's3-il-req-987654',
            etag: 'etag-scan1-0001',
          };
        },
      },
    });
    expect(validWormConfirm.providerVerified).toBe(true);
    expect(validWormConfirm.readbackVerified).toBe(true);
    expect(validWormConfirm.readbackSha256Hex).toBe(dualSignedSha256Hex);

    // REG-04 Round 13 (G3): Fail-closed Israeli endpoint + region pinning on SigV4 WORM readback transport!
    expect(() =>
      createProductionSigV4WormReadbackTransport({
        provider: 'AWS_S3_IL_CENTRAL_1',
        regionIl: 'il-central-1',
        endpointUrl: 'https://s3.us-east-1.amazonaws.com',
        credentials: { accessKeyId: 'AKIAEXAMPLE', secretAccessKey: 'secret', region: 'il-central-1' },
      })
    ).toThrow(/REG05_ENDPOINT_HOST_NOT_PINNED_TO_IL/);
    expect(() =>
      createProductionSigV4WormReadbackTransport({
        provider: 'AWS_S3_IL_CENTRAL_1',
        regionIl: 'me-west1',
        endpointUrl: 'https://s3.il-central-1.amazonaws.com',
        credentials: { accessKeyId: 'AKIAEXAMPLE', secretAccessKey: 'secret', region: 'me-west1' },
      })
    ).toThrow(/ANNEX_G_WORM_PROVIDER_REGION_MISMATCH/);
    expect(() =>
      createProductionSigV4WormReadbackTransport({
        provider: 'AWS_S3_IL_CENTRAL_1',
        regionIl: 'il-central-1',
        endpointUrl: 'https://s3.il-central-1.amazonaws.com',
        credentials: { accessKeyId: 'AKIAEXAMPLE', secretAccessKey: 'secret', region: 'us-east-1' },
      })
    ).toThrow(/ANNEX_G_WORM_SIGV4_REGION_MISMATCH/);
    const ilReadbackTransport = createProductionSigV4WormReadbackTransport({
      provider: 'AWS_S3_IL_CENTRAL_1',
      regionIl: 'il-central-1',
      endpointUrl: 'https://s3.il-central-1.amazonaws.com',
      credentials: { accessKeyId: 'AKIAEXAMPLE', secretAccessKey: 'secret', region: 'il-central-1' },
    });
    expect(typeof ilReadbackTransport.getObjectWithLock).toBe('function');

    // REG-04 Round 13 (G4): Sealed wormStorageUri MUST match exact readback (provider, bucket, key)!
    await expect(
      verifyAndConfirmWormObjectLockFromProvider({
        provider: 'AWS_S3_IL_CENTRAL_1',
        providerRegionIl: 'il-central-1',
        bucket: 'worm',
        key: 'scan1-dual.pdf',
        versionId: 'v-il-scan1-0001',
        wormStorageUri: 's3://different-bucket/other-file.pdf',
        expectedDualSignedSha256Hex: dualSignedSha256Hex,
        requiredRetainUntilDate: '2036-12-31',
        transport: {
          async getObjectWithLock() {
            return {
              body: dual.dualSignedPdfBytes,
              objectLockMode: 'COMPLIANCE',
              retainUntilIso: '2036-12-31T23:59:59Z',
              versionId: 'v-il-scan1-0001',
              providerRequestId: 's3-il-req-987654',
            };
          },
        },
      })
    ).rejects.toThrow(/ANNEX_G_WORM_URI_MISMATCH/);
    expect(
      assertWormStorageUriMatchesReadbackCoordinates({
        provider: 'AZURE_IMMUTABLE_ISRAELCENTRAL',
        providerRegionIl: 'israelcentral',
        bucket: 'worm-il',
        key: 'scan1-dual.pdf',
        wormStorageUri: 'https://ilwormvault01.blob.core.windows.net/worm-il/scan1-dual.pdf',
      })
    ).toBe('https://ilwormvault01.blob.core.windows.net/worm-il/scan1-dual.pdf');

    // Verify all 3 Israeli WORM providers (AWS, GCP, Azure) share one unified provider ID across TS & SQL!
    for (const [prov, reg, provUri] of [
      ['AWS_S3_IL_CENTRAL_1', 'il-central-1', 's3://worm-il-bucket/doc.pdf'],
      ['GCP_GCS_ME_WEST1', 'me-west1', 'gs://worm-il-bucket/doc.pdf'],
      ['AZURE_IMMUTABLE_ISRAELCENTRAL', 'israelcentral', 'https://ilwormvault01.blob.core.windows.net/worm-il-bucket/doc.pdf'],
    ] as const) {
      const cProv = confirmWormObjectLockFromProvider({
        wormStorageUri: provUri,
        watermarkedSha256Hex: dualSignedSha256Hex,
        providerProof: {
          provider: prov,
          providerRegionIl: reg,
          versionId: `ver-${prov}`,
          providerRequestId: `req-${prov}`,
          objectLockMode: 'COMPLIANCE',
          retainUntilDate: '2036-12-31',
          readbackSha256Hex: dualSignedSha256Hex,
        },
      });
      expect(cProv.provider).toBe(prov);
      expect(cProv.providerRegionIl).toBe(reg);
    }

    // Register active PRODUCTION CA SPKI pin + Guard WORM HMAC secret + trusted user national_ids via guard RPC (NEVER direct UPDATE)!
    const wormHmacKey = crypto.randomBytes(32);
    await withRing2RoleTx(COMP_DB, 'il_erp_vendor_admin', live.tenantId, async (va) => {
      await va.query(
        `SELECT ledger.register_qualified_ca_spki_pin($1, 'Pinned Test CA 04', '0.4.0.194112.1.2', 'PRODUCTION', true)`,
        [String(dual.scannerVerification.evidenceJson.caPinSha256)]
      );
      await va.query(`SELECT ledger.set_worm_verifier_hmac_key($1)`, [wormHmacKey]);
      await va.query(`SELECT ledger.set_user_verified_national_id($1, $2, '200000019', $2)`, [live.tenantId, live.ownerId]);
      await va.query(`SELECT ledger.set_user_verified_national_id($1, $2, '300000026', $3)`, [live.tenantId, REVIEWER_USER_ID, live.ownerId]);
    });

    // Verify il_erp_tier3_post CANNOT rewrite ledger.users.national_id directly!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      await expectSqlReject(
        c,
        `UPDATE ledger.users SET national_id = '999999999' WHERE id = $1`,
        [live.ownerId],
        /USERS_NATIONAL_ID_GUARD_ONLY/,
        '42501'
      );
    });

    await withRing2RoleTx(COMP_DB, 'il_erp_sig_verifier', live.tenantId, async (vc) => {
      // create_scanned_document_archive linked to DRAFT (unposted) 700 -> ANNEX_F_DOC_NOT_BOOKED!
      await expectSqlReject(
        vc,
        `SELECT ledger.create_scanned_document_archive($1,$2,$3,2026::smallint,'מסמך סרוק','s3://worm/scan-1.pdf',$4,$5,'SIG-SCAN-1',$6::jsonb)`,
        [
          live.tenantId,
          apFileId,
          draft700Id,
          dual.watermarkedSha256,
          live.ownerId,
          JSON.stringify(dual.scannerVerification.evidenceJson),
        ],
        /ANNEX_F_DOC_NOT_BOOKED/
      );

      // REG-04 Round 3: Wrong tax_year (2025) for 2026 FINALIZED 700 -> ANNEX_F_TAX_YEAR_MISMATCH!
      await expectSqlReject(
        vc,
        `SELECT ledger.create_scanned_document_archive($1,$2,$3,2025::smallint,'מסמך סרוק','s3://worm/scan-bad-yr.pdf',$4,$5,'SIG-SCAN-BAD',$6::jsonb)`,
        [
          live.tenantId,
          apFileId,
          booked700Id,
          dual.watermarkedSha256,
          live.ownerId,
          JSON.stringify(dual.scannerVerification.evidenceJson),
        ],
        /ANNEX_F_TAX_YEAR_MISMATCH/,
        '23514'
      );

      // REG-04 Round 4: Mismatched verifiedFileSha256Hex -> ANNEX_F_SCANNER_HASH_MISMATCH!
      await expectSqlReject(
        vc,
        `SELECT ledger.create_scanned_document_archive($1,$2,$3,2026::smallint,'מסמך סרוק','s3://worm/scan-bad-hash.pdf',$4,$5,'SIG-SCAN-HASH',$6::jsonb)`,
        [
          live.tenantId,
          apFileId,
          booked700Id,
          dual.watermarkedSha256,
          live.ownerId,
          JSON.stringify({ ...dual.scannerVerification.evidenceJson, verifiedFileSha256Hex: 'f'.repeat(64) }),
        ],
        /ANNEX_F_SCANNER_HASH_MISMATCH/,
        '23514'
      );

      // create_scanned_document_archive linked to FINALIZED 700 -> SUCCEEDS!
      const scanRes = await vc.query<{ id: string }>(
        `SELECT ledger.create_scanned_document_archive($1,$2,$3,2026::smallint,'מסמך סרוק','s3://worm/scan-1.pdf',$4,$5,'SIG-SCAN-1',$6::jsonb) AS id`,
        [
          live.tenantId,
          apFileId,
          booked700Id,
          dual.watermarkedSha256,
          live.ownerId,
          JSON.stringify(dual.scannerVerification.evidenceJson),
        ]
      );
      scanId = scanRes.rows[0]!.id;

      // Same reviewer as scanner -> ANNEX_F_DUAL_SIGNER_VIOLATION!
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV',$4::jsonb,$5,'2026-12-31'::date,$6::jsonb)`,
        [live.tenantId, scanId, live.ownerId, JSON.stringify(dual.reviewerVerification.evidenceJson), wormUri, JSON.stringify(validWormConfirm)],
        /ANNEX_F_DUAL_SIGNER_VIOLATION/
      );

      // REG-04 Round 3: Caller-supplied past p_fy_end_date ('2000-12-31') -> ANNEX_G_INVALID_FY_END_DATE!
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV-PAST',$4::jsonb,$5,'2000-12-31'::date,$6::jsonb)`,
        [live.tenantId, scanId, REVIEWER_USER_ID, JSON.stringify(dual.reviewerVerification.evidenceJson), wormUri, JSON.stringify(validWormConfirm)],
        /ANNEX_G_INVALID_FY_END_DATE/,
        '23514'
      );

      // REG-04 Round 4: Missing WORM Object Lock confirmation -> ANNEX_F_WORM_LOCK_CONFIRMATION_REQUIRED!
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV-NOWORM',$4::jsonb,$5,'2026-12-31'::date,NULL)`,
        [live.tenantId, scanId, REVIEWER_USER_ID, JSON.stringify(dual.reviewerVerification.evidenceJson), wormUri],
        /ANNEX_F_WORM_LOCK_CONFIRMATION_REQUIRED/,
        '23514'
      );

      // REG-04 Round 7: Replaying scanner's own signature evidence as second reviewer MUST be rejected (ANNEX_F_SAME_SIGNATURE_REPLAY)!
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV-REPLAY',$4::jsonb,$5,'2026-12-31'::date,$6::jsonb)`,
        [live.tenantId, scanId, REVIEWER_USER_ID, JSON.stringify(dual.scannerVerification.evidenceJson), wormUri, JSON.stringify(validWormConfirm)],
        /ANNEX_F_SAME_PERSON_DUAL_SIGN_FORBIDDEN|ANNEX_F_SAME_SIGNATURE_REPLAY/,
        '42501'
      );

      // REG-04 Round 4: GOVERNANCE WORM mode (not COMPLIANCE) -> ANNEX_F_WORM_COMPLIANCE_MODE_REQUIRED!
      const govWorm = buildWormObjectLockConfirmation(wormUri, dualSignedSha256Hex, '2036-12-31', 'GOVERNANCE');
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV-GOV',$4::jsonb,$5,'2026-12-31'::date,$6::jsonb)`,
        [live.tenantId, scanId, REVIEWER_USER_ID, JSON.stringify(dual.reviewerVerification.evidenceJson), wormUri, JSON.stringify(govWorm)],
        /ANNEX_F_WORM_COMPLIANCE_MODE_REQUIRED/,
        '23514'
      );

      // REG-04 Round 6: Unverified sandbox WORM confirmation (providerVerified=false) MUST be rejected in LIVE!
      const unverifiedWorm = buildWormObjectLockConfirmation(wormUri, dualSignedSha256Hex, '2036-12-31', 'COMPLIANCE');
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV-UNVER',$4::jsonb,$5,'2026-12-31'::date,$6::jsonb)`,
        [live.tenantId, scanId, REVIEWER_USER_ID, JSON.stringify(dual.reviewerVerification.evidenceJson), wormUri, JSON.stringify(unverifiedWorm)],
        /ANNEX_F_WORM_PROVIDER_PROOF_REQUIRED/,
        '23514'
      );

      // Mismatched Israeli provider->region pairing rejected in TS before DB!
      expect(() =>
        confirmWormObjectLockFromProvider({
          wormStorageUri: wormUri,
          watermarkedSha256Hex: dualSignedSha256Hex,
          providerProof: {
            provider: 'AWS_S3_IL_CENTRAL_1',
            providerRegionIl: 'me-west1',
            versionId: 'v-il-mismatch',
            providerRequestId: 'req-il-mismatch',
            objectLockMode: 'COMPLIANCE',
            retainUntilDate: '2036-12-31',
            readbackSha256Hex: dualSignedSha256Hex,
          },
        })
      ).toThrow(/ANNEX_G_WORM_PROVIDER_REGION_MISMATCH/);

      // Seal validWormConfirm with guard-keyed HMAC bound to ALL 12 fields (tenant, archive, provider, region, requestId, COMPLIANCE, URI, versionId, dualHash, readbackHash, retainUntilDate, confirmationDigestHex)!
      validWormConfirm.confirmationHmacHex = computeWormConfirmationHmacHex({
        tenantId: live.tenantId,
        archiveId: scanId,
        provider: 'AWS_S3_IL_CENTRAL_1',
        providerRegionIl: 'il-central-1',
        providerRequestId: validWormConfirm.providerRequestId!,
        lockMode: 'COMPLIANCE',
        wormStorageUri: validWormConfirm.wormStorageUri,
        versionId: validWormConfirm.versionId!,
        dualSignedSha256Hex,
        readbackSha256Hex: validWormConfirm.readbackSha256Hex!,
        retainUntilDate: validWormConfirm.retainUntilDate,
        confirmationDigestHex: validWormConfirm.confirmationDigestHex!,
        hmacKey: wormHmacKey,
      });

      // Missing/invalid HMAC in LIVE -> ANNEX_F_WORM_HMAC_INVALID!
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV-BADHMAC',$4::jsonb,$5,'2026-12-31'::date,$6::jsonb)`,
        [live.tenantId, scanId, REVIEWER_USER_ID, JSON.stringify(dual.reviewerVerification.evidenceJson), wormUri, JSON.stringify({ ...validWormConfirm, confirmationHmacHex: '0'.repeat(64) })],
        /ANNEX_F_WORM_HMAC_INVALID/,
        '42501'
      );

      // REG-04 Round 12: Mismatched provider->region pairing rejected in SQL (ANNEX_F_WORM_PROVIDER_REGION_MISMATCH)!
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV-BADREG',$4::jsonb,$5,'2026-12-31'::date,$6::jsonb)`,
        [
          live.tenantId,
          scanId,
          REVIEWER_USER_ID,
          JSON.stringify(dual.reviewerVerification.evidenceJson),
          wormUri,
          JSON.stringify({ ...validWormConfirm, providerRegionIl: 'me-west1' }),
        ],
        /ANNEX_F_WORM_PROVIDER_REGION_MISMATCH/,
        '23514'
      );

      // REG-04 Round 12: Reusing valid AWS HMAC after mutating provider+region+digest to GCP MUST fail guard HMAC verification!
      const gcpMutatedDigest = crypto
        .createHash('sha256')
        .update(
          `GCP_GCS_ME_WEST1|me-west1|${validWormConfirm.wormStorageUri}|${validWormConfirm.versionId}|${validWormConfirm.providerRequestId}|${dualSignedSha256Hex}|${validWormConfirm.retainUntilDate}|COMPLIANCE|${validWormConfirm.confirmedAtIso}`
        )
        .digest('hex');
      const gcpMutatedConfirm = {
        ...validWormConfirm,
        provider: 'GCP_GCS_ME_WEST1',
        providerRegionIl: 'me-west1',
        confirmationDigestHex: gcpMutatedDigest,
        confirmationHmacHex: validWormConfirm.confirmationHmacHex,
      };
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV-SWAPPROV',$4::jsonb,$5,'2026-12-31'::date,$6::jsonb)`,
        [
          live.tenantId,
          scanId,
          REVIEWER_USER_ID,
          JSON.stringify(dual.reviewerVerification.evidenceJson),
          wormUri,
          JSON.stringify(gcpMutatedConfirm),
        ],
        /ANNEX_F_WORM_HMAC_INVALID/,
        '42501'
      );

      // REG-04 Round 4: Too-short WORM retention date -> ANNEX_F_WORM_RETENTION_TOO_SHORT!
      const shortWorm = confirmWormObjectLockFromProvider({
        wormStorageUri: wormUri,
        watermarkedSha256Hex: dualSignedSha256Hex,
        providerProof: {
          provider: 'AWS_S3_IL_CENTRAL_1',
          providerRegionIl: 'il-central-1',
          versionId: 'v-il-short-0001',
          providerRequestId: 's3-il-req-short',
          objectLockMode: 'COMPLIANCE',
          retainUntilDate: '2027-12-31',
          readbackSha256Hex: dualSignedSha256Hex,
        },
      });
      shortWorm.confirmationHmacHex = computeWormConfirmationHmacHex({
        tenantId: live.tenantId,
        archiveId: scanId,
        provider: 'AWS_S3_IL_CENTRAL_1',
        providerRegionIl: 'il-central-1',
        providerRequestId: shortWorm.providerRequestId!,
        lockMode: 'COMPLIANCE',
        wormStorageUri: shortWorm.wormStorageUri,
        versionId: shortWorm.versionId!,
        dualSignedSha256Hex,
        readbackSha256Hex: shortWorm.readbackSha256Hex!,
        retainUntilDate: shortWorm.retainUntilDate,
        confirmationDigestHex: shortWorm.confirmationDigestHex!,
        hmacKey: wormHmacKey,
      });
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV-SHORT',$4::jsonb,$5,'2026-12-31'::date,$6::jsonb)`,
        [live.tenantId, scanId, REVIEWER_USER_ID, JSON.stringify(dual.reviewerVerification.evidenceJson), wormUri, JSON.stringify(shortWorm)],
        /ANNEX_F_WORM_RETENTION_TOO_SHORT/,
        '23514'
      );

      // Distinct reviewer + valid COMPLIANCE WORM Object Lock confirmation -> VERIFIED_DUAL_SIGNED!
      await vc.query(
        `SELECT ledger.record_scanned_document_review($1,$2,$3,'SIG-REV-2',$4::jsonb,$5,'2026-12-31'::date,$6::jsonb)`,
        [live.tenantId, scanId, REVIEWER_USER_ID, JSON.stringify(dual.reviewerVerification.evidenceJson), wormUri, JSON.stringify(validWormConfirm)]
      );
      const verifiedScan = await vc.query<{ status: string; tech_migration_hash_verified_at: string | null }>(
        `SELECT status, tech_migration_hash_verified_at FROM ledger.scanned_document_archives WHERE id = $1`,
        [scanId]
      );
      expect(verifiedScan.rows[0]!.status).toBe('VERIFIED_DUAL_SIGNED');
      expect(verifiedScan.rows[0]!.tech_migration_hash_verified_at).toBeNull();

      // REG-04 Round 13 (G5): Annex G Technology-Migration Fidelity Re-Verification (TS readback + SQL guard RPC + append-only log)!
      await expect(
        verifyAndConfirmMigratedWormArchive({
          tenantId: live.tenantId,
          archiveId: scanId,
          provider: 'GCP_GCS_ME_WEST1',
          providerRegionIl: 'me-west1',
          bucket: 'il-mig-worm',
          key: 'scan1-mig.pdf',
          versionId: 'v-gcp-mig-0001',
          migratedWormUri: 'gs://il-mig-worm/scan1-mig.pdf',
          expectedDualSignedSha256Hex: dualSignedSha256Hex,
          requiredRetainUntilDate: '2036-12-31',
          hmacKey: wormHmacKey,
          transport: {
            async getObjectWithLock() {
              return {
                body: Buffer.from('corrupted-migrated-bytes'),
                objectLockMode: 'COMPLIANCE',
                retainUntilIso: '2036-12-31T23:59:59Z',
                versionId: 'v-gcp-mig-0001',
                providerRequestId: 'gcs-mig-req-bad',
              };
            },
          },
        })
      ).rejects.toThrow(/ANNEX_G_MIGRATION_HASH_MISMATCH/);

      const validMigration = await verifyAndConfirmMigratedWormArchive({
        tenantId: live.tenantId,
        archiveId: scanId,
        provider: 'GCP_GCS_ME_WEST1',
        providerRegionIl: 'me-west1',
        bucket: 'il-mig-worm',
        key: 'scan1-mig.pdf',
        versionId: 'v-gcp-mig-0001',
        migratedWormUri: 'gs://il-mig-worm/scan1-mig.pdf',
        expectedDualSignedSha256Hex: dualSignedSha256Hex,
        requiredRetainUntilDate: '2036-12-31',
        hmacKey: wormHmacKey,
        transport: {
          async getObjectWithLock() {
            return {
              body: dual.dualSignedPdfBytes,
              objectLockMode: 'COMPLIANCE',
              retainUntilIso: '2036-12-31T23:59:59Z',
              versionId: 'v-gcp-mig-0001',
              providerRequestId: 'gcs-mig-req-0001',
              etag: 'etag-mig-0001',
            };
          },
        },
      });
      expect(validMigration.verificationProof.migrationHmacHex).toBe(
        computeMigrationFidelityHmacHex({
          tenantId: live.tenantId,
          archiveId: scanId,
          provider: 'GCP_GCS_ME_WEST1',
          providerRegionIl: 'me-west1',
          providerRequestId: 'gcs-mig-req-0001',
          lockMode: 'COMPLIANCE',
          migratedWormUri: 'gs://il-mig-worm/scan1-mig.pdf',
          migratedVersionId: 'v-gcp-mig-0001',
          recomputedSha256Hex: dualSignedSha256Hex,
          retainUntilDate: '2036-12-31',
          hmacKey: wormHmacKey,
        })
      );

      // Mismatched hash in SQL -> ANNEX_G_MIGRATION_HASH_MISMATCH!
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_archive_migration_check($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)`,
        [
          live.tenantId,
          scanId,
          validMigration.provider,
          validMigration.providerRegionIl,
          validMigration.migratedWormUri,
          validMigration.migratedVersionId,
          crypto.randomBytes(32),
          'Storage generation migration AWS->GCP',
          REVIEWER_USER_ID,
          JSON.stringify(validMigration.verificationProof),
        ],
        /ANNEX_G_MIGRATION_HASH_MISMATCH/,
        '23514'
      );

      // Forged migration HMAC in LIVE -> ANNEX_G_MIGRATION_HMAC_INVALID!
      await expectSqlReject(
        vc,
        `SELECT ledger.record_scanned_archive_migration_check($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb)`,
        [
          live.tenantId,
          scanId,
          validMigration.provider,
          validMigration.providerRegionIl,
          validMigration.migratedWormUri,
          validMigration.migratedVersionId,
          validMigration.recomputedSha256,
          'Storage generation migration AWS->GCP',
          REVIEWER_USER_ID,
          JSON.stringify({ ...validMigration.verificationProof, migrationHmacHex: '0'.repeat(64) }),
        ],
        /ANNEX_G_MIGRATION_HMAC_INVALID/,
        '42501'
      );

      // Valid migration fidelity verification succeeds, logs append-only row, and populates tech_migration_hash_verified_at!
      const migCheckRes = await vc.query<{ id: string }>(
        `SELECT ledger.record_scanned_archive_migration_check($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb) AS id`,
        [
          live.tenantId,
          scanId,
          validMigration.provider,
          validMigration.providerRegionIl,
          validMigration.migratedWormUri,
          validMigration.migratedVersionId,
          validMigration.recomputedSha256,
          'Storage generation migration AWS->GCP',
          REVIEWER_USER_ID,
          JSON.stringify(validMigration.verificationProof),
        ]
      );
      expect(migCheckRes.rows[0]!.id).toBeTruthy();

      const afterMig = await vc.query<{ tech_migration_hash_verified_at: string | null }>(
        `SELECT tech_migration_hash_verified_at FROM ledger.scanned_document_archives WHERE id = $1`,
        [scanId]
      );
      expect(afterMig.rows[0]!.tech_migration_hash_verified_at).not.toBeNull();
    });

    // Provision authenticated API keys for owner & second-person reviewer (guard-verified session binding!)
    const ownerApiKey = 'own04_' + crypto.randomBytes(16).toString('hex');
    const reviewerApiKey = 'rev04_' + crypto.randomBytes(16).toString('hex');
    await withAdminClient(async (ac) => {
      await ac.query(
        `INSERT INTO ledger.api_keys (tenant_id, environment, actor_user_id, tier, key_prefix, key_hash)
         VALUES ($1, 'LIVE', $2, 'TIER3_POST', $3, $4),
                ($1, 'LIVE', $5, 'TIER3_POST', $6, $7)`,
        [
          live.tenantId,
          live.ownerId,
          ownerApiKey.slice(0, 12),
          crypto.createHash('sha256').update(ownerApiKey, 'utf8').digest(),
          REVIEWER_USER_ID,
          reviewerApiKey.slice(0, 12),
          crypto.createHash('sha256').update(reviewerApiKey, 'utf8').digest(),
        ]
      );
    });

    const proof2025 = crypto.randomBytes(32);
    const proof2026 = crypto.randomBytes(32);
    let tok2025Id = '';
    let tok2026Id = '';
    // Reviewer authenticates in their OWN session to mint second-person FILE_ANNUAL_RETURN_S131 approval tokens!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (rc) => {
      // Unbound session attempting to mint FILE_ANNUAL_RETURN_S131 -> APPROVAL_TOKEN_SESSION_ACTOR_MISMATCH!
      await expectSqlReject(
        rc,
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
         VALUES ($1, 'FILE_ANNUAL_RETURN_S131', $1, $2, $3, now() + INTERVAL '1 hour')`,
        [
          live.tenantId,
          crypto.createHash('sha256').update(`${live.tenantId}|2025|1214|${proof2025.toString('hex')}`, 'utf8').digest(),
          REVIEWER_USER_ID,
        ],
        /APPROVAL_TOKEN_SESSION_ACTOR_MISMATCH/,
        '42501'
      );
      await rc.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [live.tenantId, reviewerApiKey]);
      const t25 = await rc.query<{ id: string }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
         VALUES ($1, 'FILE_ANNUAL_RETURN_S131', $1, $2, $3, now() + INTERVAL '1 hour')
         RETURNING id`,
        [
          live.tenantId,
          crypto.createHash('sha256').update(`${live.tenantId}|2025|1214|${proof2025.toString('hex')}`, 'utf8').digest(),
          REVIEWER_USER_ID,
        ]
      );
      const t26 = await rc.query<{ id: string }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
         VALUES ($1, 'FILE_ANNUAL_RETURN_S131', $1, $2, $3, now() + INTERVAL '1 hour')
         RETURNING id`,
        [
          live.tenantId,
          crypto.createHash('sha256').update(`${live.tenantId}|2026|1214|${proof2026.toString('hex')}`, 'utf8').digest(),
          REVIEWER_USER_ID,
        ]
      );
      tok2025Id = t25.rows[0]!.id;
      tok2026Id = t26.rows[0]!.id;
    });

    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // Direct UPDATE & review RPC by il_erp_tier3_post -> 42501 permission denied!
      await expectSqlReject(
        c,
        `UPDATE ledger.scanned_document_archives SET status = 'REJECTED' WHERE id = $1`,
        [scanId],
        /permission denied/i,
        '42501'
      );

      // Owner authenticates via bind_authenticated_session to file s.131 returns with reviewer's tokens!
      await c.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [live.tenantId, ownerApiKey]);
      const s131_2025 = await c.query<{ id: string }>(
        `SELECT ledger.record_annual_return_s131($1, 2025::smallint, '1214', 'S131-RCPT-2025', $2, $3, $4) AS id`,
        [live.tenantId, live.ownerId, proof2025, tok2025Id]
      );
      const s131_2026 = await c.query<{ id: string }>(
        `SELECT ledger.record_annual_return_s131($1, 2026::smallint, '1214', 'S131-RCPT-2026', $2, $3, $4) AS id`,
        [live.tenantId, live.ownerId, proof2026, tok2026Id]
      );

      // Helper: compute exact canonical payload SHA-256 bound to (archive_id|s131_id|e856_id|no_tax_offense_4y|no_pending_books_disqual)
      const destrPayload = (aId: string, sId: string, fId: string, att1 = true, att2 = true) =>
        crypto.createHash('sha256').update(`${aId.toLowerCase()}|${sId.toLowerCase()}|${fId.toLowerCase()}|${att1}|${att2}`, 'utf8').digest();

      // REG-04 Round 13 (G2): Minting AUTHORIZE_PAPER_DESTRUCTION for another actor (REVIEWER_USER_ID while session is ownerId) -> REJECTED!
      await expectSqlReject(
        c,
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
         VALUES ($1, 'AUTHORIZE_PAPER_DESTRUCTION', $2, $3, $4, now() + INTERVAL '1 hour')`,
        [live.tenantId, scanId, destrPayload(scanId, s131_2026.rows[0]!.id, e856_2026), REVIEWER_USER_ID],
        /APPROVAL_TOKEN_SESSION_ACTOR_MISMATCH/,
        '42501'
      );

      const tokDestrRes = await c.query<{ id: string }>(
        `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
         VALUES ($1, 'AUTHORIZE_PAPER_DESTRUCTION', $2, $3, $4, now() + INTERVAL '1 hour')
         RETURNING id`,
        [live.tenantId, scanId, destrPayload(scanId, s131_2026.rows[0]!.id, e856_2026), live.ownerId]
      );
      const tokDestr = tokDestrRes.rows[0]!.id;

      // Prior-year 2025 s.131 return for 2026 scan -> ANNEX_F_MISSING_FILED_S131_SAME_YEAR!
      await expectSqlReject(
        c,
        `SELECT ledger.authorize_paper_destruction($1,$2,$3,$4,true,true,$5,$6)`,
        [live.tenantId, scanId, s131_2025.rows[0]!.id, e856_2026, live.ownerId, tokDestr],
        /ANNEX_F_MISSING_FILED_S131_SAME_YEAR/
      );

      // 2026 s.131 return + prior-year 2025 Form 856 -> ANNEX_F_MISSING_FILED_856_SAME_YEAR!
      await expectSqlReject(
        c,
        `SELECT ledger.authorize_paper_destruction($1,$2,$3,$4,true,true,$5,$6)`,
        [live.tenantId, scanId, s131_2026.rows[0]!.id, e856_2025, live.ownerId, tokDestr],
        /ANNEX_F_MISSING_FILED_856_SAME_YEAR/
      );

      // REG-04 Round 13 (G1): Partial-year 2026 Form 856 (2026-01-01..2026-06-30) MUST be rejected!
      await expectSqlReject(
        c,
        `SELECT ledger.authorize_paper_destruction($1,$2,$3,$4,true,true,$5,$6)`,
        [live.tenantId, scanId, s131_2026.rows[0]!.id, e856_2026_partial, live.ownerId, tokDestr],
        /ANNEX_F_MISSING_FILED_856_SAME_YEAR/,
        '23514'
      );

      // Missing clean-offense attestation -> ANNEX_F_PRECONDITION_FAILED!
      await expectSqlReject(
        c,
        `SELECT ledger.authorize_paper_destruction($1,$2,$3,$4,false,true,$5,$6)`,
        [live.tenantId, scanId, s131_2026.rows[0]!.id, e856_2026, live.ownerId, tokDestr],
        /ANNEX_F_PRECONDITION_FAILED/
      );

      // REG-04 Round 13 (G2): Spoofed p_actor_user_id != verified session actor -> ANNEX_F_DESTRUCTION_SESSION_ACTOR_MISMATCH!
      await expectSqlReject(
        c,
        `SELECT ledger.authorize_paper_destruction($1,$2,$3,$4,true,true,$5,$6)`,
        [live.tenantId, scanId, s131_2026.rows[0]!.id, e856_2026, REVIEWER_USER_ID, tokDestr],
        /ANNEX_F_DESTRUCTION_SESSION_ACTOR_MISMATCH/,
        '42501'
      );

      // REG-04 Round 13 (G2): Approval token with mismatched payload_sha256 -> ANNEX_F_DESTRUCTION_TOKEN_PAYLOAD_MISMATCH!
      const badPayloadTok = await issueApprovalToken(c, live.tenantId, 'AUTHORIZE_PAPER_DESTRUCTION', live.ownerId, scanId);
      await expectSqlReject(
        c,
        `SELECT ledger.authorize_paper_destruction($1,$2,$3,$4,true,true,$5,$6)`,
        [live.tenantId, scanId, s131_2026.rows[0]!.id, e856_2026, live.ownerId, badPayloadTok],
        /ANNEX_F_DESTRUCTION_TOKEN_PAYLOAD_MISMATCH/,
        '42501'
      );

      // REG-04 Round 3: Cross-archive token replay (token bound to unrelated target_id) -> REJECTED 42501!
      const wrongTargetDestrTok = await issueApprovalToken(c, live.tenantId, 'AUTHORIZE_PAPER_DESTRUCTION', live.ownerId, booked700Id);
      await expectSqlReject(
        c,
        `SELECT ledger.authorize_paper_destruction($1,$2,$3,$4,true,true,$5,$6)`,
        [live.tenantId, scanId, s131_2026.rows[0]!.id, e856_2026, live.ownerId, wrongTargetDestrTok],
        /Invalid AUTHORIZE_PAPER_DESTRUCTION approval token/,
        '42501'
      );

      // Same-year 2026 s.131 (1214) + full-year 2026 transmitted FORM_856 + verified session + payload-bound token -> SUCCEEDS!
      const auth = await c.query<{ authorize_paper_destruction: string }>(
        `SELECT ledger.authorize_paper_destruction($1,$2,$3,$4,true,true,$5,$6)`,
        [live.tenantId, scanId, s131_2026.rows[0]!.id, e856_2026, live.ownerId, tokDestr]
      );
      expect(auth.rows[0]!.authorize_paper_destruction).toBeTruthy();

      // Verify scanned_archive_fidelity_checks is strictly append-only (il_erp_tier3_post cannot DELETE or UPDATE)!
      await expectSqlReject(
        c,
        `DELETE FROM ledger.scanned_archive_fidelity_checks WHERE scanned_archive_id = $1`,
        [scanId],
        /permission denied|ANNEX_G_MIGRATION_FIDELITY_APPEND_ONLY/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `SELECT ledger.record_scanned_archive_migration_check($1,$2,'GCP_GCS_ME_WEST1','me-west1','gs://il-mig-worm/x.pdf','v-1',$3,'test',$4,'{}'::jsonb)`,
        [live.tenantId, scanId, crypto.randomBytes(32), live.ownerId],
        /permission denied/i,
        '42501'
      );
    });
  });

  // ==========================================================================
  // REG-05: REAL PG snapshot + AES-256-GCM + isolated PG restore + PDF/UA report, il_erp_backup_verifier isolation, month/quarter CHECK, dynamic hosting_statement_he, retention floor
  // ==========================================================================
  it('REG-05: runs real encrypted backup & isolated PG restore via il_erp_backup_verifier, enforces role/quarter CHECKs, dynamic hosting_statement_he, and 10y retention floor', async () => {
    expect(() =>
      assertIsraeliResidencyPolicy({
        tenantLegalName: 'חברת ציות בדיקה בע"מ',
        tenantVatId: '510000011',
        dbRegion: 'eu-west-1',
        objectStorageRegion: 'il-central-1',
        offsiteBackupRegion: 'me-west1',
        primaryLanguage: 'he',
      })
    ).toThrow(/REG05_NON_ISRAEL_RESIDENCY_FORBIDDEN/);

    expect(() =>
      assertIsraeliResidencyPolicy({
        tenantLegalName: 'חברת ציות בדיקה בע"מ',
        tenantVatId: '510000011',
        dbRegion: 'il-central-1',
        objectStorageRegion: 'il-central-1',
        offsiteBackupRegion: 'il-central-1',
        primaryLanguage: 'he',
      })
    ).toThrow(/REG05_OFFSITE_BACKUP_SAME_REGION/);

    const stmt = assertIsraeliResidencyPolicy({
      tenantLegalName: 'חברת ציות בדיקה בע"מ',
      tenantVatId: '510000011',
      dbRegion: 'il-central-1',
      objectStorageRegion: 'il-central-1',
      offsiteBackupRegion: 'me-west1',
      primaryLanguage: 'he',
    });
    expect(stmt.valid).toBe(true);
    expect(stmt.hostingLocationStatementHe).toContain('il-central-1');

    // Negative SQL checks as il_erp_tier3_post + dynamic hosting_statement_he + 10-year retention floor
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const r76 = await c.query<{ d: string }>(
        `SELECT ledger.calculate_statutory_retain_until('ACCOUNTING', '2026-12-31'::date, '2028-05-01'::date)::text AS d`
      );
      expect(r76.rows[0]!.d).toBe('2034-05-01');

      const r10 = await c.query<{ d: string }>(
        `SELECT ledger.calculate_statutory_retain_until('ACCOUNTING', '2026-12-31'::date, NULL, 10::smallint)::text AS d`
      );
      expect(r10.rows[0]!.d).toBe('2036-12-31');

      const r3 = await c.query<{ d: string }>(
        `SELECT ledger.calculate_statutory_retain_until('STATISTICAL', '2026-12-31'::date, NULL)::text AS d`
      );
      expect(r3.rows[0]!.d).toBe('2029-12-31');

      // Dynamic hosting_statement_he trigger via guarded RPC upsert_tenant_residency_and_retention
      await c.query(
        `SELECT ledger.upsert_tenant_residency_and_retention($1, 'il-central-1', 'il-central-1', 'israelcentral', 'he', 10::smallint, 3::smallint, NULL, NULL, NULL, NULL, $2)`,
        [live.tenantId, live.ownerId]
      );
      const updRes = await c.query<{ hosting_statement_he: string }>(
        `SELECT hosting_statement_he FROM ledger.tenant_residency_and_retention WHERE tenant_id = $1`,
        [live.tenantId]
      );
      expect(updRes.rows[0]!.hosting_statement_he).toContain('israelcentral');

      // il_erp_tier3_post CANNOT insert into quarterly_backup_verifications OR invoke record_quarterly_backup_verification()!
      await expectSqlReject(
        c,
        `INSERT INTO ledger.quarterly_backup_verifications (
           tenant_id, tax_year, quarter, backup_date, primary_region_il, offsite_region_il,
           snapshot_uri, snapshot_sha256, status, recorded_by
         ) VALUES ($1,2026,2,'2026-04-02','il-central-1','me-west1','s3://fake',$2,'CREATED',$3)`,
        [live.tenantId, crypto.randomBytes(32), live.ownerId],
        /permission denied/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `SELECT ledger.record_quarterly_backup_verification($1,2026::smallint,2::smallint,'2026-04-02'::date,'il-central-1','me-west1','s3://fake',$2,true,$2,'{}'::jsonb,'deadbeef','RESTORE_VERIFIED',$3)`,
        [live.tenantId, crypto.randomBytes(32), live.ownerId],
        /permission denied/i,
        '42501'
      );
    });

    // Execute REAL quarterly backup + isolated PG restore on DURABLE ON-DISK WORM store + fail-closed missing/in-memory guards!
    const tmpWormDir = fs.mkdtempSync(path.join(os.tmpdir(), 'il-erp-reg05-worm-'));
    const offsiteStore = new DurableFsWormOffsiteBackupStore(tmpWormDir, { regionIl: 'me-west1', retentionYears: 10 });
    const kmsBackupKey = crypto.randomBytes(32);

    try {
      // S3ObjectLockOffsiteBackupStore rejects non-Israel region and <7y retention
      const mockS3Transport = {
        putObjectWithLock: async () => ({ etag: 'e' }),
        getObjectWithLock: async () => null,
      };
      expect(
        () =>
          new S3ObjectLockOffsiteBackupStore(
            {
              provider: 'AWS_S3_IL_CENTRAL_1',
              bucketName: 'il-worm',
              regionIl: 'eu-west-1' as unknown as 'il-central-1',
              kmsKeyArn: 'arn:aws:kms:il-central-1:111122223333:key/reg05',
              objectLockMode: 'COMPLIANCE',
              retentionDays: 2555,
            },
            mockS3Transport
          )
      ).toThrow(/REG05_NON_ISRAEL_RESIDENCY_FORBIDDEN/);

      await withRing2RoleTx(COMP_DB, 'il_erp_backup_verifier', live.tenantId, async (verifierClient) => {
        // Omitting offsiteStore -> REG05_DURABLE_OFFSITE_STORE_REQUIRED!
        await expect(
          executeAndVerifyQuarterlyBackup(verifierClient, {
            tenantId: live.tenantId,
            taxpayerName: 'חברת ציות בדיקה בע"מ',
            taxpayerVatId: '510000011',
            taxYear: 2026,
            quarter: 2,
            backupDate: '2026-04-02',
            testClockNow: new Date('2026-04-02T09:00:00Z'),
            primaryRegionIl: 'il-central-1',
            offsiteRegionIl: 'me-west1',
            actorUserId: live.ownerId,
            kmsBackupKey,
            verifierClient,
          })
        ).rejects.toThrow(/REG05_DURABLE_OFFSITE_STORE_REQUIRED/);

        // InMemoryOffsiteBackupStore in productionMode -> REG05_DURABLE_OFFSITE_STORE_REQUIRED!
        await expect(
          executeAndVerifyQuarterlyBackup(verifierClient, {
            tenantId: live.tenantId,
            taxpayerName: 'חברת ציות בדיקה בע"מ',
            taxpayerVatId: '510000011',
            taxYear: 2026,
            quarter: 2,
            backupDate: '2026-04-02',
            testClockNow: new Date('2026-04-02T09:00:00Z'),
            primaryRegionIl: 'il-central-1',
            offsiteRegionIl: 'me-west1',
            actorUserId: live.ownerId,
            offsiteStore: new InMemoryOffsiteBackupStore(),
            productionMode: true,
            kmsBackupKey,
            verifierClient,
          })
        ).rejects.toThrow(/REG05_CLOUD_OBJECT_LOCK_REQUIRED_FOR_LIVE|REG05_DURABLE_OFFSITE_STORE_REQUIRED|REG05_INMEMORY_STORE_FORBIDDEN_IN_PRODUCTION/);

        // Q2 with wrong month (2026-05-03 instead of April 1-7) -> REJECTED by DB CHECK constraint!
      await expectSqlReject(
        verifierClient,
        `SELECT ledger.record_quarterly_backup_verification($1,2026::smallint,2::smallint,'2026-05-03'::date,'il-central-1','me-west1','s3://bad-month',$2,true,$2,'{"documents":1,"journal_entries":1}'::jsonb,'${'a'.repeat(64)}','RESTORE_VERIFIED',$3,'CLOUD_OBJECT_LOCK_COMPLIANCE','ver-bad-month-01')`,
        [live.tenantId, crypto.randomBytes(32), live.ownerId],
        /check constraint/i,
        '23514'
      );

      // Day 10 outside first-week window -> rejected in TS
      await expect(
        executeAndVerifyQuarterlyBackup(verifierClient, {
          tenantId: live.tenantId,
          taxpayerName: 'חברת ציות בדיקה בע"מ',
          taxpayerVatId: '510000011',
          taxYear: 2026,
          quarter: 3,
          backupDate: '2026-07-10',
          testClockNow: new Date('2026-07-10T09:00:00Z'),
          primaryRegionIl: 'il-central-1',
          offsiteRegionIl: 'me-west1',
          actorUserId: live.ownerId,
          offsiteStore,
          kmsBackupKey,
          verifierClient,
        })
      ).rejects.toThrow(/REG05_QUARTERLY_WINDOW_VIOLATION/);

      // LIVE tenant rejects DurableFsWormOffsiteBackupStore (Cloud Object Lock COMPLIANCE required!)
      await expect(
        executeAndVerifyQuarterlyBackup(verifierClient, {
          tenantId: live.tenantId,
          taxpayerName: 'חברת ציות בדיקה בע"מ',
          taxpayerVatId: '510000011',
          taxYear: 2026,
          quarter: 3,
          backupDate: '2026-07-03',
          testClockNow: new Date('2026-07-03T09:00:00Z'),
          primaryRegionIl: 'il-central-1',
          offsiteRegionIl: 'me-west1',
          actorUserId: live.ownerId,
          offsiteStore,
          kmsBackupKey,
          verifierClient,
        })
      ).rejects.toThrow(/REG05_CLOUD_OBJECT_LOCK_REQUIRED_FOR_LIVE/);

      // Build real HTTP SigV4 S3 Object Lock store for LIVE tenant quarterly & on-demand backups!
      const bucketMem = new Map<string, { body: Buffer; headers: Record<string, string>; versionId: string }>();
      let sawSigV4 = false;
      let sawBucketLocationProbe = false;
      const mockBucketLocation = 'ME-WEST1';
      let verSeq = 0;
      const mockServer = http.createServer((req, res) => {
        const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        const key = parsedUrl.pathname;
        if ((req.headers.authorization ?? '').startsWith('AWS4-HMAC-SHA256 ')) sawSigV4 = true;
        if (req.method === 'GET' && parsedUrl.searchParams.has('location')) {
          // Signed GetBucketLocation: the transport's mandatory authenticated region readback.
          sawBucketLocationProbe = true;
          res.writeHead(200, { 'content-type': 'application/xml' });
          res.end(`<?xml version="1.0" encoding="UTF-8"?><LocationConstraint>${mockBucketLocation}</LocationConstraint>`);
          return;
        }
        if (req.method === 'HEAD') {
          const entry = bucketMem.get(key);
          if (!entry) {
            res.writeHead(404);
            res.end();
            return;
          }
          res.writeHead(200, {
            etag: '"etag-mock-s3-01"',
            'x-amz-version-id': entry.versionId,
          });
          res.end();
        } else if (req.method === 'PUT') {
          const chunks: Buffer[] = [];
          req.on('data', (d: Buffer) => chunks.push(d));
          req.on('end', () => {
            const hdrs: Record<string, string> = {};
            for (const [k, v] of Object.entries(req.headers)) {
              if (k.startsWith('x-amz-meta-') || k === 'x-amz-object-lock-mode' || k === 'x-amz-object-lock-retain-until-date') {
                hdrs[k] = String(v);
              }
            }
            verSeq += 1;
            const versionId = `ver-il-worm-${String(verSeq).padStart(4, '0')}`;
            bucketMem.set(key, { body: Buffer.concat(chunks), headers: hdrs, versionId });
            res.writeHead(200, {
              etag: `"etag-mock-s3-${verSeq}"`,
              'x-amz-version-id': versionId,
            });
            res.end();
          });
        } else if (req.method === 'GET') {
          const entry = bucketMem.get(key);
          if (!entry) {
            res.writeHead(404);
            res.end();
            return;
          }
          res.writeHead(200, {
            etag: '"etag-mock-s3-01"',
            'x-amz-version-id': entry.versionId,
            ...entry.headers,
          });
          res.end(entry.body);
        }
      });
      await new Promise<void>((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
      try {
        const port = (mockServer.address() as { port: number }).port;
        const mockCreds = {
          mode: 'SIGV4' as const,
          credentials: {
            accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
            secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
            region: 'me-west1',
          },
        };
        // Provider + region are mandatory; plain-http loopback needs the explicit test-only flag.
        expect(() =>
          buildDefaultHttpS3Transport(`http://127.0.0.1:${port}`, mockCreds, { provider: 'GCP_GCS_ME_WEST1', expectedRegionIl: 'me-west1' })
        ).toThrow(/REG05_INSECURE_ENDPOINT_FORBIDDEN/);
        const httpTransport = buildDefaultHttpS3Transport(`http://127.0.0.1:${port}`, mockCreds, {
          provider: 'GCP_GCS_ME_WEST1',
          expectedRegionIl: 'me-west1',
          requireSigV4: true,
          allowInsecureLocalhost: true,
        });
        const liveS3Store = new S3ObjectLockOffsiteBackupStore(
          {
            provider: 'GCP_GCS_ME_WEST1',
            bucketName: 'il-erp-worm-test',
            regionIl: 'me-west1',
            kmsKeyArn: 'arn:aws:kms:me-west1:111122223333:key/reg05-r10',
            objectLockMode: 'COMPLIANCE',
            retentionDays: 3650,
          },
          httpTransport
        );

        // Valid first-week Q3 (2026-07-03): real PG snapshot -> AES-256-GCM -> HTTP SigV4 S3 Object Lock -> lossless metadata round-trip + decrypt -> isolated PG restore -> PDF/UA-1 report -> persisted RESTORE_VERIFIED!
        const bkp = await executeAndVerifyQuarterlyBackup(verifierClient, {
          tenantId: live.tenantId,
          taxpayerName: 'חברת ציות בדיקה בע"מ',
          taxpayerVatId: '510000011',
          taxYear: 2026,
          quarter: 3,
          backupDate: '2026-07-03',
          testClockNow: new Date('2026-07-03T09:00:00Z'),
          primaryRegionIl: 'il-central-1',
          offsiteRegionIl: 'me-west1',
          actorUserId: live.ownerId,
          offsiteStore: liveS3Store,
          kmsBackupKey,
          verifierClient,
        });

        expect(sawSigV4).toBe(true);
        expect(sawBucketLocationProbe).toBe(true);
        expect(bkp.verificationId).toBeTruthy();
        expect(bkp.rowCounts.documents).toBeGreaterThan(0);
        expect(bkp.restoredRowCounts).toEqual(bkp.rowCounts);
        expect(bkp.auditChainHeadHashHex).toMatch(/^[0-9a-f]{64}$/);
        expect(bkp.pdfUaTagged).toBe(true);
        expect(verifyPdfUaStructure(bkp.restoredReportPdfBytes).valid).toBe(true);
        expect(bkp.restoredReportText).toContain(STATUTORY_REPORT_END_MARKER);

        const storedArtifact = await liveS3Store.getEncryptedSnapshot(bkp.snapshotUri);
        expect(storedArtifact).not.toBeNull();
        expect(storedArtifact!.ciphertext.toString('utf8')).not.toContain('journal_entries'); // truly AES-256-GCM encrypted!
        expect(storedArtifact!.wormMetadata?.objectLockMode).toBe('COMPLIANCE');

        // DurableFsWormOffsiteBackupStore still works for non-LIVE / SANDBOX drills & blocks immutable overwrite!
        offsiteStore.putEncryptedSnapshot(storedArtifact!);
        const restartedStore = new DurableFsWormOffsiteBackupStore(tmpWormDir, { regionIl: 'me-west1', retentionYears: 10 });
        const restartedArtifact = restartedStore.getEncryptedSnapshot(bkp.snapshotUri);
        expect(restartedArtifact).not.toBeNull();
        expect(restartedArtifact!.ciphertextSha256Hex).toBe(storedArtifact!.ciphertextSha256Hex);
        expect(() => restartedStore.putEncryptedSnapshot(storedArtifact!)).toThrow(
          /REG05_WORM_IMMUTABLE_OVERWRITE_FORBIDDEN/
        );

        const persisted = await verifierClient.query<{ status: string; restored_report_verified: boolean; audit_chain_head_hash: string }>(
          `SELECT status, restored_report_verified, audit_chain_head_hash
             FROM ledger.quarterly_backup_verifications
            WHERE id = $1`,
          [bkp.verificationId]
        );
        expect(persisted.rows[0]!.status).toBe('RESTORE_VERIFIED');
        expect(persisted.rows[0]!.restored_report_verified).toBe(true);
        expect(persisted.rows[0]!.audit_chain_head_hash).toBe(bkp.auditChainHeadHashHex);

        // Direct INSERT into quarterly_backup_verifications by il_erp_backup_verifier -> DENIED (must use SECURITY DEFINER RPC!)
        await expectSqlReject(
          verifierClient,
          `INSERT INTO ledger.quarterly_backup_verifications (
             tenant_id, tax_year, quarter, backup_date, primary_region_il, offsite_region_il,
             snapshot_uri, snapshot_sha256, restore_verified_at, restored_report_verified,
             restored_report_sha256, restored_row_counts_jsonb, audit_chain_head_hash,
             worm_immutability_level, status, recorded_by
           ) VALUES ($1,2026,4,'2026-10-02','il-central-1','me-west1','s3://bypass',$2,now(),true,$2,'{"documents":1,"journal_entries":1}'::jsonb,'${'a'.repeat(64)}','FS_READONLY_MODE_ONLY','RESTORE_VERIFIED',$3)`,
          [live.tenantId, crypto.randomBytes(32), live.ownerId],
          /permission denied|REG05_BACKUP_VERIFIER_ONLY/i,
          '42501'
        );

        // On-demand backup trigger (POST /v1/backups/trigger / Screen 7 'גיבוי יזום') — full accounting-system snapshot!
        const onDemand = await triggerOnDemandBackup(verifierClient, {
          tenantId: live.tenantId,
          taxpayerName: 'חברת ציות בדיקה בע"מ',
          taxpayerVatId: '510000011',
          primaryRegionIl: 'il-central-1',
          offsiteRegionIl: 'israelcentral',
          actorUserId: live.ownerId,
          backupDate: '2026-08-19',
          offsiteStore: liveS3Store,
          kmsBackupKey,
        });
        expect(onDemand.backupKind).toBe('ON_DEMAND');
        expect(onDemand.restoredRowCounts).toEqual(onDemand.rowCounts);
        expect(onDemand.restoredTableCount).toBeGreaterThanOrEqual(45);
        expect(onDemand.rowCounts['ap_inbox_files']).toBeGreaterThanOrEqual(0);
        expect(onDemand.rowCounts['scanned_document_archives']).toBeGreaterThanOrEqual(0);
        expect(onDemand.rowCounts['users']).toBeGreaterThanOrEqual(1);
        expect(onDemand.rowCounts['tenants']).toBe(1);
        expect(onDemand.auditEventId).toBeTruthy();
        expect(onDemand.pdfUaTagged).toBe(true);
        expect(verifyPdfUaStructure(onDemand.restoredReportPdfBytes).valid).toBe(true);

        const onDemandAudit = await verifierClient.query<{ event_type: string }>(
          `SELECT event_type FROM ledger.audit_events WHERE tenant_id = $1 AND event_type = 'ON_DEMAND_BACKUP_VERIFIED' AND entity_id = $2`,
          [live.tenantId, onDemand.auditEventId]
        );
        expect(onDemandAudit.rows).toHaveLength(1);
      } finally {
        await new Promise<void>((resolve) => mockServer.close(() => resolve()));
      }
    });
    } finally {
      fs.rmSync(tmpWormDir, { recursive: true, force: true });
    }
  });

  // ==========================================================================
  // REG-06: il_erp_vendor_admin edition pinning, vendor_customers_ledger 42501 isolation, gap-free customer_seq, broadened marketing check, cert alert re-arm
  // ==========================================================================
  it('REG-06: pins software edition to il_erp_vendor_admin + EDITION_CHANGE token, isolates vendor_customers_ledger (42501), enforces gap-free customer_seq, blocks HE/EN approval copy, and re-arms cert alerts', async () => {
    expect(validateRegistrationMarketingCopy('תוכנה מאושרת על ידי רשות המסים').valid).toBe(false);
    expect(validateRegistrationMarketingCopy('התוכנה אושרה על ידי רשות המסים').valid).toBe(false);
    expect(validateRegistrationMarketingCopy('Approved by the Israel Tax Authority').valid).toBe(false);
    expect(
      validateRegistrationMarketingCopy("התוכנה רשומה במרשם התוכנות של רשות המסים (תעודה מס' 99000123)").valid
    ).toBe(true);

    // strictSimulatorMode rejects 00000000!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier1_ro', live.tenantId, async (c) => {
      await expect(
        exportOpenFormat131(c, {
          tenantId: live.tenantId,
          dateFrom: '2026-06-01',
          dateTo: '2026-06-30',
          strictSimulatorMode: true,
        })
      ).rejects.toThrow(/REG06_ZERO_CERT_FORBIDDEN_BY_SIMULATOR/);

      // Tenant tier1_ro CANNOT read vendor_customers_ledger!
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.vendor_customers_ledger`,
        [],
        /permission denied/i,
        '42501'
      );
    });

    // CPA auditor CANNOT read vendor_customers_ledger!
    await withRing2RoleTx(COMP_DB, 'il_erp_cpa_auditor', live.tenantId, async (c) => {
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.vendor_customers_ledger`,
        [],
        /permission denied/i,
        '42501'
      );
    });

    // Tenant tier3_post CANNOT update software_release_metadata OR access vendor_customers_ledger!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      await expectSqlReject(
        c,
        `UPDATE ledger.software_release_metadata SET registered_edition = 'HACKED' WHERE id = true`,
        [],
        /permission denied/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.vendor_customers_ledger`,
        [],
        /permission denied/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `INSERT INTO ledger.vendor_customers_ledger (customer_seq, customer_legal_name, business_address, vat_id, phone, software_edition)
         VALUES (1,'פולש','רחוב 1 תל אביב','510000011','03-5550000','v1.4')`,
        [],
        /permission denied/i,
        '42501'
      );
    });

    // il_erp_vendor_admin: gap-free customer_seq (1, 2) + EDITION_CHANGE token + HE/EN marketing check + cert alert re-arm!
    let editionTokBadHe = '';
    let editionTokBadEn = '';
    let editionTokProd = '';
    let editionTokRenew = '';
    let editionTokSandbox = '';
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      editionTokBadHe = await issueApprovalToken(c, live.tenantId, 'EDITION_CHANGE', live.ownerId, live.tenantId);
      editionTokBadEn = await issueApprovalToken(c, live.tenantId, 'EDITION_CHANGE', live.ownerId, live.tenantId);
      editionTokProd = await issueApprovalToken(c, live.tenantId, 'EDITION_CHANGE', live.ownerId, live.tenantId);
      editionTokRenew = await issueApprovalToken(c, live.tenantId, 'EDITION_CHANGE', live.ownerId, live.tenantId);
      editionTokSandbox = await issueApprovalToken(c, live.tenantId, 'EDITION_CHANGE', live.ownerId, live.tenantId);
    });

    await withRing2RoleTx(COMP_DB, 'il_erp_vendor_admin', live.tenantId, async (vc) => {
      const seq1 = await vc.query<{ seq: string }>(
        `SELECT ledger.record_vendor_customer_entry('לקוח תוכנה א בע"מ','רחוב הבדיקה 1 תל אביב','510000011','03-5550001','v1.4') AS seq`
      );
      const seq2 = await vc.query<{ seq: string }>(
        `SELECT ledger.record_vendor_customer_entry('לקוח תוכנה ב בע"מ','רחוב הבדיקה 2 תל אביב','510000029','03-5550002','v1.4') AS seq`
      );
      expect(Number(seq1.rows[0]!.seq)).toBe(1);
      expect(Number(seq2.rows[0]!.seq)).toBe(2);

      // Prohibited Hebrew approval wording -> chk_sw_meta_marketing_wording!
      await expectSqlReject(
        vc,
        `SELECT ledger.update_software_release_edition(
           $1, $2, $3, 'REGISTERED_PRODUCTION', '88776655', NULL, 'v1.4', 'REF-HE-BAD',
           '2025-10-01'::date, '2026-10-01'::date, 'התוכנה אושרה על ידי רשות המסים'
         )`,
        [live.tenantId, editionTokBadHe, live.ownerId],
        /chk_sw_meta_marketing_wording/
      );

      // Prohibited English approval wording -> chk_sw_meta_marketing_wording!
      await expectSqlReject(
        vc,
        `SELECT ledger.update_software_release_edition(
           $1, $2, $3, 'REGISTERED_PRODUCTION', '88776655', NULL, 'v1.4', 'REF-EN-BAD',
           '2025-10-01'::date, '2026-10-01'::date, 'Approved by the Israel Tax Authority'
         )`,
        [live.tenantId, editionTokBadEn, live.ownerId],
        /chk_sw_meta_marketing_wording/
      );

      // Valid REGISTERED_PRODUCTION edition update WITH EDITION_CHANGE token -> SUCCEEDS!
      await vc.query(
        `SELECT ledger.update_software_release_edition(
           $1, $2, $3, 'REGISTERED_PRODUCTION', '88776655', NULL, 'v1.4.1', 'ITA-EDITION-2026',
           '2025-10-01'::date, '2026-10-01'::date, 'רשומה במרשם התוכנות של רשות המסים (תעודה 88776655)'
         )`,
        [live.tenantId, editionTokProd, live.ownerId]
      );
    });

    // UPDATE & DELETE on vendor_customers_ledger blocked by trigger REG06_VENDOR_LEDGER_IMMUTABLE!
    await withAdminClient(async (ac) => {
      await ac.query('BEGIN');
      try {
        await expectSqlReject(
          ac,
          `UPDATE ledger.vendor_customers_ledger SET customer_legal_name = 'שונה' WHERE customer_seq = 1`,
          [],
          /REG06_VENDOR_LEDGER_IMMUTABLE/,
          '42501'
        );
        await expectSqlReject(
          ac,
          `DELETE FROM ledger.vendor_customers_ledger WHERE customer_seq = 1`,
          [],
          /REG06_VENDOR_LEDGER_IMMUTABLE/,
          '42501'
        );
      } finally {
        await ac.query('ROLLBACK');
      }
    });

    // Fire 120d / 60d / 30d cert alerts -> then renew cert_valid_until via EDITION_CHANGE token -> assert alerts RE-ARMED!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const a120 = await c.query<{ alert_tier: string }>(
        `SELECT alert_tier FROM ledger.check_software_cert_expiry_alerts('2026-06-05'::date)`
      );
      expect(a120.rows[0]!.alert_tier).toBe('CERT_120D_NOTICE');
      const a60 = await c.query<{ alert_tier: string }>(
        `SELECT alert_tier FROM ledger.check_software_cert_expiry_alerts('2026-08-05'::date)`
      );
      expect(a60.rows[0]!.alert_tier).toBe('CERT_60D_WARNING');
      const a30 = await c.query<{ alert_tier: string }>(
        `SELECT alert_tier FROM ledger.check_software_cert_expiry_alerts('2026-09-10'::date)`
      );
      expect(a30.rows[0]!.alert_tier).toBe('CERT_30D_CRITICAL');
    });

    await withRing2RoleTx(COMP_DB, 'il_erp_vendor_admin', live.tenantId, async (vc) => {
      await vc.query(
        `SELECT ledger.update_software_release_edition(
           $1, $2, $3, 'REGISTERED_PRODUCTION', '88776655', NULL, 'v1.4.2', 'ITA-RENEWAL-2027',
           '2026-10-01'::date, '2027-10-01'::date, 'רשומה במרשם התוכנות של רשות המסים (תעודה 88776655)'
         )`,
        [live.tenantId, editionTokRenew, live.ownerId]
      );
      const rearmed = await vc.query<{
        alert_120d_sent_at: Date | null;
        alert_60d_sent_at: Date | null;
        alert_30d_sent_at: Date | null;
      }>(`SELECT alert_120d_sent_at, alert_60d_sent_at, alert_30d_sent_at FROM ledger.software_release_metadata WHERE id = true`);
      expect(rearmed.rows[0]!.alert_120d_sent_at).toBeNull();
      expect(rearmed.rows[0]!.alert_60d_sent_at).toBeNull();
      expect(rearmed.rows[0]!.alert_30d_sent_at).toBeNull();

      // Switch to TEMP_REG_SANDBOX ('99000123') for downstream 1.31 tests
      await vc.query(
        `SELECT ledger.update_software_release_edition(
           $1, $2, $3, 'TEMP_REG_SANDBOX', '00000000', '99000123', 'v1.4.2', 'ITA-SANDBOX-2026',
           '2026-01-01'::date, '2027-12-31'::date, 'רשומה במרשם התוכנות של רשות המסים'
         )`,
        [live.tenantId, editionTokSandbox, live.ownerId]
      );

      // REG-06 Round 3: update_software_release_edition() rejects mismatched tenant context (42501)!
      await expectSqlReject(
        vc,
        `SELECT ledger.update_software_release_edition(
           $1, $2, $3, 'TEMP_REG_SANDBOX', '00000000', '99000123', 'v1.4.2', 'ITA-BAD-TENANT',
           '2026-01-01'::date, '2027-12-31'::date, 'רשומה במרשם התוכנות של רשות המסים'
         )`,
        [crypto.randomUUID(), editionTokSandbox, live.ownerId],
        /TENANT_CONTEXT_MISMATCH/,
        '42501'
      );
    });

    // REG-06 Round 4: Dedicated single-customer deployment (developer_vat_id NULL or != sole tenant vat_id) CANNOT claim SELF_USE_EXEMPT!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier1_ro', live.tenantId, async (c) => {
      const strictBefore = await c.query<{ ok: boolean }>(`SELECT ledger.is_deployment_strict_self_use() AS ok`);
      expect(strictBefore.rows[0]!.ok).toBe(false);
    });

    await withAdminClient(async (ac) => {
      await ac.query('BEGIN');
      try {
        await ac.query(`SET LOCAL ROLE il_erp_owner`);
        // Setting SELF_USE_EXEMPT with a DIFFERENT developer_vat_id ('510000029' != tenant '510000011') -> REJECTED!
        await expectSqlReject(
          ac,
          `UPDATE ledger.software_release_metadata
              SET registration_mode = 'SELF_USE_EXEMPT', developer_vat_id = '510000029',
                  registration_cert_no = '00000000', temp_registration_no = NULL
            WHERE id = true`,
          [],
          /REG06_SELF_USE_ENTITY_MISMATCH/,
          '23514'
        );
        // Setting SELF_USE_EXEMPT with matching developer_vat_id = '510000011' -> is_deployment_strict_self_use() === true!
        await ac.query(
          `UPDATE ledger.software_release_metadata
              SET registration_mode = 'SELF_USE_EXEMPT', developer_vat_id = '510000011',
                  registration_cert_no = '00000000', temp_registration_no = NULL
            WHERE id = true`
        );
        const strictMatch = await ac.query<{ ok: boolean }>(`SELECT ledger.is_deployment_strict_self_use() AS ok`);
        expect(strictMatch.rows[0]!.ok).toBe(true);
      } finally {
        await ac.query('ROLLBACK');
      }
    });

    // REG-06 Round 3: RLS-safe get_distinct_deployment_vat_count() sees 2 distinct VAT IDs even under FORCE RLS and blocks LIVE '00000000'!
    await withAdminClient(async (ac) => {
      await ac.query('BEGIN');
      try {
        await ac.query(
          `INSERT INTO ledger.tenants (legal_name, vat_id, company_reg_id, environment)
           VALUES ('יישות שניה סינתטית בע"מ', '510000029', '510000029', 'SANDBOX')`
        );
        await ac.query(`SET LOCAL ROLE il_erp_owner`);
        await ac.query(
          `UPDATE ledger.software_release_metadata
              SET registration_mode = 'SELF_USE_EXEMPT', developer_vat_id = '510000011',
                  registration_cert_no = '00000000', temp_registration_no = NULL
            WHERE id = true`
        );
        // Should fail inside tg_software_meta_guard because distinct VAT count = 2!
        throw new Error('UNEXPECTED_SELF_USE_ALLOW');
      } catch (err) {
        expect(String(err)).toMatch(/REG06_MULTI_TENANT_REGISTRATION_REQUIRED/);
      } finally {
        await ac.query('ROLLBACK');
      }
    });
  });

  // ==========================================================================
  // REG-07: LEGACY_4MB >= 2,000 floor, B100/B110/INI/Z900 byte-level corruption, buildOpenFormatDirPath, deficiencyReport + SHA-256
  // ==========================================================================
  it('REG-07: enforces LEGACY_4MB >=2,000 record floor, detects B100/B110/INI/Z900/D110 byte corruptions, validates buildOpenFormatDirPath & deficiencyReport SHA-256', async () => {
    const heBuf = fmtAlpha('שלום\t🎉123', 15);
    expect(heBuf.length).toBe(15);
    expect(heBuf[0]).toBe(0xf9);
    expect(heBuf[4]).toBe(0x20);
    expect(heBuf.includes(0x09)).toBe(false);

    // buildOpenFormatDirPath unit test (canonical forward-slash archive path + Windows drive A000[1012] path)
    const dirRel = buildOpenFormatDirPath('510000011', new Date('2026-06-15T10:30:00Z'));
    expect(dirRel).toMatch(/^OPENFRMT\/51000001\.26\/0615\d{4}\/$/);
    const dirWin = buildOpenFormatDirPath('510000011', new Date('2026-06-15T10:30:00Z'), 'C');
    expect(dirWin).toMatch(/^C:\\OPENFRMT\\51000001\.26\\0615\d{4}$/);

    const m100Buf = buildM100Record(10, '510000011', {
      catalogSku: 'SKU-001',
      universalBarcode: '7290000000011',
      itemName: 'חומר ניקוי סינתטי',
      uomName: 'יחידה',
      openingQtyScaled2: 10000n,
      totalInQtyScaled2: 2500n,
      totalOutQtyScaled2: 1500n,
      unitCostAgorot: 1990n,
    });
    expect(m100Buf.length).toBe(298);

    await withRing2RoleTx(COMP_DB, 'il_erp_tier1_ro', live.tenantId, async (c) => {
      await expect(
        exportOpenFormat131(c, {
          tenantId: live.tenantId,
          dateFrom: '2026-06-01',
          dateTo: '2027-01-15',
          now: new Date('2026-06-30T10:00:00Z'),
        })
      ).rejects.toThrow(/OF131_FUTURE_DATE_FORBIDDEN/);

      const exp = await exportOpenFormat131(c, {
        tenantId: live.tenantId,
        dateFrom: '2026-06-01',
        dateTo: '2026-06-30',
        includeDocuments: true,
        inventoryItems: [
          {
            catalogSku: 'SKU-001',
            itemName: 'פריט מלאי 1',
            uomName: 'יחידה',
            openingQtyScaled2: 5000n,
            totalInQtyScaled2: 1000n,
            totalOutQtyScaled2: 500n,
            unitCostAgorot: 4550n,
          },
        ],
      });
      expect(exp.recordCounts.M100).toBe(1);
      expect(exp.iniTxt.subarray(56, 64).toString('ascii')).toBe('99000123');

      const vNew = validateOpenFormat131(exp.iniTxt, exp.bkmvdataTxt, {
        simulatorTier: 'NEW_2026_50MB',
        now: new Date('2026-07-01T10:00:00Z'),
      });
      expect(vNew.errors).toEqual([]);
      expect(vNew.valid).toBe(true);
      expect(vNew.fileSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(vNew.deficiencyReport.passed).toBe(true);
      expect(vNew.deficiencyReport.fileSha256).toBe(vNew.fileSha256);

      // LEGACY_4MB rejects archive with < 2,000 records and returns deficiencyReport + fileSha256!
      const vLegacy = validateOpenFormat131(exp.iniTxt, exp.bkmvdataTxt, {
        simulatorTier: 'LEGACY_4MB',
        now: new Date('2026-07-01T10:00:00Z'),
      });
      expect(vLegacy.valid).toBe(false);
      expect(vLegacy.fileSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(vLegacy.deficiencyReport.passed).toBe(false);
      expect(vLegacy.deficiencyReport.simulatorTier).toBe('LEGACY_4MB');
      expect(vLegacy.deficiencyReport.deficiencies.some((e) => e.includes('minimum of 2,000 records'))).toBe(true);

      // Future date caught by validator
      const vFuture = validateOpenFormat131(exp.iniTxt, exp.bkmvdataTxt, {
        now: new Date('2026-06-15T10:00:00Z'),
      });
      expect(vFuture.valid).toBe(false);
      expect(vFuture.errors.some((e) => e.includes('future export date'))).toBe(true);

      // Byte-level corruption (a): Unbalanced B100 JE
      const corruptB100 = Buffer.from(exp.bkmvdataTxt);
      const b100Idx = corruptB100.indexOf(Buffer.from('\r\nB100', 'ascii')) + 2;
      expect(b100Idx).toBeGreaterThan(2);
      corruptB100.write('+00000099999999', b100Idx + 206, 'ascii');
      const vB100 = validateOpenFormat131(exp.iniTxt, corruptB100, { now: new Date('2026-07-01T10:00:00Z') });
      expect(vB100.valid).toBe(false);
      expect(vB100.errors.some((e) => /B100 JE .* unbalanced/.test(e))).toBe(true);

      // Byte-level corruption (b): B100 != B110 totals mismatch
      const corruptB110 = Buffer.from(exp.bkmvdataTxt);
      const b110Idx = corruptB110.indexOf(Buffer.from('\r\nB110', 'ascii')) + 2;
      expect(b110Idx).toBeGreaterThan(2);
      corruptB110.write('+00000000099900', b110Idx + 292, 'ascii');
      const vB110 = validateOpenFormat131(exp.iniTxt, corruptB110, { now: new Date('2026-07-01T10:00:00Z') });
      expect(vB110.valid).toBe(false);
      expect(vB110.errors.some((e) => /B100 totals .* != B110 totals/.test(e))).toBe(true);

      // Byte-level corruption (c): INI summary count != Z900 total
      const corruptIni = Buffer.from(exp.iniTxt);
      const iniB100Idx = corruptIni.indexOf(Buffer.from('\r\nB100', 'ascii')) + 2;
      expect(iniB100Idx).toBeGreaterThan(2);
      corruptIni.write('000000000099999', iniB100Idx + 4, 'ascii');
      const corruptZ900 = Buffer.from(exp.bkmvdataTxt);
      const z900Idx = corruptZ900.indexOf(Buffer.from('\r\nZ900', 'ascii')) + 2;
      expect(z900Idx).toBeGreaterThan(2);
      corruptZ900.write('000000000088888', z900Idx + 45, 'ascii');
      const vIniZ900 = validateOpenFormat131(corruptIni, corruptZ900, { now: new Date('2026-07-01T10:00:00Z') });
      expect(vIniZ900.valid).toBe(false);
      expect(vIniZ900.errors.some((e) => /INI\.TXT summary B100=/.test(e))).toBe(true);
      expect(vIniZ900.errors.some((e) => /Z900\[1155\] total=/.test(e))).toBe(true);

      // Byte-level corruption (d): D110 -> C100 sum mismatch
      const corruptD110 = Buffer.from(exp.bkmvdataTxt);
      const d110Idx = corruptD110.indexOf(Buffer.from('\r\nD110', 'ascii')) + 2;
      expect(d110Idx).toBeGreaterThan(2);
      corruptD110.write('+00000099999999', d110Idx + 270, 'ascii');
      const vD110 = validateOpenFormat131(exp.iniTxt, corruptD110, { now: new Date('2026-07-01T10:00:00Z') });
      expect(vD110.valid).toBe(false);
      expect(vD110.errors.some((e) => e.includes('D110 sum'))).toBe(true);

      // Byte-level corruption (e) (REG-07 Round 3): B100[1365] contra-account missing from B110!
      const corruptContra = Buffer.from(exp.bkmvdataTxt);
      const b100ContraIdx = corruptContra.indexOf(Buffer.from('\r\nB100', 'ascii')) + 2;
      corruptContra.write('MISSING999     ', b100ContraIdx + 187, 'ascii');
      const vContra = validateOpenFormat131(exp.iniTxt, corruptContra, { now: new Date('2026-07-01T10:00:00Z') });
      expect(vContra.valid).toBe(false);
      expect(vContra.errors.some((e) => /B100\[1365\].*MISSING999/i.test(e))).toBe(true);

      // Byte-level corruption (f) (REG-07 Round 3): C100[1225] counterparty account key missing from B110!
      const corruptC100Key = Buffer.from(exp.bkmvdataTxt);
      const c100Idx = corruptC100Key.indexOf(Buffer.from('\r\nC100', 'ascii')) + 2;
      expect(c100Idx).toBeGreaterThan(2);
      corruptC100Key.write('NOACCT999      ', c100Idx + 374, 'ascii');
      const vC100Key = validateOpenFormat131(exp.iniTxt, corruptC100Key, { now: new Date('2026-07-01T10:00:00Z') });
      expect(vC100Key.valid).toBe(false);
      expect(vC100Key.errors.some((e) => /C100\[1225\].*NOACCT999/i.test(e))).toBe(true);

      // REG-07 Round 11: Strict ISO-8859-8 byte-range & control-byte validation (0x1B ESC, 0x85 NEL, 0x7F DEL rejected!)
      for (const badByte of [0x1b, 0x85, 0x7f]) {
        const corruptCtrl = Buffer.from(exp.bkmvdataTxt);
        const b110CtrlIdx = corruptCtrl.indexOf(Buffer.from('\r\nB110', 'ascii')) + 2;
        corruptCtrl[b110CtrlIdx + 50] = badByte;
        const vCtrl = validateOpenFormat131(exp.iniTxt, corruptCtrl, { now: new Date('2026-07-01T10:00:00Z') });
        expect(vCtrl.valid).toBe(false);
        expect(vCtrl.errors.some((e) => /forbidden/i.test(e))).toBe(true);
      }

      // REG-07 Round 11: Canonical PACKAGE hash parity (TS vs SQL record_statutory_export) + BKMVDATA.ZIP binding!
      const expectedPkg = computeOpenFormatPackageSha256(
        exp.fileSha256Map['INI.TXT'],
        exp.fileSha256Map['BKMVDATA.TXT']
      );
      expect(exp.fileSha256Map.PACKAGE).toBe(expectedPkg);
      expect(vNew.fileSha256).toBe(expectedPkg);

      // Verify BKMVDATA.ZIP entry matches standalone BKMVDATA.TXT hash + round-trip extractOpenFormatFromZip on combined archive!
      const bkmZipEntries = unzipSync(new Uint8Array(exp.bkmvdataZip));
      expect(bkmZipEntries['BKMVDATA.TXT']).toBeTruthy();
      expect(crypto.createHash('sha256').update(Buffer.from(bkmZipEntries['BKMVDATA.TXT']!)).digest('hex')).toBe(
        exp.fileSha256Map['BKMVDATA.TXT']
      );
      const combinedZip = Buffer.from(
        zipSync({ 'INI.TXT': new Uint8Array(exp.iniTxt), 'BKMVDATA.TXT': new Uint8Array(exp.bkmvdataTxt) })
      );
      const zipExtracted = extractOpenFormatFromZip(combinedZip);
      expect(crypto.createHash('sha256').update(zipExtracted.iniBuf).digest('hex')).toBe(
        exp.fileSha256Map['INI.TXT']
      );
      expect(crypto.createHash('sha256').update(zipExtracted.bkmvBuf).digest('hex')).toBe(
        exp.fileSha256Map['BKMVDATA.TXT']
      );

      // Missing BKMVDATA.ZIP in file_sha256_map rejected by record_statutory_export!
      const mapNoZip = {
        'INI.TXT': exp.fileSha256Map['INI.TXT'],
        'BKMVDATA.TXT': exp.fileSha256Map['BKMVDATA.TXT'],
        PACKAGE: exp.fileSha256Map.PACKAGE,
      };
      await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (t3) => {
        await expectSqlReject(
          t3,
          `SELECT ledger.record_statutory_export($1,'OPEN_FORMAT_131',$2,$3,$4,'2026-01-01','2026-06-30','{}'::jsonb,'{}'::jsonb,$5::jsonb,$6)`,
          [live.tenantId, exp.primaryId15, exp.exportDirTimestamp, exp.exportPath, JSON.stringify(mapNoZip), live.ownerId],
          /REG07_EXPORT_HASH_MAP_INCOMPLETE/,
          '23514'
        );

        // Complete file_sha256_map (INI.TXT + BKMVDATA.TXT + BKMVDATA.ZIP + PACKAGE) succeeds in SQL!
        const expRec = await t3.query<{ id: string }>(
          `SELECT ledger.record_statutory_export($1,'OPEN_FORMAT_131',$2,$3,$4,'2026-02-01','2026-02-28','{}'::jsonb,'{}'::jsonb,$5::jsonb,$6) AS id`,
          [live.tenantId, exp.primaryId15, exp.exportDirTimestamp, exp.exportPath, JSON.stringify(exp.fileSha256Map), live.ownerId]
        );
        expect(expRec.rows[0]!.id).toBeTruthy();

        // REG-07 Round 11: upsert_open_format_transmission_file rejects BKM row spoofed as 'INI.TXT' or with mismatched hash!
        const r11TxTok = await issueApprovalToken(t3, live.tenantId, 'TRANSMIT_OPEN_FORMAT', live.ownerId, expRec.rows[0]!.id);
        const r11TxIdRes = await t3.query<{ id: string }>(
          `SELECT ledger.create_open_format_transmission($1,$2,'SANDBOX',510000011,'2026-02-01'::date,'2026-02-28'::date,NULL,'UNIQ-R11-BIND',$3,$4) AS id`,
          [live.tenantId, expRec.rows[0]!.id, r11TxTok, live.ownerId]
        );
        await expectSqlReject(
          t3,
          `SELECT ledger.upsert_open_format_transmission_file($1,$2,'BKM','INI.TXT','UID-SPOOF',10000,64,$3,NULL,64,1,0,'LINK_ISSUED',NULL,NULL)`,
          [live.tenantId, r11TxIdRes.rows[0]!.id, Buffer.from(exp.fileSha256Map['INI.TXT'], 'hex')],
          /REG07_TRANSMISSION_FILENAME_MISMATCH/,
          '23514'
        );
        await expectSqlReject(
          t3,
          `SELECT ledger.upsert_open_format_transmission_file($1,$2,'BKM','BKMVDATA.ZIP','UID-BADHASH',10000,64,$3,NULL,64,1,0,'LINK_ISSUED',NULL,NULL)`,
          [live.tenantId, r11TxIdRes.rows[0]!.id, crypto.randomBytes(32)],
          /REG07_TRANSMISSION_FILE_HASH_MISMATCH/,
          '23514'
        );

        // REG-07 Round 12: Status updates MUST remain bound to stored file_name, file_unique_id, file_sha256, actual_bytes, total_chunks!
        const bkmZipHash = Buffer.from(exp.fileSha256Map['BKMVDATA.ZIP'], 'hex');
        const bkmTxtHash = Buffer.from(exp.fileSha256Map['BKMVDATA.TXT'], 'hex');
        await t3.query(
          `SELECT ledger.upsert_open_format_transmission_file($1,$2,'BKM','BKMVDATA.ZIP','UID-BKM-ORIG',10000,$3,$4,NULL,$3,1,0,'LINK_ISSUED',NULL,NULL)`,
          [live.tenantId, r11TxIdRes.rows[0]!.id, exp.bkmvdataZip.length, bkmZipHash]
        );
        // Changing file_unique_id on update -> REG07_TRANSMISSION_FILE_IDENTITY_MISMATCH!
        await expectSqlReject(
          t3,
          `SELECT ledger.upsert_open_format_transmission_file($1,$2,'BKM','BKMVDATA.ZIP','UID-BKM-OTHER',10000,$3,$4,NULL,$3,1,1,'UPLOADED',NULL,NULL)`,
          [live.tenantId, r11TxIdRes.rows[0]!.id, exp.bkmvdataZip.length, bkmZipHash],
          /REG07_TRANSMISSION_FILE_IDENTITY_MISMATCH/,
          '23514'
        );
        // Switching permitted BKM filename from BKMVDATA.ZIP to BKMVDATA.TXT (even with valid BKMVDATA.TXT hash!) -> REG07_TRANSMISSION_FILE_IDENTITY_MISMATCH!
        await expectSqlReject(
          t3,
          `SELECT ledger.upsert_open_format_transmission_file($1,$2,'BKM','BKMVDATA.TXT','UID-BKM-ORIG',10000,$3,$4,NULL,$3,1,1,'UPLOADED',NULL,NULL)`,
          [live.tenantId, r11TxIdRes.rows[0]!.id, exp.bkmvdataZip.length, bkmTxtHash],
          /REG07_TRANSMISSION_FILE_IDENTITY_MISMATCH/,
          '23514'
        );
        // Exact matching file identity advances cleanly to UPLOADED -> APPROVED!
        await t3.query(
          `SELECT ledger.upsert_open_format_transmission_file($1,$2,'BKM','BKMVDATA.ZIP','UID-BKM-ORIG',10000,$3,$4,NULL,$3,1,1,'UPLOADED',NULL,NULL)`,
          [live.tenantId, r11TxIdRes.rows[0]!.id, exp.bkmvdataZip.length, bkmZipHash]
        );
        await t3.query(
          `SELECT ledger.upsert_open_format_transmission_file($1,$2,'BKM','BKMVDATA.ZIP','UID-BKM-ORIG',10000,$3,$4,NULL,$3,1,1,'APPROVED','OK',NULL)`,
          [live.tenantId, r11TxIdRes.rows[0]!.id, exp.bkmvdataZip.length, bkmZipHash]
        );
      });
    });
  });

  // ==========================================================================
  // REG-08: Exact sandbox host, Table 3.2 chunking, GCS 308 Range resume, Step 4 polling, DB persistence & state-machine trigger
  // ==========================================================================
  it('REG-08: uses exact ITA sandbox/prod hosts, Table 3.2 chunking, GCS 308 offset resume, Step 4 polling sequences, and DB-persisted forward-only archive', async () => {
    // 1. Exact sandbox & production upload-links hosts
    expect(getShaamEndpoints('SANDBOX').openFormatGetUploadLinks).toBe(
      'https://ita-api.taxes.gov.il/shaam/tsandbox/UniStructFileUploadLinksApi/v1/UploadingFile/GetUrlsForUploadingFiles'
    );
    expect(getShaamEndpoints('PRODUCTION').openFormatGetUploadLinks).toBe(
      'https://openapi.taxes.gov.il/shaam/production/UniStructFileUploadLinksApi/v1/UploadingFile/GetUrlsForUploadingFiles'
    );

    // 2. Addition 1 Table 3.2 chunking rules (official 250 MB = 262,144,000 B threshold!)
    const MiB = 1024 * 1024;
    expect(selectOpenFormatChunkSizeBytes(4096)).toBe(4096); // <= 32 MiB single PUT
    expect(selectOpenFormatChunkSizeBytes(32 * MiB)).toBe(32 * MiB);
    expect(selectOpenFormatChunkSizeBytes(100 * MiB)).toBe(32 * MiB); // <= 250 MiB -> 32 MiB
    expect(selectOpenFormatChunkSizeBytes(250 * MiB)).toBe(32 * MiB); // exact 250 MiB -> 32 MiB
    expect(selectOpenFormatChunkSizeBytes(251 * MiB)).toBe(64 * MiB); // > 250 MiB -> 64 MiB!
    expect(selectOpenFormatChunkSizeBytes(512 * MiB)).toBe(64 * MiB); // <= 1 GiB -> 64 MiB
    expect(selectOpenFormatChunkSizeBytes(1500 * MiB)).toBe(128 * MiB); // > 1 GiB -> 128 MiB
    expect(() => selectOpenFormatChunkSizeBytes(100 * MiB, 5 * MiB + 123)).toThrow(/REG08_INVALID_CHUNK_SIZE/);

    // 3. Interrupted chunk upload + official ITA Table 2.2 { success, data } envelope + Sec 4 FilesStatusApi array payload & PascalCase 'Approved'!
    const observedPutRanges: string[] = [];
    let failOnce = true;
    const resumeTransport: HttpTransport = async (req): Promise<{ status: number; headers: Record<string, string>; body: string }> => {
      if (req.url.includes('GetUrlsForUploadingFiles')) {
        return {
          status: 200,
          headers: {},
          body: JSON.stringify({
            success: true,
            data: {
              uniqueId: 'UNIQ-RESUME-001',
              files: [
                {
                  fileName: 'INI.TXT',
                  fileUniqueId: 'F-INI-RES',
                  signUrl: 'https://storage.googleapis.com/ita-upload/ini-res',
                  headers: { 'x-goog-resumable': 'start', 'x-goog-content-length-range': '0,10000' },
                },
                {
                  fileName: 'BKMVDATA.TXT',
                  fileUniqueId: 'F-BKM-RES',
                  signUrl: 'https://storage.googleapis.com/ita-upload/bkm-res',
                  headers: { 'x-goog-resumable': 'start', 'x-goog-content-length-range': '0,10000' },
                },
              ],
            },
            error: null,
          }),
        };
      }
      if (req.url.startsWith('https://storage.googleapis.com/') && req.method === 'POST') {
        return { status: 201, headers: { location: `${req.url}/sess-res` }, body: '' };
      }
      if (req.method === 'PUT') {
        const cr = req.headers['Content-Range'] ?? '';
        observedPutRanges.push(`${req.url.includes('bkm') ? 'BKM' : 'INI'}:${cr}`);
        if (req.url.includes('bkm') && cr === 'bytes 100-199/300' && failOnce) {
          failOnce = false;
          throw new Error('ECONNRESET mid-chunk');
        }
        if (cr === 'bytes */300') {
          // GCS reports bytes 0..149 committed!
          return { status: 308, headers: { Range: 'bytes=0-149' }, body: '' };
        }
        const m = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(cr);
        if (m && Number(m[2]) + 1 === Number(m[3])) {
          return { status: 200, headers: {}, body: '' };
        }
        return { status: 308, headers: { Range: `bytes=0-${m![2]}` }, body: '' };
      }
      if (req.url.includes('/FilesStatusApi/v1/Files/get-file-status')) {
        const arr = JSON.parse(req.body as string) as Array<{ fileName: string }>;
        expect(Array.isArray(arr)).toBe(true);
        return {
          status: 200,
          headers: {},
          body: JSON.stringify([
            { fileName: arr[0]!.fileName, status: 'Approved', isFound: true, errorCode: null, errorMessage: null },
          ]),
        };
      }
      throw new Error(`Unexpected URL: ${req.url}`);
    };

    const resumeClient = new ShaamClient('SANDBOX', async () => 'tok', resumeTransport, {
      sleepFn: async () => {},
    });
    const resResume = await resumeClient.transmitOpenFormat131({
      caseNumber: 510000011,
      startPeriod: '2026-01-01',
      endPeriod: '2026-06-30',
      iniBuffer: Buffer.alloc(60, 0x41),
      bkmBuffer: Buffer.alloc(300, 0x42),
      chunkSizeBytes: 100,
    });
    expect(resResume.overallStatus).toBe('APPROVED');
    expect(observedPutRanges).toContain('BKM:bytes */300');
    expect(observedPutRanges).toContain('BKM:bytes 150-249/300');
    expect(observedPutRanges).toContain('BKM:bytes 250-299/300');

    // 4. Step 4 Polling sequences:
    //    (a) PROCESSING -> PROCESSING -> APPROVED
    //    (b) PROCESSING -> REJECTED preserving verbatim Hebrew description 'שגיאת מבנה'
    //    (c) { isFound: false } -> NOT_FOUND
    //    (d) Exhausted PROCESSING stays PROCESSING (NEVER REJECTED!)
    const makePollingClient = (
      statusQueues: Record<string, Array<{ isFound: boolean; status?: string; description?: string; errorCode?: string }>>,
      maxPollAttempts = 5
    ) => {
      const counters: Record<string, number> = {};
      const transport: HttpTransport = async (req): Promise<{ status: number; headers: Record<string, string>; body: string }> => {
        if (req.url.includes('GetUrlsForUploadingFiles')) {
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              uniqueId: `UNIQ-POLL-${Math.random().toString(16).slice(2, 8)}`,
              files: [
                {
                  fileName: 'INI.TXT',
                  fileUniqueId: 'F-INI',
                  signUrl: 'https://storage.googleapis.com/ita-upload/ini',
                  headers: { 'x-goog-resumable': 'start', 'x-goog-content-length-range': '0,10000' },
                },
                {
                  fileName: 'BKMVDATA.TXT',
                  fileUniqueId: 'F-BKM',
                  signUrl: 'https://storage.googleapis.com/ita-upload/bkm',
                  headers: { 'x-goog-resumable': 'start', 'x-goog-content-length-range': '0,10000' },
                },
              ],
            }),
          };
        }
        if (req.method === 'POST' && req.url.includes('googleapis.com')) {
          return { status: 201, headers: { location: `${req.url}/sess` }, body: '' };
        }
        if (req.method === 'PUT') return { status: 200, headers: {}, body: '' };
        if (req.url.includes('/FilesStatusApi/v1/Files/get-file-status')) {
          const bodyArr = JSON.parse(req.body as string) as Array<{ fileName: string }>;
          expect(Array.isArray(bodyArr)).toBe(true);
          const uid = bodyArr[0]!.fileName;
          const logicalName = uid === 'F-INI' ? 'INI.TXT' : uid === 'F-BKM' ? 'BKMVDATA.TXT' : uid;
          const idx = counters[logicalName] ?? 0;
          counters[logicalName] = idx + 1;
          const q = statusQueues[logicalName]!;
          const item = q[Math.min(idx, q.length - 1)]!;
          return {
            status: 200,
            headers: {},
            body: JSON.stringify([
              {
                fileName: uid,
                isFound: item.isFound,
                status: item.status ?? '',
                errorCode: item.errorCode ?? null,
                errorMessage: item.description ?? null,
              },
            ]),
          };
        }
        throw new Error(`Unexpected URL: ${req.url}`);
      };
      return new ShaamClient('SANDBOX', async () => 'tok', transport, {
        sleepFn: async () => {},
        pollIntervalMs: 1,
        maxPollAttempts,
      });
    };

    const pollApproved = await makePollingClient({
      'INI.TXT': [{ isFound: true, status: 'PROCESSING' }, { isFound: true, status: 'PROCESSING' }, { isFound: true, status: 'APPROVED' }],
      'BKMVDATA.TXT': [{ isFound: true, status: 'PROCESSING' }, { isFound: true, status: 'APPROVED' }],
    }).transmitOpenFormat131({
      caseNumber: 510000011,
      startPeriod: '2026-01-01',
      endPeriod: '2026-06-30',
      iniBuffer: Buffer.alloc(50, 0x41),
      bkmBuffer: Buffer.alloc(50, 0x42),
    });
    expect(pollApproved.overallStatus).toBe('APPROVED');

    const pollRejected = await makePollingClient({
      'INI.TXT': [{ isFound: true, status: 'APPROVED' }],
      'BKMVDATA.TXT': [
        { isFound: true, status: 'PROCESSING' },
        { isFound: true, status: 'REJECTED', description: 'שגיאת מבנה', errorCode: 'E400' },
      ],
    }).transmitOpenFormat131({
      caseNumber: 510000011,
      startPeriod: '2026-01-01',
      endPeriod: '2026-06-30',
      iniBuffer: Buffer.alloc(50, 0x41),
      bkmBuffer: Buffer.alloc(50, 0x42),
    });
    expect(pollRejected.overallStatus).toBe('PARTIAL_REJECTED');
    const bkmRej = pollRejected.files.find((f) => f.fileKind === 'BKM')!;
    expect(bkmRej.status).toBe('REJECTED');
    expect(bkmRej.description).toBe('שגיאת מבנה');
    expect(bkmRej.rejectionReason).toBe('שגיאת מבנה');

    const pollNotFound = await makePollingClient({
      'INI.TXT': [{ isFound: false, description: 'לא נמצא' }],
      'BKMVDATA.TXT': [{ isFound: false, description: 'לא נמצא' }],
    }).transmitOpenFormat131({
      caseNumber: 510000011,
      startPeriod: '2026-01-01',
      endPeriod: '2026-06-30',
      iniBuffer: Buffer.alloc(50, 0x41),
      bkmBuffer: Buffer.alloc(50, 0x42),
    });
    expect(pollNotFound.overallStatus).toBe('NOT_FOUND');
    expect(pollNotFound.files.every((f) => f.status === 'NOT_FOUND' && f.isFound === false)).toBe(true);

    const pollStillProcessing = await makePollingClient(
      {
        'INI.TXT': [{ isFound: true, status: 'PROCESSING' }],
        'BKMVDATA.TXT': [{ isFound: true, status: 'PROCESSING' }],
      },
      2
    ).transmitOpenFormat131({
      caseNumber: 510000011,
      startPeriod: '2026-01-01',
      endPeriod: '2026-06-30',
      iniBuffer: Buffer.alloc(50, 0x41),
      bkmBuffer: Buffer.alloc(50, 0x42),
    });
    expect(pollStillProcessing.overallStatus).toBe('PROCESSING');
    expect(pollStillProcessing.overallStatus).not.toBe('REJECTED');

    // 5. Live PG16 DB persistence via transmitAndPersistOpenFormat131() + AEAD URI + export-type guard + 42501 + forward-only state machine!
    let exp131Id = '';
    let exp856Id = '';
    const txIniSha = crypto.createHash('sha256').update(Buffer.alloc(64, 0x41)).digest('hex');
    const txBkmvSha = crypto.createHash('sha256').update(Buffer.alloc(128, 0x42)).digest('hex');
    const txPkgSha = crypto.createHash('sha256').update(`INI.TXT:${txIniSha}\nBKMVDATA.TXT:${txBkmvSha}`, 'utf8').digest('hex');
    const txHashMapJson = JSON.stringify({ 'INI.TXT': txIniSha, 'BKMVDATA.TXT': txBkmvSha, PACKAGE: txPkgSha });
    await withAdminClient(async (ac) => {
      await ac.query(`SELECT set_config('app.tenant_id', $1, false)`, [live.tenantId]);
      const r131 = await ac.query<{ id: string }>(
        `INSERT INTO ledger.statutory_exports (
           tenant_id, export_type, primary_id_15, period_from, period_to, registered_edition, build_id,
           record_counts, summary_totals, file_sha256_map, audit_chain_head_hash, exported_by
         ) VALUES ($1,'OPEN_FORMAT_131','131131131131131','2026-01-01','2026-06-30','v1.4','b1','{}','{}',$2::jsonb,$3,$4)
         RETURNING id`,
        [live.tenantId, txHashMapJson, crypto.randomBytes(32), live.ownerId]
      );
      const r856 = await ac.query<{ id: string }>(
        `INSERT INTO ledger.statutory_exports (
           tenant_id, export_type, primary_id_15, period_from, period_to, registered_edition, build_id,
           record_counts, summary_totals, file_sha256_map, audit_chain_head_hash, exported_by
         ) VALUES ($1,'FORM_856','856856856856856','2026-01-01','2026-06-30','v1.4','b1','{}','{}','{}',$2,$3)
         RETURNING id`,
        [live.tenantId, crypto.randomBytes(32), live.ownerId]
      );
      exp131Id = r131.rows[0]!.id;
      exp856Id = r856.rows[0]!.id;
    });

    const encKey = crypto.randomBytes(32);
    let exp131JulId = '';
    await withAdminClient(async (ac) => {
      const rJul = await ac.query<{ id: string }>(
        `INSERT INTO ledger.statutory_exports (
           tenant_id, export_type, primary_id_15, period_from, period_to, registered_edition, build_id,
           record_counts, summary_totals, file_sha256_map, audit_chain_head_hash, exported_by
         ) VALUES ($1,'OPEN_FORMAT_131','131131131131132','2026-07-01','2026-07-31','v1.4','b1','{}','{}',$2::jsonb,$3,$4)
         RETURNING id`,
        [live.tenantId, txHashMapJson, crypto.randomBytes(32), live.ownerId]
      );
      exp131JulId = rJul.rows[0]!.id;
    });
    let txTokWrong = '';
    let txTokOk = '';
    let txTokRej = '';
    let txTokMono = '';
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      txTokWrong = await issueApprovalToken(c, live.tenantId, 'TRANSMIT_OPEN_FORMAT', live.ownerId, exp856Id);
      txTokOk = await issueApprovalToken(c, live.tenantId, 'TRANSMIT_OPEN_FORMAT', live.ownerId, exp131Id);
      txTokRej = await issueApprovalToken(c, live.tenantId, 'TRANSMIT_OPEN_FORMAT', live.ownerId, exp131JulId);
      txTokMono = await issueApprovalToken(c, live.tenantId, 'TRANSMIT_OPEN_FORMAT', live.ownerId, exp131Id);

      // Missing TRANSMIT_OPEN_FORMAT token -> REG08_APPROVAL_TOKEN_REQUIRED!
      await expectSqlReject(
        c,
        `SELECT ledger.create_open_format_transmission($1,$2,'SANDBOX',510000011,'2026-01-01'::date,'2026-06-30'::date,NULL,'UNIQ-NO-TOKEN',NULL,$3)`,
        [live.tenantId, exp131Id, live.ownerId],
        /REG08_APPROVAL_TOKEN_REQUIRED/,
        '42501'
      );

      // Non-OPEN_FORMAT_131 statutory_export_id (FORM_856) -> REJECTED REG08_INVALID_EXPORT_TYPE!
      await expectSqlReject(
        c,
        `SELECT ledger.create_open_format_transmission($1,$2,'SANDBOX',510000011,'2026-01-01'::date,'2026-06-30'::date,NULL,'UNIQ-WRONG-TYPE',$3,$4)`,
        [live.tenantId, exp856Id, txTokWrong, live.ownerId],
        /REG08_INVALID_EXPORT_TYPE/
      );

      // il_erp_tier3_post MUST be denied finalize_open_format_transmission_status (il_erp_shaam_worker ONLY!)
      await expectSqlReject(
        c,
        `SELECT ledger.finalize_open_format_transmission_status($1, $2, 'APPROVED', '{}'::jsonb)`,
        [live.tenantId, exp131Id],
        /permission denied/i,
        '42501'
      );
    });

    await withRing2RoleTx(COMP_DB, 'il_erp_shaam_worker', live.tenantId, async (c) => {
      // Persist full approved transmission via transmitAndPersistOpenFormat131() under il_erp_shaam_worker
      const persistClient = makePollingClient({
        'INI.TXT': [{ isFound: true, status: 'APPROVED' }],
        'BKMVDATA.TXT': [{ isFound: true, status: 'APPROVED' }],
      });
      const persisted = await persistClient.transmitAndPersistOpenFormat131(c, {
        tenantId: live.tenantId,
        statutoryExportId: exp131Id,
        approvalTokenId: txTokOk,
        actorId: live.ownerId,
        encryptionKey: encKey,
        caseNumber: 510000011,
        startPeriod: '2026-01-01',
        endPeriod: '2026-06-30',
        iniBuffer: Buffer.alloc(64, 0x41),
        bkmBuffer: Buffer.alloc(128, 0x42),
      });
      expect(persisted.overallStatus).toBe('APPROVED');

      const dbFiles = await c.query<{ file_kind: string; file_status: string; resumable_upload_uri_enc: Buffer }>(
        `SELECT file_kind, file_status, resumable_upload_uri_enc
           FROM ledger.open_format_transmission_files
          WHERE transmission_id = $1
          ORDER BY file_kind`,
        [persisted.transmissionId]
      );
      expect(dbFiles.rows).toHaveLength(2);
      const aad = ShaamOAuthTokenVault.buildAad(live.tenantId, 'SANDBOX');
      for (const f of dbFiles.rows) {
        expect(f.file_status).toBe('APPROVED');
        // Zero plaintext GCS URL stored!
        expect(f.resumable_upload_uri_enc.toString('utf8')).not.toContain('storage.googleapis.com');
        const decryptedUrl = ShaamOAuthTokenVault.decryptToken(f.resumable_upload_uri_enc, encKey, aad);
        expect(decryptedUrl).toMatch(/^https:\/\/storage\.googleapis\.com\/ita-upload\//);
      }

      // Direct UPDATE -> 42501 permission denied!
      await expectSqlReject(
        c,
        `UPDATE ledger.open_format_transmissions SET overall_status = 'REJECTED' WHERE id = $1`,
        [persisted.transmissionId],
        /permission denied/i,
        '42501'
      );

      // Terminal REJECTED -> APPROVED state transition via guarded RPC -> REG08_TX_TERMINAL!
      const rejClient = makePollingClient({
        'INI.TXT': [{ isFound: true, status: 'REJECTED', description: 'שגיאה' }],
        'BKMVDATA.TXT': [{ isFound: true, status: 'REJECTED', description: 'שגיאה' }],
      });
      const rejPersisted = await rejClient.transmitAndPersistOpenFormat131(c, {
        tenantId: live.tenantId,
        statutoryExportId: exp131JulId,
        approvalTokenId: txTokRej,
        actorId: live.ownerId,
        encryptionKey: encKey,
        caseNumber: 510000011,
        startPeriod: '2026-07-01',
        endPeriod: '2026-07-31',
        iniBuffer: Buffer.alloc(64, 0x41),
        bkmBuffer: Buffer.alloc(128, 0x42),
      });
      expect(rejPersisted.overallStatus).toBe('REJECTED');

      await expectSqlReject(
        c,
        `SELECT ledger.finalize_open_format_transmission_status($1, $2, 'APPROVED', '{}'::jsonb)`,
        [live.tenantId, rejPersisted.transmissionId],
        /REG08_STATUS_EVIDENCE_MISMATCH|REG08_TX_TERMINAL/
      );

      // REG-08 Round 3: HTTP 400 / errorCode 400 ('אין דרישה') -> NO_DEMAND!
      const noDemandClient = new ShaamClient('SANDBOX', async () => 'tok', async () => ({
        status: 400,
        headers: {},
        body: JSON.stringify({ success: false, errorCode: 400, errorMessage: 'אין דרישה לשידור' }),
      }));
      const ndRes = await noDemandClient.transmitOpenFormat131({
        caseNumber: 510000011,
        startPeriod: '2026-08-01',
        endPeriod: '2026-08-31',
        iniBuffer: Buffer.alloc(40, 0x41),
        bkmBuffer: Buffer.alloc(40, 0x42),
      });
      expect(ndRes.overallStatus).toBe('NO_DEMAND');

      // REG-08 Round 3 & Round 5: Non-terminal backward transition (PROCESSING -> LINKS_ISSUED) -> REG08_TX_BACKWARD_TRANSITION + cannot APPROVED without terminal INI & BKM!
      const activeTx = await c.query<{ id: string }>(
        `SELECT ledger.create_open_format_transmission($1,$2,'SANDBOX',510000011,'2026-01-01'::date,'2026-06-30'::date,NULL,'UNIQ-MONOTONIC-01',$3,$4) AS id`,
        [live.tenantId, exp131Id, txTokMono, live.ownerId]
      );
      await c.query(
        `SELECT ledger.finalize_open_format_transmission_status($1, $2, 'PROCESSING', '{}'::jsonb)`,
        [live.tenantId, activeTx.rows[0]!.id]
      );
      await expectSqlReject(
        c,
        `SELECT ledger.finalize_open_format_transmission_status($1, $2, 'LINKS_ISSUED', '{}'::jsonb)`,
        [live.tenantId, activeTx.rows[0]!.id],
        /REG08_TX_BACKWARD_TRANSITION/,
        '42501'
      );
      // Cannot mark APPROVED without both terminal INI & BKM file rows (REG08_MISSING_FILE_EVIDENCE)!
      await expectSqlReject(
        c,
        `SELECT ledger.finalize_open_format_transmission_status($1, $2, 'APPROVED', '{}'::jsonb)`,
        [live.tenantId, activeTx.rows[0]!.id],
        /REG08_MISSING_FILE_EVIDENCE/,
        '23514'
      );
    });
    await withAdminClient(async (ac) => {
      const txTokConsumed = await ac.query<{ consumed_at: Date | null }>(
        `SELECT consumed_at FROM ledger.approval_tokens WHERE id = $1`,
        [txTokMono]
      );
      expect(txTokConsumed.rows[0]!.consumed_at).not.toBeNull();
    });
  });

  // ==========================================================================
  // REG-09: PROFORMA_332 legend on >5K approved 332, Sec 40b CHECK + flushSec40bOutageLog(), action=3 outbox, SHAAM_DECISION token, buyer 700 match, UTC invoice_date, intra-union 310 appendix
  // ==========================================================================
  it('REG-09: preserves PROFORMA_332 legend, enforces Sec 40b window & recovery flush, writes action=3 outbox, validates SHAAM_DECISION token & buyer 700 exact match, emits UTC invoice_date, and enforces intra-union 310 appendix', async () => {
    expect(MANDATORY_PRINT_LEGENDS_HE.PROFORMA_332).toBe(
      'אישור זה אינו מהווה מספר הקצאה ולא ניתן לקזז באמצעותו את מס התשומות'
    );
    expect(MANDATORY_PRINT_LEGENDS_HE.OUTAGE_40B).toContain('40ב');

    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const makeSalesDoc = async (
        docType: '305' | '310' | '332',
        net: bigint,
        vat: bigint,
        docDate: string,
        periodId: string,
        vatRuleId: string,
        extra: { appendix?: unknown } = {}
      ) => {
        const d = await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
             intra_union_itemized_appendix_jsonb,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,$2,'DRAFT',$3,$4,$4,$4,$5,$6::jsonb,$7,0,0,$7,$8,$9,$10) RETURNING id`,
          [
            live.tenantId,
            docType,
            live.customers.b2b1,
            docDate,
            periodId,
            extra.appendix !== undefined ? JSON.stringify(extra.appendix) : null,
            net.toString(),
            vat.toString(),
            (net + vat).toString(),
            live.ownerId,
          ]
        );
        await c.query(
          `INSERT INTO ledger.document_lines (
             tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
             vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
           ) VALUES ($1,$2,1,'2','שורת בדיקה',10000,$3,0,$4,$5,$6,$7)`,
          [
            live.tenantId,
            d.rows[0]!.id,
            (net * 10_000n).toString(),
            net.toString(),
            vatRuleId,
            vat > 0n ? 1800 : 0,
            vat.toString(),
          ]
        );
        return d.rows[0]!.id;
      };

      // 1. Strict >5,000.00 threshold + invoice_date YYYY-MM-DD (BH-37, spec 04 table 2.1 row 12) + 0% VAT exclusion
      const exact5kId = await makeSalesDoc('305', 500_000n, 90_000n, '2026-06-15', live.periods2026[6]!, live.vatRules.output18);
      const exact5kFin = await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        exact5kId,
        live.ownerId,
      ]);
      // BH-126 (round 6): the allocation test reads the VAT column: VAT 900.00 >= min_vat_amount_agorot 900.00 needs an
      // allocation, so the exact-5,000 net document now waits for SHAAM. The old expectation (FINALIZED) held the defect.
      expect(exact5kFin.rows[0]!.final_status).toBe('PENDING_SHAAM');

      const over5kId = await makeSalesDoc('305', 500_001n, 90_000n, '2026-06-15', live.periods2026[6]!, live.vatRules.output18);
      const over5kFin = await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        over5kId,
        live.ownerId,
      ]);
      expect(over5kFin.rows[0]!.final_status).toBe('PENDING_SHAAM');

      const allocRow = await c.query<{ invoice_date: string; payment_amount: number }>(
        `SELECT request_payload->>'invoice_date' AS invoice_date,
                (request_payload->>'payment_amount')::numeric::float8 AS payment_amount
           FROM ledger.shaam_allocations
          WHERE tenant_id = $1 AND document_id = $2`,
        [live.tenantId, over5kId]
      );
      // BH-37: invoice_date is A10 YYYY-MM-DD (spec 04 table 2.1 row 12; raw israel-invoices-v2-en.pdf table 2.1)
      expect(allocRow.rows[0]!.invoice_date).toBe('2026-06-15');
      expect(allocRow.rows[0]!.payment_amount).toBe(5000.01);

      const zeroVatId = await makeSalesDoc('305', 2_000_000n, 0n, '2026-06-15', live.periods2026[6]!, live.r2VatRules.output0S);
      const zeroVatFin = await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        zeroVatId,
        live.ownerId,
      ]);
      expect(zeroVatFin.rows[0]!.final_status).toBe('FINALIZED');

      // 2. Above-threshold Proforma 332 (6,000 ILS) -> PENDING_SHAAM with PROFORMA_332 legend, and RETAINS PROFORMA_332 after APPROVED!
      const prof332Id = await makeSalesDoc('332', 600_000n, 108_000n, '2026-06-15', live.periods2026[6]!, live.vatRules.output18);
      const profFin = await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        prof332Id,
        live.ownerId,
      ]);
      expect(profFin.rows[0]!.final_status).toBe('PENDING_SHAAM');
      const profLegPending = await c.query<{ mandatory_print_legend_code: string }>(
        `SELECT mandatory_print_legend_code FROM ledger.documents WHERE id = $1`,
        [prof332Id]
      );
      expect(profLegPending.rows[0]!.mandatory_print_legend_code).toBe('PROFORMA_332');

      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'APPROVED','RESPONDED',$3,'202606150000012345')`,
        [live.tenantId, prof332Id, live.ownerId]
      );
      const profLegFinal = await c.query<{ status: string; mandatory_print_legend_code: string }>(
        `SELECT status, mandatory_print_legend_code FROM ledger.documents WHERE id = $1`,
        [prof332Id]
      );
      expect(profLegFinal.rows[0]!.status).toBe('FINALIZED');
      expect(profLegFinal.rows[0]!.mandatory_print_legend_code).toBe('PROFORMA_332');

      // 3. Sec 40b outage window CHECK (derived duration from started_at..resolved_at, stale unresolved rejected, OFFICIAL_ITA_DECLARATION requires duration>=180) + flushSec40bOutageLog()!
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'OUTAGE_40B','NOT_SENT',$3)`,
        [live.tenantId, over5kId, live.ownerId],
        /SHAAM_OUTAGE_40B_UNDECLARED/
      );

      // GT_5H_0800_2400 with only 180m actual elapsed span -> chk_shaam_outage_sec40b_window!
      await expectSqlReject(
        c,
        `INSERT INTO ledger.shaam_outage_declarations (
           tenant_id, started_at, declared_at, resolved_at, outage_window_kind, ita_announcement_ref, declared_by
         ) VALUES ($1, '2026-06-15T09:00:00+03:00'::timestamptz, '2026-06-15T12:00:00+03:00'::timestamptz, '2026-06-15T12:00:00+03:00'::timestamptz, 'GT_5H_0800_2400', 'ITA-BAD-180M', $2)`,
        [live.tenantId, live.ownerId],
        /chk_shaam_outage_sec40b_window/,
        '23514'
      );

      // WINDOW_1300_1600 that does NOT span 13:00..16:00 IL time -> chk_shaam_outage_sec40b_window!
      await expectSqlReject(
        c,
        `INSERT INTO ledger.shaam_outage_declarations (
           tenant_id, started_at, declared_at, resolved_at, outage_window_kind, ita_announcement_ref, declared_by
         ) VALUES ($1, '2026-06-15T13:30:00+03:00'::timestamptz, '2026-06-15T16:30:00+03:00'::timestamptz, '2026-06-15T16:30:00+03:00'::timestamptz, 'WINDOW_1300_1600', 'ITA-BAD-1330', $2)`,
        [live.tenantId, live.ownerId],
        /chk_shaam_outage_sec40b_window/,
        '23514'
      );

      // Valid resolved GT_5H_0800_2400 (360m derived) & WINDOW_1300_1600 (185m spanning 13:00..16:05) + stale unresolved outage (>48h ago) ignored by OUTAGE_40B!
      await c.query(
        `INSERT INTO ledger.shaam_outage_declarations (
           tenant_id, started_at, declared_at, resolved_at, outage_window_kind, ita_announcement_ref, declared_by
         ) VALUES
           ($1, '2026-06-15T09:00:00+03:00'::timestamptz, '2026-06-15T15:00:00+03:00'::timestamptz, '2026-06-15T15:00:00+03:00'::timestamptz, 'GT_5H_0800_2400', 'ITA-40B-360M-HIST', $2),
           ($1, '2026-06-16T12:55:00+03:00'::timestamptz, '2026-06-16T16:05:00+03:00'::timestamptz, '2026-06-16T16:05:00+03:00'::timestamptz, 'WINDOW_1300_1600', 'ITA-40B-1316-HIST', $2),
           ($1, now() - INTERVAL '72 hours', now() - INTERVAL '66 hours', NULL, 'OFFICIAL_ITA_DECLARATION', 'ITA-STALE-72H', $2)`,
        [live.tenantId, live.ownerId]
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'OUTAGE_40B','NOT_SENT',$3)`,
        [live.tenantId, over5kId, live.ownerId],
        /SHAAM_OUTAGE_40B_UNDECLARED/,
        '42501'
      );

      // Active current official ITA outage covering issue_timestamp (non-stale, >=180m elapsed) -> SUCCEEDS!
      await c.query(
        `INSERT INTO ledger.shaam_outage_declarations (
           tenant_id, started_at, declared_at, outage_window_kind, duration_minutes, ita_announcement_ref, declared_by
         ) VALUES ($1, now() - INTERVAL '4 hours', now(), 'OFFICIAL_ITA_DECLARATION', 240, 'ITA-40B-LIVE-240M', $2)`,
        [live.tenantId, live.ownerId]
      );
      await c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'OUTAGE_40B','NOT_SENT',$3)`, [
        live.tenantId,
        over5kId,
        live.ownerId,
      ]);

      const recoveryClient = new ShaamClient('PRODUCTION', async () => 'tok', async () => ({
        status: 200,
        headers: {},
        body: JSON.stringify({ confirmation_number: '202606150000999888', status: 200 }),
      }));
      const flushed = await recoveryClient.flushSec40bOutageLog(c, live.tenantId, live.ownerId);
      expect(flushed).toEqual({ processed: 1, acknowledged: 1, refused: 0, failed: 0 });
      const outageAfter = await c.query<{ transmission_status: string; shaam_ack_ref: string }>(
        `SELECT transmission_status, shaam_ack_ref FROM ledger.shaam_outage_invoice_log WHERE tenant_id = $1 AND document_id = $2`,
        [live.tenantId, over5kId]
      );
      expect(outageAfter.rows[0]!.transmission_status).toBe('ACKNOWLEDGED');
      expect(outageAfter.rows[0]!.shaam_ack_ref).toBe('202606150000999888');

      // REG-09 Round 4: Verify flushSec40bOutageLog attached the late allocation number to the finalized outage invoice's VAT fact!
      const attachedAlloc = await c.query<{ allocation_number: string | null }>(
        `SELECT jvf.allocation_number
           FROM ledger.journal_vat_facts jvf
           JOIN ledger.journal_entries je ON je.id = jvf.journal_entry_id
          WHERE jvf.tenant_id = $1 AND je.source_doc_id = $2`,
        [live.tenantId, over5kId]
      );
      expect(attachedAlloc.rows[0]!.allocation_number).toBe('202606150000999888');

      // REG-09 Round 4: Sec 40b retry of FAILED_RETRY + refusal body -> REFUSED_NEEDS_DECISION!
      const retryOutageId = await makeSalesDoc('305', 620_000n, 111_600n, '2026-06-15', live.periods2026[6]!, live.vatRules.output18);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, retryOutageId, live.ownerId]);
      await c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'OUTAGE_40B','NOT_SENT',$3)`, [live.tenantId, retryOutageId, live.ownerId]);

      const fail500Client = new ShaamClient('PRODUCTION', async () => 'tok', async () => ({
        status: 503,
        headers: {},
        body: JSON.stringify({ error: 'temporary unavailable' }),
      }));
      const failFlush = await fail500Client.flushSec40bOutageLog(c, live.tenantId, live.ownerId);
      expect(failFlush).toEqual({ processed: 1, acknowledged: 0, refused: 0, failed: 1 });

      const retryOkClient = new ShaamClient('PRODUCTION', async () => 'tok', async () => ({
        status: 200,
        headers: {},
        body: JSON.stringify({ confirmation_number: '202606150000777666', status: 200 }),
      }));
      const retryFlush = await retryOkClient.flushSec40bOutageLog(c, live.tenantId, live.ownerId);
      expect(retryFlush).toEqual({ processed: 1, acknowledged: 1, refused: 0, failed: 0 });

      const refOutageId = await makeSalesDoc('305', 630_000n, 113_400n, '2026-06-15', live.periods2026[6]!, live.vatRules.output18);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, refOutageId, live.ownerId]);
      await c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'OUTAGE_40B','NOT_SENT',$3)`, [live.tenantId, refOutageId, live.ownerId]);
      const refuseBodyClient = new ShaamClient('PRODUCTION', async () => 'tok', async () => ({
        status: 200,
        headers: {},
        body: JSON.stringify({ status: 460, message: 'Business refusal without allocation' }),
      }));
      const refuseFlush = await refuseBodyClient.flushSec40bOutageLog(c, live.tenantId, live.ownerId);
      expect(refuseFlush).toEqual({ processed: 1, acknowledged: 0, refused: 1, failed: 0 });
      const refLog = await c.query<{ transmission_status: string }>(
        `SELECT transmission_status FROM ledger.shaam_outage_invoice_log WHERE tenant_id = $1 AND document_id = $2`,
        [live.tenantId, refOutageId]
      );
      expect(refLog.rows[0]!.transmission_status).toBe('REFUSED_NEEDS_DECISION');

      // REG-09 Round 4: APPROVED outcome without >=9 non-zero allocation digits -> SHAAM_APPROVED_REQUIRES_ALLOCATION!
      const noAllocAppId = await makeSalesDoc('305', 640_000n, 115_200n, '2026-06-15', live.periods2026[6]!, live.vatRules.output18);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, noAllocAppId, live.ownerId]);
      for (const badAlloc of [null, '', '000000000', '12345']) {
        await expectSqlReject(
          c,
          `SELECT * FROM ledger.record_shaam_outcome($1,$2,'APPROVED','RESPONDED',$3,$4)`,
          [live.tenantId, noAllocAppId, live.ownerId, badAlloc],
          /SHAAM_APPROVED_REQUIRES_ALLOCATION/,
          '23514'
        );
      }

      // 4. SHAAM_DECISION approval token is MANDATORY (reject missing token AND wrong-target token, consume valid token)
      const decDocId = await makeSalesDoc('305', 650_000n, 117_000n, '2026-06-15', live.periods2026[6]!, live.vatRules.output18);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, decDocId, live.ownerId]);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CONTINUE','RESPONDED',$3)`,
        [live.tenantId, decDocId, live.ownerId],
        /SHAAM_DECISION_TOKEN_REQUIRED/,
        '42501'
      );
      const wrongTargetTok = await issueApprovalToken(c, live.tenantId, 'SHAAM_DECISION', live.ownerId, exact5kId);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CONTINUE','RESPONDED',$3,NULL,NULL,NULL,NULL,$4)`,
        [live.tenantId, decDocId, live.ownerId, wrongTargetTok],
        /INVALID_SHAAM_DECISION_TOKEN/,
        '42501'
      );
      const validDecTok = await issueApprovalToken(c, live.tenantId, 'SHAAM_DECISION', decisionApproverId, decDocId);
      // Without prior REFUSED_460/461 -> SHAAM_DECISION_REQUIRES_REFUSAL!
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CONTINUE','RESPONDED',$3,NULL,NULL,NULL,NULL,$4)`,
        [live.tenantId, decDocId, live.ownerId, validDecTok],
        /SHAAM_DECISION_REQUIRES_REFUSAL/,
        '23514'
      );
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','Refused by SHAAM','{"status":460}'::jsonb)`,
        [live.tenantId, decDocId, live.ownerId]
      );
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'DECISION_CONTINUE','RESPONDED',$3,NULL,NULL,NULL,NULL,$4)`,
        [live.tenantId, decDocId, live.ownerId, validDecTok]
      );
      const decTokRow = await c.query<{ consumed_at: Date | null }>(
        `SELECT consumed_at FROM ledger.approval_tokens WHERE id = $1`,
        [validDecTok]
      );
      expect(decTokRow.rows[0]!.consumed_at).not.toBeNull();

      // 5. REG-09 Round 4: reissue_reverse_charge_action3() requires REFUSED_460/461, doc-bound SHAAM_DECISION token, 0% OUTPUT VAT rule, AND works on consolidated 310!
      const rcOrigId = await makeSalesDoc('305', 700_000n, 126_000n, '2026-06-15', live.periods2026[6]!, live.vatRules.output18);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, rcOrigId, live.ownerId]);
      const rcTok = await issueApprovalToken(c, live.tenantId, 'SHAAM_DECISION', decisionApproverId, rcOrigId);

      // (a) Missing token -> SHAAM_DECISION_TOKEN_REQUIRED!
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.reissue_reverse_charge_action3($1,$2,'CONSENT-RC-2026',$3,$4,'SP-ALLOC-3')`,
        [live.tenantId, rcOrigId, live.r2VatRules.output0S, live.ownerId],
        /SHAAM_DECISION_TOKEN_REQUIRED/,
        '42501'
      );
      // (b) Never-refused QUEUED document -> SHAAM_ACTION3_REQUIRES_REFUSAL!
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.reissue_reverse_charge_action3($1,$2,'CONSENT-RC-2026',$3,$4,'SP-ALLOC-3',$5)`,
        [live.tenantId, rcOrigId, live.r2VatRules.output0S, live.ownerId, rcTok],
        /SHAAM_ACTION3_REQUIRES_REFUSAL/,
        '23514'
      );
      // Record actual REFUSED_460 refusal
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','Refused by SHAAM','{"status":460}'::jsonb)`,
        [live.tenantId, rcOrigId, live.ownerId]
      );
      // (c) Non-zero 18% VAT rule -> SHAAM_ACTION3_REQUIRES_ZERO_OUTPUT_VAT_RULE!
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.reissue_reverse_charge_action3($1,$2,'CONSENT-RC-2026',$3,$4,'SP-ALLOC-3',$5)`,
        [live.tenantId, rcOrigId, live.vatRules.output18, live.ownerId, rcTok],
        /SHAAM_ACTION3_REQUIRES_ZERO_OUTPUT_VAT_RULE/,
        '23514'
      );
      // (d) Valid refused 305 + doc-bound SHAAM_DECISION token + 0% OUTPUT rule -> SUCCEEDS & writes REVERSE_CHARGE_A3 outbox!
      const rcRes = await c.query<{ new_doc_id: string }>(
        `SELECT new_doc_id FROM ledger.reissue_reverse_charge_action3($1,$2,'CONSENT-RC-2026',$3,$4,'SP-ALLOC-3',$5)`,
        [live.tenantId, rcOrigId, live.r2VatRules.output0S, live.ownerId, rcTok]
      );
      const a3Outbox = await c.query<{ request_kind: string; status: string }>(
        `SELECT request_kind, status FROM ledger.shaam_allocations WHERE tenant_id = $1 AND document_id = $2`,
        [live.tenantId, rcRes.rows[0]!.new_doc_id]
      );
      expect(a3Outbox.rows).toHaveLength(1);
      expect(a3Outbox.rows[0]!.request_kind).toBe('REVERSE_CHARGE_A3');
      expect(a3Outbox.rows[0]!.status).toBe('QUEUED');

      // (e) Refused consolidated 310 -> action=3 resolves default 305 series (no 23503 FK crash!) and finalizes!
      const rc310Id = await makeSalesDoc('310', 710_000n, 127_800n, '2026-06-15', live.periods2026[6]!, live.vatRules.output18);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, rc310Id, live.ownerId]);
      await c.query(
        `SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_461','RESPONDED',$3,NULL,'461','Refused 310','{"status":461}'::jsonb)`,
        [live.tenantId, rc310Id, live.ownerId]
      );
      const rc310Tok = await issueApprovalToken(c, live.tenantId, 'SHAAM_DECISION', decisionApproverId, rc310Id);
      const rc310Res = await c.query<{ new_doc_id: string; new_je_no: string }>(
        `SELECT new_doc_id, new_je_no::text FROM ledger.reissue_reverse_charge_action3($1,$2,'CONSENT-RC-310',$3,$4,'SP-ALLOC-310',$5)`,
        [live.tenantId, rc310Id, live.r2VatRules.output0S, live.ownerId, rc310Tok]
      );
      expect(rc310Res.rows[0]!.new_doc_id).toBeTruthy();
      expect(Number(rc310Res.rows[0]!.new_je_no)).toBeGreaterThan(0);

      // 6. Buyer-side 700 verification: rejects mismatched net_agorot_extracted OR supplier_vat_id_extracted!
      await c.query(
        `INSERT INTO ledger.ap_inbox_invoices (
           tenant_id, source_channel, recipient_vat_id_extracted, supplier_id, supplier_vat_id_extracted,
           supplier_doc_no_extracted, doc_date_extracted, net_agorot_extracted, vat_agorot_extracted,
           total_agorot_extracted, shaam_confirmation_number_full, shaam_verify_status, shaam_verified_at
         ) VALUES ($1,'SHAAM_MULTI_PULL','510000011',$2,'510000060','SUP-700-OK','2026-06-15',600000,108000,708000,'CONF-700-EXACT','VERIFIED_MATCH',now())`,
        [live.tenantId, live.suppliers.local1]
      );

      const make700 = async (supplierId: string, supDocNo: string, net: bigint, vat: bigint) => {
        const d700 = await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, supplier_id, supplier_doc_no, supplier_allocation_number_full,
             doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'700','DRAFT',$2,$3,'CONF-700-EXACT','2026-06-15','2026-06-15','2026-06-15',$4,
                     $5,0,0,$5,$6,$7,$8) RETURNING id`,
          [live.tenantId, supplierId, supDocNo, live.periods2026[6]!, net.toString(), vat.toString(), (net + vat).toString(), live.ownerId]
        );
        await c.query(
          `INSERT INTO ledger.document_lines (
             tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
             vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
           ) VALUES ($1,$2,1,'2','רכש ספק',10000,$3,0,$4,$5,1800,$6)`,
          [live.tenantId, d700.rows[0]!.id, (net * 10_000n).toString(), net.toString(), live.vatRules.input18Full, vat.toString()]
        );
        return d700.rows[0]!.id;
      };

      const badAmt700 = await make700(live.suppliers.local1, 'SUP-700-BADAMT', 700_000n, 126_000n);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, badAmt700, live.ownerId],
        /AP_SHAAM_VERIFICATION_REQUIRED/
      );

      const badSup700 = await make700(live.suppliers.local2, 'SUP-700-BADSUP', 600_000n, 108_000n);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, badSup700, live.ownerId],
        /AP_SHAAM_VERIFICATION_REQUIRED/
      );

      const good700 = await make700(live.suppliers.local1, 'SUP-700-GOOD', 600_000n, 108_000n);
      const finGood700 = await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [
        live.tenantId,
        good700,
        live.ownerId,
      ]);
      expect(finGood700.rows[0]!.final_status).toBe('FINALIZED');
    });

    // 7. Intra-VAT-Union cutover (2026-07-01, Oct 2026 310 itemized appendix, 2027-07-01 consolidated end)
    const unionVatId = makeValidIlId('55000012');
    await withAdminClient(async (ac) => {
      await ac.query(`UPDATE ledger.tenants SET shaam_union_vat_id = $1 WHERE id = $2`, [unionVatId, live.tenantId]);
      await ac.query(`UPDATE ledger.customers SET vat_union_id = $1 WHERE id = $2`, [unionVatId, live.customers.b2b1]);
    });

    try {
      await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        const mkUnion = async (docType: '305' | '310', docDate: string, periodId: string, appendix?: unknown) => {
          const d = await c.query<{ id: string }>(
            `INSERT INTO ledger.documents (
               tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
               intra_union_itemized_appendix_jsonb,
               amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
               amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
             ) VALUES ($1,$2,'DRAFT',$3,$4,$4,$4,$5,$6::jsonb,1000000,0,0,1000000,180000,1180000,$7) RETURNING id`,
            [
              live.tenantId,
              docType,
              live.customers.b2b1,
              docDate,
              periodId,
              appendix !== undefined ? JSON.stringify(appendix) : null,
              live.ownerId,
            ]
          );
          await c.query(
            `INSERT INTO ledger.document_lines (
               tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
               unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
               vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
             ) VALUES ($1,$2,1,'2','שורת איחוד',10000,10000000000,0,1000000,$3,1800,180000)`,
            [live.tenantId, d.rows[0]!.id, live.vatRules.output18]
          );
          return d.rows[0]!.id;
        };

        const pre305 = await mkUnion('305', '2026-06-20', live.periods2026[6]!);
        expect((await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, pre305, live.ownerId])).rows[0]!.final_status).toBe('FINALIZED');

        const post305 = await mkUnion('305', '2026-07-15', live.periods2026[7]!);
        expect((await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, post305, live.ownerId])).rows[0]!.final_status).toBe('PENDING_SHAAM');

        // Oct 2026 intra-union 310 WITHOUT appendix -> VAT_UNION_310_APPENDIX_REQUIRED!
        const oct310NoApp = await mkUnion('310', '2026-10-15', live.periods2026[10]!);
        await expectSqlReject(
          c,
          `SELECT final_status FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, oct310NoApp, live.ownerId],
          /VAT_UNION_310_APPENDIX_REQUIRED/
        );

        // Oct 2026 intra-union 310 WITH malformed or unreconciled appendix -> REJECTED!
        const oct310BadSchema = await mkUnion('310', '2026-10-15', live.periods2026[10]!, [
          { deliveryRef: 'DN-BAD' },
        ]);
        await expectSqlReject(
          c,
          `SELECT final_status FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, oct310BadSchema, live.ownerId],
          /VAT_UNION_310_APPENDIX_INVALID_SCHEMA/,
          '23514'
        );

        const oct310BadTotals = await mkUnion('310', '2026-10-15', live.periods2026[10]!, [
          { doc_date: '2026-10-05', doc_ref: 'DN-101', net_agorot: 500_000, vat_agorot: 90_000 },
        ]);
        await expectSqlReject(
          c,
          `SELECT final_status FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, oct310BadTotals, live.ownerId],
          /VAT_UNION_310_APPENDIX_RECONCILIATION_MISMATCH/,
          '23514'
        );

        // Oct 2026 intra-union 310 WITH schema-valid & reconciled itemized appendix -> SUCCEEDS (PENDING_SHAAM)!
        const oct310WithApp = await mkUnion('310', '2026-10-15', live.periods2026[10]!, [
          { doc_date: '2026-10-05', doc_ref: 'DN-101', net_agorot: 600_000, vat_agorot: 108_000 },
          { doc_date: '2026-10-12', doc_ref: 'DN-102', net_agorot: 400_000, vat_agorot: 72_000 },
        ]);
        expect((await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, oct310WithApp, live.ownerId])).rows[0]!.final_status).toBe('PENDING_SHAAM');

        // July 2027 intra-union 310 -> VAT_UNION_CONSOLIDATED_ENDED_2027!
        const jul27_310 = await mkUnion('310', '2027-07-15', PERIOD_2027_07_ID, [{ deliveryRef: 'DN-2027' }]);
        await expectSqlReject(
          c,
          `SELECT final_status FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, jul27_310, live.ownerId],
          /VAT_UNION_CONSOLIDATED_ENDED_2027/
        );
      });
    } finally {
      await withAdminClient(async (ac) => {
        await ac.query(`UPDATE ledger.tenants SET shaam_union_vat_id = NULL WHERE id = $1`, [live.tenantId]);
        await ac.query(`UPDATE ledger.customers SET vat_union_id = NULL WHERE id = $1`, [live.customers.b2b1]);
      });
    }

    // 8. REG-09 Round 4: Fail-closed SHAAM_THRESHOLD_UNAVAILABLE when shaam_minimum_amounts has no covering row for doc_date >= 2024-05-05!
    await withAdminClient(async (ac) => {
      await ac.query('BEGIN');
      try {
        await ac.query(`SELECT set_config('app.tenant_id', $1, true)`, [live.tenantId]);
        await ac.query(`DELETE FROM ledger.shaam_minimum_amounts WHERE shaam_env = 'PRODUCTION' AND effective_from <= '2026-06-15'`);
        const gapDoc = await ac.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'305','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,100000,0,0,100000,18000,118000,$4) RETURNING id`,
          [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
        );
        await ac.query(
          `INSERT INTO ledger.document_lines (
             tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
             vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
           ) VALUES ($1,$2,1,'2','חוסר טבלת תקרה',10000,1000000000,0,100000,$3,1800,18000)`,
          [live.tenantId, gapDoc.rows[0]!.id, live.vatRules.output18]
        );
        await expectSqlReject(
          ac,
          `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, gapDoc.rows[0]!.id, live.ownerId],
          /SHAAM_THRESHOLD_UNAVAILABLE/,
          '23514'
        );
      } finally {
        await ac.query('ROLLBACK');
      }
    });
  });

  // ==========================================================================
  // REG-10: All 12 endpoints, no '\\' in REGEX, empty {} omitted inside arrays, exact failureThreshold=3 single-increment, 429+Retry-After+idempotency, OAuth vault AEAD+FOR UPDATE, syncMinimumAmountsToDb update+audit, EXPIRING & NEEDS_REAUTH
  // ==========================================================================
  it('REG-10: verifies all 12 SHAAM endpoints, 15.07.2026 REGEX/array omission, exact circuit breaker, 429 Retry-After idempotency, OAuth AEAD vault rotation, MinimumAmount audit diff, and OAuth EXPIRING/NEEDS_REAUTH transitions', async () => {
    const prodEp = getShaamEndpoints('PRODUCTION');
    const sbEp = getShaamEndpoints('SANDBOX');
    const expected12Keys = [
      'invoiceApproval',
      'multiInvoiceApproval',
      'invoiceDecisionBase',
      'minimumAmount',
      'invoiceInformationBase',
      'multiInvoiceInformation',
      'emergencyNumbers',
      'openFormatUploadLinks',
      'getFileStatus',
      'vatFilingV3',
      'incomeTaxAdvancesV1_1',
      'withholding102V1',
    ];
    expect(Object.keys(prodEp)).toEqual(expected12Keys);
    expect(Object.keys(sbEp)).toEqual(expected12Keys);
    expect(prodEp.invoiceApproval).toBe('https://ita-api.taxes.gov.il/shaam/production/Invoices/v2/Approval');
    // BH-36: spec 04 section 4.4 (lines 141-143) and raw israel-invoices-v2-en.pdf section 4.2: InvoiceDecisionApi/v1
    expect(prodEp.invoiceDecisionBase).toBe('https://ita-api.taxes.gov.il/shaam/production/InvoiceDecisionApi/v1');
    expect(prodEp.minimumAmount).toBe('https://openapi.taxes.gov.il/shaam/production/general-information/v2/MinimumAmount');
    expect(prodEp.invoiceInformationBase).toBe('https://ita-api.taxes.gov.il/shaam/production/invoice-information/v2');
    expect(prodEp.getFileStatus).toBe('https://ita-api.taxes.gov.il/shaam/production/FilesStatusApi/v1/Files/get-file-status');
    expect(sbEp.getFileStatus).toBe('https://ita-api.taxes.gov.il/shaam/tsandbox/FilesStatusApi/v1/Files/get-file-status');
    expect(prodEp.emergencyNumbers).toContain('/EmergencyNumbers/v1/GetEmergencyNumbers');
    expect(prodEp.oauthToken).toContain('/longtimetoken/oauth2/token');
    expect(prodEp.vatReportSubmit).toContain('/VatReport/v3/Submit');
    expect(prodEp.advancesSubmit).toContain('/Advances/v1.1/Submit');
    expect(prodEp.withholding102Submit).toContain('/Withholding102/v1/Submit');

    // REG-10 Round 3: HTTP 500 is retried with bounded jittered backoff and records ONLY ONE circuit-breaker failure after exhaustion!
    let attempts500 = 0;
    const cb500 = new ShaamCircuitBreaker(3, 30_000);
    const client500 = new ShaamClient(
      'SANDBOX',
      async () => 'tok',
      async () => {
        attempts500 += 1;
        return { status: 500, headers: {}, body: 'internal server error' };
      },
      cb500,
      { maxRetries: 2, sleepFn: async () => {} }
    );
    await expect(client500.fetchMinimumAmounts()).rejects.toThrow(/SHAAM_HTTP_500/);
    expect(attempts500).toBe(3); // initial + 2 retries
    expect(cb500.getConsecutiveFailures()).toBe(1); // single breaker failure after exhaustion!

    // No literal backslash in SHAAM_ALLOWED_TEXT_REGEX + empty {} omitted inside arrays!
    expect(isValidShaamText('חשבונית 123 #1')).toBe(true);
    expect(isValidShaamText('bad\\backslash')).toBe(false);
    expect(() => serializeShaamPayload({ note: 'bad\\backslash' }, { strictRegex: true })).toThrow(/SHAAM_REGEX_VIOLATION/);
    // BH-37: SHAAM dates are A10 YYYY-MM-DD (spec 04 table 2.1 rows 12-13; raw israel-invoices-v2-en.pdf table 2.1);
    // the timestamp form is refused, not rewritten.
    expect(formatShaamDate('2026-07-15')).toBe('2026-07-15');
    expect(() => formatShaamDate('2026-07-15T00:00:00Z')).toThrow(/SHAAM_INVALID_DATE/);
    const cleaned = serializeShaamPayload(
      {
        ok: 'חשבונית 123',
        zeroVal: 0,
        emptyObj: {},
        nested: { emptyChild: {} },
        items: [{}, { innerEmpty: {} }, { lineNo: 1, emptyChild: {} }],
      },
      { strictRegex: true }
    );
    expect(cleaned).toEqual({ ok: 'חשבונית 123', zeroVal: 0, items: [{ lineNo: 1 }] });

    // Circuit Breaker exact failureThreshold=3 single-increment on HTTP 503 (no double-increment bug!)
    const cb = new ShaamCircuitBreaker(3, 30_000);
    const client503 = new ShaamClient(
      'SANDBOX',
      async () => 'tok',
      async () => ({ status: 503, headers: {}, body: 'unavailable' }),
      cb,
      { maxRetries: 0 }
    );
    await expect(client503.fetchMinimumAmounts()).rejects.toThrow(/SHAAM_HTTP_503/);
    expect(cb.getState()).toBe('CLOSED');
    expect(cb.getConsecutiveFailures()).toBe(1);

    await expect(client503.fetchMinimumAmounts()).rejects.toThrow(/SHAAM_HTTP_503/);
    expect(cb.getState()).toBe('CLOSED');
    expect(cb.getConsecutiveFailures()).toBe(2);

    await expect(client503.fetchMinimumAmounts()).rejects.toThrow(/SHAAM_HTTP_503/);
    expect(cb.getState()).toBe('OPEN');
    expect(cb.getConsecutiveFailures()).toBe(3);

    await expect(client503.fetchMinimumAmounts()).rejects.toThrow(/SHAAM_CIRCUIT_OPEN/);

    // HTTP 429 + Retry-After + identical X-Payload-SHA256 idempotency header!
    const seenHashes: string[] = [];
    const sleeps: number[] = [];
    let attempt429 = 0;
    const cb429 = new ShaamCircuitBreaker(3, 30_000);
    const client429 = new ShaamClient(
      'SANDBOX',
      async () => 'tok',
      async (req): Promise<{ status: number; headers: Record<string, string>; body: string }> => {
        attempt429 += 1;
        seenHashes.push(req.headers['X-Payload-SHA256'] ?? '');
        if (attempt429 === 1) {
          return { status: 429, headers: { 'Retry-After': '2' }, body: 'rate limited' };
        }
        return { status: 200, headers: {}, body: JSON.stringify({ confirmation_number: '999888777', status: 200 }) };
      },
      cb429,
      { maxRetries: 2, sleepFn: async (ms) => { sleeps.push(ms); } }
    );
    const res429 = await client429.requestInvoiceApproval({
      invoice_id: 'INV-429',
      invoice_type: 305,
      action: 1,
      vat_number: 510000011,
      customer_vat_number: 510000037,
      invoice_reference_number: '305000429',
      invoice_date: '2026-07-15',
      accounting_software_number: 99000123,
      amount_before_discount: 6000,
      discount: 0,
      payment_amount: 6000,
      vat_amount: 1080,
      payment_amount_including_vat: 7080,
    });
    expect(res429.confirmation_number).toBe('999888777');
    expect(sleeps).toEqual([2000]);
    expect(seenHashes).toHaveLength(2);
    expect(seenHashes[0]).toMatch(/^[0-9a-f]{64}$/);
    expect(seenHashes[0]).toBe(seenHashes[1]);
    expect(cb429.getState()).toBe('CLOSED');

    // Live PG16: syncMinimumAmountsToDb() INSERT + UPDATE + audit_events diff, ShaamOAuthTokenVault AEAD + FOR UPDATE refresh, and EXPIRING -> NEEDS_REAUTH!
    const vaultKey = crypto.randomBytes(32);
    const aad = ShaamOAuthTokenVault.buildAad(live.tenantId, 'PRODUCTION');
    const encSample = ShaamOAuthTokenVault.encryptToken('secret-access-token', vaultKey, aad);
    expect(ShaamOAuthTokenVault.decryptToken(encSample, vaultKey, aad)).toBe('secret-access-token');
    expect(() => ShaamOAuthTokenVault.decryptToken(encSample, vaultKey, 'wrong-aad')).toThrow();

    await withAdminClient(async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [live.tenantId]);

      // Sync #1: INSERT 2028-01-01 = 2,000 ILS
      const syncClient1 = new ShaamClient('PRODUCTION', async () => 'tok', async () => ({
        status: 200,
        headers: {},
        body: JSON.stringify({
          thresholds: [{ effective_from: '2028-01-01', effective_to: null, min_net_ils: 2000, vat_rate_pct: 18 }],
        }),
      }));
      const s1 = await syncClient1.syncMinimumAmountsToDb(c, { tenantId: live.tenantId, actorUserId: live.ownerId });
      expect(s1.inserted).toBe(1);

      // Sync #2: UPDATE existing 2028-01-01 -> 1,500 ILS + audit_events diff!
      const syncClient2 = new ShaamClient('PRODUCTION', async () => 'tok', async () => ({
        status: 200,
        headers: {},
        body: JSON.stringify({
          thresholds: [{ effective_from: '2028-01-01', effective_to: null, min_net_ils: 1500, vat_rate_pct: 18 }],
        }),
      }));
      const s2 = await syncClient2.syncMinimumAmountsToDb(c, { tenantId: live.tenantId, actorUserId: live.ownerId });
      expect(s2.updated).toBe(1);
      expect(s2.diffs[0]!.action).toBe('UPDATE');
      const minAudit = await c.query<{ event_type: string }>(
        `SELECT event_type FROM ledger.audit_events WHERE tenant_id = $1 AND event_type = 'SHAAM_MINIMUM_AMOUNT_UPDATED'`,
        [live.tenantId]
      );
      expect(minAudit.rows).toHaveLength(1);

      // REG-10 Round 3: syncMinimumAmountsToDb() rejects missing actorUserId (audit diff is mandatory & atomic)!
      await expect(
        syncClient2.syncMinimumAmountsToDb(c, { tenantId: live.tenantId })
      ).rejects.toThrow(/SHAAM_MIN_AMOUNT_AUDIT_ACTOR_REQUIRED/);

      // Seed encrypted OAuth token with EXPIRED access_token + valid refresh_token -> vault rotates under FOR UPDATE!
      const initAccessEnc = ShaamOAuthTokenVault.encryptToken('old-expired-access', vaultKey, aad);
      const initRefreshEnc = ShaamOAuthTokenVault.encryptToken('refresh-tok-v1', vaultKey, aad);
      await c.query(
        `INSERT INTO ledger.shaam_oauth_tokens (
           tenant_id, shaam_env, scope, access_token_enc, access_token_expires_at,
           refresh_token_enc, refresh_token_issued_at, refresh_token_expires_at, status
         ) VALUES ($1,'PRODUCTION','INVOICES', $2, '2026-07-05T00:00:00Z'::timestamptz,
                   $3, '2026-07-02T00:00:00Z'::timestamptz, '2026-09-30T00:00:00Z'::timestamptz, 'ACTIVE')`,
        [live.tenantId, initAccessEnc, initRefreshEnc]
      );

      let refreshCalled = 0;
      const vault = new ShaamOAuthTokenVault({
        masterKey: vaultKey,
        nowFn: () => new Date('2026-07-10T00:00:00Z'),
        transport: async (req) => {
          refreshCalled += 1;
          expect(req.url).toBe(getShaamEndpoints('PRODUCTION').oauthToken);
          expect(String(req.body)).toContain('refresh_token=refresh-tok-v1');
          return {
            status: 200,
            headers: {},
            body: JSON.stringify({
              access_token: 'fresh-rotated-access-v2',
              refresh_token: 'refresh-tok-v2',
              expires_in: 3600,
            }),
          };
        },
      });
      // REG-10 Round 3: Vault explicitly wraps SELECT FOR UPDATE + refresh + UPDATE in its own transaction even in autocommit mode!
      const freshToken = await vault.getValidAccessToken(c, live.tenantId, 'PRODUCTION', 'INVOICES');
      expect(refreshCalled).toBe(1);
      expect(freshToken).toBe('fresh-rotated-access-v2');

      const rotatedRow = await c.query<{ token_version: number; refresh_count: number; refresh_token_enc: Buffer }>(
        `SELECT token_version, refresh_count, refresh_token_enc FROM ledger.shaam_oauth_tokens WHERE tenant_id = $1 AND shaam_env = 'PRODUCTION'`,
        [live.tenantId]
      );
      expect(rotatedRow.rows[0]!.token_version).toBe(2);
      expect(rotatedRow.rows[0]!.refresh_count).toBe(1);
      expect(ShaamOAuthTokenVault.decryptToken(rotatedRow.rows[0]!.refresh_token_enc, vaultKey, aad)).toBe('refresh-tok-v2');

      // OAuth 14/7/2d alerts + status transitions ACTIVE -> EXPIRING -> NEEDS_REAUTH!
      const d14 = await c.query<{ alert_tier: string; new_status: string }>(
        `SELECT alert_tier, new_status FROM ledger.check_shaam_oauth_expiry_alerts($1, '2026-09-16T00:00:00Z'::timestamptz)`,
        [live.tenantId]
      );
      expect(d14.rows[0]!.alert_tier).toBe('DAY_76_14D_NOTICE');
      expect(d14.rows[0]!.new_status).toBe('EXPIRING');

      const d7 = await c.query<{ alert_tier: string; new_status: string }>(
        `SELECT alert_tier, new_status FROM ledger.check_shaam_oauth_expiry_alerts($1, '2026-09-23T00:00:00Z'::timestamptz)`,
        [live.tenantId]
      );
      expect(d7.rows[0]!.alert_tier).toBe('DAY_83_7D_WARNING');
      expect(d7.rows[0]!.new_status).toBe('EXPIRING');

      const d2 = await c.query<{ alert_tier: string; new_status: string }>(
        `SELECT alert_tier, new_status FROM ledger.check_shaam_oauth_expiry_alerts($1, '2026-09-28T00:00:00Z'::timestamptz)`,
        [live.tenantId]
      );
      expect(d2.rows[0]!.alert_tier).toBe('DAY_88_2D_URGENT');
      expect(d2.rows[0]!.new_status).toBe('EXPIRING');

      const dExp = await c.query<{ alert_tier: string; new_status: string }>(
        `SELECT alert_tier, new_status FROM ledger.check_shaam_oauth_expiry_alerts($1, '2026-10-01T00:00:00Z'::timestamptz)`,
        [live.tenantId]
      );
      expect(dExp.rows[0]!.alert_tier).toBe('EXPIRED_NEEDS_REAUTH');
      expect(dExp.rows[0]!.new_status).toBe('NEEDS_REAUTH');

      // REG-10 Round 4: Cycle-2 OAuth 90-day refresh resets alert_day76/83/88_sent_at so all 3 alerts re-fire in cycle 2!
      await c.query(
        `UPDATE ledger.shaam_oauth_tokens
            SET status = 'ACTIVE',
                access_token_expires_at = '2026-09-29T00:00:00Z'::timestamptz,
                refresh_token_expires_at = '2026-10-05T00:00:00Z'::timestamptz
          WHERE tenant_id = $1 AND shaam_env = 'PRODUCTION'`,
        [live.tenantId]
      );
      const vaultCycle2 = new ShaamOAuthTokenVault({
        masterKey: vaultKey,
        nowFn: () => new Date('2026-10-01T00:00:00Z'),
        transport: async () => ({
          status: 200,
          headers: {},
          body: JSON.stringify({
            access_token: 'cycle2-access-v3',
            refresh_token: 'refresh-tok-v3',
            expires_in: 3600,
            refresh_token_expires_in: 90 * 86400, // extends expiry by 90 days -> 2026-12-30!
          }),
        }),
      });
      expect(await vaultCycle2.getValidAccessToken(c, live.tenantId, 'PRODUCTION', 'INVOICES')).toBe('cycle2-access-v3');
      const c2d14 = await c.query<{ alert_tier: string }>(
        `SELECT alert_tier FROM ledger.check_shaam_oauth_expiry_alerts($1, '2026-12-17T00:00:00Z'::timestamptz)`,
        [live.tenantId]
      );
      expect(c2d14.rows[0]!.alert_tier).toBe('DAY_76_14D_NOTICE');
      const c2d7 = await c.query<{ alert_tier: string }>(
        `SELECT alert_tier FROM ledger.check_shaam_oauth_expiry_alerts($1, '2026-12-24T00:00:00Z'::timestamptz)`,
        [live.tenantId]
      );
      expect(c2d7.rows[0]!.alert_tier).toBe('DAY_83_7D_WARNING');
      const c2d2 = await c.query<{ alert_tier: string }>(
        `SELECT alert_tier FROM ledger.check_shaam_oauth_expiry_alerts($1, '2026-12-29T00:00:00Z'::timestamptz)`,
        [live.tenantId]
      );
      expect(c2d2.rows[0]!.alert_tier).toBe('DAY_88_2D_URGENT');

      const c2Exp = await c.query<{ alert_tier: string; new_status: string }>(
        `SELECT alert_tier, new_status FROM ledger.check_shaam_oauth_expiry_alerts($1, '2026-12-31T00:00:00Z'::timestamptz)`,
        [live.tenantId]
      );
      expect(c2Exp.rows[0]!.alert_tier).toBe('EXPIRED_NEEDS_REAUTH');
      expect(c2Exp.rows[0]!.new_status).toBe('NEEDS_REAUTH');

      const finalTokStatus = await c.query<{ status: string }>(
        `SELECT status FROM ledger.shaam_oauth_tokens WHERE tenant_id = $1 AND shaam_env = 'PRODUCTION'`,
        [live.tenantId]
      );
      expect(finalTokStatus.rows[0]!.status).toBe('NEEDS_REAUTH');
    });

    // REG-10 Round 4: AP 700 SHAAM verification gate covers CUSTOMS_BROKER domestic service invoices (>5,000 ILS)!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const cbSup = await c.query<{ id: string }>(
        `INSERT INTO ledger.suppliers (
           tenant_id, supplier_no, form856_supplier_num, gl_account_id,
           supplier_kind, tax_classification, entity_type_856, legal_name, vat_id
         ) VALUES ($1,'SUP-CB-1','510000052',$2,'CUSTOMS_BROKER','IL_STANDARD','1','עמיל מכס בדיקה בע"מ','510000052') RETURNING id`,
        [live.tenantId, cbSupAcctId]
      );
      const cb700 = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, supplier_id, supplier_doc_no, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'700','DRAFT',$2,'CB-700-UNVER','2026-06-15','2026-06-15','2026-06-15',$3,600000,0,0,600000,108000,708000,$4) RETURNING id`,
        [live.tenantId, cbSup.rows[0]!.id, live.periods2026[6]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_lines (
           tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
           vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
         ) VALUES ($1,$2,1,'2','עמלת עמילות מכס',10000,6000000000,0,600000,$3,1800,108000)`,
        [live.tenantId, cb700.rows[0]!.id, live.vatRules.input18Full]
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, cb700.rows[0]!.id, live.ownerId],
        /AP_SHAAM_VERIFICATION_REQUIRED/,
        '23514'
      );
    });
  });

  // ==========================================================================
  // REG-11: runPcn874PreFlight() ALL codes (229/218/219/208/215/REFUND_DETAILED_REQUIRED/ALLOCATION_REJECTED parity), Representative Envelope real validation, EXEMPT dealer, s.47A 362 ILS, 29,112 VAT cash cap
  // ==========================================================================
  it('REG-11: validates all PCN874 pre-flight codes & ALLOCATION_REJECTED parity, runs real validatePcn874 inside A/Z envelope, and enforces EXEMPT dealer, s.47A 362 ILS & 29,112 VAT cash cap', async () => {
    // 1. Representative Envelope rejects stub payload and accepts real generated PCN874 payload!
    const stubEnv = buildPcn874RepresentativeEnvelope({
      representativeVatId: '510000011',
      reportPeriod: '202606',
      clientFiles: [Buffer.from('O510000011202606...\r\nX510000011\r\n', 'ascii')],
    });
    expect(validatePcn874RepresentativeEnvelope(stubEnv.envelopeBuffer).valid).toBe(false);

    await withRing2RoleTx(COMP_DB, 'il_erp_tier1_ro', live.tenantId, async (c) => {
      const realPcn = await generatePcn874(c, { tenantId: live.tenantId, vatReportPeriod: '202606' });
      const realEnv = buildPcn874RepresentativeEnvelope({
        representativeVatId: '510000011',
        reportPeriod: '202606',
        clientFiles: [realPcn.fileBuffer],
      });
      const envVal = validatePcn874RepresentativeEnvelope(realEnv.envelopeBuffer);
      expect(envVal.errors).toEqual([]);
      expect(envVal.valid).toBe(true);
      expect(envVal.clientCount).toBe(1);
      expect(envVal.clientReports[0]!.valid).toBe(true);
    });

    // 2. Live PG16 runPcn874PreFlight covering ALL codes (229, 218, 219, 208, 215, REFUND_DETAILED_REQUIRED) + ALLOCATION_REJECTED pair omission parity!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const th = await c.query<{ exempt_dealer_cap_agorot: string; min_valid_coverage_bps: number }>(
        `SELECT exempt_dealer_cap_agorot, min_valid_coverage_bps FROM ledger.vat_statutory_thresholds WHERE effective_from = '2026-01-01'`
      );
      expect(th.rows[0]!.exempt_dealer_cap_agorot).toBe('12283300');
      expect(th.rows[0]!.min_valid_coverage_bps).toBe(9800);

      const postInputFact = async (opts: {
        periodId: string;
        postingDate: string;
        docDate: string;
        vatRuleId: string;
        txType: 'T' | 'R' | 'C';
        vatAcctId: string;
        base: bigint;
        vat: bigint;
        docRef: string;
        customsDecl?: string | null;
        stornoReason?: string | null;
        pairFactId?: string | null;
      }) => {
        const isNeg = opts.base < 0n;
        const absBase = isNeg ? -opts.base : opts.base;
        const absVat = opts.vat < 0n ? -opts.vat : opts.vat;
        const je = await c.query<{ id: string }>(
          `INSERT INTO ledger.journal_entries (
             tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
             entry_type_label, posting_date, doc_date, value_date, created_by
           ) VALUES ($1,$2,$3,'DRAFT','POSITIVE','SUPPLIER_INVOICE','ח.ספק',$4,$5,$5,$6) RETURNING id`,
          [live.tenantId, live.fy2026Id, opts.periodId, opts.postingDate, opts.docDate, live.ownerId]
        );
        await c.query(
          `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
           VALUES ($1,$2,1,$3,$4,$5),
                  ($1,$2,2,$6,$4,$7),
                  ($1,$2,3,$8,$9,$10)`,
          [
            live.tenantId,
            je.rows[0]!.id,
            live.accounts.expense,
            isNeg ? 'CREDIT' : 'DEBIT',
            absBase.toString(),
            opts.vatAcctId,
            absVat.toString(),
            live.accounts.apSupplier,
            isNeg ? 'DEBIT' : 'CREDIT',
            (absBase + absVat).toString(),
          ]
        );
        const vatLine = await c.query<{ id: string }>(
          `SELECT id FROM ledger.journal_lines WHERE journal_entry_id = $1 AND line_no = 2`,
          [je.rows[0]!.id]
        );
        const fact = await c.query<{ id: string }>(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id, pcn874_tx_type,
             input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot,
             customs_declaration_no, storno_reason, pair_fact_id
           ) VALUES ($1,$2,$3,$4,$5,$6,'OTHER','510000029',$7,$7,$8,$9,$10,$10,0,1800,1,1,$11,$12,$13)
           RETURNING id`,
          [
            live.tenantId,
            je.rows[0]!.id,
            vatLine.rows[0]!.id,
            opts.periodId,
            opts.vatRuleId,
            opts.txType,
            opts.docDate,
            opts.docRef,
            opts.base.toString(),
            opts.vat.toString(),
            opts.customsDecl ?? null,
            opts.stornoReason ?? null,
            opts.pairFactId ?? null,
          ]
        );
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [live.tenantId, je.rows[0]!.id, live.ownerId]);
        return fact.rows[0]!.id;
      };

      // Period 202608: trigger 229, 208, 218, 219, 215, AND REFUND_DETAILED_REQUIRED (>21,718 ILS = 2,171,800 agorot)!
      await postInputFact({
        periodId: live.periods2026[8]!,
        postingDate: '2026-08-10',
        docDate: '2025-11-01', // >6m old (208) + >20K without allocation (229)
        vatRuleId: live.vatRules.input18Full,
        txType: 'T',
        vatAcctId: live.accounts.vatInputOther,
        base: 2_500_000n,
        vat: 450_000n,
        docRef: '999001',
      });
      await postInputFact({
        periodId: live.periods2026[8]!,
        postingDate: '2026-08-11',
        docDate: '2026-08-11',
        vatRuleId: live.vatRules.input18ImportR,
        txType: 'R',
        vatAcctId: vatInputImportOtherId,
        base: 10_000_000n,
        vat: 1_800_000n, // pushes total net VAT refund > 2,171,800 agorot!
        docRef: '26000000000218',
        customsDecl: '26000000000218',
      });
      await postInputFact({
        periodId: live.periods2026[8]!,
        postingDate: '2026-08-12',
        docDate: '2026-08-12',
        vatRuleId: live.vatRules.input18ImportR,
        txType: 'R',
        vatAcctId: vatInputImportOtherId,
        base: 500_000n,
        vat: 90_000n,
        docRef: '26000000000219',
        customsDecl: '26000000000219',
      });
      await postInputFact({
        periodId: live.periods2026[8]!,
        postingDate: '2026-08-13',
        docDate: '2026-08-13',
        vatRuleId: live.vatRules.selfInvC,
        txType: 'C',
        vatAcctId: live.accounts.vatInputOther,
        base: 100_000n,
        vat: 18_000n, // unpaired C without M -> 215!
        docRef: '888215',
      });

      const pf8 = await runPcn874PreFlight(c, {
        tenantId: live.tenantId,
        vatReportPeriod: '202608',
        validCustomsDeclarations: new Map([
          ['26000000000219', '510000029'], // mismatched importer VAT -> 219! (26000000000218 omitted -> 218!)
        ]),
      });
      expect(pf8.passed).toBe(false);
      expect(pf8.requiresDetailedRefundReview).toBe(true);
      const codes8 = new Set(pf8.findings.map((f) => f.errorCode));
      expect(codes8.has('229')).toBe(true);
      expect(codes8.has('208')).toBe(true);
      expect(codes8.has('218')).toBe(true);
      expect(codes8.has('219')).toBe(true);
      expect(codes8.has('215')).toBe(true);
      expect(codes8.has('REFUND_DETAILED_REQUIRED')).toBe(true);
      expect(pf8.validInputCoverageBps).toBeLessThan(9800);

      // Period 202609: ALLOCATION_REJECTED pair omission parity (original + storno omitted -> clean 100% pass!)
      const origFactId = await postInputFact({
        periodId: live.periods2026[9]!,
        postingDate: '2026-09-05',
        docDate: '2026-09-05',
        vatRuleId: live.vatRules.input18Full,
        txType: 'T',
        vatAcctId: live.accounts.vatInputOther,
        base: 800_000n,
        vat: 144_000n,
        docRef: '777001',
      });
      await postInputFact({
        periodId: live.periods2026[9]!,
        postingDate: '2026-09-06',
        docDate: '2026-09-05',
        vatRuleId: live.vatRules.input18Full,
        txType: 'T',
        vatAcctId: live.accounts.vatInputOther,
        base: -800_000n,
        vat: -144_000n,
        docRef: '777001',
        stornoReason: 'ALLOCATION_REJECTED',
        pairFactId: origFactId,
      });
      const pf9 = await runPcn874PreFlight(c, { tenantId: live.tenantId, vatReportPeriod: '202609' });
      expect(pf9.passed).toBe(true);
      expect(pf9.findings).toEqual([]);
      expect(pf9.validInputCoverageBps).toBe(10000);

      // 3. lock_vat_period blocks 215/208 & enforces OVERRIDE_STALE_INPUT_6M token!
      // Post matching M for 888215 in 202608 so we can verify 208 block + token governance
      const jeM = await c.query<{ id: string }>(
        `INSERT INTO ledger.journal_entries (
           tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
           entry_type_label, posting_date, doc_date, value_date, created_by
         ) VALUES ($1,$2,$3,'DRAFT','POSITIVE','GENERAL','חשבונית עצמית M','2026-08-13','2026-08-13','2026-08-13',$4) RETURNING id`,
        [live.tenantId, live.fy2026Id, live.periods2026[8]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
         VALUES ($1,$2,1,$3,'DEBIT',18000),($1,$2,2,$4,'CREDIT',18000)`,
        [live.tenantId, jeM.rows[0]!.id, live.accounts.expense, live.accounts.vatOutput]
      );
      const vatMLine = await c.query<{ id: string }>(
        `SELECT id FROM ledger.journal_lines WHERE journal_entry_id = $1 AND line_no = 2`,
        [jeM.rows[0]!.id]
      );
      await c.query(
        `INSERT INTO ledger.journal_vat_facts (
           tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id, pcn874_tx_type,
           counterparty_vat_id, doc_date, tax_point_date, doc_ref,
           base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
           rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
         ) VALUES ($1,$2,$3,$4,$5,'M','510000029','2026-08-13','2026-08-13','888215',100000,18000,18000,0,1800,1,1)`,
        [live.tenantId, jeM.rows[0]!.id, vatMLine.rows[0]!.id, live.periods2026[8]!, live.vatRules.selfInvM]
      );
      await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [live.tenantId, jeM.rows[0]!.id, live.ownerId]);

      await expectSqlReject(
        c,
        `SELECT ledger.lock_vat_period($1,'202608',$2,false)`,
        [live.tenantId, live.ownerId],
        /PCN874_208_STALE_INPUT/
      );
      await expectSqlReject(
        c,
        `SELECT ledger.lock_vat_period($1,'202608',$2,true)`,
        [live.tenantId, live.ownerId],
        /PCN874_208_OVERRIDE_TOKEN_REQUIRED/
      );
      await issueApprovalToken(c, live.tenantId, 'OVERRIDE_STALE_INPUT_6M', live.ownerId, live.periods2026[8]!);
      const locked = await c.query<{ lock_vat_period: number }>(
        `SELECT ledger.lock_vat_period($1,'202608',$2,true)`,
        [live.tenantId, live.ownerId]
      );
      expect(locked.rows[0]!.lock_vat_period).toBe(1);

      // 4. s.47A 362 ILS rule on 405 receipt (as AUTHORIZED dealer)
      const d405Over = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           s47a_tax_invoice_requested,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'405','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,true,40000,0,0,40000,0,40000,$4) RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
         VALUES ($1,$2,1,'4',40000)`,
        [live.tenantId, d405Over.rows[0]!.id]
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, d405Over.rows[0]!.id, live.ownerId],
        /VAT_S47A_TAX_INVOICE_REQUIRED/
      );

      // 5. EXEMPT dealer: blocks tax invoice 305 AND enforces 122,833 ILS annual cap!
      await c.query(`UPDATE ledger.tenants SET dealer_vat_status = 'EXEMPT' WHERE id = $1`, [live.tenantId]);
      const d305Ex = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'305','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,10000,0,0,10000,1800,11800,$4) RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_lines (
           tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
           vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
         ) VALUES ($1,$2,1,'2','עוסק פטור',10000,100000000,0,10000,$3,1800,1800)`,
        [live.tenantId, d305Ex.rows[0]!.id, live.vatRules.output18]
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, d305Ex.rows[0]!.id, live.ownerId],
        /EXEMPT_DEALER_TAX_INVOICE_FORBIDDEN/
      );

      const d400Cap = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           recipient_signer_name,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'400','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,'חותם עוסק פטור',13000000,0,0,13000000,0,13000000,$4) RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
         VALUES ($1,$2,1,'4',13000000)`,
        [live.tenantId, d400Cap.rows[0]!.id]
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, d400Cap.rows[0]!.id, live.ownerId],
        /EXEMPT_DEALER_CAP_EXCEEDED/
      );
      await c.query(`UPDATE ledger.tenants SET dealer_vat_status = 'AUTHORIZED' WHERE id = $1`, [live.tenantId]);
    });

    // 6. REG-11 Round 4: 29,112 ILS VAT Law s.47A(b) ceiling applies ONLY to cash payment lines (payment_method='1'), NEVER blocking cash-basis credit/wire invoices!
    await withAdminClient(async (ac) => {
      await ac.query(`UPDATE ledger.tenants SET vat_basis = 'CASH' WHERE id = $1`, [live.tenantId]);
    });
    try {
      await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
        // (a) Cash-basis 305 invoice > 29,112 ILS with NO cash payment (credit to B2C) -> FINALIZED!
        const dCashBasisOk = await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'305','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,2500000,0,0,2500000,450000,2950000,$4) RETURNING id`,
          [live.tenantId, live.customers.b2c, live.periods2026[6]!, live.ownerId]
        );
        await c.query(
          `INSERT INTO ledger.document_lines (
             tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
             vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
           ) VALUES ($1,$2,1,'2','חשבונית בסיס מזומן',10000,25000000000,0,2500000,$3,1800,450000)`,
          [live.tenantId, dCashBasisOk.rows[0]!.id, live.r2VatRules.outputL]
        );
        const finCb = await c.query<{ final_status: string }>(
          `SELECT final_status FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, dCashBasisOk.rows[0]!.id, live.ownerId]
        );
        expect(finCb.rows[0]!.final_status).toBe('FINALIZED');

        // (b) Dealer 320 paid > 29,112 ILS in CASH (payment_method='1') -> VAT_LAW_CASH_CAP_EXCEEDED!
        const dCashPayOver = await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'320','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,2500000,0,0,2500000,450000,2950000,$4) RETURNING id`,
          [live.tenantId, live.customers.b2c, live.periods2026[6]!, live.ownerId]
        );
        await c.query(
          `INSERT INTO ledger.document_lines (
             tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
             vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
           ) VALUES ($1,$2,1,'2','תשלום מזומן מעל תקרה',10000,25000000000,0,2500000,$3,1800,450000)`,
          [live.tenantId, dCashPayOver.rows[0]!.id, live.r2VatRules.outputL]
        );
        await c.query(
          `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
           VALUES ($1,$2,1,'1',2950000)`,
          [live.tenantId, dCashPayOver.rows[0]!.id]
        );
        await expectSqlReject(
          c,
          `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, dCashPayOver.rows[0]!.id, live.ownerId],
          /VAT_LAW_CASH_CAP_EXCEEDED/
        );

        // (c) REG-11 Round 4: Multi-line 3 x 2,000 ILS = 6,000 ILS unallocated invoice -> aggregated into 1 T record in PCN874 AND caught as Error 229 in pre-flight!
        const mlJe = await c.query<{ id: string }>(
          `INSERT INTO ledger.journal_entries (
             tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
             entry_type_label, posting_date, doc_date, value_date, ref_1, created_by
           ) VALUES ($1,$2,$3,'DRAFT','POSITIVE','SUPPLIER_INVOICE','חשבונית ספק','2026-09-10','2026-09-10','2026-09-10','ML-6000',$4) RETURNING id`,
          [live.tenantId, live.fy2026Id, live.periods2026[9]!, live.ownerId]
        );
        await c.query(
          `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
           VALUES ($1,$2,1,$3,'DEBIT',600000),($1,$2,2,$4,'DEBIT',108000),($1,$2,3,$5,'CREDIT',708000)`,
          [live.tenantId, mlJe.rows[0]!.id, live.accounts.expense, live.accounts.vatInputOther, live.accounts.apSupplier]
        );
        const vatLn = await c.query<{ id: string }>(
          `SELECT id FROM ledger.journal_lines WHERE journal_entry_id = $1 AND line_no = 2`,
          [mlJe.rows[0]!.id]
        );
        for (let k = 0; k < 3; k++) {
          await c.query(
            `INSERT INTO ledger.journal_vat_facts (
               tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
               pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
               base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
               rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
             ) VALUES ($1,$2,$3,$4,$5,'T','OTHER','510000060','2026-09-10','2026-09-10','ML-6000',200000,36000,36000,0,1800,1,1)`,
            [live.tenantId, mlJe.rows[0]!.id, vatLn.rows[0]!.id, live.periods2026[9]!, live.vatRules.input18Full]
          );
        }
        await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [live.tenantId, mlJe.rows[0]!.id, live.ownerId]);

        const mlPcn = await generatePcn874(c, { tenantId: live.tenantId, vatReportPeriod: '202609' });
        const tRecs = mlPcn.fileBuffer
          .toString('ascii')
          .split('\r\n')
          .filter((l: string) => l.startsWith('T') && l.includes('510000060'));
        expect(tRecs).toHaveLength(1); // 3 lines of 2,000 ILS aggregated into ONE 6,000 ILS T record!
        const mlPf = await runPcn874PreFlight(c, { tenantId: live.tenantId, vatReportPeriod: '202609' });
        expect(mlPf.findings.some((f) => f.errorCode === '229' && f.message.includes('ML-6000'))).toBe(true);

        // (d) REG-11 Round 4: Post-2027-07-01 consolidated 310 to a customer in a DIFFERENT VAT union must NOT flag INTRA_UNION_VIOLATION!
        const otherUnionCust = await c.query<{ id: string }>(
          `INSERT INTO ledger.customers (
             tenant_id, customer_no, gl_account_id, customer_kind, tax_classification, legal_name, vat_id, vat_union_id
           ) VALUES ($1,'OTHER-UNION',$2,'B2B_DEALER','IL_STANDARD','לקוח איחוד אחר','510000045',$3) RETURNING id`,
          [live.tenantId, otherUnionCustAcctId, makeValidIlId('55555555')]
        );
        const d310Other = await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'310','DRAFT',$2,'2027-07-15','2027-07-15','2027-07-15',$3,100000,0,0,100000,18000,118000,$4) RETURNING id`,
          [live.tenantId, otherUnionCust.rows[0]!.id, PERIOD_2027_07_ID, live.ownerId]
        );
        await c.query(
          `INSERT INTO ledger.document_lines (
             tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
             vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
           ) VALUES ($1,$2,1,'2','ריכוז לקוח איחוד חיצוני',10000,1000000000,0,100000,$3,1800,18000)`,
          [live.tenantId, d310Other.rows[0]!.id, live.vatRules.output18]
        );
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, d310Other.rows[0]!.id, live.ownerId]);
        const pfOtherUnion = await runPcn874PreFlight(c, { tenantId: live.tenantId, vatReportPeriod: '202707' });
        expect(pfOtherUnion.findings.some((f) => f.errorCode === 'INTRA_UNION_VIOLATION')).toBe(false);

        // REG-11 Round 3: Production-seeded effective-dated historical 17% (<=2024) vs 18% (>=2025) VAT rule!
        const hist17 = await c.query<{ rule_code: string; statutory_rate_bps: number }>(
          `SELECT rule_code, statutory_rate_bps FROM ledger.resolve_statutory_vat_rule($1, 'OUTPUT', '2024-06-15'::date)`,
          [live.tenantId]
        );
        expect(hist17.rows[0]).toEqual({ rule_code: 'IL_STATUTORY_OUT_STD', statutory_rate_bps: 1700 });
        const cur18 = await c.query<{ rule_code: string; statutory_rate_bps: number }>(
          `SELECT rule_code, statutory_rate_bps FROM ledger.resolve_statutory_vat_rule($1, 'OUTPUT', '2026-06-15'::date)`,
          [live.tenantId]
        );
        expect(cur18.rows[0]).toEqual({ rule_code: 'IL_STATUTORY_OUT_STD', statutory_rate_bps: 1800 });
      });
    } finally {
      await withAdminClient(async (ac) => {
        await ac.query(`UPDATE ledger.tenants SET vat_basis = 'ACCRUAL' WHERE id = $1`, [live.tenantId]);
      });
    }
  });

  // ==========================================================================
  // REG-12: chk_statutory_exports_transmission_proof (exact constraint!), Form 857 exact netPaid + batch parity, Form 856 code 08 bank_withheld_tax_agorot + 17a/17b validator, code 27 35% default, System 1000 >3,000 cap & syncSystem1000ReturnToDb()
  // ==========================================================================
  it('REG-12: verifies ShIshurHagasha CHECK via record_statutory_transmission, Form 857 netPaid & 856 batch parity, code 08 bank-withheld exclusion, code 27 35% floor, and System 1000 3,000 cap & DB sync', async () => {
    // 1. System 1000 chunking (2,500 -> 3 files) + >3,000 total cap rejection!
    const suppliers2500 = Array.from({ length: 2500 }, (_, i) => ({
      supplierVatId: makeValidIlId(String(51000000 + i)),
      sectionNo: ((i % 6) + 1) as 1 | 2 | 3 | 4 | 5 | 6,
    }));
    const batches = exportSystem1000Batches('910000017', suppliers2500);
    expect(batches).toHaveLength(3);
    // REG-12 Round 3: Reject empty, all-zero, or check-digit-invalid payerDeductionsFileNo!
    expect(() => exportSystem1000Batches('', suppliers2500.slice(0, 1))).toThrow(/SYSTEM1000_INVALID_PAYER_DEDUCTIONS_FILE_NO/);
    expect(() => exportSystem1000Batches('000000000', suppliers2500.slice(0, 1))).toThrow(/SYSTEM1000_INVALID_PAYER_DEDUCTIONS_FILE_NO/);
    expect(() => exportSystem1000Batches('910000018', suppliers2500.slice(0, 1))).toThrow(/SYSTEM1000_INVALID_PAYER_DEDUCTIONS_FILE_NO/);
    expect(batches[0]!.recordCount).toBe(SYSTEM_1000_MAX_RECORDS_PER_FILE);
    expect(batches[1]!.recordCount).toBe(SYSTEM_1000_MAX_RECORDS_PER_FILE);
    expect(batches[2]!.recordCount).toBe(500);

    const suppliers3001 = Array.from({ length: SYSTEM_1000_MAX_TOTAL_SUPPLIERS + 1 }, (_, i) => ({
      supplierVatId: makeValidIlId(String(51000000 + i)),
      sectionNo: 1 as const,
    }));
    expect(() => exportSystem1000Batches('910000017', suppliers3001)).toThrow(
      /SYSTEM_1000_MAX_3000_SUPPLIERS_EXCEEDED/
    );

    // 2. Form 857 exact netPaid = gross - wht (NO double-subtracting surtax 17a/17b!)
    const f857 = generateForm857({
      taxYear: 2026,
      payerLegalName: 'חברת ציות בדיקה בע"מ',
      payerVatId: '510000011',
      payerDeductionsFileNo: '910000017',
      supplierLegalName: 'ספק בדיקה בע"מ',
      supplierVatId: '510000060',
      supplierAddress: 'רחוב הבדיקה 1, תל אביב',
      deductionCode856: '27',
      grossPaidAgorot: 1_000_000n,
      whtDeductedAgorot: 350_000n,
      surtaxAllSources17aAgorot: 30_000n,
      surtaxCapital17bAgorot: 20_000n,
      generatedAtIso: '2027-01-20T10:00:00Z',
    });
    expect(f857.netPaidAgorot).toBe(650_000n); // 10,000.00 - 3,500.00 = 6,500.00 (NOT 6,000.00!)
    expect(f857.report.plainText).toContain('6500.00 ₪');
    expect(f857.report.plainText).toContain('300.00 ₪');
    expect(f857.report.plainText).toContain('200.00 ₪');
    expect(f857.report.plainText).toContain(STATUTORY_REPORT_END_MARKER);

    expect(() =>
      generateForm857({
        taxYear: 2026,
        payerLegalName: 'חברת ציות בדיקה בע"מ',
        payerVatId: '510000011',
        payerDeductionsFileNo: '910000017',
        supplierLegalName: 'ספק בדיקה בע"מ',
        supplierVatId: '510000060',
        supplierAddress: 'רחוב הבדיקה 1',
        deductionCode856: '27',
        grossPaidAgorot: 1_000_000n,
        whtDeductedAgorot: 40_000n,
        surtaxAllSources17aAgorot: 30_000n,
        surtaxCapital17bAgorot: 20_000n,
        generatedAtIso: '2027-01-20T10:00:00Z',
      })
    ).toThrow(/FORM_857_SURTAX_EXCEEDS_WHT/);

    // Seed a GENERATED FORM_856 statutory_exports row via admin for exact chk_statutory_exports_transmission_proof test!
    let gen856ExportId = '';
    await withAdminClient(async (ac) => {
      await ac.query(`SELECT set_config('app.tenant_id', $1, false)`, [live.tenantId]);
      const r = await ac.query<{ id: string }>(
        `INSERT INTO ledger.statutory_exports (
           tenant_id, export_type, primary_id_15, period_from, period_to, registered_edition, build_id,
           record_counts, summary_totals, file_sha256_map, audit_chain_head_hash,
           transmission_status, exported_by
         ) VALUES ($1,'FORM_856','444444444444444','2026-01-01','2026-12-31','v1.4','b1','{}','{}','{}',$2,'GENERATED',$3)
         RETURNING id`,
        [live.tenantId, crypto.randomBytes(32), live.ownerId]
      );
      gen856ExportId = r.rows[0]!.id;
    });

    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // 3. System 1000 return file parser + DB persistence into ledger.supplier_withholding_certs!
      const retBuf = Buffer.from(
        `51000007810520261231120261231000\r\n` + // local2 (510000078): 5% reduced rate + bookkeeping cert
        `51000009411020261231120261231000\r\n`,  // unmatched supplier VAT ID
        'ascii'
      );
      const parsedRet = parseSystem1000ReturnFile(retBuf);
      expect(parsedRet).toHaveLength(2);
      expect(parsedRet[0]!.whtRatePct).toBe(5);
      expect(parsedRet[0]!.hasBookkeepingCert).toBe(true);

      const syncRes = await syncSystem1000ReturnToDb(c, live.tenantId, parsedRet, live.ownerId, {
        fileSha256: crypto.createHash('sha256').update(retBuf).digest(),
      });
      expect(syncRes.matched).toBe(1);
      expect(syncRes.upserted).toBe(1);
      expect(syncRes.unmatchedVatIds).toEqual(['510000094']);

      const certDb = await c.query<{ cert_status: string; withholding_rate_pct: number; has_valid_bookkeeping_cert: boolean }>(
        `SELECT cert_status, withholding_rate_pct, has_valid_bookkeeping_cert
           FROM ledger.supplier_withholding_certs
          WHERE tenant_id = $1 AND supplier_id = $2`,
        [live.tenantId, live.suppliers.local2]
      );
      expect(certDb.rows[0]!.cert_status).toBe('REDUCED_RATE');
      expect(certDb.rows[0]!.withholding_rate_pct).toBe(5);
      expect(certDb.rows[0]!.has_valid_bookkeeping_cert).toBe(true);

      // 4. Code 27 35% statutory default blocks 30% without OVERRIDE_WHT_RATE token!
      const je = await c.query<{ id: string }>(
        `INSERT INTO ledger.journal_entries (
           tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
           entry_type_label, posting_date, doc_date, value_date, created_by
         ) VALUES ($1,$2,$3,'DRAFT','POSITIVE','CASH_DISBURSEMENT','תשלום ספק','2026-06-20','2026-06-20','2026-06-20',$4)
         RETURNING id`,
        [live.tenantId, live.fy2026Id, live.periods2026[6]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
         VALUES ($1,$2,1,$3,'DEBIT',1000000),($1,$2,2,$4,'CREDIT',1000000)`,
        [live.tenantId, je.rows[0]!.id, live.accounts.apSupplier, live.accounts.bank]
      );
      await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [live.tenantId, je.rows[0]!.id, live.ownerId]);

      // Direct INSERT into withholding_tax_ledger is strictly forbidden (42501); must use guarded record_withholding_tax_entry()!
      await expectSqlReject(
        c,
        `INSERT INTO ledger.withholding_tax_ledger (
           tenant_id, supplier_id, payment_date, deduction_type_code, system1000_section_no,
           net_payment_ex_vat_agorot, vat_paid_to_supplier_agorot, gross_payment_inc_vat_agorot,
           tax_withheld_agorot, withholding_rate_pct_applied, journal_entry_id, created_by
         ) VALUES ($1,$2,'2026-06-20','27',5,1000000,0,1000000,350000,35,$3,$4)`,
        [live.tenantId, live.suppliers.local1, je.rows[0]!.id, live.ownerId],
        /permission denied/i,
        '42501'
      );

      await expectSqlReject(
        c,
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-06-20','27',5::smallint,1000000,0,1000000,300000,30::smallint,$3,$4,30000,20000,0,NULL,NULL)`,
        [live.tenantId, live.suppliers.local1, je.rows[0]!.id, live.ownerId],
        /WHT_RATE_BELOW_STATUTORY.*required effective rate 35/
      );

      // Code 27 at 35% (with surtax 17a=300 ILS, 17b=200 ILS) -> SUCCEEDS!
      await c.query(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-06-20','27',5::smallint,1000000,0,1000000,350000,35::smallint,$3,$4,30000,20000,0,NULL,NULL)`,
        [live.tenantId, live.suppliers.local1, je.rows[0]!.id, live.ownerId]
      );

      // 5. Code 08 (Bank-withheld Sec 170) with bank_withheld_tax_agorot = 50,000 (500 ILS) -> excluded from v_form_856_monthly(), reported in Rec 70 field 9a!
      await c.query(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-06-22','08',1::smallint,200000,0,200000,0,25::smallint,$3,$4,0,0,50000,NULL,NULL)`,
        [live.tenantId, live.suppliers.foreign1, je.rows[0]!.id, live.ownerId]
      );

      const monthly = await c.query<{ tax_month: number; gross_non_div_agorot: string; gross_div_agorot: string }>(
        `SELECT tax_month, gross_non_div_agorot::text, gross_div_agorot::text FROM ledger.v_form_856_monthly(2026::smallint) WHERE tax_month = 6`
      );
      expect(monthly.rows[0]!.gross_non_div_agorot).toBe('0'); // code '08' bank-withheld excluded from monthly Form 102!
      expect(monthly.rows[0]!.gross_div_agorot).toBe('1000000'); // code '27' dividend included!

      // REG-12 Round 3: Strict Form 102 full monthly coverage blocks generation while month 06/2026 is unlocked!
      await expect(generateForm856(c, { tenantId: live.tenantId, taxYear: 2026 })).rejects.toThrow(
        /FORM856_MISSING_LOCKED_FORM102.*06\/2026/
      );

      // Lock month 06/2026 Form 102 via guarded ledger.lock_form102_filing() with LOCK_FORM102 token -> strict Form 856 + Form 857 batch now SUCCEED!
      const f102Tok6 = await issueApprovalToken(c, live.tenantId, 'LOCK_FORM102', live.ownerId, live.periods2026[6]!);
      await c.query(
        `SELECT ledger.lock_form102_filing($1, 'SUPPLIER_WHT', 2026::smallint, 6::smallint, $2, $3, 'SHAAM-102-202606')`,
        [live.tenantId, live.ownerId, f102Tok6]
      );

      const f856 = await generateForm856(c, { tenantId: live.tenantId, taxYear: 2026 });
      expect(f856.stats.foreignBank08GrossIls).toBe(2000n);
      expect(f856.stats.foreignBank08TaxIls).toBe(500n); // sourced from bank_withheld_tax_agorot!

      const val856 = validateForm856(f856.content);
      expect(val856.errors).toEqual([]);
      expect(val856.valid).toBe(true);

      const lines856 = f856.content.toString('latin1').split('\r\n').filter((l) => l.length > 0);
      const rec60Code27 = lines856.find((l) => l.endsWith('2760'))!;
      const rec70 = lines856.find((l) => l.endsWith('70'))!;
      expect(rec60Code27.slice(160, 170)).toBe('0000000300');
      expect(rec60Code27.slice(170, 180)).toBe('0000000200');
      expect(rec70.slice(42, 52)).toBe('0000000500'); // Rec 70 field 9a = 500 ILS!

      // Corrupt Rec 60 surtax 17a so 17a + 17b > tax_withheld -> validateForm856 catches it!
      const badSurtaxBuf = Buffer.from(f856.content);
      const r60Off = badSurtaxBuf.indexOf(Buffer.from('00000003000000000200', 'ascii'));
      expect(r60Off).toBeGreaterThan(0);
      badSurtaxBuf.write('0000099999', r60Off, 'ascii');
      const valBad856 = validateForm856(badSurtaxBuf);
      expect(valBad856.valid).toBe(false);
      expect(valBad856.errors.some((e) => /surtax 17a .* exceeds tax_withheld/.test(e))).toBe(true);

      // 6. generateForm857BatchForYear() exact reconciliation with Form 856 Record 60!
      const batch857 = await generateForm857BatchForYear(c, live.tenantId, 2026);
      expect(batch857.reconciliation.reconciledExact).toBe(true);
      expect(batch857.reconciliation.sum857GrossIls).toBe(batch857.reconciliation.sum856Rec60GrossIls);
      expect(batch857.reconciliation.sum857WhtIls).toBe(batch857.reconciliation.sum856Rec60WhtIls);
      expect(batch857.certificates.length).toBe(batch857.form856.record60Rows.length);

      // 7. EXACT chk_statutory_exports_transmission_proof + forward-only state machine GENERATED -> TRANSMITTED -> ACCEPTED!
      await expectSqlReject(
        c,
        `SELECT ledger.record_statutory_transmission($1, $2, 'ACCEPTED', NULL, NULL, $3)`,
        [live.tenantId, gen856ExportId, live.ownerId],
        /STATUTORY_TRANSMISSION_INVALID_TRANSITION/,
        '23514'
      );
      await expectSqlReject(
        c,
        `SELECT ledger.record_statutory_transmission($1, $2, 'TRANSMITTED', NULL, NULL, $3)`,
        [live.tenantId, gen856ExportId, live.ownerId],
        /chk_statutory_exports_transmission_proof/,
        '23514'
      );

      // Supplying valid ShIshurHagasha receipt ref -> TRANSMITTED -> ACCEPTED succeeds!
      await c.query(
        `SELECT ledger.record_statutory_transmission($1, $2, 'TRANSMITTED', 'SHISHUR-856-2026-001', $3, $4)`,
        [live.tenantId, gen856ExportId, crypto.randomBytes(32), live.ownerId]
      );
      await c.query(
        `SELECT ledger.record_statutory_transmission($1, $2, 'ACCEPTED', NULL, NULL, $3)`,
        [live.tenantId, gen856ExportId, live.ownerId]
      );
      const txProof = await c.query<{ transmission_status: string; submission_receipt_ref: string; submitted_at: Date | null }>(
        `SELECT transmission_status, submission_receipt_ref, submitted_at FROM ledger.statutory_exports WHERE id = $1`,
        [gen856ExportId]
      );
      expect(txProof.rows[0]!.transmission_status).toBe('ACCEPTED');
      expect(txProof.rows[0]!.submission_receipt_ref).toBe('SHISHUR-856-2026-001');
      expect(txProof.rows[0]!.submitted_at).not.toBeNull();

      // 8. REG-12 Round 4: 410 supplier payment enforces effective_wht_rate & atomically inserts withholding_tax_ledger row!
      // (a) Supplier local2 (no WHT cert -> 30% statutory default) with 0% withheld -> WHT_RATE_BELOW_REQUIRED!
      const p410Under = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, supplier_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by
         ) VALUES ($1,'410','DRAFT',$2,'2026-07-05','2026-07-05','2026-07-05',$3,1000000,0,0,1000000,0,1000000,0,$4) RETURNING id`,
        [live.tenantId, live.suppliers.local2, live.periods2026[7]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
         VALUES ($1,$2,1,'4',1000000)`,
        [live.tenantId, p410Under.rows[0]!.id]
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, p410Under.rows[0]!.id, live.ownerId],
        /WHT_RATE_BELOW_REQUIRED/,
        '23514'
      );

      // (b) Compliant 410 (7,000 bank + 3,000 withheld = 30% of 10,000) -> FINALIZED AND atomically populates withholding_tax_ledger!
      const p410Ok = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, supplier_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by
         ) VALUES ($1,'410','DRAFT',$2,'2026-07-06','2026-07-06','2026-07-06',$3,700000,0,0,700000,0,700000,300000,$4) RETURNING id`,
        [live.tenantId, live.suppliers.local2, live.periods2026[7]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
         VALUES ($1,$2,1,'4',700000)`,
        [live.tenantId, p410Ok.rows[0]!.id]
      );
      const fin410Ok = await c.query<{ final_status: string; journal_entry_no: string }>(
        `SELECT final_status, journal_entry_no::text FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, p410Ok.rows[0]!.id, live.ownerId]
      );
      expect(fin410Ok.rows[0]!.final_status).toBe('FINALIZED');
      const autoWhtRow = await c.query<{ tax_withheld_agorot: string; withholding_rate_pct_applied: number }>(
        `SELECT wtl.tax_withheld_agorot::text, wtl.withholding_rate_pct_applied
           FROM ledger.withholding_tax_ledger wtl
           JOIN ledger.journal_entries je ON je.id = wtl.journal_entry_id
          WHERE wtl.tenant_id = $1 AND je.source_doc_id = $2`,
        [live.tenantId, p410Ok.rows[0]!.id]
      );
      expect(autoWhtRow.rows).toEqual([{ tax_withheld_agorot: '300000', withholding_rate_pct_applied: 30 }]);
    });

    // (c) REG-12 Round 4: Missing WHT_PAYABLE GL account -> WHT_PAYABLE_ACCOUNT_MISSING (NEVER falls back to WITHHOLDING_RECEIVABLE!)
    await withAdminClient(async (ac) => {
      await ac.query('BEGIN');
      try {
        await ac.query(`SELECT set_config('app.tenant_id', $1, true)`, [live.tenantId]);
        await ac.query(`UPDATE ledger.gl_accounts SET system_role = NULL WHERE tenant_id = $1 AND system_role = 'WHT_PAYABLE'`, [live.tenantId]);
        const dNoWhtAcct = await ac.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, supplier_id, doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by
           ) VALUES ($1,'410','DRAFT',$2,'2026-07-07','2026-07-07','2026-07-07',$3,700000,0,0,700000,0,700000,300000,$4) RETURNING id`,
          [live.tenantId, live.suppliers.local2, live.periods2026[7]!, live.ownerId]
        );
        await ac.query(
          `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
           VALUES ($1,$2,1,'4',700000)`,
          [live.tenantId, dNoWhtAcct.rows[0]!.id]
        );
        await expectSqlReject(
          ac,
          `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, dNoWhtAcct.rows[0]!.id, live.ownerId],
          /WHT_PAYABLE_ACCOUNT_MISSING/,
          '23514'
        );
      } finally {
        await ac.query('ROLLBACK');
      }
    });
  });

  // ==========================================================================
  // REG-14: Unconditional single-receipt 6K cap, target_id token check, outgoing supplier 410 cash + GL, split tourist 5K+5K, 10% mixed unlinked cap, live PRIVATE_PERSON/VEHICLE/SALARY_LOAN_DONATION proofs
  // ==========================================================================
  it('REG-14: enforces unconditional single-receipt cap, token target_id, outgoing supplier 410 GL & cash cap, split tourist passport evidence, 10% mixed unlinked cap, and live PRIVATE/VEHICLE/SALARY limits', async () => {
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const makeCash400 = async (
        docDate: string,
        amount: bigint,
        custId: string,
        opts: { dealKind?: string; cashDealEvidenceRef?: string | null; touristRef?: string; extraWireAgorot?: bigint; periodId?: string } = {}
      ) => {
        const total = amount + (opts.extraWireAgorot ?? 0n);
        const d = await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
             recipient_signer_name, cash_deal_kind, cash_deal_evidence_ref, tourist_entry_evidence_ref,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'400','DRAFT',$2,$3,$3,$3,$4,'חותם קבלה מזומן',$5,$6,$7,$8,0,0,$8,0,$8,$9) RETURNING id`,
          [
            live.tenantId,
            custId,
            docDate,
            opts.periodId ?? live.periods2026[6]!,
            opts.dealKind ?? 'DEALER_ANY',
            opts.cashDealEvidenceRef ?? null,
            opts.touristRef ?? null,
            total.toString(),
            live.ownerId,
          ]
        );
        await c.query(
          `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
           VALUES ($1,$2,1,'1',$3)`,
          [live.tenantId, d.rows[0]!.id, amount.toString()]
        );
        if (opts.extraWireAgorot && opts.extraWireAgorot > 0n) {
          await c.query(
            `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
             VALUES ($1,$2,2,'4',$3)`,
            [live.tenantId, d.rows[0]!.id, opts.extraWireAgorot.toString()]
          );
        }
        return d.rows[0]!.id;
      };

      // 1. Unconditional single-receipt 6K cap NOT bypassable even WITH OVERRIDE_CASH_UNLINKED token!
      const single10k = await makeCash400('2026-06-05', 1_000_000n, live.customers.b2b1);
      const uncondTok = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_CASH_UNLINKED', live.ownerId, single10k);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`,
        [live.tenantId, single10k, live.ownerId, uncondTok],
        /CASH_LAW_LIMIT_EXCEEDED \(SINGLE_RECEIPT_UNCONDITIONAL\)/
      );

      // 2. Multi-day split 4K + 4K + token target_id verification!
      const r1 = await makeCash400('2026-06-10', 400_000n, live.customers.b2b1);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, r1, live.ownerId]);

      const r2 = await makeCash400('2026-06-12', 400_000n, live.customers.b2b1);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, r2, live.ownerId],
        /CASH_LAW_LIMIT_EXCEEDED/
      );
      // Wrong target_id token (minted for r1, passed for r2) -> REJECTED!
      const wrongCashTok = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_CASH_UNLINKED', live.ownerId, r1);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`,
        [live.tenantId, r2, live.ownerId, wrongCashTok],
        /Invalid OVERRIDE_CASH_UNLINKED approval token/,
        '42501'
      );
      // Matching target_id token -> SUCCEEDS!
      const validCashTok = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_CASH_UNLINKED', live.ownerId, r2);
      const r2Ok = await c.query<{ final_status: string }>(
        `SELECT final_status FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`,
        [live.tenantId, r2, live.ownerId, validCashTok]
      );
      expect(r2Ok.rows[0]!.final_status).toBe('FINALIZED');

      // 3. 10% cap on mixed unlinked 10K receipt (2K cash + 8K wire -> 2K > 10% of 10K = 1K -> BLOCKED!)
      const mixedBad = await makeCash400('2026-06-14', 200_000n, live.customers.b2b2, { extraWireAgorot: 800_000n });
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, mixedBad, live.ownerId],
        /CASH_LAW_10PCT_CAP_EXCEEDED/
      );
      const mixedOk = await makeCash400('2026-06-14', 100_000n, live.customers.b2b2, { extraWireAgorot: 900_000n });
      expect((await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, mixedOk, live.ownerId])).rows[0]!.final_status).toBe('FINALIZED');

      // 4. Outgoing supplier 410 cash payment & GL posting + per-supplier cash cap (uses open month 2026-07: EXEMPT_99 cert on local1, OVERRIDE_WHT_RATE on local2)!
      await c.query(
        `INSERT INTO ledger.supplier_withholding_certs (
           tenant_id, supplier_id, system1000_section_no, cert_status, withholding_rate_pct,
           wht_valid_from, wht_valid_to, has_valid_bookkeeping_cert, bookkeeping_valid_from, bookkeeping_valid_to
         ) VALUES ($1,$2,1,'EXEMPT_99',0,'2026-07-01','2026-12-31',true,'2026-07-01','2026-12-31')`,
        [live.tenantId, live.suppliers.local1]
      );

      const make410Cash = async (supplierId: string, docDate: string, amount: bigint) => {
        const d = await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, supplier_id, doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'410','DRAFT',$2,$3,$3,$3,$4,$5,0,0,$5,0,$5,$6) RETURNING id`,
          [live.tenantId, supplierId, docDate, live.periods2026[7]!, amount.toString(), live.ownerId]
        );
        await c.query(
          `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
           VALUES ($1,$2,1,'1',$3)`,
          [live.tenantId, d.rows[0]!.id, amount.toString()]
        );
        return d.rows[0]!.id;
      };

      const p410_1 = await make410Cash(live.suppliers.local1, '2026-07-10', 400_000n);
      const fin410_1 = await c.query<{ final_status: string; journal_entry_no: string }>(
        `SELECT final_status, journal_entry_no::text FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, p410_1, live.ownerId]
      );
      expect(fin410_1.rows[0]!.final_status).toBe('FINALIZED');
      expect(Number(fin410_1.rows[0]!.journal_entry_no)).toBeGreaterThan(0);

      // Verify GL posting for 410: DR apSupplier 400,000 / CR cash 400,000
      const gl410 = await c.query<{ account_id: string; side: string; base_amount_agorot: string }>(
        `SELECT jl.account_id, jl.side, jl.base_amount_agorot::text
           FROM ledger.journal_entries je
           JOIN ledger.journal_lines jl ON jl.journal_entry_id = je.id
          WHERE je.tenant_id = $1 AND je.source_doc_id = $2
          ORDER BY jl.line_no`,
        [live.tenantId, p410_1]
      );
      expect(gl410.rows).toEqual([
        { account_id: live.accounts.apSupplier, side: 'DEBIT', base_amount_agorot: '400000' },
        { account_id: live.accounts.cash, side: 'CREDIT', base_amount_agorot: '400000' },
      ]);

      // Second 4,000 ILS cash 410 to SAME supplier local1 -> cumulative 8,000 > 6,000 -> BLOCKED!
      const p410_2 = await make410Cash(live.suppliers.local1, '2026-07-12', 400_000n);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, p410_2, live.ownerId],
        /CASH_LAW_LIMIT_EXCEEDED/
      );

      // 4,000 ILS cash 410 to DIFFERENT supplier local2 -> separate S:<supplier_id> bucket -> FINALIZED (with doc-bound OVERRIDE_WHT_RATE token)!
      const p410_sup2 = await make410Cash(live.suppliers.local2, '2026-07-12', 400_000n);
      const whtTokSup2 = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_WHT_RATE', live.ownerId, p410_sup2);
      expect(
        (await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`, [live.tenantId, p410_sup2, live.ownerId, whtTokSup2])).rows[0]!.final_status
      ).toBe('FINALIZED');

      // 5. Split tourist 5K + 5K requires passport & logs cash_law_tourist_evidences!
      await c.query(`UPDATE ledger.customers SET passport_no_for_tourist = NULL WHERE id = $1`, [live.customers.tourist]);
      const tour1 = await makeCash400('2026-06-15', 500_000n, live.customers.tourist); // 5K <= 6K passes
      expect((await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, tour1, live.ownerId])).rows[0]!.final_status).toBe('FINALIZED');

      const tour2 = await makeCash400('2026-06-16', 500_000n, live.customers.tourist, {
        touristRef: 'ENTRY-STAMP-SPLIT-2026',
      }); // cumulative 10K > 6K without passport -> BLOCKED!
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, tour2, live.ownerId],
        /CASH_LAW_TOURIST_PASSPORT_REQUIRED/
      );

      await c.query(`UPDATE ledger.customers SET passport_no_for_tourist = 'P99887766' WHERE id = $1`, [live.customers.tourist]);

      // REG-14 Round 3: Tourist >6K cash WITH passport BUT WITHOUT entry_evidence_ref -> REJECTED (zero synthetic fallback)!
      const tourNoEvidence = await makeCash400('2026-06-16', 500_000n, live.customers.tourist);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, tourNoEvidence, live.ownerId],
        /CASH_LAW_TOURIST_ENTRY_EVIDENCE_REQUIRED/,
        '23514'
      );

      expect((await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [live.tenantId, tour2, live.ownerId])).rows[0]!.final_status).toBe('FINALIZED');
      const evRow = await c.query<{ passport_no_snapshot: string; entry_evidence_ref: string; cash_amount_agorot: string }>(
        `SELECT passport_no_snapshot, entry_evidence_ref, cash_amount_agorot::text
           FROM ledger.cash_law_tourist_evidences
          WHERE tenant_id = $1 AND document_id = $2`,
        [live.tenantId, tour2]
      );
      expect(evRow.rows).toHaveLength(1);
      expect(evRow.rows[0]!.passport_no_snapshot).toBe('P99887766');
      expect(evRow.rows[0]!.entry_evidence_ref).toBe('ENTRY-STAMP-SPLIT-2026');

      // 6. REG-14 Round 4: Non-dealer cash_deal_kind governance — B2B_DEALER blocked, B2C requires evidence + doc-bound OVERRIDE_CASH_DEAL_KIND token, and unconditional limits (15K/50K/6K) still enforced!
      // (a) B2B_DEALER (branch1) attempting PRIVATE_PERSON or PRIVATE_VEHICLE_SALE -> CASH_DEAL_KIND_DEALER_COUNTERPARTY!
      const b2bPrivBypass = await makeCash400('2026-06-17', 1_000_000n, live.customers.branch1, {
        dealKind: 'PRIVATE_PERSON',
        cashDealEvidenceRef: 'ATTEMPT-B2B-BYPASS',
      });
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, b2bPrivBypass, live.ownerId],
        /CASH_DEAL_KIND_DEALER_COUNTERPARTY/,
        '23514'
      );
      const b2bVehBypass = await makeCash400('2026-06-18', 2_000_000n, live.customers.branch1, {
        dealKind: 'PRIVATE_VEHICLE_SALE',
        cashDealEvidenceRef: 'ATTEMPT-B2B-VEH',
      });
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, b2bVehBypass, live.ownerId],
        /CASH_DEAL_KIND_DEALER_COUNTERPARTY/,
        '23514'
      );

      // (b) B2C_PRIVATE without evidence -> CASH_DEAL_KIND_EVIDENCE_REQUIRED; with evidence but no token -> CASH_DEAL_KIND_OVERRIDE_TOKEN_REQUIRED!
      const privNoEv = await makeCash400('2026-06-17', 1_000_000n, live.customers.b2c, { dealKind: 'PRIVATE_PERSON' });
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, privNoEv, live.ownerId],
        /CASH_DEAL_KIND_EVIDENCE_REQUIRED/,
        '23514'
      );
      const privNoTok = await makeCash400('2026-06-17', 1_000_000n, live.customers.b2c, {
        dealKind: 'PRIVATE_PERSON',
        cashDealEvidenceRef: 'DEED-PRIV-2026-01',
      });
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, privNoTok, live.ownerId],
        /CASH_DEAL_KIND_OVERRIDE_TOKEN_REQUIRED/,
        '42501'
      );

      // (c) Valid B2C_PRIVATE + evidence + doc-bound OVERRIDE_CASH_DEAL_KIND token: 15,001 rejected, 15,000 finalized!
      const privOver = await makeCash400('2026-06-17', 1_500_100n, live.customers.b2c, {
        dealKind: 'PRIVATE_PERSON',
        cashDealEvidenceRef: 'DEED-PRIV-OVER',
      });
      const privOverTok = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_CASH_DEAL_KIND', live.ownerId, privOver);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`,
        [live.tenantId, privOver, live.ownerId, privOverTok],
        /CASH_LAW_LIMIT_EXCEEDED \(SINGLE_RECEIPT_UNCONDITIONAL\)/
      );
      const privOk = await makeCash400('2026-06-17', 1_500_000n, live.customers.b2c, {
        dealKind: 'PRIVATE_PERSON',
        cashDealEvidenceRef: 'DEED-PRIV-OK-2026',
      });
      const privOkTok = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_CASH_DEAL_KIND', live.ownerId, privOk);
      expect(
        (await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`, [live.tenantId, privOk, live.ownerId, privOkTok])).rows[0]!.final_status
      ).toBe('FINALIZED');

      // (d) B2C_PRIVATE customer for PRIVATE_VEHICLE_SALE (50K cap): 50,001 rejected, 50,000 finalized!
      const b2cVehCust = await c.query<{ id: string }>(
        `INSERT INTO ledger.customers (
           tenant_id, customer_no, gl_account_id, customer_kind, tax_classification, legal_name, vat_id
         ) VALUES ($1,'B2C-VEH',$2,'B2C_PRIVATE','IL_STANDARD','קונה פרטי רכב',NULL) RETURNING id`,
        [live.tenantId, b2cVehCustAcctId]
      );
      const vehOver = await makeCash400('2026-06-18', 5_000_100n, b2cVehCust.rows[0]!.id, {
        dealKind: 'PRIVATE_VEHICLE_SALE',
        cashDealEvidenceRef: 'MOT-TRANSFER-OVER',
      });
      const vehOverTok = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_CASH_DEAL_KIND', live.ownerId, vehOver);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`,
        [live.tenantId, vehOver, live.ownerId, vehOverTok],
        /CASH_LAW_LIMIT_EXCEEDED \(SINGLE_RECEIPT_UNCONDITIONAL\)/
      );
      const vehOk = await makeCash400('2026-06-18', 5_000_000n, b2cVehCust.rows[0]!.id, {
        dealKind: 'PRIVATE_VEHICLE_SALE',
        cashDealEvidenceRef: 'MOT-TRANSFER-OK-2026',
      });
      const vehOkTok = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_CASH_DEAL_KIND', live.ownerId, vehOk);
      expect(
        (await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`, [live.tenantId, vehOk, live.ownerId, vehOkTok])).rows[0]!.final_status
      ).toBe('FINALIZED');

      // (e) SALARY_LOAN_DONATION (6K cap) with evidence + doc-bound OVERRIDE_CASH_DEAL_KIND token!
      const salOver = await makeCash400('2026-06-19', 600_100n, live.customers.branch2, {
        dealKind: 'SALARY_LOAN_DONATION',
        cashDealEvidenceRef: 'LOAN-AGREEMENT-OVER',
      });
      const salOverTok = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_CASH_DEAL_KIND', live.ownerId, salOver);
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`,
        [live.tenantId, salOver, live.ownerId, salOverTok],
        /CASH_LAW_LIMIT_EXCEEDED \(SINGLE_RECEIPT_UNCONDITIONAL\)/
      );
      const salOk = await makeCash400('2026-06-19', 600_000n, live.customers.branch2, {
        dealKind: 'SALARY_LOAN_DONATION',
        cashDealEvidenceRef: 'LOAN-AGREEMENT-OK',
      });
      const salOkTok = await issueApprovalToken(c, live.tenantId, 'OVERRIDE_CASH_DEAL_KIND', live.ownerId, salOk);
      expect(
        (await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3,NULL,NULL,$4)`, [live.tenantId, salOk, live.ownerId, salOkTok])).rows[0]!.final_status
      ).toBe('FINALIZED');

      // 7. REG-14 Round 4: Open-check payee_name MANDATORY on BOTH checks & document_payments (payment_method='2') + endorsed check >10K guards!
      // (a) Missing or blank payee_name on ledger.checks -> REJECTED!
      await expectSqlReject(
        c,
        `INSERT INTO ledger.checks (
           tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
           issuer_name, payee_name_specified, payee_name, is_non_negotiable, endorsement_count,
           amount_minor, base_agorot, due_date, status, customer_id
         ) VALUES ($1,'INCOMING',12,610,'123450','70000','מושך',true,' ',false,0,500000,500000,'2026-07-01','IN_DRAWER',$2)`,
        [live.tenantId, live.customers.b2b1],
        /chk_checks_payee_name_nonempty/,
        '23514'
      );
      // (b) Check payment line (payment_method='2') without payee_name -> CASH_LAW_OPEN_CHECK_FORBIDDEN!
      const openChkDoc = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           recipient_signer_name,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'400','DRAFT',$2,'2026-06-20','2026-06-20','2026-06-20',$3,'חותם',50000,0,0,50000,0,50000,$4) RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      await expectSqlReject(
        c,
        `INSERT INTO ledger.document_payments (
           tenant_id, document_id, payment_line_no, payment_method, amount_agorot,
           bank_code, bank_branch, bank_account_norm, check_no_norm, due_date, payee_name_specified
         ) VALUES ($1,$2,1,'2',50000,12,610,'123450','70099','2026-07-15',true)`,
        [live.tenantId, openChkDoc.rows[0]!.id],
        /CASH_LAW_OPEN_CHECK_FORBIDDEN/,
        '23514'
      );

      // (c) Endorsed checks: >10K without endorser, >1 endorsement, missing endorsee -> exact error regexes!
      await expectSqlReject(
        c,
        `INSERT INTO ledger.checks (
           tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
           issuer_name, payee_name_specified, payee_name, is_non_negotiable, endorsement_count,
           endorsee_name, endorsee_id, amount_minor, base_agorot, due_date, status, customer_id
         ) VALUES ($1,'INCOMING',12,610,'123450','70001','מושך',true,'מוטב בע"מ',false,1,'נסב א','510000029',1200000,1200000,'2026-07-01','IN_DRAWER',$2)`,
        [live.tenantId, live.customers.b2b1],
        /CASH_LAW_ENDORSEMENT_OVER_10K/
      );
      await expectSqlReject(
        c,
        `INSERT INTO ledger.checks (
           tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
           issuer_name, payee_name_specified, payee_name, is_non_negotiable, endorsement_count,
           endorser_name, endorser_id, endorsee_name, endorsee_id, amount_minor, base_agorot, due_date, status, customer_id
         ) VALUES ($1,'INCOMING',12,610,'123450','70002','מושך',true,'מוטב בע"מ',false,2,'מסב','510000011','נסב ב','510000029',500000,500000,'2026-07-01','IN_DRAWER',$2)`,
        [live.tenantId, live.customers.b2b1],
        /CASH_LAW_ENDORSEMENT_COUNT|checks_endorsement_count_check/
      );
      await expectSqlReject(
        c,
        `INSERT INTO ledger.checks (
           tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
           issuer_name, payee_name_specified, payee_name, is_non_negotiable, endorsement_count,
           amount_minor, base_agorot, due_date, status, customer_id
         ) VALUES ($1,'INCOMING',12,610,'123450','70003','מושך',true,'מוטב בע"מ',false,1,500000,500000,'2026-07-01','IN_DRAWER',$2)`,
        [live.tenantId, live.customers.b2b1],
        /chk_checks_endorsement_identity/
      );
      await c.query(
        `INSERT INTO ledger.checks (
           tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
           issuer_name, payee_name_specified, payee_name, is_non_negotiable, endorsement_count,
           endorser_name, endorser_id, endorsee_name, endorsee_id, amount_minor, base_agorot, due_date, status, customer_id
         ) VALUES ($1,'INCOMING',12,610,'123450','70004','מושך',true,'מוטב בע"מ',false,1,'מסב א','510000011','נסב מאושר','510000029',1200000,1200000,'2026-07-01','IN_DRAWER',$2)`,
        [live.tenantId, live.customers.b2b1]
      );
    });
  });

  // ==========================================================================
  // REG-15: VAT_INPUT_IMPORT_EQUIPMENT GL routing on R+EQUIPMENT 700 + runPcn874PreFlight() 218 & 219 live proofs
  // ==========================================================================
  it('REG-15: routes R+EQUIPMENT supplier 700 import VAT to VAT_INPUT_IMPORT_EQUIPMENT GL and detects PCN874 Errors 218 & 219 live', async () => {
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      const declNo = '26000123456789';
      const dImp = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, supplier_id, supplier_doc_no, customs_declaration_no,
           doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'700','DRAFT',$2,'IMP-EQP-001',$3,'2026-11-10','2026-11-10','2026-11-10',$4,
                   500000,0,0,500000,90000,590000,$5)
         RETURNING id`,
        [live.tenantId, live.suppliers.foreign1, declNo, live.periods2026[11]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.document_lines (
           tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
           vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
         ) VALUES ($1,$2,1,'2','מכונת יבוא ציוד',10000,5000000000,0,500000,$3,1800,90000)`,
        [live.tenantId, dImp.rows[0]!.id, vatRuleImportREquipId]
      );

      const fin = await c.query<{ final_status: string; journal_entry_no: string }>(
        `SELECT final_status, journal_entry_no::text FROM ledger.finalize_document($1,$2,$3)`,
        [live.tenantId, dImp.rows[0]!.id, live.ownerId]
      );
      expect(fin.rows[0]!.final_status).toBe('FINALIZED');

      // Assert VAT journal line routed specifically to VAT_INPUT_IMPORT_EQUIPMENT!
      const vatGl = await c.query<{ account_id: string; side: string; base_amount_agorot: string }>(
        `SELECT jl.account_id, jl.side, jl.base_amount_agorot::text
           FROM ledger.journal_entries je
           JOIN ledger.journal_lines jl ON jl.journal_entry_id = je.id
          WHERE je.tenant_id = $1 AND je.source_doc_id = $2 AND jl.account_id = $3`,
        [live.tenantId, dImp.rows[0]!.id, vatInputImportEquipId]
      );
      expect(vatGl.rows).toHaveLength(1);
      expect(vatGl.rows[0]!.side).toBe('DEBIT');
      expect(vatGl.rows[0]!.base_amount_agorot).toBe('90000');

      // Assert journal_vat_facts recorded R + EQUIPMENT + customs_declaration_no
      const jvf = await c.query<{ pcn874_tx_type: string; input_category: string; customs_declaration_no: string }>(
        `SELECT jvf.pcn874_tx_type, jvf.input_category, jvf.customs_declaration_no
           FROM ledger.journal_vat_facts jvf
           JOIN ledger.journal_entries je ON je.id = jvf.journal_entry_id
          WHERE jvf.tenant_id = $1 AND je.source_doc_id = $2`,
        [live.tenantId, dImp.rows[0]!.id]
      );
      expect(jvf.rows[0]).toEqual({
        pcn874_tx_type: 'R',
        input_category: 'EQUIPMENT',
        customs_declaration_no: declNo,
      });

      // Live runPcn874PreFlight() proves Error 218 (missing declaration) and Error 219 (wrong importer VAT) and clean pass!
      const pf218 = await runPcn874PreFlight(c, {
        tenantId: live.tenantId,
        vatReportPeriod: '202611',
        validCustomsDeclarations: new Map(), // declNo missing -> 218!
      });
      expect(pf218.findings.some((f) => f.errorCode === '218')).toBe(true);

      const pf219 = await runPcn874PreFlight(c, {
        tenantId: live.tenantId,
        vatReportPeriod: '202611',
        validCustomsDeclarations: new Map([[declNo, '510000029']]), // wrong importer VAT -> 219!
      });
      expect(pf219.findings.some((f) => f.errorCode === '219')).toBe(true);

      const pfOk = await runPcn874PreFlight(c, {
        tenantId: live.tenantId,
        vatReportPeriod: '202611',
        validCustomsDeclarations: new Map([[declNo, live.vatId]]),
      });
      expect(pfOk.findings.some((f) => f.errorCode === '218' || f.errorCode === '219')).toBe(false);

      // REG-15 Round 4: (a) Omitting validCustomsDeclarations when 'R' facts exist -> blocking R_DECLARATION_OWNERSHIP_UNVERIFIED!
      const pfNoMap = await runPcn874PreFlight(c, {
        tenantId: live.tenantId,
        vatReportPeriod: '202611',
      });
      expect(pfNoMap.passed).toBe(false);
      expect(pfNoMap.findings.some((f) => f.errorCode === 'R_DECLARATION_OWNERSHIP_UNVERIFIED' && f.severity === 'ERROR')).toBe(true);

      // (b) Malformed customs_declaration_no ('ABC', '000000000') rejected by DB CHECK on BOTH documents & journal_vat_facts!
      for (const badDecl of ['ABC', '000000000']) {
        await expectSqlReject(
          c,
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, supplier_id, supplier_doc_no, customs_declaration_no,
             doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'700','DRAFT',$2,'IMP-BAD-DECL',$3,'2026-11-11','2026-11-11','2026-11-11',$4,100000,0,0,100000,18000,118000,$5)`,
          [live.tenantId, live.suppliers.foreign1, badDecl, live.periods2026[11]!, live.ownerId],
          /chk_documents_customs_decl_format/,
          '23514'
        );
      }

      // (c) Manual JE with 'R' fact debiting LOCAL VAT_INPUT_OTHER instead of VAT_INPUT_IMPORT_OTHER -> VAT_GL_RECON_MISMATCH!
      const badManualRJe = await c.query<{ id: string }>(
        `INSERT INTO ledger.journal_entries (
           tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
           entry_type_label, posting_date, doc_date, value_date, created_by
         ) VALUES ($1,$2,$3,'DRAFT','POSITIVE','GENERAL','רשימון שגוי','2026-11-11','2026-11-11','2026-11-11',$4) RETURNING id`,
        [live.tenantId, live.fy2026Id, live.periods2026[11]!, live.ownerId]
      );
      await c.query(
        `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
         VALUES ($1,$2,1,$3,'DEBIT',100000),($1,$2,2,$4,'DEBIT',18000),($1,$2,3,$5,'CREDIT',118000)`,
        [live.tenantId, badManualRJe.rows[0]!.id, live.accounts.expense, live.accounts.vatInputOther, live.accounts.apSupplier]
      );
      const badRVatLn = await c.query<{ id: string }>(
        `SELECT id FROM ledger.journal_lines WHERE journal_entry_id = $1 AND line_no = 2`,
        [badManualRJe.rows[0]!.id]
      );
      await expectSqlReject(
        c,
        `INSERT INTO ledger.journal_vat_facts (
           tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id, pcn874_tx_type,
           input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref, customs_declaration_no,
           base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
           rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
         ) VALUES ($1,$2,$3,$4,$5,'R','OTHER','000000000','2026-11-11','2026-11-11','IMP-BAD','ABC',100000,18000,18000,0,1800,1,1)`,
        [live.tenantId, badManualRJe.rows[0]!.id, badRVatLn.rows[0]!.id, live.periods2026[11]!, live.vatRules.input18ImportR],
        /chk_jvf_customs_decl_format/,
        '23514'
      );
      await c.query(
        `INSERT INTO ledger.journal_vat_facts (
           tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id, pcn874_tx_type,
           input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref, customs_declaration_no,
           base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
           rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
         ) VALUES ($1,$2,$3,$4,$5,'R','OTHER','000000000','2026-11-11','2026-11-11','IMP-BAD-GL','26000123456790',100000,18000,18000,0,1800,1,1)`,
        [live.tenantId, badManualRJe.rows[0]!.id, badRVatLn.rows[0]!.id, live.periods2026[11]!, live.vatRules.input18ImportR]
      );
      await expectSqlReject(
        c,
        `SELECT ledger.post_entry($1,$2,$3)`,
        [live.tenantId, badManualRJe.rows[0]!.id, live.ownerId],
        /VAT_GL_RECON_MISMATCH/,
        '23514'
      );
    });

    // REG-15 Round 3: Fail-closed R import VAT GL routing — missing VAT_INPUT_IMPORT_EQUIPMENT raises IMPORT_VAT_GL_ACCOUNT_MISSING (NEVER falls back to local VAT)!
    await withAdminClient(async (ac) => {
      await ac.query('BEGIN');
      try {
        await ac.query(`SELECT set_config('app.tenant_id', $1, true)`, [live.tenantId]);
        await ac.query(`UPDATE ledger.gl_accounts SET system_role = NULL WHERE tenant_id = $1 AND id = $2`, [
          live.tenantId,
          vatInputImportEquipId,
        ]);
        const dFailClosed = await ac.query<{ id: string }>(
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, supplier_id, supplier_doc_no, customs_declaration_no,
             doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'700','DRAFT',$2,'IMP-FAIL-001','26000999999999','2026-11-12','2026-11-12','2026-11-12',$3,
                     100000,0,0,100000,18000,118000,$4) RETURNING id`,
          [live.tenantId, live.suppliers.foreign1, live.periods2026[11]!, live.ownerId]
        );
        await ac.query(
          `INSERT INTO ledger.document_lines (
             tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
             vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
           ) VALUES ($1,$2,1,'2','מכונה חסר חשבון יבוא',10000,1000000000,0,100000,$3,1800,18000)`,
          [live.tenantId, dFailClosed.rows[0]!.id, vatRuleImportREquipId]
        );
        await expectSqlReject(
          ac,
          `SELECT * FROM ledger.finalize_document($1,$2,$3)`,
          [live.tenantId, dFailClosed.rows[0]!.id, live.ownerId],
          /IMPORT_VAT_GL_ACCOUNT_MISSING/,
          '23514'
        );
      } finally {
        await ac.query('ROLLBACK');
      }
    });
  });

  // ==========================================================================
  // REG-17: Paired poison-permit CHECK rejecting blank permit or missing expiry on BOTH customers & suppliers
  // ==========================================================================
  it('REG-17: enforces paired non-blank poison-permit CHECK on both customers and suppliers', async () => {
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // Customers negative cases: permit without expiry, expiry without permit, blank permit
      await expectSqlReject(
        c,
        `UPDATE ledger.customers SET poison_permit_number = 'PP-2026-001', poison_permit_valid_until = NULL WHERE id = $1`,
        [live.customers.b2b1],
        /chk_customers_poison_permit_pair/,
        '23514'
      );
      await expectSqlReject(
        c,
        `UPDATE ledger.customers SET poison_permit_number = NULL, poison_permit_valid_until = '2027-12-31' WHERE id = $1`,
        [live.customers.b2b1],
        /chk_customers_poison_permit_pair/,
        '23514'
      );
      await expectSqlReject(
        c,
        `UPDATE ledger.customers SET poison_permit_number = '   ', poison_permit_valid_until = '2027-12-31' WHERE id = $1`,
        [live.customers.b2b1],
        /chk_customers_poison_permit_pair/,
        '23514'
      );
      // Positive pair
      await c.query(
        `UPDATE ledger.customers SET poison_permit_number = 'PP-2026-001', poison_permit_valid_until = '2027-12-31' WHERE id = $1`,
        [live.customers.b2b1]
      );

      // Suppliers negative cases: permit without expiry, expiry without permit, blank permit
      await expectSqlReject(
        c,
        `UPDATE ledger.suppliers SET poison_permit_number = 'PP-SUP-001', poison_permit_valid_until = NULL WHERE id = $1`,
        [live.suppliers.local1],
        /chk_suppliers_poison_permit_pair/,
        '23514'
      );
      await expectSqlReject(
        c,
        `UPDATE ledger.suppliers SET poison_permit_number = NULL, poison_permit_valid_until = '2027-12-31' WHERE id = $1`,
        [live.suppliers.local1],
        /chk_suppliers_poison_permit_pair/,
        '23514'
      );
      await expectSqlReject(
        c,
        `UPDATE ledger.suppliers SET poison_permit_number = ' ', poison_permit_valid_until = '2027-12-31' WHERE id = $1`,
        [live.suppliers.local1],
        /chk_suppliers_poison_permit_pair/,
        '23514'
      );
      // REG-17 Round 3: Tab, newline, and NBSP poison-permit strings rejected on BOTH customers & suppliers!
      for (const badPermit of ['\t\t', '\n\n', '\u00A0\u00A0']) {
        await expectSqlReject(
          c,
          `UPDATE ledger.customers SET poison_permit_number = $2, poison_permit_valid_until = '2027-12-31' WHERE id = $1`,
          [live.customers.b2b1, badPermit],
          /chk_customers_poison_permit_pair/,
          '23514'
        );
        await expectSqlReject(
          c,
          `UPDATE ledger.suppliers SET poison_permit_number = $2, poison_permit_valid_until = '2027-12-31' WHERE id = $1`,
          [live.suppliers.local1, badPermit],
          /chk_suppliers_poison_permit_pair/,
          '23514'
        );
      }
      // Positive pair
      await c.query(
        `UPDATE ledger.suppliers SET poison_permit_number = 'PP-SUP-001', poison_permit_valid_until = '2027-12-31' WHERE id = $1`,
        [live.suppliers.local1]
      );
    });
  });

  // ==========================================================================
  // REG-21: Authoritative app.actor_id, policy-table DLP (per-query + rolling-24h), verify_security_audit_chain() record_ids tamper detection, and catalog-level FORCE RLS + 0 PUBLIC function leaks
  // ==========================================================================
  it('REG-21: enforces authoritative app.actor_id, policy-driven per-query & rolling-24h DLP, record_ids tamper detection in verify_security_audit_chain, and 100% FORCE RLS + 0 PUBLIC function leaks', async () => {
    let firstLogId = '';
    const reg21ApiKey = 'il_erp_reg21_test_key_' + crypto.randomBytes(16).toString('hex');
    const reg21CpaApiKey = 'il_erp_r21cpa_test_key_' + crypto.randomBytes(16).toString('hex');   // own key_prefix
    const reg21ApiKeyHash = crypto.createHash('sha256').update(reg21ApiKey, 'utf8').digest();
    await withAdminClient(async (ac) => {
      await ac.query(
        `INSERT INTO ledger.api_keys (tenant_id, environment, actor_user_id, tier, key_prefix, key_hash)
         VALUES ($1, 'LIVE', $2, 'TIER3_POST', $3, $4)`,
        [live.tenantId, live.ownerId, reg21ApiKey.slice(0, 12), reg21ApiKeyHash]
      );
      // L6 phase 2 (S1): read_security_audit_log needs reports.security_audit_log, a CPA_AUDITOR-tier permission. The
      // CPA block below binds this key of the tenant's CPA_AUDITOR user (an OWNER key is refused by the guard).
      await ac.query(
        `INSERT INTO ledger.api_keys (tenant_id, environment, actor_user_id, tier, key_prefix, key_hash, expires_at)
         VALUES ($1, 'LIVE', $2, 'CPA_AUDITOR', $3, $4, now() + interval '1 day')`,
        [live.tenantId, live.cpaId, reg21CpaApiKey.slice(0, 12),
          crypto.createHash('sha256').update(reg21CpaApiKey, 'utf8').digest()]
      );
    });

    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      // 1. Missing authenticated session -> SECURITY_ACTOR_CONTEXT_MISSING!
      await expectSqlReject(
        c,
        `SELECT ledger.log_security_access($1,$2,'owner1','customers.pii','EXPORT',50,ARRAY['c1'],'ALLOW','198.51.100.5'::inet)`,
        [live.tenantId, live.ownerId],
        /SECURITY_ACTOR_CONTEXT_MISSING/,
        '42501'
      );

      // 1b. Setting app.actor_id GUC alone (without bind_authenticated_session) MUST STILL FAIL!
      await c.query(`SELECT set_config('app.actor_id', $1, true)`, [live.ownerId]);
      await expectSqlReject(
        c,
        `SELECT ledger.log_security_access($1,$2,'owner1','customers.pii','EXPORT',50,ARRAY['c1'],'ALLOW','198.51.100.5'::inet)`,
        [live.tenantId, live.ownerId],
        /SECURITY_ACTOR_CONTEXT_MISSING/,
        '42501'
      );

      // 2. Bind authenticated session via guard RPC; spoofed actor_id != bound actor -> SECURITY_ACTOR_SPOOFING_REJECTED!
      await c.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [live.tenantId, reg21ApiKey]);
      await expectSqlReject(
        c,
        `SELECT ledger.log_security_access($1,$2,'rev2','customers.pii','EXPORT',50,ARRAY['c1'],'ALLOW','198.51.100.5'::inet)`,
        [live.tenantId, REVIEWER_USER_ID],
        /SECURITY_ACTOR_SPOOFING_REJECTED/,
        '42501'
      );

      // 2b. REG-21 Round 3: Spoofed actor_label ('admin' for 'owner1') -> SECURITY_ACTOR_LABEL_MISMATCH!
      await expectSqlReject(
        c,
        `SELECT ledger.log_security_access($1,$2,'admin','customers.pii','EXPORT',10,ARRAY['c1'],'ALLOW','198.51.100.5'::inet)`,
        [live.tenantId, live.ownerId],
        /SECURITY_ACTOR_LABEL_MISMATCH/,
        '42501'
      );

      // 2c. REG-21 Round 5: il_erp_tier3_post MUST be denied direct SELECT on security_audit_log & read_security_audit_log!
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.security_audit_log`,
        [],
        /permission denied/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `SELECT id FROM ledger.read_security_audit_log($1, 10, 0)`,
        [live.tenantId],
        /permission denied/i,
        '42501'
      );

      // 3. Policy-table DLP: per-query limit (100) on 'customers.pii' + DLP under-report bypass check + dlp_alert_outbox & security_incidents!
      const logPerQuery = await c.query<{ id: string }>(
        `SELECT ledger.log_security_access($1,$2,'owner1','customers.pii','EXPORT',120,ARRAY['c1','c2'],'ALLOW','198.51.100.5'::inet) AS id`,
        [live.tenantId, live.ownerId]
      );
      firstLogId = logPerQuery.rows[0]!.id;

      const underReportIds = Array.from({ length: 105 }, (_, i) => `cust-${i}`);
      const logUnder = await c.query<{ id: string }>(
        `SELECT ledger.log_security_access($1,$2,'owner1','customers.pii','EXPORT',0,$3,'ALLOW','198.51.100.5'::inet) AS id`,
        [live.tenantId, live.ownerId, underReportIds]
      );

      // 4. Policy-table DLP: rolling-24h limit (150) on 'suppliers.pii' (80 -> false, +80 = 160 > 150 -> true!)
      const logR1 = await c.query<{ id: string }>(
        `SELECT ledger.log_security_access($1,$2,'owner1','suppliers.pii','READ',80,ARRAY['s1'],'ALLOW','198.51.100.5'::inet) AS id`,
        [live.tenantId, live.ownerId]
      );
      const logR2 = await c.query<{ id: string }>(
        `SELECT ledger.log_security_access($1,$2,'owner1','suppliers.pii','READ',80,ARRAY['s2'],'ALLOW','198.51.100.5'::inet) AS id`,
        [live.tenantId, live.ownerId]
      );

      // Verify dlp_alert_outbox & security_incidents were atomically populated on DLP anomalies!
      const outboxCnt = await c.query<{ cnt: string }>(
        `SELECT count(*)::text AS cnt FROM ledger.dlp_alert_outbox WHERE tenant_id = $1`,
        [live.tenantId]
      );
      expect(Number(outboxCnt.rows[0]!.cnt)).toBeGreaterThanOrEqual(3);
      const incCnt = await c.query<{ cnt: string }>(
        `SELECT count(*)::text AS cnt FROM ledger.security_incidents WHERE tenant_id = $1`,
        [live.tenantId]
      );
      expect(Number(incCnt.rows[0]!.cnt)).toBeGreaterThanOrEqual(3);

      // 5. Immutable append-only DELETE rejection
      await expectSqlReject(
        c,
        `DELETE FROM ledger.security_audit_log WHERE id = $1`,
        [firstLogId],
        /permission denied|REG21_AUDIT_LOG_IMMUTABLE/i,
        '42501'
      );

      // 6. Intact HMAC hash chain verification!
      const chainOk = await c.query<{ total_rows: string; broken_seq: string | null; is_intact: boolean }>(
        `SELECT total_rows::text, broken_seq::text, is_intact FROM ledger.verify_security_audit_chain($1)`,
        [live.tenantId]
      );
      expect(Number(chainOk.rows[0]!.total_rows)).toBe(4);
      expect(chainOk.rows[0]!.is_intact).toBe(true);
      expect(chainOk.rows[0]!.broken_seq).toBeNull();
      expect(logUnder.rows[0]!.id).toBeTruthy();
      expect(logR1.rows[0]!.id).toBeTruthy();
      expect(logR2.rows[0]!.id).toBeTruthy();
    });

    // Dedicated il_erp_security_officer inspects security_audit_log & records WORM head anchor!
    await withRing2RoleTx(COMP_DB, 'il_erp_security_officer', live.tenantId, async (so) => {
      const rows = await so.query<{ id: string; dlp_anomaly_flag: boolean; row_count: number }>(
        `SELECT id, dlp_anomaly_flag, row_count FROM ledger.security_audit_log WHERE tenant_id = $1 ORDER BY chain_seq ASC`,
        [live.tenantId]
      );
      expect(rows.rows).toHaveLength(4);
      expect(rows.rows[0]!.dlp_anomaly_flag).toBe(true);
      expect(rows.rows[1]!.row_count).toBe(105);
      expect(rows.rows[1]!.dlp_anomaly_flag).toBe(true);
      expect(rows.rows[2]!.dlp_anomaly_flag).toBe(false);
      expect(rows.rows[3]!.dlp_anomaly_flag).toBe(true);

      await so.query(
        `SELECT ledger.record_security_audit_head_anchor($1, 's3://il-worm-anchor/2026-06-30/seq4.sig')`,
        [live.tenantId]
      );
    });

    // 6b. REG-21 Round 3 & Round 4: Least-privilege SELECT, GUC non-poisoning, _guard_internal_keys isolation, and read_security_audit_log fail-closed on missing app.actor_id!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier1_ro', live.tenantId, async (c) => {
      await expectSqlReject(
        c,
        `SELECT * FROM ledger.security_audit_log`,
        [],
        /permission denied/i,
        '42501'
      );
      await expectSqlReject(
        c,
        `SELECT * FROM ledger._guard_internal_keys`,
        [],
        /permission denied/i,
        '42501'
      );
      // Attempting to poison HMAC verification via caller-writable GUC MUST have zero effect!
      await c.query(`SELECT set_config('app.security_audit_hmac_key', 'attacker-forged-key', true)`);
      const gucCheck = await c.query<{ is_intact: boolean }>(
        `SELECT is_intact FROM ledger.verify_security_audit_chain($1)`,
        [live.tenantId]
      );
      expect(gucCheck.rows[0]!.is_intact).toBe(true);
    });
    await withRing2RoleTx(COMP_DB, 'il_erp_cpa_auditor', live.tenantId, async (c) => {
      // Missing authenticated session -> SECURITY_ACTOR_CONTEXT_MISSING (fail closed!)
      await expectSqlReject(
        c,
        `SELECT id FROM ledger.read_security_audit_log($1, 10, 0)`,
        [live.tenantId],
        /SECURITY_ACTOR_CONTEXT_MISSING/,
        '42501'
      );
      await c.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [live.tenantId, reg21CpaApiKey]);
      const readRes = await c.query<{ id: string }>(`SELECT id FROM ledger.read_security_audit_log($1, 10, 0)`, [
        live.tenantId,
      ]);
      expect(readRes.rows.length).toBeGreaterThanOrEqual(4);
    });

    // 7. REG-21 Round 3: Injective record_ids tamper (delimiter collision, reorder, NULL injection), retain_until tamper, tail truncation vs head anchor, & auto_block_on_breach!
    await withAdminClient(async (ac) => {
      // (a) Delimiter collision ['c1','c2'] -> ['c1,c2'] (with row_count unchanged)
      for (const tamperSql of [
        `UPDATE ledger.security_audit_log SET record_ids = ARRAY['c1,c2'] WHERE id = $1`,
        `UPDATE ledger.security_audit_log SET record_ids = ARRAY['c2','c1'] WHERE id = $1`,
        `UPDATE ledger.security_audit_log SET record_ids = ARRAY['c1','c2',NULL::text] WHERE id = $1`,
        `UPDATE ledger.security_audit_log SET retain_until = retain_until + 1 WHERE id = $1`,
      ]) {
        await ac.query('BEGIN');
        try {
          await ac.query(`SELECT set_config('app.tenant_id', $1, true)`, [live.tenantId]);
          await ac.query(`ALTER TABLE ledger.security_audit_log DISABLE TRIGGER trg_security_audit_log_immutable`);
          await ac.query(tamperSql, [firstLogId]);
          const chainBroken = await ac.query<{ broken_seq: string | null; is_intact: boolean }>(
            `SELECT broken_seq::text, is_intact FROM ledger.verify_security_audit_chain($1)`,
            [live.tenantId]
          );
          expect(chainBroken.rows[0]!.is_intact).toBe(false);
          expect(Number(chainBroken.rows[0]!.broken_seq)).toBe(1);
        } finally {
          await ac.query('ROLLBACK');
        }
      }

      // (b) Tail truncation after deleting last rows below anchored total_rows -> CAUGHT by external WORM head anchor!
      await ac.query('BEGIN');
      try {
        await ac.query(`SELECT set_config('app.tenant_id', $1, true)`, [live.tenantId]);
        await ac.query(`ALTER TABLE ledger.security_audit_log DISABLE TRIGGER trg_security_audit_log_immutable`);
        await ac.query(
          `DELETE FROM ledger.dlp_alert_outbox WHERE tenant_id = $1 AND audit_log_id IN (SELECT id FROM ledger.security_audit_log WHERE tenant_id = $1 AND chain_seq >= 4)`,
          [live.tenantId]
        );
        await ac.query(
          `DELETE FROM ledger.security_incidents WHERE tenant_id = $1 AND audit_log_id IN (SELECT id FROM ledger.security_audit_log WHERE tenant_id = $1 AND chain_seq >= 4)`,
          [live.tenantId]
        );
        await ac.query(`DELETE FROM ledger.security_audit_log WHERE tenant_id = $1 AND chain_seq >= 4`, [live.tenantId]);
        const truncRes = await ac.query<{ is_intact: boolean }>(
          `SELECT is_intact FROM ledger.verify_security_audit_chain($1)`,
          [live.tenantId]
        );
        expect(truncRes.rows[0]!.is_intact).toBe(false);
      } finally {
        await ac.query('ROLLBACK');
      }

      // (c) REG-21 Round 4: auto_block_on_breach blocks ALLOW while permitting mandatory Reg. 10 DENY persistence (excluded from v_rolling_24h), plus Spec #37 unified defaults & server-side % table derivation!
      await ac.query('BEGIN');
      try {
        await ac.query(`SELECT set_config('app.tenant_id', $1, true)`, [live.tenantId]);
        await ac.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [live.tenantId, reg21ApiKey]);
        await ac.query(
          `INSERT INTO ledger.dlp_alert_policies (tenant_id, resource_component, dataset_kind, max_rows_per_query, max_rows_rolling_24h, max_pct_of_table_24h, auto_block_on_breach)
           VALUES ($1, 'payroll.strict', 'PAYROLL', 5, 20, 10.00, true)`,
          [live.tenantId]
        );
        // ALLOW breach -> blocked with DLP_POLICY_AUTO_BLOCKED!
        await expectSqlReject(
          ac,
          `SELECT ledger.log_security_access($1,$2,'owner1','payroll.strict','EXPORT',10,ARRAY['p1'],'ALLOW','198.51.100.5'::inet)`,
          [live.tenantId, live.ownerId],
          /DLP_POLICY_AUTO_BLOCKED/,
          '42501'
        );
        // Subsequent mandatory Reg. 10 DENY breach audit log SUCCEEDS with dlp_anomaly_flag = true!
        const denyLog = await ac.query<{ id: string }>(
          `SELECT ledger.log_security_access($1,$2,'owner1','payroll.strict','EXPORT',10,ARRAY['p1'],'DENY','198.51.100.5'::inet) AS id`,
          [live.tenantId, live.ownerId]
        );
        const denyRow = await ac.query<{ outcome: string; dlp_anomaly_flag: boolean; row_count: number }>(
          `SELECT outcome, dlp_anomaly_flag, row_count FROM ledger.security_audit_log WHERE id = $1`,
          [denyLog.rows[0]!.id]
        );
        expect(denyRow.rows[0]).toEqual({ outcome: 'DENY', dlp_anomaly_flag: true, row_count: 10 });

        // DENY row is EXCLUDED from v_rolling_24h so a small 3-row ALLOW read does NOT falsely trigger rolling-24h!
        const smallAllow = await ac.query<{ id: string }>(
          `SELECT ledger.log_security_access($1,$2,'owner1','payroll.strict','READ',3,ARRAY['p2'],'ALLOW','198.51.100.5'::inet) AS id`,
          [live.tenantId, live.ownerId]
        );
        const saRow = await ac.query<{ dlp_anomaly_flag: boolean }>(
          `SELECT dlp_anomaly_flag FROM ledger.security_audit_log WHERE id = $1`,
          [smallAllow.rows[0]!.id]
        );
        expect(saRow.rows[0]!.dlp_anomaly_flag).toBe(false);

        // Unified Spec #37 defaults (BANK_FEEDS, SECURITY_EVENTS, 20.00%) + server-side CUSTOMERS table count when p_table_total_rows omitted!
        const bfPol = await ac.query<{ alert_channel: string; max_pct_of_table_24h: string }>(
          `INSERT INTO ledger.dlp_alert_policies (tenant_id, resource_component, dataset_kind)
           VALUES ($1, 'bank.feeds.api', 'BANK_FEEDS')
           RETURNING alert_channel, max_pct_of_table_24h::text`,
          [live.tenantId]
        );
        expect(bfPol.rows[0]).toEqual({ alert_channel: 'SECURITY_EVENTS', max_pct_of_table_24h: '20.00' });

        await ac.query(
          `INSERT INTO ledger.dlp_alert_policies (tenant_id, resource_component, dataset_kind, max_rows_per_query, max_rows_rolling_24h)
           VALUES ($1, 'customers.pct.live', 'CUSTOMERS', 500, 2000)`,
          [live.tenantId]
        );
        // Live tenant has ~8 customers -> reading 4 rows (>20% of table) WITHOUT passing p_table_total_rows flags dlp_anomaly_flag = true!
        const pctLog = await ac.query<{ id: string }>(
          `SELECT ledger.log_security_access($1,$2,'owner1','customers.pct.live','READ',4,ARRAY['c1','c2','c3','c4'],'ALLOW','198.51.100.5'::inet) AS id`,
          [live.tenantId, live.ownerId]
        );
        const pctRow = await ac.query<{ dlp_anomaly_flag: boolean }>(
          `SELECT dlp_anomaly_flag FROM ledger.security_audit_log WHERE id = $1`,
          [pctLog.rows[0]!.id]
        );
        expect(pctRow.rows[0]!.dlp_anomaly_flag).toBe(true);
      } finally {
        await ac.query('ROLLBACK');
      }

      // 8. Catalog-level SQL audit: EVERY tenant table in ledger has relrowsecurity AND relforcerowsecurity, AND 0 PUBLIC function leaks!
      const rlsAudit = await ac.query<{ relname: string; relrowsecurity: boolean; relforcerowsecurity: boolean }>(
        `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
           FROM pg_catalog.pg_class c
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'ledger'
            AND c.relkind = 'r'
            AND EXISTS (
              SELECT 1 FROM pg_catalog.pg_attribute a
               WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
            )
          ORDER BY c.relname`
      );
      expect(rlsAudit.rows.length).toBeGreaterThanOrEqual(64);
      const missingForceRls = rlsAudit.rows.filter((r) => !r.relrowsecurity || !r.relforcerowsecurity);
      expect(missingForceRls).toEqual([]);

      const pubFnLeaks = await ac.query<{ proname: string; args: string }>(
        `SELECT p.proname, pg_catalog.pg_get_function_identity_arguments(p.oid) AS args
           FROM pg_catalog.pg_proc p
           JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
          WHERE n.nspname = 'ledger'
            AND pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
          ORDER BY p.proname`
      );
      expect(pubFnLeaks.rows).toEqual([]);
    });
  });

  // ==========================================================================
  // REG-22: REAL binary %PDF-1.7 PDF/UA-1 verification (all 10 criteria + negative corruptions) & 7-role validateWcagPalette()
  // ==========================================================================
  it('REG-22: produces real %PDF-1.7 PDF/UA-1 passing all 10 criteria, detects /Marked and /Alt corruptions, and validates all 7 WCAG 2.1 AA palette roles', () => {
    const rep = renderStatutoryReport(
      {
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        periodLabel: '01/01/2026 - 31/12/2026',
        outputNature: 'דוח נגישות PDF/UA-1',
        generatedAtIso: '2026-06-30T10:00:00Z',
        logoAltTextHe: 'סמל חברת ציות בדיקה',
      },
      ['סעיף', 'ערך'],
      [['סה"כ הכנסות', '125,000.00']]
    );

    expect(rep.pdfUaTagged).toBe(true);
    expect(rep.pdfBytes.subarray(0, 8).toString('latin1')).toBe('%PDF-1.7');

    // All 11 PDF/UA-1 structural criteria (incl. genuine embedded David Libre TTF with >=500 glyph outlines + /Direction /R2L!) verified directly on raw binary!
    const ver = verifyPdfUaStructure(rep.pdfBytes);
    expect(ver.valid).toBe(true);
    expect(ver.errors).toEqual([]);
    expect(ver.uniqueGlyphOutlines).toBeGreaterThanOrEqual(500);
    expect(ver.directionR2L).toBe(true);
    expect(ver.checks).toEqual({
      pdfHeader: true,
      markedTrue: true,
      structTreeRoot: true,
      langHeIl: true,
      displayDocTitle: true,
      xmpPdfUaId: true,
      altTextPresent: true,
      liveTextPresent: true,
      logicalReadingOrder: true,
      embeddedFontFile2: true,
      hasXrefAndEof: true,
    });

    // REG-22 Round 4: Reject missing /Direction /R2L + multi-page genuine Hebrew wrapping & pagination!
    const badDir = Buffer.from(rep.pdfBytes);
    const dirPos = badDir.indexOf(Buffer.from('/Direction /R2L', 'ascii'));
    expect(dirPos).toBeGreaterThan(0);
    badDir.write('/Direction /L2R', dirPos, 'ascii');
    const verBadDir = verifyPdfUaStructure(badDir);
    expect(verBadDir.valid).toBe(false);
    expect(verBadDir.directionR2L).toBe(false);

    const longHebrewRows = Array.from({ length: 45 }, (_, i) => [
      `שורה ${i + 1}`,
      `פירוט עסקת ציות ארוך במיוחד בעברית לבדיקת גלישת שורות וחלוקה אוטומטית לעמודי A4 מספר ${i + 1000}`,
    ]);
    const multiPagePdf = renderStatutoryReport(
      {
        taxpayerName: 'חברת ציות בדיקה בע"מ',
        taxpayerVatId: '510000011',
        periodLabel: '01/01/2026 - 31/12/2026',
        outputNature: 'דוח רב-עמודי בעברית',
        generatedAtIso: '2026-06-30T10:00:00Z',
        logoAltTextHe: 'סמל חברת ציות בדיקה',
      },
      ['מספר', 'תיאור תנועה'],
      longHebrewRows
    );
    const verMulti = verifyPdfUaStructure(multiPagePdf.pdfBytes);
    expect(verMulti.valid).toBe(true);
    expect(verMulti.extractedPageTexts.length).toBeGreaterThanOrEqual(2);
    expect(verMulti.uniqueGlyphOutlines).toBeGreaterThanOrEqual(500);

    // Negative corruption #0 (REG-22 Round 3): Corrupt /FontFile2 reference -> embeddedFontFile2 === false!
    const badFontFile = Buffer.from(rep.pdfBytes);
    const ffPos = badFontFile.indexOf(Buffer.from('/FontFile2 ', 'ascii'));
    expect(ffPos).toBeGreaterThan(0);
    badFontFile.write('/FontXXXX2 ', ffPos, 'ascii');
    const verBadFont = verifyPdfUaStructure(badFontFile);
    expect(verBadFont.valid).toBe(false);
    expect(verBadFont.checks.embeddedFontFile2).toBe(false);

    // Negative corruption #1: break /Marked true -> /Marked false (same byte length to keep xref offsets intact!)
    const badMarked = Buffer.from(rep.pdfBytes);
    const markedPos = badMarked.indexOf(Buffer.from('/Marked true ', 'ascii'));
    expect(markedPos).toBeGreaterThan(0);
    badMarked.write('/Marked false', markedPos, 'ascii');
    const verBadMarked = verifyPdfUaStructure(badMarked);
    expect(verBadMarked.valid).toBe(false);
    expect(verBadMarked.checks.markedTrue).toBe(false);

    // Negative corruption #2: blank out /Alt <FEFF...> on /Figure -> altTextPresent === false!
    const badAlt = Buffer.from(rep.pdfBytes);
    const altMatch = /\/Alt\s*<([0-9A-Fa-f]+)>/.exec(badAlt.toString('latin1'));
    expect(altMatch).not.toBeNull();
    const altHexStart = badAlt.indexOf(Buffer.from(altMatch![0], 'ascii'));
    const blankAlt = `/Alt <>`.padEnd(altMatch![0].length, ' ');
    badAlt.write(blankAlt, altHexStart, 'ascii');
    const verBadAlt = verifyPdfUaStructure(badAlt);
    expect(verBadAlt.valid).toBe(false);
    expect(verBadAlt.checks.altTextPresent).toBe(false);

    // 7-role WCAG 2.1 AA palette validator + unrounded boundary checks (#0078D7=4.4989, #007BC8=4.4995, #008769=4.4972 MUST fail 4.5:1!)
    expect(computeContrastRatio('#111827', '#FFFFFF')).toBeGreaterThanOrEqual(4.5);
    expect(computeContrastRatio('#CCCCCC', '#FFFFFF')).toBeLessThan(4.5);
    for (const borderlineHex of ['#0078D7', '#007BC8', '#008769']) {
      expect(computeContrastRatio(borderlineHex, '#FFFFFF')).toBeLessThan(4.5);
      const bRes = validateWcagPalette({ primaryText: borderlineHex, background: '#FFFFFF' });
      expect(bRes.valid).toBe(false);
      expect(bRes.failures.some((f) => f.role === 'primaryText')).toBe(true);
    }

    const palOk = validateWcagPalette();
    expect(palOk.valid).toBe(true);
    expect(palOk.checks).toHaveLength(7);
    expect(palOk.failures).toEqual([]);

    const badRoleCases: Array<{ role: string; override: Record<string, string> }> = [
      { role: 'primaryText', override: { primaryText: '#CCCCCC', background: '#FFFFFF' } },
      { role: 'secondaryText', override: { secondaryText: '#9CA3AF', background: '#FFFFFF' } },
      { role: 'linkText', override: { linkText: '#93C5FD', background: '#FFFFFF' } },
      { role: 'tableHeaderText', override: { tableHeaderBg: '#E5E7EB', tableHeaderText: '#FFFFFF' } },
      { role: 'largeHeadingText', override: { largeHeadingText: '#D1D5DB', background: '#FFFFFF' } },
      { role: 'focusIndicator', override: { focusIndicator: '#E5E7EB', background: '#FFFFFF' } },
      { role: 'graphicalBorder', override: { graphicalBorder: '#E5E7EB', background: '#FFFFFF' } },
    ];
    for (const tc of badRoleCases) {
      const res = validateWcagPalette(tc.override);
      expect(res.valid).toBe(false);
      expect(res.failures.some((f) => f.role === tc.role)).toBe(true);
    }

    expect(() =>
      renderStatutoryReport(
        {
          taxpayerName: 'חברת ציות בדיקה בע"מ',
          taxpayerVatId: '510000011',
          periodLabel: '2026',
          outputNature: 'בדיקת ניגודיות',
          generatedAtIso: '2026-06-30T10:00:00Z',
          palette: { linkText: '#93C5FD' },
        },
        ['עמודה'],
        [['ערך']]
      )
    ).toThrow(/WCAG_CONTRAST_FAILURE|REG22_CONTRAST_VIOLATION/);
  });

  // ==========================================================================
  // REG-23: ALL 18 BOI banks (TS + PG16) + fail-closed 77/88, MASAV strict validation & return parser, psp_card_tokens expiry_month/year boundaries, Zero-PAN across all 3 tables
  // ==========================================================================
  it('REG-23: verifies all 18 BOI banks + fail-closed 77/88 in TS & PG16, strict MASAV writer/validator/return parser, psp_card_tokens expiry boundaries, and Zero-PAN triggers on all 3 tables', async () => {
    // 1. All 18 supported BOI bank codes: exact valid & invalid vectors!
    const bankVectors: Array<{ bank: number; branch: number; valid: string; invalid: string }> = [
      { bank: 4, branch: 100, valid: '100007', invalid: '100001' },
      { bank: 9, branch: 100, valid: '100004', invalid: '100001' },
      { bank: 10, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 11, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 12, branch: 100, valid: '100002', invalid: '100001' },
      { bank: 13, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 14, branch: 385, valid: '100002', invalid: '100001' },
      { bank: 17, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 18, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 20, branch: 450, valid: '100002', invalid: '100001' },
      { bank: 22, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 26, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 31, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 34, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 46, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 52, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 54, branch: 100, valid: '100005', invalid: '100001' },
      { bank: 99, branch: 100, valid: '100005', invalid: '100001' },
    ];
    expect(bankVectors.map((v) => v.bank)).toEqual([...SUPPORTED_BOI_BANK_CODES]);
    for (const v of bankVectors) {
      expect(isValidIlBankAccount(v.bank, v.branch, v.valid)).toBe(true);
      expect(isValidIlBankAccount(v.bank, v.branch, v.invalid)).toBe(false);
    }
    // Fail-closed unsupported bank codes 77 & 88
    expect(isValidIlBankAccount(77, 100, '123456')).toBe(false);
    expect(isValidIlBankAccount(88, 100, '123456')).toBe(false);

    // Official BoI branch-specific golden vectors (Bank 14 special branches 385/363 vs normal 100, Bank 20 branch >400 vs <=400, Bank 12/10/11/31/09/22)
    const boiBranchGolden: Array<{ bank: number; branch: number; account: string; expected: boolean }> = [
      { bank: 14, branch: 385, account: '100002', expected: true },  // Otsar HaHayal special branch 385 allows mod 11 == 2
      { bank: 14, branch: 363, account: '100001', expected: true },  // Otsar HaHayal special branch 363 allows mod 11 == 4 (96+7=103%11=4)
      { bank: 14, branch: 100, account: '100002', expected: false }, // Otsar HaHayal non-special branch 100 requires mod 11 == 0
      { bank: 20, branch: 450, account: '100002', expected: true },  // Mizrahi-Tefahot branch >400 normalized -400 -> 050
      { bank: 20, branch: 50, account: '100002', expected: true },   // Mizrahi-Tefahot equivalent <=400 branch 050
      { bank: 12, branch: 610, account: '123450', expected: true },  // Hapoalim classic mod 11 in (0,2,4,6)
      { bank: 22, branch: 100, account: '100005', expected: true },  // Citibank [3,2,7,6,5,4,3,2] check digit
    ];
    for (const g of boiBranchGolden) {
      expect(isValidIlBankAccount(g.bank, g.branch, g.account)).toBe(g.expected);
    }

    // 2. MASAV Credits ('006') & Debits ('504') positive + fail-closed WHT cert + strict padZero + return trailer & reason-code whitelist!
    const validWhtChecks = [
      { payeeTaxId: '510000029', certValidUntil: '2027-12-31', hasBookkeepingCert: true },
      { payeeTaxId: '510000011', certValidUntil: '2027-12-31', hasBookkeepingCert: true },
    ];
    const validTxs = [
      {
        bankCode: 12,
        branchNo: 610,
        accountNo: '123450',
        payeeVatOrId: '510000029',
        payeeNameHe: 'ספק בדיקה ב',
        amountAgorot: 250_050n,
        reference20: 'EE-INV-2026-002',
      },
      {
        bankCode: 12,
        branchNo: 610,
        accountNo: '123450',
        payeeVatOrId: '510000011',
        payeeNameHe: 'ספק בדיקה א',
        amountAgorot: 100_000n,
        reference20: 'EE-INV-2026-001',
      },
    ];
    const baseHeader = {
      kind: 'CREDITS' as const,
      institutionCode: '12345678',
      senderCode: '54321',
      institutionNameHe: 'חברת ציות בדיקה בעמ',
      paymentDateYymmdd: '260620',
      creationDateYymmdd: '260618',
      serialNo: '001',
    };

    // Fail-closed WHT gate: omitted supplierWhtCertChecks or missing payee -> MASAV_MISSING_SUPPLIER_WHT_CERT!
    expect(() => generateMasavFile(baseHeader, validTxs)).toThrow(/MASAV_MISSING_SUPPLIER_WHT_CERT/);
    expect(() =>
      generateMasavFile(baseHeader, validTxs, { supplierWhtCertChecks: [validWhtChecks[0]!] })
    ).toThrow(/MASAV_MISSING_SUPPLIER_WHT_CERT/);

    const creditBuf = generateMasavFile(baseHeader, validTxs, { supplierWhtCertChecks: validWhtChecks });
    const valCr = validateMasavFile(creditBuf);
    expect(valCr.errors).toEqual([]);
    expect(valCr.valid).toBe(true);
    expect(valCr.txCount).toBe(2);
    expect(valCr.totalAgorot).toBe(350_050n);

    // REG-23 Round 4: Official 17-code MASAV return whitelist 1:1 with Spec §5.2.1, Record '1' pos 109-128 = 18 zeros + 2 spaces, and CP862_VISUAL + BiDi visual Hebrew!
    expect(Object.keys(OFFICIAL_MASAV_RETURN_CODES)).toHaveLength(17);
    expect(OFFICIAL_MASAV_RETURN_CODES['01']).toContain('סגור');
    expect(OFFICIAL_MASAV_RETURN_CODES['02']).toContain('כיסוי');
    expect(OFFICIAL_MASAV_RETURN_CODES['03']).toContain('הרשאה');
    expect(OFFICIAL_MASAV_RETURN_CODES['04']).toContain('מוגבל');
    const txRec1Tail = creditBuf.subarray(130 + 108, 130 + 128).toString('ascii');
    expect(txRec1Tail).toBe('0'.repeat(18) + '  ');
    expect(reorderMasavVisualHebrew('בדיקה 123')).toBe('123 הקידב');
    const cp862Bytes = encodeCp862Visual('אבג');
    expect([...cp862Bytes]).toEqual([0x82, 0x81, 0x80]); // visual RTL CP862 bytes (ג=0x82, ב=0x81, א=0x80)

    // REG-23 Round 4: BOI leading-zero width & junk-character rejections in TS!
    expect(isValidIlBankAccount(12, 610, 'ABC123450XYZ')).toBe(false);
    expect(isValidIlBankAccount(12, 610, '999123450')).toBe(false); // bank 12 strictly 6-digit!
    expect(isValidIlBankAccount(10, 100, '900100005')).toBe(false); // bank 10 strictly <=8-digit!

    // Negative MASAV writer tests: serial '000', invalid YYMMDD, creationDate > valueDate, non-digit institutionCode, all-zero payee ID, expired WHT cert!
    expect(() => generateMasavFile({ ...baseHeader, serialNo: '000' }, validTxs, { supplierWhtCertChecks: validWhtChecks })).toThrow(
      /MASAV_INVALID_SERIAL_NUMBER/
    );
    expect(() => generateMasavFile({ ...baseHeader, paymentDateYymmdd: '261332' }, validTxs, { supplierWhtCertChecks: validWhtChecks })).toThrow(
      /MASAV_INVALID_DATE/
    );
    expect(() => generateMasavFile({ ...baseHeader, creationDateYymmdd: '260230' }, validTxs, { supplierWhtCertChecks: validWhtChecks })).toThrow(
      /MASAV_INVALID_DATE/
    );
    expect(() => generateMasavFile({ ...baseHeader, creationDateYymmdd: '260625', paymentDateYymmdd: '260620' }, validTxs, { supplierWhtCertChecks: validWhtChecks })).toThrow(
      /MASAV_INVALID_DATE/
    );
    expect(() => generateMasavFile({ ...baseHeader, institutionCode: '12AB5678' }, validTxs, { supplierWhtCertChecks: validWhtChecks })).toThrow(
      /MASAV_NON_DIGIT_FIELD/
    );
    expect(() =>
      generateMasavFile(baseHeader, [{ ...validTxs[0]!, payeeVatOrId: '000000000' }], { supplierWhtCertChecks: validWhtChecks })
    ).toThrow(/MASAV_INVALID_PAYEE_ID/);
    expect(() =>
      generateMasavFile(baseHeader, validTxs, {
        supplierWhtCertChecks: [
          { payeeTaxId: '510000029', certValidUntil: '2026-05-01', hasBookkeepingCert: true },
          { payeeTaxId: '510000011', certValidUntil: '2027-12-31', hasBookkeepingCert: true },
        ],
      })
    ).toThrow(/MASAV_EXPIRED_SUPPLIER_WHT_CERT/);

    // Negative MASAV validator tests: mixed '006'/'504', mismatched institution, serial '000', sender '00000', creationDate > valueDate, all-zero payee ID
    const mixedCodeBuf = Buffer.from(creditBuf);
    mixedCodeBuf.write('504', 130 * 2 + 105, 'ascii'); // 2nd tx record switched from '006' to '504'
    const valMixed = validateMasavFile(mixedCodeBuf);
    expect(valMixed.valid).toBe(false);
    expect(valMixed.errors.some((e) => e.includes('MASAV_MIXED_TX_CODES'))).toBe(true);

    const badInstBuf = Buffer.from(creditBuf);
    badInstBuf.write('99999999', 130 + 1, 'ascii');
    const valInst = validateMasavFile(badInstBuf);
    expect(valInst.valid).toBe(false);
    expect(valInst.errors.some((e) => e.includes('MASAV_INSTITUTION_MISMATCH'))).toBe(true);

    const badSerialBuf = Buffer.from(creditBuf);
    badSerialBuf.write('000', 18, 'ascii');
    const valSerial = validateMasavFile(badSerialBuf);
    expect(valSerial.valid).toBe(false);
    expect(valSerial.errors.some((e) => e.includes('MASAV_INVALID_SERIAL_NUMBER'))).toBe(true);

    const badSenderBuf = Buffer.from(creditBuf);
    badSenderBuf.write('00000', 28, 'ascii');
    const valSender = validateMasavFile(badSenderBuf);
    expect(valSender.valid).toBe(false);
    expect(valSender.errors.some((e) => e.includes('MASAV_INVALID_SENDER_CODE'))).toBe(true);

    const badOrderDateBuf = Buffer.from(creditBuf);
    badOrderDateBuf.write('260625', 22, 'ascii'); // creationDate 260625 > valueDate 260620
    const valDateOrd = validateMasavFile(badOrderDateBuf);
    expect(valDateOrd.valid).toBe(false);
    expect(valDateOrd.errors.some((e) => e.includes('MASAV_INVALID_DATE'))).toBe(true);

    // MASAV Debits ('504') + strict parseMasavReturnFile() (reconciles trailer '5' total/count + whitelists return codes!)
    const debitBuf = generateMasavFile({ ...baseHeader, kind: 'DEBITS', serialNo: '002' }, [validTxs[0]!]);
    expect(validateMasavFile(debitBuf).valid).toBe(true);

    // Stamp return code '01' at pos 109-110 of tx line 1 inside full K..1..5..999...9 envelope
    const validReturnBuf = Buffer.from(debitBuf);
    validReturnBuf.write('01', 130 + 108, 'ascii');
    const retParsed = parseMasavReturnFile(validReturnBuf);
    expect(retParsed).toHaveLength(1);
    expect(retParsed[0]!.returnCode).toBe('01');

    // Unknown return code 'ZZ' -> MASAV_UNKNOWN_RETURN_CODE!
    const badCodeReturnBuf = Buffer.from(debitBuf);
    badCodeReturnBuf.write('ZZ', 130 + 108, 'ascii');
    expect(() => parseMasavReturnFile(badCodeReturnBuf)).toThrow(/MASAV_UNKNOWN_RETURN_CODE/);

    // Dropped record from 2-record credit return file -> MASAV_TRAILER_TOTAL_MISMATCH!
    const twoRecReturn = Buffer.from(creditBuf);
    twoRecReturn.write('01', 130 + 108, 'ascii');
    twoRecReturn.write('02', 260 + 108, 'ascii');
    const droppedRecReturn = Buffer.concat([twoRecReturn.subarray(0, 130), twoRecReturn.subarray(260)]);
    expect(() => parseMasavReturnFile(droppedRecReturn)).toThrow(/MASAV_TRAILER_TOTAL_MISMATCH/);

    // Truncated / non-multiple-of-130 / missing CRLF / single-line malformed / mixed codes -> MASAV_RETURN_MALFORMED!
    expect(() => parseMasavReturnFile(validReturnBuf.subarray(0, 150))).toThrow(/MASAV_RETURN_MALFORMED/);
    expect(() => parseMasavReturnFile(validReturnBuf.subarray(130, 260))).toThrow(/MASAV_RETURN_MALFORMED/);
    const nonCrlf = Buffer.from(validReturnBuf);
    nonCrlf[128] = 0x20;
    expect(() => parseMasavReturnFile(nonCrlf)).toThrow(/MASAV_RETURN_MALFORMED/);
    expect(() => parseMasavReturnFile(mixedCodeBuf)).toThrow(/MASAV_RETURN_MALFORMED/);

    // 3. Live PG16: ALL 18 BOI banks + 77/88 fail-closed, psp_card_tokens expiry_month/year boundaries, and Zero-PAN triggers across ALL 3 tables!
    await withRing2RoleTx(COMP_DB, 'il_erp_tier3_post', live.tenantId, async (c) => {
      for (const v of bankVectors) {
        const res = await c.query<{ ok_valid: boolean; ok_invalid: boolean }>(
          `SELECT ledger.is_valid_il_bank_account($1::smallint, $2::smallint, $3::text) AS ok_valid,
                  ledger.is_valid_il_bank_account($1::smallint, $2::smallint, $4::text) AS ok_invalid`,
          [v.bank, v.branch, v.valid, v.invalid]
        );
        expect(res.rows[0]!.ok_valid).toBe(true);
        expect(res.rows[0]!.ok_invalid).toBe(false);
      }
      const unsup = await c.query<{ b77: boolean; b88: boolean }>(
        `SELECT ledger.is_valid_il_bank_account(77::smallint, 100::smallint, '123456'::text) AS b77,
                ledger.is_valid_il_bank_account(88::smallint, 100::smallint, '123456'::text) AS b88`
      );
      expect(unsup.rows[0]!.b77).toBe(false);
      expect(unsup.rows[0]!.b88).toBe(false);

      // psp_card_tokens expiry_month (1..12) and expiry_year (2024..2099) boundary tests!
      await expectSqlReject(
        c,
        `INSERT INTO ledger.psp_card_tokens (tenant_id, customer_id, psp_provider_code, psp_card_token, card_last4, card_brand, expiry_month, expiry_year)
         VALUES ($1,$2,'TRANZILA','tok_m0','0366','VISA',0,2029)`,
        [live.tenantId, live.customers.b2b1],
        /psp_card_tokens_expiry_month_check/,
        '23514'
      );
      await expectSqlReject(
        c,
        `INSERT INTO ledger.psp_card_tokens (tenant_id, customer_id, psp_provider_code, psp_card_token, card_last4, card_brand, expiry_month, expiry_year)
         VALUES ($1,$2,'TRANZILA','tok_m13','0366','VISA',13,2029)`,
        [live.tenantId, live.customers.b2b1],
        /psp_card_tokens_expiry_month_check/,
        '23514'
      );
      await expectSqlReject(
        c,
        `INSERT INTO ledger.psp_card_tokens (tenant_id, customer_id, psp_provider_code, psp_card_token, card_last4, card_brand, expiry_month, expiry_year)
         VALUES ($1,$2,'TRANZILA','tok_y2023','0366','VISA',12,2023)`,
        [live.tenantId, live.customers.b2b1],
        /psp_card_tokens_expiry_year_check/,
        '23514'
      );
      await expectSqlReject(
        c,
        `INSERT INTO ledger.psp_card_tokens (tenant_id, customer_id, psp_provider_code, psp_card_token, card_last4, card_brand, expiry_month, expiry_year)
         VALUES ($1,$2,'TRANZILA','tok_y2100','0366','VISA',12,2100)`,
        [live.tenantId, live.customers.b2b1],
        /psp_card_tokens_expiry_year_check/,
        '23514'
      );
      await c.query(
        `INSERT INTO ledger.psp_card_tokens (tenant_id, customer_id, psp_provider_code, psp_card_token, card_last4, card_brand, expiry_month, expiry_year)
         VALUES ($1,$2,'TRANZILA','tok_live_min_bound','0366','VISA',1,2024),
                ($1,$2,'TRANZILA','tok_live_max_bound','0366','VISA',12,2099)`,
        [live.tenantId, live.customers.b2b1]
      );

      // Zero-PAN trigger tests across ALL THREE tables: documents, document_payments, AND ap_inbox_invoices!
      const luhnPan = '4532-0151-1283-0366';

      // (a) documents.notes
      await expectSqlReject(
        c,
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           notes, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'305','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,$4,10000,0,0,10000,1800,11800,$5)`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, `card ${luhnPan}`, live.ownerId],
        /PCI_ZERO_PAN_VIOLATION/
      );

      // (b) document_payments.psp_tx_ref
      const draftPayDoc = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (
           tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
         ) VALUES ($1,'400','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,10000,0,0,10000,0,10000,$4) RETURNING id`,
        [live.tenantId, live.customers.b2b1, live.periods2026[6]!, live.ownerId]
      );
      await expectSqlReject(
        c,
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot, psp_tx_ref)
         VALUES ($1,$2,1,'3',10000,$3)`,
        [live.tenantId, draftPayDoc.rows[0]!.id, luhnPan],
        /PCI_ZERO_PAN_VIOLATION/
      );

      // (c) ap_inbox_invoices.supplier_doc_no_extracted
      await expectSqlReject(
        c,
        `INSERT INTO ledger.ap_inbox_invoices (
           tenant_id, source_channel, supplier_doc_no_extracted
         ) VALUES ($1,'EMAIL',$2)`,
        [live.tenantId, luhnPan],
        /PCI_ZERO_PAN_VIOLATION/
      );

      // (d) REG-23 Round 3: Zero-PAN sliding window bypasses (PAN+CVV, PAN+year, PAN+expiry, prefix+PAN), bank_account_norm Amex PAN, & psp_card_tokens.card_brand!
      for (const trickyPan of [
        '4111111111111111 123',
        '4111 1111 1111 1111 2024',
        '4111111111111111 12 25',
        'Ref 12 4111111111111111',
      ]) {
        await expectSqlReject(
          c,
          `INSERT INTO ledger.documents (
             tenant_id, doc_type, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
             notes, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
             amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, created_by
           ) VALUES ($1,'305','DRAFT',$2,'2026-06-15','2026-06-15','2026-06-15',$3,$4,10000,0,0,10000,1800,11800,$5)`,
          [live.tenantId, live.customers.b2b1, live.periods2026[6]!, trickyPan, live.ownerId],
          /PCI_ZERO_PAN_VIOLATION/
        );
      }

      await expectSqlReject(
        c,
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot, bank_code, bank_branch, bank_account_norm)
         VALUES ($1,$2,2,'4',10000,12,610,'378282246310005')`,
        [live.tenantId, draftPayDoc.rows[0]!.id],
        /PCI_ZERO_PAN_VIOLATION/
      );

      await expectSqlReject(
        c,
        `INSERT INTO ledger.psp_card_tokens (tenant_id, customer_id, psp_provider_code, psp_card_token, card_last4, card_brand, expiry_month, expiry_year)
         VALUES ($1,$2,'TRANZILA','tok_brand_pan','1111','4111111111111111',12,2029)`,
        [live.tenantId, live.customers.b2b1],
        /PCI_ZERO_PAN_VIOLATION|psp_card_tokens_card_brand_check/
      );

      // Verify BoI branch-specific golden vectors & Round 4 junk/leading-zero rejections in PG16 too!
      for (const g of boiBranchGolden) {
        const res = await c.query<{ ok: boolean }>(
          `SELECT ledger.is_valid_il_bank_account($1::smallint, $2::smallint, $3::text) AS ok`,
          [g.bank, g.branch, g.account]
        );
        expect(res.rows[0]!.ok).toBe(g.expected);
      }
      const boiBad = await c.query<{ junk: boolean; over6: boolean; over8: boolean }>(
        `SELECT ledger.is_valid_il_bank_account(12::smallint, 610::smallint, 'ABC123450XYZ'::text) AS junk,
                ledger.is_valid_il_bank_account(12::smallint, 610::smallint, '999123450'::text)    AS over6,
                ledger.is_valid_il_bank_account(10::smallint, 100::smallint, '900100005'::text)    AS over8`
      );
      expect(boiBad.rows[0]).toEqual({ junk: false, over6: false, over8: false });

      // REG-23 Round 4: Expanded Zero-PAN separators (_, /, comma, newline, colon, em-dash)!
      for (const sepPan of [
        '4532_0151_1283_0366',
        '4532/0151/1283/0366',
        '4532,0151,1283,0366',
        '4532\n0151\n1283\n0366',
        '4532:0151:1283:0366',
        '4532\u20140151\u20141283\u20140366',
      ]) {
        const panRes = await c.query<{ hit: boolean }>(`SELECT ledger.contains_card_pan($1) AS hit`, [sepPan]);
        expect(panRes.rows[0]!.hit).toBe(true);
      }
    });
  });
});
