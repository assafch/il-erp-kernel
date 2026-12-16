import crypto from 'node:crypto';
import type { Client } from 'pg';
import {
  RenderedStatutoryReport,
  renderStatutoryReport,
} from '../compliance/statutory-report-renderer.js';
import { Form856GenerateResult, generateForm856 } from './form-856.js';

// ============================================================================
// Form 857 Annual Supplier Withholding Tax Certificate Generator (REG-12)
//   - Generates per-supplier statutory Form 857 matching Form 856 Record 60 totals
//     (including 2025-2026 surtax 17a/17b & codes 23-28) via Hebrew RTL PDF/UA renderer!
// ============================================================================

export interface Form857SupplierInput {
  taxYear: number;
  payerLegalName: string;
  payerVatId: string;
  payerDeductionsFileNo: string;
  supplierLegalName: string;
  supplierVatId: string;
  supplierAddress: string;
  deductionCode856: string;
  grossPaidAgorot: bigint;
  whtDeductedAgorot: bigint;
  surtaxAllSources17aAgorot?: bigint;
  surtaxCapital17bAgorot?: bigint;
  generatedAtIso: string;
}

export interface Form857CertificateResult {
  supplierVatId: string;
  taxYear: number;
  deductionCode856: string;
  grossPaidAgorot: bigint;
  whtDeductedAgorot: bigint;
  surtaxAllSources17aAgorot: bigint;
  surtaxCapital17bAgorot: bigint;
  netPaidAgorot: bigint;
  report: RenderedStatutoryReport;
  sha256Hex: string;
}

export interface Form857BatchResult {
  taxYear: number;
  form856: Form856GenerateResult;
  certificates: Form857CertificateResult[];
  reconciliation: {
    certificateCount: number;
    sum857GrossIls: bigint;
    sum856Rec60GrossIls: bigint;
    sum857WhtIls: bigint;
    sum856Rec60WhtIls: bigint;
    reconciledExact: boolean;
  };
}

function fmtNis(agorot: bigint): string {
  const neg = agorot < 0n;
  const abs = neg ? -agorot : agorot;
  const nis = abs / 100n;
  const ag = abs % 100n;
  return `${neg ? '-' : ''}${nis.toString()}.${ag.toString().padStart(2, '0')} ₪`;
}

export function generateForm857(inp: Form857SupplierInput): Form857CertificateResult {
  const s17a = inp.surtaxAllSources17aAgorot ?? 0n;
  const s17b = inp.surtaxCapital17bAgorot ?? 0n;
  const absWht = inp.whtDeductedAgorot < 0n ? -inp.whtDeductedAgorot : inp.whtDeductedAgorot;
  const absS17a = s17a < 0n ? -s17a : s17a;
  const absS17b = s17b < 0n ? -s17b : s17b;
  if (absS17a + absS17b > absWht) {
    throw new Error(
      `FORM_857_SURTAX_EXCEEDS_WHT: surtax 17a (${s17a}) + 17b (${s17b}) exceeds whtDeductedAgorot (${inp.whtDeductedAgorot}); tax_withheld_agorot already includes surtax 17a+17b`
    );
  }
  // tax_withheld_agorot ALREADY includes surtax 17a + 17b (0007_ring2_tenant_tables.sql CHECK)
  const netPaid = inp.grossPaidAgorot - inp.whtDeductedAgorot;

  const rows: string[][] = [
    ['שם המשלם', inp.payerLegalName],
    ['תיק ניכויים משלם', inp.payerDeductionsFileNo],
    ['שם המקבל (ספק)', inp.supplierLegalName],
    ['מספר עוסק / ח.פ. ספק', inp.supplierVatId],
    ['כתובת ספק', inp.supplierAddress],
    ['שנת מס', String(inp.taxYear)],
    ['סוג ניכוי (טופס 856)', inp.deductionCode856],
    ['סה"כ תשלומים ברוטו', fmtNis(inp.grossPaidAgorot)],
    ['סה"כ מס שנוכה במקור', fmtNis(inp.whtDeductedAgorot)],
    ['מס נוסף מכלל מקורות ההכנסה (17א)', fmtNis(s17a)],
    ['מס נוסף ממקורות הוניים (17ב)', fmtNis(s17b)],
    ['סה"כ נטו ששולם לספק', fmtNis(netPaid)],
  ];

  const report = renderStatutoryReport(
    {
      taxpayerName: inp.payerLegalName,
      taxpayerVatId: inp.payerVatId,
      periodLabel: `שנת מס ${inp.taxYear}`,
      outputNature: `טופס 857 — אישור שנתי על ניכוי מס במקור (${inp.supplierLegalName})`,
      generatedAtIso: inp.generatedAtIso,
    },
    ['שדה', 'ערך'],
    rows
  );

  const sha256Hex = crypto.createHash('sha256').update(report.fullHtml, 'utf8').digest('hex');

  return {
    supplierVatId: inp.supplierVatId,
    taxYear: inp.taxYear,
    deductionCode856: inp.deductionCode856,
    grossPaidAgorot: inp.grossPaidAgorot,
    whtDeductedAgorot: inp.whtDeductedAgorot,
    surtaxAllSources17aAgorot: s17a,
    surtaxCapital17bAgorot: s17b,
    netPaidAgorot: netPaid,
    report,
    sha256Hex,
  };
}

/**
 * DB-backed annual Form 857 batch generator reconciled 1:1 with Form 856 Record 60 rows.
 * Runs `generateForm856(client, { tenantId, taxYear })` and emits one statutory Form 857
 * certificate per Record 60 supplier row using the EXACT Hamilton-rounded whole-shekel
 * figures so `SUM(857.gross) === SUM(856 Rec 60 gross)` and `SUM(857.wht) === SUM(856 Rec 60 tax)`.
 */
export async function generateForm857BatchForYear(
  client: Client,
  tenantId: string,
  taxYear: number,
  opts?: { generatedAtIso?: string; strictForm102Check?: boolean }
): Promise<Form857BatchResult> {
  const tenantRes = await client.query<{
    legal_name: string;
    vat_id: string;
    deductions_file_no: string | null;
  }>(
    `SELECT legal_name, vat_id, deductions_file_no
       FROM ledger.tenants WHERE id = $1`,
    [tenantId]
  );
  if (tenantRes.rows.length === 0) {
    throw new Error(`Tenant ${tenantId} not visible in current session`);
  }
  const tenant = tenantRes.rows[0]!;

  const form856 = await generateForm856(client, {
    tenantId,
    taxYear,
    strictForm102Check: opts?.strictForm102Check,
  });

  const generatedAtIso = opts?.generatedAtIso ?? new Date().toISOString();
  const certificates: Form857CertificateResult[] = [];
  let sum857GrossIls = 0n;
  let sum857WhtIls = 0n;

  for (const row of form856.record60Rows) {
    const cert = generateForm857({
      taxYear,
      payerLegalName: tenant.legal_name,
      payerVatId: tenant.vat_id,
      payerDeductionsFileNo: tenant.deductions_file_no ?? form856.stats.deductionsFileId,
      supplierLegalName: row.recipientName,
      supplierVatId: row.recipientTaxId,
      supplierAddress: row.recipientAddress || 'ישראל',
      deductionCode856: row.deductionCode856,
      grossPaidAgorot: row.grossIls * 100n,
      whtDeductedAgorot: row.taxWithheldIls * 100n,
      surtaxAllSources17aAgorot: row.surtaxAllSources17aIls * 100n,
      surtaxCapital17bAgorot: row.surtaxCapital17bIls * 100n,
      generatedAtIso,
    });
    certificates.push(cert);
    sum857GrossIls += row.grossIls;
    sum857WhtIls += row.taxWithheldIls;
  }

  const sum856Rec60GrossIls = form856.stats.totalGrossIls;
  const sum856Rec60WhtIls = form856.stats.totalTaxWithheldIls;

  return {
    taxYear,
    form856,
    certificates,
    reconciliation: {
      certificateCount: certificates.length,
      sum857GrossIls,
      sum856Rec60GrossIls,
      sum857WhtIls,
      sum856Rec60WhtIls,
      reconciledExact:
        sum857GrossIls === sum856Rec60GrossIls && sum857WhtIls === sum856Rec60WhtIls,
    },
  };
}
