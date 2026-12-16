// WP-20 (statutory-close-and-files):
//   - Business calendar & income-tax advance rate loaders/writers
//   - Monthly VAT close with settlement (C-20, due day 23 adjusted by business_calendar)
//   - Income Tax Ordinance s.175 monthly advance accrual (due day 15 adjusted by business_calendar)
//   - Regular fiscal period close (audited, refuses closing with pending SHAAM docs per 0930)
//   - Statutory file exports: Form 6111 JSON + flat lines, PCN874 byte-exact validated file,
//     and Open Format 1.31 (INI.TXT + BKMVDATA.TXT, ISO-8859-8-i) validated package.
import type { Client } from 'pg';
import { z } from 'zod';
import {
  exportOpenFormat131,
  OpenFormat131FieldError,
  validateOpenFormat131,
} from '../ring1/open-format-131.js';
import {
  generatePcn874,
  Pcn874RefusedError,
  validatePcn874,
} from '../ring1/pcn874.js';
import { ProblemError } from './errors.js';
import { isoDate } from './iso-date.js';
import type { Operation, OperationExecContext } from './operations.js';
import { int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');
const yyyymm = () => z.string().regex(/^[0-9]{4}(0[1-9]|1[0-2])$/, 'must be YYYYMM');

const calendarDaySchema = z
  .object({
    day: isoDate(),
    is_bank_business_day: z.boolean(),
    is_tax_business_day: z.boolean(),
    holiday_name_he: z.string().max(40).nullable().optional(),
  })
  .strict();

function mapStatutoryExportError(err: unknown): never {
  if (err instanceof ProblemError) throw err;
  if (err instanceof Pcn874RefusedError) {
    throw new ProblemError(422, err.code, err.message);
  }
  if (err instanceof OpenFormat131FieldError) {
    throw new ProblemError(422, err.code, err.message);
  }
  if (err instanceof Error) {
    const m = /^([A-Z][A-Z0-9_]+):\s*(.*)$/s.exec(err.message);
    if (m) {
      throw new ProblemError(422, m[1]!, m[2]!);
    }
  }
  throw err;
}

async function handleExportPcn874File(
  tx: OperationExecContext,
  input: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  await tx.client.query(`SELECT ledger.l6_guard('exports.read_reports')`);

  const vatReportPeriod = (input.vat_report_period ?? input.report_period_code) as string;
  const allowGlMismatchForViewing = Boolean(input.allow_gl_mismatch_for_viewing ?? false);

  try {
    const generated = await generatePcn874(tx.client as unknown as Client, {
      tenantId: tx.ctx.tenant_id,
      vatReportPeriod,
      allowGlMismatchForViewing,
    });
    const validation = validatePcn874(generated.fileBuffer);
    const filename = `PCN874_${generated.header.dealerVatId}_${generated.header.reportPeriod}.txt`;

    return {
      filename,
      content_base64: generated.fileBuffer.toString('base64'),
      sha256: generated.sha256,
      valid: validation.valid,
      validation_errors: validation.errors,
      record_count: validation.detailCount + 2, // O header + detail lines + X footer
      detail_count: validation.detailCount,
      sales_count: validation.salesCount,
      inputs_count: validation.inputsCount,
      gl_gate: generated.glGate.status,
      gl_gate_message: generated.glGate.message,
      not_for_transmission: generated.notForTransmission,
      not_for_transmission_reasons: generated.notForTransmissionReasons,
      header: {
        dealer_vat_id: generated.header.dealerVatId,
        report_period: generated.header.reportPeriod,
        report_type: generated.header.reportType,
        generation_date: generated.header.generationDate,
        taxable_sales_nis: generated.header.taxableSalesNis.toString(),
        taxable_sales_vat_nis: generated.header.taxableSalesVatNis.toString(),
        exempt_zero_sales_nis: generated.header.exemptZeroSalesNis.toString(),
        other_inputs_vat_nis: generated.header.otherInputsVatNis.toString(),
        equipment_inputs_vat_nis: generated.header.equipmentInputsVatNis.toString(),
        vat_net_nis: generated.header.vatNetNis.toString(),
      },
    };
  } catch (err) {
    mapStatutoryExportError(err);
  }
}

async function handleExportOpenFormat131File(
  tx: OperationExecContext,
  input: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  await tx.client.query(`SELECT ledger.l6_guard('exports.open_format_131')`);

  const dateFrom = input.date_from as string;
  const dateTo = input.date_to as string;

  try {
    const exported = await exportOpenFormat131(tx.client as unknown as Client, {
      tenantId: tx.ctx.tenant_id,
      dateFrom,
      dateTo,
      ...(typeof input.drive_letter === 'string' ? { driveLetter: input.drive_letter } : {}),
      ...(typeof input.include_documents === 'boolean' ? { includeDocuments: input.include_documents } : {}),
      ...(typeof input.strict_simulator_mode === 'boolean' ? { strictSimulatorMode: input.strict_simulator_mode } : {}),
      ...(typeof input.allow_self_use_zero_cert === 'boolean' ? { allowSelfUseZeroCert: input.allow_self_use_zero_cert } : {}),
    });
    const validation = validateOpenFormat131(exported.iniTxt, exported.bkmvdataTxt);

    return {
      ini_filename: 'INI.TXT',
      bkmv_filename: 'BKMVDATA.TXT',
      ini_base64: exported.iniTxt.toString('base64'),
      bkmv_base64: exported.bkmvdataTxt.toString('base64'),
      bkmv_zip_base64: exported.bkmvdataZip.toString('base64'),
      valid: validation.valid,
      validation_errors: validation.errors,
      record_counts: exported.recordCounts,
      charset_code: validation.stats.charsetCode,
      encoding: validation.stats.charsetCode === '1' ? 'ISO-8859-8-i' : 'CP862',
      export_path: exported.exportPath,
      primary_id_15: exported.primaryId15,
      file_sha256: exported.fileSha256Map,
      warnings: exported.warnings,
    };
  } catch (err) {
    mapStatutoryExportError(err);
  }
}

export const STATUTORY_FILES_OPERATIONS = {
  business_calendar_upsert: {
    name: 'business_calendar_upsert',
    description:
      'Load or upsert Israeli bank and tax business/holiday calendar rows into ledger.business_calendar (eliminates R3_CALENDAR_MISSING).',
    proc: 'ledger.gw_business_calendar_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    input: z
      .object({
        days: z.array(calendarDaySchema).min(1).max(400),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  tax_advance_rate_upsert: {
    name: 'tax_advance_rate_upsert',
    description:
      'Set or update a tenant income-tax advance rate in ledger.tenant_tax_advance_rates (PERCENT_OF_TURNOVER rate_bps or FIXED_AMOUNT fixed_amount_agorot).',
    proc: 'ledger.gw_tax_advance_rate_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    input: z
      .object({
        effective_from: isoDate(),
        effective_to: isoDate().nullable().optional(),
        advance_mode: z.enum(['PERCENT_OF_TURNOVER', 'FIXED_AMOUNT']).optional(),
        rate_bps: int32().min(0).max(10000).nullable().optional(),
        fixed_amount_agorot: safeInt().min(0).nullable().optional(),
        ita_notice_ref: nonBlank(40),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  vat_close_settlement: {
    name: 'vat_close_settlement',
    description:
      'Close a monthly/bi-monthly VAT reporting period with settlement JE (C-20, due day 23 adjusted by business_calendar). Optionally locks the VAT period first.',
    proc: 'ledger.gw_vat_close_settlement',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    input: z
      .object({
        report_period_code: yyyymm().optional(),
        vat_report_period: yyyymm().optional(),
        lock_vat_period: z.boolean().optional(),
        allow_stale_6m: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) => Boolean(v.report_period_code || v.vat_report_period),
        'report_period_code (or vat_report_period) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },

  tax_advance_accrue: {
    name: 'tax_advance_accrue',
    description:
      'Accrue monthly Income Tax Ordinance s.175 tax advance (due day 15 adjusted by business_calendar) and post the accrual JE.',
    proc: 'ledger.gw_tax_advance_accrue',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    input: z
      .object({
        report_period_code: yyyymm().optional(),
        vat_report_period: yyyymm().optional(),
        wht_offset_agorot: safeInt().min(0).optional(),
        approval_token_id: uuid().optional(),
      })
      .strict()
      .refine(
        (v) => Boolean(v.report_period_code || v.vat_report_period),
        'report_period_code (or vat_report_period) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },

  fiscal_period_close: {
    name: 'fiscal_period_close',
    description:
      'Close a REGULAR fiscal period (SOFT_CLOSED or CLOSED). Audited; refuses closing when PENDING_SHAAM documents exist in the period (migration 0930).',
    proc: 'ledger.gw_fiscal_period_close',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    input: z
      .object({
        fiscal_period_id: uuid(),
        target_status: z.enum(['SOFT_CLOSED', 'CLOSED']).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  export_form6111: {
    name: 'export_form6111',
    description:
      'Export structured Form 6111 annual return JSON and flat lines for a fiscal year (by tax_year or fiscal_year_id).',
    proc: 'ledger.gw_export_form6111',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        tax_year: int32().min(2000).max(2100).optional(),
        fiscal_year_id: uuid().optional(),
      })
      .strict()
      .refine(
        (v) => v.tax_year !== undefined || v.fiscal_year_id !== undefined,
        'tax_year or fiscal_year_id is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },

  export_pcn874_file: {
    name: 'export_pcn874_file',
    description:
      'Generate and strictly validate a byte-exact PCN874 VAT return file (131-byte O header, 60-byte detail lines, 10-byte X footer, hard GL reconciliation gate).',
    proc: 'ledger.gw_export_pcn874',
    argTypes: ['text', 'date', 'date'],
    roleKind: 'TIER',
    write: false,
    mcp: false,
    input: z
      .object({
        vat_report_period: yyyymm().optional(),
        report_period_code: yyyymm().optional(),
        allow_gl_mismatch_for_viewing: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) => Boolean(v.vat_report_period || v.report_period_code),
        'vat_report_period (or report_period_code) is required',
      ),
    toArgs: (i) => [(i.vat_report_period ?? i.report_period_code) as string, null, null],
    handler: handleExportPcn874File,
  },

  export_open_format_131_file: {
    name: 'export_open_format_131_file',
    description:
      'Generate and strictly validate an Open Format 1.31 statutory package (INI.TXT + BKMVDATA.TXT + BKMVDATA.ZIP in ISO-8859-8-i encoding).',
    proc: 'ledger.gw_export_open_format_131',
    argTypes: ['date', 'date'],
    roleKind: 'TIER',
    write: false,
    mcp: false,
    input: z
      .object({
        date_from: isoDate(),
        date_to: isoDate(),
        drive_letter: z.string().regex(/^[A-Z]$/).optional(),
        include_documents: z.boolean().optional(),
        strict_simulator_mode: z.boolean().optional(),
        allow_self_use_zero_cert: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [i.date_from, i.date_to],
    handler: handleExportOpenFormat131File,
  },
} satisfies Record<string, Operation>;

export const STATUTORY_FILES_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: /^\/v1\/setup\/business-calendar$/,
    op: STATUTORY_FILES_OPERATIONS.business_calendar_upsert,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/setup\/tax-advance-rates$/,
    op: STATUTORY_FILES_OPERATIONS.tax_advance_rate_upsert,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/vat\/close-settlement$/,
    op: STATUTORY_FILES_OPERATIONS.vat_close_settlement,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/tax-advances\/accrue$/,
    op: STATUTORY_FILES_OPERATIONS.tax_advance_accrue,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/fiscal-periods/(${UUID})/close$`),
    op: STATUTORY_FILES_OPERATIONS.fiscal_period_close,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, fiscal_period_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/exports\/form-6111$/,
    op: STATUTORY_FILES_OPERATIONS.export_form6111,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/exports\/pcn874-file$/,
    op: STATUTORY_FILES_OPERATIONS.export_pcn874_file,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/exports\/open-format-131-file$/,
    op: STATUTORY_FILES_OPERATIONS.export_open_format_131_file,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
];

export const STATUTORY_FILES_MODULE: RouteModule = {
  name: 'wp20-statutory-close-files',
  operations: STATUTORY_FILES_OPERATIONS,
  routes: STATUTORY_FILES_ROUTES,
};
