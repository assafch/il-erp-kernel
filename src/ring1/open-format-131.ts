import crypto from 'node:crypto';
import { zipSync, unzipSync } from 'fflate';
import type { Client } from 'pg';
import {
  CRLF,
  decodeCp862VisualToLogical,
  decodeIso88598,
  fmtAlpha,
  fmtDate8,
  fmtNum,
  fmtSignedScaled,
  getJerusalemNowParts,
  isValidIlId,
  roundHalfUpDiv,
  scaleFxMinorToV99,
} from './encoding.js';
import {
  buildOpenFormatCompletionReport,
  buildOpenFormatDocSummaryReport,
  emptyAppendix1DocSummary,
  type OpenFormatCompletionReport,
  type OpenFormatDocSummaryReport,
} from './open-format-reports.js';

// ============================================================================
// Types
// ============================================================================

export interface DocSummaryRow {
  count: number;
  activeCount: number;
  cancelledCount: number;
  totalBeforeVatAgorot: bigint;
  totalVatAgorot: bigint;
  totalIncVatAgorot: bigint;
}

export interface M100ItemInput {
  catalogSku: string;
  universalBarcode?: string;
  supplierSku?: string;
  itemName: string;
  categoryCode?: string;
  categoryDesc?: string;
  uomName: string;
  openingQtyScaled2: bigint;
  totalInQtyScaled2: bigint;
  totalOutQtyScaled2: bigint;
  unitCostAgorot: bigint;
  bondedUnitCostAgorot?: bigint;
}

// ----------------------------------------------------------------------------
// BH-131 / BH-135 (spec 01 §4 field widths; BH-123): a value that does not fit its numeric field is a named kernel
// refusal, never a raw RangeError and never a cut or wrapped value (fmtSignedScaled / fmtNum stay strict). The error
// names the record type, the field number and the account key, document number or item, and the export returns no
// file (the folder minute is reserved only after every record is built).
// ----------------------------------------------------------------------------

export type OpenFormat131FieldErrorCode = 'OPEN_FORMAT_131_FIELD_OVERFLOW' | 'OPEN_FORMAT_131_FIELD_INVALID';

export class OpenFormat131FieldError extends Error {
  readonly code: OpenFormat131FieldErrorCode;
  readonly recordType: string;
  readonly fieldNo: number;
  /** what the record is about: `account <key>`, `document <type> <no>`, `item <sku>` */
  readonly recordKey: string;
  constructor(code: OpenFormat131FieldErrorCode, recordType: string, fieldNo: number, recordKey: string, detail: string) {
    super(`${code}: ${recordType}[${fieldNo}] of ${recordKey}: ${detail} (spec 01 §4); no file is written`);
    this.name = 'OpenFormat131FieldError';
    this.code = code;
    this.recordType = recordType;
    this.fieldNo = fieldNo;
    this.recordKey = recordKey;
  }
}

function toFieldError(e: unknown, recordType: string, fieldNo: number, recordKey: string): unknown {
  if (!(e instanceof RangeError)) return e;
  const code: OpenFormat131FieldErrorCode = /overflow/i.test(e.message) ? 'OPEN_FORMAT_131_FIELD_OVERFLOW' : 'OPEN_FORMAT_131_FIELD_INVALID';
  return new OpenFormat131FieldError(code, recordType, fieldNo, recordKey, e.message);
}

/** The numeric field writers of one 1.31 record: s = X9(i)v9(f) signed, n = 9(len) unsigned. */
function fields131(recordType: string, recordKey: string) {
  return {
    s(fieldNo: number, scaledValue: bigint, intLen: number, fracLen: number): Buffer {
      try {
        return fmtSignedScaled(scaledValue, intLen, fracLen);
      } catch (e) {
        throw toFieldError(e, recordType, fieldNo, recordKey);
      }
    },
    n(fieldNo: number, val: string | number | bigint | null | undefined, len: number): Buffer {
      try {
        return fmtNum(val, len);
      } catch (e) {
        throw toFieldError(e, recordType, fieldNo, recordKey);
      }
    },
  };
}

export function buildM100Record(
  lineNumber: number,
  companyVatId: string,
  item: M100ItemInput
): Buffer {
  if (!item.catalogSku || item.catalogSku.trim().length === 0) {
    throw new Error('M100[1455]: internal catalogSku is required');
  }
  if (item.totalInQtyScaled2 < 0n || item.totalOutQtyScaled2 < 0n) {
    throw new Error('M100[1461/1462]: totalInQtyScaled2 and totalOutQtyScaled2 must be non-negative');
  }
  if (item.unitCostAgorot < 0n || (item.bondedUnitCostAgorot ?? 0n) < 0n) {
    throw new Error('M100[1463/1464]: unit costs are unsigned 9(8)v99 and cannot be negative');
  }
  const f = fields131('M100', `item ${item.catalogSku}`);
  const m100 = Buffer.concat([
    fmtAlpha('M100', 4),                                       // 1450 (1-4)
    fmtNum(lineNumber, 9),                                     // 1451 (5-13)
    fmtNum(companyVatId, 9),                                   // 1452 (14-22)
    fmtAlpha(item.universalBarcode ?? '', 20),                 // 1453 (23-42)
    fmtAlpha(item.supplierSku ?? '', 20),                      // 1454 (43-62)
    fmtAlpha(item.catalogSku, 20),                             // 1455 (63-82)
    fmtAlpha(item.itemName, 50),                               // 1456 (83-132)
    fmtAlpha(item.categoryCode ?? '', 10),                     // 1457 (133-142)
    fmtAlpha(item.categoryDesc ?? '', 30),                     // 1458 (143-172)
    fmtAlpha(item.uomName || 'יחידה', 20),                     // 1459 (173-192)
    f.s(1460, item.openingQtyScaled2, 9, 2),                   // 1460 (193-204)
    f.s(1461, item.totalInQtyScaled2, 9, 2),                   // 1461 (205-216)
    f.s(1462, item.totalOutQtyScaled2, 9, 2),                  // 1462 (217-228)
    f.n(1463, item.unitCostAgorot, 10),                        // 1463 (229-238) unsigned 9(8)v99
    f.n(1464, item.bondedUnitCostAgorot ?? 0n, 10),            // 1464 (239-248) unsigned 9(8)v99
    fmtAlpha('', 50),                                          // 1465 (249-298)
  ]);
  if (m100.length !== 298) {
    throw new Error(`Open Format 1.31 byte-length violation for M100: got ${m100.length}, expected 298`);
  }
  return m100;
}

export interface OpenFormat131ExportResult {
  primaryId15: string;
  exportDirTimestamp: string;
  exportPath: string;
  iniTxt: Buffer;
  bkmvdataTxt: Buffer;
  bkmvdataZip: Buffer;
  recordCounts: {
    A100: number;
    B100: number;
    B110: number;
    C100: number;
    D110: number;
    D120: number;
    M100: number;
    Z900: number;
    total: number;
  };
  summaryTotals: {
    totalDebitAgorot: string;
    totalCreditAgorot: string;
    totalOpeningAgorot: string;
    /** BH-19: every Appendix 1 type 100..910 (0 when the period has none) plus any other C100 type written */
    docSummaryByType: Record<string, DocSummaryRow>;
  };
  /** BH-18: how the folder minute was chosen (spec 1.31 section 1.2 collision rule) */
  exportLog: OpenFormat131ExportLogResult;
  /** BH-19: Appendix 4 completion report of this export */
  completionReport: OpenFormatCompletionReport;
  /** BH-19: 2.6 b documents summary on this export's date cut and C100 records */
  documentsSummaryReport: OpenFormatDocSummaryReport;
  /**
   * BH-32: what the export left out on purpose, as text with a leading code (no data values beyond dates and counts).
   * LEGACY_M100_NOT_EMITTED: a loaded history year has legacy M100 records, and the range is not their source period.
   * The Appendix 4 completion report repeats each warning.
   */
  warnings: string[];
  /**
   * BH-74: the accounts with a non-zero amount in the range (the closing balance for ASSET / LIABILITY / EQUITY, the
   * movement for REVENUE / COGS / EXPENSE) and no Form 6111 effective code (ledger.form_6111_effective_code, 0770): the
   * accounts ledger.v_form_6111_report(date, date) refuses with FORM_6111_UNMAPPED_ACCOUNT. B110[1417] holds '0000' for
   * them. The Appendix 4 completion report states the count.
   */
  form6111UnmappedAccounts: number;
  fileSha256Map: {
    'INI.TXT': string;
    'BKMVDATA.TXT': string;
    'BKMVDATA.ZIP': string;
    PACKAGE: string;
  };
}

/**
 * BH-18 folder-minute outcome.
 * - RESERVED: the minute was taken in ledger.open_format_export_log (0600) inside the caller's transaction; a second
 *   export of the tenant in the same minute moves forward (movedMinutes > 0). A caller that rolls back gives it back.
 * - SKIPPED_FIXED_CLOCK: the caller passed `now` (a test / verification clock) and did not ask for a reservation:
 *   the folder is the clock's minute, the log is neither read nor written, the output is deterministic.
 * - SKIPPED_READ_ONLY / SKIPPED_NO_PRIVILEGE / SKIPPED_NO_TENANT_CONTEXT: the session cannot write the log (READ ONLY
 *   transaction, a role without EXECUTE, or no tenant context): the export still runs on the clock's minute.
 */
export interface OpenFormat131ExportLogResult {
  status: 'RESERVED' | 'SKIPPED_FIXED_CLOCK' | 'SKIPPED_READ_ONLY' | 'SKIPPED_NO_PRIVILEGE' | 'SKIPPED_NO_TENANT_CONTEXT';
  /** MMDDhhmm of the clock (Asia/Jerusalem) */
  requestedDirTimestamp: string;
  movedMinutes: number;
}

export interface OpenFormat131DeficiencyReport {
  simulatorTier: string;
  passed: boolean;
  totalRecords: number;
  bkmvBytes: number;
  fileSha256: string;
  deficiencies: string[];
}

export interface OpenFormat131ValidationReport {
  valid: boolean;
  /** error details, at most VALIDATOR_ERROR_DETAIL_CAP of them (errorCount holds the full count) */
  errors: string[];
  /** every error found, not capped */
  errorCount: number;
  /** every error found, counted per rule (see validatorRuleKey), not capped */
  errorCountsByRule: Record<string, number>;
  fileSha256: string;
  deficiencyReport: OpenFormat131DeficiencyReport;
  stats: {
    charsetCode: string;
    companyVatId: string;
    primaryId15: string;
    totalRecords: number;
    countsByCode: Record<string, number>;
    journalEntryCount: number;
    totalB100DebitAgorot: bigint;
    totalB100CreditAgorot: bigint;
    totalB110OpeningAgorot: bigint;
    totalB110DebitAgorot: bigint;
    totalB110CreditAgorot: bigint;
    docSummaryByType: Record<string, DocSummaryRow>;
  };
}

export type ValidateOpenFormatResult = OpenFormat131ValidationReport;

export interface ParsedB110Account {
  accountNo: string;
  accountName: string;
  trialBalanceCode: string;
  trialBalanceDesc: string;
  street: string;
  houseNo: string;
  city: string;
  zip: string;
  country: string;
  countryCode: string;
  parentAccountNo: string;
  openingBalanceAgorot: bigint;
  totalDebitAgorot: bigint;
  totalCreditAgorot: bigint;
  form6111Code: string;
  counterpartyVatId: string;
  branchCode: string;
  openingBalanceFxScaledV99: bigint;
  openingFxCurrency: string;
}

export interface ParsedB100Line {
  entryNo: bigint;
  lineNo: number;
  batchNo: number;
  entryTypeLabel: string;
  ref1: string;
  ref1DocType: string;
  ref2: string;
  ref2DocType: string;
  description: string;
  postingDate: string; // YYYY-MM-DD
  valueDate: string;   // YYYY-MM-DD
  accountNo: string;
  counterAccountNo: string;
  side: 'DEBIT' | 'CREDIT';
  fxCurrencyCode: string;
  baseAmountAgorot: bigint;
  fxAmountV99: bigint;
  quantityScaled: bigint;
  recon1: string;
  recon2: string;
  branchCode: string;
  entryCreationDate: string; // YYYY-MM-DD
  operatorUsername: string;
}

export interface ParsedC100Doc {
  docType: string;
  docNo: string;
  issueDate: string; // YYYY-MM-DD
  issueTime: string; // HHMM
  counterpartyName: string;
  street: string;
  houseNo: string;
  city: string;
  zip: string;
  country: string;
  countryCode: string;
  phone: string;
  counterpartyVatId: string;
  valueDate: string; // YYYY-MM-DD or ''
  fxTotalV99: bigint;
  fxCurrencyCode: string;
  amountBeforeDiscountAgorot: bigint;
  docDiscountAgorot: bigint; // raw signed value from file
  amountAfterDiscountAgorot: bigint;
  vatAmountAgorot: bigint;
  totalIncVatAgorot: bigint;
  withholdingTaxAgorot: bigint;
  counterpartyAccountKey: string;
  reconciliationField: string;
  isCancelled: boolean;
  docDate: string; // YYYY-MM-DD
  branchCode: string;
  operatorUsername: string;
  headerLineLinkId: number;
}

export interface ParsedD110Line {
  docType: string;
  docNo: string;
  lineNo: number;
  baseDocType: string;
  baseDocNo: string;
  transactionType: string;
  internalSku: string;
  description: string;
  manufacturerName: string;
  serialNumber: string;
  uomDesc: string;
  quantityScaled4: bigint;
  unitPriceAgorot: bigint;
  lineDiscountAgorot: bigint; // raw signed value from file
  lineTotalExVatAgorot: bigint;
  vatRateBps: number;
  branchCode: string;
  docDate: string;
  headerLineLinkId: number;
  baseDocBranchCode: string;
}

export interface ParsedD120Payment {
  docType: string;
  docNo: string;
  paymentLineNo: number;
  paymentMethod: string;
  bankCode: number;
  bankBranch: number;
  bankAccount: string;
  checkNumber: string;
  dueDate: string; // YYYY-MM-DD or ''
  amountAgorot: bigint;
  acquirerCode: string;
  cardBrandName: string;
  creditTxType: string;
  branchCode: string;
  docDate: string;
  headerLineLinkId: number;
}

export interface ParsedOpenFormat131 {
  a000: {
    companyVatId: string;
    primaryId15: string;
    softwareType: string;
    accountingType: string;
    balanceLevel: string;
    companyName: string;
    taxYear: string;
    dateFrom: string;
    dateTo: string;
    charsetCode: '1' | '2';
    baseCurrency: string;
    hasBranches: boolean;
  };
  b110Accounts: ParsedB110Account[];
  b100Lines: ParsedB100Line[];
  c100Docs: ParsedC100Doc[];
  d110Lines: ParsedD110Line[];
  d120Payments: ParsedD120Payment[];
}

// ============================================================================
// Helpers
// ============================================================================

function randomPrimaryId15(): string {
  // CSPRNG 15-digit positive identifier (100000000000000..999999999999999)
  const hi = crypto.randomInt(100_000_000, 1_000_000_000);
  const lo = crypto.randomInt(0, 1_000_000);
  return `${hi}${String(lo).padStart(6, '0')}`;
}

function sha256Hex(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function assertByteLength(code: string, buf: Buffer, expected: number): void {
  if (buf.length !== expected) {
    throw new Error(`Open Format 1.31 ${code} byte length mismatch: got ${buf.length}, expected ${expected}`);
  }
}

function parseSignedImplied(rawAscii: string): bigint {
  const s = rawAscii.trim();
  if (!/^[+-][0-9]+$/.test(s)) {
    throw new Error(`Invalid signed implied decimal: '${rawAscii}'`);
  }
  const sign = s[0] === '-' ? -1n : 1n;
  return sign * BigInt(s.slice(1));
}

/**
 * BH-31: D110 line identity (spec 01 §4.5): 1267 = 1264 quantity x 1265 unit price + 1266 line discount, in agorot.
 * Field 1265 holds the price rounded to the agora, and the kernel keeps prices in micro-shekels (0570 checks the line
 * against the exact price, within one agora + 0.5 micro per quantity unit). So the test allows less than one agora plus
 * half an agora per quantity unit (the rounding of 1265) plus that 0.5 micro. In 1e-8 agorot:
 *   |1267 x 1e8 - (1264 x 1265 x 1e4 + 1266 x 1e8)| < 1e8 + 5000.5 x |1264|   (1264 scaled by 1e4)
 */
export function d110LineIdentityHolds(quantityScaled4: bigint, unitPriceAgorot: bigint, line1266: bigint, line1267: bigint): boolean {
  const delta4 = line1267 * 10_000n - quantityScaled4 * unitPriceAgorot - line1266 * 10_000n; // 1e-4 agorot
  const absD = delta4 < 0n ? -delta4 : delta4;
  const absQ = quantityScaled4 < 0n ? -quantityScaled4 : quantityScaled4;
  return absD * 20_000n < 200_000_000n + 10_001n * absQ;
}

function parseDate8ToIso(d8: string): string {
  if (!/^[0-9]{8}$/.test(d8) || d8 === '00000000') return '1970-01-01';
  return `${d8.slice(0, 4)}-${d8.slice(4, 6)}-${d8.slice(6, 8)}`;
}

function parseOptionalDate8ToIso(d8: string): string {
  if (!/^[0-9]{8}$/.test(d8) || d8 === '00000000') return '';
  return `${d8.slice(0, 4)}-${d8.slice(4, 6)}-${d8.slice(6, 8)}`;
}

function stripLegacyFiller(s: string): string {
  const t = s.trim();
  return /^!+$/.test(t) ? '' : t;
}

/**
 * BH-75 / BH-76: the blank test of the validator for a mandatory alphanumeric field (spec 1.31 §2.3: a field of only
 * spaces, or of only the legacy filler '!', is empty). ledger.of131_text_is_blank (0831) gives the same verdict on the
 * stored text, after the encoding of the exporter.
 */
export function isBlank131Field(s: string): boolean {
  return stripLegacyFiller(s) === '';
}

/** BH-76: mandatory alphanumeric A000 fields: field, 0-based byte range, name (spec 1.31 §4.1) */
const A000_MANDATORY_TEXT: ReadonlyArray<readonly [string, number, number, string]> = [
  ['1007', 64, 84, 'software name'],
  ['1008', 84, 104, 'software edition'],
  ['1010', 113, 133, 'software maker name'],
  ['1012', 134, 184, 'save path'],
  ['1018', 214, 264, 'business name'],
  ['1030', 396, 416, 'compression software name'],
  ['1032', 416, 419, 'base currency'],
];

const VALID_APPENDIX1_DOC_TYPES = new Set<string>([
  '100', '200', '205', '210',
  '300', '305', '310', '320', '330', '340', '345',
  '400', '405', '410', '420',
  '500', '600', '610', '700', '710',
  '800', '810', '820', '830', '840',
  '900', '910',
]);

/**
 * Builds the Official ITA Open Format 1.31 (Sec 2.2) export directory path:
 *   `OPENFRMT/<first 8 digits of 9-digit VAT ID (i.e. ID without its 9th check digit)>.<YY>/<MMDDhhmm>/`
 *
 * Official ITA Open Format 1.31 Sec 2.2 mandates taking the first 8 digits of the
 * 9-digit business/VAT ID (omitting its 9th Mod-10 check digit), followed by `.YY`
 * (2-digit year of export in `Asia/Jerusalem` time) and `<MMDDhhmm>` timestamp.
 *
 * When `driveLetter` is provided (e.g. `'C'`), returns the Windows path string
 * stored in A000[1012] (`C:\OPENFRMT\<vat8>.<YY>\<MMDDhhmm>`).
 */
export function buildOpenFormatDirPath(
  companyVatId: string,
  now: Date = new Date(),
  driveLetter?: string
): string {
  const parts = getJerusalemNowParts(now);
  return buildOpenFormatDirPathFromParts(companyVatId, parts.yy, parts.mmddhhmm, driveLetter);
}

/** Same path from an already chosen Asia/Jerusalem folder minute (YY + MMDDhhmm), e.g. a minute reserved in the log. */
export function buildOpenFormatDirPathFromParts(
  companyVatId: string,
  yy: string,
  mmddhhmm: string,
  driveLetter?: string
): string {
  const digits = companyVatId.replace(/\D/g, '');
  if (digits.length !== 9) {
    throw new Error(`OF131_INVALID_VAT_ID: expected 9-digit Israeli VAT ID, got '${companyVatId}'`);
  }
  if (!/^\d{2}$/.test(yy) || !/^\d{8}$/.test(mmddhhmm)) {
    throw new Error(`OF131_INVALID_DIR_TIMESTAMP: '${yy}' / '${mmddhhmm}'`);
  }
  const vat8 = digits.slice(0, 8);
  if (driveLetter !== undefined) {
    return `${driveLetter}:\\OPENFRMT\\${vat8}.${yy}\\${mmddhhmm}`;
  }
  return `OPENFRMT/${vat8}.${yy}/${mmddhhmm}/`;
}

const OF131_RESERVE_FN = 'ledger.of131_reserve_export_minute(uuid,timestamptz,date,date,text)';

/**
 * BH-18: picks the folder minute. With the real clock (or reserveExportMinute: true) the minute is reserved in
 * ledger.open_format_export_log under a short per-tenant lock, when the session can write it; otherwise the clock's
 * minute is used as before. See OpenFormat131ExportLogResult for the cases.
 */
async function chooseExportMinute(
  client: Client,
  p: { tenantId: string; exportDate: Date; dateFrom: string; dateTo: string; primaryId15: string; reserve: boolean }
): Promise<{ yy: string; mmddhhmm: string; log: OpenFormat131ExportLogResult }> {
  const clock = getJerusalemNowParts(p.exportDate);
  const skip = (status: OpenFormat131ExportLogResult['status']) =>
    ({ yy: clock.yy, mmddhhmm: clock.mmddhhmm, log: { status, requestedDirTimestamp: clock.mmddhhmm, movedMinutes: 0 } });
  if (!p.reserve) return skip('SKIPPED_FIXED_CLOCK');
  const probe = (
    await client.query<{ can_execute: boolean; read_only: boolean; ctx_tenant: string | null }>(
      `SELECT CASE WHEN to_regprocedure($1) IS NULL THEN false
                   ELSE has_function_privilege(to_regprocedure($1), 'EXECUTE') END AS can_execute,
              current_setting('transaction_read_only') = 'on' AS read_only,
              ledger.current_tenant_id()::text AS ctx_tenant`,
      [OF131_RESERVE_FN]
    )
  ).rows[0]!;
  if (!probe.can_execute) return skip('SKIPPED_NO_PRIVILEGE');
  if (probe.read_only) return skip('SKIPPED_READ_ONLY');
  if (probe.ctx_tenant !== p.tenantId) return skip('SKIPPED_NO_TENANT_CONTEXT');
  const r = (
    await client.query<{ export_dir_timestamp: string; export_yy: string; moved_minutes: number }>(
      `SELECT export_dir_timestamp, export_yy, moved_minutes
         FROM ledger.of131_reserve_export_minute($1::uuid, $2::timestamptz, $3::date, $4::date, $5::text)`,
      [p.tenantId, p.exportDate.toISOString(), p.dateFrom, p.dateTo, p.primaryId15]
    )
  ).rows[0]!;
  return {
    yy: r.export_yy,
    mmddhhmm: r.export_dir_timestamp,
    log: { status: 'RESERVED', requestedDirTimestamp: clock.mmddhhmm, movedMinutes: Number(r.moved_minutes) },
  };
}

// ============================================================================
// 1. Open Format 1.31 Exporter (Ring 1: A000, INI summaries, A100, B110, B100, Z900)
//    Exports ISO-8859-8-i Logical Hebrew (1029=1), CRLF, byte-exact!
// ============================================================================

/** Party keys the kernel writes when a document has no party account (finalize: INTERNAL, import_document: LEGACY). */
export const KERNEL_PLACEHOLDER_ACCOUNT_KEYS = ['INTERNAL', 'LEGACY'] as const;
const KERNEL_PLACEHOLDER_ACCOUNT_NAMES: Record<string, string> = {
  INTERNAL: 'מסמך פנימי ללא צד',
  LEGACY: 'מסמך מיובא ללא מפתח צד',
};

/**
 * BH-145: true only for a string of exactly YYYY-MM-DD (ASCII digits) that names a real calendar date, years 0001-9999
 * (PostgreSQL has no year 0000). The check is a UTC round trip on the parsed numbers; no Date parsing of free text.
 */
function isOf131CalendarDate(value: unknown): value is string {
  if (typeof value !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(value)) return false;
  const y = Number(value.slice(0, 4));
  const m = Number(value.slice(5, 7));
  const d = Number(value.slice(8, 10));
  if (y < 1) return false;
  const probe = new Date(0);
  probe.setUTCFullYear(y, m - 1, d); // setUTCFullYear, not Date.UTC: Date.UTC maps years 0-99 to 1900-1999
  return probe.getUTCFullYear() === y && probe.getUTCMonth() === m - 1 && probe.getUTCDate() === d;
}

export async function exportOpenFormat131(
  client: Client,
  params: {
    tenantId: string;
    dateFrom: string; // YYYY-MM-DD
    dateTo: string;   // YYYY-MM-DD
    driveLetter?: string;
    /**
     * Fixed clock (tests, the history loader re-check). BH-18: with `now` the folder minute is the clock's minute and
     * the export log is neither read nor written (deterministic output), unless reserveExportMinute is true.
     */
    now?: Date;
    /** BH-18: reserve the folder minute in ledger.open_format_export_log. Default: true without `now`, false with it. */
    reserveExportMinute?: boolean;
    includeDocuments?: boolean;
    inventoryItems?: M100ItemInput[];
    strictSimulatorMode?: boolean;
    /** Explicit opt-in permitting A000[1006]='00000000' ONLY for verified single-entity developer SELF_USE_EXEMPT deployments. */
    allowSelfUseZeroCert?: boolean;
    /** Optional deterministic 15-digit primaryId15 override (used for reproducible CI demo/simulator packages). */
    primaryId15Override?: string;
  }
): Promise<OpenFormat131ExportResult> {
  // BH-145 (spec 01 section 1.3, fields 1024-1025): both ends of the export period are real calendar dates in YYYY-MM-DD
  // form, checked before any query and before the folder-minute reserve step. Otherwise 2026-00-01, 2026-02-30 or 'abc'
  // reached `$n::date` and the caller got a raw PostgreSQL error (22008 / 22007), not a named refusal.
  for (const field of ['dateFrom', 'dateTo'] as const) {
    if (!isOf131CalendarDate(params[field])) {
      throw new Error(
        `OF131_INVALID_DATE: ${field} (${JSON.stringify(params[field])}) is not a real calendar date in YYYY-MM-DD form`
      );
    }
  }
  const exportDate = params.now ?? new Date();
  const nowParts = getJerusalemNowParts(exportDate);
  const dateFrom8 = params.dateFrom.replace(/-/g, '');
  const dateTo8 = params.dateTo.replace(/-/g, '');
  if (dateFrom8 > dateTo8) {
    throw new Error(`OF131_INVALID_DATE_RANGE: dateFrom (${params.dateFrom}) > dateTo (${params.dateTo})`);
  }
  if (dateFrom8 > nowParts.yyyymmdd || dateTo8 > nowParts.yyyymmdd) {
    throw new Error(
      `OF131_FUTURE_DATE_FORBIDDEN: export period ${params.dateFrom}..${params.dateTo} exceeds today (${nowParts.yyyymmdd})`
    );
  }
  if (params.primaryId15Override !== undefined && !/^\d{15}$/.test(params.primaryId15Override)) {
    throw new Error(`OF131_INVALID_PRIMARY_ID15: primaryId15Override must be exactly 15 ASCII digits`);
  }
  const primaryId15 = params.primaryId15Override ?? randomPrimaryId15();

  const tenantRes = await client.query<{
    environment: string;
    vat_id: string;
    company_reg_id: string;
    legal_name: string;
    deductions_file_no: string | null;
    base_currency: string;
    street: string | null;
    house_no: string | null;
    city: string | null;
    zip: string | null;
  }>(
    `SELECT environment, vat_id, company_reg_id, legal_name, deductions_file_no,
            base_currency, street, house_no, city, zip
       FROM ledger.tenants WHERE id = $1`,
    [params.tenantId]
  );
  if (tenantRes.rows.length === 0) {
    throw new Error(`Tenant ${params.tenantId} not visible in current session`);
  }
  const tenant = tenantRes.rows[0]!;
  if (tenant.environment !== 'LIVE') {
    throw new Error(`STATUTORY_EXPORT_FORBIDDEN_IN_SANDBOX: tenant environment is ${tenant.environment}`);
  }

  const metaRes = await client.query<{
    registration_cert_no: string;
    registration_mode: string | null;
    temp_registration_no: string | null;
    software_name: string;
    registered_edition: string;
    vendor_vat_id: string;
    vendor_name: string;
  }>(
    `SELECT registration_cert_no,
            registration_mode,
            temp_registration_no,
            software_name,
            registered_edition,
            vendor_vat_id,
            vendor_name
       FROM ledger.software_release_metadata WHERE id = true`
  );
  const deployScopeRes = await client.query<{
    cnt: string | number;
    is_strict_self_use: boolean;
  }>(
    `SELECT ledger.get_distinct_deployment_vat_count() AS cnt,
            ledger.is_deployment_strict_self_use() AS is_strict_self_use`
  );
  const countDistinctVatIds = Number(deployScopeRes.rows[0]?.cnt ?? 1);
  const isStrictSelfUse = deployScopeRes.rows[0]?.is_strict_self_use === true;

  const meta = metaRes.rows[0]!;
  const regMode = meta.registration_mode ?? 'SELF_USE_EXEMPT';
  let field1006CertNo = meta.registration_cert_no;
  if (regMode === 'TEMP_REG_SANDBOX') {
    if (!meta.temp_registration_no || meta.temp_registration_no === '00000000') {
      throw new Error(
        'OPEN_FORMAT_1006_REGISTRATION_REQUIRED: REG06_TEMP_REG_NO_REQUIRED: TEMP_REG_SANDBOX requires a non-zero 8-digit temp_registration_no'
      );
    }
    field1006CertNo = meta.temp_registration_no;
  } else if (regMode === 'REGISTERED_PRODUCTION') {
    if (!meta.registration_cert_no || meta.registration_cert_no === '00000000') {
      throw new Error(
        'OPEN_FORMAT_1006_REGISTRATION_REQUIRED: REG06_ZERO_CERT_FORBIDDEN_IN_PRODUCTION: A000[1006] cannot be 00000000 in REGISTERED_PRODUCTION'
      );
    }
  } else if (regMode === 'SELF_USE_EXEMPT') {
    if (countDistinctVatIds > 1) {
      throw new Error(
        `OPEN_FORMAT_1006_REGISTRATION_REQUIRED: SELF_USE_EXEMPT is forbidden for multi-tenant deployments (${countDistinctVatIds} distinct VAT IDs); register software and populate A000[1006]`
      );
    }
    if (params.strictSimulatorMode && field1006CertNo === '00000000') {
      throw new Error(
        'OPEN_FORMAT_1006_REGISTRATION_REQUIRED: REG06_ZERO_CERT_FORBIDDEN_BY_SIMULATOR: ITA simulator rejects A000[1006]=00000000; set TEMP_REG_SANDBOX or REGISTERED_PRODUCTION'
      );
    }
    if (tenant.environment === 'LIVE' && field1006CertNo === '00000000' && !isStrictSelfUse) {
      throw new Error(
        `OPEN_FORMAT_1006_REGISTRATION_REQUIRED: SELF_USE_EXEMPT requires verified developer_vat_id matching the sole tenant's vat_id; dedicated single-customer deployments must register! (distinctVatIds=${countDistinctVatIds}, isStrictSelfUse=${isStrictSelfUse})`
      );
    }
  }
  const allowZeroSelfUse =
    params.allowSelfUseZeroCert === true &&
    regMode === 'SELF_USE_EXEMPT' &&
    countDistinctVatIds <= 1 &&
    isStrictSelfUse === true &&
    !params.strictSimulatorMode;
  if (tenant.environment === 'LIVE' && field1006CertNo === '00000000' && !allowZeroSelfUse) {
    throw new Error(
      `OPEN_FORMAT_1006_REGISTRATION_REQUIRED: LIVE statutory export requires non-zero A000[1006] registration certificate number (mode=${regMode}, distinctVatIds=${countDistinctVatIds}, isStrictSelfUse=${isStrictSelfUse}); set allowSelfUseZeroCert=true only for verified single-entity self-use exemption`
    );
  }

  const branchCntRes = await client.query<{ cnt: string }>(
    `SELECT count(*) AS cnt FROM ledger.branches WHERE tenant_id = $1 AND is_active = true`,
    [params.tenantId]
  );
  const hasBranches = Number(branchCntRes.rows[0]!.cnt) > 0;

  // Query B110 and B100 via the SINGLE unified Ring 1 predicate views!
  const b110Res = await client.query<{
    account_no: string;
    account_name: string;
    trial_balance_code: string;
    trial_balance_desc: string;
    street: string | null;
    house_no: string | null;
    city: string | null;
    zip: string | null;
    country: string | null;
    country_code: string | null;
    parent_account_no: string | null;
    opening_balance_agorot: string;
    total_debit_agorot: string;
    total_credit_agorot: string;
    form_6111_code: string | null;
    counterparty_vat_id: string | null;
    branch_code: string | null;
    opening_balance_fx: string | null;
    opening_fx_currency: string | null;
    opening_fx_minor_units: number | null;
  }>(`SELECT * FROM ledger.v_gl_export_b110($1::date, $2::date)`, [params.dateFrom, params.dateTo]);
  // BH-74: the accounts ledger.v_form_6111_report(date, date) refuses (FORM_6111_UNMAPPED_ACCOUNT): a non-zero amount
  // and no effective code, with the same rule and inputs as that function and as v_gl_export_b110 (0770, 0830).
  // The export is not refused (B110[1417] is '0000' for them); the completion report states the count.
  const form6111UnmappedAccounts = Number((await client.query<{ n: string }>(
    `SELECT count(*)::text AS n
       FROM ledger.v_trial_balance($1::date, $2::date, false) tb
      WHERE ledger.form_6111_effective_code(tb.account_class, tb.subledger_kind,
              CASE WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN tb.closing_balance_agorot
                   ELSE (tb.period_debit_agorot - tb.period_credit_agorot) END,
              tb.form_6111_code, tb.form_6111_code_debit, tb.form_6111_code_credit) IS NULL
        AND (CASE WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN tb.closing_balance_agorot
                  ELSE (tb.period_debit_agorot - tb.period_credit_agorot) END) <> 0`,
    [params.dateFrom, params.dateTo])).rows[0]!.n);

  const b100Res = await client.query<{
    entry_no: string;
    line_no: number;
    batch_no: number;
    entry_type_label: string;
    ref_1: string | null;
    ref_1_doc_type: string | null;
    ref_2: string | null;
    ref_2_doc_type: string | null;
    description: string | null;
    posting_date: Date | string;
    value_date: Date | string;
    account_no: string;
    counter_account_no: string | null;
    dc_indicator: string;
    fx_currency_code: string | null;
    fx_minor_units: number | null;
    base_amount_agorot: string;
    fx_amount_minor: string | null;
    quantity_scaled: string;
    reconciliation_1: string | null;
    reconciliation_2: string | null;
    branch_code: string | null;
    entry_creation_date: Date | string;
    operator_username: string;
  }>(`SELECT * FROM ledger.v_gl_export_b100($1::date, $2::date)`, [params.dateFrom, params.dateTo]);

  // Query Ring 2 C100 / D110 / D120 if includeDocuments !== false
  const includeDocs = params.includeDocuments !== false;
  const c100Rows = includeDocs
    ? (
        await client.query<{
          document_id: string;
          header_line_link_id: number;
          doc_type_131: string;
          doc_no: string;
          issue_date_il: Date | string;
          issue_time_il: string | null;
          counterparty_name: string | null;
          street: string | null;
          house_no: string | null;
          city: string | null;
          zip: string | null;
          country: string | null;
          country_code: string | null;
          phone: string | null;
          counterparty_vat_id: string | null;
          value_date: Date | string | null;
          fx_total_minor: string | null;
          fx_currency_code: string | null;
          fx_minor_units: number | null;
          amount_before_discount_agorot: string;
          doc_discount_agorot: string;
          amount_after_discount_agorot: string;
          vat_amount_agorot: string;
          total_inc_vat_agorot: string;
          withholding_tax_agorot: string;
          counterparty_account_key: string | null;
          reconciliation_field: string | null;
          is_cancelled_1228: boolean;
          doc_date: Date | string;
          branch_code: string | null;
          operator_username: string;
        }>(`SELECT * FROM ledger.v_doc_export_c100($1::date, $2::date)`, [params.dateFrom, params.dateTo])
      ).rows
    : [];
  // BH-39: imported documents whose source C100[1207] was blank (0650): the kernel keeps a placeholder name, 1207 is
  // written blank, as the source
  const blankNameDocs = new Set(
    includeDocs && c100Rows.length > 0
      ? (await client.query<{ document_id: string }>(`SELECT document_id FROM ledger.v_legacy_blank_name_docs($1::date, $2::date)`,
          [params.dateFrom, params.dateTo])).rows.map((r) => r.document_id)
      : []
  );

  const d110Rows =
    includeDocs && c100Rows.length > 0
      ? (
          await client.query<{
            header_line_link_id: number;
            doc_type_131: string;
            doc_no: string;
            line_no: number;
            base_doc_type_131: string | null;
            base_doc_no: string | null;
            base_doc_branch_code: string | null;
            transaction_type: string;
            internal_sku: string | null;
            description: string;
            manufacturer_name: string | null;
            serial_number: string | null;
            trans_uom_desc: string;
            quantity_scaled4: string;
            unit_price_ex_vat_micros: string;
            line_discount_agorot: string;
            line_total_ex_vat_agorot: string;
            vat_rate_bps_snapshot: number;
            branch_code: string | null;
            doc_date: Date | string;
          }>(`SELECT * FROM ledger.v_doc_export_d110($1::date, $2::date)`, [params.dateFrom, params.dateTo])
        ).rows
      : [];

  const d120Rows =
    includeDocs && c100Rows.length > 0
      ? (
          await client.query<{
            header_line_link_id: number;
            doc_type_131: string;
            doc_no: string;
            payment_line_no: number;
            payment_method: string;
            bank_code: string | number | null;
            bank_branch: string | number | null;
            bank_account_norm: string | null;
            check_no_norm: string | null;
            due_date: Date | string | null;
            amount_agorot: string;
            acquirer_code: string | null;
            card_brand_name: string | null;
            credit_tx_type: string | null;
            branch_code: string | null;
            doc_date: Date | string;
          }>(`SELECT * FROM ledger.v_doc_export_d120($1::date, $2::date)`, [params.dateFrom, params.dateTo])
        ).rows
      : [];

  // REG-07 (C100[1225] -> B110[1403]): the kernel writes a placeholder key when a document has no party account
  // ('INTERNAL' on finalize, 'LEGACY' on import_document). No GL account holds that key, so the file gets one
  // zero-balance B110 record per placeholder key that a C100 of the file uses. The trial balance does not change.
  const b110Keys = new Set(b110Res.rows.map((r) => r.account_no));
  for (const key of KERNEL_PLACEHOLDER_ACCOUNT_KEYS) {
    if (b110Keys.has(key) || !c100Rows.some((r) => r.counterparty_account_key === key)) continue;
    b110Res.rows.push({
      account_no: key, account_name: KERNEL_PLACEHOLDER_ACCOUNT_NAMES[key]!, trial_balance_code: '000', trial_balance_desc: 'ללא צד',
      street: null, house_no: null, city: null, zip: null, country: null, country_code: null, parent_account_no: null,
      opening_balance_agorot: '0', total_debit_agorot: '0', total_credit_agorot: '0', form_6111_code: null,
      counterparty_vat_id: null, branch_code: null, opening_balance_fx: null, opening_fx_currency: null, opening_fx_minor_units: null,
    });
    b110Keys.add(key);
  }

  const bkmvChunks: Buffer[] = [];
  let lineNumber = 0;

  // --- A100 (95 bytes) ---
  lineNumber += 1;
  const a100 = Buffer.concat([
    fmtAlpha('A100', 4),          // 1100
    fmtNum(lineNumber, 9),        // 1101
    fmtNum(tenant.vat_id, 9),     // 1102
    fmtNum(primaryId15, 15),      // 1103
    fmtAlpha('&OF1.31&', 8),      // 1104
    fmtAlpha('', 50),             // 1105
  ]);
  assertByteLength('A100', a100, 95);
  bkmvChunks.push(a100, CRLF);

  // --- B110 (376 bytes each) ---
  let totalOpeningAgorot = 0n;
  let totalDebitAgorot = 0n;
  let totalCreditAgorot = 0n;

  for (const row of b110Res.rows) {
    lineNumber += 1;
    const openAg = BigInt(row.opening_balance_agorot);
    const drAg = BigInt(row.total_debit_agorot);
    const crAg = BigInt(row.total_credit_agorot);
    totalOpeningAgorot += openAg;
    totalDebitAgorot += drAg;
    totalCreditAgorot += crAg;

    const fxOpenV99 =
      row.opening_balance_fx !== null && row.opening_fx_minor_units !== null
        ? scaleFxMinorToV99(BigInt(row.opening_balance_fx), row.opening_fx_minor_units)
        : 0n;

    const f = fields131('B110', `account ${row.account_no}`);
    const b110 = Buffer.concat([
      fmtAlpha('B110', 4),                               // 1400 (1-4)
      fmtNum(lineNumber, 9),                             // 1401 (5-13)
      fmtNum(tenant.vat_id, 9),                          // 1402 (14-22)
      fmtAlpha(row.account_no, 15),                      // 1403 (23-37)
      fmtAlpha(row.account_name, 50),                    // 1404 (38-87)
      fmtAlpha(row.trial_balance_code, 15),              // 1405 (88-102)
      fmtAlpha(row.trial_balance_desc, 30),              // 1406 (103-132)
      fmtAlpha(row.street, 50),                          // 1407 (133-182)
      fmtAlpha(row.house_no, 10),                        // 1408 (183-192)
      fmtAlpha(row.city, 30),                            // 1409 (193-222)
      fmtAlpha(row.zip, 8),                              // 1410 (223-230)
      fmtAlpha(row.country, 30),                         // 1411 (231-260)
      fmtAlpha(row.country_code, 2),                     // 1412 (261-262)
      fmtAlpha(row.parent_account_no, 15),               // 1413 (263-277)
      f.s(1414, openAg, 12, 2),                    // 1414 (278-292)
      f.s(1415, drAg, 12, 2),                      // 1415 (293-307)
      f.s(1416, crAg, 12, 2),                      // 1416 (308-322)
      f.n(1417, row.form_6111_code ?? '0000', 4),           // 1417 (323-326)
      // 1418 deprecated X(0)
      f.n(1419, row.counterparty_vat_id ?? '000000000', 9), // 1419 (327-335)
      // 1420 deprecated X(0)
      fmtAlpha(row.branch_code, 7),                      // 1421 (336-342)
      f.s(1422, fxOpenV99, 12, 2),                 // 1422 (343-357)
      fmtAlpha(row.opening_fx_currency, 3),              // 1423 (358-360)
      fmtAlpha('', 16),                                  // 1424 (361-376)
    ]);
    assertByteLength('B110', b110, 376);
    bkmvChunks.push(b110, CRLF);
  }

  // --- B100 (317 bytes each) ---
  for (const row of b100Res.rows) {
    lineNumber += 1;
    const baseAg = BigInt(row.base_amount_agorot);
    const fxV99 =
      row.fx_amount_minor !== null && row.fx_minor_units !== null
        ? scaleFxMinorToV99(BigInt(row.fx_amount_minor), row.fx_minor_units)
        : 0n;
    const qtyScaled = BigInt(row.quantity_scaled);

    const f = fields131('B100', `entry ${row.entry_no} line ${row.line_no} account ${row.account_no}`);
    const b100 = Buffer.concat([
      fmtAlpha('B100', 4),                               // 1350 (1-4)
      fmtNum(lineNumber, 9),                             // 1351 (5-13)
      fmtNum(tenant.vat_id, 9),                          // 1352 (14-22)
      f.n(1353, row.entry_no, 10),                          // 1353 (23-32)
      f.n(1354, row.line_no, 5),                            // 1354 (33-37)
      f.n(1355, row.batch_no, 8),                           // 1355 (38-45)
      fmtAlpha(row.entry_type_label, 15),                // 1356 (46-60)
      fmtAlpha(row.ref_1, 20),                           // 1357 (61-80)
      f.n(1358, row.ref_1_doc_type ?? '000', 3),            // 1358 (81-83)
      fmtAlpha(row.ref_2, 20),                           // 1359 (84-103)
      f.n(1360, row.ref_2_doc_type ?? '000', 3),            // 1360 (104-106)
      fmtAlpha(row.description, 50),                     // 1361 (107-156)
      fmtDate8(row.posting_date),                        // 1362 (157-164)
      fmtDate8(row.value_date),                          // 1363 (165-172)
      fmtAlpha(row.account_no, 15),                      // 1364 (173-187)
      fmtAlpha(row.counter_account_no, 15),              // 1365 (188-202)
      f.n(1366, row.dc_indicator, 1),                       // 1366 (203)
      fmtAlpha(row.fx_currency_code, 3),                 // 1367 (204-206)
      f.s(1368, baseAg, 12, 2),                    // 1368 (207-221)
      f.s(1369, fxV99, 12, 2),                     // 1369 (222-236)
      f.s(1370, qtyScaled, 9, 2),                  // 1370 (237-248)
      fmtAlpha(row.reconciliation_1, 10),                // 1371 (249-258)
      fmtAlpha(row.reconciliation_2, 10),                // 1372 (259-268)
      // 1373 deprecated X(0)
      fmtAlpha(row.branch_code, 7),                      // 1374 (269-275)
      fmtDate8(row.entry_creation_date),                 // 1375 (276-283)
      fmtAlpha(row.operator_username, 9),                // 1376 (284-292)
      fmtAlpha('', 25),                                  // 1377 (293-317)
    ]);
    assertByteLength('B100', b100, 317);
    bkmvChunks.push(b100, CRLF);
  }

  // --- C100 (444 bytes each) + Appendix 2.6 Document Summary ---
  // BH-19: every Appendix 1 type starts at 0 (spec 1.31 section 6 item 3: 0 for types without documents)
  const docSummaryByType: Record<string, DocSummaryRow> = emptyAppendix1DocSummary();
  const cancelledTotalsIncVat: Record<string, bigint> = {};
  for (const row of c100Rows) {
    lineNumber += 1;
    const beforeDisc = BigInt(row.amount_before_discount_agorot);
    // doc_discount_agorot comes out signed (0401): discount - header addition. A discount is written negative
    // (Clarification #5); a header addition, which only an imported legacy document can hold, is written positive as
    // its source had it, so C100[1219] stays sum(D110) + rounding.
    const discNet = BigInt(row.doc_discount_agorot);
    const discSigned131 = discNet !== 0n ? -discNet : 0n;
    const afterDisc = BigInt(row.amount_after_discount_agorot);
    const vatAg = BigInt(row.vat_amount_agorot);
    const totalIncVat = BigInt(row.total_inc_vat_agorot);
    const whtAg = BigInt(row.withholding_tax_agorot); // Clarification #4: positive '+' sign
    const fxV99 =
      row.fx_total_minor !== null && row.fx_minor_units !== null
        ? scaleFxMinorToV99(BigInt(row.fx_total_minor), row.fx_minor_units)
        : 0n;

    const sumRow = docSummaryByType[row.doc_type_131] ?? {
      count: 0,
      activeCount: 0,
      cancelledCount: 0,
      totalBeforeVatAgorot: 0n,
      totalVatAgorot: 0n,
      totalIncVatAgorot: 0n,
    };
    sumRow.count += 1;
    if (row.is_cancelled_1228) {
      sumRow.cancelledCount += 1;
      cancelledTotalsIncVat[row.doc_type_131] = (cancelledTotalsIncVat[row.doc_type_131] ?? 0n) + totalIncVat;
    } else {
      sumRow.activeCount += 1;
    }
    sumRow.totalBeforeVatAgorot += afterDisc;
    sumRow.totalVatAgorot += vatAg;
    sumRow.totalIncVatAgorot += totalIncVat;
    docSummaryByType[row.doc_type_131] = sumRow;

    const f = fields131('C100', `document ${row.doc_type_131} ${row.doc_no}`);
    const c100 = Buffer.concat([
      fmtAlpha('C100', 4),                                 // 1200 (1-4)
      fmtNum(lineNumber, 9),                               // 1201 (5-13)
      fmtNum(tenant.vat_id, 9),                            // 1202 (14-22)
      f.n(1203, row.doc_type_131, 3),                         // 1203 (23-25)
      fmtAlpha(row.doc_no, 20),                            // 1204 (26-45)
      fmtDate8(row.issue_date_il),                         // 1205 (46-53)
      f.n(1206, row.issue_time_il ?? '0000', 4),              // 1206 (54-57)
      fmtAlpha(blankNameDocs.has(row.document_id) ? '' : row.counterparty_name, 50), // 1207 (58-107)
      fmtAlpha(row.street, 50),                            // 1208 (108-157)
      fmtAlpha(row.house_no, 10),                          // 1209 (158-167)
      fmtAlpha(row.city, 30),                              // 1210 (168-197)
      fmtAlpha(row.zip, 8),                                // 1211 (198-205)
      fmtAlpha(row.country, 30),                           // 1212 (206-235)
      fmtAlpha(row.country_code, 2),                       // 1213 (236-237)
      fmtAlpha(row.phone, 15),                             // 1214 (238-252)
      f.n(1215, row.counterparty_vat_id ?? '000000000', 9),   // 1215 (253-261)
      fmtDate8(row.value_date),                            // 1216 (262-269)
      f.s(1217, fxV99, 12, 2),                       // 1217 (270-284)
      fmtAlpha(row.fx_currency_code, 3),                   // 1218 (285-287)
      f.s(1219, beforeDisc, 12, 2),                  // 1219 (288-302)
      f.s(1220, discSigned131, 12, 2),               // 1220 (303-317)
      f.s(1221, afterDisc, 12, 2),                   // 1221 (318-332)
      f.s(1222, vatAg, 12, 2),                       // 1222 (333-347)
      f.s(1223, totalIncVat, 12, 2),                 // 1223 (348-362)
      f.s(1224, whtAg, 9, 2),                        // 1224 (363-374)
      fmtAlpha(row.counterparty_account_key, 15),          // 1225 (375-389)
      fmtAlpha(row.reconciliation_field, 10),              // 1226 (390-399)
      // 1227 deprecated X(0)
      fmtAlpha(row.is_cancelled_1228 ? '1' : ' ', 1),      // 1228 (400)
      // 1229 deprecated X(0)
      fmtDate8(row.doc_date),                              // 1230 (401-408)
      fmtAlpha(row.branch_code, 7),                        // 1231 (409-415)
      // 1232 deprecated X(0)
      fmtAlpha(row.operator_username, 9),                  // 1233 (416-424)
      f.n(1234, row.header_line_link_id, 7),                  // 1234 (425-431)
      fmtAlpha('', 13),                                    // 1235 (432-444)
    ]);
    assertByteLength('C100', c100, 444);
    bkmvChunks.push(c100, CRLF);
  }

  // --- D110 (339 bytes each) ---
  for (const row of d110Rows) {
    lineNumber += 1;
    const qtyScaled4 = BigInt(row.quantity_scaled4);
    const unitPriceAg = roundHalfUpDiv(BigInt(row.unit_price_ex_vat_micros), 10000n);
    // 0590: the view gives discount - legacy addition. A discount is written negative (spec §2.4(3)); a legacy line
    // addition (an imported D110[1266] > 0) is written positive, as its source wrote it. 0650 (BH-31): a legacy
    // discount that its source wrote with a plus sign comes out negated, so it is written positive too.
    const lineDiscNet = BigInt(row.line_discount_agorot);
    const lineDiscSigned = lineDiscNet === 0n ? 0n : -lineDiscNet;
    const lineTotalAg = BigInt(row.line_total_ex_vat_agorot);

    const f = fields131('D110', `document ${row.doc_type_131} ${row.doc_no} line ${row.line_no}`);
    const d110 = Buffer.concat([
      fmtAlpha('D110', 4),                                 // 1250 (1-4)
      fmtNum(lineNumber, 9),                               // 1251 (5-13)
      fmtNum(tenant.vat_id, 9),                            // 1252 (14-22)
      f.n(1253, row.doc_type_131, 3),                         // 1253 (23-25)
      fmtAlpha(row.doc_no, 20),                            // 1254 (26-45)
      f.n(1255, row.line_no, 4),                              // 1255 (46-49)
      f.n(1256, row.base_doc_type_131 ?? '000', 3),           // 1256 (50-52)
      fmtAlpha(row.base_doc_no, 20),                       // 1257 (53-72)
      f.n(1258, row.transaction_type, 1),                     // 1258 (73)
      fmtAlpha(row.internal_sku, 20),                      // 1259 (74-93)
      fmtAlpha(row.description, 30),                       // 1260 (94-123)
      fmtAlpha(row.manufacturer_name, 50),                 // 1261 (124-173)
      fmtAlpha(row.serial_number, 30),                     // 1262 (174-203)
      fmtAlpha(row.trans_uom_desc, 20),                    // 1263 (204-223)
      f.s(1264, qtyScaled4, 12, 4),                  // 1264 (224-240) X9(12)v9999
      f.s(1265, unitPriceAg, 12, 2),                 // 1265 (241-255)
      f.s(1266, lineDiscSigned, 12, 2),              // 1266 (256-270)
      f.s(1267, lineTotalAg, 12, 2),                 // 1267 (271-285)
      f.n(1268, row.vat_rate_bps_snapshot, 4),                // 1268 (286-289) 9(2)v99
      // 1269 deprecated X(0)
      fmtAlpha(row.branch_code, 7),                        // 1270 (290-296)
      // 1271 deprecated X(0)
      fmtDate8(row.doc_date),                              // 1272 (297-304)
      f.n(1273, row.header_line_link_id, 7),                  // 1273 (305-311)
      fmtAlpha(row.base_doc_branch_code, 7),               // 1274 (312-318)
      fmtAlpha('', 21),                                    // 1275 (319-339)
    ]);
    assertByteLength('D110', d110, 339);
    bkmvChunks.push(d110, CRLF);
  }

  // --- D120 (222 bytes each) ---
  for (const row of d120Rows) {
    lineNumber += 1;
    const payAmtAg = BigInt(row.amount_agorot);

    const f = fields131('D120', `document ${row.doc_type_131} ${row.doc_no} payment line ${row.payment_line_no}`);
    const d120 = Buffer.concat([
      fmtAlpha('D120', 4),                                 // 1300 (1-4)
      fmtNum(lineNumber, 9),                               // 1301 (5-13)
      fmtNum(tenant.vat_id, 9),                            // 1302 (14-22)
      f.n(1303, row.doc_type_131, 3),                         // 1303 (23-25)
      fmtAlpha(row.doc_no, 20),                            // 1304 (26-45)
      f.n(1305, row.payment_line_no, 4),                      // 1305 (46-49)
      f.n(1306, row.payment_method, 1),                       // 1306 (50)
      f.n(1307, row.bank_code ?? 0, 10),                      // 1307 (51-60)
      f.n(1308, row.bank_branch ?? 0, 10),                    // 1308 (61-70)
      f.n(1309, row.bank_account_norm ?? '0', 15),            // 1309 (71-85)
      f.n(1310, row.check_no_norm ?? '0', 10),                // 1310 (86-95)
      fmtDate8(row.due_date),                              // 1311 (96-103)
      f.s(1312, payAmtAg, 12, 2),                    // 1312 (104-118)
      f.n(1313, row.acquirer_code ?? '0', 1),                 // 1313 (119)
      fmtAlpha(row.card_brand_name, 20),                   // 1314 (120-139)
      f.n(1315, row.credit_tx_type ?? '0', 1),                // 1315 (140)
      // 1316..1319 deprecated X(0)
      fmtAlpha(row.branch_code, 7),                        // 1320 (141-147)
      // 1321 deprecated X(0)
      fmtDate8(row.doc_date),                              // 1322 (148-155)
      f.n(1323, row.header_line_link_id, 7),                  // 1323 (156-162)
      fmtAlpha('', 60),                                    // 1324 (163-222)
    ]);
    assertByteLength('D120', d120, 222);
    bkmvChunks.push(d120, CRLF);
  }

  // --- M100 (298 bytes each, inventory master/period summary — REG-02 / REG-07) ---
  // No inventoryItems from the caller: the legacy M100 records of a loaded history year (0591), only when the range is
  // their source period (0650, BH-32: it starts on the source's first day and covers its last day, inside that year).
  // The records hold the opening and the totals of the source period only, so any other range gets no legacy record
  // (spec 01 §1 and §4.9: 1460 = balance at the start of the range, 1461 / 1462 = totals inside it); a warning says so.
  // Spec §2.4(4): 1461 / 1462 are written >= 0; a negative quantity in (out) of the source is a movement the
  // other way, so it moves to quantity out (in). Opening and closing quantity (1460 + 1461 - 1462) stay as the source.
  const warnings: string[] = [];
  const m100Items: M100ItemInput[] = params.inventoryItems ?? (await client.query<{
    universal_barcode: string | null; supplier_sku: string | null; internal_sku: string; item_name: string | null;
    category_code: string | null; category_desc: string | null; uom_name: string | null; opening_qty_scaled2: string;
    in_qty_scaled2: string; out_qty_scaled2: string; unit_cost_agorot: string; bonded_unit_cost_agorot: string;
  }>(`SELECT * FROM ledger.v_legacy_export_m100($1::date, $2::date)`, [params.dateFrom, params.dateTo])).rows.map((r) => {
    let qIn = BigInt(r.in_qty_scaled2);
    let qOut = BigInt(r.out_qty_scaled2);
    if (qIn < 0n) { qOut -= qIn; qIn = 0n; }
    if (qOut < 0n) { qIn -= qOut; qOut = 0n; }
    return {
      universalBarcode: r.universal_barcode ?? '', supplierSku: r.supplier_sku ?? '', catalogSku: r.internal_sku,
      itemName: r.item_name ?? '', categoryCode: r.category_code ?? '', categoryDesc: r.category_desc ?? '',
      uomName: r.uom_name ?? '', openingQtyScaled2: BigInt(r.opening_qty_scaled2), totalInQtyScaled2: qIn,
      totalOutQtyScaled2: qOut, unitCostAgorot: BigInt(r.unit_cost_agorot), bondedUnitCostAgorot: BigInt(r.bonded_unit_cost_agorot),
    };
  });
  const completionNotes: string[] = [];
  if (params.inventoryItems === undefined) {
    const emittedYear = m100Items.length > 0 ? Number(params.dateFrom.slice(0, 4)) : null;
    for (const s of (await client.query<{ tax_year: number; date_from: string; date_to: string; records: number }>(
      `SELECT tax_year, source_date_from::text AS date_from, source_date_to::text AS date_to, records
         FROM ledger.v_legacy_m100_sources($1::date, $2::date)`, [params.dateFrom, params.dateTo])).rows) {
      if (Number(s.tax_year) === emittedYear) continue;
      const from = s.date_from;
      const to = s.date_to;
      warnings.push(`LEGACY_M100_NOT_EMITTED: tax year ${s.tax_year} holds ${s.records} legacy M100 records for ${from}..${to}; ` +
        `the range ${params.dateFrom}..${params.dateTo} is not that source period, so no legacy M100 record is written ` +
        '(spec 01 §1 and §4.9: 1460 is the balance at the start of the range, 1461 / 1462 the totals inside it)');
      completionNotes.push(`הערה: לא נכתבו רשומות M100 של שנת המס ${s.tax_year} מהקובץ הקודם (${s.records} רשומות לתקופה ` +
        `${from.slice(8, 10)}/${from.slice(5, 7)}/${from.slice(0, 4)} עד ${to.slice(8, 10)}/${to.slice(5, 7)}/${to.slice(0, 4)}): טווח התאריכים של ההפקה אינו תקופת המקור, ` +
        'והרשומות מחזיקות את יתרת הפתיחה והסכומים של תקופת המקור בלבד.');
    }
  }
  completionNotes.push(`הערה: חשבונות עם סכום בטווח ללא קוד 6111: ${form6111UnmappedAccounts} ` +
    '(שדה 1417 נכתב 0000; הדוח לטופס 6111 דוחה טווח עם חשבון כזה).');
  const seenM100Skus = new Set<string>();
  for (const item of m100Items) {
    if (seenM100Skus.has(item.catalogSku)) {
      throw new Error(`M100_DUPLICATE_SKU: duplicate internal_sku '${item.catalogSku}'`);
    }
    seenM100Skus.add(item.catalogSku);
    lineNumber += 1;
    const m100 = buildM100Record(lineNumber, tenant.vat_id, item);
    bkmvChunks.push(m100, CRLF);
  }

  // --- Z900 (110 bytes) ---
  lineNumber += 1;
  const totalRecords = lineNumber;
  const z900 = Buffer.concat([
    fmtAlpha('Z900', 4),          // 1150
    fmtNum(lineNumber, 9),        // 1151
    fmtNum(tenant.vat_id, 9),     // 1152
    fmtNum(primaryId15, 15),      // 1153
    fmtAlpha('&OF1.31&', 8),      // 1154
    fmtNum(totalRecords, 15),     // 1155
    fmtAlpha('', 50),             // 1156
  ]);
  assertByteLength('Z900', z900, 110);
  bkmvChunks.push(z900, CRLF);

  const bkmvdataTxt = Buffer.concat(bkmvChunks);

  // BH-131: the folder minute is reserved only after every BKMVDATA record is built, so a refused export (a field that
  // does not fit, OPEN_FORMAT_131_FIELD_OVERFLOW) leaves no reserved folder behind. The path is used by A000[1012] only.
  const drive = params.driveLetter ?? 'C';
  const exportMinute = await chooseExportMinute(client, {
    tenantId: params.tenantId, exportDate, dateFrom: params.dateFrom, dateTo: params.dateTo, primaryId15,
    reserve: params.reserveExportMinute ?? params.now === undefined,
  });
  const exportPath = buildOpenFormatDirPathFromParts(tenant.vat_id, exportMinute.yy, exportMinute.mmddhhmm, drive);

  // --- INI.TXT: A000 (466 bytes) + Summary lines (19 bytes each) ---
  const a000 = Buffer.concat([
    fmtAlpha('A000', 4),                                 // 1000 (1-4)
    fmtAlpha('', 5),                                     // 1001 (5-9)
    fmtNum(totalRecords, 15),                            // 1002 (10-24)
    fmtNum(tenant.vat_id, 9),                            // 1003 (25-33)
    fmtNum(primaryId15, 15),                             // 1004 (34-48)
    fmtAlpha('&OF1.31&', 8),                             // 1005 (49-56)
    fmtNum(field1006CertNo, 8),                          // 1006 (57-64)
    fmtAlpha(meta.software_name, 20),                    // 1007 (65-84)
    fmtAlpha(meta.registered_edition, 20),               // 1008 (85-104)
    fmtNum(meta.vendor_vat_id, 9),                       // 1009 (105-113)
    fmtAlpha(meta.vendor_name, 20),                      // 1010 (114-133)
    fmtNum(2, 1),                                        // 1011 (134) Multi-year software
    fmtAlpha(exportPath, 50),                            // 1012 (135-184)
    fmtNum(2, 1),                                        // 1013 (185) Double-entry
    fmtNum(1, 1),                                        // 1014 (186) Per-JE balance
    fmtNum(tenant.company_reg_id, 9),                    // 1015 (187-195)
    fmtNum(tenant.deductions_file_no ?? '000000000', 9), // 1016 (196-204)
    fmtAlpha('', 10),                                    // 1017 (205-214)
    fmtAlpha(tenant.legal_name, 50),                     // 1018 (215-264)
    fmtAlpha(tenant.street, 50),                         // 1019 (265-314)
    fmtAlpha(tenant.house_no, 10),                       // 1020 (315-324)
    fmtAlpha(tenant.city, 30),                           // 1021 (325-354)
    fmtAlpha(tenant.zip, 8),                             // 1022 (355-362)
    fmtNum('0000', 4),                                   // 1023 (363-366) 0000 when 1011=2
    fmtDate8(params.dateFrom),                           // 1024 (367-374)
    fmtDate8(params.dateTo),                             // 1025 (375-382)
    fmtNum(nowParts.yyyymmdd, 8),                        // 1026 (383-390)
    fmtNum(nowParts.hhmm, 4),                            // 1027 (391-394)
    fmtNum(0, 1),                                        // 1028 (395) Hebrew
    fmtNum(1, 1),                                        // 1029 (396) ISO-8859-8-i logical
    fmtAlpha('ZIP', 20),                                 // 1030 (397-416)
    // 1031 deprecated X(0)
    fmtAlpha(tenant.base_currency, 3),                   // 1032 (417-419)
    // 1033 deprecated X(0)
    fmtNum(hasBranches ? 1 : 0, 1),                      // 1034 (420)
    fmtAlpha('', 46),                                    // 1035 (421-466)
  ]);
  assertByteLength('A000', a000, 466);

  const iniChunks: Buffer[] = [a000, CRLF];
  const summaryRows: Array<[string, number]> = [
    ['B100', b100Res.rows.length],
    ['B110', b110Res.rows.length],
  ];
  if (c100Rows.length > 0) summaryRows.push(['C100', c100Rows.length]);
  if (d110Rows.length > 0) summaryRows.push(['D110', d110Rows.length]);
  if (d120Rows.length > 0) summaryRows.push(['D120', d120Rows.length]);
  if (m100Items.length > 0) summaryRows.push(['M100', m100Items.length]);

  for (const [code, cnt] of summaryRows) {
    const sLine = Buffer.concat([fmtAlpha(code, 4), fmtNum(cnt, 15)]);
    assertByteLength(`INI-${code}`, sLine, 19);
    iniChunks.push(sLine, CRLF);
  }
  const iniTxt = Buffer.concat(iniChunks);

  const bkmvdataZip = Buffer.from(zipSync({ 'BKMVDATA.TXT': new Uint8Array(bkmvdataTxt) }, { level: 6 }));
  const iniSha = sha256Hex(iniTxt);
  const bkmvSha = sha256Hex(bkmvdataTxt);
  const zipSha = sha256Hex(bkmvdataZip);

  const recordCounts = {
    A100: 1,
    B100: b100Res.rows.length,
    B110: b110Res.rows.length,
    C100: c100Rows.length,
    D110: d110Rows.length,
    D120: d120Rows.length,
    M100: m100Items.length,
    Z900: 1,
  };
  const reportHeader = {
    taxpayerName: tenant.legal_name, taxpayerVatId: tenant.vat_id, dateFrom: params.dateFrom, dateTo: params.dateTo,
    exportDate8: nowParts.yyyymmdd, exportTime4: nowParts.hhmm,
  };
  const completionReport = buildOpenFormatCompletionReport({
    ...reportHeader, exportPath, recordCounts, totalRecords, softwareName: meta.software_name,
    registrationNo: field1006CertNo, registeredEdition: meta.registered_edition, notes: completionNotes,
  });
  const documentsSummaryReport = buildOpenFormatDocSummaryReport({ ...reportHeader, docSummaryByType, cancelledTotalsIncVat });

  return {
    primaryId15,
    exportDirTimestamp: exportMinute.mmddhhmm,
    exportPath,
    iniTxt,
    bkmvdataTxt,
    bkmvdataZip,
    recordCounts: { ...recordCounts, total: totalRecords },
    summaryTotals: {
      totalDebitAgorot: totalDebitAgorot.toString(),
      totalCreditAgorot: totalCreditAgorot.toString(),
      totalOpeningAgorot: totalOpeningAgorot.toString(),
      docSummaryByType,
    },
    exportLog: exportMinute.log,
    completionReport,
    documentsSummaryReport,
    warnings,
    form6111UnmappedAccounts,
    fileSha256Map: {
      'INI.TXT': iniSha,
      'BKMVDATA.TXT': bkmvSha,
      'BKMVDATA.ZIP': zipSha,
      PACKAGE: computeOpenFormatPackageSha256(iniSha, bkmvSha),
    },
  };
}

// ============================================================================
// 2. Strict Open Format 1.31 Pre-Flight Simulator Validator (01-open-format-1.31-spec.md §7.2)
// ============================================================================

const EXPECTED_RECORD_LENGTHS: Record<string, number> = {
  A100: 95,
  B100: 317,
  B110: 376,
  C100: 444,
  D110: 339,
  D120: 222,
  M100: 298,
  Z900: 110,
};

function splitStrictCrlfLines(buf: Buffer, fileName: string, errors: string[]): Buffer[] {
  const lines: Buffer[] = [];
  let start = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x0a) {
      if (i === 0 || buf[i - 1] !== 0x0d) {
        errors.push(`${fileName}: bare LF without CR at byte offset ${i}`);
        lines.push(buf.subarray(start, i));
      } else {
        lines.push(buf.subarray(start, i - 1));
      }
      start = i + 1;
    }
  }
  if (start < buf.length) {
    errors.push(`${fileName}: trailing bytes without final CRLF (${buf.length - start} bytes)`);
    lines.push(buf.subarray(start));
  }
  return lines;
}

/**
 * Canonical REG-07 Open Format 1.31 Package Hash:
 *   SHA-256("INI.TXT:<lower-hex>\nBKMVDATA.TXT:<lower-hex>")
 * Used identically across exporter, validator, PostgreSQL `statutory_exports`, and CI receipt verification.
 */
export function computeOpenFormatPackageSha256(
  iniSha256Hex: string,
  bkmvdataSha256Hex: string
): string {
  return crypto
    .createHash('sha256')
    .update(`INI.TXT:${iniSha256Hex.toLowerCase()}\nBKMVDATA.TXT:${bkmvdataSha256Hex.toLowerCase()}`, 'utf8')
    .digest('hex');
}

function validateOpenFormatLineBytes(
  line: Buffer,
  charsetCode: string,
  fileName: string,
  lineNo: number,
  errors: string[]
): void {
  for (let i = 0; i < line.length; i++) {
    const b = line[i]!;
    // Reject all C0 control bytes (0x00..0x1F, including ESC 0x1B and bare CR 0x0D) and DEL (0x7F)
    if (b < 0x20 || b === 0x7f) {
      errors.push(
        `${fileName} line ${lineNo} offset ${i}: forbidden control byte 0x${b.toString(16).toUpperCase().padStart(2, '0')}`
      );
      return;
    }
    if (b <= 0x7e) continue; // Standard printable ASCII
    if (charsetCode === '2') {
      // CP-862 (DOS Hebrew): Hebrew letters live in 0x80..0x9A
      if (b >= 0x80 && b <= 0x9a) continue;
      errors.push(
        `${fileName} line ${lineNo} offset ${i}: invalid CP-862 byte 0x${b.toString(16).toUpperCase().padStart(2, '0')}`
      );
      return;
    } else {
      // ISO-8859-8 / ISO-8859-8-i (default charsetCode '1'):
      // Reject C1 control bytes (0x80..0x9F, including 0x85 NEL) and undefined high bytes;
      // allow only valid ISO-8859-8 printable punctuation + Hebrew 0xE0..0xFA.
      const isHebrew = b >= 0xe0 && b <= 0xfa;
      const isIso8859_8Punct =
        b === 0xa0 ||
        (b >= 0xa2 && b <= 0xa9) ||
        (b >= 0xab && b <= 0xae) ||
        (b >= 0xb0 && b <= 0xb9) ||
        (b >= 0xbb && b <= 0xbe) ||
        b === 0xdf;
      if (isHebrew || isIso8859_8Punct) continue;
      errors.push(
        `${fileName} line ${lineNo} offset ${i}: forbidden non-ISO-8859-8 byte 0x${b.toString(16).toUpperCase().padStart(2, '0')}`
      );
      return;
    }
  }
}

/**
 * Default room between SUM(D110[1267]) and C100[1219] of one document (the document rounding): 10 agorot = 0.10 ILS.
 * The kernel uses the same number at finalize: ledger._kernel_max_doc_rounding_agorot() (migration 0850, BH-108); a
 * test in tests/bughunt pins the two to each other.
 */
export const MAX_D110_ROUNDING_AGOROT = 10n;

export interface OpenFormat131ValidateOptions {
  simulatorTier?: 'LEGACY_4MB' | 'NEW_2026_50MB';
  now?: Date;
  allowFutureDates?: boolean;
  /** Maximum allowed document-level rounding adjustment between SUM(D110[1267]) and C100[1219] (default 10 agorot = 0.10 ILS). */
  maxD110RoundingAgorot?: bigint;
  /** Maximum allowed tolerance between SUM(D120[1312]) and C100[1223] (default 0 agorot = exact match). */
  d120ToleranceAgorot?: bigint;
}

/** The validator keeps at most this many error texts; errorCount and errorCountsByRule still count every error. */
export const VALIDATOR_ERROR_DETAIL_CAP = 200;

/**
 * A stable rule key for a validator message: the text before its first value (digit, quote, parenthesis, colon).
 * "D110 sum (5) != C100[1219] ..." -> "D110 sum"; "C100[1220] line 7: ..." -> "C100[1220] line".
 * A bracketed field number right after the record code stays in the key.
 */
export function validatorRuleKey(msg: string): string {
  const m = /^([A-Z][A-Z0-9]{3}(?:\[[0-9/]+\])?|[A-Za-z.]+)([^0-9'"(:=<>!]*)/.exec(msg);
  return m ? `${m[1]}${m[2]}`.trim() : 'UNKEYED';
}

export function validateOpenFormat131(
  iniBuf: Buffer,
  bkmvBuf: Buffer,
  opts?: OpenFormat131ValidateOptions
): OpenFormat131ValidationReport {
  // Every rule runs over the whole file: errorCount and errorCountsByRule count every error, only the detail list is capped.
  const errors: string[] = [];
  let errorCount = 0;
  const errorCountsByRule: Record<string, number> = {};
  const keepDetail = errors.push.bind(errors);
  errors.push = (...msgs: string[]): number => {
    for (const m of msgs) {
      errorCount += 1;
      const rule = validatorRuleKey(m);
      errorCountsByRule[rule] = (errorCountsByRule[rule] ?? 0) + 1;
      if (errors.length < VALIDATOR_ERROR_DETAIL_CAP) keepDetail(m);
    }
    return errors.length;
  };
  const iniLines = splitStrictCrlfLines(iniBuf, 'INI.TXT', errors);
  const bkmvLines = splitStrictCrlfLines(bkmvBuf, 'BKMVDATA.TXT', errors);

  const countsByCode: Record<string, number> = {};
  let charsetCode = '';
  let companyVatId = '';
  let primaryId15 = '';
  let a000Total = 0;

  if (iniLines.length === 0) {
    errors.push('INI.TXT is empty');
  } else {
    const a000 = iniLines[0]!;
    if (a000.length !== 466) {
      errors.push(`INI.TXT line 1 (A000) length=${a000.length}, expected 466`);
    }
    const code = a000.subarray(0, 4).toString('ascii');
    if (code !== 'A000') errors.push(`INI.TXT line 1 must start with A000, got '${code}'`);
    a000Total = Number(a000.subarray(9, 24).toString('ascii'));
    companyVatId = a000.subarray(24, 33).toString('ascii');
    primaryId15 = a000.subarray(33, 48).toString('ascii');
    const sysConst = a000.subarray(48, 56).toString('ascii');
    const regCertNo = a000.subarray(56, 64).toString('ascii');
    const periodFrom = a000.subarray(366, 374).toString('ascii');
    const periodTo = a000.subarray(374, 382).toString('ascii');
    charsetCode = a000.subarray(395, 396).toString('ascii');

    if (!isValidIlId(companyVatId)) {
      errors.push(`A000[1003] invalid Israeli VAT ID check digit: '${companyVatId}'`);
    }
    if (!/^[0-9]{15}$/.test(primaryId15)) {
      errors.push(`A000[1004] primaryId15 invalid: '${primaryId15}'`);
    }
    if (sysConst !== '&OF1.31&') {
      errors.push(`A000[1005] system constant must be '&OF1.31&', got '${sysConst}'`);
    }
    if (charsetCode !== '1' && charsetCode !== '2') {
      errors.push(`A000[1029] invalid charset code '${charsetCode}'`);
    }
    if (!/^[0-9]{8}$/.test(periodFrom) || !/^[0-9]{8}$/.test(periodTo)) {
      errors.push(`A000[1024/1025] invalid period dates '${periodFrom}'..'${periodTo}'`);
    } else {
      if (periodFrom > periodTo) {
        errors.push(`A000[1024/1025] start date '${periodFrom}' > end date '${periodTo}'`);
      }
      if (!opts?.allowFutureDates) {
        const today8 = getJerusalemNowParts(opts?.now ?? new Date()).yyyymmdd;
        if (periodFrom > today8 || periodTo > today8) {
          errors.push(`A000[1024/1025] future export date forbidden: ${periodFrom}..${periodTo} > today ${today8}`);
        }
      }
    }
    // BH-76: the mandatory alphanumeric A000 fields the kernel writes (spec 1.31 §4.1, 'ח'); 1003 / 1004 / 1005 / 1029 /
    // 1024 / 1025 have their own checks above
    for (const [field, from, to, what] of A000_MANDATORY_TEXT) {
      if (a000.length >= to && isBlank131Field(a000.subarray(from, to).toString('binary'))) {
        errors.push(`A000[${field}]: ${what} is blank (mandatory, spec 1.31 §4.1)`);
      }
    }
    if (opts?.simulatorTier) {
      if (regCertNo === '00000000' || !/^[0-9]{8}$/.test(regCertNo)) {
        errors.push(`A000[1006] ITA ${opts.simulatorTier} simulator rejects cert number '${regCertNo}'`);
      }
    }
  }

  // Simulator tier bounds:
  //   - LEGACY_4MB:    version 1.31, non-zero A000[1006], >= 2,000 records, <= 4 MiB
  //   - NEW_2026_50MB: version 1.31 (25.11.2026 simulator), non-zero A000[1006], <= 50 MiB
  if (opts?.simulatorTier) {
    const maxBytes = opts.simulatorTier === 'LEGACY_4MB' ? 4 * 1024 * 1024 : 50 * 1024 * 1024;
    if (bkmvBuf.length > maxBytes) {
      errors.push(`BKMVDATA.TXT (${bkmvBuf.length} bytes) exceeds ${opts.simulatorTier} limit (${maxBytes} bytes)`);
    }
    if (opts.simulatorTier === 'LEGACY_4MB' && bkmvLines.length < 2000) {
      errors.push(
        `BKMVDATA.TXT (${bkmvLines.length} records) is below LEGACY_4MB simulator minimum of 2,000 records`
      );
    }
  }

  const iniSummaryCounts: Record<string, number> = {};
  for (let i = 1; i < iniLines.length; i++) {
    const line = iniLines[i]!;
    if (line.length !== 19) {
      errors.push(`INI.TXT summary line ${i + 1} length=${line.length}, expected 19`);
      continue;
    }
    const rType = line.subarray(0, 4).toString('ascii');
    const rCntStr = line.subarray(4, 19).toString('ascii');
    if (!/^[0-9]{15}$/.test(rCntStr)) {
      errors.push(`INI.TXT summary line ${i + 1} non-numeric count '${rCntStr}'`);
      continue;
    }
    iniSummaryCounts[rType] = Number(rCntStr);
  }

  // Validate BKMVDATA.TXT
  const b110Accounts = new Map<string, { open: bigint; dr: bigint; cr: bigint }>();
  const b100ByAcct = new Map<string, { dr: bigint; cr: bigint }>();
  const b100CounterAccts = new Set<string>();
  const jeTotals = new Map<string, { dr: bigint; cr: bigint }>();
  const c100Map = new Map<
    string,
    {
      docType: string;
      docNo: string;
      isCancelled: boolean;
      beforeDisc: bigint;
      totalIncVat: bigint;
      counterpartyKey: string;
    }
  >();
  const d110SumByDoc = new Map<string, { count: number; sumExVat: bigint }>();
  // BH-87: C100[1234] link id -> the C100 records that carry it; the D110 / D120 records with their link id
  const c100ByLink = new Map<string, Array<{ line: number; docType: string; docNo: string }>>();
  const linkChildren: Array<{ rec: 'D110' | 'D120'; field: '1273' | '1323'; line: number; docType: string; docNo: string; linkId: string }> = [];
  const d120SumByDoc = new Map<string, { count: number; sumPay: bigint }>();
  const docSummaryByType: Record<string, DocSummaryRow> = {};
  let totalB100Dr = 0n;
  let totalB100Cr = 0n;
  let totalB110Open = 0n;
  let totalB110Dr = 0n;
  let totalB110Cr = 0n;

  for (let idx = 0; idx < bkmvLines.length; idx++) {
    const line = bkmvLines[idx]!;
    const expectedLineNo = idx + 1;
    const recCode = line.subarray(0, 4).toString('ascii');
    countsByCode[recCode] = (countsByCode[recCode] ?? 0) + 1;

    const expLen = EXPECTED_RECORD_LENGTHS[recCode];
    if (expLen === undefined) {
      errors.push(`BKMVDATA line ${expectedLineNo}: unknown record code '${recCode}'`);
      continue;
    }
    if (line.length !== expLen) {
      errors.push(`BKMVDATA line ${expectedLineNo} (${recCode}): length=${line.length}, expected ${expLen}`);
      continue;
    }

    const recLineNo = Number(line.subarray(4, 13).toString('ascii'));
    if (recLineNo !== expectedLineNo) {
      errors.push(`BKMVDATA line ${expectedLineNo}: non-sequential line number ${recLineNo}`);
    }

    const recVat = line.subarray(13, 22).toString('ascii');
    if (companyVatId && recVat !== companyVatId) {
      errors.push(`BKMVDATA line ${expectedLineNo} (${recCode}): VAT '${recVat}' != A000 '${companyVatId}'`);
    }

    if (idx === 0 && recCode !== 'A100') {
      errors.push(`BKMVDATA line 1 must be A100, got '${recCode}'`);
    }
    if (idx === bkmvLines.length - 1 && recCode !== 'Z900') {
      errors.push(`BKMVDATA last line must be Z900, got '${recCode}'`);
    }

    if (recCode === 'A100') {
      const pid = line.subarray(22, 37).toString('ascii');
      const sc = line.subarray(37, 45).toString('ascii');
      if (pid !== primaryId15) errors.push(`A100[1103] primaryId '${pid}' != A000 '${primaryId15}'`);
      if (sc !== '&OF1.31&') errors.push(`A100[1104] system constant '${sc}' != '&OF1.31&'`);
    } else if (recCode === 'Z900') {
      const pid = line.subarray(22, 37).toString('ascii');
      const sc = line.subarray(37, 45).toString('ascii');
      const zTot = Number(line.subarray(45, 60).toString('ascii'));
      if (pid !== primaryId15) errors.push(`Z900[1153] primaryId '${pid}' != A000 '${primaryId15}'`);
      if (sc !== '&OF1.31&') errors.push(`Z900[1154] system constant '${sc}' != '&OF1.31&'`);
      if (zTot !== bkmvLines.length) errors.push(`Z900[1155] total=${zTot} != actual line count ${bkmvLines.length}`);
    } else if (recCode === 'B110') {
      const acctKey = line.subarray(22, 37).toString('binary').trim();
      if (b110Accounts.has(acctKey)) {
        errors.push(`B110 duplicate account_key '${acctKey}' at line ${expectedLineNo}`);
      }
      // BH-76: 1403-1406 are mandatory (spec 1.31 §4.8); blank = only spaces or only the filler '!' (§2.3)
      for (const [field, from, to, what] of [
        ['1403', 22, 37, 'account key'],
        ['1404', 37, 87, 'account name'],
        ['1405', 87, 102, 'trial-balance code'],
        ['1406', 102, 132, 'trial-balance description'],
      ] as const) {
        if (isBlank131Field(line.subarray(from, to).toString('binary'))) {
          errors.push(`B110[${field}] line ${expectedLineNo}: ${what} is blank (mandatory, spec 1.31 §4.8) for account '${acctKey}'`);
        }
      }
      const openStr = line.subarray(277, 292).toString('ascii');
      const drStr = line.subarray(292, 307).toString('ascii');
      const crStr = line.subarray(307, 322).toString('ascii');
      if (openStr === '-00000000000000' || drStr === '-00000000000000' || crStr === '-00000000000000') {
        errors.push(`B110 line ${expectedLineNo}: negative zero forbidden by 1.31`);
      }
      const open = parseSignedImplied(openStr);
      const dr = parseSignedImplied(drStr);
      const cr = parseSignedImplied(crStr);
      b110Accounts.set(acctKey, { open, dr, cr });
      totalB110Open += open;
      totalB110Dr += dr;
      totalB110Cr += cr;
    } else if (recCode === 'B100') {
      const jeNo = line.subarray(22, 32).toString('ascii');
      const acctKey = line.subarray(172, 187).toString('binary').trim();
      const counterKey = line.subarray(187, 202).toString('binary').trim();
      if (isBlank131Field(acctKey)) {
        errors.push(`B100[1364] line ${expectedLineNo}: account key is blank (mandatory, spec 1.31 §4.7) in entry ${jeNo.trim()}`);
      }
      const dc = line.subarray(202, 203).toString('ascii');
      const amtStr = line.subarray(206, 221).toString('ascii');
      const fxAmtStr = line.subarray(221, 236).toString('ascii');

      if (amtStr === '-00000000000000' || fxAmtStr === '-00000000000000') {
        errors.push(`B100 line ${expectedLineNo}: negative zero forbidden by 1.31`);
      }
      if (dc !== '1' && dc !== '2') {
        errors.push(`B100 line ${expectedLineNo}: invalid dc_indicator '${dc}'`);
        continue;
      }

      const amt = parseSignedImplied(amtStr);
      const jeAgg = jeTotals.get(jeNo) ?? { dr: 0n, cr: 0n };
      const acAgg = b100ByAcct.get(acctKey) ?? { dr: 0n, cr: 0n };
      if (dc === '1') {
        jeAgg.dr += amt;
        acAgg.dr += amt;
        totalB100Dr += amt;
      } else {
        jeAgg.cr += amt;
        acAgg.cr += amt;
        totalB100Cr += amt;
      }
      jeTotals.set(jeNo, jeAgg);
      b100ByAcct.set(acctKey, acAgg);

      const cleanCounterKey = stripLegacyFiller(counterKey);
      if (cleanCounterKey) {
        b100CounterAccts.add(cleanCounterKey);
      }
    } else if (recCode === 'C100') {
      const docType = line.subarray(22, 25).toString('ascii');
      const docNo = line.subarray(25, 45).toString('binary').trim();
      const beforeDiscStr = line.subarray(287, 302).toString('ascii');
      const discStr = line.subarray(302, 317).toString('ascii');
      const afterDiscStr = line.subarray(317, 332).toString('ascii');
      const vatStr = line.subarray(332, 347).toString('ascii');
      const totalStr = line.subarray(347, 362).toString('ascii');
      const whtStr = line.subarray(362, 374).toString('ascii');
      const counterpartyKey = stripLegacyFiller(line.subarray(374, 389).toString('binary').trim());
      const cancelledFlag = line.subarray(399, 400).toString('ascii');
      const linkId = line.subarray(424, 431).toString('ascii');

      if (!VALID_APPENDIX1_DOC_TYPES.has(docType)) {
        errors.push(`C100 line ${expectedLineNo}: invalid Appendix 1 doc_type '${docType}'`);
      }
      if (isBlank131Field(docNo)) {
        errors.push(`C100[1204] line ${expectedLineNo}: document number is blank (mandatory, spec 1.31 §4.4) for type ${docType}`);
      }
      // BH-87: the link id names ONE document header (spec 1.31 §4.4 field 1234, 01 §9.2)
      const sameLink = c100ByLink.get(linkId);
      if (sameLink) {
        errors.push(`C100[1234] line ${expectedLineNo}: link id ${linkId} is already used by C100 line ${sameLink[0]!.line}`);
        sameLink.push({ line: expectedLineNo, docType, docNo });
      } else {
        c100ByLink.set(linkId, [{ line: expectedLineNo, docType, docNo }]);
      }
      // BH-52: spec 1.31 §4.4 makes 1207 (counterparty name, columns 58-107) and 1225 (counterparty key, columns
      // 375-389) mandatory when 1203 is 100-710, cancelled or not; §7.2 names both as simulator cross checks.
      // BH-59: both use the blank test of the parser (spec 1.31 §2.3: a field of only the legacy filler '!' is empty).
      const docTypeNo = /^[0-9]{3}$/.test(docType) ? Number(docType) : 0;
      if (docTypeNo >= 100 && docTypeNo <= 710) {
        if (stripLegacyFiller(line.subarray(57, 107).toString('binary')) === '') {
          errors.push(`C100[1207] line ${expectedLineNo}: counterparty name is blank (mandatory for doc type 100-710, spec 1.31 §4.4) for ${docType}/${docNo}`);
        }
        if (counterpartyKey === '') {
          errors.push(`C100[1225] line ${expectedLineNo}: counterparty key is blank (mandatory for doc type 100-710, spec 1.31 §4.4) for ${docType}/${docNo}`);
        }
      }
      for (const [label, s] of [
        ['1219', beforeDiscStr],
        ['1220', discStr],
        ['1221', afterDiscStr],
        ['1222', vatStr],
        ['1223', totalStr],
        ['1224', whtStr],
      ] as const) {
        if (s.startsWith('-') && /^-[0]+$/.test(s)) {
          errors.push(`C100[${label}] line ${expectedLineNo}: negative zero forbidden by 1.31`);
        }
      }

      const beforeDisc = parseSignedImplied(beforeDiscStr);
      const disc = parseSignedImplied(discStr);
      const afterDisc = parseSignedImplied(afterDiscStr);
      const vat = parseSignedImplied(vatStr);
      const totalIncVat = parseSignedImplied(totalStr);
      const wht = parseSignedImplied(whtStr);

      if (disc > 0n) {
        errors.push(`C100[1220] line ${expectedLineNo}: doc discount must be negative or +0 (Clarification #5), got ${disc}`);
      }
      if (wht < 0n) {
        errors.push(`C100[1224] line ${expectedLineNo}: withholding tax must have '+' sign (Clarification #4), got ${wht}`);
      }
      if (beforeDisc + disc !== afterDisc) {
        errors.push(`C100 line ${expectedLineNo} (${docType}/${docNo}): 1219(${beforeDisc}) + 1220(${disc}) != 1221(${afterDisc})`);
      }
      if (afterDisc + vat !== totalIncVat) {
        errors.push(`C100 line ${expectedLineNo} (${docType}/${docNo}): 1221(${afterDisc}) + 1222(${vat}) != 1223(${totalIncVat})`);
      }

      const key = `${docType}|${docNo}|${linkId}`;
      if (c100Map.has(key)) {
        errors.push(`C100 line ${expectedLineNo}: duplicate header key ${key}`);
      }
      c100Map.set(key, {
        docType,
        docNo,
        isCancelled: cancelledFlag === '1',
        beforeDisc,
        totalIncVat,
        counterpartyKey,
      });

      const sumRow = docSummaryByType[docType] ?? {
        count: 0,
        activeCount: 0,
        cancelledCount: 0,
        totalBeforeVatAgorot: 0n,
        totalVatAgorot: 0n,
        totalIncVatAgorot: 0n,
      };
      sumRow.count += 1;
      if (cancelledFlag === '1') sumRow.cancelledCount += 1;
      else sumRow.activeCount += 1;
      sumRow.totalBeforeVatAgorot += afterDisc;
      sumRow.totalVatAgorot += vat;
      sumRow.totalIncVatAgorot += totalIncVat;
      docSummaryByType[docType] = sumRow;
    } else if (recCode === 'D110') {
      const docType = line.subarray(22, 25).toString('ascii');
      const docNo = line.subarray(25, 45).toString('binary').trim();
      const lineDiscStr = line.subarray(255, 270).toString('ascii');
      const lineTotalStr = line.subarray(270, 285).toString('ascii');
      const linkId = line.subarray(304, 311).toString('ascii');
      if (isBlank131Field(docNo)) {
        errors.push(`D110[1254] line ${expectedLineNo}: document number is blank (mandatory, spec 1.31 §4.5) for type ${docType}`);
      }
      if (isBlank131Field(line.subarray(93, 123).toString('binary'))) {
        errors.push(`D110[1260] line ${expectedLineNo}: item description is blank (mandatory, spec 1.31 §4.5) for ${docType}/${docNo}`);
      }
      linkChildren.push({ rec: 'D110', field: '1273', line: expectedLineNo, docType, docNo, linkId });

      const lineDisc = parseSignedImplied(lineDiscStr);
      if (lineDisc > 0n) {
        errors.push(`D110[1266] line ${expectedLineNo}: line discount must be negative or +0, got ${lineDisc}`);
      }
      const lineTotal = parseSignedImplied(lineTotalStr);
      // BH-31: 1267 = 1264 x 1265 + 1266 (spec 01 §4.5), within the rounding of 1265 (d110LineIdentityHolds)
      const qtyStr = line.subarray(223, 240).toString('ascii').trim();
      const priceStr = line.subarray(240, 255).toString('ascii').trim();
      if (/^[+-][0-9]+$/.test(qtyStr) && /^[+-][0-9]+$/.test(priceStr)) {
        const qty = parseSignedImplied(qtyStr);
        const price = parseSignedImplied(priceStr);
        if (!d110LineIdentityHolds(qty, price, lineDisc, lineTotal)) {
          errors.push(`D110[1267] line ${expectedLineNo}: 1267 (${lineTotal}) != 1264 x 1265 + 1266 (${qty} x ${price} / 10000 + ${lineDisc})`);
        }
      }
      const key = `${docType}|${docNo}|${linkId}`;
      const agg = d110SumByDoc.get(key) ?? { count: 0, sumExVat: 0n };
      agg.count += 1;
      agg.sumExVat += lineTotal;
      d110SumByDoc.set(key, agg);
    } else if (recCode === 'D120') {
      const docType = line.subarray(22, 25).toString('ascii');
      const docNo = line.subarray(25, 45).toString('binary').trim();
      const payAmtStr = line.subarray(103, 118).toString('ascii');
      const linkId = line.subarray(155, 162).toString('ascii');
      if (isBlank131Field(docNo)) {
        errors.push(`D120[1304] line ${expectedLineNo}: document number is blank (mandatory, spec 1.31 §4.6) for type ${docType}`);
      }
      linkChildren.push({ rec: 'D120', field: '1323', line: expectedLineNo, docType, docNo, linkId });

      const payAmt = parseSignedImplied(payAmtStr);
      const key = `${docType}|${docNo}|${linkId}`;
      const agg = d120SumByDoc.get(key) ?? { count: 0, sumPay: 0n };
      agg.count += 1;
      agg.sumPay += payAmt;
      d120SumByDoc.set(key, agg);
    } else if (recCode === 'M100') {
      const sku = line.subarray(62, 82).toString('binary').trim();
      const qtyInStr = line.subarray(204, 216).toString('ascii');
      const qtyOutStr = line.subarray(216, 228).toString('ascii');
      const costNonBonded = line.subarray(228, 238).toString('ascii');
      const costBonded = line.subarray(238, 248).toString('ascii');
      // BH-76: 1455 / 1456 / 1459 are mandatory (spec 1.31 §4.9); blank = only spaces or only the filler '!' (§2.3)
      if (isBlank131Field(sku)) {
        errors.push(`M100[1455] line ${expectedLineNo}: empty internal_sku`);
      }
      if (isBlank131Field(line.subarray(82, 132).toString('binary'))) {
        errors.push(`M100[1456] line ${expectedLineNo}: item name is blank (mandatory, spec 1.31 §4.9) for SKU '${sku}'`);
      }
      if (isBlank131Field(line.subarray(172, 192).toString('binary'))) {
        errors.push(`M100[1459] line ${expectedLineNo}: unit of measure is blank (mandatory, spec 1.31 §4.9) for SKU '${sku}'`);
      }
      if (parseSignedImplied(qtyInStr) < 0n) {
        errors.push(`M100[1461] line ${expectedLineNo}: total_qty_in must be >= 0`);
      }
      if (parseSignedImplied(qtyOutStr) < 0n) {
        errors.push(`M100[1462] line ${expectedLineNo}: total_qty_out must be >= 0`);
      }
      if (!/^[0-9]{10}$/.test(costNonBonded) || !/^[0-9]{10}$/.test(costBonded)) {
        errors.push(`M100[1463/1464] line ${expectedLineNo}: unit costs must be unsigned 10-digit numerics`);
      }
    }
  }

  // Cross-file count checks
  if (a000Total !== bkmvLines.length) {
    errors.push(`A000[1002] total=${a000Total} != BKMVDATA line count ${bkmvLines.length}`);
  }
  let iniSum = 0;
  for (const [rType, cnt] of Object.entries(iniSummaryCounts)) {
    iniSum += cnt;
    const actual = countsByCode[rType] ?? 0;
    if (cnt !== actual) {
      errors.push(`INI.TXT summary ${rType}=${cnt} != BKMVDATA actual=${actual}`);
    }
  }
  if (2 + iniSum !== bkmvLines.length) {
    errors.push(`2 + sum(INI summaries) (${2 + iniSum}) != BKMVDATA lines (${bkmvLines.length})`);
  }

  // Per-JE balance check (1014=1)
  for (const [jeNo, tot] of jeTotals.entries()) {
    if (tot.dr !== tot.cr) {
      errors.push(`B100 JE ${jeNo} unbalanced: debit=${tot.dr}, credit=${tot.cr}`);
    }
  }

  // Trial balance & B100 <-> B110 exact reconciliation!
  if (totalB110Open !== 0n) {
    errors.push(`B110 opening balances unbalanced: SUM(1414)=${totalB110Open}`);
  }
  if (totalB110Dr !== totalB110Cr) {
    errors.push(`B110 totals unbalanced: SUM(1415)=${totalB110Dr} != SUM(1416)=${totalB110Cr}`);
  }
  if (totalB100Dr !== totalB110Dr || totalB100Cr !== totalB110Cr) {
    errors.push(`B100 totals (${totalB100Dr}/${totalB100Cr}) != B110 totals (${totalB110Dr}/${totalB110Cr})`);
  }

  for (const [acctKey, b100Sum] of b100ByAcct.entries()) {
    const b110 = b110Accounts.get(acctKey);
    if (!b110) {
      errors.push(`B100 references missing B110 account '${acctKey}'`);
      continue;
    }
    if (b110.dr !== b100Sum.dr || b110.cr !== b100Sum.cr) {
      errors.push(
        `Account '${acctKey}' B110 (${b110.dr}/${b110.cr}) != B100 sum (${b100Sum.dr}/${b100Sum.cr})`
      );
    }
  }

  for (const [acctKey, b110] of b110Accounts.entries()) {
    if (!b100ByAcct.has(acctKey) && (b110.dr !== 0n || b110.cr !== 0n)) {
      errors.push(`B110 account '${acctKey}' has non-zero movements (${b110.dr}/${b110.cr}) with 0 B100 lines`);
    }
  }

  // B100[1365] contra-account referential check against B110 (REG-07)
  for (const counterKey of b100CounterAccts) {
    if (!b110Accounts.has(counterKey)) {
      errors.push(`B100[1365] contra-account references missing B110 account '${counterKey}'`);
    }
  }

  // Document cross-checks: D110 <-> C100 (including sum + rounding tolerance reconciliation!) and D120 <-> C100
  const maxRoundTol = opts?.maxD110RoundingAgorot ?? MAX_D110_ROUNDING_AGOROT;
  for (const [key, d110Agg] of d110SumByDoc.entries()) {
    const hdr = c100Map.get(key);
    if (!hdr) {
      errors.push(`D110 orphan line references missing C100 key ${key}`);
      continue;
    }
    if (!hdr.isCancelled) {
      const diff = d110Agg.sumExVat >= hdr.beforeDisc
        ? d110Agg.sumExVat - hdr.beforeDisc
        : hdr.beforeDisc - d110Agg.sumExVat;
      if (diff > maxRoundTol) {
        errors.push(
          `D110 sum (${d110Agg.sumExVat}) != C100[1219] (${hdr.beforeDisc}) by ${diff} agorot (max rounding ${maxRoundTol}) for ${hdr.docType}/${hdr.docNo}`
        );
      }
    }
  }
  for (const [key] of d120SumByDoc.entries()) {
    const hdr = c100Map.get(key);
    if (!hdr) {
      errors.push(`D120 orphan payment references missing C100 key ${key}`);
    }
  }

  // BH-87: every D110[1273] / D120[1323] link id names exactly one C100, of the same type (1253 / 1303) and number
  // (1254 / 1304). The re-export writes kernel link ids (spec 01 §9.2); a source id is not kept.
  for (const ch of linkChildren) {
    const named = c100ByLink.get(ch.linkId) ?? [];
    if (named.length === 0) {
      errors.push(`${ch.rec}[${ch.field}] line ${ch.line}: link id ${ch.linkId} names no C100 (record of ${ch.docType}/${ch.docNo})`);
    } else if (named.length > 1) {
      errors.push(`${ch.rec}[${ch.field}] line ${ch.line}: link id ${ch.linkId} names ${named.length} C100 records (lines ${named.map((n) => n.line).join(', ')})`);
    } else if (named[0]!.docType !== ch.docType || named[0]!.docNo !== ch.docNo) {
      errors.push(`${ch.rec}[${ch.field}] line ${ch.line}: link id ${ch.linkId} names C100 ${named[0]!.docType}/${named[0]!.docNo} (line ${named[0]!.line}), not ${ch.docType}/${ch.docNo}`);
    }
  }

  // Post-loop over C100: mandatory D120 completeness + reconciliation for active 320/400/405
  // AND C100[1225] counterparty_account_key referential integrity against B110 for active 100..710 (REG-07)
  const maxD120Tol = opts?.d120ToleranceAgorot ?? 0n;
  for (const [key, hdr] of c100Map.entries()) {
    if (hdr.isCancelled) continue;

    if (hdr.docType === '320' || hdr.docType === '400' || hdr.docType === '405') {
      const d120Agg = d120SumByDoc.get(key);
      if (!d120Agg || d120Agg.count < 1) {
        errors.push(
          `C100 ${hdr.docType}/${hdr.docNo} is missing mandatory D120 payment records (found 0)`
        );
      } else {
        const diff =
          d120Agg.sumPay >= hdr.totalIncVat
            ? d120Agg.sumPay - hdr.totalIncVat
            : hdr.totalIncVat - d120Agg.sumPay;
        if (diff > maxD120Tol) {
          errors.push(
            `D120 sum (${d120Agg.sumPay}) != C100[1223] (${hdr.totalIncVat}) for ${hdr.docType}/${hdr.docNo}`
          );
        }
      }
    }

    const docTypeNum = Number(hdr.docType);
    if (
      b110Accounts.size > 0 &&
      docTypeNum >= 100 &&
      docTypeNum <= 710 &&
      hdr.counterpartyKey &&
      !b110Accounts.has(hdr.counterpartyKey)
    ) {
      errors.push(
        `C100[1225] (${hdr.docType}/${hdr.docNo}) references missing B110 account '${hdr.counterpartyKey}'`
      );
    }
  }

  // Enforce strict byte-range & control-byte compliance on EVERY line of INI.TXT and BKMVDATA.TXT
  const effectiveCharset = charsetCode === '2' ? '2' : '1';
  for (let i = 0; i < iniLines.length; i++) {
    validateOpenFormatLineBytes(iniLines[i]!, effectiveCharset, 'INI.TXT', i + 1, errors);
  }
  for (let i = 0; i < bkmvLines.length; i++) {
    validateOpenFormatLineBytes(bkmvLines[i]!, effectiveCharset, 'BKMVDATA.TXT', i + 1, errors);
  }

  const iniSha256 = crypto.createHash('sha256').update(iniBuf).digest('hex');
  const bkmvSha256 = crypto.createHash('sha256').update(bkmvBuf).digest('hex');
  const fileSha256 = computeOpenFormatPackageSha256(iniSha256, bkmvSha256);
  const deficiencyReport: OpenFormat131DeficiencyReport = {
    simulatorTier: opts?.simulatorTier ?? 'STANDARD',
    passed: errorCount === 0,
    totalRecords: bkmvLines.length,
    bkmvBytes: bkmvBuf.length,
    fileSha256,
    deficiencies: [...errors],
  };

  return {
    valid: errorCount === 0,
    errors: [...errors],
    errorCount,
    errorCountsByRule,
    fileSha256,
    deficiencyReport,
    stats: {
      charsetCode,
      companyVatId,
      primaryId15,
      totalRecords: bkmvLines.length,
      countsByCode,
      journalEntryCount: jeTotals.size,
      totalB100DebitAgorot: totalB100Dr,
      totalB100CreditAgorot: totalB100Cr,
      totalB110OpeningAgorot: totalB110Open,
      totalB110DebitAgorot: totalB110Dr,
      totalB110CreditAgorot: totalB110Cr,
      docSummaryByType,
    },
  };
}

// ============================================================================
// 3. Open Format 1.31 Parser (Supports BOTH CP-862 Visual & ISO-8859-8-i Logical!)
// ============================================================================

export function extractOpenFormatFromZip(zipBuf: Buffer): { iniBuf: Buffer; bkmvBuf: Buffer } {
  const entries = unzipSync(new Uint8Array(zipBuf));
  let iniBuf: Buffer | null = null;
  let bkmvBuf: Buffer | null = null;

  for (const [name, data] of Object.entries(entries)) {
    const upper = name.toUpperCase();
    if (upper.endsWith('INI.TXT')) {
      iniBuf = Buffer.from(data);
    } else if (upper.endsWith('BKMVDATA.TXT')) {
      bkmvBuf = Buffer.from(data);
    } else if (upper.endsWith('BKMVDATA.ZIP')) {
      const inner = unzipSync(data);
      for (const [innerName, innerData] of Object.entries(inner)) {
        if (innerName.toUpperCase().endsWith('BKMVDATA.TXT')) {
          bkmvBuf = Buffer.from(innerData);
        }
      }
    }
  }

  if (!iniBuf || !bkmvBuf) {
    throw new Error(`Archive missing INI.TXT or BKMVDATA.TXT (found: ${Object.keys(entries).join(', ')})`);
  }
  return { iniBuf, bkmvBuf };
}

export function parseOpenFormat131(iniBuf: Buffer, bkmvBuf: Buffer): ParsedOpenFormat131 {
  const dummyErrors: string[] = [];
  const iniLines = splitStrictCrlfLines(iniBuf, 'INI.TXT', dummyErrors);
  const bkmvLines = splitStrictCrlfLines(bkmvBuf, 'BKMVDATA.TXT', dummyErrors);

  const a000Buf = iniLines[0]!;
  const charsetRaw = a000Buf.subarray(395, 396).toString('ascii');
  const charsetCode: '1' | '2' = charsetRaw === '2' ? '2' : '1';
  const decText = (b: Buffer): string =>
    charsetCode === '2' ? decodeCp862VisualToLogical(b) : decodeIso88598(b).trim();

  const a000 = {
    companyVatId: a000Buf.subarray(24, 33).toString('ascii'),
    primaryId15: a000Buf.subarray(33, 48).toString('ascii'),
    softwareType: a000Buf.subarray(133, 134).toString('ascii'),
    accountingType: a000Buf.subarray(184, 185).toString('ascii'),
    balanceLevel: a000Buf.subarray(185, 186).toString('ascii'),
    companyName: decText(a000Buf.subarray(214, 264)),
    taxYear: a000Buf.subarray(362, 366).toString('ascii'),
    dateFrom: parseDate8ToIso(a000Buf.subarray(366, 374).toString('ascii')),
    dateTo: parseDate8ToIso(a000Buf.subarray(374, 382).toString('ascii')),
    charsetCode,
    baseCurrency: a000Buf.subarray(416, 419).toString('ascii').trim() || 'ILS',
    hasBranches: a000Buf.subarray(419, 420).toString('ascii') === '1',
  };

  const b110Accounts: ParsedB110Account[] = [];
  const b100Lines: ParsedB100Line[] = [];
  const c100Docs: ParsedC100Doc[] = [];
  const d110Lines: ParsedD110Line[] = [];
  const d120Payments: ParsedD120Payment[] = [];

  for (const line of bkmvLines) {
    const rec = line.subarray(0, 4).toString('ascii');
    if (rec === 'B110') {
      b110Accounts.push({
        accountNo: decText(line.subarray(22, 37)),
        accountName: decText(line.subarray(37, 87)),
        trialBalanceCode: decText(line.subarray(87, 102)),
        trialBalanceDesc: decText(line.subarray(102, 132)),
        street: decText(line.subarray(132, 182)),
        houseNo: decText(line.subarray(182, 192)),
        city: decText(line.subarray(192, 222)),
        zip: decText(line.subarray(222, 230)),
        country: decText(line.subarray(230, 260)),
        countryCode: line.subarray(260, 262).toString('ascii').trim(),
        parentAccountNo: decText(line.subarray(262, 277)),
        openingBalanceAgorot: parseSignedImplied(line.subarray(277, 292).toString('ascii')),
        totalDebitAgorot: parseSignedImplied(line.subarray(292, 307).toString('ascii')),
        totalCreditAgorot: parseSignedImplied(line.subarray(307, 322).toString('ascii')),
        form6111Code: line.subarray(322, 326).toString('ascii').trim(),
        counterpartyVatId: line.subarray(326, 335).toString('ascii').trim(),
        branchCode: decText(line.subarray(335, 342)),
        openingBalanceFxScaledV99: parseSignedImplied(line.subarray(342, 357).toString('ascii')),
        openingFxCurrency: line.subarray(357, 360).toString('ascii').trim(),
      });
    } else if (rec === 'B100') {
      const dc = line.subarray(202, 203).toString('ascii');
      b100Lines.push({
        entryNo: BigInt(line.subarray(22, 32).toString('ascii')),
        lineNo: Number(line.subarray(32, 37).toString('ascii')),
        batchNo: Number(line.subarray(37, 45).toString('ascii')),
        entryTypeLabel: decText(line.subarray(45, 60)),
        ref1: decText(line.subarray(60, 80)),
        ref1DocType: line.subarray(80, 83).toString('ascii').trim(),
        ref2: decText(line.subarray(83, 103)),
        ref2DocType: line.subarray(103, 106).toString('ascii').trim(),
        description: decText(line.subarray(106, 156)),
        postingDate: parseDate8ToIso(line.subarray(156, 164).toString('ascii')),
        valueDate: parseDate8ToIso(line.subarray(164, 172).toString('ascii')),
        accountNo: decText(line.subarray(172, 187)),
        counterAccountNo: decText(line.subarray(187, 202)),
        side: dc === '1' ? 'DEBIT' : 'CREDIT',
        fxCurrencyCode: line.subarray(203, 206).toString('ascii').trim(),
        baseAmountAgorot: parseSignedImplied(line.subarray(206, 221).toString('ascii')),
        fxAmountV99: parseSignedImplied(line.subarray(221, 236).toString('ascii')),
        quantityScaled: parseSignedImplied(line.subarray(236, 248).toString('ascii')),
        recon1: decText(line.subarray(248, 258)),
        recon2: decText(line.subarray(258, 268)),
        branchCode: decText(line.subarray(268, 275)),
        entryCreationDate: parseDate8ToIso(line.subarray(275, 283).toString('ascii')),
        operatorUsername: decText(line.subarray(283, 292)),
      });
    } else if (rec === 'C100') {
      c100Docs.push({
        docType: line.subarray(22, 25).toString('ascii'),
        docNo: stripLegacyFiller(decText(line.subarray(25, 45))),
        issueDate: parseDate8ToIso(line.subarray(45, 53).toString('ascii')),
        issueTime: line.subarray(53, 57).toString('ascii').trim() || '0000',
        counterpartyName: stripLegacyFiller(decText(line.subarray(57, 107))),
        street: stripLegacyFiller(decText(line.subarray(107, 157))),
        houseNo: stripLegacyFiller(decText(line.subarray(157, 167))),
        city: stripLegacyFiller(decText(line.subarray(167, 197))),
        zip: stripLegacyFiller(decText(line.subarray(197, 205))),
        country: stripLegacyFiller(decText(line.subarray(205, 235))),
        countryCode: stripLegacyFiller(line.subarray(235, 237).toString('ascii')),
        phone: stripLegacyFiller(decText(line.subarray(237, 252))),
        counterpartyVatId: line.subarray(252, 261).toString('ascii').trim(),
        valueDate: parseOptionalDate8ToIso(line.subarray(261, 269).toString('ascii')),
        fxTotalV99: parseSignedImplied(line.subarray(269, 284).toString('ascii')),
        fxCurrencyCode: stripLegacyFiller(line.subarray(284, 287).toString('ascii')),
        amountBeforeDiscountAgorot: parseSignedImplied(line.subarray(287, 302).toString('ascii')),
        docDiscountAgorot: parseSignedImplied(line.subarray(302, 317).toString('ascii')),
        amountAfterDiscountAgorot: parseSignedImplied(line.subarray(317, 332).toString('ascii')),
        vatAmountAgorot: parseSignedImplied(line.subarray(332, 347).toString('ascii')),
        totalIncVatAgorot: parseSignedImplied(line.subarray(347, 362).toString('ascii')),
        withholdingTaxAgorot: parseSignedImplied(line.subarray(362, 374).toString('ascii')),
        counterpartyAccountKey: stripLegacyFiller(decText(line.subarray(374, 389))),
        reconciliationField: stripLegacyFiller(decText(line.subarray(389, 399))),
        isCancelled: line.subarray(399, 400).toString('ascii') === '1',
        docDate: parseDate8ToIso(line.subarray(400, 408).toString('ascii')),
        branchCode: stripLegacyFiller(decText(line.subarray(408, 415))),
        operatorUsername: stripLegacyFiller(decText(line.subarray(415, 424))),
        headerLineLinkId: Number(line.subarray(424, 431).toString('ascii')),
      });
    } else if (rec === 'D110') {
      d110Lines.push({
        docType: line.subarray(22, 25).toString('ascii'),
        docNo: stripLegacyFiller(decText(line.subarray(25, 45))),
        lineNo: Number(line.subarray(45, 49).toString('ascii')),
        baseDocType: line.subarray(49, 52).toString('ascii').trim(),
        baseDocNo: stripLegacyFiller(decText(line.subarray(52, 72))),
        transactionType: line.subarray(72, 73).toString('ascii').trim() || '2',
        internalSku: stripLegacyFiller(decText(line.subarray(73, 93))),
        description: stripLegacyFiller(decText(line.subarray(93, 123))),
        manufacturerName: stripLegacyFiller(decText(line.subarray(123, 173))),
        serialNumber: stripLegacyFiller(decText(line.subarray(173, 203))),
        uomDesc: stripLegacyFiller(decText(line.subarray(203, 223))),
        quantityScaled4: parseSignedImplied(line.subarray(223, 240).toString('ascii')),
        unitPriceAgorot: parseSignedImplied(line.subarray(240, 255).toString('ascii')),
        lineDiscountAgorot: parseSignedImplied(line.subarray(255, 270).toString('ascii')),
        lineTotalExVatAgorot: parseSignedImplied(line.subarray(270, 285).toString('ascii')),
        vatRateBps: Number(line.subarray(285, 289).toString('ascii')),
        branchCode: stripLegacyFiller(decText(line.subarray(289, 296))),
        docDate: parseDate8ToIso(line.subarray(296, 304).toString('ascii')),
        headerLineLinkId: Number(line.subarray(304, 311).toString('ascii')),
        baseDocBranchCode: stripLegacyFiller(decText(line.subarray(311, 318))),
      });
    } else if (rec === 'D120') {
      d120Payments.push({
        docType: line.subarray(22, 25).toString('ascii'),
        docNo: stripLegacyFiller(decText(line.subarray(25, 45))),
        paymentLineNo: Number(line.subarray(45, 49).toString('ascii')),
        paymentMethod: line.subarray(49, 50).toString('ascii').trim() || '9',
        bankCode: Number(line.subarray(50, 60).toString('ascii') || '0'),
        bankBranch: Number(line.subarray(60, 70).toString('ascii') || '0'),
        bankAccount: stripLegacyFiller(line.subarray(70, 85).toString('ascii')).replace(/^0+/, ''),
        checkNumber: stripLegacyFiller(line.subarray(85, 95).toString('ascii')).replace(/^0+/, ''),
        dueDate: parseOptionalDate8ToIso(line.subarray(95, 103).toString('ascii')),
        amountAgorot: parseSignedImplied(line.subarray(103, 118).toString('ascii')),
        acquirerCode: line.subarray(118, 119).toString('ascii').trim(),
        cardBrandName: stripLegacyFiller(decText(line.subarray(119, 139))),
        creditTxType: line.subarray(139, 140).toString('ascii').trim(),
        branchCode: stripLegacyFiller(decText(line.subarray(140, 147))),
        docDate: parseDate8ToIso(line.subarray(147, 155).toString('ascii')),
        headerLineLinkId: Number(line.subarray(155, 162).toString('ascii')),
      });
    }
  }

  return { a000, b110Accounts, b100Lines, c100Docs, d110Lines, d120Payments };
}
