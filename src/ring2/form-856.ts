/**
 * Form 856 (2026 Edition — Tax Years 2017–2025+) Generator & Pre-Flight Validator
 * Reference: research/03-gov-specs/03-form-856-857-withholding-spec.md
 *
 * Byte-exact fixed-width records:
 *   - Record 60 (Recipient Detail): 216 bytes + CRLF = 218 bytes (cols 215-216 = "60")
 *   - Record 70 (Payer Control):    216 bytes + CRLF = 218 bytes (cols 215-216 = "70")
 *   - Record 80 (Monthly Detail):   216 bytes + CRLF = 218 bytes (cols 215-216 = "80"), EXACTLY 12 rows (01..12)
 *
 * Guarantees (R2-ADJ-08, Test #29):
 *   - Encoding: ISO-8859-8-i (1-byte logical Hebrew), zero UTF-8 multibyte, zero NULL bytes.
 *   - Record 70 cols 204-208: exact Hebrew check word "בדיקה" (5 bytes in ISO-8859-8).
 *   - Record 70 cols 133-141: exact numeric filler "000000000" (9 zeroes).
 *   - Record 60 cols 161-170 (17א) & 171-180 (17ב): 2025+ surtax fields.
 *   - Foreign deductions 07/08: recipient_tax_id = "999999999", UPPERCASE Latin name.
 *   - BH-50: a foreign resident (field 4 = 3 or 5) always carries the UPPERCASE Latin name (A-Z and space). Under a
 *     code other than 07/08 it carries its own valid Israeli tax id; with none, the generator refuses.
 *   - BH-112: codes 07/08 (section 170, payment to a foreign resident) only for field 4 = 3 or 5; field 8 is never blank.
 *     The generator refuses what validateForm856 rejects (FORM856_FOREIGN_CODE_RESIDENCY, FORM856_RECIPIENT_NAME_REQUIRED).
 *   - BH-113: record 70 fields 9b (10 digits) and 16 (e-mail, at most 50 ASCII characters) are refused when they do not
 *     fit, never changed (FORM856_PREPARER_PHONE_INVALID, FORM856_CONTACT_EMAIL_INVALID).
 *   - Deterministic Largest Remainder (Hamilton) whole-shekel rounding:
 *       SUM(60) === 70 === SUM(80) === SUM(locked 102) ALWAYS, with 0 shekel drift!
 */

import type { Client } from 'pg';
import {
  CRLF,
  decodeIso88598,
  encodeIso88598,
  fmtAlpha,
  fmtNum,
  isValidIlId,
  roundHalfUpDiv,
} from '../ring1/encoding.js';

// ============================================================================
// Types
// ============================================================================

export interface Form856GenerateParams {
  tenantId: string;
  taxYear: number;
  hasSupplementaryReport?: boolean;
  /** Record 70 field 7. Default: tenants.payer_legal_status_856. */
  payerLegalStatus?: '1' | '2' | '3' | '4' | '5';
  /**
   * Record 70 field 9b. Default: tenants.form856_preparer_phone. Neither set -> FORM856_PREPARER_PHONE_REQUIRED.
   * BH-113: exactly 10 digits (the rule of the tenant column, ^[0-9]{10}$); any other value -> FORM856_PREPARER_PHONE_INVALID.
   */
  preparerPhone?: string;
  /**
   * Record 70 field 16 (SHAAM feedback address). Default: tenants.form856_contact_email. Neither -> FORM856_CONTACT_EMAIL_REQUIRED.
   * BH-113: at most 50 printable ASCII characters (the width of the tenant column and of the field), one '@', no space;
   * any other value -> FORM856_CONTACT_EMAIL_INVALID. Written in upper case (spec 03 §2.3 field 16), never cut.
   */
  contactEmail?: string;
  /** Enforce that all expected months have LOCKED & reconciled Form 102 filings (default true). */
  strictForm102Check?: boolean;
  /** When true in strictForm102Check mode, require all 12 months (1..12) to have LOCKED Form 102 rows. */
  requireFull12MonthsLocked?: boolean;
  /** Explicit audited override allowing Form 856 generation despite missing/unlocked Form 102 months. */
  allowUnlockedMonthsOverride?: boolean;
  /** Mandatory non-empty audit reason when allowUnlockedMonthsOverride is true. */
  overrideAuditReason?: string;
  /** Optional actor user ID to persist an audit event when allowUnlockedMonthsOverride is used. */
  overrideActorUserId?: string;
}

export interface Form856SummaryStats {
  taxYear: number;
  deductionsFileId: string;
  detailRecordCount: number;
  uniqueRecipientCount: number;
  monthlyRecordCount: number;
  totalGrossIls: bigint;
  totalTaxWithheldIls: bigint;
  totalVatReg6aIls: bigint;
  totalYearEndBalanceIls: bigint;
  foreignBank08GrossIls: bigint;
  foreignBank08TaxIls: bigint;
  lockedForm102Months: number;
  expectedForm102Months: number[];
  missingOrUnlockedForm102Months: number[];
  unlockedMonthsOverrideUsed: boolean;
  overrideAuditReason: string | null;
}

export interface Form856Record60Entry {
  supplierId: string;
  recipientTaxId: string;
  recipientName: string;
  recipientAddress: string;
  deductionCode856: string;
  withholdingRatePct: number;
  grossIls: bigint;
  taxWithheldIls: bigint;
  bankWithheldTaxIls: bigint;
  vatReg6aIls: bigint;
  yearEndCreditBalIls: bigint;
  surtaxAllSources17aIls: bigint;
  surtaxCapital17bIls: bigint;
}

export interface Form856GenerateResult {
  fileName: string;
  content: Buffer;
  stats: Form856SummaryStats;
  record60Rows: Form856Record60Entry[];
}

export interface Form856ValidationReport {
  valid: boolean;
  errors: string[];
  stats: {
    totalLines: number;
    count60: number;
    count70: number;
    count80: number;
    sum60Gross: bigint;
    sum60Tax: bigint;
    sum60Vat6a: bigint;
    sum60YearEndBal: bigint;
    sum60Foreign08Gross: bigint;
    sum60Foreign08Tax: bigint;
    totalSurtax17aIls: bigint;
    totalSurtax17bIls: bigint;
    rec70Gross: bigint;
    rec70Tax: bigint;
    rec70Vat6a: bigint;
    rec70YearEndBal: bigint;
    rec70Foreign08Gross: bigint;
    rec70Foreign08Tax: bigint;
    sum80Gross: bigint;
    sum80Tax: bigint;
    sum80Vat6a: bigint;
  };
}

// ============================================================================
// Integer Formatting & Deterministic Largest Remainder Rounding
// ============================================================================

/**
 * Form 856 numeric whole-shekel formatter:
 *   - Non-negative: zero-padded on left to exact `len` ASCII digits.
 *   - Negative (§2.1): '-' in leftmost position + zero-padded digits of length `len - 1`.
 */
function fmt856Int(val: bigint, len: number): Buffer {
  if (val < 0n) {
    const absStr = (-val).toString(10);
    if (absStr.length > len - 1) {
      throw new RangeError(`Form 856 negative numeric overflow for N(${len}): ${val}`);
    }
    return Buffer.from('-' + absStr.padStart(len - 1, '0'), 'ascii');
  }
  const str = val.toString(10);
  if (str.length > len) {
    throw new RangeError(`Form 856 numeric overflow for N(${len}): ${val}`);
  }
  return Buffer.from(str.padStart(len, '0'), 'ascii');
}

function parse856Int(raw: string): bigint {
  const s = raw.trim();
  if (!/^-?[0-9]+$/.test(s)) {
    throw new Error(`Invalid Form 856 integer field: '${raw}'`);
  }
  return BigInt(s);
}

/**
 * Uppercase Latin name of a foreign resident (field 4 = 3 / 5, codes 07 / 08). Spec 03 §2.1: names of foreign
 * residents in upper-case Latin letters A-Z only, so every other character becomes a space (BH-50).
 */
function fmt856ForeignLatin(input: string, len: number): Buffer {
  const upper = foldLatinDiacritics(input)
    .toUpperCase()
    .replace(/[^A-Z ]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return fmtAlpha(upper, len);
}

/** 'é' -> 'e', 'Ü' -> 'U': a Latin letter with a diacritic keeps its base letter (ISO-8859-8 has no such letters). */
function foldLatinDiacritics(input: string): string {
  return input.normalize('NFD').replace(/[\u0300-\u036f]/g, '');
}

/**
 * BH-64: the other text fields of a foreign recipient record (field 4 = 3 / 5, or codes 07 / 08): field 9 street and
 * house number, field 10 city, field 16 assessing office, field 17 occupation. Spec 03 §2.1: English text in
 * upper-case Latin letters A-Z only. Every Latin letter becomes upper case; digits (the house number of field 9),
 * punctuation and Hebrew letters stay. The case is changed on the encoded bytes (0x61-0x7A -> 0x41-0x5A), so the
 * file holds exactly the bytes that validateForm856 reads.
 */
function fmt856ForeignText(input: string | null | undefined, len: number): Buffer {
  return upper856LatinBytes(fmtAlpha(foldLatinDiacritics(input ?? ''), len));
}

/**
 * BH-86: spec 03 §2.1 (Latin letters row) and rule 5 of the official instructions: English text is written in upper
 * case. The case is changed on the encoded bytes (0x61-0x7A -> 0x41-0x5A): Hebrew bytes (0xE0-0xFA), digits and
 * punctuation stay as they are.
 */
function upper856LatinBytes(buf: Buffer): Buffer {
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i]!;
    if (b >= 0x61 && b <= 0x7a) buf[i] = b - 0x20;
  }
  return buf;
}

/** BH-86: a resident's text field: written as stored (Hebrew unchanged, no diacritic folding), Latin a-z in upper case. */
function fmt856ResidentText(input: string | null | undefined, len: number): Buffer {
  return upper856LatinBytes(fmtAlpha(input ?? '', len));
}

/**
 * BH-85: the one id test of record 60 field 6, shared by the generator and validateForm856 (spec 03 §2.2 field 6):
 * 9 digits with a valid check digit; 000000000 is no id. The constant 999999999 fails it: it is only for codes 07 / 08.
 */
export function isValid856RecipientTaxId(id: string): boolean {
  return isValidIlId(id);
}

/**
 * BH-85: record 60 field 6 for a deduction code other than 07 / 08: the supplier's income_tax_file_no when it is a
 * valid id, else its vat_id when that is a valid id, else null (the generator refuses the file).
 */
export function pick856RecipientTaxId(incomeTaxFileNo: string | null | undefined, vatId: string | null | undefined): string | null {
  for (const v of [incomeTaxFileNo, vatId]) {
    const id = (v ?? '').trim();
    if (isValid856RecipientTaxId(id)) return id;
  }
  return null;
}

/** BH-64: the text fields of record 60 after the name (0-based byte ranges), for the validator's case check. */
const RECORD60_FOREIGN_TEXT_FIELDS: ReadonlyArray<readonly [field: string, from: number, to: number]> = [
  ['9 (street)', 62, 83],
  ['10 (city)', 83, 96],
  ['16 (assessing office)', 134, 146],
  ['17 (occupation)', 146, 160],
];

/**
 * BH-86: the other alphanumeric fields per record type (0-based byte ranges) for the validator's case check. Record 60:
 * the name and the RECORD60_FOREIGN_TEXT_FIELDS of a resident record (a foreign record has its own BH-50 / BH-64
 * checks there), and the filler of every record 60. Record 70: the fillers (field 16, the e-mail, keeps its own rule;
 * field 17 is the Hebrew check word). Record 80: the filler.
 */
const RECORD60_RESIDENT_TEXT_FIELDS: ReadonlyArray<readonly [field: string, from: number, to: number]> = [
  ['8 (name)', 40, 62],
  ...RECORD60_FOREIGN_TEXT_FIELDS,
];
const RECORD60_ALWAYS_TEXT_FIELDS: ReadonlyArray<readonly [field: string, from: number, to: number]> = [
  ['18 (filler)', 180, 212],
];
const RECORD70_TEXT_FIELDS: ReadonlyArray<readonly [field: string, from: number, to: number]> = [
  ['4 (filler)', 15, 18],
  ['5 (filler)', 18, 19],
  ['9ב1 (filler)', 73, 101],
  ['18 (filler)', 208, 214],
];
const RECORD80_TEXT_FIELDS: ReadonlyArray<readonly [field: string, from: number, to: number]> = [
  ['12 (filler)', 83, 214],
];

/** BH-112: spec 03 §2.2 field 4 values; codes 07/08 (section 170) are for a foreign resident (3) or an international company (5) */
const RESIDENCY_CODES_856 = new Set(['0', '2', '3', '5']);
const FOREIGN_RESIDENCY_856 = new Set(['3', '5']);

/** BH-113: record 70 field 9b, the rule of tenants.form856_preparer_phone */
export const FORM856_PHONE_RE = /^[0-9]{10}$/;
/** BH-113: record 70 field 16: at most 50 printable ASCII characters, one '@' with text on both sides, no space */
export const FORM856_EMAIL_RE = /^[\x21-\x3f\x41-\x7e]+@[\x21-\x3f\x41-\x7e]+$/;

function assert216(recType: string, buf: Buffer): void {
  if (buf.length !== 216) {
    throw new Error(`Form 856 record ${recType} payload length=${buf.length}, expected 216`);
  }
}

/**
 * Deterministic Largest Remainder (Hamilton) apportionment from agorot (10^-2 ILS)
 * to whole shekels (ILS) whose sum EQUALS `targetWholeIls` identically!
 *
 * Uses floor division (`q = floor(ag / 100)`, `rem = ag - 100*q` in `[0..99]`) so every
 * remainder is comparable, then distributes `delta = targetWholeIls - sum(q)` one shekel
 * at a time by descending remainder (or ascending remainder if delta < 0), breaking ties
 * deterministically by `key`.
 */
export function distributeAgorotToWholeShekels(
  items: ReadonlyArray<{ key: string; agorot: bigint }>,
  targetWholeIls: bigint
): bigint[] {
  if (items.length === 0) {
    if (targetWholeIls !== 0n) {
      throw new Error(`Cannot distribute non-zero target ${targetWholeIls} across 0 items`);
    }
    return [];
  }

  const out: bigint[] = new Array(items.length);
  const rems: number[] = new Array(items.length);
  let sumQ = 0n;

  for (let i = 0; i < items.length; i++) {
    const ag = items[i]!.agorot;
    // Euclidean floor division by 100n
    let q = ag / 100n;
    let r = ag % 100n;
    if (r < 0n) {
      q -= 1n;
      r += 100n;
    }
    out[i] = q;
    rems[i] = Number(r);
    sumQ += q;
  }

  let delta = targetWholeIls - sumQ;
  if (delta === 0n) return out;

  const nonZeroIndices = items
    .map((it, idx) => ({ idx, key: it.key, agorot: it.agorot, rem: rems[idx]! }))
    .filter((x) => x.agorot !== 0n);

  const pool =
    nonZeroIndices.length > 0
      ? nonZeroIndices
      : items.map((it, idx) => ({ idx, key: it.key, agorot: it.agorot, rem: rems[idx]! }));

  if (delta > 0n) {
    pool.sort((a, b) => (b.rem !== a.rem ? b.rem - a.rem : a.key.localeCompare(b.key)));
    let p = 0;
    while (delta > 0n) {
      out[pool[p % pool.length]!.idx]! += 1n;
      delta -= 1n;
      p += 1;
    }
  } else {
    pool.sort((a, b) => (a.rem !== b.rem ? a.rem - b.rem : b.key.localeCompare(a.key)));
    let p = 0;
    while (delta < 0n) {
      out[pool[p % pool.length]!.idx]! -= 1n;
      delta += 1n;
      p += 1;
    }
  }

  return out;
}

// ============================================================================
// Generator
// ============================================================================

interface DetailRow {
  supplier_id: string;
  residency_code_856: string;
  entity_type_856: string;
  recipient_tax_id: string;
  form856_supplier_num: string;
  recipient_name: string;
  latin_name_856: string | null;
  street_and_house: string;
  city: string | null;
  deduction_type_code: string;
  withholding_rate_pct_applied: number;
  assessing_office_name_code: string | null;
  occupation_856: string | null;
  gross_payment_agorot: string;
  tax_withheld_agorot: string;
  bank_withheld_tax_agorot: string;
  vat_reg6a_agorot: string;
  surtax_all_sources_agorot: string;
  surtax_capital_agorot: string;
  year_end_credit_bal_agorot: string;
}

interface MonthlyRow {
  tax_month: number;
  recipients_count: string;
  gross_non_div_agorot: string;
  tax_non_div_agorot: string;
  vat_reg6a_agorot: string;
  gross_div_agorot: string;
  tax_div_agorot: string;
}

interface Form102Row {
  tax_month: number;
  status: string;
  filed_gross_non_div_nis: string | null;
  filed_tax_non_div_nis: string | null;
  filed_vat_reg6a_nis: string | null;
  filed_gross_div_nis: string | null;
  filed_tax_div_nis: string | null;
}

export async function generateForm856(
  client: Client,
  params: Form856GenerateParams
): Promise<Form856GenerateResult> {
  const strict102 = params.strictForm102Check ?? true;

  const tenantRes = await client.query<{
    environment: string;
    vat_id: string;
    company_reg_id: string;
    deductions_file_no: string | null;
    legal_name: string;
    payer_legal_status_856: string | null;
    form856_contact_email: string | null;
    form856_preparer_phone: string | null;
  }>(
    `SELECT environment, vat_id, company_reg_id, deductions_file_no, legal_name,
            payer_legal_status_856, form856_contact_email, form856_preparer_phone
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
  if (!tenant.deductions_file_no || !tenant.deductions_file_no.startsWith('9') || !isValidIlId(tenant.deductions_file_no)) {
    throw new Error(
      `INVALID_DEDUCTIONS_FILE_NO: tenants.deductions_file_no ('${tenant.deductions_file_no ?? ''}') must be a valid 9-digit Israeli deductions file starting with '9'`
    );
  }
  const dedFileId = tenant.deductions_file_no;

  const detailRes = await client.query<DetailRow>(
    `SELECT * FROM ledger.v_form_856_detail($1::smallint)`,
    [params.taxYear]
  );
  const monthlyRes = await client.query<MonthlyRow>(
    `SELECT * FROM ledger.v_form_856_monthly($1::smallint)`,
    [params.taxYear]
  );
  const f102Res = await client.query<Form102Row>(
    `SELECT tax_month, status,
            filed_gross_non_div_nis, filed_tax_non_div_nis, filed_vat_reg6a_nis,
            filed_gross_div_nis, filed_tax_div_nis
       FROM ledger.form102_filings
      WHERE tenant_id = $1 AND filing_kind = 'SUPPLIER_WHT' AND tax_year = $2
      ORDER BY tax_month`,
    [params.tenantId, params.taxYear]
  );

  if (monthlyRes.rows.length !== 12) {
    throw new Error(`v_form_856_monthly returned ${monthlyRes.rows.length} rows, expected 12`);
  }

  const f102ByMonth = new Map<number, Form102Row>();
  let lockedForm102Months = 0;
  for (const row of f102Res.rows) {
    f102ByMonth.set(row.tax_month, row);
    if (row.status === 'LOCKED') lockedForm102Months += 1;
  }

  // Step 1: Build monthly whole-shekel aggregates & enforce strict Form 102 full monthly coverage!
  const monthlyOut = monthlyRes.rows.map((m) => {
    const gNonDivAg = BigInt(m.gross_non_div_agorot);
    const tNonDivAg = BigInt(m.tax_non_div_agorot);
    const v6aAg = BigInt(m.vat_reg6a_agorot);
    const gDivAg = BigInt(m.gross_div_agorot);
    const tDivAg = BigInt(m.tax_div_agorot);
    const gNonDivIls = roundHalfUpDiv(gNonDivAg, 100n);
    const tNonDivIls = roundHalfUpDiv(tNonDivAg, 100n);
    const v6aIls = roundHalfUpDiv(v6aAg, 100n);
    const gDivIls = roundHalfUpDiv(gDivAg, 100n);
    const tDivIls = roundHalfUpDiv(tDivAg, 100n);

    return {
      month: m.tax_month,
      recipientsCount: BigInt(m.recipients_count),
      gNonDivAg,
      tNonDivAg,
      v6aAg,
      gDivAg,
      tDivAg,
      gNonDivIls,
      tNonDivIls,
      v6aIls,
      gDivIls,
      tDivIls,
    };
  });

  // Determine ALL expected months requiring a LOCKED Form 102 row:
  //   - All months (1..12) with withholding-tax ledger activity (or an existing Form 102 row)
  //   - All 12 months (1..12) when requireFull12MonthsLocked is true
  const expectedForm102Months: number[] = [];
  for (const m of monthlyOut) {
    const hasWhtActivity =
      m.recipientsCount > 0n ||
      m.gNonDivAg !== 0n ||
      m.tNonDivAg !== 0n ||
      m.v6aAg !== 0n ||
      m.gDivAg !== 0n ||
      m.tDivAg !== 0n;
    if (params.requireFull12MonthsLocked || hasWhtActivity || f102ByMonth.has(m.month)) {
      expectedForm102Months.push(m.month);
    }
  }

  const missingOrUnlockedForm102Months: number[] = [];
  for (const mon of expectedForm102Months) {
    const f102 = f102ByMonth.get(mon);
    if (!f102 || f102.status !== 'LOCKED') {
      missingOrUnlockedForm102Months.push(mon);
    }
  }

  const overrideAuditReasonRaw = params.overrideAuditReason?.trim() ?? '';
  let unlockedMonthsOverrideUsed = false;

  if (strict102) {
    if (missingOrUnlockedForm102Months.length > 0) {
      if (params.allowUnlockedMonthsOverride === true) {
        if (overrideAuditReasonRaw.length === 0) {
          throw new Error(
            `FORM856_OVERRIDE_AUDIT_REASON_REQUIRED: allowUnlockedMonthsOverride=true requires a non-empty overrideAuditReason (missing/unlocked Form 102 months: ${missingOrUnlockedForm102Months.join(', ')})`
          );
        }
        unlockedMonthsOverrideUsed = true;
        if (params.overrideActorUserId) {
          await client.query(
            `SELECT ledger.append_audit_event($1, 'FORM856_UNLOCKED_FORM102_OVERRIDE', 'form102_filings', $2, $3, NULL, NULL, $4::jsonb)`,
            [
              params.tenantId,
              params.tenantId,
              params.overrideActorUserId,
              JSON.stringify({
                tax_year: params.taxYear,
                expected_months: expectedForm102Months,
                missing_or_unlocked_months: missingOrUnlockedForm102Months,
                override_audit_reason: overrideAuditReasonRaw,
              }),
            ]
          );
        }
      } else {
        const missingLabels = missingOrUnlockedForm102Months
          .map((mon) => `${String(mon).padStart(2, '0')}/${params.taxYear}`)
          .join(', ');
        throw new Error(
          `FORM856_MISSING_LOCKED_FORM102: Strict Form 102 coverage requires LOCKED filings for every expected month; missing or unlocked month(s): [${missingLabels}]`
        );
      }
    }

    // Reconcile every LOCKED Form 102 month against monthly ledger whole-shekel totals!
    for (const m of monthlyOut) {
      const f102 = f102ByMonth.get(m.month);
      if (f102 && f102.status === 'LOCKED') {
        if (
          BigInt(f102.filed_gross_non_div_nis ?? '0') !== m.gNonDivIls ||
          BigInt(f102.filed_tax_non_div_nis ?? '0') !== m.tNonDivIls ||
          BigInt(f102.filed_vat_reg6a_nis ?? '0') !== m.v6aIls ||
          BigInt(f102.filed_gross_div_nis ?? '0') !== m.gDivIls ||
          BigInt(f102.filed_tax_div_nis ?? '0') !== m.tDivIls
        ) {
          throw new Error(
            `FORM102_856_MISMATCH: Month ${m.month} LOCKED Form 102 diverges from withholding_tax_ledger`
          );
        }
      }
    }
  }

  // Only when strictForm102Check is explicitly disabled OR an explicit audited unlocked-months override
  // was authorized (and no months are locked), apportion monthly sums via Largest Remainder to avoid drift.
  if ((!strict102 || unlockedMonthsOverrideUsed) && lockedForm102Months === 0) {
    const sumGNonDivAg = monthlyOut.reduce((a, x) => a + x.gNonDivAg, 0n);
    const sumTNonDivAg = monthlyOut.reduce((a, x) => a + x.tNonDivAg, 0n);
    const sumV6aAg = monthlyOut.reduce((a, x) => a + x.v6aAg, 0n);
    const sumGDivAg = monthlyOut.reduce((a, x) => a + x.gDivAg, 0n);
    const sumTDivAg = monthlyOut.reduce((a, x) => a + x.tDivAg, 0n);

    const gNonDivDist = distributeAgorotToWholeShekels(
      monthlyOut.map((x) => ({ key: String(x.month).padStart(2, '0'), agorot: x.gNonDivAg })),
      roundHalfUpDiv(sumGNonDivAg, 100n)
    );
    const tNonDivDist = distributeAgorotToWholeShekels(
      monthlyOut.map((x) => ({ key: String(x.month).padStart(2, '0'), agorot: x.tNonDivAg })),
      roundHalfUpDiv(sumTNonDivAg, 100n)
    );
    const v6aDist = distributeAgorotToWholeShekels(
      monthlyOut.map((x) => ({ key: String(x.month).padStart(2, '0'), agorot: x.v6aAg })),
      roundHalfUpDiv(sumV6aAg, 100n)
    );
    const gDivDist = distributeAgorotToWholeShekels(
      monthlyOut.map((x) => ({ key: String(x.month).padStart(2, '0'), agorot: x.gDivAg })),
      roundHalfUpDiv(sumGDivAg, 100n)
    );
    const tDivDist = distributeAgorotToWholeShekels(
      monthlyOut.map((x) => ({ key: String(x.month).padStart(2, '0'), agorot: x.tDivAg })),
      roundHalfUpDiv(sumTDivAg, 100n)
    );

    for (let i = 0; i < 12; i++) {
      monthlyOut[i]!.gNonDivIls = gNonDivDist[i]!;
      monthlyOut[i]!.tNonDivIls = tNonDivDist[i]!;
      monthlyOut[i]!.v6aIls = v6aDist[i]!;
      monthlyOut[i]!.gDivIls = gDivDist[i]!;
      monthlyOut[i]!.tDivIls = tDivDist[i]!;
    }
  }

  // Canonical annual targets from SUM(80) == SUM(102)
  const targetGrossIls = monthlyOut.reduce((a, x) => a + x.gNonDivIls + x.gDivIls, 0n);
  const targetTaxIls = monthlyOut.reduce((a, x) => a + x.tNonDivIls + x.tDivIls, 0n);
  const targetVat6aIls = monthlyOut.reduce((a, x) => a + x.v6aIls, 0n);

  // Step 2: Apportion annual targets across Record 60 rows using deterministic Largest Remainder!
  //   - Rows with deduction_type_code = '08' AND bank_withheld_tax_agorot > 0 are bank-withheld Sec 170
  //     transfers excluded from Form 102 / Record 80 by v_form_856_monthly(); their Record 70 field 9a
  //     is sourced strictly from d.bank_withheld_tax_agorot (rounded to whole shekels)!
  //   - All Form-102-covered rows apportion via Hamilton Largest Remainder so SUM(60) === 70 === SUM(80) === SUM(102)!
  const details = detailRes.rows;
  // BH-85: field 6 for a code other than 07 / 08 comes from the supplier's two ids (pick856RecipientTaxId). The view
  // gives COALESCE(income_tax_file_no, vat_id, '000000000'): a zero or invalid file number would hide a valid vat_id.
  const supplierIds = new Map<string, { income_tax_file_no: string | null; vat_id: string | null }>();
  if (details.length > 0) {
    const idRes = await client.query<{ id: string; income_tax_file_no: string | null; vat_id: string | null }>(
      `SELECT id, income_tax_file_no, vat_id FROM ledger.suppliers WHERE tenant_id = $1 AND id = ANY($2::uuid[])`,
      [params.tenantId, [...new Set(details.map((d) => d.supplier_id))]]
    );
    for (const r of idRes.rows) supplierIds.set(r.id, { income_tax_file_no: r.income_tax_file_no, vat_id: r.vat_id });
  }
  const isBankWithheld08 = details.map(
    (d) => d.deduction_type_code === '08' && BigInt(d.bank_withheld_tax_agorot) > 0n
  );
  const detailKeys = details.map(
    (d, i) => `${d.form856_supplier_num}|${d.deduction_type_code}|${String(d.withholding_rate_pct_applied).padStart(2, '0')}|${i}`
  );

  const f102Indices: number[] = [];
  for (let i = 0; i < details.length; i++) {
    if (!isBankWithheld08[i]) f102Indices.push(i);
  }

  const gross60Ils: bigint[] = new Array(details.length).fill(0n);
  const tax60Ils: bigint[] = new Array(details.length).fill(0n);
  const vat6a60Ils: bigint[] = new Array(details.length).fill(0n);

  const f102GrossDist = distributeAgorotToWholeShekels(
    f102Indices.map((idx) => ({ key: detailKeys[idx]!, agorot: BigInt(details[idx]!.gross_payment_agorot) })),
    targetGrossIls
  );
  const f102TaxDist = distributeAgorotToWholeShekels(
    f102Indices.map((idx) => ({ key: detailKeys[idx]!, agorot: BigInt(details[idx]!.tax_withheld_agorot) })),
    targetTaxIls
  );
  const f102Vat6aDist = distributeAgorotToWholeShekels(
    f102Indices.map((idx) => ({ key: detailKeys[idx]!, agorot: BigInt(details[idx]!.vat_reg6a_agorot) })),
    targetVat6aIls
  );

  for (let pos = 0; pos < f102Indices.length; pos++) {
    const idx = f102Indices[pos]!;
    gross60Ils[idx] = f102GrossDist[pos]!;
    tax60Ils[idx] = f102TaxDist[pos]!;
    vat6a60Ils[idx] = f102Vat6aDist[pos]!;
  }

  let bank08ExtraGrossIls = 0n;
  for (let i = 0; i < details.length; i++) {
    if (isBankWithheld08[i]) {
      const d = details[i]!;
      const gIls = roundHalfUpDiv(BigInt(d.gross_payment_agorot), 100n);
      gross60Ils[i] = gIls;
      // Bank withheld under Sec 170 (reported in Record 70 field 9a from bank_withheld_tax_agorot), NOT payer Form 102
      tax60Ils[i] = 0n;
      vat6a60Ils[i] = roundHalfUpDiv(BigInt(d.vat_reg6a_agorot), 100n);
      bank08ExtraGrossIls += gIls;
    }
  }

  const totalRec70GrossIls = targetGrossIls + bank08ExtraGrossIls;

  const chunks: Buffer[] = [];
  const uniqueSuppliers = new Set<string>();
  const record60Rows: Form856Record60Entry[] = [];
  let sumYearEndBalIls = 0n;
  let sumForeign08GrossIls = 0n;
  let sumForeign08TaxIls = 0n;

  // --- Emit Record 60 rows (216 bytes + CRLF = 218 bytes each) ---
  for (let i = 0; i < details.length; i++) {
    const d = details[i]!;
    uniqueSuppliers.add(d.supplier_id);

    // BH-50: field 6 (999999999) follows the deduction code (07 / 08 only); field 8 (UPPERCASE Latin name) follows
    // the residency of field 4 (3 / 5) or the foreign code. A foreign resident paid under another code carries its own
    // valid Israeli tax id (the view gives income_tax_file_no, else vat_id); with none, refuse (fail closed).
    const isForeignCode = d.deduction_type_code === '07' || d.deduction_type_code === '08';
    const isForeignResident = d.residency_code_856 === '3' || d.residency_code_856 === '5';
    const latinName = isForeignCode || isForeignResident;
    // BH-85: every other code takes the supplier's valid income_tax_file_no, else its valid vat_id, else refuses.
    const ids = supplierIds.get(d.supplier_id);
    const pickedTaxId = isForeignCode ? null : pick856RecipientTaxId(ids?.income_tax_file_no, ids?.vat_id);
    const taxId9 = isForeignCode ? '999999999' : (pickedTaxId ?? (d.recipient_tax_id ?? '').trim());
    if (!isForeignCode && isForeignResident && pickedTaxId === null) {
      throw new Error(
        `FORM856_FOREIGN_RECIPIENT_TAX_ID_REQUIRED: supplier ${d.supplier_id} (record 60 field 4 = ${d.residency_code_856}, foreign resident) has withholding under deduction code ${d.deduction_type_code}; field 6 needs its valid Israeli tax id (income_tax_file_no or vat_id), got '${taxId9}'. The constant 999999999 is only for codes 07 and 08`
      );
    }
    if (!isForeignCode && pickedTaxId === null) {
      throw new Error(
        `FORM856_RECIPIENT_TAX_ID_REQUIRED: supplier ${d.supplier_id} (supplier number ${d.form856_supplier_num}, record 60 field 4 = ${d.residency_code_856}) has withholding under deduction code ${d.deduction_type_code}; field 6 needs a valid 9-digit id with a check digit, and neither its income_tax_file_no nor its vat_id is one (spec 03 §2.2 field 6). The constant 999999999 is only for codes 07 and 08`
      );
    }
    // BH-112 (spec 03 §2.2 fields 4, 6, 8; §2.5 codes 07 / 08): a section 170 payment is to a foreign resident. A record
    // with code 07 / 08 and field 4 other than 3 / 5 is rejected by validateForm856, so it never leaves the generator.
    if (!RESIDENCY_CODES_856.has(d.residency_code_856)) {
      throw new Error(
        `FORM856_RESIDENCY_CODE_INVALID: supplier ${d.supplier_id} (supplier number ${d.form856_supplier_num}) has record 60 field 4 = '${d.residency_code_856}'; spec 03 §2.2 field 4 allows 0, 2, 3 or 5`
      );
    }
    if (isForeignCode && !FOREIGN_RESIDENCY_856.has(d.residency_code_856)) {
      throw new Error(
        `FORM856_FOREIGN_CODE_RESIDENCY: supplier ${d.supplier_id} (supplier number ${d.form856_supplier_num}) has withholding under deduction code ${d.deduction_type_code} (section 170, payment to a foreign resident) but record 60 field 4 = ${d.residency_code_856}; codes 07 and 08 need field 4 = 3 (foreign resident) or 5 (international company) with its upper-case Latin name (spec 03 §2.2 fields 4, 6, 8). Correct the supplier's residency or the deduction code`
      );
    }
    const grossIls = gross60Ils[i]!;
    const taxIls = tax60Ils[i]!;
    const vat6aIls = vat6a60Ils[i]!;
    const yearEndBalIls = roundHalfUpDiv(BigInt(d.year_end_credit_bal_agorot), 100n);
    let surtaxAllIls = roundHalfUpDiv(BigInt(d.surtax_all_sources_agorot), 100n);
    let surtaxCapIls = roundHalfUpDiv(BigInt(d.surtax_capital_agorot), 100n);
    // Prevent 1-shekel independent HALF_UP rounding overflow against Hamilton-rounded taxIls
    const absTaxIls = taxIls < 0n ? -taxIls : taxIls;
    const absSAll = surtaxAllIls < 0n ? -surtaxAllIls : surtaxAllIls;
    const absSCap = surtaxCapIls < 0n ? -surtaxCapIls : surtaxCapIls;
    if (absSAll + absSCap > absTaxIls) {
      const overflow = absSAll + absSCap - absTaxIls;
      const trimCap = overflow <= absSCap ? overflow : absSCap;
      surtaxCapIls = surtaxCapIls < 0n ? surtaxCapIls + trimCap : surtaxCapIls - trimCap;
      const remOverflow = overflow - trimCap;
      if (remOverflow > 0n) {
        surtaxAllIls = surtaxAllIls < 0n ? surtaxAllIls + remOverflow : surtaxAllIls - remOverflow;
      }
    }

    const bankTaxAg = BigInt(d.bank_withheld_tax_agorot);
    const bankTaxIls = roundHalfUpDiv(bankTaxAg, 100n);

    sumYearEndBalIls += yearEndBalIls;
    if (d.deduction_type_code === '08') {
      sumForeign08GrossIls += grossIls;
      // Record 70 field 9a (foreign bank-withheld sec 170 tax): source from d.bank_withheld_tax_agorot!
      // Fallback to taxIls only when bank_withheld_tax_agorot is 0 and payer-withheld taxIls was recorded on code 08.
      sumForeign08TaxIls += bankTaxAg !== 0n ? bankTaxIls : taxIls;
    }

    const recipientAddress = [d.street_and_house?.trim(), d.city?.trim()].filter(Boolean).join(', ');
    record60Rows.push({
      supplierId: d.supplier_id,
      recipientTaxId: taxId9,
      recipientName: latinName ? (d.latin_name_856 ?? d.recipient_name) : d.recipient_name,
      recipientAddress,
      deductionCode856: d.deduction_type_code,
      withholdingRatePct: d.withholding_rate_pct_applied,
      grossIls,
      taxWithheldIls: taxIls,
      bankWithheldTaxIls: bankTaxIls,
      vatReg6aIls: vat6aIls,
      yearEndCreditBalIls: yearEndBalIls,
      surtaxAllSources17aIls: surtaxAllIls,
      surtaxCapital17bIls: surtaxCapIls,
    });

    const nameBuf = latinName
      ? fmt856ForeignLatin(d.latin_name_856 ?? d.recipient_name, 22)
      : fmt856ResidentText(d.recipient_name, 22);
    // BH-112: field 8 is never blank (validateForm856 rejects a blank name); a Latin name of only spaces is no name
    if (nameBuf.every((b) => b === 0x20)) {
      throw new Error(
        `FORM856_RECIPIENT_NAME_REQUIRED: supplier ${d.supplier_id} (supplier number ${d.form856_supplier_num}, record 60 field 4 = ${d.residency_code_856}, deduction code ${d.deduction_type_code}) has no name for record 60 field 8${latinName ? ' (upper-case Latin letters A-Z: set suppliers.latin_name_856)' : ''}`
      );
    }
    // BH-64: the same residency / code test as the name. BH-86: a resident's text keeps its Hebrew bytes; its Latin
    // letters are written in upper case too (spec 03 §2.1).
    const textField = (v: string | null | undefined, len: number): Buffer =>
      latinName ? fmt856ForeignText(v, len) : fmt856ResidentText(v, len);

    const rec60 = Buffer.concat([
      fmtNum(dedFileId, 9),                           // [1..9]    1  deductions_file_id
      fmtNum('96', 2),                                // [10..11]  2  report_code
      fmtNum(params.taxYear, 4),                      // [12..15]  3  tax_year
      fmtNum(d.residency_code_856, 1),                // [16]      4  residency
      fmtNum(d.entity_type_856, 1),                   // [17]      5  entity_type
      fmtNum(taxId9, 9),                              // [18..26]  6  recipient_tax_id (999999999 for 07/08)
      fmtNum(d.form856_supplier_num, 14),             // [27..40]  7  supplier_account_num
      nameBuf,                                        // [41..62]  8  recipient_name (UPPERCASE Latin for 3/5, 07/08)
      textField(d.street_and_house, 21),              // [63..83]  9  street_address (A-Z upper case for 3/5, 07/08)
      textField(d.city, 13),                          // [84..96]  10 city (A-Z upper case for 3/5, 07/08)
      fmt856Int(grossIls, 11),                        // [97..107] 11 gross_payments_inc_vat
      fmt856Int(taxIls, 9),                           // [108..116] 12 income_tax_withheld
      fmt856Int(vat6aIls, 8),                         // [117..124] 13 vat_paid_reg6a
      fmt856Int(yearEndBalIls, 8),                    // [125..132] 14 year_end_credit_balance
      fmtNum(d.withholding_rate_pct_applied, 2),      // [133..134] 15 withholding_rate_pct
      textField(d.assessing_office_name_code, 12),    // [135..146] 16 assessing_office_name_code
      textField(d.occupation_856, 14),                // [147..160] 17 recipient_occupation
      fmt856Int(surtaxAllIls, 10),                    // [161..170] 17א surtax_all_sources (2025+)
      fmt856Int(surtaxCapIls, 10),                    // [171..180] 17ב surtax_capital_sources (2025+)
      fmtAlpha('', 32),                               // [181..212] 18 filler (32 spaces)
      fmtNum(d.deduction_type_code, 2),               // [213..214] 19 deduction_type_code
      fmtNum('60', 2),                                // [215..216] 20 record_type
    ]);
    assert216('60', rec60);
    chunks.push(rec60, CRLF);
  }

  // --- Emit Record 70 (Payer Control — 216 bytes + CRLF = 218 bytes) ---
  const checkWordBuf = encodeIso88598('בדיקה');
  if (checkWordBuf.length !== 5) {
    throw new Error('ISO-8859-8 check word "בדיקה" must be exactly 5 bytes');
  }
  // BH-20: record 70 fields 7, 9b and 16 come from the explicit parameter, else from the tenant settings
  // (tenants.payer_legal_status_856, form856_preparer_phone, form856_contact_email; migration 0006). Never a
  // placeholder: field 16 is the address that receives SHAAM's error feedback, so a missing value refuses.
  const nonBlank = (v: string | null | undefined): string | null =>
    v === null || v === undefined || v.trim() === '' ? null : v.trim();
  const contactEmail = nonBlank(params.contactEmail) ?? nonBlank(tenant.form856_contact_email);
  if (contactEmail === null) {
    throw new Error(
      'FORM856_CONTACT_EMAIL_REQUIRED: record 70 field 16 (contact e-mail for SHAAM feedback) is empty; set tenants.form856_contact_email or pass contactEmail'
    );
  }
  const preparerPhone = nonBlank(params.preparerPhone) ?? nonBlank(tenant.form856_preparer_phone);
  if (preparerPhone === null) {
    throw new Error(
      'FORM856_PREPARER_PHONE_REQUIRED: record 70 field 9b (preparer phone) is empty; set tenants.form856_preparer_phone or pass preparerPhone'
    );
  }
  const payerLegalStatus = nonBlank(params.payerLegalStatus) ?? nonBlank(tenant.payer_legal_status_856);
  if (payerLegalStatus === null || !/^[1-5]$/.test(payerLegalStatus)) {
    throw new Error(
      `FORM856_PAYER_LEGAL_STATUS_REQUIRED: record 70 field 7 (payer legal status 1-5) is '${payerLegalStatus ?? ''}'; set tenants.payer_legal_status_856 or pass payerLegalStatus`
    );
  }
  // BH-113: a value that does not fit is refused, never changed (no digit stripping, no padding, no cut)
  if (!FORM856_PHONE_RE.test(preparerPhone)) {
    throw new Error(
      `FORM856_PREPARER_PHONE_INVALID: record 70 field 9b (preparer phone) must be exactly 10 digits with no other character (spec 03 §2.3 field 9b, e.g. 0312345678); got ${preparerPhone.length} characters`
    );
  }
  if (contactEmail.length > 50 || !FORM856_EMAIL_RE.test(contactEmail)) {
    throw new Error(
      `FORM856_CONTACT_EMAIL_INVALID: record 70 field 16 (the address that receives SHAAM's feedback) must be an e-mail address of at most 50 printable ASCII characters with one '@' and no space (spec 03 §2.3 field 16); got ${contactEmail.length} characters`
    );
  }
  const emailAscii = contactEmail.toUpperCase();
  const phoneDigits = preparerPhone;

  const rec70 = Buffer.concat([
    fmtNum(dedFileId, 9),                             // [1..9]     1  deductions_file_id
    fmtNum('96', 2),                                  // [10..11]   2  report_code
    fmtNum(params.taxYear, 4),                        // [12..15]   3  tax_year
    fmtAlpha('', 3),                                  // [16..18]   4  filler_1
    fmtAlpha('', 1),                                  // [19]       5  filler_2
    fmtNum(params.hasSupplementaryReport ? '2' : '0', 1), // [20]   6  has_supplementary_report
    fmtNum(payerLegalStatus, 1),                      // [21]       7  payer_legal_status
    fmtNum(tenant.company_reg_id, 9),                 // [22..30]   8  payer_tax_file_id
    fmt856Int(sumForeign08GrossIls, 12),              // [31..42]   9  foreign_bank_gross_total (08)
    fmt856Int(sumForeign08TaxIls, 10),                // [43..52]   9א foreign_bank_tax_total (08)
    fmt856Int(sumYearEndBalIls, 11),                  // [53..63]   9א1 total_year_end_balances
    fmtNum(phoneDigits, 10),                          // [64..73]   9ב preparer_phone
    fmtAlpha('', 28),                                 // [74..101]  9ב1 filler_3
    fmt856Int(totalRec70GrossIls, 12),                // [102..113] 10 total_gross_payments
    fmt856Int(targetTaxIls, 10),                      // [114..123] 11 total_tax_withheld
    fmt856Int(targetVat6aIls, 9),                     // [124..132] 12 total_vat_reg6a
    fmtNum('000000000', 9),                           // [133..141] 13 NUMERIC FILLER (9 zeroes!)
    fmtNum(uniqueSuppliers.size, 6),                  // [142..147] 14 total_recipients_count
    fmtNum(details.length, 6),                        // [148..153] 15 total_detail_records (60)
    fmtAlpha(emailAscii, 50),                         // [154..203] 16 contact_email
    checkWordBuf,                                     // [204..208] 17 Hebrew check word "בדיקה"
    fmtAlpha('', 6),                                  // [209..214] 18 filler_4
    fmtNum('70', 2),                                  // [215..216] 19 record_type
  ]);
  assert216('70', rec70);
  chunks.push(rec70, CRLF);

  // --- Emit 12 Mandatory Record 80 rows (01..12, 216 bytes + CRLF = 218 bytes each) ---
  for (const m of monthlyOut) {
    const rec80 = Buffer.concat([
      fmtNum(dedFileId, 9),                           // [1..9]     1  deductions_file_id
      fmtNum('96', 2),                                // [10..11]   2  report_code
      fmtNum(params.taxYear, 4),                      // [12..15]   3  tax_year
      fmtNum(m.month, 2),                             // [16..17]   5  month (01..12)
      fmtNum(m.recipientsCount, 6),                   // [18..23]   6  monthly_recipients_count
      fmt856Int(m.gNonDivIls, 12),                    // [24..35]   7  monthly_gross_non_dividend
      fmt856Int(m.tNonDivIls, 12),                    // [36..47]   8  monthly_tax_non_dividend
      fmt856Int(m.v6aIls, 12),                        // [48..59]   9  monthly_vat_reg6a
      fmt856Int(m.gDivIls, 12),                       // [60..71]   10 monthly_gross_dividend
      fmt856Int(m.tDivIls, 12),                       // [72..83]   11 monthly_tax_dividend
      fmtAlpha('', 131),                              // [84..214]  12 filler (131 spaces)
      fmtNum('80', 2),                                // [215..216] 13 record_type
    ]);
    assert216('80', rec80);
    chunks.push(rec80, CRLF);
  }

  return {
    fileName: `A856.${String(params.taxYear).slice(-3)}`,
    content: Buffer.concat(chunks),
    stats: {
      taxYear: params.taxYear,
      deductionsFileId: dedFileId,
      detailRecordCount: details.length,
      uniqueRecipientCount: uniqueSuppliers.size,
      monthlyRecordCount: 12,
      totalGrossIls: totalRec70GrossIls,
      totalTaxWithheldIls: targetTaxIls,
      totalVatReg6aIls: targetVat6aIls,
      totalYearEndBalanceIls: sumYearEndBalIls,
      foreignBank08GrossIls: sumForeign08GrossIls,
      foreignBank08TaxIls: sumForeign08TaxIls,
      lockedForm102Months,
      expectedForm102Months,
      missingOrUnlockedForm102Months,
      unlockedMonthsOverrideUsed,
      overrideAuditReason: unlockedMonthsOverrideUsed ? overrideAuditReasonRaw : null,
    },
    record60Rows,
  };
}

// ============================================================================
// Pre-Flight Byte-Exact Validator (218-byte CRLF, "בדיקה", 12x80, SUM(60)=70=SUM(80))
// ============================================================================

export function validateForm856(buf: Buffer): Form856ValidationReport {
  const errors: string[] = [];

  if (buf.length === 0) {
    errors.push('Form 856 file is empty');
  }
  if (buf.length % 218 !== 0) {
    errors.push(`Form 856 file size ${buf.length} is not a multiple of 218 bytes`);
  }

  const totalLines = Math.floor(buf.length / 218);
  // BH-86 (spec 03 §2.1): an alphanumeric field holds no lower-case Latin letter (0x61-0x7A); Hebrew bytes are not checked
  const checkUpperLatin = (rec: Buffer, lineNo: number, recType: string, field: string, from: number, to: number): void => {
    const bytes = rec.subarray(from, to);
    if (bytes.some((b) => b >= 0x61 && b <= 0x7a)) {
      errors.push(
        `Line ${lineNo} (${recType}): field ${field} cols ${from + 1}-${to} must write Latin letters in upper case A-Z (spec 03 §2.1), got '${decodeIso88598(bytes).trim()}'`
      );
    }
  };
  let count60 = 0;
  let count70 = 0;
  let count80 = 0;

  let fileDedId = '';
  let fileYear = '';
  let sum60Gross = 0n;
  let sum60Tax = 0n;
  let sum60Vat6a = 0n;
  let sum60YearEndBal = 0n;
  let sum60Foreign08Gross = 0n;
  let sum60Foreign08Tax = 0n;
  let sum60Foreign08BankOnlyGross = 0n;
  let totalSurtax17aIls = 0n;
  let totalSurtax17bIls = 0n;
  let rec70Gross = 0n;
  let rec70Tax = 0n;
  let rec70Vat6a = 0n;
  let rec70YearEndBal = 0n;
  let rec70Foreign08Gross = 0n;
  let rec70Foreign08Tax = 0n;
  let rec70DetailCnt = 0;
  let sum80Gross = 0n;
  let sum80Tax = 0n;
  let sum80Vat6a = 0n;
  const monthsSeen = new Set<number>();

  for (let i = 0; i < totalLines; i++) {
    const rec = buf.subarray(i * 218, (i + 1) * 218);
    const lineNo = i + 1;

    if (rec[216] !== 0x0d || rec[217] !== 0x0a) {
      errors.push(`Line ${lineNo}: missing CRLF terminator at bytes 217-218`);
    }
    if (rec.includes(0x00)) {
      errors.push(`Line ${lineNo}: contains forbidden NULL byte (0x00)`);
    }

    const dedId = rec.subarray(0, 9).toString('ascii');
    const reportCode = rec.subarray(9, 11).toString('ascii');
    const year = rec.subarray(11, 15).toString('ascii');
    const recType = rec.subarray(214, 216).toString('ascii');

    if (lineNo === 1) {
      fileDedId = dedId;
      fileYear = year;
      if (!dedId.startsWith('9') || !isValidIlId(dedId)) {
        errors.push(`Line 1: invalid deductions file ID '${dedId}'`);
      }
    } else {
      if (dedId !== fileDedId) errors.push(`Line ${lineNo}: deductions file ID '${dedId}' != '${fileDedId}'`);
      if (year !== fileYear) errors.push(`Line ${lineNo}: tax year '${year}' != '${fileYear}'`);
    }
    if (reportCode !== '96') {
      errors.push(`Line ${lineNo}: report_code='${reportCode}', expected '96'`);
    }

    if (recType === '60') {
      count60 += 1;
      const taxId = rec.subarray(17, 26).toString('ascii');
      const nameRaw = decodeIso88598(rec.subarray(40, 62)).trim();
      const dedCode = rec.subarray(212, 214).toString('ascii');
      const gross = parse856Int(rec.subarray(96, 107).toString('ascii'));
      const tax = parse856Int(rec.subarray(107, 116).toString('ascii'));
      const vat6a = parse856Int(rec.subarray(116, 124).toString('ascii'));
      const yrBal = parse856Int(rec.subarray(124, 132).toString('ascii'));

      // Record 60 cols 161..170 (17א surtax all sources) & 171..180 (17ב surtax capital)
      const surtax17aRaw = rec.subarray(160, 170).toString('ascii');
      const surtax17bRaw = rec.subarray(170, 180).toString('ascii');
      let surtax17a = 0n;
      let surtax17b = 0n;
      let surtaxNumericOk = true;
      if (!/^-?[0-9]+$/.test(surtax17aRaw.trim())) {
        errors.push(`Line ${lineNo} (60): cols 161-170 (17א surtax) must be numeric, got '${surtax17aRaw}'`);
        surtaxNumericOk = false;
      } else {
        surtax17a = parse856Int(surtax17aRaw);
      }
      if (!/^-?[0-9]+$/.test(surtax17bRaw.trim())) {
        errors.push(`Line ${lineNo} (60): cols 171-180 (17ב surtax) must be numeric, got '${surtax17bRaw}'`);
        surtaxNumericOk = false;
      } else {
        surtax17b = parse856Int(surtax17bRaw);
      }
      if (surtaxNumericOk) {
        const absTax = tax < 0n ? -tax : tax;
        const absS17a = surtax17a < 0n ? -surtax17a : surtax17a;
        const absS17b = surtax17b < 0n ? -surtax17b : surtax17b;
        const signMismatch =
          (tax >= 0n && (surtax17a < 0n || surtax17b < 0n)) ||
          (tax < 0n && (surtax17a > 0n || surtax17b > 0n));
        if (signMismatch || absS17a + absS17b > absTax) {
          errors.push(
            `Line ${lineNo} (60): surtax 17a (${surtax17a}) + 17b (${surtax17b}) exceeds tax_withheld (${tax})`
          );
        }
        totalSurtax17aIls += surtax17a;
        totalSurtax17bIls += surtax17b;
      }

      // Spec 03 §2.2 record 60 field 4 (col 16): '0' is an Israeli resident only. The foreign tax id constant
      // (field 6 = 999999999) or a foreign deduction code (field 19 = 07/08) marks a foreign resident ('3' or '5').
      const residency = rec.subarray(15, 16).toString('ascii');
      // BH-112 (spec 03 §2.2 field 4): 0, 2, 3 or 5
      if (!RESIDENCY_CODES_856.has(residency)) {
        errors.push(`Line ${lineNo} (60): field 4 residency code '${residency}' is not 0, 2, 3 or 5`);
      }
      // BH-112 (spec 03 §2.2 field 8): the name is never blank
      if (rec.subarray(40, 62).every((b) => b === 0x20)) {
        errors.push(`Line ${lineNo} (60): field 8 (recipient name, cols 41-62) is blank`);
      }
      // BH-112: codes 07 / 08 (section 170) are for a foreign resident: field 4 = 3 or 5 (a PA resident, 2, has its own code)
      if ((dedCode === '07' || dedCode === '08') && residency === '2') {
        errors.push(
          `Line ${lineNo} (60): residency code '2' (PA resident) with foreign code ${dedCode}; a foreign resident is '3' (or '5' for an international company)`
        );
      }
      if ((taxId === '999999999' || dedCode === '07' || dedCode === '08') && residency === '0') {
        errors.push(
          `Line ${lineNo} (60): residency code '0' (Israeli resident) with ${
            dedCode === '07' || dedCode === '08' ? `foreign code ${dedCode}` : `foreign tax id '${taxId}'`
          }; a foreign resident is '3' (or '5' for an international company)`
        );
      }

      if (dedCode === '07' || dedCode === '08') {
        if (taxId !== '999999999') {
          errors.push(`Line ${lineNo} (60): foreign code ${dedCode} requires taxId='999999999', got '${taxId}'`);
        }
        if (/[\u05d0-\u05ea a-z]/.test(nameRaw.replace(/ /g, ''))) {
          errors.push(`Line ${lineNo} (60): foreign code ${dedCode} name must be UPPERCASE Latin, got '${nameRaw}'`);
        }
      } else if (!isValid856RecipientTaxId(taxId)) {
        // BH-50 (spec 03 §2.2 field 6): 9 digits with a check digit; 000000000 is no id; 999999999 only for 07/08.
        // BH-85: the same id test as the generator (isValid856RecipientTaxId).
        errors.push(
          `Line ${lineNo} (60): field 6 recipient tax id '${taxId}' is not a valid 9-digit id with a check digit (999999999 only for codes 07/08)`
        );
      }

      // BH-50 (spec 03 §2.1, §2.2 field 4): a foreign resident (3) or international company (5) carries its name in
      // upper-case Latin letters A-Z only (bytes 41-62, spaces as padding).
      if (residency === '3' || residency === '5') {
        const nameBytes = rec.subarray(40, 62);
        if (!nameBytes.every((b) => b === 0x20 || (b >= 0x41 && b <= 0x5a))) {
          errors.push(
            `Line ${lineNo} (60): residency '${residency}' (foreign resident) name must be upper-case Latin A-Z and space only, got '${nameRaw}'`
          );
        }
      }

      // BH-64 (spec 03 §2.1): the other text fields of a foreign recipient record (same test as the generator: field
      // 4 = 3 / 5 or code 07 / 08) carry no lower-case Latin letter. Digits, punctuation and Hebrew are not checked here.
      // BH-86 (spec 03 §2.1): a resident record has no lower-case Latin letter in its name and text fields either, and
      // no record 60 has one in its filler. A foreign record keeps the BH-50 / BH-64 checks (no field is counted twice).
      const foreignRecord = residency === '3' || residency === '5' || dedCode === '07' || dedCode === '08';
      for (const [field, from, to] of foreignRecord
        ? RECORD60_ALWAYS_TEXT_FIELDS
        : [...RECORD60_RESIDENT_TEXT_FIELDS, ...RECORD60_ALWAYS_TEXT_FIELDS]) {
        checkUpperLatin(rec, lineNo, '60', field, from, to);
      }
      if (residency === '3' || residency === '5' || dedCode === '07' || dedCode === '08') {
        for (const [field, from, to] of RECORD60_FOREIGN_TEXT_FIELDS) {
          const bytes = rec.subarray(from, to);
          if (bytes.some((b) => b >= 0x61 && b <= 0x7a)) {
            errors.push(
              `Line ${lineNo} (60): foreign recipient (residency '${residency}', code ${dedCode}) field ${field} cols ${from + 1}-${to} must write Latin letters in upper case A-Z, got '${decodeIso88598(bytes).trim()}'`
            );
          }
        }
      }

      sum60Gross += gross;
      sum60Tax += tax;
      sum60Vat6a += vat6a;
      sum60YearEndBal += yrBal;
      if (dedCode === '08') {
        sum60Foreign08Gross += gross;
        sum60Foreign08Tax += tax;
        if (tax === 0n) {
          sum60Foreign08BankOnlyGross += gross;
        }
      }
    } else if (recType === '70') {
      count70 += 1;
      rec70Foreign08Gross = parse856Int(rec.subarray(30, 42).toString('ascii'));
      rec70Foreign08Tax = parse856Int(rec.subarray(42, 52).toString('ascii'));
      rec70YearEndBal = parse856Int(rec.subarray(52, 63).toString('ascii'));
      rec70Gross = parse856Int(rec.subarray(101, 113).toString('ascii'));
      rec70Tax = parse856Int(rec.subarray(113, 123).toString('ascii'));
      rec70Vat6a = parse856Int(rec.subarray(123, 132).toString('ascii'));
      const numFiller = rec.subarray(132, 141).toString('ascii');
      rec70DetailCnt = Number(rec.subarray(147, 153).toString('ascii'));
      const checkWord = decodeIso88598(rec.subarray(203, 208));

      if (numFiller !== '000000000') {
        errors.push(`Line ${lineNo} (70): cols 133-141 numeric filler must be '000000000', got '${numFiller}'`);
      }
      for (const [field, from, to] of RECORD70_TEXT_FIELDS) checkUpperLatin(rec, lineNo, '70', field, from, to);
      if (checkWord !== 'בדיקה') {
        errors.push(`Line ${lineNo} (70): cols 204-208 check word must be 'בדיקה', got '${checkWord}'`);
      }
    } else if (recType === '80') {
      count80 += 1;
      const mon = Number(rec.subarray(15, 17).toString('ascii'));
      if (mon < 1 || mon > 12 || monthsSeen.has(mon)) {
        errors.push(`Line ${lineNo} (80): invalid or duplicate month ${mon}`);
      } else {
        monthsSeen.add(mon);
      }
      const gNonDiv = parse856Int(rec.subarray(23, 35).toString('ascii'));
      const tNonDiv = parse856Int(rec.subarray(35, 47).toString('ascii'));
      const v6a = parse856Int(rec.subarray(47, 59).toString('ascii'));
      const gDiv = parse856Int(rec.subarray(59, 71).toString('ascii'));
      const tDiv = parse856Int(rec.subarray(71, 83).toString('ascii'));
      for (const [field, from, to] of RECORD80_TEXT_FIELDS) checkUpperLatin(rec, lineNo, '80', field, from, to);
      sum80Gross += gNonDiv + gDiv;
      sum80Tax += tNonDiv + tDiv;
      sum80Vat6a += v6a;
    } else {
      errors.push(`Line ${lineNo}: unknown record type '${recType}' at cols 215-216`);
    }
  }

  if (count70 !== 1) errors.push(`Expected exactly 1 record 70, found ${count70}`);
  if (count80 !== 12 || monthsSeen.size !== 12) {
    errors.push(`Expected exactly 12 monthly record 80 rows (01..12), found ${count80} (${monthsSeen.size} unique months)`);
  }
  if (rec70DetailCnt !== count60) {
    errors.push(`Record 70 detail count (${rec70DetailCnt}) != actual record 60 count (${count60})`);
  }

  // Exact cross-record reconciliation: SUM(60) === 70 === SUM(80)
  // (Bank-withheld Sec 170 code '08' rows with payer tax=0 are excluded from Form 102 / Record 80)
  const gross80MatchesDirect = sum80Gross === rec70Gross;
  const gross80MatchesExclBank08 =
    sum60Foreign08BankOnlyGross > 0n && sum80Gross === rec70Gross - sum60Foreign08BankOnlyGross;
  if (sum60Gross !== rec70Gross || (!gross80MatchesDirect && !gross80MatchesExclBank08)) {
    errors.push(`Gross mismatch: SUM(60)=${sum60Gross}, 70=${rec70Gross}, SUM(80)=${sum80Gross}`);
  }
  if (sum60Tax !== rec70Tax || sum80Tax !== rec70Tax) {
    errors.push(`Tax withheld mismatch: SUM(60)=${sum60Tax}, 70=${rec70Tax}, SUM(80)=${sum80Tax}`);
  }
  if (sum60Vat6a !== rec70Vat6a || sum80Vat6a !== rec70Vat6a) {
    errors.push(`VAT Reg 6A mismatch: SUM(60)=${sum60Vat6a}, 70=${rec70Vat6a}, SUM(80)=${sum80Vat6a}`);
  }
  if (sum60YearEndBal !== rec70YearEndBal) {
    errors.push(`Year-end balance mismatch: SUM(60)=${sum60YearEndBal}, 70=${rec70YearEndBal}`);
  }
  if (sum60Foreign08Gross !== rec70Foreign08Gross) {
    errors.push(
      `Foreign bank (08) gross mismatch: SUM(60)=${sum60Foreign08Gross} != 70=${rec70Foreign08Gross}`
    );
  }
  if (sum60Foreign08BankOnlyGross === 0n) {
    if (sum60Foreign08Tax !== rec70Foreign08Tax) {
      errors.push(
        `Foreign bank (08) mismatch: SUM(60)=(${sum60Foreign08Gross}/${sum60Foreign08Tax}) != 70=(${rec70Foreign08Gross}/${rec70Foreign08Tax})`
      );
    }
  } else {
    // Bank-withheld Sec 170 tax is recorded in Record 70 field 9a (separate from Record 60 payer-withheld tax)
    if (rec70Foreign08Tax < 0n || rec70Foreign08Tax > rec70Foreign08Gross) {
      errors.push(
        `Foreign bank (08) tax out of bounds: 70[9a]=${rec70Foreign08Tax} vs 70[9]=${rec70Foreign08Gross}`
      );
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    stats: {
      totalLines,
      count60,
      count70,
      count80,
      sum60Gross,
      sum60Tax,
      sum60Vat6a,
      sum60YearEndBal,
      sum60Foreign08Gross,
      sum60Foreign08Tax,
      totalSurtax17aIls,
      totalSurtax17bIls,
      rec70Gross,
      rec70Tax,
      rec70Vat6a,
      rec70YearEndBal,
      rec70Foreign08Gross,
      rec70Foreign08Tax,
      sum80Gross,
      sum80Tax,
      sum80Vat6a,
    },
  };
}
