import { CRLF, sanitizeIso88598 } from '../ring1/encoding.js';

// ============================================================================
// MASAV 128-Byte + CRLF Serializer, Validator & Return Parser (REG-23, REG-12)
// Covers:
//   - ALL 18 Official Bank of Israel (BOI) check-digit algorithms — FAIL CLOSED
//     including strict leading-zero bounds for 6-digit (4,12,14,20) & 8-digit (10,13,34) banks!
//   - MASAV Credits (11/2025 specification) — Supplier Payments ('006') +
//     REG-12 pre-payment expired WHT/bookkeeping certificate gate!
//   - MASAV Debits  (02/2026 specification) — Customer Direct Debits ('504')
//   - Exact 128-byte ASCII/CP862_VISUAL + CR(129) + LF(130)
//   - Record K (Header, 'KOT' at 126-128, serial 001..999, valid YYMMDD dates),
//     Record 1 (uniform tx code '006'|'504', matching 8-digit institution code,
//     '0000' acct type, 20B ref incl. 'EE...' secondary IDs, period YYMMYYMM,
//     18 zeros pos 109-126 + 2 spaces pos 127-128),
//     Record 5 (Totals matching header & sum), and 128x'9' physical EOF ONLY!
//   - Mandatory Section 2.2 Ascending Sort Order
//   - Strict Structural MASAV Return File Parser (rejects truncation/malformed!)
// ============================================================================

export type MasavKind = 'CREDITS' | 'DEBITS';

export const SUPPORTED_BOI_BANK_CODES = [
  4, 9, 10, 11, 12, 13, 14, 17, 18, 20, 22, 26, 31, 34, 46, 52, 54, 99,
] as const;

export type SupportedBoiBankCode = (typeof SUPPORTED_BOI_BANK_CODES)[number];

const OTSAR_BRANCHES_REM_2 = new Set([385, 384, 365, 347, 363, 362, 361]);
const OTSAR_BRANCHES_REM_4 = new Set([363, 362, 361]);
const CITIBANK_WEIGHTS = [3, 2, 7, 6, 5, 4, 3, 2] as const;

export interface SupplierWhtCertCheck {
  payeeTaxId: string;
  certValidUntil: string | null; // YYYY-MM-DD or YYMMDD
  hasBookkeepingCert: boolean;
  /** Explicit statutory exemption reason (e.g. government authority / foreign non-Israel supplier). */
  exemptReason?: string | null;
  /** Server-issued approval token ID authorizing WHT/bookkeeping certificate override. */
  overrideApprovalTokenId?: string | null;
  overrideApproved?: boolean;
}

export interface MasavHeaderInput {
  kind: MasavKind;
  institutionCode: string; // 8 digits (non-zero)
  paymentDateYymmdd: string; // 6 digits real calendar YYMMDD (value date)
  serialNo: string; // 3 digits '001'..'999' (000 forbidden!)
  serialNumber?: number; // optional numeric alias 1..999
  creationDateYymmdd: string; // 6 digits real calendar YYMMDD (must be <= paymentDateYymmdd)
  senderCode: string; // 5 digits (non-zero)
  institutionNameHe: string; // max 30 chars (encoded visual Hebrew right-to-left)
  /** REG-12 mandatory fail-closed pre-payment gate for CREDITS ('006'): supplier WHT/bookkeeping cert validity on value date. */
  supplierWhtCertChecks?: SupplierWhtCertCheck[];
}

export interface MasavTxInput {
  bankCode: number; // 2 digits (must be in SUPPORTED_BOI_BANK_CODES)
  branchNo: number; // 3 digits (1..999)
  accountNo: string; // up to 9 ASCII digits (non-zero)
  payeeVatOrId: string; // 9-digit Israeli ID/VAT with valid check digit (non-zero)
  payeeNameHe: string; // max 16 chars
  amountAgorot: bigint; // > 0 (11 NIS + 2 agorot = 13 digits)
  reference20: string; // 20 chars (20 digits or 'EE...' secondary ID)
  periodYymmyymm?: string; // 8 digits e.g. '26062606' or '00000000'
  /** Optional explicit statutory WHT exemption reason for this payee (allows bypassing supplierWhtCertChecks). */
  exemptReason?: string | null;
  /** Optional server-issued override approval token ID for this payee (allows bypassing supplierWhtCertChecks). */
  overrideApprovalTokenId?: string | null;
}

export interface MasavReturnRecord {
  institutionCode: string;
  bankCode: number;
  branchNo: number;
  accountNo: string;
  payeeVatOrId: string;
  amountAgorot: bigint;
  reference20: string;
  returnCode: string;
  returnReasonHe: string;
}

/**
 * Official Israeli MASAV 2-digit return reason codes whitelist (REG-23),
 * aligned 1:1 with `research/05-schema/03-ring3-open-banking-treasury-spec.md §5.2.1`.
 * '00' = accepted/executed; '01'..'15' and '99' = official bank rejection/return codes.
 * Any code outside this whitelist (e.g. 'ZZ', '98', non-numeric) is rejected with `MASAV_UNKNOWN_RETURN_CODE`.
 */
export const OFFICIAL_MASAV_RETURN_CODES: Readonly<Record<string, string>> = Object.freeze({
  '00': 'תקין / אושר',
  '01': 'חשבון סגור',
  '02': 'אין כיסוי מספיק (אכ"מ)',
  '03': 'אין הרשאה לחיוב / בוטלה הרשאה',
  '04': 'חשבון מוגבל / מעוקל',
  '05': 'פרטי בנק/סניף/חשבון שגויים',
  '06': 'מספר זהות/ח.פ. אינו תואם לחשבון',
  '07': 'חשבון מוקפא / נפטר',
  '08': 'שגיאה טכנית / מבנה רשומה שגוי',
  '09': 'תנועה כפולה',
  '10': 'סכום חורג מתקרת הרשאה',
  '11': 'בנק/סניף סגור או לא פעיל',
  '12': 'ביטול ביוזמת המשלם',
  '13': 'תאריך ערך או מטבע שגוי',
  '14': 'חסימת סליקה / כרטיס',
  '15': 'חסימה רגולטורית / איסור הלבנת הון',
  '99': 'דחייה אחרת של הבנק',
});

/**
 * Validates an Israeli 9-digit Tax / Company / National ID using the official Modulo-10
 * check-digit algorithm, mirroring SQL `ledger.is_valid_il_id()` EXACTLY.
 * Explicitly rejects non-digits, non-9-digit inputs, and '000000000'.
 */
export function isValidIsraeliId(id: string): boolean {
  if (typeof id !== 'string' || !/^\d{9}$/.test(id)) return false;
  if (id === '000000000') return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) {
    const digit = Number(id[i]);
    let prod = digit * (i % 2 === 0 ? 1 : 2);
    if (prod > 9) prod -= 9;
    sum += prod;
  }
  return sum % 10 === 0;
}

/**
 * Validates all 18 official Bank of Israel (BOI) bank check-digit algorithms,
 * mirroring SQL `ledger.is_valid_il_bank_account()` EXACTLY — FAIL CLOSED for
 * any unknown/unsupported bank code, non-positive branch, or zero account!
 */
export function isValidIlBankAccount(
  bankCode: number,
  branchNo: number,
  accountNo: string
): boolean {
  if (!Number.isInteger(bankCode) || bankCode <= 0 || bankCode > 99) return false;
  if (!Number.isInteger(branchNo) || branchNo <= 0 || branchNo > 999) return false;
  if (typeof accountNo !== 'string' || /[^0-9\s-]/.test(accountNo)) return false;

  const digits = accountNo.replace(/\D/g, '');
  if (digits.length < 1 || digits.length > 9) return false;
  if (BigInt(digits) === 0n) return false;

  const acct = digits.padStart(9, '0');
  const br = String(branchNo).padStart(3, '0');

  switch (bankCode) {
    // Bank Hapoalim (12) — strictly 6-digit account (leading 3 padded digits MUST be '000'):
    // br(3)*[9,8,7] + acct6*[6..1]; mod 11 in {0,2,4,6}
    case 12: {
      if (acct.slice(0, 3) !== '000') return false;
      let s = Number(br[0]) * 9 + Number(br[1]) * 8 + Number(br[2]) * 7;
      for (let i = 0; i < 6; i++) s += Number(acct[3 + i]) * (6 - i);
      return [0, 2, 4, 6].includes(s % 11);
    }

    // Bank Leumi (10), Union/Igud (13), Arab-Israel (34) — strictly <=8-digit account (leading digit MUST be '0'):
    // br(3)*[10,9,8] + acct8[0..5]*[7..2] + int(acct8[6..7]); mod 100 in {90,72,70,60,20}
    case 10:
    case 13:
    case 34: {
      if (acct[0] !== '0') return false;
      const a8 = acct.slice(1);
      const s =
        Number(br[0]) * 10 +
        Number(br[1]) * 9 +
        Number(br[2]) * 8 +
        Number(a8[0]) * 7 +
        Number(a8[1]) * 6 +
        Number(a8[2]) * 5 +
        Number(a8[3]) * 4 +
        Number(a8[4]) * 3 +
        Number(a8[5]) * 2 +
        Number(a8.slice(6, 8));
      return [90, 72, 70, 60, 20].includes(s % 100);
    }

    // Bank Discount (11), Mercantile Discount (17): acct9*[9..1]; mod 11 in {0,2,4}
    case 11:
    case 17: {
      let s = 0;
      for (let i = 0; i < 9; i++) s += Number(acct[i]) * (9 - i);
      return [0, 2, 4].includes(s % 11);
    }

    // Bank Mizrahi-Tefahot (20) — strictly 6-digit account (leading 3 padded digits MUST be '000'):
    // adjBr = branch > 400 ? branch - 400 : branch; adjBr(3)*[9,8,7] + acct6*[6..1]; mod 11 in {0,2,4}
    case 20: {
      if (acct.slice(0, 3) !== '000') return false;
      const adjBr = String(branchNo > 400 ? branchNo - 400 : branchNo).padStart(3, '0');
      let s = Number(adjBr[0]) * 9 + Number(adjBr[1]) * 8 + Number(adjBr[2]) * 7;
      for (let i = 0; i < 6; i++) s += Number(acct[3 + i]) * (6 - i);
      return [0, 2, 4].includes(s % 11);
    }

    // First International (31), Poalei Agudat Israel / PAGI (52):
    // acct9*[9..1] mod 11 in {0,6} OR (6-digit acct with leading '000': acct6*[6..1] mod 11 in {0,6})
    case 31:
    case 52: {
      let s9 = 0;
      for (let i = 0; i < 9; i++) s9 += Number(acct[i]) * (9 - i);
      if ([0, 6].includes(s9 % 11)) return true;
      if (acct.slice(0, 3) !== '000') return false;
      let s6 = 0;
      for (let i = 0; i < 6; i++) s6 += Number(acct[3 + i]) * (6 - i);
      return [0, 6].includes(s6 % 11);
    }

    // Otsar HaHayal (14) — strictly 6-digit account (leading 3 padded digits MUST be '000'):
    // branch-specific BOI mod 11 rule
    case 14: {
      if (acct.slice(0, 3) !== '000') return false;
      let s = Number(br[0]) * 9 + Number(br[1]) * 8 + Number(br[2]) * 7;
      for (let i = 0; i < 6; i++) s += Number(acct[3 + i]) * (6 - i);
      const rem = s % 11;
      if (rem === 0) return true;
      if (rem === 2 && OTSAR_BRANCHES_REM_2.has(branchNo)) return true;
      if (rem === 4 && OTSAR_BRANCHES_REM_4.has(branchNo)) return true;
      return false;
    }

    // Postal Bank / Doar (09): acct9*[9..1] mod 10 === 0
    case 9: {
      let s = 0;
      for (let i = 0; i < 9; i++) s += Number(acct[i]) * (9 - i);
      return s % 10 === 0;
    }

    // Bank Yahav (04) — strictly 6-digit account (leading 3 padded digits MUST be '000'):
    // br(3)*[9,8,7] + acct6*[6..1]; mod 11 in {0,2}
    case 4: {
      if (acct.slice(0, 3) !== '000') return false;
      let s = Number(br[0]) * 9 + Number(br[1]) * 8 + Number(br[2]) * 7;
      for (let i = 0; i < 6; i++) s += Number(acct[3 + i]) * (6 - i);
      return [0, 2].includes(s % 11);
    }

    // Bank Massad (46), Bank of Jerusalem (54):
    // (6-digit acct with leading '000': br(3)*[9,8,7] + acct6*[6..1] mod 11 in {0,2}) OR acct9*[9..1] mod 11 in {0,2}
    case 46:
    case 54: {
      if (acct.slice(0, 3) === '000') {
        let s6 = Number(br[0]) * 9 + Number(br[1]) * 8 + Number(br[2]) * 7;
        for (let i = 0; i < 6; i++) s6 += Number(acct[3 + i]) * (6 - i);
        if ([0, 2].includes(s6 % 11)) return true;
      }
      let s9 = 0;
      for (let i = 0; i < 9; i++) s9 += Number(acct[i]) * (9 - i);
      return [0, 2].includes(s9 % 11);
    }

    // Citibank (22): acct9[0..7]*[3,2,7,6,5,4,3,2], rem = sum % 11, check = rem <= 1 ? 0 : 11 - rem
    case 22: {
      let s = 0;
      for (let i = 0; i < 8; i++) s += Number(acct[i]) * CITIBANK_WEIGHTS[i]!;
      const rem = s % 11;
      const expectedCheck = rem <= 1 ? 0 : 11 - rem;
      return expectedCheck === Number(acct[8]);
    }

    // OneZero (18), UBank (26), Bank of Israel (99): acct9*[9..1] mod 11 in {0,2}
    case 18:
    case 26:
    case 99: {
      let s = 0;
      for (let i = 0; i < 9; i++) s += Number(acct[i]) * (9 - i);
      return [0, 2].includes(s % 11);
    }

    // FAIL CLOSED for ANY unsupported/unknown bank code!
    default:
      return false;
  }
}

/** Validates a 6-digit MASAV YYMMDD field represents a real calendar date (e.g. rejects 261332 / 260230). */
export function isValidMasavYymmddDate(yymmdd: string): boolean {
  if (!/^\d{6}$/.test(yymmdd)) return false;
  const year = 2000 + Number(yymmdd.slice(0, 2));
  const month = Number(yymmdd.slice(2, 4));
  const day = Number(yymmdd.slice(4, 6));
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const d = new Date(Date.UTC(year, month - 1, day));
  return (
    d.getUTCFullYear() === year &&
    d.getUTCMonth() === month - 1 &&
    d.getUTCDate() === day
  );
}

function yymmddToIsoDate(yymmdd: string): string {
  return `20${yymmdd.slice(0, 2)}-${yymmdd.slice(2, 4)}-${yymmdd.slice(4, 6)}`;
}

function normalizeCertDateToIso(raw: string): string | null {
  const s = raw.trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    const [y, m, d] = s.split('-').map(Number) as [number, number, number];
    const dt = new Date(Date.UTC(y, m - 1, d));
    if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) {
      return null;
    }
    return s;
  }
  if (isValidMasavYymmddDate(s)) {
    return yymmddToIsoDate(s);
  }
  return null;
}

function isValidMasavPeriod8(period8: string): boolean {
  if (period8 === '00000000') return true;
  if (!/^\d{8}$/.test(period8)) return false;
  const m1 = Number(period8.slice(2, 4));
  const m2 = Number(period8.slice(6, 8));
  if (m1 < 1 || m1 > 12 || m2 < 1 || m2 > 12) return false;
  return Number(period8.slice(0, 4)) <= Number(period8.slice(4, 8));
}

function isValidMasavRef20(ref20: string, kind: MasavKind): boolean {
  if (ref20.length !== 20) return false;
  if (/^EE[A-Z0-9]{1,18} *$/.test(ref20)) return true;
  if (kind === 'CREDITS' && /^[0-9]{20}$/.test(ref20)) return true;
  // On DEBITS ('504'), allow standard 20-digit numeric references OR 'EE...' secondary IDs;
  // forbid any non-numeric prefix other than 'EE'!
  if (kind === 'DEBITS' && /^[0-9]{20}$/.test(ref20)) return true;
  return false;
}

function parseSerialStrict(serialRaw: string, serialNumber?: number): string {
  const num =
    serialNumber !== undefined
      ? serialNumber
      : /^\d{1,3}$/.test(serialRaw.trim())
        ? Number(serialRaw.trim())
        : NaN;
  if (!Number.isInteger(num) || num < 1 || num > 999) {
    throw new Error(
      `MASAV_INVALID_SERIAL_NUMBER: Serial number must be between 001 and 999 (got '${serialNumber ?? serialRaw}')`
    );
  }
  return String(num).padStart(3, '0');
}

function padZero(val: string | number | bigint, width: number, fieldName = 'numeric field'): Buffer {
  const raw = typeof val === 'string' ? val : String(val);
  if (!/^\d+$/.test(raw)) {
    throw new Error(
      `MASAV_NON_DIGIT_FIELD: ${fieldName} must contain only ASCII digits (got '${raw}')`
    );
  }
  if (raw.length > width) {
    throw new Error(`MASAV numeric overflow: ${fieldName} '${raw}' > width ${width}`);
  }
  return Buffer.from(raw.padStart(width, '0'), 'ascii');
}

function flipMasavBracket(ch: string): string {
  switch (ch) {
    case '(':
      return ')';
    case ')':
      return '(';
    case '[':
      return ']';
    case ']':
      return '[';
    case '{':
      return '}';
    case '}':
      return '{';
    default:
      return ch;
  }
}

/**
 * BiDi visual reversal for MASAV `CP862_VISUAL` fields:
 * Keeps pure ASCII strings forward; when Hebrew letters (`א..ת`) are present, reverses overall
 * visual order, mirrors brackets, and keeps contiguous LTR runs (digits, Latin tokens) in forward
 * reading order (e.g. `'בדיקה 123'` -> `'123 הקידב'`, NEVER `'321 הקידב'`).
 */
export function reorderMasavVisualHebrew(text: string): string {
  const clean = sanitizeIso88598(text).trim();
  if (!clean) return '';
  if (!/[\u05D0-\u05EA]/.test(clean)) return clean;
  const rev = Array.from(clean).reverse().map(flipMasavBracket).join('');
  return rev.replace(/[A-Za-z0-9]+(?:[.,/\-:][A-Za-z0-9]+)*/g, (m) =>
    Array.from(m).reverse().join('')
  );
}

/**
 * Encodes Hebrew text into DOS CP862 (`0x80='א' .. 0x9A='ת'`) + ASCII (`0x20..0x7E`) in visual order,
 * matching `#26 masav_batches CHECK (encoding IN ('CP862_VISUAL','ASCII'))`.
 */
export function encodeCp862Visual(text: string): Buffer {
  const visual = reorderMasavVisualHebrew(text);
  const out = Buffer.alloc(visual.length, 0x20);
  for (let i = 0; i < visual.length; i++) {
    const cp = visual.charCodeAt(i);
    if (cp >= 0x05d0 && cp <= 0x05ea) {
      out[i] = 0x80 + (cp - 0x05d0);
    } else if (cp >= 0x20 && cp <= 0x7e) {
      out[i] = cp;
    } else {
      out[i] = 0x20;
    }
  }
  return out;
}

function isValidCp862OrAsciiField(slice: Buffer): boolean {
  for (let i = 0; i < slice.length; i++) {
    const b = slice[i]!;
    const ok = (b >= 0x20 && b <= 0x7e) || (b >= 0x80 && b <= 0x9a);
    if (!ok) return false;
  }
  return true;
}

function encodeVisualHebrewFixed(text: string, width: number): Buffer {
  // Visual Hebrew in CP862_VISUAL (0x80..0x9A), BiDi LTR runs kept forward, right-aligned with ASCII spaces
  const cleaned = sanitizeIso88598(text).trim().slice(0, width);
  const encoded = encodeCp862Visual(cleaned);
  const buf = Buffer.alloc(width, 0x20);
  encoded.copy(buf, Math.max(0, width - encoded.length), 0, Math.min(width, encoded.length));
  return buf;
}

function formatRef20(ref: string, kind: MasavKind): Buffer {
  const cleaned = ref.replace(/[^A-Za-z0-9]/g, '').toUpperCase().slice(0, 20);
  if (cleaned.startsWith('EE')) {
    if (cleaned.length < 3) {
      throw new Error(`MASAV_INVALID_REFERENCE20: Secondary ID '${ref}' must include characters after 'EE'`);
    }
    return Buffer.from(cleaned.padEnd(20, ' '), 'ascii');
  }
  if (/^\d+$/.test(cleaned) && cleaned.length > 0) {
    return Buffer.from(cleaned.padStart(20, '0'), 'ascii');
  }
  throw new Error(
    `MASAV_INVALID_REFERENCE20: ${kind} reference '${ref}' must be numeric or start with 'EE'`
  );
}

/**
 * Generates a byte-exact MASAV Credits (11/2025, '006') or Debits (02/2026, '504') file:
 *   - Enforces serial number 001..999 (forbids '000'!), real calendar dates (value & creation)
 *   - Enforces REG-12 pre-payment supplier WHT/bookkeeping cert validity on value date
 *   - Enforces fail-closed BOI check-digit validation across all 18 Israeli banks
 *   - Mandatory Section 2.2 ascending sort order
 *   - Exact 128-byte ASCII/ISO-8859-8 + CRLF (130 bytes per line) + single 128x'9' EOF trailer!
 */
export function generateMasavFile(
  header: MasavHeaderInput,
  txs: MasavTxInput[],
  opts?: { supplierWhtCertChecks?: SupplierWhtCertCheck[] }
): Buffer {
  if (txs.length === 0) throw new Error('MASAV_EMPTY_BATCH');

  const serial3 = parseSerialStrict(header.serialNo, header.serialNumber);

  if (!isValidMasavYymmddDate(header.paymentDateYymmdd)) {
    throw new Error(
      `MASAV_INVALID_DATE: paymentDateYymmdd '${header.paymentDateYymmdd}' is not a valid calendar date`
    );
  }
  if (!isValidMasavYymmddDate(header.creationDateYymmdd)) {
    throw new Error(
      `MASAV_INVALID_DATE: creationDateYymmdd '${header.creationDateYymmdd}' is not a valid calendar date`
    );
  }
  if (header.creationDateYymmdd > header.paymentDateYymmdd) {
    throw new Error(
      `MASAV_INVALID_DATE: creationDateYymmdd '${header.creationDateYymmdd}' cannot be later than paymentDateYymmdd '${header.paymentDateYymmdd}'`
    );
  }

  const inst8 = padZero(header.institutionCode, 8, 'institutionCode').toString('ascii');
  if (BigInt(inst8) === 0n) {
    throw new Error('MASAV_INVALID_INSTITUTION_CODE: institutionCode must be non-zero');
  }
  const sender5 = padZero(header.senderCode, 5, 'senderCode').toString('ascii');
  if (BigInt(sender5) === 0n) {
    throw new Error('MASAV_INVALID_SENDER_CODE: senderCode must be non-zero');
  }

  // Strictly pre-validate all numeric fields (no silent non-digit stripping!) & Israeli payee IDs
  const normalizedTxs = txs.map((tx) => {
    const acct9 = padZero(tx.accountNo, 9, 'accountNo').toString('ascii');
    const payee9 = padZero(tx.payeeVatOrId, 9, 'payeeVatOrId').toString('ascii');
    if (!isValidIsraeliId(payee9)) {
      throw new Error(
        `MASAV_INVALID_PAYEE_ID: Payee ID '${tx.payeeVatOrId}' (normalized '${payee9}') fails Israeli check-digit or is all-zeros`
      );
    }
    const period8 = padZero(tx.periodYymmyymm ?? '00000000', 8, 'periodYymmyymm').toString('ascii');
    if (!isValidMasavPeriod8(period8)) {
      throw new Error(`MASAV_INVALID_PERIOD: '${tx.periodYymmyymm}'`);
    }
    return { tx, acct9, payee9, period8 };
  });

  // REG-12 FAIL-CLOSED Pre-Payment Supplier WHT / Bookkeeping Certificate Gate for CREDITS ('006')
  if (header.kind === 'CREDITS') {
    const whtChecks = opts?.supplierWhtCertChecks ?? header.supplierWhtCertChecks;
    const valueDateIso = yymmddToIsoDate(header.paymentDateYymmdd);
    const checkMap = new Map<string, SupplierWhtCertCheck>();

    if (whtChecks && Array.isArray(whtChecks)) {
      for (const c of whtChecks) {
        const normTaxId = padZero(c.payeeTaxId, 9, 'supplierWhtCertChecks.payeeTaxId').toString('ascii');
        checkMap.set(normTaxId, c);
      }
    }

    for (const { tx, payee9 } of normalizedTxs) {
      const txHasExemptionOrOverride =
        (typeof tx.exemptReason === 'string' && tx.exemptReason.trim().length > 0) ||
        (typeof tx.overrideApprovalTokenId === 'string' && tx.overrideApprovalTokenId.trim().length > 0);
      if (txHasExemptionOrOverride) continue;

      if (!whtChecks || !Array.isArray(whtChecks) || whtChecks.length === 0) {
        throw new Error(
          `MASAV_MISSING_SUPPLIER_WHT_CERT: Credit batch ('006') requires supplierWhtCertChecks for every payee (missing checks for payee ${payee9})`
        );
      }

      const chk = checkMap.get(payee9);
      if (!chk) {
        throw new Error(
          `MASAV_MISSING_SUPPLIER_WHT_CERT: Missing supplier WHT/bookkeeping certificate record for payee ${payee9}`
        );
      }

      const chkHasExemptionOrOverride =
        (typeof chk.exemptReason === 'string' && chk.exemptReason.trim().length > 0) ||
        (typeof chk.overrideApprovalTokenId === 'string' && chk.overrideApprovalTokenId.trim().length > 0) ||
        chk.overrideApproved === true;
      if (chkHasExemptionOrOverride) continue;

      const validUntilIso = chk.certValidUntil ? normalizeCertDateToIso(chk.certValidUntil) : null;
      if (!chk.hasBookkeepingCert || !validUntilIso || validUntilIso < valueDateIso) {
        throw new Error(
          `MASAV_EXPIRED_SUPPLIER_WHT_CERT: Payee ${payee9} has missing/expired WHT or bookkeeping certificate ` +
            `(hasBookkeepingCert=${chk.hasBookkeepingCert}, validUntil=${chk.certValidUntil ?? 'NULL'}, valueDate=${valueDateIso})`
        );
      }
    }
  }

  // Mandatory Section 2.2 sort order: bank -> branch -> account -> payeeId
  const sorted = [...normalizedTxs].sort((a, b) => {
    if (a.tx.bankCode !== b.tx.bankCode) return a.tx.bankCode - b.tx.bankCode;
    if (a.tx.branchNo !== b.tx.branchNo) return a.tx.branchNo - b.tx.branchNo;
    if (a.acct9 !== b.acct9) return a.acct9.localeCompare(b.acct9);
    return a.payee9.localeCompare(b.payee9);
  });

  // 1. Header Record 'K' (128 bytes)
  const kBuf = Buffer.alloc(128, 0x20);
  kBuf.write('K', 0, 'ascii');                                               // pos 1
  padZero(inst8, 8, 'institutionCode').copy(kBuf, 1);                        // pos 2-9
  kBuf.write('00', 9, 'ascii');                                              // pos 10-11 currency ILS
  padZero(header.paymentDateYymmdd, 6, 'paymentDateYymmdd').copy(kBuf, 11);  // pos 12-17
  kBuf.write('0', 17, 'ascii');                                              // pos 18
  Buffer.from(serial3, 'ascii').copy(kBuf, 18);                              // pos 19-21 (001..999)
  kBuf.write('0', 21, 'ascii');                                              // pos 22
  padZero(header.creationDateYymmdd, 6, 'creationDateYymmdd').copy(kBuf, 22);// pos 23-28
  Buffer.from(sender5, 'ascii').copy(kBuf, 28);                              // pos 29-33
  kBuf.write('000000', 33, 'ascii');                                         // pos 34-39
  encodeVisualHebrewFixed(header.institutionNameHe, 30).copy(kBuf, 39);      // pos 40-69
  kBuf.write('KOT', 125, 'ascii');                                           // pos 126-128

  const lines: Buffer[] = [kBuf];
  let totalAgorot = 0n;
  const txTypeCode = header.kind === 'CREDITS' ? '006' : '504';

  // 2. Transaction Records '1' (128 bytes each)
  for (const { tx, acct9, payee9, period8 } of sorted) {
    if (tx.amountAgorot <= 0n) {
      throw new Error('MASAV_AMOUNT_MUST_BE_POSITIVE');
    }
    if (!isValidIlBankAccount(tx.bankCode, tx.branchNo, acct9)) {
      throw new Error(
        `MASAV_INVALID_IL_BANK_ACCOUNT: bank=${tx.bankCode} branch=${tx.branchNo} acct=${tx.accountNo}`
      );
    }

    const rBuf = Buffer.alloc(128, 0x20);
    rBuf.write('1', 0, 'ascii');                                             // pos 1
    padZero(inst8, 8, 'institutionCode').copy(rBuf, 1);                      // pos 2-9
    rBuf.write('00', 9, 'ascii');                                            // pos 10-11
    rBuf.write('000000', 11, 'ascii');                                       // pos 12-17
    padZero(tx.bankCode, 2, 'bankCode').copy(rBuf, 17);                      // pos 18-19
    padZero(tx.branchNo, 3, 'branchNo').copy(rBuf, 19);                      // pos 20-22
    rBuf.write('0000', 22, 'ascii');                                         // pos 23-26 account type
    Buffer.from(acct9, 'ascii').copy(rBuf, 26);                              // pos 27-35
    rBuf.write('0', 35, 'ascii');                                            // pos 36
    Buffer.from(payee9, 'ascii').copy(rBuf, 36);                             // pos 37-45
    encodeVisualHebrewFixed(tx.payeeNameHe, 16).copy(rBuf, 45);              // pos 46-61
    padZero(tx.amountAgorot, 13, 'amountAgorot').copy(rBuf, 61);             // pos 62-74 (11 NIS + 2 agorot)
    formatRef20(tx.reference20, header.kind).copy(rBuf, 74);                 // pos 75-94
    Buffer.from(period8, 'ascii').copy(rBuf, 94);                            // pos 95-102
    rBuf.write('000', 102, 'ascii');                                         // pos 103-105
    rBuf.write(txTypeCode, 105, 'ascii');                                    // pos 106-108 ('006' / '504')
    rBuf.write('000000000000000000', 108, 'ascii');                          // pos 109-126 (18 zeros)
    rBuf.write('  ', 126, 'ascii');                                          // pos 127-128 (2 spaces, 03-ring3:221)

    totalAgorot += tx.amountAgorot;
    lines.push(rBuf);
  }

  // 3. Summary Record '5' (128 bytes)
  const sBuf = Buffer.alloc(128, 0x20);
  sBuf.write('5', 0, 'ascii');                                               // pos 1
  padZero(inst8, 8, 'institutionCode').copy(sBuf, 1);                        // pos 2-9
  sBuf.write('00', 9, 'ascii');                                              // pos 10-11
  padZero(header.paymentDateYymmdd, 6, 'paymentDateYymmdd').copy(sBuf, 11);  // pos 12-17
  sBuf.write('0', 17, 'ascii');                                              // pos 18
  Buffer.from(serial3, 'ascii').copy(sBuf, 18);                              // pos 19-21
  padZero(totalAgorot, 15, 'totalAgorot').copy(sBuf, 21);                    // pos 22-36 (13 NIS + 2 agorot)
  sBuf.write('000000000000000', 36, 'ascii');                                // pos 37-51
  padZero(sorted.length, 7, 'txCount').copy(sBuf, 51);                       // pos 52-58 count
  sBuf.write('0000000', 58, 'ascii');                                        // pos 59-65

  lines.push(sBuf);

  // 4. Physical Terminator Line: 128 x '9' (Section 2.4.2)
  lines.push(Buffer.from('9'.repeat(128), 'ascii'));

  return Buffer.concat(lines.map((l) => Buffer.concat([l, CRLF])));
}

/**
 * Strictly validates a raw MASAV 128-byte + CRLF file against ALL 11/2025 & 02/2026 rules:
 *   - Exact 130*N framing (>= 4 lines) and CRLF on every line
 *   - Serial number in 001..999 (rejects '000')
 *   - Real calendar YYMMDD dates in header K & trailer 5 (rejects e.g. 261332 / 260230)
 *   - Matching 8-digit institution code across K, every record 1, and trailer 5 (MASAV_INSTITUTION_MISMATCH)
 *   - Uniform transaction code ('006' or '504') across entire file (MASAV_MIXED_TX_CODES)
 *   - 'KOT' literal, '0000' acctType, valid 'EE...' / numeric ref20, fail-closed 18-bank BOI check,
 *     Section 2.2 ascending sort order, summary count & total parity, and 128x'9' EOF ONLY at end!
 */
export function validateMasavFile(buf: Buffer): {
  valid: boolean;
  errors: string[];
  txCount: number;
  totalAgorot: bigint;
  kind: MasavKind | 'UNKNOWN';
} {
  const errors: string[] = [];
  if (buf.length === 0 || buf.length % 130 !== 0) {
    errors.push(
      `Invalid MASAV file size ${buf.length}: must be a non-zero multiple of 130 bytes (128 + CRLF)`
    );
  }
  const lineCount = Math.floor(buf.length / 130);
  if (lineCount < 4) {
    errors.push(`Too few lines (${lineCount}): need at least K, 1, 5, and 999...9`);
    return { valid: false, errors, txCount: 0, totalAgorot: 0n, kind: 'UNKNOWN' };
  }

  let headerInst8 = '';
  let headerPayDate = '';
  let headerSerial = '';
  let txCount = 0;
  let sumTx = 0n;
  let summaryTotal = 0n;
  let summaryCount = 0;
  let kind: MasavKind | 'UNKNOWN' = 'UNKNOWN';
  let firstTxCode: string | null = null;
  let prevSortKey = '';

  for (let i = 0; i < lineCount; i++) {
    const chunk = buf.subarray(i * 130, (i + 1) * 130);
    if (chunk[128] !== 0x0d || chunk[129] !== 0x0a) {
      errors.push(`Line ${i + 1}: missing CRLF at bytes 129-130`);
    }
    const line = chunk.subarray(0, 128);
    const recType = String.fromCharCode(line[0]!);

    if (i === 0) {
      if (recType !== 'K') errors.push(`Line 1 must be 'K', got '${recType}'`);
      headerInst8 = line.subarray(1, 9).toString('ascii');
      if (!/^\d{8}$/.test(headerInst8) || BigInt(headerInst8) === 0n) {
        errors.push(
          `MASAV_INVALID_INSTITUTION_CODE: Header K institution code '${headerInst8}' at pos 2-9 must be 8 non-zero digits`
        );
      }
      if (line.subarray(9, 11).toString('ascii') !== '00') {
        errors.push(`Header K currency at pos 10-11 must be '00'`);
      }
      headerPayDate = line.subarray(11, 17).toString('ascii');
      if (!isValidMasavYymmddDate(headerPayDate)) {
        errors.push(`Header K payment date '${headerPayDate}' at pos 12-17 is not a valid YYMMDD date`);
      }
      if (line.subarray(17, 18).toString('ascii') !== '0') {
        errors.push(`Header K pos 18 must be '0'`);
      }
      headerSerial = line.subarray(18, 21).toString('ascii');
      if (!/^\d{3}$/.test(headerSerial) || Number(headerSerial) < 1 || Number(headerSerial) > 999) {
        errors.push(
          `MASAV_INVALID_SERIAL_NUMBER: Header K serial '${headerSerial}' at pos 19-21 must be 001..999`
        );
      }
      if (line.subarray(21, 22).toString('ascii') !== '0') {
        errors.push(`Header K pos 22 must be '0'`);
      }
      const creationDate = line.subarray(22, 28).toString('ascii');
      if (!isValidMasavYymmddDate(creationDate)) {
        errors.push(`Header K creation date '${creationDate}' at pos 23-28 is not a valid YYMMDD date`);
      } else if (isValidMasavYymmddDate(headerPayDate) && creationDate > headerPayDate) {
        errors.push(
          `MASAV_INVALID_DATE: Header K creation date '${creationDate}' cannot be later than payment/value date '${headerPayDate}'`
        );
      }
      const sender5 = line.subarray(28, 33).toString('ascii');
      if (!/^\d{5}$/.test(sender5) || BigInt(sender5) === 0n) {
        errors.push(
          `MASAV_INVALID_SENDER_CODE: Header K sender code '${sender5}' at pos 29-33 must be 5 non-zero digits`
        );
      }
      if (line.subarray(33, 39).toString('ascii') !== '000000') {
        errors.push(`Header K filler at pos 34-39 must be '000000'`);
      }
      if (!isValidCp862OrAsciiField(line.subarray(39, 69))) {
        errors.push(`Header K institution name at pos 40-69 must use CP862_VISUAL/ASCII encoding (0x20-0x7E, 0x80-0x9A)`);
      }
      if (line.subarray(125, 128).toString('ascii') !== 'KOT') {
        errors.push(`Header K missing 'KOT' at pos 126-128`);
      }
    } else if (i === lineCount - 1) {
      if (line.toString('ascii') !== '9'.repeat(128)) {
        errors.push(`Final line must be exactly 128 nines ('999...9')`);
      }
    } else if (i === lineCount - 2) {
      if (recType !== '5') errors.push(`Penultimate line must be '5', got '${recType}'`);
      const sumInst8 = line.subarray(1, 9).toString('ascii');
      if (headerInst8 && sumInst8 !== headerInst8) {
        errors.push(
          `MASAV_INSTITUTION_MISMATCH: Summary '5' institution '${sumInst8}' != Header K '${headerInst8}'`
        );
      }
      if (line.subarray(9, 11).toString('ascii') !== '00') {
        errors.push(`Summary '5' currency at pos 10-11 must be '00'`);
      }
      const sumPayDate = line.subarray(11, 17).toString('ascii');
      if (!isValidMasavYymmddDate(sumPayDate)) {
        errors.push(`Summary '5' payment date '${sumPayDate}' at pos 12-17 is not a valid YYMMDD date`);
      } else if (headerPayDate && sumPayDate !== headerPayDate) {
        errors.push(`Summary '5' payment date '${sumPayDate}' != Header K '${headerPayDate}'`);
      }
      const sumSerial = line.subarray(18, 21).toString('ascii');
      if (!/^\d{3}$/.test(sumSerial) || Number(sumSerial) < 1 || Number(sumSerial) > 999) {
        errors.push(
          `MASAV_INVALID_SERIAL_NUMBER: Summary '5' serial '${sumSerial}' must be 001..999`
        );
      } else if (headerSerial && sumSerial !== headerSerial) {
        errors.push(`Summary '5' serial '${sumSerial}' != Header K '${headerSerial}'`);
      }
      const totStr = line.subarray(21, 36).toString('ascii');
      const cntStr = line.subarray(51, 58).toString('ascii');
      if (!/^\d{15}$/.test(totStr)) {
        errors.push(`Summary '5' total '${totStr}' at pos 22-36 must be 15 digits`);
      } else {
        summaryTotal = BigInt(totStr);
      }
      if (!/^\d{7}$/.test(cntStr)) {
        errors.push(`Summary '5' count '${cntStr}' at pos 52-58 must be 7 digits`);
      } else {
        summaryCount = Number(cntStr);
      }
    } else {
      if (line.toString('ascii') === '9'.repeat(128)) {
        errors.push(`Line ${i + 1}: premature 128x'9' EOF terminator before final line`);
        continue;
      }
      if (recType !== '1') errors.push(`Line ${i + 1}: expected '1', got '${recType}'`);
      const txInst8 = line.subarray(1, 9).toString('ascii');
      if (headerInst8 && txInst8 !== headerInst8) {
        errors.push(
          `MASAV_INSTITUTION_MISMATCH: Line ${i + 1} institution '${txInst8}' != Header K '${headerInst8}'`
        );
      }
      if (line.subarray(9, 11).toString('ascii') !== '00') {
        errors.push(`Line ${i + 1}: currency at pos 10-11 must be '00'`);
      }
      if (line.subarray(11, 17).toString('ascii') !== '000000') {
        errors.push(`Line ${i + 1}: filler at pos 12-17 must be '000000'`);
      }

      const bankStr = line.subarray(17, 19).toString('ascii');
      const branchStr = line.subarray(19, 22).toString('ascii');
      const acctType = line.subarray(22, 26).toString('ascii');
      const acct = line.subarray(26, 35).toString('ascii');
      const pos36 = line.subarray(35, 36).toString('ascii');
      const payeeId = line.subarray(36, 45).toString('ascii');
      const amtStr = line.subarray(61, 74).toString('ascii');
      const ref20 = line.subarray(74, 94).toString('ascii');
      const period8 = line.subarray(94, 102).toString('ascii');
      const pos103 = line.subarray(102, 105).toString('ascii');
      const txCode = line.subarray(105, 108).toString('ascii');
      const pos109_126 = line.subarray(108, 126).toString('ascii');
      const pos127_128 = line.subarray(126, 128).toString('ascii');

      const bank = /^\d{2}$/.test(bankStr) ? Number(bankStr) : -1;
      const branch = /^\d{3}$/.test(branchStr) ? Number(branchStr) : -1;
      const amt = /^\d{13}$/.test(amtStr) ? BigInt(amtStr) : -1n;

      if (acctType !== '0000') errors.push(`Line ${i + 1}: account type at 23-26 must be '0000'`);
      if (pos36 !== '0') errors.push(`Line ${i + 1}: pos 36 must be '0'`);
      if (!isValidCp862OrAsciiField(line.subarray(45, 61))) {
        errors.push(`Line ${i + 1}: payee name at pos 46-61 must use CP862_VISUAL/ASCII encoding (0x20-0x7E, 0x80-0x9A)`);
      }
      if (!/^\d{9}$/.test(payeeId)) {
        errors.push(`Line ${i + 1}: payee ID '${payeeId}' must be 9 digits`);
      } else if (!isValidIsraeliId(payeeId)) {
        errors.push(
          `MASAV_INVALID_PAYEE_ID: Line ${i + 1} payee ID '${payeeId}' fails Israeli check-digit or is all-zeros`
        );
      }
      if (amt <= 0n) errors.push(`Line ${i + 1}: amount '${amtStr}' must be > 0`);
      if (!isValidMasavPeriod8(period8)) {
        errors.push(`Line ${i + 1}: invalid period '${period8}' at pos 95-102`);
      }
      if (pos103 !== '000') errors.push(`Line ${i + 1}: filler at pos 103-105 must be '000'`);
      if (pos109_126 !== '000000000000000000') {
        errors.push(`Line ${i + 1}: filler at pos 109-126 must be 18 zeros ('000000000000000000')`);
      }
      if (pos127_128 !== '  ') {
        errors.push(`Line ${i + 1}: filler at pos 127-128 must be 2 spaces ('  ')`);
      }

      if (txCode === '006' || txCode === '504') {
        if (firstTxCode === null) {
          firstTxCode = txCode;
          kind = txCode === '006' ? 'CREDITS' : 'DEBITS';
        } else if (txCode !== firstTxCode) {
          errors.push(
            `MASAV_MIXED_TX_CODES: Line ${i + 1} has tx code '${txCode}' mixed with '${firstTxCode}' in the same file`
          );
        }
        const txKind: MasavKind = txCode === '006' ? 'CREDITS' : 'DEBITS';
        if (!isValidMasavRef20(ref20, txKind)) {
          errors.push(
            `Line ${i + 1}: invalid reference20 '${ref20}' at pos 75-94 (must be 20 digits or 'EE...' secondary ID)`
          );
        }
      } else {
        errors.push(`Line ${i + 1}: unknown transaction code '${txCode}' at 106-108`);
      }

      if (!isValidIlBankAccount(bank, branch, acct)) {
        errors.push(`Line ${i + 1}: invalid BOI bank account ${bankStr}-${branchStr}-${acct}`);
      }
      const sortKey = `${bankStr}${branchStr}${acct}${acctType}${payeeId}`;
      if (prevSortKey && sortKey < prevSortKey) {
        errors.push(`Line ${i + 1}: Section 2.2 sort order violation (${sortKey} < ${prevSortKey})`);
      }
      prevSortKey = sortKey;
      txCount += 1;
      if (amt > 0n) sumTx += amt;
    }
  }

  if (summaryCount !== txCount) {
    errors.push(`Summary record '5' count (${summaryCount}) != actual transactions (${txCount})`);
  }
  if (summaryTotal !== sumTx) {
    errors.push(`Summary record '5' total (${summaryTotal}) != sum of transactions (${sumTx})`);
  }

  return { valid: errors.length === 0, errors, txCount, totalAgorot: sumTx, kind };
}

/**
 * Strictly validates and parses a full MASAV return file (128B+CRLF lines, return code at pos 109-110).
 * Rejects ANY truncated file, trailing bytes, missing CRLF, missing K/5/999...9 envelope,
 * mixed '006'/'504' tx codes, trailer/header count/total/serial/date/institution mismatch
 * (`MASAV_TRAILER_TOTAL_MISMATCH`), or unknown non-official return code (`MASAV_UNKNOWN_RETURN_CODE`)!
 */
export function parseMasavReturnFile(buf: Buffer): MasavReturnRecord[] {
  if (!Buffer.isBuffer(buf) || buf.length < 130 * 3 || buf.length % 130 !== 0) {
    throw new Error(
      `MASAV_RETURN_MALFORMED: File length ${buf?.length ?? 0} must be >= 390 bytes and an exact multiple of 130 bytes (128 + CRLF)`
    );
  }

  const lineCount = buf.length / 130;

  // Validate CRLF on EVERY single record before parsing
  for (let i = 0; i < lineCount; i++) {
    const cr = buf[i * 130 + 128];
    const lf = buf[i * 130 + 129];
    if (cr !== 0x0d || lf !== 0x0a) {
      throw new Error(`MASAV_RETURN_MALFORMED: Line ${i + 1} missing CRLF (0x0D 0x0A) at bytes 129-130`);
    }
  }

  // Validate Header 'K' (line 0)
  const headerLine = buf.subarray(0, 128);
  if (String.fromCharCode(headerLine[0]!) !== 'K') {
    throw new Error(`MASAV_RETURN_MALFORMED: First record must start with 'K'`);
  }
  const headerInst8 = headerLine.subarray(1, 9).toString('ascii');
  if (!/^\d{8}$/.test(headerInst8) || BigInt(headerInst8) === 0n) {
    throw new Error(`MASAV_RETURN_MALFORMED: Invalid header institution code '${headerInst8}'`);
  }
  if (headerLine.subarray(9, 11).toString('ascii') !== '00') {
    throw new Error(`MASAV_RETURN_MALFORMED: Header record 'K' currency at pos 10-11 must be '00'`);
  }
  if (headerLine.subarray(125, 128).toString('ascii') !== 'KOT') {
    throw new Error(`MASAV_RETURN_MALFORMED: Header record 'K' missing 'KOT' literal at pos 126-128`);
  }
  const headerPayDate = headerLine.subarray(11, 17).toString('ascii');
  const headerCreateDate = headerLine.subarray(22, 28).toString('ascii');
  const headerSerial = headerLine.subarray(18, 21).toString('ascii');
  const headerSender5 = headerLine.subarray(28, 33).toString('ascii');
  if (!isValidMasavYymmddDate(headerPayDate) || !isValidMasavYymmddDate(headerCreateDate)) {
    throw new Error(
      `MASAV_RETURN_MALFORMED: Invalid header YYMMDD date (pay=${headerPayDate}, create=${headerCreateDate})`
    );
  }
  if (headerCreateDate > headerPayDate) {
    throw new Error(
      `MASAV_TRAILER_TOTAL_MISMATCH: Header creation date '${headerCreateDate}' cannot be later than value date '${headerPayDate}'`
    );
  }
  if (!/^\d{3}$/.test(headerSerial) || Number(headerSerial) < 1 || Number(headerSerial) > 999) {
    throw new Error(`MASAV_RETURN_MALFORMED: Invalid header serial '${headerSerial}' (must be 001..999)`);
  }
  if (!/^\d{5}$/.test(headerSender5) || BigInt(headerSender5) === 0n) {
    throw new Error(
      `MASAV_RETURN_MALFORMED: MASAV_INVALID_SENDER_CODE header sender '${headerSender5}' must be 5 non-zero digits`
    );
  }

  // Validate EOF '999...9' (final line)
  const eofLine = buf.subarray((lineCount - 1) * 130, (lineCount - 1) * 130 + 128);
  if (eofLine.toString('ascii') !== '9'.repeat(128)) {
    throw new Error(`MASAV_RETURN_MALFORMED: Final record must be exactly 128x'9'`);
  }

  // Validate & Reconcile Trailer '5' (penultimate line) against Header 'K'
  const trailerLine = buf.subarray((lineCount - 2) * 130, (lineCount - 2) * 130 + 128);
  if (String.fromCharCode(trailerLine[0]!) !== '5') {
    throw new Error(`MASAV_RETURN_MALFORMED: Penultimate record must start with '5'`);
  }
  const trailerInst8 = trailerLine.subarray(1, 9).toString('ascii');
  if (trailerInst8 !== headerInst8) {
    throw new Error(
      `MASAV_TRAILER_TOTAL_MISMATCH: Trailer '5' institution '${trailerInst8}' != Header K '${headerInst8}'`
    );
  }
  if (trailerLine.subarray(9, 11).toString('ascii') !== '00') {
    throw new Error(`MASAV_RETURN_MALFORMED: Trailer '5' currency at pos 10-11 must be '00'`);
  }
  const trailerPayDate = trailerLine.subarray(11, 17).toString('ascii');
  if (!isValidMasavYymmddDate(trailerPayDate)) {
    throw new Error(`MASAV_RETURN_MALFORMED: Invalid trailer YYMMDD date '${trailerPayDate}'`);
  }
  if (trailerPayDate !== headerPayDate) {
    throw new Error(
      `MASAV_TRAILER_TOTAL_MISMATCH: Trailer '5' value date '${trailerPayDate}' != Header K '${headerPayDate}'`
    );
  }
  const trailerSerial = trailerLine.subarray(18, 21).toString('ascii');
  if (!/^\d{3}$/.test(trailerSerial) || Number(trailerSerial) < 1 || Number(trailerSerial) > 999) {
    throw new Error(
      `MASAV_TRAILER_TOTAL_MISMATCH: Invalid trailer '5' serial '${trailerSerial}' (must be 001..999)`
    );
  }
  if (trailerSerial !== headerSerial) {
    throw new Error(
      `MASAV_TRAILER_TOTAL_MISMATCH: Trailer '5' serial '${trailerSerial}' != Header K '${headerSerial}'`
    );
  }
  const trailerTotalStr = trailerLine.subarray(21, 36).toString('ascii');
  const trailerCountStr = trailerLine.subarray(51, 58).toString('ascii');
  if (!/^\d{15}$/.test(trailerTotalStr)) {
    throw new Error(
      `MASAV_TRAILER_TOTAL_MISMATCH: Trailer '5' total '${trailerTotalStr}' at pos 22-36 must be 15 digits`
    );
  }
  if (!/^\d{7}$/.test(trailerCountStr)) {
    throw new Error(
      `MASAV_TRAILER_TOTAL_MISMATCH: Trailer '5' count '${trailerCountStr}' at pos 52-58 must be 7 digits`
    );
  }
  const expectedTrailerTotalAgorot = BigInt(trailerTotalStr);
  const expectedTrailerCount = Number(trailerCountStr);

  const results: MasavReturnRecord[] = [];
  let expectedTxCode: string | null = null;
  let actualTxCount = 0;
  let actualTotalAgorot = 0n;

  for (let i = 1; i < lineCount - 2; i++) {
    const line = buf.subarray(i * 130, i * 130 + 128);
    if (String.fromCharCode(line[0]!) !== '1') {
      throw new Error(
        `MASAV_RETURN_MALFORMED: Line ${i + 1} expected transaction record '1', got '${String.fromCharCode(line[0]!)}'`
      );
    }

    const inst8 = line.subarray(1, 9).toString('ascii');
    if (inst8 !== headerInst8) {
      throw new Error(
        `MASAV_RETURN_MALFORMED: Line ${i + 1} institution '${inst8}' != Header K '${headerInst8}'`
      );
    }

    const txCode = line.subarray(105, 108).toString('ascii');
    if (txCode !== '006' && txCode !== '504') {
      throw new Error(
        `MASAV_RETURN_MALFORMED: Line ${i + 1} invalid transaction code '${txCode}' (must be '006' or '504')`
      );
    }
    if (expectedTxCode === null) {
      expectedTxCode = txCode;
    } else if (txCode !== expectedTxCode) {
      throw new Error(
        `MASAV_RETURN_MALFORMED: Mixed transaction codes '${txCode}' and '${expectedTxCode}' in return file`
      );
    }

    const bankStr = line.subarray(17, 19).toString('ascii');
    const branchStr = line.subarray(19, 22).toString('ascii');
    const acctStr = line.subarray(26, 35).toString('ascii');
    const payeeStr = line.subarray(36, 45).toString('ascii');
    const amtStr = line.subarray(61, 74).toString('ascii');
    if (
      !/^\d{2}$/.test(bankStr) ||
      !/^\d{3}$/.test(branchStr) ||
      !/^\d{9}$/.test(acctStr) ||
      !/^\d{9}$/.test(payeeStr) ||
      !/^\d{13}$/.test(amtStr)
    ) {
      throw new Error(`MASAV_RETURN_MALFORMED: Line ${i + 1} contains non-numeric fixed-width fields`);
    }
    if (!isValidIsraeliId(payeeStr)) {
      throw new Error(
        `MASAV_INVALID_PAYEE_ID: Line ${i + 1} payee ID '${payeeStr}' fails Israeli check-digit or is all-zeros`
      );
    }

    const amt = BigInt(amtStr);
    if (amt <= 0n) {
      throw new Error(`MASAV_RETURN_MALFORMED: Line ${i + 1} amount '${amtStr}' must be > 0`);
    }
    actualTxCount += 1;
    actualTotalAgorot += amt;

    const returnCode = line.subarray(108, 110).toString('ascii');
    if (
      !/^\d{2}$/.test(returnCode) ||
      !Object.prototype.hasOwnProperty.call(OFFICIAL_MASAV_RETURN_CODES, returnCode)
    ) {
      throw new Error(
        `MASAV_UNKNOWN_RETURN_CODE: Line ${i + 1} has unrecognized/non-official MASAV return code '${returnCode}'`
      );
    }
    if (returnCode === '00') continue;

    results.push({
      institutionCode: inst8,
      bankCode: Number(bankStr),
      branchNo: Number(branchStr),
      accountNo: acctStr.replace(/^0+/, '') || '0',
      payeeVatOrId: payeeStr,
      amountAgorot: amt,
      reference20: line.subarray(74, 94).toString('ascii').trim(),
      returnCode,
      returnReasonHe: OFFICIAL_MASAV_RETURN_CODES[returnCode]!,
    });
  }

  // Reconcile Trailer '5' count & total against ALL parsed detail '1' records!
  if (actualTxCount !== expectedTrailerCount) {
    throw new Error(
      `MASAV_TRAILER_TOTAL_MISMATCH: Trailer '5' count (${expectedTrailerCount}) != parsed detail records (${actualTxCount})`
    );
  }
  if (actualTotalAgorot !== expectedTrailerTotalAgorot) {
    throw new Error(
      `MASAV_TRAILER_TOTAL_MISMATCH: Trailer '5' total (${expectedTrailerTotalAgorot}) != sum of detail records (${actualTotalAgorot})`
    );
  }

  return results;
}
