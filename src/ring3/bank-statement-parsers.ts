// WP-15 (bank-statements-and-reconciliation): Pure integer-agorot bank & card statement parsers.
// Supports Israeli BANK_CSV, SWIFT MT940, and Israeli CARD_CSV formats.
// Invariant: ZERO parseFloat / IEEE-754 float math anywhere; all monetary values are exact integer agorot.
import { createHash } from 'node:crypto';

export type BankStatementFormat = 'BANK_CSV' | 'MT940' | 'CARD_CSV';

export interface ParsedBankFeedLine {
  booking_date: string;
  value_date: string;
  tx_date?: string;
  billing_cycle_date?: string;
  amount_agorot: number;
  currency_code: string;
  external_tx_id: string;
  description: string;
  reference?: string;
  bank_op_code?: string;
  counterparty?: string;
  running_balance_agorot?: number;
  installment_no?: number;
  installment_total?: number;
  card_last4?: string;
}

export interface ParsedBankStatementBatch {
  source_kind: BankStatementFormat;
  file_sha256_hex: string;
  period_from: string;
  period_to: string;
  currency_code: string;
  opening_balance_agorot?: number;
  closing_balance_agorot?: number;
  statement_ref?: string;
  account_ref?: string;
  lines: ParsedBankFeedLine[];
}

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE = BigInt(Number.MIN_SAFE_INTEGER);

function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

function toSafeNumber(v: bigint, context: string): number {
  if (v > MAX_SAFE || v < MIN_SAFE) {
    throw new Error(`amount out of safe integer range in ${context}`);
  }
  return Number(v);
}

/**
 * Pure integer decimal parser for CSV amounts (`.` decimal separator, `,` thousands separator).
 * Supports leading +/-, accounting parentheses `(123.45)`, and currency symbols (₪, ILS, NIS, $, €).
 * Zero IEEE-754 floating-point math.
 */
export function parseCsvAmountToAgorot(raw: string): number {
  let s = raw.trim();
  if (!s || s === '-' || s === '—') return 0;

  let negative = false;
  if (s.startsWith('(') && s.endsWith(')')) {
    negative = true;
    s = s.slice(1, -1).trim();
  }
  // Strip common currency markers and whitespace
  s = s.replace(/[₪$€]/g, '').replace(/\b(ILS|NIS|USD|EUR)\b/gi, '').trim();
  if (s.startsWith('-')) {
    negative = !negative;
    s = s.slice(1).trim();
  } else if (s.startsWith('+')) {
    s = s.slice(1).trim();
  }
  if (s.endsWith('-')) {
    negative = !negative;
    s = s.slice(0, -1).trim();
  }

  // Strip thousands commas
  s = s.replace(/,/g, '');
  const m = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) {
    throw new Error(`invalid CSV monetary amount: "${raw}"`);
  }
  const intPart = BigInt(m[1]!);
  const rawFrac = m[2] ?? '';
  if (rawFrac.length > 2) {
    const extra = rawFrac.slice(2);
    if (!/^0+$/.test(extra)) {
      throw new Error(`amount has sub-agora precision (>2 decimals): "${raw}"`);
    }
  }
  const fracTwo = rawFrac.slice(0, 2).padEnd(2, '0');
  const agorot = intPart * 100n + BigInt(fracTwo);
  return toSafeNumber(negative ? -agorot : agorot, raw);
}

/**
 * Pure integer decimal parser for SWIFT MT940 amounts (`,` is the decimal separator).
 * Zero IEEE-754 floating-point math.
 */
export function parseMt940AmountToAgorot(raw: string): number {
  const s = raw.trim();
  const m = /^(\d+),(\d*)$/.exec(s);
  if (!m) {
    throw new Error(`invalid MT940 monetary amount: "${raw}"`);
  }
  const intPart = BigInt(m[1]!);
  const rawFrac = m[2] ?? '';
  if (rawFrac.length > 2) {
    const extra = rawFrac.slice(2);
    if (!/^0+$/.test(extra)) {
      throw new Error(`MT940 amount has sub-agora precision (>2 decimals): "${raw}"`);
    }
  }
  const fracTwo = rawFrac.slice(0, 2).padEnd(2, '0');
  return toSafeNumber(intPart * 100n + BigInt(fracTwo), raw);
}

function isValidCalendarDate(year: number, month: number, day: number): boolean {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const d = new Date(Date.UTC(year, month - 1, day));
  return d.getUTCFullYear() === year && d.getUTCMonth() + 1 === month && d.getUTCDate() === day;
}

function formatIsoDate(year: number, month: number, day: number, raw: string): string {
  if (!isValidCalendarDate(year, month, day)) {
    throw new Error(`invalid calendar date: "${raw}"`);
  }
  return `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
}

/** Parses YYYY-MM-DD, DD/MM/YYYY, DD.MM.YYYY, DD-MM-YYYY, or DD/MM/YY into YYYY-MM-DD. */
export function parseStatementDate(raw: string): string {
  const s = raw.trim();
  let m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  if (m) {
    return formatIsoDate(Number(m[1]), Number(m[2]), Number(m[3]), raw);
  }
  m = /^(\d{1,2})[./-](\d{1,2})[./-](\d{4})$/.exec(s);
  if (m) {
    return formatIsoDate(Number(m[3]), Number(m[2]), Number(m[1]), raw);
  }
  m = /^(\d{1,2})[./-](\d{1,2})[./-](\d{2})$/.exec(s);
  if (m) {
    const yy = Number(m[3]);
    const year = yy <= 69 ? 2000 + yy : 1900 + yy;
    return formatIsoDate(year, Number(m[2]), Number(m[1]), raw);
  }
  throw new Error(`unsupported date format: "${raw}"`);
}

function parseMt940DateYYMMDD(yymmdd: string): { iso: string; year: number; month: number; day: number } {
  if (!/^\d{6}$/.test(yymmdd)) {
    throw new Error(`invalid MT940 YYMMDD date: "${yymmdd}"`);
  }
  const yy = Number(yymmdd.slice(0, 2));
  const year = yy <= 69 ? 2000 + yy : 1900 + yy;
  const month = Number(yymmdd.slice(2, 4));
  const day = Number(yymmdd.slice(4, 6));
  return { iso: formatIsoDate(year, month, day, yymmdd), year, month, day };
}

/** RFC-4180 CSV parser supporting quoted fields, embedded commas, and escaped double quotes. */
function parseCsvRows(content: string): string[][] {
  const clean = content.replace(/^\uFEFF/, '');
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field.trim());
      field = '';
    } else if (ch === '\r') {
      if (clean[i + 1] === '\n') i++;
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (inQuotes) {
    throw new Error('unterminated quoted field in CSV');
  }
  row.push(field.trim());
  if (row.some((cell) => cell.length > 0)) rows.push(row);
  return rows;
}

function normalizeHeader(h: string): string {
  return h.trim().toLowerCase().replace(/[\s_-]+/g, '_');
}

function findColumn(headers: string[], aliases: readonly string[]): number {
  for (const alias of aliases) {
    const idx = headers.indexOf(alias);
    if (idx !== -1) return idx;
  }
  return -1;
}

function assertNoPanLikeSequence(text: string, fieldName: string): void {
  // Reject 13-19 contiguous digits (or separated by spaces/dashes) that look like a full PAN
  const digits = text.replace(/[\s-]/g, '');
  if (/\d{13,19}/.test(digits)) {
    // Only reject if the original text has a PAN-like token (4+4+4+4 or 13-19 digits)
    if (/(?:\d[\s-]?){13,19}/.test(text)) {
      throw new Error(`PCI_ZERO_PAN_VIOLATION: raw card number detected in ${fieldName}`);
    }
  }
}

/**
 * Parses an Israeli bank CSV statement.
 * Supported columns (English or Hebrew):
 *   date / booking_date / תאריך / תאריך_תנועה
 *   value_date / תאריך_ערך
 *   description / תיאור / פרטים / פעולה
 *   reference / ref / אסמכתא
 *   debit / חובה, credit / זכות (or single signed amount / סכום)
 *   balance / יתרה (optional)
 *   external_tx_id / tx_id (optional)
 *   currency / מטבע (optional, defaults to ILS)
 */
export function parseBankCsv(content: string): ParsedBankStatementBatch {
  const rows = parseCsvRows(content);
  if (rows.length < 2) {
    throw new Error('BANK_CSV must contain a header row and at least one transaction row');
  }

  const headers = rows[0]!.map(normalizeHeader);
  const iDate = findColumn(headers, ['date', 'booking_date', 'תאריך', 'תאריך_תנועה']);
  const iValDate = findColumn(headers, ['value_date', 'תאריך_ערך']);
  const iDesc = findColumn(headers, ['description', 'תיאור', 'פרטים', 'פעולה']);
  const iRef = findColumn(headers, ['reference', 'ref', 'אסמכתא']);
  const iDebit = findColumn(headers, ['debit', 'חובה']);
  const iCredit = findColumn(headers, ['credit', 'זכות']);
  const iAmount = findColumn(headers, ['amount', 'סכום']);
  const iBalance = findColumn(headers, ['balance', 'running_balance', 'יתרה']);
  const iExtId = findColumn(headers, ['external_tx_id', 'tx_id', 'id', 'מזהה']);
  const iCcy = findColumn(headers, ['currency', 'currency_code', 'מטבע']);
  const iCounterparty = findColumn(headers, ['counterparty', 'beneficiary', 'צד_נגדי']);

  if (iDate === -1) throw new Error('BANK_CSV missing required date column');
  if (iDesc === -1) throw new Error('BANK_CSV missing required description column');
  if (iDebit === -1 && iCredit === -1 && iAmount === -1) {
    throw new Error('BANK_CSV must provide debit/credit or amount columns');
  }

  const lines: ParsedBankFeedLine[] = [];
  const seenKeys = new Map<string, number>();

  for (let r = 1; r < rows.length; r++) {
    const row = rows[r]!;
    const rawDate = row[iDate] ?? '';
    if (!rawDate) continue;

    const booking_date = parseStatementDate(rawDate);
    const rawVal = iValDate !== -1 && row[iValDate] ? row[iValDate]! : rawDate;
    const value_date = parseStatementDate(rawVal);
    const description = (row[iDesc] ?? '').trim();
    if (!description) {
      throw new Error(`BANK_CSV row ${r + 1}: empty description`);
    }

    let amount_agorot: number;
    if (iDebit !== -1 || iCredit !== -1) {
      const debit = iDebit !== -1 && row[iDebit] ? parseCsvAmountToAgorot(row[iDebit]!) : 0;
      const credit = iCredit !== -1 && row[iCredit] ? parseCsvAmountToAgorot(row[iCredit]!) : 0;
      if (debit < 0 || credit < 0) {
        throw new Error(`BANK_CSV row ${r + 1}: debit and credit columns must be non-negative`);
      }
      if (debit > 0 && credit > 0) {
        throw new Error(`BANK_CSV row ${r + 1}: both debit and credit are non-zero`);
      }
      amount_agorot = credit > 0 ? credit : -debit;
    } else {
      amount_agorot = parseCsvAmountToAgorot(row[iAmount] ?? '');
    }
    if (amount_agorot === 0) {
      throw new Error(`BANK_CSV row ${r + 1}: zero-amount transaction is not allowed`);
    }

    const reference = iRef !== -1 && row[iRef] ? row[iRef]!.trim() : undefined;
    const counterparty = iCounterparty !== -1 && row[iCounterparty] ? row[iCounterparty]!.trim() : undefined;
    const currency_code = iCcy !== -1 && row[iCcy] ? row[iCcy]!.trim().toUpperCase() : 'ILS';
    const running_balance_agorot =
      iBalance !== -1 && row[iBalance] ? parseCsvAmountToAgorot(row[iBalance]!) : undefined;

    let external_tx_id = iExtId !== -1 && row[iExtId] ? row[iExtId]!.trim() : '';
    if (!external_tx_id) {
      const baseKey = `${booking_date}|${value_date}|${amount_agorot}|${reference ?? ''}|${description}`;
      const occ = (seenKeys.get(baseKey) ?? 0) + 1;
      seenKeys.set(baseKey, occ);
      external_tx_id = `BANK_CSV:${sha256Hex(`${baseKey}#${occ}`).slice(0, 24)}`;
    }

    lines.push({
      booking_date,
      value_date,
      amount_agorot,
      currency_code,
      external_tx_id,
      description,
      ...(reference ? { reference } : {}),
      ...(counterparty ? { counterparty } : {}),
      ...(running_balance_agorot !== undefined ? { running_balance_agorot } : {}),
    });
  }

  if (lines.length === 0) {
    throw new Error('BANK_CSV produced zero transactions');
  }

  let period_from = lines[0]!.booking_date;
  let period_to = lines[0]!.booking_date;
  for (const l of lines) {
    if (l.booking_date < period_from) period_from = l.booking_date;
    if (l.booking_date > period_to) period_to = l.booking_date;
  }

  // Derive opening/closing balances only if every line has a running balance and they chain chronologically
  let opening_balance_agorot: number | undefined;
  let closing_balance_agorot: number | undefined;
  if (lines.every((l) => l.running_balance_agorot !== undefined)) {
    const first = lines[0]!;
    const candidateOpen = first.running_balance_agorot! - first.amount_agorot;
    let cursor = candidateOpen;
    let chains = true;
    for (const l of lines) {
      cursor += l.amount_agorot;
      if (cursor !== l.running_balance_agorot) {
        chains = false;
        break;
      }
    }
    if (chains) {
      opening_balance_agorot = candidateOpen;
      closing_balance_agorot = lines[lines.length - 1]!.running_balance_agorot!;
    }
  }

  return {
    source_kind: 'BANK_CSV',
    file_sha256_hex: sha256Hex(content),
    period_from,
    period_to,
    currency_code: lines[0]!.currency_code,
    ...(opening_balance_agorot !== undefined ? { opening_balance_agorot } : {}),
    ...(closing_balance_agorot !== undefined ? { closing_balance_agorot } : {}),
    lines,
  };
}

/**
 * Parses a SWIFT MT940 bank statement.
 * Supports tags: :20:, :25:, :28C:, :60F:/:60M:, :61:, :86:, :62F:/:62M:.
 */
export function parseMt940(content: string): ParsedBankStatementBatch {
  const clean = content.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const rawLines = clean.split('\n');

  // Group into tag entries: { tag, value }
  const tags: Array<{ tag: string; value: string }> = [];
  for (const line of rawLines) {
    const m = /^:(\d{2}[A-Z]?):(.*)$/.exec(line);
    if (m) {
      tags.push({ tag: m[1]!, value: m[2]! });
    } else if (line.trim() === '-' || line.trim() === '') {
      continue;
    } else if (tags.length > 0) {
      tags[tags.length - 1]!.value += '\n' + line;
    }
  }

  let statement_ref: string | undefined;
  let account_ref: string | undefined;
  let currency_code = 'ILS';
  let opening_balance_agorot: number | undefined;
  let closing_balance_agorot: number | undefined;
  let openingDate: string | undefined;
  let closingDate: string | undefined;

  const lines: ParsedBankFeedLine[] = [];
  let lineIndex = 0;

  const parseBalanceTag = (val: string, tagName: string): { amount: number; ccy: string; date: string } => {
    const m = /^([CD])(\d{6})([A-Z]{3})([0-9,]+)$/.exec(val.trim());
    if (!m) throw new Error(`invalid MT940 :${tagName}: balance field: "${val}"`);
    const sign = m[1] === 'C' ? 1 : -1;
    const d = parseMt940DateYYMMDD(m[2]!);
    const amt = parseMt940AmountToAgorot(m[4]!);
    return { amount: sign * amt, ccy: m[3]!, date: d.iso };
  };

  for (const entry of tags) {
    if (entry.tag === '20') {
      statement_ref = entry.value.trim();
    } else if (entry.tag === '25') {
      account_ref = entry.value.trim();
    } else if (entry.tag === '60F' || entry.tag === '60M') {
      const b = parseBalanceTag(entry.value, entry.tag);
      opening_balance_agorot = b.amount;
      currency_code = b.ccy;
      openingDate = b.date;
    } else if (entry.tag === '62F' || entry.tag === '62M') {
      const b = parseBalanceTag(entry.value, entry.tag);
      closing_balance_agorot = b.amount;
      currency_code = b.ccy;
      closingDate = b.date;
    } else if (entry.tag === '61') {
      lineIndex++;
      const firstLine = entry.value.split('\n')[0]!.trim();
      const extraLines = entry.value.split('\n').slice(1).join(' ').trim();
      const m = /^(\d{6})(\d{4})?(R?[CD])([A-Z])?([0-9,]+)([A-Z][A-Z0-9]{3})(.*)$/.exec(firstLine);
      if (!m) {
        throw new Error(`invalid MT940 :61: line ${lineIndex}: "${firstLine}"`);
      }
      const valDate = parseMt940DateYYMMDD(m[1]!);
      let booking_date = valDate.iso;
      if (m[2]) {
        const entryMonth = Number(m[2].slice(0, 2));
        const entryDay = Number(m[2].slice(2, 4));
        let entryYear = valDate.year;
        if (valDate.month === 1 && entryMonth === 12) entryYear -= 1;
        else if (valDate.month === 12 && entryMonth === 1) entryYear += 1;
        booking_date = formatIsoDate(entryYear, entryMonth, entryDay, m[2]);
      }
      const dcMark = m[3]!;
      const isCredit = dcMark === 'C' || dcMark === 'RD';
      const absAgorot = parseMt940AmountToAgorot(m[5]!);
      if (absAgorot === 0) {
        throw new Error(`MT940 :61: line ${lineIndex} has zero amount`);
      }
      const amount_agorot = isCredit ? absAgorot : -absAgorot;
      const bank_op_code = m[6]!;
      const refRaw = m[7]!.trim();
      const [custRef, bankRef] = refRaw.split('//').map((s) => s.trim());
      const reference = custRef && custRef !== 'NONREF' ? custRef : bankRef || undefined;
      const external_tx_id = `MT940:${statement_ref ?? 'STMT'}:${bankRef || custRef || String(lineIndex)}:${valDate.iso}:${amount_agorot}:${lineIndex}`;

      lines.push({
        booking_date,
        value_date: valDate.iso,
        amount_agorot,
        currency_code,
        external_tx_id,
        description: extraLines || `${bank_op_code}${reference ? ' ' + reference : ''}`,
        bank_op_code,
        ...(reference ? { reference } : {}),
      });
    } else if (entry.tag === '86') {
      if (lines.length === 0) {
        throw new Error('MT940 :86: tag appeared without preceding :61: transaction');
      }
      const desc = entry.value.replace(/\s+/g, ' ').trim();
      if (desc) {
        lines[lines.length - 1]!.description = desc;
      }
    }
  }

  if (lines.length === 0) {
    throw new Error('MT940 statement contains no :61: transaction lines');
  }

  let period_from = openingDate ?? lines[0]!.booking_date;
  let period_to = closingDate ?? lines[0]!.booking_date;
  for (const l of lines) {
    if (l.booking_date < period_from) period_from = l.booking_date;
    if (l.booking_date > period_to) period_to = l.booking_date;
  }

  return {
    source_kind: 'MT940',
    file_sha256_hex: sha256Hex(content),
    period_from,
    period_to,
    currency_code,
    ...(opening_balance_agorot !== undefined ? { opening_balance_agorot } : {}),
    ...(closing_balance_agorot !== undefined ? { closing_balance_agorot } : {}),
    ...(statement_ref ? { statement_ref } : {}),
    ...(account_ref ? { account_ref } : {}),
    lines,
  };
}

/**
 * Parses an Israeli corporate credit card CSV statement.
 * Supported columns (English or Hebrew):
 *   transaction_date / tx_date / date / תאריך_עסקה
 *   settlement_date / billing_date / billing_cycle_date / תאריך_חיוב
 *   merchant / description / שם_בית_עסק / בית_עסק / תיאור
 *   amount / billing_amount / סכום_חיוב / סכום (positive = charge/OUTFLOW, negative = refund/INFLOW)
 *   installments / תשלומים (e.g. "2/6" or "2 מתוך 6")
 *   last4 / card_last4 / 4_ספרות / כרטיס (strictly 4 digits — PCI SAQ-A)
 *   reference / voucher / שובר / אסמכתא (optional)
 */
export function parseCardCsv(content: string): ParsedBankStatementBatch {
  const rows = parseCsvRows(content);
  if (rows.length < 2) {
    throw new Error('CARD_CSV must contain a header row and at least one transaction row');
  }

  const headers = rows[0]!.map(normalizeHeader);
  const iTxDate = findColumn(headers, ['transaction_date', 'tx_date', 'date', 'תאריך_עסקה', 'תאריך']);
  const iSettleDate = findColumn(headers, ['settlement_date', 'billing_date', 'billing_cycle_date', 'תאריך_חיוב']);
  const iMerchant = findColumn(headers, ['merchant', 'description', 'שם_בית_עסק', 'בית_עסק', 'תיאור']);
  const iAmount = findColumn(headers, ['amount', 'billing_amount', 'סכום_חיוב', 'סכום']);
  const iInst = findColumn(headers, ['installments', 'תשלומים']);
  const iInstNo = findColumn(headers, ['installment_no', 'מספר_תשלום']);
  const iInstTot = findColumn(headers, ['installment_total', 'סך_תשלומים']);
  const iLast4 = findColumn(headers, ['last4', 'card_last4', '4_ספרות', 'כרטיס']);
  const iRef = findColumn(headers, ['reference', 'voucher', 'שובר', 'אסמכתא']);
  const iExtId = findColumn(headers, ['external_tx_id', 'tx_id', 'id']);
  const iCcy = findColumn(headers, ['currency', 'currency_code', 'מטבע']);

  if (iTxDate === -1) throw new Error('CARD_CSV missing transaction_date column');
  if (iMerchant === -1) throw new Error('CARD_CSV missing merchant/description column');
  if (iAmount === -1) throw new Error('CARD_CSV missing amount column');

  const lines: ParsedBankFeedLine[] = [];
  const seenKeys = new Map<string, number>();

  for (let r = 1; r < rows.length; r++) {
    const row = rows[r]!;
    const rawTxDate = row[iTxDate] ?? '';
    if (!rawTxDate) continue;

    const tx_date = parseStatementDate(rawTxDate);
    const rawSettle = iSettleDate !== -1 && row[iSettleDate] ? row[iSettleDate]! : rawTxDate;
    const settlement_date = parseStatementDate(rawSettle);
    const merchant = (row[iMerchant] ?? '').trim();
    if (!merchant) {
      throw new Error(`CARD_CSV row ${r + 1}: empty merchant/description`);
    }
    assertNoPanLikeSequence(merchant, 'merchant');

    // On a card statement, positive charge = OUTFLOW (negative amount_agorot); negative refund = INFLOW (positive amount_agorot).
    const chargeAgorot = parseCsvAmountToAgorot(row[iAmount] ?? '');
    if (chargeAgorot === 0) {
      throw new Error(`CARD_CSV row ${r + 1}: zero-amount card transaction is not allowed`);
    }
    const amount_agorot = -chargeAgorot;

    let installment_no: number | undefined;
    let installment_total: number | undefined;
    if (iInst !== -1 && row[iInst]) {
      const rawInst = row[iInst]!.trim();
      const im = /^(\d+)\s*(?:\/|of|מתוך)\s*(\d+)$/i.exec(rawInst);
      if (im) {
        installment_no = Number(im[1]);
        installment_total = Number(im[2]);
        if (installment_no < 1 || installment_total < installment_no) {
          throw new Error(`CARD_CSV row ${r + 1}: invalid installments "${rawInst}"`);
        }
      }
    } else if (iInstNo !== -1 && iInstTot !== -1 && row[iInstNo] && row[iInstTot]) {
      installment_no = Number(row[iInstNo]);
      installment_total = Number(row[iInstTot]);
      if (!Number.isInteger(installment_no) || !Number.isInteger(installment_total) || installment_no < 1 || installment_total < installment_no) {
        throw new Error(`CARD_CSV row ${r + 1}: invalid installment_no/installment_total`);
      }
    }

    let card_last4: string | undefined;
    if (iLast4 !== -1 && row[iLast4]) {
      const rawLast4 = row[iLast4]!.trim();
      assertNoPanLikeSequence(rawLast4, 'last4');
      if (!/^\d{4}$/.test(rawLast4)) {
        throw new Error(`CARD_CSV row ${r + 1}: last4 must be exactly 4 digits`);
      }
      card_last4 = rawLast4;
    }

    const reference = iRef !== -1 && row[iRef] ? row[iRef]!.trim() : undefined;
    const currency_code = iCcy !== -1 && row[iCcy] ? row[iCcy]!.trim().toUpperCase() : 'ILS';

    let external_tx_id = iExtId !== -1 && row[iExtId] ? row[iExtId]!.trim() : '';
    if (!external_tx_id) {
      const baseKey = `${tx_date}|${settlement_date}|${amount_agorot}|${card_last4 ?? ''}|${installment_no ?? ''}/${installment_total ?? ''}|${merchant}`;
      const occ = (seenKeys.get(baseKey) ?? 0) + 1;
      seenKeys.set(baseKey, occ);
      external_tx_id = `CARD_CSV:${sha256Hex(`${baseKey}#${occ}`).slice(0, 24)}`;
    }

    lines.push({
      booking_date: settlement_date,
      value_date: settlement_date,
      tx_date,
      billing_cycle_date: settlement_date,
      amount_agorot,
      currency_code,
      external_tx_id,
      description: merchant,
      counterparty: merchant,
      ...(reference ? { reference } : {}),
      ...(installment_no !== undefined ? { installment_no, installment_total } : {}),
      ...(card_last4 ? { card_last4 } : {}),
    });
  }

  if (lines.length === 0) {
    throw new Error('CARD_CSV produced zero transactions');
  }

  let period_from = lines[0]!.booking_date;
  let period_to = lines[0]!.booking_date;
  for (const l of lines) {
    if (l.booking_date < period_from) period_from = l.booking_date;
    if (l.booking_date > period_to) period_to = l.booking_date;
  }

  return {
    source_kind: 'CARD_CSV',
    file_sha256_hex: sha256Hex(content),
    period_from,
    period_to,
    currency_code: lines[0]!.currency_code,
    lines,
  };
}

export function parseBankStatement(format: BankStatementFormat, content: string): ParsedBankStatementBatch {
  switch (format) {
    case 'BANK_CSV':
      return parseBankCsv(content);
    case 'MT940':
      return parseMt940(content);
    case 'CARD_CSV':
      return parseCardCsv(content);
    default: {
      const _exhaustive: never = format;
      throw new Error(`unsupported statement format: ${String(_exhaustive)}`);
    }
  }
}
