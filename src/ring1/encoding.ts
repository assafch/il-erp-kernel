/**
 * Byte-level encoding, sanitization, and exact integer arithmetic helpers
 * for Israeli Tax Authority Open Format 1.31 (ISO-8859-8-i / CP-862) and PCN874.
 *
 * ZERO IEEE-754 floating-point math anywhere in monetary calculations.
 */

// Exact symmetric HALF_UP integer division (away from zero on exact ties)
export function roundHalfUpDiv(num: bigint, den: bigint): bigint {
  if (den <= 0n) {
    throw new RangeError(`Denominator must be positive, got ${den}`);
  }
  if (num === 0n) return 0n;
  const sign = num < 0n ? -1n : 1n;
  const absNum = num < 0n ? -num : num;
  return sign * ((2n * absNum + den) / (2n * den));
}

// Israeli 9-digit Tax / Company / ID check-digit validator (Modulo 10)
export function isValidIlId(id: string): boolean {
  if (!/^[0-9]{9}$/.test(id) || id === '000000000') return false;
  let sum = 0;
  for (let i = 0; i < 9; i++) {
    let prod = Number(id[i]) * (i % 2 === 0 ? 1 : 2);
    if (prod > 9) prod -= 9;
    sum += prod;
  }
  return sum % 10 === 0;
}

// ----------------------------------------------------------------------------
// ISO-8859-8-i (Logical Hebrew, 1-byte per char, 0xE0='א' .. 0xFA='ת')
// ----------------------------------------------------------------------------
const SANITIZE_MAP: Record<string, string> = {
  '\u20aa': 'NIS',
  '\u201c': '"',
  '\u201d': '"',
  '\u05f4': '"',
  '\u2018': "'",
  '\u2019': "'",
  '\u05f3': "'",
  '\u2013': '-',
  '\u2014': '-',
  '\r': ' ',
  '\n': ' ',
  '\t': ' ',
  '\x00': '',
};

export function sanitizeIso88598(input: string): string {
  let out = '';
  for (const ch of input) {
    const mapped = SANITIZE_MAP[ch];
    if (mapped !== undefined) {
      out += mapped;
      continue;
    }
    const cp = ch.codePointAt(0)!;
    if ((cp >= 0x20 && cp <= 0x7e) || (cp >= 0x05d0 && cp <= 0x05ea)) {
      out += ch;
    }
  }
  return out;
}

export function encodeIso88598(input: string): Buffer {
  const clean = sanitizeIso88598(input);
  const bytes = Buffer.alloc(clean.length);
  for (let i = 0; i < clean.length; i++) {
    const cp = clean.charCodeAt(i);
    if (cp >= 0x05d0 && cp <= 0x05ea) {
      bytes[i] = 0xe0 + (cp - 0x05d0);
    } else {
      bytes[i] = cp & 0x7f;
    }
  }
  return bytes;
}

export function decodeIso88598(buf: Buffer): string {
  let out = '';
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i]!;
    if (b >= 0xe0 && b <= 0xfa) {
      out += String.fromCharCode(0x05d0 + (b - 0xe0));
    } else if (b >= 0x20 && b <= 0x7e) {
      out += String.fromCharCode(b);
    } else if (b === 0x0d || b === 0x0a || b === 0x09) {
      out += String.fromCharCode(b);
    } else {
      out += ' ';
    }
  }
  return out;
}

// ----------------------------------------------------------------------------
// CP-862 (Legacy DOS Hebrew, 0x80='א' .. 0x9A='ת', Visual -> Logical)
// ----------------------------------------------------------------------------
export function decodeCp862Raw(buf: Buffer): string {
  let out = '';
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i]!;
    if (b >= 0x80 && b <= 0x9a) {
      out += String.fromCharCode(0x05d0 + (b - 0x80));
    } else if (b >= 0x20 && b <= 0x7e) {
      out += String.fromCharCode(b);
    } else {
      out += ' ';
    }
  }
  return out;
}

function isHebrewChar(ch: string): boolean {
  const cp = ch.charCodeAt(0);
  return cp >= 0x05d0 && cp <= 0x05ea;
}

function flipBracket(ch: string): string {
  switch (ch) {
    case '(': return ')';
    case ')': return '(';
    case '[': return ']';
    case ']': return '[';
    case '{': return '}';
    case '}': return '{';
    default: return ch;
  }
}

/**
 * Converts a legacy CP-862 visual-order Hebrew string to logical UTF-8.
 * If the string contains no Hebrew letters, returns it unchanged (trimmed).
 * When Hebrew is present, reverses overall visual order while keeping
 * contiguous LTR runs (ASCII letters/digits/decimals) in forward order.
 */
export function decodeCp862VisualToLogical(buf: Buffer): string {
  const raw = decodeCp862Raw(buf).trim();
  if (!raw) return '';
  let hasHebrew = false;
  for (let i = 0; i < raw.length; i++) {
    if (isHebrewChar(raw[i]!)) {
      hasHebrew = true;
      break;
    }
  }
  if (!hasHebrew) return raw;

  // Reverse the whole visual string and swap mirrored brackets
  const rev = Array.from(raw).reverse().map(flipBracket).join('');
  // Re-reverse contiguous ASCII alphanumeric/number runs so numbers & Latin tokens read LTR
  return rev.replace(/[A-Za-z0-9]+([.,/\-:][A-Za-z0-9]+)*/g, (m) =>
    Array.from(m).reverse().join('')
  );
}

// ----------------------------------------------------------------------------
// Fixed-Width Formatters for Open Format 1.31 & PCN874
// ----------------------------------------------------------------------------

/** X(n): Left-aligned ISO-8859-8, right-padded with ASCII spaces (0x20). */
export function fmtAlpha(val: string | null | undefined, byteLen: number): Buffer {
  const encoded = encodeIso88598(val ?? '');
  if (encoded.length >= byteLen) {
    return encoded.subarray(0, byteLen);
  }
  const out = Buffer.alloc(byteLen, 0x20);
  encoded.copy(out, 0);
  return out;
}

/** 9(n): Right-aligned ASCII digits, zero-padded on left. Rejects negatives and non-digits. */
export function fmtNum(val: string | number | bigint | null | undefined, len: number): Buffer {
  let digits: string;
  if (val === null || val === undefined) {
    digits = '0';
  } else if (typeof val === 'number') {
    if (!Number.isFinite(val) || !Number.isInteger(val)) {
      throw new RangeError(`Non-integer numeric value not allowed for 9(${len}): ${val}`);
    }
    if (val < 0) {
      throw new RangeError(`Negative value not allowed for 9(${len}): ${val}`);
    }
    digits = val.toString(10);
  } else if (typeof val === 'bigint') {
    if (val < 0n) {
      throw new RangeError(`Negative value not allowed for 9(${len}): ${val}`);
    }
    digits = val.toString(10);
  } else {
    if (val.startsWith('-')) {
      throw new RangeError(`Negative value not allowed for 9(${len}): '${val}'`);
    }
    if (!/^[0-9]*$/.test(val)) {
      throw new RangeError(`Non-digit character not allowed for 9(${len}): '${val}'`);
    }
    digits = val === '' ? '0' : val;
  }
  if (digits.length > len) {
    throw new RangeError(`Numeric overflow for 9(${len}): '${digits}'`);
  }
  return Buffer.from(digits.padStart(len, '0'), 'ascii');
}

/**
 * X9(intLen)v9(fracLen): Signed implied-decimal fixed field.
 * `scaledValue` is ALREADY in implied fractional units (e.g. agorot for v99, 10^-4 for v9999).
 * 0 is ALWAYS formatted with '+' sign!
 */
export function fmtSignedScaled(scaledValue: bigint, intLen: number, fracLen: number): Buffer {
  const sign = scaledValue < 0n ? '-' : '+';
  const absVal = scaledValue < 0n ? -scaledValue : scaledValue;
  const totalDigits = intLen + fracLen;
  const digits = absVal.toString(10);
  if (digits.length > totalDigits) {
    throw new RangeError(`Signed decimal overflow for X9(${intLen})v9(${fracLen}): ${scaledValue}`);
  }
  return Buffer.from(sign + digits.padStart(totalDigits, '0'), 'ascii');
}

/**
 * Convert FX amount stored in currency's native `minorUnits` (0..4)
 * into Open Format 1.31's implied 2-decimal `v99` integer representation!
 * Example: JPY (minorUnits = 0), 10,000 JPY -> 1,000,000 (= 10000.00 in v99).
 */
export function scaleFxMinorToV99(fxMinor: bigint, minorUnits: number): bigint {
  if (minorUnits === 2) return fxMinor;
  if (minorUnits < 2) {
    return fxMinor * 10n ** BigInt(2 - minorUnits);
  }
  return roundHalfUpDiv(fxMinor, 10n ** BigInt(minorUnits - 2));
}

/**
 * Format a calendar DATE (string YYYY-MM-DD or Date) into YYYYMMDD (8 ASCII bytes).
 *
 * BH-12: a Date here is a calendar date as node-pg returns a PostgreSQL DATE column: local midnight of the host time
 * zone (new Date(y, m, d)). Its local calendar parts are the stored date in every host time zone. Formatting it in
 * Asia/Jerusalem printed the previous day on a host east of Israel (Asia/Dubai). A real instant (timestamptz) must not
 * come here: cut it to its Asia/Jerusalem date in SQL ((ts AT TIME ZONE 'Asia/Jerusalem')::date, as the export views
 * do for C100[1205]) or use getJerusalemNowParts.
 */
export function fmtDate8(val: Date | string | null | undefined): Buffer {
  if (!val) return Buffer.from('00000000', 'ascii');
  if (typeof val === 'string') {
    const clean = val.slice(0, 10).replace(/-/g, '');
    if (/^[0-9]{8}$/.test(clean)) return Buffer.from(clean, 'ascii');
    throw new RangeError(`Invalid date string: ${val}`);
  }
  if (Number.isNaN(val.getTime())) throw new RangeError('Invalid date: NaN');
  const y = String(val.getFullYear()).padStart(4, '0');
  const m = String(val.getMonth() + 1).padStart(2, '0');
  const d = String(val.getDate()).padStart(2, '0');
  return Buffer.from(`${y}${m}${d}`, 'ascii');
}

export function getJerusalemNowParts(now: Date = new Date()): {
  yyyymmdd: string;
  hhmm: string;
  yy: string;
  mmddhhmm: string;
} {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Jerusalem',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).formatToParts(now);
  const y = parts.find((p) => p.type === 'year')!.value;
  const m = parts.find((p) => p.type === 'month')!.value;
  const d = parts.find((p) => p.type === 'day')!.value;
  const h = parts.find((p) => p.type === 'hour')!.value.replace('24', '00');
  const min = parts.find((p) => p.type === 'minute')!.value;
  return {
    yyyymmdd: `${y}${m}${d}`,
    hhmm: `${h}${min}`,
    yy: y.slice(2),
    mmddhhmm: `${m}${d}${h}${min}`,
  };
}

export const CRLF = Buffer.from('\r\n', 'ascii');
