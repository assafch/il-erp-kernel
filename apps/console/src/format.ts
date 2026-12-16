// HTML escaping and integer money/quantity formatting for the console. No floats: every amount is formatted from its
// integer (or base-10 string) representation with BigInt.

export function esc(v: unknown): string {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toBig(v: unknown): bigint | null {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number' && Number.isSafeInteger(v)) return BigInt(v);
  if (typeof v === 'string' && /^[+-]?\d+$/.test(v)) return BigInt(v);
  return null;
}

function groupThousands(digits: string): string {
  return digits.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

/** Integer scaled by 10^scale -> fixed decimal string with thousands separators ("-1,234.50"). */
export function scaledDecimal(v: unknown, scale: number, minFraction = scale): string {
  const b = toBig(v);
  if (b === null) return String(v ?? '');
  const neg = b < 0n;
  const abs = neg ? -b : b;
  const div = 10n ** BigInt(scale);
  const whole = abs / div;
  let frac = scale > 0 ? (abs % div).toString().padStart(scale, '0') : '';
  while (frac.length > minFraction && frac.endsWith('0')) frac = frac.slice(0, -1);
  return `${neg ? '-' : ''}${groupThousands(whole.toString())}${frac ? `.${frac}` : ''}`;
}

/** agorot (10^-2 ILS) -> "₪ 1,180.00" */
export function shekels(agorot: unknown): string {
  const b = toBig(agorot);
  return b === null ? String(agorot ?? '') : `₪ ${scaledDecimal(b, 2)}`;
}

/** micros (10^-6 ILS, unit prices) -> "₪ 100.00" (2 to 6 decimals) */
export function shekelsFromMicros(micros: unknown): string {
  const b = toBig(micros);
  return b === null ? String(micros ?? '') : `₪ ${scaledDecimal(b, 6, 2)}`;
}

/** quantity_scaled4 -> "10" / "2.5" */
export function quantity(scaled4: unknown): string {
  return scaledDecimal(scaled4, 4, 0);
}

/** basis points -> "18.00%" */
export function percentBps(bps: unknown): string {
  const b = toBig(bps);
  return b === null ? String(bps ?? '') : `${scaledDecimal(b, 2)}%`;
}

/** Formats one value by its column / key name suffix. Returns escaped HTML. */
export function formatByKey(key: string, v: unknown): string {
  if (v === null || v === undefined) return '';
  if (/_agorot$/.test(key)) return esc(shekels(v));
  if (/_micros$/.test(key)) return esc(shekelsFromMicros(v));
  if (/_scaled4$/.test(key)) return esc(quantity(v));
  if (/_bps$/.test(key)) return esc(percentBps(v));
  if (typeof v === 'boolean') return v ? 'כן' : 'לא';
  if (v instanceof Date) return esc(isoDate(v));
  return esc(v);
}

/** pg returns DATE columns as local-midnight Date objects: print the calendar date, not a UTC shift. */
export function isoDate(d: Date): string {
  if (d.getHours() === 0 && d.getMinutes() === 0 && d.getSeconds() === 0) {
    const p = (n: number) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  }
  return d.toISOString();
}
