// WP-14: Daily FX Rate Loader (Bank of Israel XML / JSON / CSV -> exact integer rate_micros + rate_unit).
// Invariant: ZERO IEEE-754 floats (no parseFloat / Number(decimal) arithmetic). All scaling uses pure integer strings & BigInt.
import type { Pool, PoolClient } from 'pg';

export type FxRateUnit = 1 | 100 | 1000;
export type FxRateSource = 'BOI_OFFICIAL' | 'MANUAL_OVERRIDE';

export interface FxRateInput {
  currencyCode: string;
  toCurrency?: string;
  rateDate: string;
  rateMicros: number;
  rateUnit: FxRateUnit;
  source?: FxRateSource;
}

export interface LoadFxRatesResult {
  loaded: number;
  rates: FxRateInput[];
}

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_CCY_RE = /^[A-Z]{3}$/;
const DECIMAL_RE = /^\+?(\d+)(?:\.(\d+))?$/;

/**
 * Pure integer string-to-micros converter (10^6 scale) with ROUND_HALF_UP.
 * Zero floating-point operations.
 */
export function parseDecimalToMicros(raw: string): number {
  const trimmed = raw.trim();
  const m = DECIMAL_RE.exec(trimmed);
  if (!m) {
    throw new Error(`INVALID_FX_RATE_DECIMAL: "${raw}" is not a positive decimal number`);
  }
  const intPart = m[1]!;
  const fracPart = m[2] ?? '';

  let microsBig: bigint;
  if (fracPart.length <= 6) {
    const padded = fracPart.padEnd(6, '0');
    microsBig = BigInt(intPart) * 1_000_000n + BigInt(padded);
  } else {
    const kept = fracPart.slice(0, 6);
    const roundDigit = fracPart.charCodeAt(6) - 48; // '0' = 48
    const carry = roundDigit >= 5 ? 1n : 0n;
    microsBig = BigInt(intPart) * 1_000_000n + BigInt(kept) + carry;
  }

  if (microsBig <= 0n || microsBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error(`INVALID_FX_RATE_RANGE: "${raw}" produces out-of-range rate_micros ${microsBig.toString()}`);
  }
  return Number(microsBig);
}

function parseRateUnit(raw: string | number | undefined): FxRateUnit {
  const s = String(raw ?? '1').trim();
  if (s === '1') return 1;
  if (s === '100') return 100;
  if (s === '1000') return 1000;
  throw new Error(`INVALID_FX_RATE_UNIT: "${s}" (expected 1, 100, or 1000)`);
}

function parseSource(raw: string | undefined, fallback: FxRateSource = 'BOI_OFFICIAL'): FxRateSource {
  const s = (raw ?? '').trim().toUpperCase();
  if (!s) return fallback;
  if (s === 'BOI_OFFICIAL' || s === 'MANUAL_OVERRIDE') return s;
  throw new Error(`INVALID_FX_SOURCE: "${raw}"`);
}

function normalizeDate(raw: string | undefined, fallback?: string): string {
  const candidate = (raw ?? fallback ?? '').trim().slice(0, 10);
  if (!ISO_DATE_RE.test(candidate)) {
    throw new Error(`INVALID_FX_RATE_DATE: "${raw ?? ''}" (expected YYYY-MM-DD)`);
  }
  return candidate;
}

function normalizeCurrency(raw: string | undefined): string {
  const code = (raw ?? '').trim().toUpperCase();
  if (!ISO_CCY_RE.test(code)) {
    throw new Error(`INVALID_FX_CURRENCY: "${raw ?? ''}"`);
  }
  return code;
}

function extractXmlTag(block: string, tag: string): string | undefined {
  const re = new RegExp(`<${tag}\\b[^>]*>([^<]*)</${tag}>`, 'i');
  const m = re.exec(block);
  return m?.[1]?.trim();
}

/**
 * Parse Bank of Israel official XML feed (`<CURRENCIES><LAST_UPDATE>...</LAST_UPDATE><CURRENCY>...</CURRENCY></CURRENCIES>`).
 */
export function parseBoiXmlRates(xml: string, fallbackDate?: string): FxRateInput[] {
  const lastUpdate = extractXmlTag(xml, 'LAST_UPDATE');
  const defaultDate = lastUpdate || fallbackDate;
  const out: FxRateInput[] = [];
  const blockRe = /<CURRENCY\b[^>]*>([\s\S]*?)<\/CURRENCY>/gi;
  let match: RegExpExecArray | null;
  while ((match = blockRe.exec(xml)) !== null) {
    const body = match[1]!;
    const codeRaw = extractXmlTag(body, 'CURRENCYCODE');
    const rateRaw = extractXmlTag(body, 'RATE');
    if (!codeRaw || !rateRaw) continue;
    const currencyCode = normalizeCurrency(codeRaw);
    if (currencyCode === 'ILS') continue;
    const unitRaw = extractXmlTag(body, 'UNIT');
    const dateRaw = extractXmlTag(body, 'LAST_UPDATE') ?? defaultDate;
    out.push({
      currencyCode,
      toCurrency: 'ILS',
      rateDate: normalizeDate(dateRaw),
      rateMicros: parseDecimalToMicros(rateRaw),
      rateUnit: parseRateUnit(unitRaw),
      source: 'BOI_OFFICIAL',
    });
  }
  return out;
}

/**
 * Parse Bank of Israel JSON payload (`{ exchangeRates: [...] }` or direct array of rate objects).
 * Numeric rate fields are converted to string before pure-integer decimal scaling (zero float math).
 */
export function parseBoiJsonRates(input: string | unknown, fallbackDate?: string): FxRateInput[] {
  const parsed: unknown = typeof input === 'string' ? JSON.parse(input) : input;
  const items: unknown[] = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).exchangeRates)
      ? ((parsed as Record<string, unknown>).exchangeRates as unknown[])
      : [];

  const out: FxRateInput[] = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const r = item as Record<string, unknown>;
    const codeRaw = (r.key ?? r.currencyCode ?? r.currency_code ?? r.from_currency) as string | undefined;
    if (!codeRaw) continue;
    const currencyCode = normalizeCurrency(String(codeRaw));
    if (currencyCode === 'ILS') continue;

    const rateMicrosRaw = r.rate_micros ?? r.rateMicros;
    let rateMicros: number;
    if (rateMicrosRaw !== undefined && rateMicrosRaw !== null && String(rateMicrosRaw).trim() !== '') {
      const mStr = String(rateMicrosRaw).trim();
      if (!/^\d+$/.test(mStr)) throw new Error(`INVALID_FX_RATE_MICROS: "${mStr}"`);
      const bi = BigInt(mStr);
      if (bi <= 0n || bi > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`INVALID_FX_RATE_MICROS: "${mStr}"`);
      rateMicros = Number(bi);
    } else {
      const rateRaw = r.currentExchangeRate ?? r.rate;
      if (rateRaw === undefined || rateRaw === null) continue;
      rateMicros = parseDecimalToMicros(String(rateRaw));
    }

    const unitRaw = (r.unit ?? r.rateUnit ?? r.rate_unit ?? 1) as string | number;
    const dateRaw = (r.lastUpdate ?? r.rateDate ?? r.rate_date) as string | undefined;
    const sourceRaw = r.source as string | undefined;

    out.push({
      currencyCode,
      toCurrency: normalizeCurrency(String(r.toCurrency ?? r.to_currency ?? 'ILS')),
      rateDate: normalizeDate(dateRaw, fallbackDate),
      rateMicros,
      rateUnit: parseRateUnit(unitRaw),
      source: parseSource(sourceRaw, 'BOI_OFFICIAL'),
    });
  }
  return out;
}

/**
 * Parse CSV daily FX rates (`currency_code,rate_date,rate[,rate_unit[,source]]` or `rate_micros` column).
 */
export function parseCsvFxRates(csv: string, defaultSource: FxRateSource = 'BOI_OFFICIAL'): FxRateInput[] {
  const lines = csv
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length < 2) return [];

  const headers = lines[0]!.split(',').map((h) => h.trim().toLowerCase());
  const idx = (names: string[]): number => headers.findIndex((h) => names.includes(h));

  const ccyIdx = idx(['currency_code', 'from_currency', 'currency', 'code']);
  const dateIdx = idx(['rate_date', 'date']);
  const rateIdx = idx(['rate', 'exchange_rate']);
  const microsIdx = idx(['rate_micros']);
  const unitIdx = idx(['rate_unit', 'unit']);
  const srcIdx = idx(['source']);
  const toIdx = idx(['to_currency']);

  if (ccyIdx < 0 || dateIdx < 0 || (rateIdx < 0 && microsIdx < 0)) {
    throw new Error('INVALID_FX_CSV_HEADER: expected currency_code, rate_date, and rate or rate_micros');
  }

  const out: FxRateInput[] = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i]!.split(',').map((c) => c.trim());
    const currencyCode = normalizeCurrency(cols[ccyIdx]);
    if (currencyCode === 'ILS') continue;
    const toCurrency = toIdx >= 0 && cols[toIdx] ? normalizeCurrency(cols[toIdx]) : 'ILS';
    const rateDate = normalizeDate(cols[dateIdx]);

    let rateMicros: number;
    if (microsIdx >= 0 && cols[microsIdx]) {
      if (!/^\d+$/.test(cols[microsIdx]!)) throw new Error(`INVALID_FX_RATE_MICROS: "${cols[microsIdx]}"`);
      const bi = BigInt(cols[microsIdx]!);
      if (bi <= 0n || bi > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`INVALID_FX_RATE_MICROS: "${cols[microsIdx]}"`);
      rateMicros = Number(bi);
    } else {
      rateMicros = parseDecimalToMicros(cols[rateIdx] ?? '');
    }

    const rateUnit = parseRateUnit(unitIdx >= 0 ? cols[unitIdx] : '1');
    const source = parseSource(srcIdx >= 0 ? cols[srcIdx] : undefined, defaultSource);

    out.push({ currencyCode, toCurrency, rateDate, rateMicros, rateUnit, source });
  }
  return out;
}

/**
 * Idempotently upsert parsed FX rates into `ledger.fx_rates` for a tenant inside a single transaction.
 */
export async function loadFxRates(
  pool: Pool | PoolClient,
  tenantId: string,
  rates: readonly FxRateInput[],
): Promise<LoadFxRatesResult> {
  if (rates.length === 0) return { loaded: 0, rates: [] };

  const isPool = 'connect' in pool && typeof (pool as Pool).connect === 'function';
  const client: PoolClient = isPool ? await (pool as Pool).connect() : (pool as PoolClient);
  try {
    await client.query('BEGIN');
    await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    const normalized: FxRateInput[] = [];
    for (const r of rates) {
      const currencyCode = normalizeCurrency(r.currencyCode);
      const toCurrency = normalizeCurrency(r.toCurrency ?? 'ILS');
      const rateDate = normalizeDate(r.rateDate);
      const rateUnit = parseRateUnit(r.rateUnit);
      const source = parseSource(r.source, 'BOI_OFFICIAL');
      if (!Number.isSafeInteger(r.rateMicros) || r.rateMicros <= 0) {
        throw new Error(`INVALID_FX_RATE_MICROS: ${r.rateMicros}`);
      }
      await client.query(
        `INSERT INTO ledger.fx_rates (tenant_id, from_currency, to_currency, rate_date, rate_unit, rate_micros, source)
         VALUES ($1, $2, $3, $4::date, $5, $6, $7)
         ON CONFLICT (tenant_id, from_currency, to_currency, rate_date, source) DO UPDATE
            SET rate_unit = EXCLUDED.rate_unit,
                rate_micros = EXCLUDED.rate_micros`,
        [tenantId, currencyCode, toCurrency, rateDate, rateUnit, r.rateMicros, source],
      );
      normalized.push({ currencyCode, toCurrency, rateDate, rateMicros: r.rateMicros, rateUnit, source });
    }
    await client.query('COMMIT');
    return { loaded: normalized.length, rates: normalized };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    if (isPool) client.release();
  }
}
