// Layer 5 — webhook signature (spec §2.1, L5-ADJ-16, torture #29 / #31).
// One header: X-IL-ERP-Signature: t=<unix seconds>,v1=<hex primary>[,v1=<hex secondary>]
// plus X-IL-ERP-Event-Id. The MAC binds the event id, the method and the path:
//   HMAC-SHA256(secret, t || '.' || event_id || '.' || 'POST' || '.' || canonical_path || '.' || raw_body)
import crypto from 'node:crypto';

export const SIGNATURE_HEADER = 'X-IL-ERP-Signature';
export const EVENT_ID_HEADER = 'X-IL-ERP-Event-Id';
export const REPLAY_TOLERANCE_SECONDS = 300;

export interface SignInput {
  timestampSec: number;
  eventId: string;
  /** path + query exactly as sent, e.g. "/hooks/erp?x=1" */
  canonicalPath: string;
  rawBody: Buffer | string;
}

function mac(secret: Buffer, input: SignInput): Buffer {
  const h = crypto.createHmac('sha256', secret);
  h.update(`${input.timestampSec}.${input.eventId}.POST.${input.canonicalPath}.`, 'utf8');
  h.update(typeof input.rawBody === 'string' ? Buffer.from(input.rawBody, 'utf8') : input.rawBody);
  return h.digest();
}

/**
 * Sign with every secret still valid: [primary] normally, [primary, secondary] during a
 * rotation grace window. Receivers holding either secret verify the same request.
 */
export function signWebhook(secrets: ReadonlyArray<Buffer>, input: SignInput): string {
  if (secrets.length < 1 || secrets.length > 2) throw new Error('WEBHOOK_SIGN_SECRETS: one or two secrets');
  if (!Number.isSafeInteger(input.timestampSec)) throw new Error('WEBHOOK_SIGN_TIMESTAMP: integer seconds');
  return [`t=${input.timestampSec}`, ...secrets.map((s) => `v1=${mac(s, input).toString('hex')}`)].join(',');
}

export function parseSignatureHeader(header: string): { t: number; v1: string[] } | null {
  let t: number | null = null;
  const v1: string[] = [];
  for (const part of header.split(',')) {
    const i = part.indexOf('=');
    if (i <= 0) return null;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k === 't') {
      if (t !== null || !/^[0-9]{1,12}$/.test(v)) return null;
      t = Number(v);
    } else if (k === 'v1') {
      if (!/^[0-9a-f]{64}$/.test(v)) return null;
      v1.push(v);
    }
  }
  return t === null || v1.length === 0 ? null : { t, v1 };
}

/** Receiver-side check (constant-time compare, ±300 s replay window). */
export function verifyWebhookSignature(params: {
  header: string;
  eventIdHeader: string;
  canonicalPath: string;
  rawBody: Buffer | string;
  secret: Buffer;
  nowSec?: number;
  toleranceSec?: number;
}): boolean {
  const parsed = parseSignatureHeader(params.header);
  if (!parsed) return false;
  const now = params.nowSec ?? Math.floor(Date.now() / 1000);
  if (Math.abs(now - parsed.t) > (params.toleranceSec ?? REPLAY_TOLERANCE_SECONDS)) return false;
  const expected = mac(params.secret, {
    timestampSec: parsed.t,
    eventId: params.eventIdHeader,
    canonicalPath: params.canonicalPath,
    rawBody: params.rawBody,
  });
  let ok = false;
  for (const candidate of parsed.v1) {
    const got = Buffer.from(candidate, 'hex');
    if (got.length === expected.length && crypto.timingSafeEqual(got, expected)) ok = true;
  }
  return ok;
}
