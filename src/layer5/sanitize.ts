// Free-text hygiene for anything an agent or a client sends: strip BiDi overrides/isolates/marks and control characters
// (keeps \t and \n). Applied to every string in a parsed request body before it reaches the database.
// U+202A-U+202E embeddings/overrides, U+2066-U+2069 isolates, U+200E/U+200F/U+061C marks, U+200B-U+200D, U+FEFF,
// C0 controls except TAB/LF, DEL and C1 controls.
//
// BH-116: the walk has a depth limit. A small body can nest thousands of arrays; an unbounded recursive walk then throws
// RangeError (stack overflow) and the gateway answered 500. A body that nests deeper than MAX_JSON_DEPTH containers is
// refused with 400 JSON_TOO_DEEP before any other walk (schema parse, canonical JSON of the idempotency fingerprint,
// JSON.stringify for jsonb, the card-number walk in the database) sees it. The body size caps stay as they are.
// BH-119: a lone UTF-16 surrogate (a high surrogate without its low half, or a low one alone) is not text: PostgreSQL
// refuses it in json / jsonb ('invalid input syntax for type json') and a text parameter would carry a replacement
// character. It is refused with 400 INVALID_TEXT, never stripped or replaced silently.
import { ProblemError } from './errors.js';

const RANGES: Array<[number, number]> = [
  [0x202a, 0x202e], [0x2066, 0x2069], [0x200e, 0x200f], [0x061c, 0x061c], [0x200b, 0x200d], [0xfeff, 0xfeff],
  [0x0000, 0x0008], [0x000b, 0x001f], [0x007f, 0x009f],
];
const hex = (n: number): string => '\\u' + n.toString(16).padStart(4, '0');
const CLASS = `[${RANGES.map(([a, b]) => (a === b ? hex(a) : `${hex(a)}-${hex(b)}`)).join('')}]`;
const STRIP = new RegExp(CLASS, 'g');
const UNSAFE = new RegExp(CLASS);
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** Containers (objects and arrays) a request body may nest. The body itself is level 1. */
export const MAX_JSON_DEPTH = 64;

export const jsonTooDeep = () =>
  new ProblemError(400, 'JSON_TOO_DEEP', `the JSON body nests more than ${MAX_JSON_DEPTH} objects or arrays`);
export const loneSurrogate = () =>
  new ProblemError(400, 'INVALID_TEXT', 'a text value holds a lone UTF-16 surrogate (not valid Unicode text)');

export function stripUnsafeText(s: string): string {
  return s.replace(STRIP, '');
}

/** True when stripUnsafeText would change the string (a control, BiDi or zero-width format character). */
export function hasUnsafeText(s: string): boolean {
  return UNSAFE.test(s);
}

/** True when the string holds a lone UTF-16 surrogate. */
export function hasLoneSurrogate(s: string): boolean {
  return LONE_SURROGATE.test(s);
}

function cleanText(s: string): string {
  if (hasLoneSurrogate(s)) throw loneSurrogate();
  return stripUnsafeText(s);
}

/**
 * Strips unsafe characters from every string and every object key. Throws 400 JSON_TOO_DEEP for a value that nests more
 * than MAX_JSON_DEPTH containers and 400 INVALID_TEXT for a lone surrogate. Recursion is bounded by the depth limit.
 */
export function sanitizeDeep<T>(value: T, depth = 0): T {
  if (typeof value === 'string') return cleanText(value) as T;
  if (value && typeof value === 'object') {
    if (depth >= MAX_JSON_DEPTH) throw jsonTooDeep();
    if (Array.isArray(value)) return value.map((v) => sanitizeDeep(v, depth + 1)) as T;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[cleanText(k)] = sanitizeDeep(v, depth + 1);
    return out as T;
  }
  return value;
}

/**
 * The same depth and lone-surrogate checks as sanitizeDeep, without changing anything: for callers that decide per field
 * whether to strip or to refuse (the identity routes). Iterative, so any depth is safe to inspect.
 */
export function assertJsonInput(value: unknown): void {
  const stack: Array<[unknown, number]> = [[value, 0]];
  while (stack.length > 0) {
    const [v, depth] = stack.pop()!;
    if (typeof v === 'string') {
      if (hasLoneSurrogate(v)) throw loneSurrogate();
    } else if (v && typeof v === 'object') {
      if (depth >= MAX_JSON_DEPTH) throw jsonTooDeep();
      if (Array.isArray(v)) {
        for (const x of v) stack.push([x, depth + 1]);
      } else {
        for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
          if (hasLoneSurrogate(k)) throw loneSurrogate();
          stack.push([x, depth + 1]);
        }
      }
    }
  }
}
