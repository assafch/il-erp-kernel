// RFC 8785 (JCS) canonical JSON for the payloads Layer 5 hashes.
// Same scope as ledger.jcs(jsonb): ASCII object keys, strings, booleans, null, safe integers. Anything else throws,
// so a payload can never be hashed here in a form the database would print differently (or vice versa).
import { createHash } from 'node:crypto';

export class JcsUnsupportedError extends Error {
  readonly code = 'JCS_UNSUPPORTED';
}

export function jcs(value: unknown): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'string':
      return JSON.stringify(value);
    case 'number':
      if (!Number.isSafeInteger(value)) throw new JcsUnsupportedError(`JCS_UNSUPPORTED: only safe integers (got ${value})`);
      return String(value);
    case 'object': {
      if (Array.isArray(value)) return `[${value.map((v) => jcs(v)).join(',')}]`;
      const keys = Object.keys(value as Record<string, unknown>).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      return `{${keys
        .map((k) => {
          if (!/^[\x20-\x7e]*$/.test(k)) throw new JcsUnsupportedError('JCS_UNSUPPORTED: non-ASCII object key');
          return `${JSON.stringify(k)}:${jcs((value as Record<string, unknown>)[k])}`;
        })
        .join(',')}}`;
    }
    default:
      throw new JcsUnsupportedError(`JCS_UNSUPPORTED: ${typeof value}`);
  }
}

export function jcsSha256(value: unknown): Buffer {
  return createHash('sha256').update(jcs(value), 'utf8').digest();
}
