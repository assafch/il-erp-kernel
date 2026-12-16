// Minimal CBOR (RFC 8949) for WebAuthn: attestation objects and COSE keys. Definite lengths only (WebAuthn uses CTAP2
// canonical CBOR, which never has indefinite lengths). No tags, no floats. Maps keep integer and text keys as given.
// The encoder exists for the test authenticator and for round-trip checks; production only decodes.

export type CborValue = number | bigint | string | Buffer | boolean | null | undefined | CborValue[] | Map<CborValue, CborValue>;

const MAX_DEPTH = 16;
const MAX_ITEMS = 4096;

export class CborError extends Error {}

/** Decodes one item; `end` is the offset after it. Throws CborError on anything malformed or unsupported. */
export function cborDecodeFirst(buf: Buffer, start = 0): { value: CborValue; end: number } {
  let pos = start;
  const need = (n: number) => {
    if (pos + n > buf.length) throw new CborError('CBOR: truncated');
  };
  const readLen = (info: number): number => {
    if (info < 24) return info;
    if (info === 24) { need(1); return buf[pos++]!; }
    if (info === 25) { need(2); const v = buf.readUInt16BE(pos); pos += 2; return v; }
    if (info === 26) { need(4); const v = buf.readUInt32BE(pos); pos += 4; return v; }
    if (info === 27) {
      need(8);
      const v = buf.readBigUInt64BE(pos);
      pos += 8;
      if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new CborError('CBOR: length / integer too large');
      return Number(v);
    }
    throw new CborError('CBOR: indefinite or reserved length');
  };
  const item = (depth: number): CborValue => {
    if (depth > MAX_DEPTH) throw new CborError('CBOR: nested too deep');
    need(1);
    const ib = buf[pos++]!;
    const major = ib >> 5;
    const info = ib & 31;
    switch (major) {
      case 0: return readLen(info);
      case 1: return -1 - readLen(info);
      case 2: { const n = readLen(info); need(n); const b = Buffer.from(buf.subarray(pos, pos + n)); pos += n; return b; }
      case 3: { const n = readLen(info); need(n); const s = buf.toString('utf8', pos, pos + n); pos += n; return s; }
      case 4: {
        const n = readLen(info);
        if (n > MAX_ITEMS) throw new CborError('CBOR: array too long');
        const a: CborValue[] = [];
        for (let i = 0; i < n; i++) a.push(item(depth + 1));
        return a;
      }
      case 5: {
        const n = readLen(info);
        if (n > MAX_ITEMS) throw new CborError('CBOR: map too long');
        const m = new Map<CborValue, CborValue>();
        for (let i = 0; i < n; i++) {
          const k = item(depth + 1);
          if (typeof k !== 'number' && typeof k !== 'string') throw new CborError('CBOR: map keys must be integers or text');
          if (m.has(k)) throw new CborError('CBOR: duplicate map key');
          m.set(k, item(depth + 1));
        }
        return m;
      }
      case 7:
        if (info === 20) return false;
        if (info === 21) return true;
        if (info === 22) return null;
        if (info === 23) return undefined;
        throw new CborError('CBOR: floats and other simple values are not supported');
      default:
        throw new CborError('CBOR: tags are not supported');
    }
  };
  const value = item(0);
  return { value, end: pos };
}

/** Decodes exactly one item that fills the whole buffer. */
export function cborDecode(buf: Buffer): CborValue {
  const { value, end } = cborDecodeFirst(buf);
  if (end !== buf.length) throw new CborError('CBOR: trailing bytes');
  return value;
}

function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
  if (n < 0x10000) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
  if (n < 0x100000000) { const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b; }
  const b = Buffer.alloc(9);
  b[0] = (major << 5) | 27;
  b.writeBigUInt64BE(BigInt(n), 1);
  return b;
}

export function cborEncode(v: CborValue): Buffer {
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new CborError('CBOR: only safe integers');
    return v >= 0 ? head(0, v) : head(1, -1 - v);
  }
  if (typeof v === 'bigint') return cborEncode(Number(v));
  if (typeof v === 'string') { const b = Buffer.from(v, 'utf8'); return Buffer.concat([head(3, b.length), b]); }
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (v === false) return Buffer.from([0xf4]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === null) return Buffer.from([0xf6]);
  if (v === undefined) return Buffer.from([0xf7]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cborEncode)]);
  const parts: Buffer[] = [head(5, v.size)];
  for (const [k, x] of v) parts.push(cborEncode(k), cborEncode(x));
  return Buffer.concat(parts);
}
