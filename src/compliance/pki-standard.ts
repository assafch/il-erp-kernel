/**
 * Standards-compliant PKI structures for the PAdES signing stack (REG-03 / REG-04).
 *
 * All ASN.1 encoding/decoding goes through `asn1js` + `pkijs` (no hand-rolled DER):
 *   - RFC 5280 X.509 v3 certificates and v2 CRLs
 *   - RFC 6960 OCSP responses (BasicOCSPResponse inside OCSPResponse)
 *   - RFC 5652 CMS SignedData (detached, CAdES-BES signed attributes, ESS signingCertificateV2)
 *   - RFC 3161 TimeStampToken (ContentInfo -> SignedData -> id-ct-TSTInfo)
 *
 * Cryptographic signing and verification use synchronous `node:crypto` so the public signing
 * API stays synchronous; pkijs' async WebCrypto sign/verify helpers are never used.
 * Every builder self-verifies its own output before returning it (fail closed).
 */
import crypto from 'node:crypto';
import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';

// ----------------------------------------------------------------------------
// Object identifiers
// ----------------------------------------------------------------------------

export const OID_ID_DATA = '1.2.840.113549.1.7.1';
export const OID_ID_SIGNED_DATA = '1.2.840.113549.1.7.2';
export const OID_CT_TST_INFO = '1.2.840.113549.1.9.16.1.4';
export const OID_ATTR_CONTENT_TYPE = '1.2.840.113549.1.9.3';
export const OID_ATTR_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
export const OID_ATTR_SIGNING_TIME = '1.2.840.113549.1.9.5';
export const OID_ATTR_SIGNING_CERT_V1 = '1.2.840.113549.1.9.16.2.12';
export const OID_ATTR_SIGNING_CERT_V2 = '1.2.840.113549.1.9.16.2.47';
export const OID_ATTR_SIGNATURE_TIMESTAMP_TOKEN = '1.2.840.113549.1.9.16.2.14';
export const OID_ATTR_REVOCATION_VALUES = '1.2.840.113549.1.9.16.2.24';
export const OID_ATTR_ADBE_REVOCATION_INFO_ARCHIVAL = '1.2.840.113583.1.1.8';
export const OID_SHA1 = '1.3.14.3.2.26';
export const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
export const OID_SHA384 = '2.16.840.1.101.3.4.2.2';
export const OID_SHA512 = '2.16.840.1.101.3.4.2.3';
export const OID_ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';
export const OID_ECDSA_WITH_SHA384 = '1.2.840.10045.4.3.3';
export const OID_ECDSA_WITH_SHA512 = '1.2.840.10045.4.3.4';
export const OID_RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
export const OID_SHA256_WITH_RSA = '1.2.840.113549.1.1.11';
export const OID_SHA384_WITH_RSA = '1.2.840.113549.1.1.12';
export const OID_SHA512_WITH_RSA = '1.2.840.113549.1.1.13';
export const OID_EXT_SUBJECT_KEY_ID = '2.5.29.14';
export const OID_EXT_KEY_USAGE = '2.5.29.15';
export const OID_EXT_BASIC_CONSTRAINTS = '2.5.29.19';
export const OID_EXT_CRL_NUMBER = '2.5.29.20';
export const OID_EXT_CERT_POLICIES = '2.5.29.32';
export const OID_EXT_AUTHORITY_KEY_ID = '2.5.29.35';
export const OID_EXT_EXTENDED_KEY_USAGE = '2.5.29.37';
export const OID_EXT_QC_STATEMENTS = '1.3.6.1.5.5.7.1.3';
export const OID_EKU_TIMESTAMPING = '1.3.6.1.5.5.7.3.8';
export const OID_OCSP_BASIC = '1.3.6.1.5.5.7.48.1.1';
export const OID_ETSI_QCS_QC_COMPLIANCE = '0.4.0.1862.1.1';
export const OID_ETSI_QCS_QC_SSCD = '0.4.0.1862.1.4';

const DN_ATTRIBUTE_OIDS: Record<string, { oid: string; printable: boolean }> = {
  CN: { oid: '2.5.4.3', printable: false },
  SERIALNUMBER: { oid: '2.5.4.5', printable: true },
  C: { oid: '2.5.4.6', printable: true },
  L: { oid: '2.5.4.7', printable: false },
  ST: { oid: '2.5.4.8', printable: false },
  O: { oid: '2.5.4.10', printable: false },
  OU: { oid: '2.5.4.11', printable: false },
  ORGANIZATIONIDENTIFIER: { oid: '2.5.4.97', printable: false },
};
const DN_OID_TO_SHORT: Record<string, string> = Object.fromEntries(
  Object.entries(DN_ATTRIBUTE_OIDS).map(([k, v]) => [v.oid, k === 'SERIALNUMBER' ? 'serialNumber' : k === 'ORGANIZATIONIDENTIFIER' ? 'organizationIdentifier' : k])
);

const HASH_BY_DIGEST_OID: Record<string, string> = {
  [OID_SHA1]: 'sha1',
  [OID_SHA256]: 'sha256',
  [OID_SHA384]: 'sha384',
  [OID_SHA512]: 'sha512',
};

// ----------------------------------------------------------------------------
// Buffer <-> ArrayBuffer helpers
// ----------------------------------------------------------------------------

export function toArrayBuffer(buf: Buffer | Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(buf.byteLength);
  copy.set(buf);
  return copy.buffer;
}

export function toBuffer(data: ArrayBuffer | Uint8Array | ArrayBufferView): Buffer {
  if (data instanceof ArrayBuffer) return Buffer.from(new Uint8Array(data));
  const v = data as ArrayBufferView;
  return Buffer.from(new Uint8Array(v.buffer, v.byteOffset, v.byteLength));
}

function derOf(schema: { toBER(sizeOnly?: boolean): ArrayBuffer }): Buffer {
  return toBuffer(schema.toBER(false));
}

/** Parses exactly one DER element from `der` (trailing bytes are rejected unless `allowTrailing`). */
export function parseAsn1(der: Buffer, label: string, allowTrailing = false): asn1js.AsnType {
  const res = asn1js.fromBER(toArrayBuffer(der));
  if (res.offset === -1) {
    throw new Error(`ASN1_PARSE_FAILED: ${label}: ${res.result.error || 'invalid BER/DER'}`);
  }
  if (!allowTrailing && res.offset !== der.length) {
    throw new Error(`ASN1_TRAILING_BYTES: ${label}: ${der.length - res.offset} unexpected trailing bytes`);
  }
  return res.result;
}

/** Returns the byte length of the first complete DER element in `buf` (used to strip /Contents zero padding). */
export function firstDerElementLength(buf: Buffer): number {
  const res = asn1js.fromBER(toArrayBuffer(buf));
  if (res.offset === -1 || res.offset <= 0) {
    throw new Error(`ASN1_PARSE_FAILED: /Contents: ${res.result.error || 'invalid BER/DER'}`);
  }
  return res.offset;
}

function rawOf(block: asn1js.AsnType): Buffer {
  const view = (block as unknown as { valueBeforeDecodeView?: Uint8Array }).valueBeforeDecodeView;
  if (!view || view.byteLength === 0) throw new Error('ASN1_RAW_ENCODING_UNAVAILABLE');
  return toBuffer(view);
}

function constructedChildren(block: asn1js.AsnType): asn1js.AsnType[] {
  const vb = (block as unknown as { valueBlock?: { value?: unknown } }).valueBlock;
  return Array.isArray(vb?.value) ? (vb!.value as asn1js.AsnType[]) : [];
}

function isContextTag(block: asn1js.AsnType, tagNumber: number): boolean {
  return block.idBlock.tagClass === 3 && block.idBlock.tagNumber === tagNumber;
}

function sha(alg: string, data: Buffer): Buffer {
  return crypto.createHash(alg).update(data).digest();
}

/** X.690 DER SET OF ordering (octet-string comparison, shorter padded with trailing zero octets). */
function compareDerSetOf(a: Buffer, b: Buffer): number {
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = i < a.length ? a[i]! : 0;
    const y = i < b.length ? b[i]! : 0;
    if (x !== y) return x - y;
  }
  return a.length - b.length;
}

// ----------------------------------------------------------------------------
// Keys & signature algorithms
// ----------------------------------------------------------------------------

export type KeyInput = string | Buffer | crypto.KeyObject;

export function toPublicKey(key: KeyInput): crypto.KeyObject {
  if (key instanceof crypto.KeyObject) {
    return key.type === 'public' ? key : crypto.createPublicKey(key);
  }
  return crypto.createPublicKey(key);
}

export function toPrivateKey(key: KeyInput): crypto.KeyObject {
  if (key instanceof crypto.KeyObject) return key;
  return crypto.createPrivateKey(key);
}

export function spkiDerOf(key: KeyInput): Buffer {
  return toPublicKey(key).export({ type: 'spki', format: 'der' }) as Buffer;
}

export function spkiSha256Hex(key: KeyInput): string {
  return sha('sha256', spkiDerOf(key)).toString('hex');
}

/** subjectPublicKey BIT STRING contents (RFC 5280 key identifier / RFC 6960 issuerKeyHash input). */
export function subjectPublicKeyBits(key: KeyInput): Buffer {
  const pki = pkijs.PublicKeyInfo.fromBER(toArrayBuffer(spkiDerOf(key)));
  return toBuffer(pki.subjectPublicKey.valueBlock.valueHexView);
}

export function keyIdentifierOf(key: KeyInput): Buffer {
  return sha('sha1', subjectPublicKeyBits(key));
}

/** Signature AlgorithmIdentifier (SHA-256) matching the key type (EC -> ecdsa-with-SHA256, RSA -> sha256WithRSAEncryption). */
export function signatureAlgorithmFor(key: KeyInput): pkijs.AlgorithmIdentifier {
  const kind = toPublicKey(key).asymmetricKeyType;
  if (kind === 'ec') return new pkijs.AlgorithmIdentifier({ algorithmId: OID_ECDSA_WITH_SHA256 });
  if (kind === 'rsa') {
    return new pkijs.AlgorithmIdentifier({ algorithmId: OID_SHA256_WITH_RSA, algorithmParams: new asn1js.Null() });
  }
  throw new Error(`PKI_UNSUPPORTED_KEY_TYPE: '${String(kind)}' (supported: EC, RSA)`);
}

function signSha256(data: Buffer, privateKey: KeyInput): Buffer {
  const key = toPrivateKey(privateKey);
  if (key.asymmetricKeyType === 'ec') return crypto.sign('sha256', data, { key, dsaEncoding: 'der' });
  if (key.asymmetricKeyType === 'rsa') return crypto.sign('sha256', data, key);
  throw new Error(`PKI_UNSUPPORTED_KEY_TYPE: '${String(key.asymmetricKeyType)}'`);
}

/**
 * Verifies `signature` over `data` with `publicKey` under the given signature algorithm OID.
 * `digestAlgOid` is required only when the signature algorithm is bare `rsaEncryption` (CMS).
 * Unknown algorithms or key/algorithm mismatches return false (fail closed).
 */
export function verifySignatureWithAlgorithm(params: {
  data: Buffer;
  signature: Buffer;
  publicKey: KeyInput;
  signatureAlgOid: string;
  digestAlgOid?: string;
}): boolean {
  let key: crypto.KeyObject;
  try {
    key = toPublicKey(params.publicKey);
  } catch {
    return false;
  }
  const ecMap: Record<string, string> = {
    [OID_ECDSA_WITH_SHA256]: 'sha256',
    [OID_ECDSA_WITH_SHA384]: 'sha384',
    [OID_ECDSA_WITH_SHA512]: 'sha512',
  };
  const rsaMap: Record<string, string> = {
    [OID_SHA256_WITH_RSA]: 'sha256',
    [OID_SHA384_WITH_RSA]: 'sha384',
    [OID_SHA512_WITH_RSA]: 'sha512',
  };
  try {
    if (ecMap[params.signatureAlgOid]) {
      if (key.asymmetricKeyType !== 'ec') return false;
      return crypto.verify(ecMap[params.signatureAlgOid]!, params.data, { key, dsaEncoding: 'der' }, params.signature);
    }
    let rsaHash = rsaMap[params.signatureAlgOid];
    if (!rsaHash && params.signatureAlgOid === OID_RSA_ENCRYPTION && params.digestAlgOid) {
      const h = HASH_BY_DIGEST_OID[params.digestAlgOid];
      rsaHash = h && h !== 'sha1' ? h : undefined;
    }
    if (rsaHash) {
      if (key.asymmetricKeyType !== 'rsa') return false;
      return crypto.verify(rsaHash, params.data, key, params.signature);
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Normalizes an ECDSA signature to DER `Ecdsa-Sig-Value` (PKCS#11 `CKM_ECDSA` returns raw r||s).
 * RSA signatures are returned unchanged.
 */
export function normalizeSignatureForCms(signature: Buffer, publicKey: KeyInput): Buffer {
  const key = toPublicKey(publicKey);
  if (key.asymmetricKeyType !== 'ec') return signature;
  const looksDer = (() => {
    try {
      const res = asn1js.fromBER(toArrayBuffer(signature));
      if (res.offset !== signature.length || !(res.result instanceof asn1js.Sequence)) return false;
      const kids = constructedChildren(res.result);
      return kids.length === 2 && kids.every((k) => k instanceof asn1js.Integer);
    } catch {
      return false;
    }
  })();
  if (looksDer) return signature;
  const curve = key.asymmetricKeyDetails?.namedCurve;
  const coordLen = curve === 'prime256v1' ? 32 : curve === 'secp384r1' ? 48 : curve === 'secp521r1' ? 66 : 0;
  if (coordLen === 0 || signature.length !== coordLen * 2) {
    throw new Error(
      `SIGNING_EXTERNAL_SIGNATURE_FORMAT_INVALID: ECDSA signature must be DER Ecdsa-Sig-Value or raw r||s (${coordLen * 2} bytes), got ${signature.length} bytes`
    );
  }
  const toInt = (b: Buffer): asn1js.Integer => {
    let start = 0;
    while (start < b.length - 1 && b[start] === 0) start++;
    let t = b.subarray(start);
    if (t[0]! & 0x80) t = Buffer.concat([Buffer.from([0]), t]);
    return new asn1js.Integer({ valueHex: toArrayBuffer(t) });
  };
  return derOf(
    new asn1js.Sequence({ value: [toInt(signature.subarray(0, coordLen)), toInt(signature.subarray(coordLen))] })
  );
}

// ----------------------------------------------------------------------------
// Names & serial numbers
// ----------------------------------------------------------------------------

/** Builds an X.501 Name from 'CN=..., O=..., C=IL' (RDNs encoded in the written order). */
export function buildName(dn: string): pkijs.RelativeDistinguishedNames {
  const trimmed = dn.trim();
  const parts = /^[A-Za-z]+\s*=/.test(trimmed) ? trimmed.split(/,\s*(?=[A-Za-z]+\s*=)/) : [`CN=${trimmed || 'IL-ERP'}`];
  return buildNameFromAttributes(
    parts.map((part) => {
      const eq = part.indexOf('=');
      return [part.slice(0, eq).trim(), part.slice(eq + 1).trim()] as [string, string];
    }),
    dn
  );
}

/** Builds an X.501 Name from ordered [shortName, value] pairs (values may contain commas). */
export function buildNameFromAttributes(attrs: Array<[string, string]>, label = 'Name'): pkijs.RelativeDistinguishedNames {
  const typesAndValues: pkijs.AttributeTypeAndValue[] = [];
  for (const [rawKey, value] of attrs) {
    const key = rawKey.trim().toUpperCase();
    const spec = DN_ATTRIBUTE_OIDS[key];
    if (!spec) throw new Error(`X509_UNSUPPORTED_DN_ATTRIBUTE: '${key}' in '${label}'`);
    if (!value) throw new Error(`X509_EMPTY_DN_ATTRIBUTE: '${key}' in '${label}'`);
    const usePrintable = spec.printable && /^[A-Za-z0-9 '()+,\-./:=?]+$/.test(value);
    const v = key === 'C' ? value.slice(0, 2).toUpperCase() : value;
    typesAndValues.push(
      new pkijs.AttributeTypeAndValue({
        type: spec.oid,
        value: usePrintable ? new asn1js.PrintableString({ value: v }) : new asn1js.Utf8String({ value: v }),
      })
    );
  }
  // One single-valued RDN (SET) per attribute. pkijs' own toSchema() would put every attribute into a single
  // multi-valued RDN, so encode explicitly and re-parse so pkijs keeps (and re-emits) these exact bytes.
  const nameDer = derOf(new asn1js.Sequence({ value: typesAndValues.map((tv) => new asn1js.Set({ value: [tv.toSchema()] })) }));
  return new pkijs.RelativeDistinguishedNames({ schema: parseAsn1(nameDer, 'Name') });
}

export interface NameAttribute {
  oid: string;
  shortName: string;
  value: string;
}

export function nameAttributes(name: pkijs.RelativeDistinguishedNames): NameAttribute[] {
  return name.typesAndValues.map((tv) => {
    const raw = tv.value as unknown as { valueBlock?: { value?: unknown } };
    const value = typeof raw?.valueBlock?.value === 'string' ? (raw.valueBlock.value as string) : String(raw?.valueBlock?.value ?? '');
    return { oid: tv.type, shortName: DN_OID_TO_SHORT[tv.type] ?? tv.type, value };
  });
}

export function nameToString(name: pkijs.RelativeDistinguishedNames): string {
  return nameAttributes(name)
    .map((a) => `${a.shortName}=${a.value}`)
    .join(', ');
}

/**
 * Encodes a human certificate serial label as a positive INTEGER (<= 20 octets, RFC 5280 4.1.2.2):
 * printable labels <= 20 chars are carried as their ASCII bytes, even-length hex as raw bytes,
 * anything longer is replaced by a truncated SHA-256 digest.
 */
export function encodeSerialBytes(serial: string): Buffer {
  const s = serial.trim();
  let bytes: Buffer;
  if (/^[\x21-\x7e]{1,20}$/.test(s) && !/^0+$/.test(s)) bytes = Buffer.from(s, 'ascii');
  else if (/^[0-9a-fA-F]{2,40}$/.test(s) && s.length % 2 === 0 && !/^0+$/.test(s)) bytes = Buffer.from(s, 'hex');
  else {
    bytes = Buffer.from(sha('sha256', Buffer.from(s, 'utf8')).subarray(0, 16));
    bytes[0] = (bytes[0]! & 0x7f) | 0x01;
  }
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  let out = bytes.subarray(start);
  if (out[0]! & 0x80) out = Buffer.concat([Buffer.from([0]), out]);
  return out;
}

/** Inverse of `encodeSerialBytes` for printable labels; otherwise uppercase hex. */
export function decodeSerialString(raw: Buffer): string {
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0) start++;
  const bytes = raw.subarray(start);
  if (bytes.length > 0 && bytes.length <= 20) {
    let printable = true;
    let nonHex = false;
    for (const b of bytes) {
      if (b < 0x21 || b > 0x7e) {
        printable = false;
        break;
      }
      if (b === 0x2d || (b >= 0x47 && b <= 0x5a) || (b >= 0x67 && b <= 0x7a)) nonHex = true;
    }
    if (printable && nonHex) return bytes.toString('ascii');
  }
  return bytes.toString('hex').toUpperCase();
}

function serialInteger(serial: string): asn1js.Integer {
  return new asn1js.Integer({ valueHex: toArrayBuffer(encodeSerialBytes(serial)) });
}

function truncateToSeconds(d: Date): Date {
  return new Date(Math.floor(d.getTime() / 1000) * 1000);
}

function x509Time(d: Date): pkijs.Time {
  const t = truncateToSeconds(d);
  const year = t.getUTCFullYear();
  return new pkijs.Time({ type: year >= 1950 && year <= 2049 ? 0 : 1, value: t });
}

// ----------------------------------------------------------------------------
// X.509 certificate issuance & parsing
// ----------------------------------------------------------------------------

export type CertificateProfile = 'CA' | 'TSA' | 'LEAF_SIGNING';

function keyUsageBitString(bits: number[]): asn1js.BitString {
  let value = 0;
  for (const b of bits) value |= 0x80 >> b;
  // DER: strip trailing zero bits (named bit list)
  let lastBit = 0;
  for (const b of bits) lastBit = Math.max(lastBit, b);
  const unusedBits = 7 - lastBit;
  return new asn1js.BitString({ valueHex: toArrayBuffer(Buffer.from([value])), unusedBits });
}

function extensionOf(extnID: string, critical: boolean, valueSchema: { toBER(sizeOnly?: boolean): ArrayBuffer }): pkijs.Extension {
  return new pkijs.Extension({ extnID, critical, extnValue: valueSchema.toBER(false) });
}

export function issueX509Certificate(params: {
  serialNumber: string;
  issuerDn: string;
  /** Exact issuer Name DER (the issuing CA certificate's subject); preferred over re-encoding `issuerDn`. */
  issuerNameDer?: Buffer;
  subjectDn: string | Array<[string, string]>;
  notBefore: Date;
  notAfter: Date;
  subjectPublicKey: KeyInput;
  issuerPublicKey: KeyInput;
  issuerPrivateKey: KeyInput;
  profile: CertificateProfile;
  policyOids?: string[];
  qcStatementOids?: string[];
}): Buffer {
  const sigAlg = signatureAlgorithmFor(params.issuerPublicKey);
  const cert = new pkijs.Certificate();
  cert.version = 2;
  cert.serialNumber = serialInteger(params.serialNumber);
  cert.signature = sigAlg;
  cert.issuer = params.issuerNameDer
    ? new pkijs.RelativeDistinguishedNames({ schema: parseAsn1(params.issuerNameDer, 'issuer Name') })
    : buildName(params.issuerDn);
  cert.subject = typeof params.subjectDn === 'string' ? buildName(params.subjectDn) : buildNameFromAttributes(params.subjectDn);
  cert.notBefore = x509Time(params.notBefore);
  cert.notAfter = x509Time(params.notAfter);
  cert.subjectPublicKeyInfo = pkijs.PublicKeyInfo.fromBER(toArrayBuffer(spkiDerOf(params.subjectPublicKey)));

  const extensions: pkijs.Extension[] = [];
  extensions.push(
    extensionOf(
      OID_EXT_BASIC_CONSTRAINTS,
      true,
      (params.profile === 'CA' ? new pkijs.BasicConstraints({ cA: true }) : new pkijs.BasicConstraints({})).toSchema()
    )
  );
  // KeyUsage bits: 0 digitalSignature, 1 nonRepudiation, 5 keyCertSign, 6 cRLSign
  const kuBits = params.profile === 'CA' ? [0, 5, 6] : params.profile === 'TSA' ? [0] : [0, 1];
  extensions.push(extensionOf(OID_EXT_KEY_USAGE, true, keyUsageBitString(kuBits)));
  if (params.profile === 'TSA') {
    extensions.push(
      extensionOf(OID_EXT_EXTENDED_KEY_USAGE, true, new pkijs.ExtKeyUsage({ keyPurposes: [OID_EKU_TIMESTAMPING] }).toSchema())
    );
  }
  extensions.push(
    extensionOf(OID_EXT_SUBJECT_KEY_ID, false, new asn1js.OctetString({ valueHex: toArrayBuffer(keyIdentifierOf(params.subjectPublicKey)) }))
  );
  extensions.push(
    extensionOf(
      OID_EXT_AUTHORITY_KEY_ID,
      false,
      new pkijs.AuthorityKeyIdentifier({
        keyIdentifier: new asn1js.OctetString({ valueHex: toArrayBuffer(keyIdentifierOf(params.issuerPublicKey)) }),
      }).toSchema()
    )
  );
  if (params.policyOids && params.policyOids.length > 0) {
    extensions.push(
      extensionOf(
        OID_EXT_CERT_POLICIES,
        false,
        new pkijs.CertificatePolicies({
          certificatePolicies: params.policyOids.map((o) => new pkijs.PolicyInformation({ policyIdentifier: o })),
        }).toSchema()
      )
    );
  }
  if (params.qcStatementOids && params.qcStatementOids.length > 0) {
    extensions.push(
      extensionOf(
        OID_EXT_QC_STATEMENTS,
        false,
        (() => {
          const qcs = new pkijs.QCStatements();
          qcs.values = params.qcStatementOids!.map((id) => new pkijs.QCStatement({ id }));
          return qcs.toSchema();
        })()
      )
    );
  }
  cert.extensions = extensions;

  const tbs = derOf(cert.encodeTBS());
  cert.tbsView = new Uint8Array(tbs);
  const signature = signSha256(tbs, params.issuerPrivateKey);
  cert.signatureAlgorithm = sigAlg;
  cert.signatureValue = new asn1js.BitString({ valueHex: toArrayBuffer(signature) });
  const der = derOf(cert.toSchema(false));

  const check = new crypto.X509Certificate(der);
  if (!check.verify(toPublicKey(params.issuerPublicKey))) {
    throw new Error('X509_SELF_CHECK_FAILED: issued certificate does not verify under the issuer public key');
  }
  return der;
}

export interface ParsedX509Certificate {
  der: Buffer;
  x509: crypto.X509Certificate;
  cert: pkijs.Certificate;
  serialBytes: Buffer;
  serialString: string;
  serialHex: string;
  issuerDer: Buffer;
  subjectDer: Buffer;
  issuerDn: string;
  subjectDn: string;
  subjectAttributes: NameAttribute[];
  notBefore: Date;
  notAfter: Date;
  publicKey: crypto.KeyObject;
  publicKeyPem: string;
  spkiSha256Hex: string;
  isCa: boolean;
  keyUsage: Set<'digitalSignature' | 'nonRepudiation' | 'keyEncipherment' | 'dataEncipherment' | 'keyAgreement' | 'keyCertSign' | 'cRLSign'> | null;
  extKeyUsage: string[] | null;
  extKeyUsageCritical: boolean;
  policyOids: string[];
  qcStatementOids: string[];
  unhandledCriticalExtensions: string[];
}

const KNOWN_EXTENSIONS = new Set([
  OID_EXT_SUBJECT_KEY_ID,
  OID_EXT_KEY_USAGE,
  OID_EXT_BASIC_CONSTRAINTS,
  OID_EXT_CERT_POLICIES,
  OID_EXT_AUTHORITY_KEY_ID,
  OID_EXT_EXTENDED_KEY_USAGE,
  OID_EXT_QC_STATEMENTS,
  '2.5.29.17', // subjectAltName
  '2.5.29.31', // cRLDistributionPoints
  '1.3.6.1.5.5.7.1.1', // authorityInfoAccess
]);

export function parseX509Certificate(der: Buffer): ParsedX509Certificate {
  const x509 = new crypto.X509Certificate(der);
  const asn = parseAsn1(der, 'X.509 certificate');
  const cert = new pkijs.Certificate({ schema: asn });
  const tbsKids = constructedChildren(constructedChildren(asn)[0]!);
  const hasVersion = isContextTag(tbsKids[0]!, 0);
  const issuerDer = rawOf(tbsKids[hasVersion ? 3 : 2]!);
  const subjectDer = rawOf(tbsKids[hasVersion ? 5 : 4]!);
  const serialBytes = toBuffer(cert.serialNumber.valueBlock.valueHexView);

  let isCa = false;
  let keyUsage: ParsedX509Certificate['keyUsage'] = null;
  let extKeyUsage: string[] | null = null;
  let extKeyUsageCritical = false;
  const policyOids: string[] = [];
  const qcStatementOids: string[] = [];
  const unhandledCriticalExtensions: string[] = [];
  for (const ext of cert.extensions ?? []) {
    if (ext.critical && !KNOWN_EXTENSIONS.has(ext.extnID)) unhandledCriticalExtensions.push(ext.extnID);
    const value = toBuffer(ext.extnValue.valueBlock.valueHexView);
    if (ext.extnID === OID_EXT_BASIC_CONSTRAINTS) {
      isCa = (ext.parsedValue as pkijs.BasicConstraints | undefined)?.cA === true;
    } else if (ext.extnID === OID_EXT_KEY_USAGE) {
      const bs = parseAsn1(value, 'keyUsage');
      const bytes = toBuffer((bs as asn1js.BitString).valueBlock.valueHexView);
      const names = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement', 'keyCertSign', 'cRLSign'] as const;
      keyUsage = new Set();
      names.forEach((n, i) => {
        if (bytes.length > 0 && (bytes[0]! & (0x80 >> i)) !== 0) keyUsage!.add(n);
      });
    } else if (ext.extnID === OID_EXT_EXTENDED_KEY_USAGE) {
      extKeyUsage = [...((ext.parsedValue as pkijs.ExtKeyUsage | undefined)?.keyPurposes ?? [])];
      extKeyUsageCritical = ext.critical;
    } else if (ext.extnID === OID_EXT_CERT_POLICIES) {
      for (const p of (ext.parsedValue as pkijs.CertificatePolicies | undefined)?.certificatePolicies ?? []) {
        policyOids.push(p.policyIdentifier);
      }
    } else if (ext.extnID === OID_EXT_QC_STATEMENTS) {
      for (const q of (ext.parsedValue as pkijs.QCStatements | undefined)?.values ?? []) qcStatementOids.push(q.id);
    }
  }
  const publicKey = x509.publicKey;
  return {
    der,
    x509,
    cert,
    serialBytes,
    serialString: decodeSerialString(serialBytes),
    serialHex: x509.serialNumber.toUpperCase(),
    issuerDer,
    subjectDer,
    issuerDn: nameToString(cert.issuer),
    subjectDn: nameToString(cert.subject),
    subjectAttributes: nameAttributes(cert.subject),
    notBefore: new Date(x509.validFrom),
    notAfter: new Date(x509.validTo),
    publicKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    spkiSha256Hex: spkiSha256Hex(publicKey),
    isCa,
    keyUsage,
    extKeyUsage,
    extKeyUsageCritical,
    policyOids,
    qcStatementOids,
    unhandledCriticalExtensions,
  };
}

export function derToPem(der: Buffer, label: string): string {
  const b64 = der.toString('base64');
  return `-----BEGIN ${label}-----\n${(b64.match(/.{1,64}/g) ?? [b64]).join('\n')}\n-----END ${label}-----\n`;
}

// ----------------------------------------------------------------------------
// X.509 v2 CRL (RFC 5280 s.5)
// ----------------------------------------------------------------------------

export function issueX509Crl(params: {
  issuerCertDer: Buffer;
  issuerPrivateKey: KeyInput;
  thisUpdate: Date;
  nextUpdate: Date;
  crlNumber: number;
  revoked: Array<{ serialNumber: string; revocationDate: Date }>;
}): Buffer {
  const issuer = parseX509Certificate(params.issuerCertDer);
  const sigAlg = signatureAlgorithmFor(issuer.publicKey);
  const crl = new pkijs.CertificateRevocationList();
  crl.version = 1;
  crl.signature = sigAlg;
  crl.issuer = new pkijs.RelativeDistinguishedNames({ schema: parseAsn1(issuer.subjectDer, 'CRL issuer') });
  crl.thisUpdate = x509Time(params.thisUpdate);
  crl.nextUpdate = x509Time(params.nextUpdate);
  if (params.revoked.length > 0) {
    crl.revokedCertificates = params.revoked.map(
      (r) => new pkijs.RevokedCertificate({ userCertificate: serialInteger(r.serialNumber), revocationDate: x509Time(r.revocationDate) })
    );
  }
  crl.crlExtensions = new pkijs.Extensions({
    extensions: [
      extensionOf(
        OID_EXT_AUTHORITY_KEY_ID,
        false,
        new pkijs.AuthorityKeyIdentifier({
          keyIdentifier: new asn1js.OctetString({ valueHex: toArrayBuffer(keyIdentifierOf(issuer.publicKey)) }),
        }).toSchema()
      ),
      extensionOf(OID_EXT_CRL_NUMBER, false, new asn1js.Integer({ value: params.crlNumber })),
    ],
  });
  const tbs = derOf((crl as unknown as { encodeTBS(): asn1js.Sequence }).encodeTBS());
  crl.tbsView = new Uint8Array(tbs);
  crl.signatureAlgorithm = sigAlg;
  crl.signatureValue = new asn1js.BitString({ valueHex: toArrayBuffer(signSha256(tbs, params.issuerPrivateKey)) });
  const der = derOf(crl.toSchema(false));
  const parsed = parseX509Crl(der);
  if (!verifySignatureWithAlgorithm({ data: parsed.tbsDer, signature: parsed.signature, publicKey: issuer.publicKey, signatureAlgOid: parsed.signatureAlgOid })) {
    throw new Error('X509_CRL_SELF_CHECK_FAILED');
  }
  return der;
}

export interface ParsedX509Crl {
  der: Buffer;
  tbsDer: Buffer;
  issuerDer: Buffer;
  thisUpdate: Date;
  nextUpdate: Date | null;
  revokedSerialHex: Set<string>;
  signatureAlgOid: string;
  signature: Buffer;
}

export function parseX509Crl(der: Buffer): ParsedX509Crl {
  const asn = parseAsn1(der, 'X.509 CRL');
  const crl = new pkijs.CertificateRevocationList({ schema: asn });
  const tbsBlock = constructedChildren(asn)[0]!;
  const tbsKids = constructedChildren(tbsBlock);
  const hasVersion = tbsKids[0] instanceof asn1js.Integer;
  return {
    der,
    tbsDer: rawOf(tbsBlock),
    issuerDer: rawOf(tbsKids[hasVersion ? 2 : 1]!),
    thisUpdate: crl.thisUpdate.value,
    nextUpdate: crl.nextUpdate ? crl.nextUpdate.value : null,
    revokedSerialHex: new Set(
      (crl.revokedCertificates ?? []).map((r) => toBuffer(r.userCertificate.valueBlock.valueHexView).toString('hex').toUpperCase().replace(/^(00)+(?=.)/, ''))
    ),
    signatureAlgOid: crl.signatureAlgorithm.algorithmId,
    signature: toBuffer(crl.signatureValue.valueBlock.valueHexView),
  };
}

// ----------------------------------------------------------------------------
// RFC 6960 OCSP
// ----------------------------------------------------------------------------

export function issueOcspResponse(params: {
  subjectCertDer: Buffer;
  issuerCertDer: Buffer;
  responderPrivateKey: KeyInput;
  status: 'GOOD' | 'REVOKED';
  revocationTime?: Date;
  producedAt: Date;
  thisUpdate: Date;
  nextUpdate: Date;
}): Buffer {
  const subject = parseX509Certificate(params.subjectCertDer);
  const issuer = parseX509Certificate(params.issuerCertDer);
  if (!subject.issuerDer.equals(issuer.subjectDer)) {
    throw new Error('OCSP_ISSUER_MISMATCH: subject certificate was not issued by the supplied issuer certificate');
  }
  const certID = new pkijs.CertID({
    hashAlgorithm: new pkijs.AlgorithmIdentifier({ algorithmId: OID_SHA1, algorithmParams: new asn1js.Null() }),
    issuerNameHash: new asn1js.OctetString({ valueHex: toArrayBuffer(sha('sha1', issuer.subjectDer)) }),
    issuerKeyHash: new asn1js.OctetString({ valueHex: toArrayBuffer(sha('sha1', subjectPublicKeyBits(issuer.publicKey))) }),
    serialNumber: new asn1js.Integer({ valueHex: toArrayBuffer(subject.serialBytes) }),
  });
  const certStatus =
    params.status === 'GOOD'
      ? new asn1js.Primitive({ idBlock: { tagClass: 3, tagNumber: 0 } })
      : new asn1js.Constructed({
          idBlock: { tagClass: 3, tagNumber: 1 },
          value: [new asn1js.GeneralizedTime({ valueDate: truncateToSeconds(params.revocationTime ?? params.producedAt) })],
        });
  const responseData = new pkijs.ResponseData({
    responderID: new asn1js.OctetString({ valueHex: toArrayBuffer(keyIdentifierOf(issuer.publicKey)) }),
    producedAt: truncateToSeconds(params.producedAt),
    responses: [
      new pkijs.SingleResponse({
        certID,
        certStatus,
        thisUpdate: truncateToSeconds(params.thisUpdate),
        nextUpdate: truncateToSeconds(params.nextUpdate),
      }),
    ],
  });
  const tbs = derOf(responseData.toSchema(true));
  responseData.tbsView = new Uint8Array(tbs);
  const sigAlg = signatureAlgorithmFor(issuer.publicKey);
  const basic = new pkijs.BasicOCSPResponse({
    tbsResponseData: responseData,
    signatureAlgorithm: sigAlg,
    signature: new asn1js.BitString({ valueHex: toArrayBuffer(signSha256(tbs, params.responderPrivateKey)) }),
  });
  const basicDer = derOf(basic.toSchema());
  const ocsp = new pkijs.OCSPResponse({
    responseStatus: new asn1js.Enumerated({ value: 0 }),
    responseBytes: new pkijs.ResponseBytes({
      responseType: OID_OCSP_BASIC,
      response: new asn1js.OctetString({ valueHex: toArrayBuffer(basicDer) }),
    }),
  });
  const der = derOf(ocsp.toSchema());
  const parsed = parseOcspResponse(der);
  if (
    !verifySignatureWithAlgorithm({
      data: parsed.tbsResponseDataDer,
      signature: parsed.signature,
      publicKey: issuer.publicKey,
      signatureAlgOid: parsed.signatureAlgOid,
    })
  ) {
    throw new Error('OCSP_SELF_CHECK_FAILED');
  }
  return der;
}

export interface ParsedOcspSingleResponse {
  certIdHashAlgOid: string;
  issuerNameHash: Buffer;
  issuerKeyHash: Buffer;
  serialHex: string;
  status: 'GOOD' | 'REVOKED' | 'UNKNOWN';
  revocationTime: Date | null;
  thisUpdate: Date;
  nextUpdate: Date | null;
}

export interface ParsedOcspResponse {
  /** Full OCSPResponse DER when parsed from one; otherwise null. */
  ocspResponseDer: Buffer | null;
  basicOcspResponseDer: Buffer;
  tbsResponseDataDer: Buffer;
  producedAt: Date;
  responses: ParsedOcspSingleResponse[];
  signatureAlgOid: string;
  signature: Buffer;
  certs: Buffer[];
}

/** Parses either a full OCSPResponse or a bare BasicOCSPResponse DER. */
export function parseOcspResponse(der: Buffer): ParsedOcspResponse {
  const asn = parseAsn1(der, 'OCSP response');
  const kids = constructedChildren(asn);
  let basicDer = der;
  let ocspResponseDer: Buffer | null = null;
  if (kids[0] instanceof asn1js.Enumerated) {
    const resp = new pkijs.OCSPResponse({ schema: asn });
    if (resp.responseStatus.valueBlock.valueDec !== 0 || !resp.responseBytes) {
      throw new Error(`OCSP_RESPONSE_NOT_SUCCESSFUL: responseStatus=${resp.responseStatus.valueBlock.valueDec}`);
    }
    if (resp.responseBytes.responseType !== OID_OCSP_BASIC) throw new Error('OCSP_RESPONSE_NOT_BASIC');
    basicDer = toBuffer(resp.responseBytes.response.valueBlock.valueHexView);
    ocspResponseDer = der;
  }
  const basicAsn = parseAsn1(basicDer, 'BasicOCSPResponse');
  const basic = new pkijs.BasicOCSPResponse({ schema: basicAsn });
  const basicKids = constructedChildren(basicAsn);
  const certs: Buffer[] = [];
  const certsBlock = basicKids.find((k) => isContextTag(k, 0));
  if (certsBlock) {
    for (const c of constructedChildren(constructedChildren(certsBlock)[0]!)) certs.push(rawOf(c));
  }
  const responses: ParsedOcspSingleResponse[] = basic.tbsResponseData.responses.map((r) => {
    const st = r.certStatus as asn1js.AsnType;
    const tag = st.idBlock.tagNumber;
    let revocationTime: Date | null = null;
    if (tag === 1) {
      const t = constructedChildren(st)[0] as asn1js.GeneralizedTime | undefined;
      revocationTime = t ? t.toDate() : null;
    }
    return {
      certIdHashAlgOid: r.certID.hashAlgorithm.algorithmId,
      issuerNameHash: toBuffer(r.certID.issuerNameHash.valueBlock.valueHexView),
      issuerKeyHash: toBuffer(r.certID.issuerKeyHash.valueBlock.valueHexView),
      serialHex: toBuffer(r.certID.serialNumber.valueBlock.valueHexView).toString('hex').toUpperCase().replace(/^(00)+(?=.)/, ''),
      status: tag === 0 ? 'GOOD' : tag === 1 ? 'REVOKED' : 'UNKNOWN',
      revocationTime,
      thisUpdate: r.thisUpdate,
      nextUpdate: r.nextUpdate ?? null,
    };
  });
  return {
    ocspResponseDer,
    basicOcspResponseDer: basicDer,
    tbsResponseDataDer: rawOf(basicKids[0]!),
    producedAt: basic.tbsResponseData.producedAt,
    responses,
    signatureAlgOid: basic.signatureAlgorithm.algorithmId,
    signature: toBuffer(basic.signature.valueBlock.valueHexView),
    certs,
  };
}

/** Does this single OCSP response identify `subject` as issued by the holder of `issuerPublicKey` / `issuerNameDer`? */
export function ocspSingleResponseMatches(
  single: ParsedOcspSingleResponse,
  subject: ParsedX509Certificate,
  issuerPublicKey: KeyInput
): boolean {
  const alg = HASH_BY_DIGEST_OID[single.certIdHashAlgOid];
  if (!alg) return false;
  const subjectSerialHex = subject.serialBytes.toString('hex').toUpperCase().replace(/^(00)+(?=.)/, '');
  return (
    single.serialHex === subjectSerialHex &&
    single.issuerNameHash.equals(sha(alg, subject.issuerDer)) &&
    single.issuerKeyHash.equals(sha(alg, subjectPublicKeyBits(issuerPublicKey)))
  );
}

// ----------------------------------------------------------------------------
// CMS attributes (CAdES-BES)
// ----------------------------------------------------------------------------

function attribute(type: string, value: asn1js.AsnType): pkijs.Attribute {
  return new pkijs.Attribute({ type, values: [value] });
}

/** ESS SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2 } with sha256 (DEFAULT, omitted) + IssuerSerial. */
export function essSigningCertificateV2(certDer: Buffer): asn1js.Sequence {
  const cert = parseX509Certificate(certDer);
  const issuerSerial = new asn1js.Sequence({
    value: [
      new asn1js.Sequence({
        value: [new asn1js.Constructed({ idBlock: { tagClass: 3, tagNumber: 4 }, value: [parseAsn1(cert.issuerDer, 'issuer')] })],
      }),
      new asn1js.Integer({ valueHex: toArrayBuffer(cert.serialBytes) }),
    ],
  });
  const essCertIdV2 = new asn1js.Sequence({
    value: [new asn1js.OctetString({ valueHex: toArrayBuffer(sha('sha256', certDer)) }), issuerSerial],
  });
  return new asn1js.Sequence({ value: [new asn1js.Sequence({ value: [essCertIdV2] })] });
}

/** Sorts attributes into DER SET OF order and returns the exact `SET OF Attribute` bytes that get signed. */
function sortedAttributeSet(attrs: pkijs.Attribute[]): { attrs: pkijs.Attribute[]; setDer: Buffer } {
  const encoded = attrs.map((a) => ({ a, der: derOf(a.toSchema()) }));
  encoded.sort((x, y) => compareDerSetOf(x.der, y.der));
  const sorted = encoded.map((e) => e.a);
  const setDer = derOf(new asn1js.Set({ value: encoded.map((e) => parseAsn1(e.der, 'attribute')) }));
  return { attrs: sorted, setDer };
}

function sidFor(cert: ParsedX509Certificate): asn1js.Sequence {
  return new asn1js.Sequence({
    value: [parseAsn1(cert.issuerDer, 'issuer'), new asn1js.Integer({ valueHex: toArrayBuffer(cert.serialBytes) })],
  });
}

function certificateFromDer(der: Buffer): pkijs.Certificate {
  return new pkijs.Certificate({ schema: parseAsn1(der, 'certificate') });
}

// ----------------------------------------------------------------------------
// RFC 3161 TimeStampToken
// ----------------------------------------------------------------------------

export function issueTimeStampToken(params: {
  messageImprint: Buffer;
  messageImprintAlgOid?: string;
  genTime: Date;
  policyOid: string;
  serialNumber: Buffer;
  tsaCertDer: Buffer;
  tsaPrivateKey: KeyInput;
}): Buffer {
  const tsaCert = parseX509Certificate(params.tsaCertDer);
  const genTime = truncateToSeconds(params.genTime);
  const tstInfo = new pkijs.TSTInfo({
    version: 1,
    policy: params.policyOid,
    messageImprint: new pkijs.MessageImprint({
      hashAlgorithm: new pkijs.AlgorithmIdentifier({ algorithmId: params.messageImprintAlgOid ?? OID_SHA256 }),
      hashedMessage: new asn1js.OctetString({ valueHex: toArrayBuffer(params.messageImprint) }),
    }),
    serialNumber: new asn1js.Integer({ valueHex: toArrayBuffer(encodeSerialBytes(params.serialNumber.toString('hex'))) }),
    genTime,
  });
  const eContent = derOf(tstInfo.toSchema());
  const { attrs, setDer } = sortedAttributeSet([
    attribute(OID_ATTR_CONTENT_TYPE, new asn1js.ObjectIdentifier({ value: OID_CT_TST_INFO })),
    attribute(OID_ATTR_SIGNING_TIME, new asn1js.UTCTime({ valueDate: genTime })),
    attribute(OID_ATTR_MESSAGE_DIGEST, new asn1js.OctetString({ valueHex: toArrayBuffer(sha('sha256', eContent)) })),
    attribute(OID_ATTR_SIGNING_CERT_V2, essSigningCertificateV2(params.tsaCertDer)),
  ]);
  const sigAlg = signatureAlgorithmFor(tsaCert.publicKey);
  const signature = signSha256(setDer, params.tsaPrivateKey);
  const signerInfo = new pkijs.SignerInfo({
    version: 1,
    sid: sidFor(tsaCert),
    digestAlgorithm: new pkijs.AlgorithmIdentifier({ algorithmId: OID_SHA256 }),
    signedAttrs: new pkijs.SignedAndUnsignedAttributes({ type: 0, attributes: attrs }),
    signatureAlgorithm: sigAlg,
    signature: new asn1js.OctetString({ valueHex: toArrayBuffer(signature) }),
  });
  const signedData = new pkijs.SignedData({
    version: 3,
    digestAlgorithms: [new pkijs.AlgorithmIdentifier({ algorithmId: OID_SHA256 })],
    encapContentInfo: new pkijs.EncapsulatedContentInfo({
      eContentType: OID_CT_TST_INFO,
      eContent: new asn1js.OctetString({ valueHex: toArrayBuffer(eContent) }),
    }),
    certificates: [certificateFromDer(params.tsaCertDer)],
    signerInfos: [signerInfo],
  });
  const der = derOf(new pkijs.ContentInfo({ contentType: OID_ID_SIGNED_DATA, content: signedData.toSchema(true) }).toSchema());
  const parsed = parseTimeStampToken(der);
  const self = verifyCmsSignerSignature(parsed.signedData, tsaCert);
  if (!self.ok || !parsed.signedData.certificates.some((c) => c.equals(params.tsaCertDer))) {
    throw new Error(`RFC3161_SELF_CHECK_FAILED: ${self.reason}`);
  }
  return der;
}

// ----------------------------------------------------------------------------
// CMS SignedData parsing (shared by PAdES CMS and RFC 3161 tokens)
// ----------------------------------------------------------------------------

export interface ParsedCmsSignerInfo {
  version: number;
  sidIssuerDer: Buffer | null;
  sidSerialBytes: Buffer | null;
  sidSubjectKeyId: Buffer | null;
  digestAlgOid: string;
  signatureAlgOid: string;
  /** Exact DER of the signedAttrs re-tagged as `SET OF` (0x31): the signed bytes per RFC 5652 s.5.4. */
  signedAttrsDer: Buffer | null;
  signedAttrs: Map<string, asn1js.AsnType[]>;
  signature: Buffer;
  unsignedAttrs: Map<string, asn1js.AsnType[]>;
}

export interface ParsedCmsSignedData {
  contentInfoDer: Buffer;
  version: number;
  digestAlgOids: string[];
  eContentType: string;
  eContent: Buffer | null;
  certificates: Buffer[];
  crls: Buffer[];
  signerInfos: ParsedCmsSignerInfo[];
}

function attributeMap(attrs: pkijs.SignedAndUnsignedAttributes | undefined): Map<string, asn1js.AsnType[]> {
  const m = new Map<string, asn1js.AsnType[]>();
  for (const a of attrs?.attributes ?? []) {
    if (m.has(a.type)) throw new Error(`CMS_DUPLICATE_ATTRIBUTE: ${a.type}`);
    m.set(a.type, a.values as asn1js.AsnType[]);
  }
  return m;
}

export function parseCmsSignedData(der: Buffer): ParsedCmsSignedData {
  const asn = parseAsn1(der, 'CMS ContentInfo');
  const ci = new pkijs.ContentInfo({ schema: asn });
  if (ci.contentType !== OID_ID_SIGNED_DATA) throw new Error(`CMS_NOT_SIGNED_DATA: contentType=${ci.contentType}`);
  const sdAsn = constructedChildren(constructedChildren(asn)[1]!)[0]!;
  const sd = new pkijs.SignedData({ schema: sdAsn });
  const sdKids = constructedChildren(sdAsn);
  const certificates: Buffer[] = [];
  const crls: Buffer[] = [];
  for (const k of sdKids) {
    if (isContextTag(k, 0)) for (const c of constructedChildren(k)) if (c.idBlock.tagClass === 1) certificates.push(rawOf(c));
    if (isContextTag(k, 1)) for (const c of constructedChildren(k)) if (c.idBlock.tagClass === 1) crls.push(rawOf(c));
  }
  const eContent = sd.encapContentInfo.eContent
    ? sd.encapContentInfo.eContent.idBlock.isConstructed
      ? Buffer.concat(
          constructedChildren(sd.encapContentInfo.eContent).map((c) => toBuffer((c as asn1js.OctetString).valueBlock.valueHexView))
        )
      : toBuffer(sd.encapContentInfo.eContent.valueBlock.valueHexView)
    : null;
  const signerInfos: ParsedCmsSignerInfo[] = sd.signerInfos.map((si) => {
    let sidIssuerDer: Buffer | null = null;
    let sidSerialBytes: Buffer | null = null;
    let sidSubjectKeyId: Buffer | null = null;
    if (si.sid instanceof pkijs.IssuerAndSerialNumber) {
      const sidAsn = si.sid.toSchema();
      sidIssuerDer = derOf(constructedChildren(sidAsn)[0]!);
      sidSerialBytes = toBuffer(si.sid.serialNumber.valueBlock.valueHexView);
    } else {
      const sidBlock = si.sid as asn1js.AsnType;
      const inner = constructedChildren(sidBlock)[0] ?? sidBlock;
      sidSubjectKeyId = toBuffer(
        ((inner as asn1js.OctetString).valueBlock as unknown as { valueHexView: Uint8Array }).valueHexView ??
          (sidBlock as asn1js.OctetString).valueBlock.valueHexView
      );
    }
    let signedAttrsDer: Buffer | null = null;
    if (si.signedAttrs) {
      // pkijs keeps the raw received encoding and already re-tags [0] IMPLICIT (0xA0) to SET OF (0x31).
      signedAttrsDer = Buffer.from(toBuffer(new Uint8Array(si.signedAttrs.encodedValue)));
      if (signedAttrsDer.length === 0) throw new Error('CMS_SIGNED_ATTRS_MISSING_RAW_ENCODING');
      if (signedAttrsDer[0] === 0xa0) signedAttrsDer[0] = 0x31;
      if (signedAttrsDer[0] !== 0x31) throw new Error('CMS_SIGNED_ATTRS_BAD_TAG');
    }
    return {
      version: si.version,
      sidIssuerDer,
      sidSerialBytes,
      sidSubjectKeyId,
      digestAlgOid: si.digestAlgorithm.algorithmId,
      signatureAlgOid: si.signatureAlgorithm.algorithmId,
      signedAttrsDer,
      signedAttrs: attributeMap(si.signedAttrs),
      signature: toBuffer(si.signature.valueBlock.valueHexView),
      unsignedAttrs: attributeMap(si.unsignedAttrs),
    };
  });
  return {
    contentInfoDer: der,
    version: sd.version,
    digestAlgOids: sd.digestAlgorithms.map((a) => a.algorithmId),
    eContentType: sd.encapContentInfo.eContentType,
    eContent,
    certificates,
    crls,
    signerInfos,
  };
}

/** Finds the certificate (DER) in `certs` that the signer info's sid identifies. */
export function findSignerCertificate(si: ParsedCmsSignerInfo, certs: Buffer[]): ParsedX509Certificate | null {
  for (const der of certs) {
    let c: ParsedX509Certificate;
    try {
      c = parseX509Certificate(der);
    } catch {
      continue;
    }
    if (si.sidIssuerDer && si.sidSerialBytes) {
      const a = si.sidSerialBytes.toString('hex').replace(/^(00)+(?=.)/, '');
      const b = c.serialBytes.toString('hex').replace(/^(00)+(?=.)/, '');
      if (a === b && si.sidIssuerDer.equals(c.issuerDer)) return c;
    } else if (si.sidSubjectKeyId && keyIdentifierOf(c.publicKey).equals(si.sidSubjectKeyId)) {
      return c;
    }
  }
  return null;
}

export function digestNameFor(oid: string): string | null {
  const h = HASH_BY_DIGEST_OID[oid];
  return h && h !== 'sha1' ? h : null;
}

/** Reads the messageDigest signed attribute value. */
export function signedMessageDigest(si: ParsedCmsSignerInfo): Buffer | null {
  const v = si.signedAttrs.get(OID_ATTR_MESSAGE_DIGEST);
  if (!v || v.length !== 1 || !(v[0] instanceof asn1js.OctetString)) return null;
  return toBuffer(v[0].valueBlock.valueHexView);
}

export function signedContentType(si: ParsedCmsSignerInfo): string | null {
  const v = si.signedAttrs.get(OID_ATTR_CONTENT_TYPE);
  if (!v || v.length !== 1 || !(v[0] instanceof asn1js.ObjectIdentifier)) return null;
  return v[0].valueBlock.toString();
}

/**
 * Checks the ESS signing-certificate(-v2) attribute binds `cert`: the first ESSCertID(v2) certHash must equal
 * hash(cert DER) and, when IssuerSerial is present, its serial must equal the cert serial.
 */
export function essSigningCertificateMatches(si: ParsedCmsSignerInfo, certDer: Buffer): { present: boolean; matches: boolean } {
  const v2 = si.signedAttrs.get(OID_ATTR_SIGNING_CERT_V2);
  const v1 = si.signedAttrs.get(OID_ATTR_SIGNING_CERT_V1);
  const val = (v2 ?? v1)?.[0];
  if (!val) return { present: false, matches: false };
  try {
    const certsSeq = constructedChildren(val)[0]!;
    const first = constructedChildren(certsSeq)[0]!;
    const kids = constructedChildren(first);
    let idx = 0;
    let hashAlg = v2 ? 'sha256' : 'sha1';
    if (v2 && kids[0] instanceof asn1js.Sequence) {
      const algId = new pkijs.AlgorithmIdentifier({ schema: kids[0] });
      const h = HASH_BY_DIGEST_OID[algId.algorithmId];
      if (!h) return { present: true, matches: false };
      hashAlg = h;
      idx = 1;
    }
    const certHash = toBuffer((kids[idx] as asn1js.OctetString).valueBlock.valueHexView);
    if (!certHash.equals(sha(hashAlg, certDer))) return { present: true, matches: false };
    const issuerSerial = kids[idx + 1];
    if (issuerSerial) {
      const serial = constructedChildren(issuerSerial)[1] as asn1js.Integer | undefined;
      const c = parseX509Certificate(certDer);
      if (!serial || !toBuffer(serial.valueBlock.valueHexView).equals(c.serialBytes)) return { present: true, matches: false };
    }
    return { present: true, matches: true };
  } catch {
    return { present: true, matches: false };
  }
}

/** Verifies a signer info's signature (over its signed attributes) with `cert`'s public key. */
export function verifyCmsSignerSignature(
  sd: ParsedCmsSignedData,
  cert: ParsedX509Certificate,
  signerIndex = 0
): { ok: boolean; reason: string } {
  const si = sd.signerInfos[signerIndex];
  if (!si) return { ok: false, reason: 'no signer info' };
  if (!si.signedAttrsDer) return { ok: false, reason: 'signed attributes are required' };
  const hash = digestNameFor(si.digestAlgOid);
  if (!hash) return { ok: false, reason: `unsupported digest algorithm ${si.digestAlgOid}` };
  if (signedContentType(si) !== sd.eContentType) return { ok: false, reason: 'contentType attribute does not match eContentType' };
  if (sd.eContent) {
    const md = signedMessageDigest(si);
    if (!md || !md.equals(sha(hash, sd.eContent))) return { ok: false, reason: 'messageDigest does not match eContent' };
  }
  const ok = verifySignatureWithAlgorithm({
    data: si.signedAttrsDer,
    signature: si.signature,
    publicKey: cert.publicKey,
    signatureAlgOid: si.signatureAlgOid,
    digestAlgOid: si.digestAlgOid,
  });
  return ok ? { ok: true, reason: 'ok' } : { ok: false, reason: 'signature over signedAttrs does not verify' };
}

export interface ParsedTimeStampToken {
  der: Buffer;
  signedData: ParsedCmsSignedData;
  tstInfoDer: Buffer;
  policyOid: string;
  messageImprintAlgOid: string;
  messageImprint: Buffer;
  serialHex: string;
  genTime: Date;
}

export function parseTimeStampToken(der: Buffer): ParsedTimeStampToken {
  const signedData = parseCmsSignedData(der);
  if (signedData.eContentType !== OID_CT_TST_INFO || !signedData.eContent) {
    throw new Error(`RFC3161_NOT_TSTINFO: eContentType=${signedData.eContentType}`);
  }
  if (signedData.signerInfos.length !== 1) throw new Error('RFC3161_SIGNER_COUNT_INVALID');
  const tst = new pkijs.TSTInfo({ schema: parseAsn1(signedData.eContent, 'TSTInfo') });
  if (tst.version !== 1) throw new Error(`RFC3161_TSTINFO_VERSION_INVALID: ${tst.version}`);
  return {
    der,
    signedData,
    tstInfoDer: signedData.eContent,
    policyOid: tst.policy,
    messageImprintAlgOid: tst.messageImprint.hashAlgorithm.algorithmId,
    messageImprint: toBuffer(tst.messageImprint.hashedMessage.valueBlock.valueHexView),
    serialHex: toBuffer(tst.serialNumber.valueBlock.valueHexView).toString('hex').toUpperCase(),
    genTime: tst.genTime,
  };
}

// ----------------------------------------------------------------------------
// PAdES / CAdES detached SignedData builder
// ----------------------------------------------------------------------------

export interface PreparedCadesSignedAttributes {
  attrs: pkijs.Attribute[];
  /** Exact DER bytes (`SET OF Attribute`, tag 0x31) that the signer must sign. */
  signedAttrsDer: Buffer;
}

export function buildCadesSignedAttributes(params: {
  messageDigest: Buffer;
  signerCertDer: Buffer;
  extraAttributes?: Array<{ type: string; value: asn1js.AsnType }>;
}): PreparedCadesSignedAttributes {
  const { attrs, setDer } = sortedAttributeSet([
    attribute(OID_ATTR_CONTENT_TYPE, new asn1js.ObjectIdentifier({ value: OID_ID_DATA })),
    attribute(OID_ATTR_MESSAGE_DIGEST, new asn1js.OctetString({ valueHex: toArrayBuffer(params.messageDigest) })),
    attribute(OID_ATTR_SIGNING_CERT_V2, essSigningCertificateV2(params.signerCertDer)),
    ...(params.extraAttributes ?? []).map((a) => attribute(a.type, a.value)),
  ]);
  return { attrs, signedAttrsDer: setDer };
}

/** CAdES RevocationValues ::= SEQUENCE { crlVals [0] SEQUENCE OF CertificateList OPTIONAL, ocspVals [1] SEQUENCE OF BasicOCSPResponse OPTIONAL } */
export function revocationValuesAttributeValue(params: { crlDers: Buffer[]; basicOcspDers: Buffer[] }): asn1js.Sequence {
  const value: asn1js.AsnType[] = [];
  if (params.crlDers.length > 0) {
    value.push(
      new asn1js.Constructed({
        idBlock: { tagClass: 3, tagNumber: 0 },
        value: [new asn1js.Sequence({ value: params.crlDers.map((d) => parseAsn1(d, 'CRL')) })],
      })
    );
  }
  if (params.basicOcspDers.length > 0) {
    value.push(
      new asn1js.Constructed({
        idBlock: { tagClass: 3, tagNumber: 1 },
        value: [new asn1js.Sequence({ value: params.basicOcspDers.map((d) => parseAsn1(d, 'BasicOCSPResponse')) })],
      })
    );
  }
  return new asn1js.Sequence({ value });
}

/** Extracts (crls, BasicOCSPResponses) from CAdES revocationValues or Adobe revocationInfoArchival attribute values. */
export function extractRevocationValues(
  value: asn1js.AsnType,
  kind: 'CADES' | 'ADOBE'
): { crlDers: Buffer[]; ocspDers: Buffer[] } {
  const crlDers: Buffer[] = [];
  const ocspDers: Buffer[] = [];
  for (const tagged of constructedChildren(value)) {
    if (tagged.idBlock.tagClass !== 3) continue;
    const seq = constructedChildren(tagged)[0];
    if (!seq) continue;
    for (const item of constructedChildren(seq)) {
      if (tagged.idBlock.tagNumber === 0) crlDers.push(rawOf(item));
      else if (tagged.idBlock.tagNumber === 1) ocspDers.push(rawOf(item));
    }
  }
  void kind;
  return { crlDers, ocspDers };
}

export function assembleDetachedCadesSignedData(params: {
  signerCertDer: Buffer;
  extraCertDers: Buffer[];
  prepared: PreparedCadesSignedAttributes;
  signature: Buffer;
  unsignedAttributes: Array<{ type: string; value: asn1js.AsnType }>;
}): Buffer {
  const signer = parseX509Certificate(params.signerCertDer);
  const sigAlg = signatureAlgorithmFor(signer.publicKey);
  const unsigned = params.unsignedAttributes.length
    ? sortedAttributeSet(params.unsignedAttributes.map((a) => attribute(a.type, a.value))).attrs
    : [];
  const signerInfo = new pkijs.SignerInfo({
    version: 1,
    sid: sidFor(signer),
    digestAlgorithm: new pkijs.AlgorithmIdentifier({ algorithmId: OID_SHA256 }),
    signedAttrs: new pkijs.SignedAndUnsignedAttributes({ type: 0, attributes: params.prepared.attrs }),
    signatureAlgorithm: sigAlg,
    signature: new asn1js.OctetString({ valueHex: toArrayBuffer(params.signature) }),
    ...(unsigned.length ? { unsignedAttrs: new pkijs.SignedAndUnsignedAttributes({ type: 1, attributes: unsigned }) } : {}),
  });
  const seen = new Set<string>();
  const certs: pkijs.Certificate[] = [];
  for (const d of [params.signerCertDer, ...params.extraCertDers]) {
    const k = d.toString('base64');
    if (seen.has(k)) continue;
    seen.add(k);
    certs.push(certificateFromDer(d));
  }
  const signedData = new pkijs.SignedData({
    version: 1,
    digestAlgorithms: [new pkijs.AlgorithmIdentifier({ algorithmId: OID_SHA256 })],
    encapContentInfo: new pkijs.EncapsulatedContentInfo({ eContentType: OID_ID_DATA }),
    certificates: certs,
    signerInfos: [signerInfo],
  });
  const der = derOf(new pkijs.ContentInfo({ contentType: OID_ID_SIGNED_DATA, content: signedData.toSchema(true) }).toSchema());

  // Fail-closed self-check: re-parse and confirm signed bytes + embedded certs survived encoding untouched.
  const parsed = parseCmsSignedData(der);
  const si = parsed.signerInfos[0]!;
  if (!si.signedAttrsDer || !si.signedAttrsDer.equals(params.prepared.signedAttrsDer)) {
    throw new Error('CMS_SELF_CHECK_FAILED: encoded signedAttrs differ from the signed bytes');
  }
  if (!parsed.certificates.some((c) => c.equals(params.signerCertDer))) {
    throw new Error('CMS_SELF_CHECK_FAILED: signer certificate was re-encoded');
  }
  if (!verifyCmsSignerSignature(parsed, signer).ok) {
    throw new Error('CMS_SELF_CHECK_FAILED: signature does not verify under the signer certificate');
  }
  return der;
}

export { asn1js, pkijs };
